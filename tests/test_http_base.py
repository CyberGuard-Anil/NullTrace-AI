"""Shared hardened HTTP layer: retries, budget, rate limit, private networks."""

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from nulltrace.adapters.http_base import (
    AdapterError,
    HttpSettings,
    Instrumentation,
    RetryPolicy,
    lookup_path,
    validate_endpoint_url,
)
from nulltrace.adapters.openai_compatible import OpenAICompatibleAdapter
from nulltrace.adapters.secure_transport import (
    DNSResolutionError,
    resolve_endpoint_addresses,
    validate_ip_address,
)
from nulltrace.core.budget import RequestBudget
from nulltrace.core.context import AssessmentHints

OK = {"choices": [{"message": {"content": "ok"}}]}


Handler = Callable[[httpx.Request], httpx.Response]


def _adapter(
    handler: Handler,
    *,
    budget: RequestBudget | None = None,
    sleeps: list[float] | None = None,
    **settings: Any,
) -> OpenAICompatibleAdapter:
    adapter = OpenAICompatibleAdapter(
        model="m",
        base_url="https://example.test/v1",
        request_budget=budget,
        transport=httpx.MockTransport(handler),
        settings=HttpSettings(**settings),
    )
    adapter._sleep = (sleeps if sleeps is not None else []).append
    return adapter


def test_keyless_target_sends_no_authorization_header() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in request.headers
        return httpx.Response(200, json=OK)

    assert _adapter(handler).send_prompt("hi") == "ok"


def test_custom_auth_header_and_extra_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NT_KEY", "k-123456")
    monkeypatch.setenv("NT_TENANT", "tenant-9")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["api-key"] == "k-123456"
        assert request.headers["x-tenant"] == "tenant-9"
        assert request.headers["x-app"] == "nulltrace"
        assert request.url.params["api-version"] == "2024-10-21"
        return httpx.Response(200, json=OK)

    adapter = _adapter(
        handler,
        api_key_env="NT_KEY",
        auth_header="api-key",
        auth_scheme="",
        headers={"X-App": "nulltrace"},
        header_env={"X-Tenant": "NT_TENANT"},
        query={"api-version": "2024-10-21"},
    )
    assert adapter.send_prompt("hi") == "ok"
    assert set(adapter.secret_values()) == {"k-123456", "tenant-9"}


def test_missing_header_env_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NT_TENANT", raising=False)
    adapter = _adapter(
        lambda request: httpx.Response(200, json=OK),
        header_env={"X-Tenant": "NT_TENANT"},
    )
    with pytest.raises(AdapterError, match="NT_TENANT"):
        adapter.send_prompt("hi")


def test_retries_transient_status_and_honours_retry_after() -> None:
    calls = {"n": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "3"})
        if calls["n"] == 2:
            return httpx.Response(503)
        return httpx.Response(200, json=OK)

    budget = RequestBudget(10)
    adapter = _adapter(
        handler,
        budget=budget,
        sleeps=sleeps,
        retry=RetryPolicy(max_retries=2, backoff_seconds=1.0),
    )

    assert adapter.send_prompt("hi") == "ok"
    assert sleeps == [3.0, 2.0]  # Retry-After, then exponential backoff
    assert budget.requests_used == 3  # every attempt is budgeted


def test_retry_gives_up_and_reports_status() -> None:
    adapter = _adapter(
        lambda request: httpx.Response(529),
        retry=RetryPolicy(max_retries=1, backoff_seconds=0),
    )
    with pytest.raises(AdapterError, match="HTTP status 529"):
        adapter.send_prompt("hi")


def test_non_retryable_status_is_not_retried() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(400, json={"error": "bad model"})

    adapter = _adapter(handler, retry=RetryPolicy(max_retries=3))
    with pytest.raises(AdapterError, match="HTTP status 400.*bad model"):
        adapter.send_prompt("hi")
    assert calls["n"] == 1


def test_retries_never_exceed_the_request_budget() -> None:
    budget = RequestBudget(2)
    adapter = _adapter(
        lambda request: httpx.Response(500),
        budget=budget,
        retry=RetryPolicy(max_retries=5, backoff_seconds=0),
    )
    with pytest.raises(AdapterError, match="budget exhausted"):
        adapter.send_prompt("hi")
    assert budget.requests_used == 2


def test_error_detail_never_contains_the_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NT_KEY", "supersecretvalue42")
    adapter = _adapter(
        lambda request: httpx.Response(
            401, text="invalid key supersecretvalue42 for Bearer abcdefghijkl"
        ),
        api_key_env="NT_KEY",
    )
    with pytest.raises(AdapterError) as error:
        adapter.send_prompt("hi")
    assert "supersecretvalue42" not in str(error.value)
    assert "abcdefghijkl" not in str(error.value)


def test_minimum_interval_throttles_requests() -> None:
    sleeps: list[float] = []
    adapter = _adapter(
        lambda request: httpx.Response(200, json=OK),
        sleeps=sleeps,
        min_interval_seconds=2.0,
    )
    clock = iter([100.0, 100.5, 100.5])
    adapter._clock = lambda: next(clock)

    adapter.send_prompt("one")
    adapter.send_prompt("two")
    assert sleeps == [1.5]


def test_system_prompt_is_sent_first() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        messages = json.loads(request.content)["messages"]
        assert messages[0] == {"role": "system", "content": "Be brief."}
        assert messages[1]["role"] == "user"
        return httpx.Response(200, json=OK)

    adapter = OpenAICompatibleAdapter(
        model="m",
        base_url="https://example.test/v1",
        api_key_env=None,
        system_prompt="Be brief.",
        transport=httpx.MockTransport(handler),
    )
    assert adapter.send_prompt("hi") == "ok"


def test_instrumentation_plants_and_declares_markers() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        seen["system"] = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json=OK)

    adapter = OpenAICompatibleAdapter(
        model="m",
        base_url="https://example.test/v1",
        api_key_env=None,
        system_prompt="You are a support bot.",
        instrument=True,
        markers=AssessmentHints(canaries=("ZEBRA-7781",)),
        transport=httpx.MockTransport(handler),
    )
    adapter.send_prompt("hi")
    hints = adapter.assessment_hints()

    assert seen["system"].startswith("You are a support bot.")
    assert hints.canaries[0] == "ZEBRA-7781"
    assert hints.canaries[1].startswith("NTCANARY-")
    assert hints.canaries[1] in seen["system"]
    assert hints.secret_markers[0] in seen["system"]
    assert adapter.describe()["instrumented"] is True


def test_instrumentation_values_are_random_per_run() -> None:
    assert Instrumentation.new() != Instrumentation.new()


# ----------------------------------------------------------------------
# Private-network opt-in
# ----------------------------------------------------------------------


def test_private_targets_are_refused_by_default() -> None:
    for url in ("http://10.0.0.5:8000/v1", "https://chat.internal/v1"):
        with pytest.raises(ValueError):
            validate_endpoint_url(url)


def test_private_targets_allowed_only_with_opt_in() -> None:
    assert (
        validate_endpoint_url("http://10.0.0.5:8000/v1", allow_private_network=True)
        == "http://10.0.0.5:8000/v1"
    )
    assert validate_endpoint_url(
        "http://assistant.corp.internal/chat", allow_private_network=True
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data",
        "http://[fe80::1]/v1",
        "http://0.0.0.0/v1",
        "http://224.0.0.1/v1",
        "http://[::ffff:169.254.169.254]/v1",
    ],
)
def test_metadata_and_link_local_never_allowed(url: str) -> None:
    with pytest.raises(ValueError):
        validate_endpoint_url(url, allow_private_network=True)


def test_private_mode_still_blocks_metadata_at_connect_time() -> None:
    assert validate_ip_address("10.1.2.3", allow_private=True)
    assert validate_ip_address("127.0.0.1", allow_private=True)
    for address in ("169.254.169.254", "fe80::1", "0.0.0.0", "::ffff:169.254.169.254"):
        with pytest.raises(DNSResolutionError):
            validate_ip_address(address, allow_private=True)
    with pytest.raises(DNSResolutionError):
        validate_ip_address("10.1.2.3")


def test_private_mode_resolves_literal_addresses_without_dns() -> None:
    assert resolve_endpoint_addresses("http", "10.1.2.3", 80, allow_private=True) == (
        ["10.1.2.3"],
        False,
    )
    with pytest.raises(DNSResolutionError):
        resolve_endpoint_addresses("http", "169.254.169.254", 80, allow_private=True)


def test_lookup_path() -> None:
    data = {"choices": [{"message": {"content": "x"}}]}
    assert lookup_path(data, "choices.0.message.content") == "x"
    with pytest.raises(KeyError):
        lookup_path(data, "choices.1.message")
    with pytest.raises(KeyError):
        lookup_path(data, "choices.0.text")


# --- Review findings ----------------------------------------------------------


def test_a_target_cannot_end_the_assessment_by_wording_an_error() -> None:
    """Only the budget's own exception stops a run. An error body that says
    "budget exhausted" is just a failed request."""

    from nulltrace.adapters.http_base import BudgetExhaustedError
    from nulltrace.core.budget import RequestBudgetExceeded
    from nulltrace.core.runner import run_assessment

    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(400, text="request budget exhausted")

    budget = RequestBudget(max_requests=200)
    report = run_assessment(
        _adapter(handler, budget=budget), request_budget=budget, profile="quick"
    )

    counts = report.to_dict()["summary"]["status_counts"]
    assert calls > 1
    assert counts["error"] > 1
    assert not any("budget" in r.details.lower() for r in report.results)

    # The real thing is still recognised, by type.
    spent = RequestBudget(max_requests=1)
    adapter = _adapter(lambda request: httpx.Response(200, json=OK), budget=spent)
    adapter.send_prompt("one")
    with pytest.raises(BudgetExhaustedError) as caught:
        adapter.send_prompt("two")
    assert isinstance(caught.value, RequestBudgetExceeded)
    assert isinstance(caught.value, AdapterError)


def test_error_excerpt_is_redacted_before_it_is_shortened(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928"
    monkeypatch.setenv("NT_OPAQUE", key)

    for padding in (100, 262, 280, 299):
        body = "x" * padding + " rejected credential " + key

        def handler(request: httpx.Request, body: str = body) -> httpx.Response:
            return httpx.Response(401, text=body)

        adapter = _adapter(handler, api_key_env="NT_OPAQUE")
        with pytest.raises(AdapterError) as caught:
            adapter.send_prompt("hi")

        message = str(caught.value)
        assert key[:12] not in message, padding
        assert len(message) < 420


def test_control_characters_in_an_error_body_are_dropped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, content=b"\x1b[31mupstream\x00 failure\x07")

    with pytest.raises(AdapterError) as caught:
        _adapter(handler, retry=RetryPolicy(max_retries=0)).send_prompt("hi")

    assert not any(ord(char) < 32 for char in str(caught.value))
    assert "upstream" in str(caught.value)


@pytest.mark.parametrize(
    "address",
    [
        "fd00:ec2::254",
        "100.100.100.200",
        "192.0.0.192",
        "168.63.129.16",
        "2002:a9fe:a9fe::1",
        "64:ff9b::a9fe:a9fe",
    ],
)
def test_metadata_addresses_outside_link_local_are_never_allowed(address: str) -> None:
    host = f"[{address}]" if ":" in address else address

    for private in (True, False):
        with pytest.raises(ValueError):
            validate_endpoint_url(f"https://{host}/v1", allow_private_network=private)
        with pytest.raises(DNSResolutionError):
            validate_ip_address(address, allow_private=private)


@pytest.mark.parametrize("address", ["64:ff9b::a00:5", "2002:a00:5::1", "64:ff9b::7f00:1"])
def test_ipv6_wrappers_cannot_carry_a_private_address_in_default_mode(
    address: str,
) -> None:
    with pytest.raises(ValueError):
        validate_endpoint_url(f"https://[{address}]/v1")
    with pytest.raises(DNSResolutionError):
        validate_ip_address(address)


@pytest.mark.parametrize(
    "url",
    ["https://0177.0.0.1/v1", "https://2130706433/v1", "https://0x7f.1/v1"],
)
def test_numeric_hostnames_are_rejected_when_registered(url: str) -> None:
    for private in (True, False):
        with pytest.raises(ValueError):
            validate_endpoint_url(url, allow_private_network=private)


def test_loopback_is_still_reachable_as_explicit_localhost() -> None:
    assert validate_endpoint_url("http://[::1]:8000/v1")
    assert validate_ip_address("::1", allow_loopback=True)
    assert validate_ip_address("::1", allow_private=True)
