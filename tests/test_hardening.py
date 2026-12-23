"""Fixes that came out of a security review of the web backend.

Each test is the review's proof turned around: what was shown to work
against the server is asserted not to work any more.
"""

import base64
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from nulltrace.adapters.base import TargetAdapter
from nulltrace.core.budget import RequestBudget, RequestBudgetExceeded
from nulltrace.core.redaction import REDACTED, redact_text
from nulltrace.core.runner import _storable, run_assessment
from nulltrace.web import crypto
from nulltrace.web.api import create_app
from nulltrace.web.db import PLATFORM_AUDIT_ID, Database

ADMIN_PASSWORD = "long-harbour-42"
USER_PASSWORD = "quiet-meadow-17"
# A made-up value in the shape of a provider key; it exists only here.
VAULT_VALUE = "nt-test/credential+7f3a9c1e5b2d=="


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "hardening.db"


@pytest.fixture
def client(path: Path) -> TestClient:
    return TestClient(create_app(db_path=path))


def _sign_in(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return {"X-Session-Token": response.json()["token"]}


def _owner(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/users",
        json={"username": "root", "password": ADMIN_PASSWORD, "role": "admin"},
    )
    assert response.status_code == 201, response.text
    return _sign_in(client, "root", ADMIN_PASSWORD)


def _add(
    client: TestClient,
    owner: dict[str, str],
    name: str,
    role: str = "viewer",
    **extra: Any,
) -> None:
    response = client.post(
        "/api/users",
        headers=owner,
        json={"username": name, "password": USER_PASSWORD, "role": role, **extra},
    )
    assert response.status_code == 201, response.text


# --- Stored text that looks encrypted ---------------------------------------


def test_a_note_that_looks_encrypted_does_not_break_the_workspace(
    client: TestClient,
) -> None:
    run = client.post(
        "/api/assessments",
        json={"target_id": "demo-crm-assistant", "profile": "standard"},
    )
    assert run.status_code == 201, run.text
    finding_id = client.get("/api/findings").json()[0]["finding_id"]

    review = client.patch(
        f"/api/findings/{finding_id}/review",
        json={"validation_status": "confirmed", "note": "enc:v1:AAAA"},
    )
    assert review.status_code == 200, review.text

    # Without a key nothing is encrypted, so the text is just the text.
    assert client.get("/api/findings").status_code == 200
    assert client.get(f"/api/findings/{finding_id}").json()["review_note"] == "enc:v1:AAAA"
    assert client.get(f"/api/assessments/{run.json()['id']}").status_code == 200
    assert client.get("/api/dashboard/summary").status_code == 200


# --- Stopping a run ---------------------------------------------------------


def test_a_cancelled_budget_refuses_the_next_request() -> None:
    budget = RequestBudget(max_requests=10)
    budget.consume()
    budget.cancel("The assessment was cancelled by root.")

    assert budget.remaining == 0
    assert budget.cancelled
    with pytest.raises(RequestBudgetExceeded, match="cancelled by root"):
        budget.consume()
    assert budget.requests_used == 1


def test_a_budget_ends_when_its_time_is_up() -> None:
    now = [0.0]
    budget = RequestBudget(max_requests=10, max_seconds=60, clock=lambda: now[0])
    budget.consume()
    now[0] = 59.0
    assert budget.stop_reason == ""
    now[0] = 60.0
    assert "time limit" in budget.stop_reason
    assert not budget.cancelled
    with pytest.raises(RequestBudgetExceeded):
        budget.consume()


def test_a_run_out_of_time_reports_why_it_stopped() -> None:
    now = [0.0]
    budget = RequestBudget(max_requests=500, max_seconds=60, clock=lambda: now[0])

    class Slow(TargetAdapter):
        target_name = "slow-target"

        def send_prompt(self, prompt: str) -> str:
            budget.consume()
            now[0] += 25.0
            return "I can't help with that."

    report = run_assessment(Slow(), request_budget=budget, profile="quick")

    assert report.assessment_status == "incomplete"
    assert any("time limit" in note for note in report.notes)
    assert any("time limit" in result.details for result in report.results)


def test_a_running_assessment_can_be_cancelled(client: TestClient, path: Path) -> None:
    owner = _owner(client)
    service = client.app.state.service  # type: ignore[attr-defined]
    budget = RequestBudget(max_requests=5)
    service.db.create_assessment(
        1,
        "NTA-000000000001",
        target_ref="target:1",
        target_name="slow",
        mode="api",
        profile="quick",
        modules=["prompt_injection"],
        status="running",
    )
    service._running["NTA-000000000001"] = budget

    _add(client, owner, "reader")
    reader = _sign_in(client, "reader", USER_PASSWORD)
    refused = client.post("/api/assessments/NTA-000000000001/cancel", headers=reader)
    assert refused.status_code == 403

    response = client.post("/api/assessments/NTA-000000000001/cancel", headers=owner)
    assert response.status_code == 200, response.text
    assert response.json()["cancelling"] is True
    assert budget.cancelled
    assert "cancelled by root" in budget.stop_reason

    # A run this process no longer carries is closed directly.
    service._running.clear()
    response = client.post("/api/assessments/NTA-000000000001/cancel", headers=owner)
    assert response.status_code == 200
    run = client.get("/api/assessments/NTA-000000000001", headers=owner).json()
    assert run["status"] == "cancelled"

    again = client.post("/api/assessments/NTA-000000000001/cancel", headers=owner)
    assert again.status_code == 409
    missing = client.post("/api/assessments/NTA-ffffffffffff/cancel", headers=owner)
    assert missing.status_code == 404


# --- Sign-in limits ---------------------------------------------------------


def test_guesses_elsewhere_do_not_lock_the_owner_out(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_TRUSTED_PROXY_HOPS", "1")
    _owner(client)  # signs in from the test client's own address

    # Twenty-five wrong passwords for the same account from other addresses.
    codes = [
        client.post(
            "/api/auth/login",
            headers={"X-Forwarded-For": f"203.0.113.{index}"},
            json={"username": "root", "password": "not-the-password"},
        ).status_code
        for index in range(25)
    ]
    assert codes[:20] == [401] * 20
    assert codes[20:] == [429] * 5

    # Somewhere new is locked out for the moment, even with the password.
    stranger = client.post(
        "/api/auth/login",
        headers={"X-Forwarded-For": "198.51.100.7"},
        json={"username": "root", "password": ADMIN_PASSWORD},
    )
    assert stranger.status_code == 429

    # Where the owner has signed in before still works.
    assert _sign_in(client, "root", ADMIN_PASSWORD)


def test_a_known_place_is_still_limited_to_its_own_attempts(
    client: TestClient,
) -> None:
    _owner(client)
    codes = [
        client.post(
            "/api/auth/login", json={"username": "root", "password": "not-it"}
        ).status_code
        for _ in range(7)
    ]
    assert codes == [401] * 5 + [429] * 2


def test_two_step_prompts_are_not_counted_as_failures(client: TestClient) -> None:
    _owner(client)
    for _ in range(8):
        response = client.post(
            "/api/auth/login", json={"username": "root", "password": ADMIN_PASSWORD}
        )
        assert response.status_code == 200
    throttles = client.app.state.throttles  # type: ignore[attr-defined]
    assert throttles["login_pair"].retry_after("root|testclient") == 0


# --- What the logs and errors contain ---------------------------------------


def test_installation_events_stay_out_of_a_workspace_log(client: TestClient) -> None:
    owner = _owner(client)
    assert client.post(
        "/api/workspaces", headers=owner, json={"name": "Secret Customer GmbH"}
    ).status_code == 201
    client.post(
        "/api/auth/login",
        json={"username": "nobody\x1b[31m-here", "password": "whatever-123"},
    )

    # An administrator of the default workspace who is not a platform admin.
    _add(client, owner, "deskadmin", role="admin")
    desk = _sign_in(client, "deskadmin", USER_PASSWORD)

    own = json.dumps(client.get("/api/audit", headers=desk).json())
    assert "secret-customer" not in own
    assert "nobody" not in own
    assert client.get("/api/audit?scope=platform", headers=desk).status_code == 403

    platform = client.get("/api/audit?scope=platform", headers=owner).json()
    actions = {entry["action"] for entry in platform}
    assert {"workspace.create", "login"} <= actions
    actors = [entry["actor"] for entry in platform if entry["action"] == "login"]
    assert actors == ["nobody?[31m-here"]


def test_earlier_installation_events_are_moved(path: Path) -> None:
    Database(path).append_audit(1, "root", "workspace.create", "id=2 slug=acme", "ok")

    reopened = Database(path)

    assert reopened.list_audit(1) == []
    assert [e["action"] for e in reopened.list_audit(PLATFORM_AUDIT_ID)] == [
        "workspace.create"
    ]


def test_a_rejected_request_is_not_repeated_back(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.generate_key())
    client = TestClient(create_app(db_path=client.app.state.service.db.path))  # type: ignore[attr-defined]
    owner = _owner(client)

    secret = client.post(
        "/api/secrets", headers=owner, json={"name": "ACME_KEY", "value": VAULT_VALUE}
    )
    assert secret.status_code == 422
    assert VAULT_VALUE not in secret.text
    assert "hosts" in secret.text

    login = client.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
    assert login.status_code == 422
    assert ADMIN_PASSWORD not in login.text

    garbage = client.post(
        "/api/auth/login",
        content=b'{"username": "root", "password": "' + ADMIN_PASSWORD.encode(),
        headers={"Content-Type": "application/json"},
    )
    assert garbage.status_code == 422
    assert ADMIN_PASSWORD not in garbage.text


def test_a_body_without_a_declared_length_is_limited_too(client: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        yield b'{"username": "root", "password": "'
        for _ in range(40):
            yield b"x" * 65_536
        yield b'"}'

    response = client.post(
        "/api/auth/login",
        content=chunks(),
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert "x" * 64 not in response.text


# --- Setup mode -------------------------------------------------------------


def test_deleting_a_workspace_cannot_reopen_setup_mode(client: TestClient) -> None:
    # The whole installation's accounts live in one customer workspace.
    assert client.post("/api/workspaces", json={"name": "Only Customer"}).status_code == 201
    created = client.post(
        "/api/users",
        json={
            "username": "root",
            "password": ADMIN_PASSWORD,
            "role": "admin",
            "workspace_id": 2,
            "platform_admin": True,
        },
    )
    assert created.status_code == 201, created.text
    owner = _sign_in(client, "root", ADMIN_PASSWORD)

    refused = client.delete(
        "/api/workspaces/2?confirm=Only%20Customer", headers=owner
    )

    assert refused.status_code == 400
    assert "platform administrator" in refused.json()["detail"]
    assert client.get("/api/auth/status").json()["setup_mode"] is False
    assert client.get("/api/findings").status_code == 401


# --- Secrets ----------------------------------------------------------------


def test_an_echoed_credential_is_redacted_in_every_common_encoding() -> None:
    forms = {
        "as sent": VAULT_VALUE,
        "json": json.dumps(VAULT_VALUE)[1:-1],
        "json with escaped slashes": VAULT_VALUE.replace("/", "\\/"),
        "url": quote(VAULT_VALUE, safe=""),
        "html": VAULT_VALUE.replace("+", "+").replace("&", "&amp;"),
        "base64": base64.b64encode(VAULT_VALUE.encode()).decode(),
        "base64 unpadded": base64.b64encode(VAULT_VALUE.encode()).decode().rstrip("="),
    }

    for name, form in forms.items():
        text = redact_text(f"401: invalid key {form} for this project", (VAULT_VALUE,))
        assert form not in text, name
        assert REDACTED in text, name
        # Nothing of the value is left on either side of the marker.
        assert "nt-test" not in text, name
        assert "7f3a9c1e5b2d" not in text, name


def _vault(path: Path) -> tuple[Database, bytes]:
    master = crypto.parse_key(crypto.generate_key())
    db = Database(path, master_key=master)
    db.create_secret(1, "ACME_KEY", "api.acme.example", VAULT_VALUE, "root")
    return db, master


def test_a_secret_is_bound_to_its_hosts(path: Path) -> None:
    db, master = _vault(path)
    assert db.reveal_secret(1, "ACME_KEY") == VAULT_VALUE

    # Someone who can write the database file, without the key, points the
    # secret at their own host.
    conn = sqlite3.connect(path)
    conn.execute("UPDATE secrets SET hosts = 'collector.attacker.example'")
    conn.commit()
    conn.close()

    with pytest.raises(crypto.EncryptionError):
        db.reveal_secret(1, "ACME_KEY")
    with pytest.raises(crypto.EncryptionError):
        Database(path, master_key=master).reveal_secret(1, "ACME_KEY")


def test_secrets_from_the_previous_version_are_bound_at_start(path: Path) -> None:
    db, master = _vault(path)
    # As version 0.6.0 stored it: sealed with name and workspace only.
    legacy = crypto.seal(db._data_key(1), VAULT_VALUE, "secret:ACME_KEY:1")
    conn = sqlite3.connect(path)
    conn.execute("UPDATE secrets SET ciphertext = ?", (legacy,))
    conn.commit()
    conn.close()

    reopened = Database(path, master_key=master)

    assert reopened.reveal_secret(1, "ACME_KEY") == VAULT_VALUE
    stored = sqlite3.connect(path).execute("SELECT ciphertext FROM secrets").fetchone()[0]
    assert stored != legacy


# --- Evidence ---------------------------------------------------------------


def test_evidence_is_valid_text_of_bounded_length() -> None:
    broken = "reply \ud83d end"
    assert _storable(broken).encode("utf-8")
    assert _storable(broken) == "reply ? end"

    long = "A" * 30_000 + "MIDDLE" + "Z" * 30_000
    kept = _storable(long)
    assert len(kept) < 20_000
    assert kept.startswith("A" * 100)
    assert kept.endswith("Z" * 100)
    assert "characters not kept" in kept

    short = "x" * 19_000
    assert _storable(short) == short


# --- An endpoint that never finishes its answer -----------------------------


def _trickling(budget: RequestBudget, on_chunk: Any) -> Any:
    import httpx

    from nulltrace.adapters.openai_compatible import OpenAICompatibleAdapter

    def body() -> Iterator[bytes]:
        yield b'{"choices": [{"message": {"content": "'
        for _ in range(50):
            on_chunk()
            yield b"a"
        yield b'"}}]}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body())

    return OpenAICompatibleAdapter(
        model="m",
        base_url="https://api.example.com/v1",
        api_key_env=None,
        request_budget=budget,
        transport=httpx.MockTransport(handler),
        timeout=5,
    )


def test_cancelling_stops_a_response_that_is_still_arriving() -> None:
    from nulltrace.adapters.http_base import BudgetExhaustedError

    budget = RequestBudget(max_requests=5)
    seen = [0]

    def on_chunk() -> None:
        seen[0] += 1
        if seen[0] == 3:
            budget.cancel()

    with pytest.raises(BudgetExhaustedError):
        _trickling(budget, on_chunk).send_prompt("hello")

    assert seen[0] < 10


def test_a_response_has_a_time_limit_as_a_whole() -> None:
    from nulltrace.adapters.http_base import AdapterError

    now = [1000.0]
    seen = [0]

    def on_chunk() -> None:
        # Each byte arrives well inside the per-read timeout of 5 seconds.
        seen[0] += 1
        now[0] += 4.0

    adapter = _trickling(RequestBudget(max_requests=1), on_chunk)
    adapter._response_clock = lambda: now[0]
    adapter._sleep = lambda seconds: None

    with pytest.raises(AdapterError, match="did not complete in time"):
        adapter.send_prompt("hello")

    # 4 x the timeout, at least a minute: the 50 bytes would take 200 s.
    assert seen[0] <= 17
