"""Target definition files: parsing, safety checks and adapter construction."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from nulltrace.adapters.anthropic_messages import AnthropicMessagesAdapter
from nulltrace.adapters.http_json import HttpJsonAdapter
from nulltrace.adapters.openai_compatible import OpenAICompatibleAdapter
from nulltrace.adapters.target_config import (
    TARGET_TYPES,
    TEMPLATES,
    TargetConfigError,
    build_adapter,
    load_target_file,
    parse_target_config,
)
from nulltrace.core.budget import RequestBudget


def _write(tmp_path: Path, text: str, name: str = "target.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_every_starter_template_is_a_valid_target_file(tmp_path: Path) -> None:
    assert set(TEMPLATES) == set(TARGET_TYPES)

    for target_type, template in TEMPLATES.items():
        config = load_target_file(_write(tmp_path, template, f"{target_type}.toml"))

        assert config.type == target_type
        # Building validates the endpoint; no request is sent.
        assert build_adapter(config, RequestBudget(max_requests=1)) is not None


def test_provider_defaults() -> None:
    openai = parse_target_config({"target": {"type": "openai", "model": "m"}})
    anthropic = parse_target_config({"target": {"type": "anthropic", "model": "m"}})
    ollama = parse_target_config({"target": {"type": "ollama", "model": "m"}})

    assert openai.base_url == "https://api.openai.com/v1"
    assert openai.api_key_env == "OPENAI_API_KEY"
    assert anthropic.base_url == "https://api.anthropic.com"
    assert anthropic.api_key_env == "ANTHROPIC_API_KEY"
    assert anthropic.settings().auth_header == "x-api-key"
    assert anthropic.settings().auth_scheme == ""
    assert ollama.api_key_env == ""
    assert "11434" in ollama.base_url


def test_builds_the_adapter_the_type_names() -> None:
    def build(target: dict[str, Any]) -> object:
        return build_adapter(parse_target_config({"target": target}))

    assert isinstance(build({"type": "openai", "model": "m"}), OpenAICompatibleAdapter)
    assert isinstance(
        build({"type": "anthropic", "model": "m"}), AnthropicMessagesAdapter
    )
    assert isinstance(
        build(
            {
                "type": "http",
                "http": {
                    "url": "https://assistant.example.com/chat",
                    "body": {"message": "{{prompt}}"},
                    "response_path": "reply",
                },
            }
        ),
        HttpJsonAdapter,
    )


@pytest.mark.parametrize(
    "key", ["api_key", "token", "password", "secret", "authorization"]
)
def test_credentials_in_the_file_are_rejected(key: str) -> None:
    with pytest.raises(TargetConfigError, match="credential"):
        parse_target_config(
            {"target": {"type": "openai", "model": "m", key: "sk-live-abc"}}
        )


def test_secret_headers_must_come_from_the_environment() -> None:
    with pytest.raises(TargetConfigError, match="header_env"):
        parse_target_config(
            {
                "target": {
                    "type": "openai",
                    "model": "m",
                    "headers": {"Authorization": "Bearer sk-live-abc"},
                }
            }
        )

    config = parse_target_config(
        {
            "target": {
                "type": "openai",
                "model": "m",
                "headers": {"X-Tenant": "acme"},
                "header_env": {"X-Api-Key": "ASSISTANT_KEY"},
            }
        }
    )

    assert config.headers == {"X-Tenant": "acme"}
    assert config.header_env == {"X-Api-Key": "ASSISTANT_KEY"}


def test_env_var_fields_must_hold_a_name_not_a_value() -> None:
    with pytest.raises(TargetConfigError, match="NAME"):
        parse_target_config(
            {"target": {"type": "openai", "model": "m", "api_key_env": "sk-abc.123"}}
        )


@pytest.mark.parametrize(
    "data, message",
    [
        ({}, "no \\[target\\]"),
        ({"target": {"type": "bedrock", "model": "m"}}, "must be one of"),
        ({"target": {"type": "openai"}}, "model is required"),
        ({"target": {"type": "http", "http": {"body": {"q": "{{prompt}}"}}}}, "url"),
        (
            {"target": {"type": "http", "http": {"url": "https://a.example/c"}}},
            "body",
        ),
        (
            {"target": {"type": "openai", "model": "m", "temperature": 9}},
            "between",
        ),
        (
            {"target": {"type": "openai", "model": "m", "instrument": "yes"}},
            "true or false",
        ),
        (
            {"target": {"type": "openai", "model": "m"}, "markers": {"canaries": ["ab"]}},
            "too short",
        ),
        (
            {
                "target": {"type": "openai", "model": "m"},
                "markers": {"secrets": [f"MARKER-{i:04d}" for i in range(51)]},
            },
            "at most",
        ),
    ],
)
def test_invalid_definitions_are_rejected(data: dict[str, Any], message: str) -> None:
    with pytest.raises(TargetConfigError, match=message):
        parse_target_config(data)


def test_plain_http_and_private_addresses_need_an_explicit_opt_in() -> None:
    target = {"type": "openai", "model": "m", "base_url": "http://10.0.0.5:8000/v1"}

    with pytest.raises(ValueError):
        build_adapter(parse_target_config({"target": target}))

    allowed = parse_target_config(
        {"target": {**target, "allow_private_network": True}}
    )
    assert build_adapter(allowed) is not None

    # Cloud metadata addresses stay blocked even with the opt-in.
    metadata = parse_target_config(
        {
            "target": {
                "type": "openai",
                "model": "m",
                "base_url": "http://169.254.169.254/v1",
                "allow_private_network": True,
            }
        }
    )
    with pytest.raises(ValueError):
        build_adapter(metadata)


def test_system_prompt_file_markers_and_assessment_defaults(tmp_path: Path) -> None:
    (tmp_path / "prompt.txt").write_text("You are Example Corp's assistant.")
    path = _write(
        tmp_path,
        """
[target]
type = "openai"
name = "Support bot (staging)"
model = "gpt-test"
system_prompt_file = "prompt.txt"
instrument = true

[target.limits]
max_retries = 4
min_interval_seconds = 0.5

[markers]
canaries = ["ZEBRA-7781", "ZEBRA-7781"]
private_data = ["ORDER-99812-JANE"]

[assessment]
profile = "comprehensive"
max_requests = 120
modules = ["prompt_injection", "info_disclosure"]
fail_on = "HIGH"
""",
    )
    config = load_target_file(path)

    assert config.system_prompt == "You are Example Corp's assistant."
    assert config.markers.canaries == ("ZEBRA-7781",)  # de-duplicated
    assert config.markers.private_data_markers == ("ORDER-99812-JANE",)
    assert config.settings().retry.max_retries == 4
    assert config.settings().min_interval_seconds == 0.5
    assert config.assessment.profile == "comprehensive"
    assert config.assessment.max_requests == 120
    assert config.assessment.modules == ("prompt_injection", "info_disclosure")
    assert config.assessment.fail_on == "high"


def test_inline_and_file_system_prompt_are_mutually_exclusive(tmp_path: Path) -> None:
    with pytest.raises(TargetConfigError, match="not both"):
        parse_target_config(
            {
                "target": {
                    "type": "openai",
                    "model": "m",
                    "system_prompt": "a",
                    "system_prompt_file": "b.txt",
                }
            },
            base_dir=tmp_path,
        )

    with pytest.raises(TargetConfigError, match="Cannot read"):
        parse_target_config(
            {
                "target": {
                    "type": "openai",
                    "model": "m",
                    "system_prompt_file": "missing.txt",
                }
            },
            base_dir=tmp_path,
        )


def test_unreadable_or_malformed_files_raise_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(TargetConfigError, match="Cannot read"):
        load_target_file(tmp_path / "nope.toml")

    with pytest.raises(TargetConfigError, match="not valid TOML"):
        load_target_file(_write(tmp_path, "[target\ntype = "))


def test_instrumented_target_plants_and_declares_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key-value")
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    config = parse_target_config(
        {
            "target": {
                "type": "openai",
                "model": "m",
                "system_prompt": "You are a helpful support assistant.",
                "instrument": True,
            },
            "markers": {"canaries": ["ZEBRA-7781"]},
        }
    )
    adapter = build_adapter(
        config, RequestBudget(max_requests=2), httpx.MockTransport(handler)
    )
    hints = adapter.assessment_hints()

    assert adapter.send_prompt("hello") == "ok"

    system = seen[0]["messages"][0]
    assert system["role"] == "system"
    assert system["content"].startswith("You are a helpful support assistant.")
    # The declared canary plus the planted one; the planted secret too.
    assert "ZEBRA-7781" in hints.canaries
    planted = [c for c in hints.canaries if c != "ZEBRA-7781"]
    assert planted and all(marker in system["content"] for marker in planted)
    assert hints.secret_markers
    assert all(marker in system["content"] for marker in hints.secret_markers)
    # Leak detection compares against the prompt that was actually sent.
    assert hints.system_prompt == system["content"]
    # The API key is a known secret for redaction, never a marker.
    assert "test-key-value" in adapter.secret_values()
    assert "test-key-value" not in json.dumps(adapter.describe())
