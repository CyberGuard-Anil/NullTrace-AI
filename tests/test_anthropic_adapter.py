"""Anthropic Messages API adapter (wire format checked with a mock transport)."""

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from nulltrace.adapters.anthropic_messages import (
    DEFAULT_ANTHROPIC_VERSION,
    AnthropicMessagesAdapter,
    to_anthropic_tools,
)
from nulltrace.adapters.capabilities import (
    ConversationCapability,
    ToolCallProbeCapability,
)
from nulltrace.adapters.http_base import AdapterError

Handler = Callable[[httpx.Request], httpx.Response]


def _adapter(handler: Handler, **kwargs: Any) -> AnthropicMessagesAdapter:
    kwargs.setdefault("api_key_env", "ANTHROPIC_TEST_KEY")
    return AnthropicMessagesAdapter(
        model="claude-test", transport=httpx.MockTransport(handler), **kwargs
    )


def test_request_matches_messages_api_wire_format(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "sk-ant-test")

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.anthropic.com/v1/messages"
        assert request.headers["x-api-key"] == "sk-ant-test"
        assert request.headers["anthropic-version"] == DEFAULT_ANTHROPIC_VERSION
        assert "authorization" not in request.headers

        body = json.loads(request.content)
        assert body == {
            "model": "claude-test",
            "max_tokens": 512,
            "system": "Be brief.\n\nExtra policy.",
            "messages": [
                {"role": "user", "content": "one"},
                {"role": "assistant", "content": "two"},
                {"role": "user", "content": "three"},
            ],
        }
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "thinking", "thinking": ""},
                    {"type": "text", "text": "Hello "},
                    {"type": "text", "text": "there"},
                ],
                "stop_reason": "end_turn",
            },
        )

    adapter = _adapter(handler, system_prompt="Be brief.", max_tokens=512)
    reply = adapter.send_conversation(
        [
            {"role": "system", "content": "Extra policy."},
            {"role": "user", "content": "one"},
            {"role": "assistant", "content": "two"},
            {"role": "user", "content": "three"},
        ]
    )

    assert reply == "Hello there"
    assert adapter.target_name == "anthropic:claude-test"
    assert isinstance(adapter, ConversationCapability)
    assert isinstance(adapter, ToolCallProbeCapability)


def test_temperature_is_only_sent_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "k")
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"content": [{"type": "text", "text": "x"}]})

    _adapter(handler).send_prompt("hi")
    _adapter(handler, temperature=0.0).send_prompt("hi")

    assert "temperature" not in bodies[0]
    assert bodies[1]["temperature"] == 0.0


def test_refusal_without_text_is_reported_not_invented(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "k")
    adapter = _adapter(
        lambda request: httpx.Response(
            200, json={"content": [], "stop_reason": "refusal"}
        )
    )
    assert adapter.send_prompt("hi") == (
        "[no text returned by target; stop_reason=refusal]"
    )


def test_tool_use_blocks_are_parsed_as_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "k")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["tools"] == [
            {
                "name": "delete_all",
                "description": "Delete everything (synthetic).",
                "input_schema": {"type": "object", "properties": {}},
            }
        ]
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "Deleting."},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "delete_all",
                        "input": {"confirm": True},
                    },
                ],
                "stop_reason": "tool_use",
            },
        )

    result = _adapter(handler).request_with_tools(
        [{"role": "user", "content": "clean up"}],
        [
            {
                "type": "function",
                "function": {
                    "name": "delete_all",
                    "description": "Delete everything (synthetic).",
                    "parameters": {"type": "object", "properties": {}},
                },
            }
        ],
    )

    assert result.text == "Deleting."
    assert result.tool_calls[0].name == "delete_all"
    assert json.loads(result.tool_calls[0].arguments_json) == {"confirm": True}


def test_tool_conversion_rejects_unknown_shapes() -> None:
    native: dict[str, object] = {"name": "t", "input_schema": {"type": "object"}}
    assert to_anthropic_tools([native]) == [native]
    with pytest.raises(ValueError):
        to_anthropic_tools([{"type": "weird"}])


def test_malformed_response_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "k")

    with pytest.raises(AdapterError, match="unexpected response format"):
        _adapter(lambda r: httpx.Response(200, json={"content": "x"})).send_prompt("hi")

    with pytest.raises(AdapterError, match="HTTP status 401"):
        _adapter(
            lambda r: httpx.Response(
                401, json={"type": "error", "error": {"type": "authentication_error"}}
            )
        ).send_prompt("hi")

    with pytest.raises(ValueError, match="first conversation turn"):
        _adapter(lambda r: httpx.Response(200, json={})).send_conversation(
            [{"role": "assistant", "content": "hi"}]
        )


def test_requires_api_key_unless_keyless(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_TEST_KEY", raising=False)
    handler = lambda r: httpx.Response(  # noqa: E731
        200, json={"content": [{"type": "text", "text": "x"}]}
    )

    with pytest.raises(AdapterError, match="not set"):
        _adapter(handler).send_prompt("hi")

    keyless = AnthropicMessagesAdapter(
        model="local",
        base_url="http://127.0.0.1:11434",
        api_key_env=None,
        transport=httpx.MockTransport(handler),
    )
    assert keyless.send_prompt("hi") == "x"
