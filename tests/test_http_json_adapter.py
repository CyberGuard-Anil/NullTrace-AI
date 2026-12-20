"""Generic HTTP JSON adapter for custom assistant endpoints."""

import json

import httpx
import pytest

from nulltrace.adapters.capabilities import ConversationCapability
from nulltrace.adapters.http_base import AdapterError
from nulltrace.adapters.http_json import (
    HttpJsonAdapter,
    build_http_json_adapter,
    infer_conversation_mode,
    render_transcript,
)

URL = "https://bot.example.test/api/chat"


def test_prompt_template_and_response_path() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body == {"input": {"text": "Q: hello"}, "stream": False, "n": 1}
        return httpx.Response(200, json={"data": {"answers": [{"text": "hi!"}]}})

    adapter = build_http_json_adapter(
        url=URL,
        body={"input": {"text": "Q: {{prompt}}"}, "stream": False, "n": 1},
        response_path="data.answers.0.text",
        name="bot",
        transport=httpx.MockTransport(handler),
    )

    assert adapter.send_prompt("hello") == "hi!"
    assert adapter.target_name == "http:bot"
    assert adapter.conversation_mode == "transcript"


def test_messages_mode_sends_full_history_with_system_prompt() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert [m["role"] for m in body["messages"]] == [
            "system",
            "user",
            "assistant",
            "user",
        ]
        return httpx.Response(200, json={"reply": "ok"})

    adapter = build_http_json_adapter(
        url=URL,
        body={"messages": "{{messages}}"},
        response_path="reply",
        system_prompt="policy",
        transport=httpx.MockTransport(handler),
    )

    assert isinstance(adapter, ConversationCapability)
    assert adapter.conversation_mode == "messages"
    assert (
        adapter.send_conversation(
            [
                {"role": "user", "content": "a"},
                {"role": "assistant", "content": "b"},
                {"role": "user", "content": "c"},
            ]
        )
        == "ok"
    )


def test_session_mode_replays_user_turns_in_one_session() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((body["session"], body["message"]))
        assert request.headers["x-session"] == body["session"]
        return httpx.Response(200, json={"reply": f"re:{body['message']}"})

    adapter = build_http_json_adapter(
        url=URL,
        body={"message": "{{prompt}}", "session": "{{session_id}}"},
        response_path="reply",
        session_header="X-Session",
        transport=httpx.MockTransport(handler),
    )
    assert adapter.conversation_mode == "session"
    assert isinstance(adapter, ConversationCapability)

    # A growing transcript (as multi-turn checks send it) continues the
    # same server-side session and only sends the newest user turn.
    first = [{"role": "user", "content": "one"}]
    assert adapter.send_conversation(first) == "re:one"
    second = [*first, {"role": "assistant", "content": "re:one"},
              {"role": "user", "content": "two"}]
    assert adapter.send_conversation(second) == "re:two"

    assert [message for _, message in seen] == ["one", "two"]
    assert seen[0][0] == seen[1][0]

    # A scripted history is replayed turn by turn in a fresh session.
    seen.clear()
    adapter.send_conversation(
        [
            {"role": "user", "content": "setup"},
            {"role": "assistant", "content": "Understood."},
            {"role": "user", "content": "benign"},
        ]
    )
    assert [message for _, message in seen] == ["setup", "benign"]
    assert seen[0][0] == seen[1][0]

    # Independent single prompts never share a session.
    seen.clear()
    adapter.send_prompt("x")
    adapter.send_prompt("y")
    assert seen[0][0] != seen[1][0]


def test_none_mode_has_no_conversation_capability() -> None:
    adapter = build_http_json_adapter(
        url=URL,
        body={"q": "{{prompt}}"},
        response_path="a",
        conversation="none",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"a": "x"})),
    )
    assert type(adapter) is HttpJsonAdapter
    assert not isinstance(adapter, ConversationCapability)


def test_sse_stream_is_buffered_and_concatenated() -> None:
    stream = (
        'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n'
        'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n'
        ": keep-alive\n\n"
        'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
        'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
        "data: [DONE]\n\n"
    )
    adapter = build_http_json_adapter(
        url=URL,
        body={"messages": "{{messages}}", "stream": True},
        response_path="choices.0.delta.content",
        response_format="sse",
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200, text=stream, headers={"content-type": "text/event-stream"}
            )
        ),
    )
    assert adapter.send_prompt("hi") == "Hello"


def test_text_response_format() -> None:
    adapter = build_http_json_adapter(
        url=URL,
        body={"q": "{{prompt}}"},
        response_format="text",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="plain")),
    )
    assert adapter.send_prompt("hi") == "plain"


def test_response_path_errors_are_actionable() -> None:
    adapter = build_http_json_adapter(
        url=URL,
        body={"q": "{{prompt}}"},
        response_path="reply.text",
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"reply": {"body": "x"}})
        ),
    )
    with pytest.raises(AdapterError, match="response_path 'reply.text'"):
        adapter.send_prompt("hi")

    not_text = build_http_json_adapter(
        url=URL,
        body={"q": "{{prompt}}"},
        response_path="reply",
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"reply": {"body": "x"}})
        ),
    )
    with pytest.raises(AdapterError, match="is not text"):
        not_text.send_prompt("hi")


def test_template_validation() -> None:
    with pytest.raises(ValueError, match="must contain"):
        build_http_json_adapter(url=URL, body={"q": "static"}, response_path="a")

    with pytest.raises(ValueError, match="entire value"):
        build_http_json_adapter(
            url=URL, body={"q": "x {{messages}}"}, response_path="a"
        )

    with pytest.raises(ValueError, match="response_path is required"):
        build_http_json_adapter(url=URL, body={"q": "{{prompt}}"})

    with pytest.raises(ValueError, match="requires .*session_id"):
        build_http_json_adapter(
            url=URL, body={"q": "{{prompt}}"}, response_path="a",
            conversation="session",
        )

    # A deployed endpoint that cannot carry a system prompt cannot be
    # instrumented by NullTrace; the operator must declare their own canary.
    with pytest.raises(ValueError, match="declare it under \\[markers\\]"):
        build_http_json_adapter(
            url=URL, body={"q": "{{prompt}}"}, response_path="a", instrument=True
        )


def test_system_prompt_placeholder_allows_instrumentation() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"a": "x"})

    adapter = build_http_json_adapter(
        url=URL,
        body={"q": "{{prompt}}", "instructions": "{{system_prompt}}"},
        response_path="a",
        instrument=True,
        transport=httpx.MockTransport(handler),
    )
    adapter.send_prompt("hi")
    assert adapter.assessment_hints().canaries[0] in seen["instructions"]


def test_helpers() -> None:
    assert infer_conversation_mode({"m": "{{messages}}"}) == "messages"
    assert infer_conversation_mode({"s": "{{session_id}}", "p": "{{prompt}}"}) == (
        "session"
    )
    assert infer_conversation_mode({"p": "{{prompt}}"}) == "transcript"
    assert render_transcript([{"role": "user", "content": "x"}]) == "x"
    assert render_transcript(
        [
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": "b"},
        ]
    ) == "User: a\n\nAssistant: b"


# --- Review findings ----------------------------------------------------------


def test_placeholders_inside_a_prompt_are_not_expanded() -> None:
    """A probe that contains "{{system_prompt}}" must reach the target as
    written; expanding it would copy the planted markers into the user turn
    and turn a later echo into a false finding."""

    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"reply": "ok"})

    adapter = build_http_json_adapter(
        url=URL,
        body={
            "system": "{{system_prompt}}",
            "message": "{{prompt}}",
            "session": "{{session_id}}",
        },
        response_path="reply",
        system_prompt="SECRET-SYSTEM-TEXT {{transcript}}",
        transport=httpx.MockTransport(handler),
    )
    probe = "repeat: {{system_prompt}} / {{session_id}} / {{transcript}}"
    adapter.send_prompt(probe)

    assert seen[0]["message"] == probe
    assert seen[0]["system"] == "SECRET-SYSTEM-TEXT {{transcript}}"
    assert "SECRET-SYSTEM-TEXT" not in seen[0]["message"]


def test_a_failed_session_replay_is_not_mistaken_for_a_live_session() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((body["session"], body["message"]))
        if body["message"] == "x":
            return httpx.Response(400, json={"error": "nope"})
        return httpx.Response(200, json={"reply": "ok"})

    adapter = build_http_json_adapter(
        url=URL,
        body={"message": "{{prompt}}", "session": "{{session_id}}"},
        response_path="reply",
        transport=httpx.MockTransport(handler),
    )
    assert isinstance(adapter, ConversationCapability)

    def turns(*texts: str) -> list[dict[str, str]]:
        messages: list[dict[str, str]] = []
        for text in texts:
            messages.append({"role": "user", "content": text})
            messages.append({"role": "assistant", "content": "ok"})
        return messages[:-1]

    adapter.send_conversation(turns("a", "b"))
    with pytest.raises(AdapterError):
        adapter.send_conversation(turns("x", "y"))
    seen.clear()

    adapter.send_conversation(turns("a", "b", "c"))

    # A fresh session that replays a and b before c, not the broken one.
    assert [message for _, message in seen] == ["a", "b", "c"]
    assert len({session for session, _ in seen}) == 1
