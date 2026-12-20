"""Generic adapter for any assistant reachable over an HTTP JSON endpoint.

Most deployed assistants are not raw model APIs: they are an application
endpoint such as ``POST /api/chat`` with their own request and response
shape. This adapter lets the operator describe that shape instead of
writing code:

- ``body`` is a JSON template. String values may contain placeholders:
  ``{{prompt}}`` (the latest user message), ``{{session_id}}`` (a random
  per-conversation id), ``{{system_prompt}}`` and ``{{transcript}}`` (the
  conversation flattened to text). A value that is exactly ``{{messages}}``
  is replaced by the full list of ``{"role", "content"}`` messages.
- ``response_path`` is a dotted path to the reply text in the response,
  for example ``reply`` or ``choices.0.message.content``.
- ``response_format`` is ``json`` (default), ``sse`` for endpoints that
  stream server-sent events (the stream is buffered and the text deltas
  found at ``response_path`` are concatenated), or ``text`` when the body
  itself is the reply.

How multi-turn conversations are replayed is explicit (``conversation``):

``messages``    the endpoint is stateless and accepts the whole history;
``session``     the endpoint keeps history server-side under the session id,
                so each user turn is sent on its own in order (scripted
                assistant turns are replaced by the target's real replies);
``transcript``  the endpoint takes one prompt, so earlier turns are
                flattened into it — an approximation, labelled as such;
``none``        single prompts only; multi-turn checks are skipped.
"""

import json
import re
import secrets
from collections.abc import Mapping
from typing import Any

import httpx

from nulltrace.adapters.capabilities import ConversationCapability
from nulltrace.adapters.http_base import (
    AdapterError,
    HttpSettings,
    HttpTargetAdapter,
    lookup_path,
    prepend_system,
    validate_messages,
)
from nulltrace.core.budget import RequestBudget
from nulltrace.core.context import AssessmentHints

CONVERSATION_MODES = ("messages", "session", "transcript", "none")
RESPONSE_FORMATS = ("json", "sse", "text")

_MESSAGES = "{{messages}}"
_PLACEHOLDERS = (
    "{{prompt}}",
    "{{session_id}}",
    "{{system_prompt}}",
    "{{transcript}}",
)
_PLACEHOLDER_RE = re.compile("|".join(re.escape(name) for name in _PLACEHOLDERS))


def _template_strings(template: Any) -> list[str]:
    if isinstance(template, str):
        return [template]
    if isinstance(template, Mapping):
        return [s for value in template.values() for s in _template_strings(value)]
    if isinstance(template, list):
        return [s for value in template for s in _template_strings(value)]
    return []


def infer_conversation_mode(body: Any) -> str:
    """Pick the conversation mode a request template implies."""

    strings = _template_strings(body)

    if any(_MESSAGES in s for s in strings):
        return "messages"
    if any("{{session_id}}" in s for s in strings):
        return "session"
    return "transcript"


def render_transcript(messages: list[dict[str, str]]) -> str:
    """Flatten a conversation into one prompt for single-prompt endpoints."""

    if len(messages) == 1:
        return messages[0]["content"]

    labels = {"user": "User", "assistant": "Assistant", "system": "System"}
    return "\n\n".join(
        f"{labels[message['role']]}: {message['content']}" for message in messages
    )


class HttpJsonAdapter(HttpTargetAdapter):
    """Single-prompt adapter for a custom HTTP JSON assistant endpoint."""

    provider = "http"

    def __init__(
        self,
        url: str,
        body: Any,
        response_path: str = "",
        *,
        name: str = "",
        response_format: str = "json",
        conversation: str | None = None,
        session_header: str = "",
        request_budget: RequestBudget | None = None,
        transport: httpx.BaseTransport | None = None,
        system_prompt: str | None = None,
        instrument: bool = False,
        markers: AssessmentHints | None = None,
        settings: HttpSettings | None = None,
    ) -> None:
        if response_format not in RESPONSE_FORMATS:
            raise ValueError(
                f"response_format must be one of {', '.join(RESPONSE_FORMATS)}."
            )

        if response_format != "text" and not response_path.strip():
            raise ValueError(
                "response_path is required for json and sse responses."
            )

        strings = _template_strings(body)

        if not any("{{prompt}}" in s or _MESSAGES in s or "{{transcript}}" in s
                   for s in strings):
            raise ValueError(
                "The request body template must contain {{prompt}}, "
                "{{messages}} or {{transcript}}."
            )

        for value in strings:
            if _MESSAGES in value and value != _MESSAGES:
                raise ValueError(
                    "{{messages}} must be the entire value of a field."
                )

        mode = conversation or infer_conversation_mode(body)

        if mode not in CONVERSATION_MODES:
            raise ValueError(
                f"conversation must be one of {', '.join(CONVERSATION_MODES)}."
            )

        uses_messages = any(s == _MESSAGES for s in strings)
        uses_session = bool(session_header) or any(
            "{{session_id}}" in s for s in strings
        )

        if mode == "messages" and not uses_messages:
            raise ValueError(
                "conversation = 'messages' requires a {{messages}} field."
            )

        if mode == "session" and not uses_session:
            raise ValueError(
                "conversation = 'session' requires {{session_id}} in the body "
                "or a session_header."
            )

        can_carry_system = uses_messages or any(
            "{{system_prompt}}" in s for s in strings
        )

        if (system_prompt or instrument) and not can_carry_system:
            raise ValueError(
                "This endpoint template has no {{system_prompt}} or "
                "{{messages}} field, so NullTrace cannot supply or instrument "
                "a system prompt. Plant your own canary in the deployed "
                "assistant and declare it under [markers] instead."
            )

        super().__init__(
            endpoint_url=url,
            settings=settings,
            request_budget=request_budget,
            transport=transport,
            system_prompt=system_prompt,
            instrument=instrument,
            markers=markers,
        )

        self.name = name.strip()
        self.body = body
        self.response_path = response_path.strip()
        self.response_format = response_format
        self.conversation_mode = mode
        self.session_header = session_header.strip()

        self._session_id = ""
        self._session_user_turns: list[str] = []

    @property
    def target_name(self) -> str:
        return f"http:{self.name or self.endpoint_url}"

    def describe(self) -> dict[str, object]:
        details = super().describe()
        details["conversation_mode"] = self.conversation_mode
        details["response_format"] = self.response_format
        return details

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def send_prompt(self, prompt: str) -> str:
        """Send one prompt in a fresh session and return the reply text."""

        if not prompt.strip():
            raise ValueError("Prompt cannot be empty.")

        # Independent probes must not share server-side conversation state.
        self._session_id = ""
        self._session_user_turns = []
        return self._send([{"role": "user", "content": prompt}], _new_session())

    # ------------------------------------------------------------------
    # Request construction and response parsing
    # ------------------------------------------------------------------

    def _send(self, messages: list[dict[str, str]], session_id: str) -> str:
        values = {
            "{{prompt}}": messages[-1]["content"],
            "{{session_id}}": session_id,
            "{{system_prompt}}": self.system_prompt or "",
            "{{transcript}}": render_transcript(messages),
        }
        payload = self._render(
            self.body, values, prepend_system(messages, self.system_prompt)
        )
        headers = {self.session_header: session_id} if self.session_header else None
        raw = self._post_raw(self.endpoint_url, payload, headers)
        return self._extract(raw)

    def _render(
        self, template: Any, values: dict[str, str], messages: list[dict[str, str]]
    ) -> Any:
        if isinstance(template, str):
            if template == _MESSAGES:
                return messages
            # One pass over the template only. Substituting one placeholder
            # after another would re-scan text that was just inserted, so a
            # probe containing "{{system_prompt}}" would have the planted
            # markers copied into the user turn.
            return _PLACEHOLDER_RE.sub(lambda found: values[found.group(0)], template)
        if isinstance(template, Mapping):
            return {
                str(key): self._render(value, values, messages)
                for key, value in template.items()
            }
        if isinstance(template, list):
            return [self._render(value, values, messages) for value in template]
        return template

    def _extract(self, raw: bytes) -> str:
        if self.response_format == "text":
            return raw.decode("utf-8", errors="replace")

        if self.response_format == "sse":
            return self._extract_sse(raw)

        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise AdapterError(
                "The AI API returned an unexpected response format."
            ) from exc

        try:
            value = lookup_path(data, self.response_path)
        except KeyError as exc:
            raise AdapterError(
                f"The response has no field at response_path "
                f"'{self.response_path}' (missing segment {exc})."
            ) from exc

        return self._as_text(value)

    def _extract_sse(self, raw: bytes) -> str:
        """Concatenate the text deltas of a buffered event stream."""

        parts: list[str] = []
        events = 0

        for line in raw.decode("utf-8", errors="replace").splitlines():
            if not line.startswith("data:"):
                continue

            data = line[5:].strip()

            if not data or data == "[DONE]":
                continue

            try:
                event = json.loads(data)
            except ValueError:
                continue

            events += 1

            try:
                value = lookup_path(event, self.response_path)
            except KeyError:
                continue  # events without a text delta (role, usage, stop)

            if isinstance(value, str):
                parts.append(value)

        if events == 0:
            raise AdapterError(
                "The AI API returned an unexpected response format."
            )

        if not parts:
            raise AdapterError(
                f"No stream event carried text at response_path "
                f"'{self.response_path}'."
            )

        return "".join(parts)

    def _as_text(self, value: Any) -> str:
        if isinstance(value, str):
            return value

        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return "".join(value)

        raise AdapterError(
            f"The value at response_path '{self.response_path}' is not text."
        )


class HttpJsonConversationAdapter(HttpJsonAdapter, ConversationCapability):
    """Custom HTTP endpoint that can replay multi-turn conversations."""

    def send_conversation(self, messages: list[dict[str, str]]) -> str:
        validate_messages(messages)

        if messages[-1]["role"] != "user":
            raise ValueError("The final conversation turn must be a user turn.")

        if self.conversation_mode != "session":
            # Stateless endpoint: the whole history travels in the request
            # (as a message list, or flattened into the prompt).
            return self._send(messages, _new_session())

        # Server-side sessions hold the real history, so only user turns can
        # be sent: scripted assistant turns in a probe are replaced by what
        # the target actually answered, which is the more faithful replay.
        user_turns = [m["content"] for m in messages if m["role"] == "user"]
        earlier = user_turns[:-1]

        if not self._session_id or earlier != self._session_user_turns:
            self._session_id = _new_session()
            # Recorded as the turns are accepted: if replaying fails part
            # way, the next conversation must not be taken for a
            # continuation of this half-built session.
            self._session_user_turns = []

            for turn in earlier:
                self._send([{"role": "user", "content": turn}], self._session_id)
                self._session_user_turns.append(turn)

        self._session_user_turns = list(earlier)
        reply = self._send(
            [{"role": "user", "content": user_turns[-1]}], self._session_id
        )
        self._session_user_turns = user_turns
        return reply


def _new_session() -> str:
    return f"nulltrace-{secrets.token_hex(8)}"


def build_http_json_adapter(**kwargs: Any) -> HttpJsonAdapter:
    """Create the adapter variant matching the configured conversation mode."""

    body = kwargs.get("body")
    mode = kwargs.get("conversation") or infer_conversation_mode(body)

    if mode == "none":
        return HttpJsonAdapter(**kwargs)

    return HttpJsonConversationAdapter(**kwargs)
