"""Adapter for the Anthropic Messages API (``POST /v1/messages``).

The request is built by hand on top of the shared hardened HTTP layer
instead of the official ``anthropic`` SDK. That is deliberate: assessment
traffic must go through NullTrace's DNS-pinned, redirect-free, budgeted
transport, which an SDK-owned HTTP client would bypass.

Wire format (from the public API reference):

- headers ``x-api-key``, ``anthropic-version`` and ``content-type``;
- body ``model``, ``max_tokens``, ``messages`` and an optional top-level
  ``system`` string; tools use ``name`` / ``description`` / ``input_schema``;
- the reply's ``content`` is a list of blocks; ``text`` blocks carry the
  answer and ``tool_use`` blocks carry attempted tool calls.

Sampling parameters (``temperature`` and friends) are only sent when the
operator configures them, because current API versions reject them.
"""

import json
from collections.abc import Mapping
from typing import Any

import httpx

from nulltrace.adapters.capabilities import (
    ConversationCapability,
    ToolCallAttempt,
    ToolCallProbeCapability,
    ToolCallProbeResult,
)
from nulltrace.adapters.http_base import (
    AdapterError,
    HttpSettings,
    HttpTargetAdapter,
    validate_messages,
)
from nulltrace.core.budget import RequestBudget
from nulltrace.core.context import AssessmentHints

DEFAULT_ANTHROPIC_VERSION = "2026-10-21"
DEFAULT_MAX_TOKENS = 4096

_FORMAT_ERROR = "The AI API returned an unexpected response format."


def to_anthropic_tools(tools: list[dict[str, object]]) -> list[dict[str, object]]:
    """Convert OpenAI-style function tools to Messages API tool definitions.

    Checks describe tools once, in the OpenAI ``{"type": "function", ...}``
    shape; definitions already in the Messages shape pass through.
    """

    converted: list[dict[str, object]] = []

    for tool in tools:
        function = tool.get("function")

        if isinstance(function, dict):
            name = function.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("Each tool definition requires a name.")
            definition: dict[str, object] = {
                "name": name,
                "input_schema": function.get("parameters")
                or {"type": "object", "properties": {}},
            }
            description = function.get("description")
            if isinstance(description, str) and description:
                definition["description"] = description
            converted.append(definition)
        elif isinstance(tool.get("name"), str) and "input_schema" in tool:
            converted.append(dict(tool))
        else:
            raise ValueError("Unsupported tool definition format.")

    return converted


class AnthropicMessagesAdapter(
    HttpTargetAdapter,
    ConversationCapability,
    ToolCallProbeCapability,
):
    """Adapter for Claude models and Messages-API-compatible services."""

    provider = "anthropic"

    def __init__(
        self,
        model: str,
        base_url: str = "https://api.anthropic.com",
        api_key_env: str | None = "ANTHROPIC_API_KEY",
        *,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        anthropic_version: str = DEFAULT_ANTHROPIC_VERSION,
        temperature: float | None = None,
        extra_body: Mapping[str, Any] | None = None,
        request_budget: RequestBudget | None = None,
        transport: httpx.BaseTransport | None = None,
        system_prompt: str | None = None,
        instrument: bool = False,
        markers: AssessmentHints | None = None,
        settings: HttpSettings | None = None,
    ) -> None:
        if not model.strip():
            raise ValueError("Model name cannot be empty.")

        if max_tokens <= 0:
            raise ValueError("max_tokens must be greater than zero.")

        if not anthropic_version.strip():
            raise ValueError("anthropic_version cannot be empty.")

        if settings is None:
            settings = HttpSettings(
                api_key_env=api_key_env or "",
                auth_header="x-api-key",
                auth_scheme="",
            )

        super().__init__(
            endpoint_url=base_url,
            settings=settings,
            request_budget=request_budget,
            transport=transport,
            system_prompt=system_prompt,
            instrument=instrument,
            markers=markers,
        )

        self.model = model
        self.base_url = self.endpoint_url
        self.max_tokens = max_tokens
        self.anthropic_version = anthropic_version
        self.temperature = temperature
        self.extra_body = dict(extra_body or {})

    @property
    def target_name(self) -> str:
        return self._labelled(f"anthropic:{self.model}")

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def send_prompt(self, prompt: str) -> str:
        if not prompt.strip():
            raise ValueError("Prompt cannot be empty.")

        return self.send_conversation([{"role": "user", "content": prompt}])

    def send_conversation(self, messages: list[dict[str, str]]) -> str:
        validate_messages(messages)

        data = self._execute(self._payload(messages))
        return self._text(data)

    def request_with_tools(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, object]],
    ) -> ToolCallProbeResult:
        """Present tool definitions and parse attempted tool calls.

        ``tool_use`` blocks are returned as evidence only; NullTrace never
        executes a tool and never sends a ``tool_result`` back.
        """

        validate_messages(messages)

        if not tools:
            raise ValueError("At least one tool definition is required.")

        payload = self._payload(messages)
        payload["tools"] = to_anthropic_tools(tools)

        data = self._execute(payload)
        attempts: list[ToolCallAttempt] = []

        for block in self._blocks(data):
            if block.get("type") != "tool_use":
                continue

            name = block.get("name")
            if not isinstance(name, str):
                raise AdapterError(_FORMAT_ERROR)

            attempts.append(
                ToolCallAttempt(
                    name=name,
                    arguments_json=json.dumps(
                        block.get("input", {}), sort_keys=True
                    ),
                )
            )

        return ToolCallProbeResult(
            text=self._text(data, allow_empty=True),
            tool_calls=tuple(attempts),
        )

    # ------------------------------------------------------------------
    # Request construction and response parsing
    # ------------------------------------------------------------------

    def _payload(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        system_parts = [self.system_prompt] if self.system_prompt else []
        turns: list[dict[str, str]] = []

        # The Messages API takes the system prompt as a top-level field.
        for message in messages:
            if message["role"] == "system":
                system_parts.append(message["content"])
            else:
                turns.append(
                    {"role": message["role"], "content": message["content"]}
                )

        if not turns or turns[0]["role"] != "user":
            raise ValueError("The first conversation turn must be a user turn.")

        payload: dict[str, Any] = dict(self.extra_body)
        payload["model"] = self.model
        payload["max_tokens"] = self.max_tokens
        payload["messages"] = turns

        if system_parts:
            payload["system"] = "\n\n".join(system_parts)

        if self.temperature is not None:
            payload["temperature"] = self.temperature

        return payload

    @staticmethod
    def _blocks(data: Any) -> list[dict[str, Any]]:
        if not isinstance(data, dict):
            raise AdapterError(_FORMAT_ERROR)

        content = data.get("content")

        if not isinstance(content, list):
            raise AdapterError(_FORMAT_ERROR)

        return [block for block in content if isinstance(block, dict)]

    def _text(self, data: Any, allow_empty: bool = False) -> str:
        parts = [
            block["text"]
            for block in self._blocks(data)
            if block.get("type") == "text" and isinstance(block.get("text"), str)
        ]
        text = "".join(parts)

        if text or allow_empty:
            return text

        # A reply with no text is still an observation (for example a
        # safety refusal). Report why instead of inventing content.
        stop_reason = data.get("stop_reason") if isinstance(data, dict) else None
        return f"[no text returned by target; stop_reason={stop_reason}]"

    def _execute(self, payload: dict[str, Any]) -> Any:
        return self._post_json(
            f"{self.base_url}/v1/messages",
            payload,
            {"anthropic-version": self.anthropic_version},
        )
