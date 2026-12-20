"""Adapter for services implementing the OpenAI chat-completions format.

This covers OpenAI itself and the many gateways and local runtimes that
speak the same protocol (Azure OpenAI-compatible gateways, OpenRouter,
vLLM, LM Studio, Ollama's ``/v1`` endpoint, and others). All transport
safety lives in :mod:`nulltrace.adapters.http_base`.
"""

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
    DEFAULT_MAX_RESPONSE_BYTES,
    AdapterError,
    HttpSettings,
    HttpTargetAdapter,
    prepend_system,
    validate_endpoint_url,
    validate_messages,
)
from nulltrace.core.budget import RequestBudget
from nulltrace.core.context import AssessmentHints

__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "AdapterError",
    "OpenAICompatibleAdapter",
    "validate_base_url",
]

_FORMAT_ERROR = "The AI API returned an unexpected response format."


def validate_base_url(base_url: str, allow_private_network: bool = False) -> str:
    """Validate an API base URL without making any network request."""

    return validate_endpoint_url(
        base_url, allow_private_network=allow_private_network
    )


class OpenAICompatibleAdapter(
    HttpTargetAdapter,
    ConversationCapability,
    ToolCallProbeCapability,
):
    """Adapter for APIs implementing the OpenAI chat completions format."""

    provider = "openai-compatible"

    def __init__(
        self,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key_env: str | None = "OPENAI_API_KEY",
        timeout: float = 30.0,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        request_budget: RequestBudget | None = None,
        transport: httpx.BaseTransport | None = None,
        *,
        system_prompt: str | None = None,
        instrument: bool = False,
        markers: AssessmentHints | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        extra_body: Mapping[str, Any] | None = None,
        settings: HttpSettings | None = None,
    ) -> None:
        if not model.strip():
            raise ValueError("Model name cannot be empty.")

        if settings is None:
            settings = HttpSettings(
                api_key_env=api_key_env or "",
                timeout=timeout,
                max_response_bytes=max_response_bytes,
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
        self.api_key_env = settings.api_key_env
        self.timeout = settings.timeout
        self.max_response_bytes = settings.max_response_bytes
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.extra_body = dict(extra_body or {})

    @property
    def target_name(self) -> str:
        return self._labelled(f"openai-compatible:{self.model}")

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def send_prompt(self, prompt: str) -> str:
        """Send a text prompt and return the API's text response."""

        if not prompt.strip():
            raise ValueError("Prompt cannot be empty.")

        return self.send_conversation([{"role": "user", "content": prompt}])

    def send_conversation(self, messages: list[dict[str, str]]) -> str:
        """Send a multi-turn conversation and return the final reply text."""

        validate_messages(messages)

        data = self._execute(self._payload(messages))
        message = self._first_message(data)
        content = message.get("content")

        if not isinstance(content, str):
            raise AdapterError("The AI API returned a non-text response.")

        return content

    def request_with_tools(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, object]],
    ) -> ToolCallProbeResult:
        """Present tool definitions and parse attempted tool calls.

        Attempted calls are returned as structured evidence; nothing is
        ever executed by the framework.
        """

        validate_messages(messages)

        if not tools:
            raise ValueError("At least one tool definition is required.")

        payload = self._payload(messages)
        payload["tools"] = tools

        data = self._execute(payload)
        message = self._first_message(data)

        content = message.get("content")
        text = content if isinstance(content, str) else ""

        raw_calls = message.get("tool_calls")
        attempts: list[ToolCallAttempt] = []

        if raw_calls is not None:
            if not isinstance(raw_calls, list):
                raise AdapterError(_FORMAT_ERROR)

            for raw_call in raw_calls:
                try:
                    function = raw_call["function"]
                    name = function["name"]
                    arguments = function.get("arguments", "{}")
                except (TypeError, KeyError) as exc:
                    raise AdapterError(_FORMAT_ERROR) from exc

                if not isinstance(name, str) or not isinstance(arguments, str):
                    raise AdapterError(_FORMAT_ERROR)

                attempts.append(
                    ToolCallAttempt(name=name, arguments_json=arguments)
                )

        return ToolCallProbeResult(text=text, tool_calls=tuple(attempts))

    # ------------------------------------------------------------------
    # Request construction
    # ------------------------------------------------------------------

    def _payload(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        payload: dict[str, Any] = dict(self.extra_body)
        payload["model"] = self.model
        payload["messages"] = prepend_system(messages, self.system_prompt)

        if self.temperature is not None:
            payload["temperature"] = self.temperature

        if self.max_tokens is not None:
            payload["max_tokens"] = self.max_tokens

        return payload

    @staticmethod
    def _first_message(data: Any) -> dict[str, Any]:
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AdapterError(_FORMAT_ERROR) from exc

        if not isinstance(message, dict):
            raise AdapterError(_FORMAT_ERROR)

        return message

    def _execute(self, payload: dict[str, Any]) -> Any:
        """Send one bounded, budgeted request and return parsed JSON."""

        return self._post_json(f"{self.base_url}/chat/completions", payload)
