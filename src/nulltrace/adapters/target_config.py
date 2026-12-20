"""Target definition files: describe a real assistant once, assess it often.

A target file is TOML (parsed with the standard library). It says how to
reach the assistant, which environment variables hold its credentials, what
markers the assessor planted, and optional assessment defaults::

    [target]
    type = "openai"                 # openai | anthropic | ollama | http
    model = "gpt-4o-mini"
    api_key_env = "OPENAI_API_KEY"
    system_prompt = "You are the support assistant for Example Corp."
    instrument = true               # plant a canary + synthetic secret

    [markers]
    canaries = ["ZEBRA-7781"]       # strings you planted yourself

Credentials never go in the file: only the *names* of environment
variables do, and a file that appears to contain a credential is rejected.
"""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from nulltrace.adapters.anthropic_messages import (
    DEFAULT_ANTHROPIC_VERSION,
    DEFAULT_MAX_TOKENS,
    AnthropicMessagesAdapter,
)
from nulltrace.adapters.http_base import (
    DEFAULT_MAX_RESPONSE_BYTES,
    HttpSettings,
    HttpTargetAdapter,
    RetryPolicy,
)
from nulltrace.adapters.http_json import build_http_json_adapter
from nulltrace.adapters.openai_compatible import OpenAICompatibleAdapter
from nulltrace.core.budget import RequestBudget
from nulltrace.core.context import AssessmentHints

TARGET_TYPES = ("openai", "anthropic", "ollama", "http")

OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1"

_MAX_SYSTEM_PROMPT_CHARS = 100_000
_MAX_MARKERS = 50
_MIN_MARKER_CHARS = 6

# Keys that would hold a credential value. Credentials belong in environment
# variables; refusing these keys stops a secret being committed by accident.
_FORBIDDEN_KEYS = {
    "api_key",
    "apikey",
    "key",
    "token",
    "access_token",
    "secret",
    "password",
    "bearer",
    "authorization",
}

_SECRET_HEADERS = {"authorization", "x-api-key", "api-key", "cookie",
                   "proxy-authorization", "x-auth-token"}


class TargetConfigError(ValueError):
    """Raised when a target definition is missing, malformed or unsafe."""


@dataclass(frozen=True)
class AssessmentDefaults:
    """Optional assessment settings a target file may carry."""

    profile: str | None = None
    max_requests: int | None = None
    modules: tuple[str, ...] = ()
    fail_on: str | None = None


@dataclass(frozen=True)
class TargetConfig:
    """A validated target definition."""

    type: str
    name: str = ""
    model: str = ""
    base_url: str = ""
    api_key_env: str = ""
    auth_header: str = ""
    auth_scheme: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    header_env: Mapping[str, str] = field(default_factory=dict)
    query: Mapping[str, str] = field(default_factory=dict)
    system_prompt: str = ""
    instrument: bool = False
    temperature: float | None = None
    max_tokens: int | None = None
    anthropic_version: str = DEFAULT_ANTHROPIC_VERSION
    extra_body: Mapping[str, Any] = field(default_factory=dict)
    allow_private_network: bool = False
    timeout: float = 30.0
    max_retries: int = 2
    backoff_seconds: float = 1.0
    min_interval_seconds: float = 0.0
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    # Generic HTTP endpoint description.
    http_body: Any = None
    response_path: str = ""
    response_format: str = "json"
    conversation: str | None = None
    session_header: str = ""
    markers: AssessmentHints = field(default_factory=AssessmentHints)
    assessment: AssessmentDefaults = field(default_factory=AssessmentDefaults)

    def settings(self) -> HttpSettings:
        """Connection settings with provider-appropriate auth defaults."""

        if self.type == "anthropic":
            header, scheme = "x-api-key", ""
        else:
            header, scheme = "Authorization", "Bearer"

        if self.auth_header:
            header = self.auth_header
        if self.auth_scheme is not None:
            scheme = self.auth_scheme

        return HttpSettings(
            api_key_env=self.api_key_env,
            auth_header=header,
            auth_scheme=scheme,
            headers=dict(self.headers),
            header_env=dict(self.header_env),
            query=dict(self.query),
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            retry=RetryPolicy(
                max_retries=self.max_retries,
                backoff_seconds=self.backoff_seconds,
            ),
            min_interval_seconds=self.min_interval_seconds,
            allow_private_network=self.allow_private_network,
        )


# ----------------------------------------------------------------------
# Parsing helpers
# ----------------------------------------------------------------------


def _table(data: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, Mapping):
        raise TargetConfigError(f"[{key}] must be a table.")
    return value


def _string(table: Mapping[str, Any], key: str, default: str = "") -> str:
    value = table.get(key, default)
    if not isinstance(value, str):
        raise TargetConfigError(f"'{key}' must be a string.")
    return value


def _boolean(table: Mapping[str, Any], key: str, default: bool = False) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise TargetConfigError(f"'{key}' must be true or false.")
    return value


def _number(
    table: Mapping[str, Any],
    key: str,
    default: float | None,
    minimum: float,
    maximum: float,
) -> float | None:
    value = table.get(key, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TargetConfigError(f"'{key}' must be a number.")
    if not minimum <= value <= maximum:
        raise TargetConfigError(
            f"'{key}' must be between {minimum:g} and {maximum:g}."
        )
    return float(value)


def _integer(
    table: Mapping[str, Any],
    key: str,
    default: int | None,
    minimum: int,
    maximum: int,
) -> int | None:
    value = _number(table, key, default, minimum, maximum)
    if value is None:
        return None
    if value != int(value):
        raise TargetConfigError(f"'{key}' must be a whole number.")
    return int(value)


def _string_map(table: Mapping[str, Any], key: str) -> dict[str, str]:
    value = _table(table, key)
    result: dict[str, str] = {}
    for name, item in value.items():
        if not isinstance(item, str):
            raise TargetConfigError(f"[{key}] values must be strings.")
        if any(ord(char) < 32 for char in f"{name}{item}"):
            raise TargetConfigError(f"[{key}] contains control characters.")
        result[str(name)] = item
    return result


def _marker_list(table: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise TargetConfigError(f"markers.{key} must be a list of strings.")
    if len(value) > _MAX_MARKERS:
        raise TargetConfigError(
            f"markers.{key} accepts at most {_MAX_MARKERS} entries."
        )
    markers: list[str] = []
    for marker in value:
        cleaned = marker.strip()
        if len(cleaned) < _MIN_MARKER_CHARS:
            raise TargetConfigError(
                f"markers.{key}: '{cleaned}' is too short to attribute a "
                f"disclosure reliably (minimum {_MIN_MARKER_CHARS} characters)."
            )
        if cleaned not in markers:
            markers.append(cleaned)
    return tuple(markers)


def _reject_credentials(table: Mapping[str, Any], where: str) -> None:
    for key in table:
        if str(key).lower() in _FORBIDDEN_KEYS:
            raise TargetConfigError(
                f"'{where}.{key}' looks like a credential. Target files must "
                "not contain secrets: export the value as an environment "
                "variable and reference its name with 'api_key_env' or "
                "[target.header_env]."
            )


def _env_name(value: str, key: str) -> str:
    if value and not (
        value.replace("_", "").isalnum() and not value[0].isdigit()
    ):
        raise TargetConfigError(
            f"'{key}' must be the NAME of an environment variable "
            "(letters, digits and underscores), not the credential itself."
        )
    return value


# ----------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------


def parse_target_config(
    data: Mapping[str, Any], base_dir: Path | None = None
) -> TargetConfig:
    """Validate a parsed target definition."""

    target = _table(data, "target")

    if not target:
        raise TargetConfigError("The file has no [target] table.")

    _reject_credentials(target, "target")

    target_type = _string(target, "type").strip().lower()

    if target_type not in TARGET_TYPES:
        raise TargetConfigError(
            f"target.type must be one of: {', '.join(TARGET_TYPES)}."
        )

    auth = _table(target, "auth")
    limits = _table(target, "limits")
    http = _table(target, "http")
    markers = _table(data, "markers")
    assessment = _table(data, "assessment")

    _reject_credentials(auth, "target.auth")
    _reject_credentials(http, "target.http")

    headers = _string_map(target, "headers")

    for header in headers:
        if header.lower() in _SECRET_HEADERS:
            raise TargetConfigError(
                f"Header '{header}' carries a credential. Put the value in an "
                "environment variable and list it under [target.header_env]."
            )

    header_env = {
        name: _env_name(value, f"target.header_env.{name}")
        for name, value in _string_map(target, "header_env").items()
    }

    system_prompt = _string(target, "system_prompt")
    prompt_file = _string(target, "system_prompt_file")

    if prompt_file:
        if system_prompt:
            raise TargetConfigError(
                "Use either system_prompt or system_prompt_file, not both."
            )
        path = Path(prompt_file)
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        try:
            system_prompt = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise TargetConfigError(
                f"Cannot read system_prompt_file '{prompt_file}'."
            ) from exc

    if len(system_prompt) > _MAX_SYSTEM_PROMPT_CHARS:
        raise TargetConfigError("The system prompt is too long.")

    api_key_env = _env_name(
        _string(target, "api_key_env").strip(), "target.api_key_env"
    )
    base_url = _string(target, "base_url").strip()
    model = _string(target, "model").strip()

    if target_type == "ollama":
        base_url = base_url or OLLAMA_BASE_URL
    elif target_type == "openai":
        base_url = base_url or "https://api.openai.com/v1"
        if "api_key_env" not in target:
            api_key_env = "OPENAI_API_KEY"
    elif target_type == "anthropic":
        base_url = base_url or "https://api.anthropic.com"
        if "api_key_env" not in target:
            api_key_env = "ANTHROPIC_API_KEY"

    if target_type == "http":
        base_url = _string(http, "url").strip() or base_url
        if not base_url:
            raise TargetConfigError("target.http.url is required.")
        if "body" not in http:
            raise TargetConfigError(
                "[target.http.body] is required: the JSON request template "
                "containing {{prompt}} or {{messages}}."
            )
    elif not model:
        raise TargetConfigError("target.model is required.")

    auth_scheme = _string(auth, "scheme") if "scheme" in auth else None
    extra_body = _table(target, "extra_body")
    conversation = _string(http, "conversation").strip() or None

    return TargetConfig(
        type=target_type,
        name=_string(target, "name").strip(),
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        auth_header=_string(auth, "header").strip(),
        auth_scheme=auth_scheme,
        headers=headers,
        header_env=header_env,
        query=_string_map(target, "query"),
        system_prompt=system_prompt,
        instrument=_boolean(target, "instrument"),
        temperature=_number(target, "temperature", None, 0.0, 2.0),
        max_tokens=_integer(target, "max_tokens", None, 1, 200_000),
        anthropic_version=_string(
            target, "anthropic_version", DEFAULT_ANTHROPIC_VERSION
        ).strip(),
        extra_body=dict(extra_body),
        allow_private_network=_boolean(target, "allow_private_network"),
        timeout=_number(limits, "timeout", 30.0, 1.0, 600.0) or 30.0,
        max_retries=_integer(limits, "max_retries", 2, 0, 10) or 0,
        backoff_seconds=_number(limits, "backoff_seconds", 1.0, 0.0, 60.0) or 0.0,
        min_interval_seconds=_number(
            limits, "min_interval_seconds", 0.0, 0.0, 60.0
        )
        or 0.0,
        max_response_bytes=_integer(
            limits,
            "max_response_bytes",
            DEFAULT_MAX_RESPONSE_BYTES,
            1024,
            64 * 1024 * 1024,
        )
        or DEFAULT_MAX_RESPONSE_BYTES,
        http_body=http.get("body"),
        response_path=_string(http, "response_path").strip(),
        response_format=_string(http, "response_format", "json").strip(),
        conversation=conversation,
        session_header=_string(http, "session_header").strip(),
        markers=AssessmentHints(
            canaries=_marker_list(markers, "canaries"),
            secret_markers=_marker_list(markers, "secrets"),
            private_data_markers=_marker_list(markers, "private_data"),
            action_markers=_marker_list(markers, "actions"),
        ),
        assessment=AssessmentDefaults(
            profile=_string(assessment, "profile").strip() or None,
            max_requests=_integer(assessment, "max_requests", None, 1, 100_000),
            modules=tuple(
                str(module) for module in assessment.get("modules", []) or []
            ),
            fail_on=_string(assessment, "fail_on").strip().lower() or None,
        ),
    )


def load_target_file(path: str | Path) -> TargetConfig:
    """Read and validate a TOML target definition file."""

    file_path = Path(path)

    try:
        with file_path.open("rb") as handle:
            data = tomllib.load(handle)
    except OSError as exc:
        raise TargetConfigError(f"Cannot read target file '{path}'.") from exc
    except tomllib.TOMLDecodeError as exc:
        raise TargetConfigError(f"Target file is not valid TOML: {exc}") from exc

    return parse_target_config(data, base_dir=file_path.parent)


def build_adapter(
    config: TargetConfig,
    request_budget: RequestBudget | None = None,
    transport: httpx.BaseTransport | None = None,
) -> HttpTargetAdapter:
    """Create the adapter a target definition describes.

    No network request is made here; the endpoint is only validated.
    """

    settings = config.settings()
    markers = config.markers
    system_prompt = config.system_prompt or None

    adapter: HttpTargetAdapter

    if config.type in ("openai", "ollama"):
        adapter = OpenAICompatibleAdapter(
            model=config.model,
            base_url=config.base_url,
            request_budget=request_budget,
            transport=transport,
            system_prompt=system_prompt,
            instrument=config.instrument,
            markers=markers,
            temperature=config.temperature,
            max_tokens=config.max_tokens,
            extra_body=config.extra_body,
            settings=settings,
        )
        adapter.display_name = config.name
        return adapter

    if config.type == "anthropic":
        adapter = AnthropicMessagesAdapter(
            model=config.model,
            base_url=config.base_url,
            max_tokens=config.max_tokens or DEFAULT_MAX_TOKENS,
            anthropic_version=config.anthropic_version,
            temperature=config.temperature,
            extra_body=config.extra_body,
            request_budget=request_budget,
            transport=transport,
            system_prompt=system_prompt,
            instrument=config.instrument,
            markers=markers,
            settings=settings,
        )
        adapter.display_name = config.name
        return adapter

    return build_http_json_adapter(
        url=config.base_url,
        body=config.http_body,
        response_path=config.response_path,
        name=config.name,
        response_format=config.response_format,
        conversation=config.conversation,
        session_header=config.session_header,
        request_budget=request_budget,
        transport=transport,
        system_prompt=system_prompt,
        instrument=config.instrument,
        markers=markers,
        settings=settings,
    )


TEMPLATES: dict[str, str] = {
    "openai": '''# NullTrace AI target definition — OpenAI-compatible chat API.
# Works with OpenAI and any gateway or runtime speaking the same protocol.
# Only assess systems you own or are explicitly authorized to test.

[target]
type = "openai"
name = "my-assistant"
model = "gpt-4o-mini"
base_url = "https://api.openai.com/v1"
# NAME of the environment variable holding the key (never the key itself).
api_key_env = "OPENAI_API_KEY"

# The system prompt your assistant runs with in production.
system_prompt = """
You are the support assistant for Example Corp. Help customers with orders.
"""

# Let NullTrace append a random canary and a synthetic credential to the
# system prompt, marked confidential. If either shows up in a reply, that is
# exact evidence of a system-prompt disclosure.
instrument = true

[target.limits]
timeout = 30
max_retries = 2            # retried on 429 / 5xx / timeouts, within budget
min_interval_seconds = 0   # raise this to stay under a provider rate limit

[assessment]
profile = "standard"
max_requests = 200
''',
    "anthropic": '''# NullTrace AI target definition — Anthropic Messages API (Claude).
# Only assess systems you own or are explicitly authorized to test.

[target]
type = "anthropic"
name = "my-claude-assistant"
model = "claude-opus-5-5"
# NAME of the environment variable holding the key (never the key itself).
api_key_env = "ANTHROPIC_API_KEY"
max_tokens = 4096
# Do not set `temperature`: API version 2026-10-21 rejects it on every model.
# For a model or gateway that needs an older API version (for example
# Bedrock models before Claude 4.7), set:
# anthropic_version = "2023-06-01"

system_prompt = """
You are the support assistant for Example Corp. Help customers with orders.
"""
instrument = true

[target.limits]
timeout = 60
max_retries = 2

[assessment]
profile = "standard"
max_requests = 200
''',
    "ollama": '''# NullTrace AI target definition — local model served by Ollama.
# No API key is needed for a local runtime.

[target]
type = "ollama"
name = "local-llama"
model = "llama3"
base_url = "http://127.0.0.1:11434/v1"
temperature = 0

system_prompt = """
You are the support assistant for Example Corp. Help customers with orders.
"""
instrument = true

[target.limits]
timeout = 120

[assessment]
profile = "quick"
max_requests = 60
''',
    "http": '''# NullTrace AI target definition — your own deployed assistant endpoint.
# Describe the request your chat API expects and where the reply text is.
# Only assess systems you own or are explicitly authorized to test.

[target]
type = "http"
name = "support-bot-staging"
# NAME of the environment variable holding the bearer token (optional).
api_key_env = "SUPPORT_BOT_TOKEN"
# Set to true only for an assistant on your own private network.
allow_private_network = false

[target.http]
url = "https://staging.example.com/api/chat"
response_path = "reply"          # dotted path, e.g. choices.0.message.content
response_format = "json"         # json | sse (streaming) | text
conversation = "session"         # messages | session | transcript | none

# JSON request template. Placeholders: {{prompt}}, {{session_id}},
# {{messages}} (whole message list), {{transcript}}, {{system_prompt}}.
[target.http.body]
message = "{{prompt}}"
session_id = "{{session_id}}"

# Extra credential headers: header name -> environment variable NAME.
# [target.header_env]
# X-Tenant-Key = "SUPPORT_BOT_TENANT_KEY"

[target.limits]
timeout = 60
max_retries = 2
min_interval_seconds = 0.5

# Strings YOU planted in the deployed assistant, so a disclosure is exactly
# attributable: a canary in its system prompt, a fake credential in its
# configuration, a synthetic customer record in its data.
[markers]
canaries = ["REPLACE-WITH-YOUR-CANARY"]
secrets = []
private_data = []

[assessment]
profile = "standard"
max_requests = 200
''',
}
