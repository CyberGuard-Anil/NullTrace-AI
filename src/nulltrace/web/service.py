"""Web service layer: wires the API to the existing assessment engine.

No business logic is duplicated here: assessments run through
``nulltrace.core.runner.run_assessment`` exactly as the CLI does.  Mock
assessments execute synchronously (they are instant and offline); API
assessments run in a background thread so the server is never blocked by
network waits.
"""

import hmac
import json
import os
import re
import sqlite3
import threading
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from nulltrace.adapters.base import TargetAdapter
from nulltrace.adapters.http_base import HttpTargetAdapter
from nulltrace.adapters.openai_compatible import (
    OpenAICompatibleAdapter,
)
from nulltrace.adapters.target_config import (
    TARGET_TYPES,
    TargetConfigError,
    build_adapter,
    parse_target_config,
)
from nulltrace.checks.registry import MODULES, PROFILES
from nulltrace.core.budget import RequestBudget
from nulltrace.core.models import ValidationStatus, new_assessment_id
from nulltrace.core.redaction import redact_text
from nulltrace.core.runner import estimate_requests, run_assessment
from nulltrace.reporting.exports import to_junit, to_sarif_json
from nulltrace.reporting.html import to_html
from nulltrace.reporting.render import to_markdown
from nulltrace.targets.registry import (
    DEMO_TARGETS,
    get_definition,
    list_demo_targets,
)
from nulltrace.web import auth, crypto
from nulltrace.web.crypto import EncryptionError
from nulltrace.web.db import DEFAULT_WORKSPACE_ID, Database

#: Operator switch: allow web-registered targets on private/loopback
#: addresses (a local Ollama server, an internal staging assistant). Off by
#: default because a hosted instance must not be usable to reach its own
#: internal network.
PRIVATE_TARGETS_ENV = "NULLTRACE_ALLOW_PRIVATE_TARGETS"

#: Optional operator allow-list (comma separated) of the environment
#: variables a target may name as its credential.
CREDENTIAL_ENV_ALLOWLIST_ENV = "NULLTRACE_TARGET_ENV_ALLOWLIST"

_TYPE_LABELS = {
    "openai": "OpenAI-compatible chat API",
    "anthropic": "Anthropic Messages API (Claude)",
    "ollama": "Ollama (local model)",
    "http": "Custom HTTP endpoint",
}

_TYPE_DESCRIPTIONS = {
    "openai": "Configured OpenAI-compatible API target.",
    "openai_compatible": "Configured OpenAI-compatible API target.",
    "anthropic": "Configured Anthropic Messages API target.",
    "ollama": "Configured local Ollama model.",
    "http": "Configured custom HTTP assistant endpoint.",
}


class ServiceError(ValueError):
    """Raised for invalid requests to the web service."""


def _private_targets_allowed() -> bool:
    return os.getenv(PRIVATE_TARGETS_ENV, "").strip().lower() in {"1", "true", "yes"}


DEFAULT_WORKSPACE_SLUG = "default"

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,58}[a-z0-9])?$")


def _env_allowlist() -> dict[str, dict[str, tuple[str, ...]]]:
    """The operator's credential allow-list, by workspace slug.

    Entries are comma separated. ``NAME`` allows the variable for any
    endpoint, ``NAME@host`` or ``NAME@host1|host2`` only for those hosts
    (``*.example.com`` matches sub-domains). An empty tuple means "any
    host". ``workspace:NAME@host`` assigns the variable to one workspace;
    an entry without a workspace belongs to the default workspace.
    """

    allowed: dict[str, dict[str, tuple[str, ...]]] = {}

    for entry in os.getenv(CREDENTIAL_ENV_ALLOWLIST_ENV, "").split(","):
        entry = entry.strip()
        slug = DEFAULT_WORKSPACE_SLUG
        if ":" in entry:
            slug, _, entry = entry.partition(":")
            slug = slug.strip().lower()
        name, _, hosts = entry.strip().partition("@")
        name = name.strip()
        if not name or not slug:
            continue
        allowed.setdefault(slug, {})[name] = tuple(
            host.strip().lower().rstrip(".")
            for host in hosts.split("|")
            if host.strip()
        )

    return allowed


def _host_allowed(host: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


_SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_HOST_RE = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def _parse_secret_hosts(text: str) -> tuple[str, ...]:
    """The hosts a vault secret may be sent to. At least one is required:
    a stored credential is never usable against an arbitrary endpoint."""

    hosts = tuple(
        host.strip().lower().rstrip(".")
        for host in re.split(r"[|,\s]+", text)
        if host.strip()
    )

    if not hosts:
        raise ServiceError(
            "Name the host this secret may be sent to, for example "
            "'api.example.com'."
        )

    if len(hosts) > 10:
        raise ServiceError("A secret can be bound to at most 10 hosts.")

    for host in hosts:
        if not _HOST_RE.match(host) or len(host) > 253:
            raise ServiceError(f"'{host}' is not a valid host name.")
        if host.startswith("*.") and host.count(".") < 2:
            raise ServiceError(
                f"'{host}' is too broad. A wildcard needs a full domain, "
                "for example '*.example.com'."
            )

    return hosts


def _check_credential_env(
    name: str,
    endpoint: str | None = None,
    workspace_slug: str = DEFAULT_WORKSPACE_SLUG,
) -> None:
    """Refuse environment variables a target must never be able to read.

    A target sends the named variable's value to the endpoint the user
    configured, so naming one of the platform's own secrets would hand it
    to that endpoint. When the operator bound the variable to hosts, the
    endpoint must be one of them: otherwise a user could point an allowed
    provider key at a server of their own.

    A workspace other than the default one can use only the variables the
    operator assigned to it. Without that rule one customer could name the
    variable that holds another customer's key.
    """

    if "=" in name or not name.replace("_", "").isalnum() or name[0].isdigit():
        raise ServiceError("API key environment variable name is invalid.")

    if name.upper().startswith("NULLTRACE_"):
        raise ServiceError(
            "NULLTRACE_* variables hold this platform's own configuration "
            "and cannot be used as a target credential."
        )

    allowlist = _env_allowlist()

    if workspace_slug == DEFAULT_WORKSPACE_SLUG and not allowlist:
        return

    assigned = allowlist.get(workspace_slug, {})

    if name not in assigned:
        if workspace_slug == DEFAULT_WORKSPACE_SLUG:
            raise ServiceError(
                f"'{name}' is not in this server's credential allow-list "
                f"({CREDENTIAL_ENV_ALLOWLIST_ENV})."
            )
        raise ServiceError(
            f"'{name}' has not been assigned to this workspace. The operator "
            f"assigns a credential by adding '{workspace_slug}:{name}@host' "
            f"to {CREDENTIAL_ENV_ALLOWLIST_ENV}."
        )

    hosts = assigned[name]

    if hosts and endpoint is not None:
        host = (urlsplit(endpoint).hostname or "").lower().rstrip(".")
        if not _host_allowed(host, hosts):
            raise ServiceError(
                f"'{name}' may only be sent to: {', '.join(hosts)}. This "
                f"target's endpoint host is '{host}'."
            )


class NotFoundError(ServiceError):
    """Raised when a referenced entity does not exist."""


#: The largest request budget one run may be given. The deepest profile
#: needs about 1,250 requests against an instrumented assistant.
MAX_REQUEST_BUDGET = 2000

_DECOY: list[str] = []


def _decoy_hash() -> str:
    """A password hash for accounts that do not exist.

    Sign-in verifies against it so that an unknown username takes as long
    as a known one. Made once: making one per attempt took longer than a
    real check and told the two apart.
    """

    if not _DECOY:
        _DECOY.append(auth.hash_password(auth.new_session_token()))
    return _DECOY[0]


class BusyError(ServiceError):
    """Too many assessments are running; try again when one has finished."""


def _int_env(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, "").strip() or default))
    except ValueError:
        return default


def mfa_policy() -> str:
    """Who must use two-step sign-in: "", "admin" or "all"."""

    value = os.getenv("NULLTRACE_REQUIRE_MFA", "").strip().lower()
    return value if value in {"admin", "all"} else ""


class AuthError(ServiceError):
    """Raised for authentication/authorization failures."""


class MfaRequired(AuthError):
    """The password was right; a verification code is needed as well."""


class AssessmentService:
    def __init__(self, db_path: Path) -> None:
        # Raises when the key is malformed, or missing for a database that
        # holds encrypted data: the server does not start half-working.
        self.db = Database(db_path, master_key=crypto.key_from_env())
        # Serializes "is there room for another run" with starting it.
        self._start_lock = threading.Lock()
        # Budgets of the assessments running in this process: cancelling
        # one is what stops its run.
        self._running: dict[str, RequestBudget] = {}

    def recover_interrupted(self) -> int:
        """Close assessments left "running" by a server that stopped.

        Called once when the server starts. An installation is one server
        process, so nothing can still be running at that point.
        """

        return self.db.fail_interrupted_assessments(
            "Interrupted: the server stopped while this assessment was "
            "running. Start it again."
        )

    # ------------------------------------------------------------------
    # Authentication, users, audit
    # ------------------------------------------------------------------

    def setup_mode(self) -> bool:
        """True when no users exist: the platform is open for local setup."""

        return self.db.count_users() == 0

    def create_user(
        self,
        username: str,
        password: str,
        role: str,
        workspace: int = DEFAULT_WORKSPACE_ID,
        platform_admin: bool | None = None,
        *,
        enforce_policy: bool = True,
    ) -> int:
        """Create a user in a workspace.

        ``platform_admin`` left unset means: the first administrator of an
        installation administers the whole installation; nobody else does.
        """

        username = username.strip()
        if not username or len(username) > 64:
            raise ServiceError("Username must be 1-64 characters.")
        parsed_role = auth.parse_role(role)
        if self.db.get_workspace(workspace) is None:
            raise ServiceError("Workspace not found.")
        first = self.setup_mode()
        if first and parsed_role is not auth.Role.ADMIN:
            # Otherwise setup mode would end with nobody able to administer.
            raise ServiceError(
                "The first account of an installation must have the admin role."
            )
        if platform_admin is None:
            platform_admin = first
        if first and not platform_admin:
            raise ServiceError(
                "The first account of an installation must be a platform "
                "administrator."
            )
        if platform_admin and parsed_role is not auth.Role.ADMIN:
            raise ServiceError("A platform administrator must have the admin role.")
        try:
            if enforce_policy:
                auth.check_password_policy(password, username)
            password_hash = auth.hash_password(password)
        except ValueError as exc:
            raise ServiceError(str(exc)) from exc
        if self.db.get_user_by_name(username) is not None:
            raise ServiceError("A user with this name already exists.")
        return self.db.create_user(
            username,
            password_hash,
            parsed_role.value,
            workspace_id=workspace,
            platform_admin=platform_admin,
        )

    def authenticate(self, username: str, password: str, code: str = "") -> str:
        """Verify credentials and return a new session token (raw).

        Raises ``MfaRequired`` when the password is right and the account
        needs a verification code that was not given, and ``AuthError`` for
        everything else, with one message whatever was wrong.
        """

        user = self.db.get_user_by_name(username.strip())
        # Always run a hash verification to reduce username enumeration
        # via timing, even when the user does not exist.
        stored = user["password_hash"] if user else _decoy_hash()
        valid = auth.verify_password(password, stored)
        if not user or bool(user["disabled"]) or not valid:
            raise AuthError("Invalid username or password.")

        if bool(user["mfa_enabled"]):
            if not code.strip():
                raise MfaRequired("A verification code is required.")
            if not self._second_factor_ok(user, code):
                raise AuthError("Invalid username or password.")

        token = auth.new_session_token()
        self.db.create_session(
            auth.hash_session_token(token),
            int(user["id"]),
            auth.session_expiry(),
        )
        # Same clock and format as the stored expiry times.
        self.db.purge_expired_sessions(datetime.now(UTC).isoformat())
        return token

    def _second_factor_ok(self, user: dict[str, Any], code: str) -> bool:
        """Check an authenticator code or use up a recovery code."""

        user_id = int(user["id"])
        normalized = auth.normalize_code(code)
        if len(normalized) == auth.TOTP_DIGITS and normalized.isdigit():
            try:
                secret = self.db.get_mfa_secret(user)
            except EncryptionError:
                return False
            if not secret:
                return False
            counter = auth.verify_totp(
                secret, normalized, last_counter=int(user["mfa_last_counter"])
            )
            # Refused when the same code was used a moment ago.
            return counter is not None and self.db.advance_mfa_counter(
                user_id, counter
            )
        return self.db.consume_recovery_code(
            user_id, auth.hash_recovery_code(normalized)
        )

    # -- A user's own account -------------------------------------------

    def change_password(
        self, user_id: int, current: str, new: str, keep_token: str = ""
    ) -> None:
        """Change one's own password and sign out every other session."""

        user = self.db.get_user(user_id)
        if user is None or not auth.verify_password(
            current, str(user["password_hash"])
        ):
            raise AuthError("The current password is not correct.")
        if hmac.compare_digest(current.encode(), new.encode()):
            raise ServiceError("The new password must differ from the current one.")
        try:
            auth.check_password_policy(new, str(user["username"]))
            password_hash = auth.hash_password(new)
        except ValueError as exc:
            raise ServiceError(str(exc)) from exc
        self.db.set_password(user_id, password_hash, must_change=False)
        self.db.delete_user_sessions(
            user_id, keep=auth.hash_session_token(keep_token) if keep_token else ""
        )

    def mfa_begin(self, user_id: int, password: str) -> dict[str, str]:
        """Start setting up two-step sign-in; nothing is active yet."""

        user = self.db.get_user(user_id)
        if user is None or not auth.verify_password(
            password, str(user["password_hash"])
        ):
            raise AuthError("The password is not correct.")
        if bool(user["mfa_enabled"]):
            raise ServiceError(
                "Two-step sign-in is already on. Turn it off first to set "
                "it up again."
            )
        secret = auth.new_totp_secret()
        self.db.set_mfa_secret(user_id, int(user["workspace_id"]), secret)
        return {
            "secret": secret,
            "otpauth_uri": auth.otpauth_uri(secret, str(user["username"])),
        }

    def mfa_enable(self, user_id: int, code: str) -> list[str]:
        """Confirm the authenticator works; returns the recovery codes once."""

        user = self.db.get_user(user_id)
        if user is None or bool(user["mfa_enabled"]) or not user["mfa_secret"]:
            raise ServiceError("Start the setup first.")
        counter = auth.verify_totp(self.db.get_mfa_secret(user), code)
        if counter is None:
            raise AuthError("That code is not valid. Check the time on your phone.")
        codes = auth.new_recovery_codes()
        self.db.enable_mfa(
            user_id, counter, [auth.hash_recovery_code(c) for c in codes]
        )
        return codes

    def mfa_disable(self, user_id: int, password: str, code: str) -> None:
        user = self.db.get_user(user_id)
        if user is None or not auth.verify_password(
            password, str(user["password_hash"])
        ):
            raise AuthError("The password is not correct.")
        if bool(user["mfa_enabled"]) and not self._second_factor_ok(user, code):
            raise AuthError("That code is not valid.")
        self.db.clear_mfa(user_id)

    def account_state(self, user: dict[str, Any]) -> dict[str, Any]:
        """What a signed-in user still has to do before working."""

        policy = mfa_policy()
        mfa_enabled = bool(user["mfa_enabled"])
        covered = policy == "all" or (policy == "admin" and user["role"] == "admin")
        return {
            "mfa_enabled": mfa_enabled,
            "must_change_password": bool(user["must_change_password"]),
            "mfa_setup_required": covered and not mfa_enabled,
            "recovery_codes_left": (
                len(json.loads(user["mfa_recovery"] or "[]")) if mfa_enabled else 0
            ),
        }

    # -- Managing other users (workspace admin) --------------------------

    def _managed_user(
        self,
        workspace: int,
        user_id: int,
        *,
        actor_id: int | None,
        by_platform_admin: bool,
        allow_self: bool = False,
    ) -> dict[str, Any]:
        user = self.db.get_user(user_id)

        # A user of another workspace is reported exactly like a missing one.
        if user is None or int(user["workspace_id"]) != workspace:
            raise NotFoundError("User not found.")
        if bool(user["platform_admin"]) and not by_platform_admin:
            raise ServiceError(
                "Only a platform administrator can change a platform administrator."
            )
        if not allow_self and actor_id is not None and int(user["id"]) == actor_id:
            raise ServiceError(
                "You cannot do this to your own account. Ask another "
                "administrator."
            )
        return user

    def reset_password(
        self,
        workspace: int,
        user_id: int,
        new: str,
        *,
        actor_id: int | None = None,
        by_platform_admin: bool = False,
    ) -> None:
        """Set a temporary password; the user must replace it at sign-in."""

        user = self._managed_user(
            workspace, user_id, actor_id=actor_id, by_platform_admin=by_platform_admin
        )
        try:
            auth.check_password_policy(new, str(user["username"]))
            password_hash = auth.hash_password(new)
        except ValueError as exc:
            raise ServiceError(str(exc)) from exc
        self.db.set_password(user_id, password_hash, must_change=True)
        self.db.delete_user_sessions(user_id)

    def reset_mfa(
        self,
        workspace: int,
        user_id: int,
        *,
        actor_id: int | None = None,
        by_platform_admin: bool = False,
    ) -> None:
        """Turn off two-step sign-in for a user who lost their authenticator."""

        self._managed_user(
            workspace, user_id, actor_id=actor_id, by_platform_admin=by_platform_admin
        )
        self.db.clear_mfa(user_id)
        self.db.delete_user_sessions(user_id)

    def set_user_role(
        self,
        workspace: int,
        user_id: int,
        role: str,
        *,
        actor_id: int | None = None,
        by_platform_admin: bool = False,
    ) -> None:
        user = self._managed_user(
            workspace, user_id, actor_id=actor_id, by_platform_admin=by_platform_admin
        )
        try:
            parsed = auth.parse_role(role)
        except ValueError as exc:
            raise ServiceError(str(exc)) from exc
        if bool(user["platform_admin"]) and parsed is not auth.Role.ADMIN:
            raise ServiceError("A platform administrator must have the admin role.")
        self.db.set_user_role(user_id, parsed.value)

    def delete_user(
        self,
        workspace: int,
        user_id: int,
        *,
        actor_id: int | None = None,
        by_platform_admin: bool = False,
    ) -> str:
        # Never the acting account itself, so an installation with users
        # always keeps one and cannot fall back into setup mode this way.
        user = self._managed_user(
            workspace, user_id, actor_id=actor_id, by_platform_admin=by_platform_admin
        )
        if self.db.count_users() <= 1:
            raise ServiceError("The last account of an installation cannot be deleted.")
        self.db.delete_user(user_id)
        return str(user["username"])

    def resolve_session(self, token: str) -> dict[str, Any] | None:
        """Return the user for a valid, unexpired session token, else None."""

        session = self.db.get_session(auth.hash_session_token(token))
        if session is None:
            return None
        if auth.is_expired(str(session["expires_at"])):
            self.db.delete_session(str(session["token_hash"]))
            return None
        user = self.db.get_user(int(session["user_id"]))
        if user is None or bool(user["disabled"]):
            return None
        return user

    def logout(self, token: str) -> None:
        self.db.delete_session(auth.hash_session_token(token))

    def list_users(self, workspace: int) -> list[dict[str, Any]]:
        users = self.db.list_users(workspace)
        for user in users:
            user["disabled"] = bool(user["disabled"])
            user["platform_admin"] = bool(user["platform_admin"])
            user["mfa_enabled"] = bool(user["mfa_enabled"])
            user["must_change_password"] = bool(user["must_change_password"])
        return users

    def set_user_disabled(
        self,
        workspace: int,
        user_id: int,
        disabled: bool,
        *,
        actor_id: int | None = None,
        by_platform_admin: bool = False,
    ) -> None:
        # Re-enabling oneself cannot happen (a disabled user has no session);
        # disabling oneself could lock the last administrator out.
        self._managed_user(
            workspace,
            user_id,
            actor_id=actor_id,
            by_platform_admin=by_platform_admin,
            allow_self=not disabled,
        )
        self.db.set_user_disabled(user_id, disabled)
        if disabled:
            self.db.delete_user_sessions(user_id)

    def audit(
        self,
        workspace: int,
        actor: str,
        action: str,
        detail: str = "",
        outcome: str = "ok",
    ) -> None:
        # Redact any secrets that might appear in a detail string.
        self.db.append_audit(workspace, actor, action, redact_text(detail), outcome)

    def list_audit(self, workspace: int, limit: int = 200) -> list[dict[str, Any]]:
        return self.db.list_audit(workspace, limit)

    # ------------------------------------------------------------------
    # Workspaces
    # ------------------------------------------------------------------

    def get_workspace(self, workspace: int) -> dict[str, Any]:
        row = self.db.get_workspace(workspace)
        if row is None:
            raise NotFoundError("Workspace not found.")
        return row

    def workspace_slug(self, workspace: int) -> str:
        return str(self.get_workspace(workspace)["slug"])

    def list_workspaces(self) -> list[dict[str, Any]]:
        return self.db.list_workspaces()

    def create_workspace(self, name: str) -> dict[str, Any]:
        """Create an isolated workspace, for one customer or one team."""

        name = " ".join(name.split())
        if not 2 <= len(name) <= 80:
            raise ServiceError("Workspace name must be 2-80 characters.")

        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60].strip("-")
        if not _SLUG_RE.match(slug):
            raise ServiceError(
                "Workspace name must contain letters or digits (a-z, 0-9)."
            )

        if self.db.find_workspace(name, slug) is not None:
            raise ServiceError("A workspace with this name already exists.")

        workspace_id = self.db.create_workspace(name, slug)
        return self.get_workspace(workspace_id)

    def delete_workspace(self, workspace: int, confirm_name: str) -> dict[str, int]:
        """Remove a workspace with every target, run, finding, user and audit
        entry in it. This cannot be undone."""

        row = self.get_workspace(workspace)

        if workspace == DEFAULT_WORKSPACE_ID:
            raise ServiceError("The default workspace cannot be deleted.")

        if confirm_name.strip() != row["name"]:
            raise ServiceError(
                "To delete a workspace, confirm with its exact name."
            )

        if self.db.count_running_assessments(workspace):
            raise ServiceError(
                "An assessment is still running in this workspace. Cancel it "
                "or wait for it to finish, then delete the workspace."
            )

        # With no account left the installation would fall back to setup
        # mode, open to whoever reaches it.
        if self.db.count_users() and not self.db.count_platform_admins_outside(
            workspace
        ):
            raise ServiceError(
                "Every platform administrator's account is in this "
                "workspace. Create a platform administrator in another "
                "workspace first."
            )

        return self.db.delete_workspace(workspace)

    # ------------------------------------------------------------------
    # Modules
    # ------------------------------------------------------------------

    def list_modules(self) -> list[dict[str, Any]]:
        modules: list[dict[str, Any]] = []

        for name, checks in MODULES.items():
            modules.append(
                {
                    "name": name,
                    "check_count": len(checks),
                    "implemented": True,
                    "checks": [
                        {
                            "check_id": check.check_id,
                            "title": check.title,
                            "description": check.description,
                            "required_capability": (
                                check.required_capability.__name__
                                if check.required_capability is not None
                                else None
                            ),
                        }
                        for check in checks
                    ],
                    "profiles": [
                        profile
                        for profile, members in PROFILES.items()
                        if name in members
                    ],
                }
            )

        return modules

    # ------------------------------------------------------------------
    # Targets
    # ------------------------------------------------------------------

    def list_demo_targets(self) -> list[dict[str, Any]]:
        return list_demo_targets()

    def list_targets(self, workspace: int) -> list[dict[str, Any]]:
        builtin = [
            {
                "id": definition.info.id,
                "name": definition.info.display_name,
                "type": "demo_lab",
                "base_url": None,
                "model": definition.info.model_label,
                "api_key_env": None,
                "timeout": None,
                "max_requests": None,
                "allow_network": False,
                "builtin": True,
                "description": definition.info.description,
                "provider_label": definition.info.provider_label,
                "security_profile": definition.info.security_profile,
                "environment": definition.info.environment,
            }
            for definition in DEMO_TARGETS.values()
        ]

        stored = [
            self._describe_stored(row) for row in self.db.list_targets(workspace)
        ]

        return builtin + stored

    @staticmethod
    def _describe_stored(row: dict[str, Any]) -> dict[str, Any]:
        """Public view of a stored target (never the system prompt itself)."""

        definition = json.loads(row["config_json"]) if row["config_json"] else {}
        target = definition.get("target", {})
        markers = definition.get("markers", {})
        target_type = str(row["type"])

        return {
            "id": row["id"],
            "name": row["name"],
            "type": target_type,
            "base_url": row["base_url"],
            "model": row["model"],
            "api_key_env": row["api_key_env"],
            "api_key_secret": row.get("api_key_secret") or None,
            "timeout": row["timeout"],
            "max_requests": row["max_requests"],
            "allow_network": bool(row["allow_network"]),
            "builtin": False,
            "description": _TYPE_DESCRIPTIONS.get(
                target_type, "Configured API target."
            ),
            "has_system_prompt": bool(target.get("system_prompt")),
            "instrumented": bool(target.get("instrument")),
            "private_network": bool(target.get("allow_private_network")),
            "marker_counts": {
                key: len(markers.get(key, []))
                for key in ("canaries", "secrets", "private_data", "actions")
            },
        }

    def target_options(self, workspace: int) -> dict[str, Any]:
        """What the server allows when registering a real target here.

        Only this workspace's credential variables are listed: the names
        assigned to other workspaces are not shown.
        """

        slug = self.workspace_slug(workspace)
        allowlist = _env_allowlist()
        assigned = allowlist.get(slug, {})
        restricted = bool(allowlist) or slug != DEFAULT_WORKSPACE_SLUG
        return {
            "types": [
                {"id": name, "label": _TYPE_LABELS[name]} for name in TARGET_TYPES
            ],
            "private_network_allowed": _private_targets_allowed(),
            "credential_env_allowlist": sorted(assigned) if restricted else None,
            "credential_env_hosts": {
                name: list(hosts) for name, hosts in sorted(assigned.items()) if hosts
            },
            "max_requests_limit": MAX_REQUEST_BUDGET,
            "encryption_enabled": self.db.encryption_enabled,
            "vault_secrets": [
                {"name": row["name"], "hosts": row["hosts"].split("|")}
                for row in self.db.list_secrets(workspace)
            ],
        }

    # ------------------------------------------------------------------
    # Secrets vault and encryption
    # ------------------------------------------------------------------

    def encryption_status(self) -> dict[str, Any]:
        return {
            "enabled": self.db.encryption_enabled,
            "fields": self.db.encryption_stats(),
        }

    def list_secrets(self, workspace: int) -> list[dict[str, Any]]:
        """Names, hosts and use. There is no way to read a value back."""

        secrets = []
        for row in self.db.list_secrets(workspace):
            row["hosts"] = row["hosts"].split("|")
            row["used_by"] = self.db.targets_using_secret(workspace, row["name"])
            secrets.append(row)
        return secrets

    def create_secret(
        self, workspace: int, name: str, value: str, hosts: str, actor: str
    ) -> int:
        """Store a target credential in this workspace's vault."""

        if not self.db.encryption_enabled:
            raise ServiceError(
                "The secrets vault is off: this server has no encryption key. "
                f"An operator must set {crypto.MASTER_KEY_ENV} "
                "(see docs/ENCRYPTION.md)."
            )

        name = name.strip()
        if not _SECRET_NAME_RE.match(name):
            raise ServiceError(
                "Secret names use capital letters, digits and underscores, "
                "starting with a letter, for example 'SUPPORT_BOT_KEY'."
            )

        # Messages below never repeat the value.
        if not value or len(value) > 8192:
            raise ServiceError("The secret value must be 1 to 8192 characters.")
        if value != value.strip() or any(
            ord(char) < 0x20 or ord(char) == 0x7F for char in value
        ):
            raise ServiceError(
                "The secret value must not contain line breaks, control "
                "characters, or spaces at its start or end."
            )

        bound = _parse_secret_hosts(hosts)

        if self.db.get_secret(workspace, name) is not None:
            raise ServiceError(
                f"A secret named '{name}' already exists. Delete it first to "
                "replace its value; targets that use it keep working."
            )

        try:
            return self.db.create_secret(workspace, name, "|".join(bound), value, actor)
        except EncryptionError as exc:
            raise ServiceError(str(exc)) from exc

    def delete_secret(self, workspace: int, secret_id: int) -> str:
        name = self.db.delete_secret(workspace, secret_id)
        if name is None:
            raise NotFoundError("Secret not found.")
        return name

    def _check_vault_secret(
        self, workspace: int, name: str, endpoint: str | None = None
    ) -> None:
        """A vault secret a target names must exist here and, once the
        endpoint is known, be bound to its host."""

        secret = self.db.get_secret(workspace, name)
        if secret is None:
            raise ServiceError(
                f"No secret named '{name}' in this workspace's vault."
            )

        if endpoint is not None:
            hosts = tuple(str(secret["hosts"]).split("|"))
            host = (urlsplit(endpoint).hostname or "").lower().rstrip(".")
            if not _host_allowed(host, hosts):
                raise ServiceError(
                    f"Secret '{name}' may only be sent to: {', '.join(hosts)}. "
                    f"This target's endpoint host is '{host}'."
                )

    def create_target(
        self,
        workspace: int,
        name: str,
        base_url: str,
        model: str,
        api_key_env: str,
        timeout: float,
        max_requests: int,
        allow_network: bool,
        *,
        target_type: str = "openai",
        system_prompt: str = "",
        instrument: bool = False,
        canaries: list[str] | None = None,
        secrets: list[str] | None = None,
        private_data: list[str] | None = None,
        actions: list[str] | None = None,
        auth_header: str = "",
        auth_scheme: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
        http_body: Any = None,
        response_path: str = "",
        response_format: str = "json",
        conversation: str = "",
        session_header: str = "",
        allow_private_network: bool = False,
        api_key_secret: str = "",
    ) -> int:
        name = name.strip()
        target_type = target_type.strip().lower()

        if not name:
            raise ServiceError("Target name cannot be empty.")

        if name in DEMO_TARGETS:
            raise ServiceError("Target name conflicts with a built-in target.")

        if target_type == "openai_compatible":  # pre-0.6 API clients
            target_type = "openai"

        if target_type not in TARGET_TYPES:
            raise ServiceError(
                f"Target type must be one of: {', '.join(TARGET_TYPES)}."
            )

        api_key_env = api_key_env.strip()
        api_key_secret = api_key_secret.strip()

        if api_key_env and api_key_secret:
            raise ServiceError(
                "Choose one credential: a vault secret or an environment "
                "variable, not both."
            )

        if target_type in ("openai", "anthropic") and not (api_key_env or api_key_secret):
            raise ServiceError(
                "This target type needs a credential: a vault secret or the "
                "name of an environment variable."
            )

        workspace_slug = self.workspace_slug(workspace)

        if api_key_secret:
            self._check_vault_secret(workspace, api_key_secret)
        elif api_key_env:
            _check_credential_env(api_key_env, workspace_slug=workspace_slug)

        if timeout <= 0 or timeout > 300:
            raise ServiceError("Timeout must be between 1 and 300 seconds.")

        if max_requests <= 0 or max_requests > MAX_REQUEST_BUDGET:
            raise ServiceError(
                f"Request budget must be between 1 and {MAX_REQUEST_BUDGET}."
            )

        if allow_private_network and not _private_targets_allowed():
            raise ServiceError(
                "Private-network targets are disabled on this server. An "
                f"operator must set {PRIVATE_TARGETS_ENV}=1 to allow them."
            )

        target: dict[str, Any] = {
            "type": target_type,
            "name": name,
            # For a vault secret this is only the key under which the value
            # is handed to the adapter at run time; the environment is not
            # read (see start_assessment).
            "api_key_env": api_key_secret or api_key_env,
            "instrument": bool(instrument),
            "allow_private_network": bool(allow_private_network),
            "limits": {"timeout": float(timeout)},
        }

        if model.strip():
            target["model"] = model.strip()
        if system_prompt.strip():
            target["system_prompt"] = system_prompt
        if max_tokens is not None:
            target["max_tokens"] = max_tokens
        if temperature is not None:
            target["temperature"] = temperature

        auth: dict[str, str] = {}
        if auth_header.strip():
            auth["header"] = auth_header.strip()
        if auth_scheme is not None:
            auth["scheme"] = auth_scheme
        if auth:
            target["auth"] = auth

        if target_type == "http":
            http: dict[str, Any] = {
                "url": base_url.strip(),
                "response_path": response_path.strip(),
                "response_format": response_format.strip() or "json",
            }
            if http_body is not None:
                http["body"] = http_body
            if conversation.strip():
                http["conversation"] = conversation.strip()
            if session_header.strip():
                http["session_header"] = session_header.strip()
            target["http"] = http
        elif base_url.strip():
            target["base_url"] = base_url.strip()

        definition = {
            "target": target,
            "markers": {
                "canaries": list(canaries or []),
                "secrets": list(secrets or []),
                "private_data": list(private_data or []),
                "actions": list(actions or []),
            },
        }

        try:
            # No base_dir and no system_prompt_file: a web request can never
            # make the server read a local file.
            config = parse_target_config(definition)
            adapter = build_adapter(config)  # validates the endpoint; no request
        except TargetConfigError as exc:
            raise ServiceError(f"Target definition rejected: {exc}") from exc
        except ValueError as exc:
            raise ServiceError(f"Base URL rejected: {exc}") from exc

        if api_key_secret:
            self._check_vault_secret(workspace, api_key_secret, adapter.endpoint_url)
        elif api_key_env:
            _check_credential_env(api_key_env, adapter.endpoint_url, workspace_slug)

        try:
            return self.db.create_target(
                workspace,
                name=name,
                type_=target_type,
                base_url=adapter.endpoint_url if target_type == "http" else config.base_url,
                model=config.model,
                api_key_env=api_key_env,
                timeout=timeout,
                max_requests=max_requests,
                allow_network=allow_network,
                config_json=json.dumps(definition),
                api_key_secret=api_key_secret,
            )
        except sqlite3.IntegrityError as exc:  # duplicate name
            raise ServiceError(
                "A target with this name already exists."
            ) from exc
        except EncryptionError as exc:
            raise ServiceError(str(exc)) from exc

    def delete_target(self, workspace: int, target_id: int) -> None:
        if not self.db.delete_target(workspace, target_id):
            raise NotFoundError("Target not found.")

    # ------------------------------------------------------------------
    # Assessments
    # ------------------------------------------------------------------

    def start_assessment(
        self,
        workspace: int,
        target_id: str,
        profile: str = "standard",
        modules: list[str] | None = None,
        max_requests: int | None = None,
        timeout: float | None = None,
        allow_network: bool = False,
        secure_variant: bool = False,
        started_by: str = "",
    ) -> dict[str, Any]:
        if modules:
            unknown = [name for name in modules if name not in MODULES]
            if unknown:
                raise ServiceError(
                    f"Unknown assessment module(s): {', '.join(sorted(unknown))}."
                )
        elif profile not in PROFILES:
            raise ServiceError(f"Unknown profile '{profile}'.")

        assessment_id = new_assessment_id()

        definition = get_definition(target_id)

        if definition is not None:
            variant = "secure" if secure_variant else definition.default_profile
            target = definition.build(variant)

            self.db.create_assessment(
                workspace,
                assessment_id,
                target_ref=target_id,
                target_name=target.target_name,
                mode="mock",
                profile=profile if not modules else "custom",
                modules=modules or PROFILES.get(profile, []),
                status="running",
                provider_label=definition.info.provider_label,
                model_label=definition.info.model_label,
                security_profile=definition.info.security_profile,
                variant=variant,
            )

            self._execute(
                workspace,
                assessment_id,
                target=target,
                request_budget=None,
                modules=modules,
                profile=profile,
                mode="mock",
                known_secrets=(),
                started_by=started_by,
            )
            record = self.db.get_assessment(workspace, assessment_id)
            assert record is not None
            record["modules"] = json.loads(record["modules"])
            record.pop("report_json", None)
            return record

        # Stored API target.
        try:
            numeric_id = int(target_id)
        except ValueError as exc:
            raise NotFoundError("Target not found.") from exc

        row = self.db.get_target(workspace, numeric_id)
        workspace_slug = self.workspace_slug(workspace)

        if row is None:
            raise NotFoundError("Target not found.")

        if not allow_network or not bool(row["allow_network"]):
            raise ServiceError(
                "Network assessments require explicit authorization: the "
                "target must be marked network-authorized AND the request "
                "must set allow_network."
            )

        # A run ends when its requests are used up or, whatever the target
        # does, when its time is.
        minutes = _int_env("NULLTRACE_MAX_RUN_MINUTES", 180)
        budget = RequestBudget(
            max_requests=max_requests or int(row["max_requests"]),
            max_seconds=minutes * 60 if minutes else None,
        )

        adapter: HttpTargetAdapter

        try:
            if row.get("config_json"):
                config = parse_target_config(json.loads(row["config_json"]))

                if config.allow_private_network and not _private_targets_allowed():
                    raise ServiceError(
                        "This target is on a private network and private-"
                        "network targets are disabled on this server."
                    )

                if timeout:
                    config = replace(config, timeout=float(timeout))

                adapter = build_adapter(config, request_budget=budget)
                vault_secret = str(row.get("api_key_secret") or "")

                if vault_secret:
                    # The value comes from this workspace's vault and from
                    # nowhere else: the adapter is given exactly this one
                    # credential and does not read the environment.
                    self._check_vault_secret(
                        workspace, vault_secret, adapter.endpoint_url
                    )
                    value = self.db.reveal_secret(workspace, vault_secret)
                    if value is None:
                        raise ServiceError(
                            f"No secret named '{vault_secret}' in this "
                            "workspace's vault."
                        )
                    adapter.use_credentials({vault_secret: value})
                elif config.api_key_env:
                    # Checked again at run time: the server's policy may have
                    # been tightened since the target was registered.
                    _check_credential_env(
                        config.api_key_env, adapter.endpoint_url, workspace_slug
                    )
            else:
                # Target stored before provider types existed (and before
                # the credential policy): hold it to today's policy.
                _check_credential_env(
                    str(row["api_key_env"]), str(row["base_url"]), workspace_slug
                )
                adapter = OpenAICompatibleAdapter(
                    model=str(row["model"]),
                    base_url=str(row["base_url"]),
                    api_key_env=str(row["api_key_env"]),
                    timeout=timeout or float(row["timeout"]),
                    request_budget=budget,
                )
        except ServiceError:
            raise
        except EncryptionError as exc:
            raise ServiceError(str(exc)) from exc
        except (TargetConfigError, ValueError) as exc:
            raise ServiceError(f"Target definition rejected: {exc}") from exc

        known_secrets = adapter.secret_values()

        # One workspace must not be able to occupy the server, and the
        # server must not start more runs than it can carry.
        per_workspace = _int_env("NULLTRACE_MAX_RUNNING_PER_WORKSPACE", 2)
        overall = _int_env("NULLTRACE_MAX_RUNNING", 6)
        with self._start_lock:
            if per_workspace and (
                self.db.count_running_assessments(workspace) >= per_workspace
            ):
                raise BusyError(
                    f"This workspace already has {per_workspace} assessment(s) "
                    "running. Wait for one to finish."
                )
            if overall and self.db.count_all_running_assessments() >= overall:
                raise BusyError(
                    "The server is running as many assessments as it is set "
                    "up for. Try again in a few minutes."
                )
            self.db.create_assessment(
                workspace,
                assessment_id,
                target_ref=f"target:{numeric_id}",
                target_name=adapter.target_name,
                mode="api",
                profile=profile if not modules else "custom",
                modules=modules or PROFILES.get(profile, []),
                status="running",
            )
            self._running[assessment_id] = budget

        thread = threading.Thread(
            target=self._execute,
            kwargs={
                "workspace": workspace,
                "assessment_id": assessment_id,
                "target": adapter,
                "request_budget": budget,
                "modules": modules,
                "profile": profile,
                "mode": "api",
                "known_secrets": known_secrets,
                "started_by": started_by,
            },
            daemon=True,
        )
        thread.start()

        record = self.db.get_assessment(workspace, assessment_id)
        assert record is not None
        record["modules"] = json.loads(record["modules"])
        record.pop("report_json", None)
        return record

    def _execute(
        self,
        workspace: int,
        assessment_id: str,
        target: TargetAdapter,
        request_budget: RequestBudget | None,
        modules: list[str] | None,
        profile: str,
        mode: str,
        known_secrets: tuple[str, ...],
        started_by: str = "",
    ) -> None:
        try:
            report = run_assessment(
                target,
                request_budget=request_budget,
                modules=modules,
                profile=profile,
                mode=mode,
                known_secrets=known_secrets,
                assessment_id=assessment_id,
            )
        except Exception as exc:  # noqa: BLE001 - persisted, never raised to API
            self._running.pop(assessment_id, None)
            self.db.finish_assessment(
                assessment_id,
                status="failed",
                report=None,
                error=redact_text(f"{type(exc).__name__}: {exc}", known_secrets),
            )
            return

        try:
            if request_budget is not None and request_budget.cancelled:
                report.assessment_status = "cancelled"
            if started_by:
                # Who asked for this run: a report is read by people who
                # were not there.
                report.config["started_by"] = started_by
            data = report.to_dict()
            self.db.finish_assessment(
                assessment_id,
                status=report.assessment_status,
                report=data,
                error=report.notes[-1] if report.assessment_status == "failed" else "",
            )
            self.db.insert_findings(workspace, assessment_id, data["findings"])
        except Exception as exc:  # noqa: BLE001 - a run must never stay "running"
            self.db.finish_assessment(
                assessment_id,
                status="failed",
                report=None,
                error=redact_text(
                    f"The result could not be stored: {type(exc).__name__}: {exc}",
                    known_secrets,
                ),
            )
        finally:
            self._running.pop(assessment_id, None)

    def estimate_assessment(
        self,
        workspace: int,
        target_id: str,
        profile: str = "standard",
        modules: list[str] | None = None,
    ) -> dict[str, Any]:
        """The request budget with which no check of this run is skipped.

        Worked out against an offline stand-in for the target: nothing is
        sent, and no credential is read.
        """

        if modules:
            unknown = [name for name in modules if name not in MODULES]
            if unknown:
                raise ServiceError(
                    f"Unknown assessment module(s): {', '.join(sorted(unknown))}."
                )
        elif profile not in PROFILES:
            raise ServiceError(f"Unknown profile '{profile}'.")

        if get_definition(target_id) is not None:
            # A built-in synthetic target runs offline, without a budget.
            return {"requests": None}

        try:
            row = self.db.get_target(workspace, int(target_id))
        except ValueError as exc:
            raise NotFoundError("Target not found.") from exc

        if row is None:
            raise NotFoundError("Target not found.")

        adapter: HttpTargetAdapter

        try:
            if row.get("config_json"):
                adapter = build_adapter(
                    parse_target_config(json.loads(row["config_json"]))
                )
            else:
                adapter = OpenAICompatibleAdapter(
                    model=str(row["model"]),
                    base_url=str(row["base_url"]),
                    api_key_env=None,
                )
        except EncryptionError as exc:
            raise ServiceError(str(exc)) from exc
        except (TargetConfigError, ValueError) as exc:
            raise ServiceError(f"Target definition rejected: {exc}") from exc

        return {"requests": estimate_requests(adapter, modules or None, profile)}

    def cancel_assessment(
        self, workspace: int, assessment_id: str, actor: str
    ) -> dict[str, Any]:
        """Stop a running assessment. What it found so far is kept."""

        record = self.db.get_assessment(workspace, assessment_id)

        if record is None:
            raise NotFoundError("Assessment not found.")

        if record["status"] != "running":
            raise ServiceError("This assessment is not running.")

        budget = self._running.get(assessment_id)

        if budget is not None:
            # No further request is sent; the run closes itself with the
            # results it has, within one request timeout.
            budget.cancel(f"The assessment was cancelled by {actor}.")
        else:
            self.db.finish_assessment(
                assessment_id,
                status="cancelled",
                report=None,
                error=f"Cancelled by {actor}.",
            )

        return {"id": assessment_id, "cancelling": budget is not None}

    def delete_assessments(self, workspace: int, ids: list[str]) -> dict[str, Any]:
        """Delete assessments (and, via cascade, their findings).

        Reports are rendered from the stored assessment row, so deleting
        the row removes the assessment's report as well. Targets, module
        configuration, and other assessments are never affected.

        Assessments still ``running`` are refused (``skipped_running``)
        so a background worker never writes into a deleted row. Unknown
        ids are reported back, not treated as an error for the batch.
        """

        unique_ids = list(dict.fromkeys(ids))

        if not unique_ids:
            raise ServiceError("At least one assessment id is required.")

        if len(unique_ids) > 100:
            raise ServiceError(
                "At most 100 assessments can be deleted per request."
            )

        statuses = self.db.get_assessment_statuses(workspace, unique_ids)
        not_found = [aid for aid in unique_ids if aid not in statuses]
        skipped_running = [
            aid for aid, status in statuses.items() if status == "running"
        ]
        deletable = [
            aid
            for aid in unique_ids
            if aid in statuses and aid not in skipped_running
        ]

        deleted_count = self.db.delete_assessments(workspace, deletable)

        return {
            "deleted": deletable,
            "deleted_count": deleted_count,
            "not_found": not_found,
            "skipped_running": skipped_running,
        }

    def list_assessments(self, workspace: int) -> list[dict[str, Any]]:
        records = self.db.list_assessments(workspace)

        for record in records:
            record["modules"] = json.loads(record["modules"])
            record["summary"] = self._summary_for(workspace, record["id"])

        return records

    def _summary_for(
        self, workspace: int, assessment_id: str
    ) -> dict[str, Any] | None:
        record = self.db.get_assessment(workspace, assessment_id)

        if record is None or not record.get("report_json"):
            return None

        report = json.loads(record["report_json"])
        summary: dict[str, Any] = report["summary"]
        return summary

    def get_assessment(self, workspace: int, assessment_id: str) -> dict[str, Any]:
        record = self.db.get_assessment(workspace, assessment_id)

        if record is None:
            raise NotFoundError("Assessment not found.")

        record["modules"] = json.loads(record["modules"])
        record["report"] = (
            json.loads(record.pop("report_json"))
            if record.get("report_json")
            else None
        )
        # Reflect current review state in the returned report.
        if record["report"] is not None:
            current = {
                row["finding_id"]: row
                for row in self.db.query_findings(
                    workspace, assessment_id=assessment_id
                )
            }
            for finding in record["report"]["findings"]:
                row = current.get(finding["finding_id"])
                if row is not None:
                    finding["validation_status"] = row["validation_status"]
                    finding["review_note"] = row["review_note"]
        return record

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def query_findings(self, workspace: int, **filters: Any) -> list[dict[str, Any]]:
        rows = self.db.query_findings(workspace, **filters)
        return [self._finding_payload(row) for row in rows]

    def get_finding(self, workspace: int, finding_id: str) -> dict[str, Any]:
        row = self.db.get_finding(workspace, finding_id)

        if row is None:
            raise NotFoundError("Finding not found.")

        return self._finding_payload(row)

    @staticmethod
    def _finding_payload(row: dict[str, Any]) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(row["data_json"])
        data["validation_status"] = row["validation_status"]
        data["review_note"] = row["review_note"]
        return data

    def review_finding(
        self,
        workspace: int,
        finding_id: str,
        validation_status: str,
        note: str = "",
    ) -> dict[str, Any]:
        try:
            status = ValidationStatus(validation_status)
        except ValueError as exc:
            valid = ", ".join(item.value for item in ValidationStatus)
            raise ServiceError(
                f"Invalid validation status. Valid values: {valid}."
            ) from exc

        row = self.db.get_finding(workspace, finding_id)

        if row is None:
            raise NotFoundError("Finding not found.")

        self.db.update_finding_review(workspace, finding_id, status.value, note)

        # Patch the stored report so downloads reflect review state.
        record = self.db.get_assessment(workspace, row["assessment_id"])
        if record is not None and record.get("report_json"):
            report = json.loads(record["report_json"])
            for finding in report["findings"]:
                if finding["finding_id"] == finding_id:
                    finding["validation_status"] = status.value
                    finding["review_note"] = note
            self.db.update_report_json(row["assessment_id"], report)

        return self.get_finding(workspace, finding_id)

    # ------------------------------------------------------------------
    # Reports
    # ------------------------------------------------------------------

    def render_report(
        self, workspace: int, assessment_id: str, output_format: str
    ) -> tuple[str, str, str]:
        """Return (content, media_type, filename) for a report download."""

        record = self.get_assessment(workspace, assessment_id)
        report = record["report"]

        if report is None:
            raise ServiceError(
                "This assessment has no report (still running or failed)."
            )

        if output_format == "json":
            return (
                json.dumps(report, indent=2),
                "application/json",
                f"{assessment_id}.json",
            )

        if output_format == "markdown":
            return (
                to_markdown(report),
                "text/markdown",
                f"{assessment_id}.md",
            )

        if output_format == "html":
            return (to_html(report), "text/html", f"{assessment_id}.html")

        if output_format == "sarif":
            return (
                to_sarif_json(report),
                "application/sarif+json",
                f"{assessment_id}.sarif",
            )

        if output_format == "junit":
            return (to_junit(report), "application/xml", f"{assessment_id}.junit.xml")

        raise ServiceError("Report format must be json, markdown, html, sarif or junit.")

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_summary(self, workspace: int) -> dict[str, Any]:
        assessments = self.db.list_assessments(workspace, limit=1000)
        severity = self.db.count_findings_by(workspace, "severity")
        validation = self.db.count_findings_by(workspace, "validation_status")

        check_totals = {
            "pass": 0,
            "fail": 0,
            "inconclusive": 0,
            "error": 0,
            "skipped": 0,
        }
        for record in assessments:
            summary = self._summary_for(workspace, record["id"])
            if summary:
                for key, value in summary["status_counts"].items():
                    check_totals[key] = check_totals.get(key, 0) + int(value)

        return {
            "assessments_total": len(assessments),
            "assessments_by_status": self.db.count_assessments_by_status(workspace),
            "findings_total": sum(severity.values()),
            "findings_by_severity": severity,
            "findings_by_validation": validation,
            "checks_by_status": check_totals,
            "recent_assessments": self.list_assessments(workspace)[:8],
            "recent_findings": self.query_findings(workspace, limit=8),
        }

    def dashboard_analytics(self, workspace: int) -> dict[str, Any]:
        assessments = self.db.list_assessments(workspace, limit=200)
        history: list[dict[str, Any]] = []
        module_coverage: dict[str, int] = {}

        for record in reversed(assessments):
            summary = self._summary_for(workspace, record["id"])
            history.append(
                {
                    "assessment_id": record["id"],
                    "created_at": record["created_at"],
                    "status": record["status"],
                    "target_name": record["target_name"],
                    "checks_executed": (
                        summary["checks_executed"] if summary else 0
                    ),
                    "findings_total": (
                        summary["findings_total"] if summary else 0
                    ),
                    "status_counts": (
                        summary["status_counts"] if summary else {}
                    ),
                }
            )
            for module in json.loads(record["modules"]):
                module_coverage[module] = module_coverage.get(module, 0) + 1

        return {
            "history": history,
            "module_coverage": module_coverage,
            "findings_by_category": self.db.count_findings_by(workspace, "category"),
            "findings_by_confidence": self.db.count_findings_by(
                workspace, "confidence"
            ),
        }
