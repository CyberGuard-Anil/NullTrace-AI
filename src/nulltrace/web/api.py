"""FastAPI backend for the NullTrace AI web platform.

Security posture:

- Multi-user authentication with role-based access control. Until the
  first user is created the platform runs in **setup mode** (open, for
  local bootstrap); once any user exists, every /api route except the
  meta/health/auth-login routes requires a valid session.
- Roles (viewer < analyst < researcher < admin) gate endpoints by least
  privilege. Security-relevant actions are written to an audit log.
- Every user belongs to one **workspace** and every request is answered
  from that workspace only: its targets, assessments, findings, reports,
  users and audit log. Something that belongs to another workspace is
  answered exactly like something that does not exist (404). Only a
  platform administrator can create workspaces or work inside another one
  (``X-Workspace-Id`` header).
- API keys for assessment targets are never accepted, stored, or
  returned — only environment-variable *names* are handled.
- Session tokens are stored only as hashes; CORS is restricted to
  localhost dev origins. Still intended for local/trusted deployment —
  see docs/SECURITY_REVIEW.md for the pending external review.
"""

import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from nulltrace import __version__
from nulltrace.intel import cve_catalogue
from nulltrace.web.auth import Role, role_at_least
from nulltrace.web.db import DEFAULT_WORKSPACE_ID
from nulltrace.web.service import (
    AssessmentService,
    AuthError,
    NotFoundError,
    ServiceError,
)

DEFAULT_DB_PATH = Path("data/nulltrace.db")

_DEV_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


@dataclass(frozen=True)
class Principal:
    name: str
    role: Role
    authenticated: bool
    #: The workspace this request reads and writes.
    workspace_id: int = DEFAULT_WORKSPACE_ID
    #: May create workspaces and work inside any of them.
    platform_admin: bool = False


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    role: str = Field(default="viewer", max_length=32)
    # Platform administrators only: create the user in another workspace,
    # or make the user a platform administrator.
    workspace_id: int | None = Field(default=None, ge=1)
    platform_admin: bool = False


class WorkspaceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)


class SecretCreate(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    hosts: str = Field(min_length=1, max_length=600)
    # Deliberately unconstrained here: a validation error would echo the
    # submitted value back in the response. The service checks it and its
    # messages never repeat it.
    value: str


Marker = Annotated[str, Field(min_length=6, max_length=200)]
MarkerList = Annotated[list[Marker], Field(max_length=50)]


class TargetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    # openai | anthropic | ollama | http ("openai" when omitted, as before).
    type: str = Field(default="openai", max_length=32)
    base_url: str = Field(default="", max_length=500)
    model: str = Field(default="", max_length=200)
    # The NAME of an environment variable on the server; never a key.
    api_key_env: str | None = Field(default=None, max_length=120)
    api_key_secret: str = Field(default="", max_length=64)
    timeout: float = Field(default=30.0, gt=0, le=300)
    max_requests: int = Field(default=10, ge=1, le=500)
    allow_network: bool = False
    # The assistant's system prompt, when NullTrace supplies it.
    system_prompt: str = Field(default="", max_length=100_000)
    # Plant a random canary and synthetic credential in that prompt.
    instrument: bool = False
    # Strings the assessor planted in the deployed assistant.
    canaries: MarkerList = Field(default_factory=list)
    secrets: MarkerList = Field(default_factory=list)
    private_data: MarkerList = Field(default_factory=list)
    actions: MarkerList = Field(default_factory=list)
    auth_header: str = Field(default="", max_length=80)
    auth_scheme: str | None = Field(default=None, max_length=40)
    max_tokens: int | None = Field(default=None, ge=1, le=200_000)
    temperature: float | None = Field(default=None, ge=0, le=2)
    # Custom HTTP endpoint description (type = "http").
    http_body: dict[str, Any] | None = None
    response_path: str = Field(default="", max_length=200)
    response_format: str = Field(default="json", max_length=16)
    conversation: str = Field(default="", max_length=16)
    session_header: str = Field(default="", max_length=80)
    # Honoured only when the operator enabled private-network targets.
    allow_private_network: bool = False


class AssessmentCreate(BaseModel):
    target_id: str = Field(min_length=1, max_length=80)
    profile: str = Field(default="standard", max_length=40)
    modules: list[str] | None = None
    max_requests: int | None = Field(default=None, ge=1, le=500)
    timeout: float | None = Field(default=None, gt=0, le=300)
    allow_network: bool = False
    secure_variant: bool = False


class AssessmentDeleteBatch(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)


class FindingReview(BaseModel):
    validation_status: str = Field(min_length=1, max_length=40)
    note: str = Field(default="", max_length=2000)


_logger = logging.getLogger("nulltrace.web")


def _maybe_bootstrap_admin(service: AssessmentService) -> None:
    """Optionally create the first admin from environment secrets.

    Opt-in and non-destructive. Runs only when BOTH
    ``NULLTRACE_BOOTSTRAP_ADMIN_USERNAME`` and
    ``NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD`` are set AND no users exist yet.
    This closes the open "setup mode" window at startup on platforms where
    an interactive shell (for ``nulltrace user-add``) is unavailable. It
    never overwrites an existing user, never exposes an endpoint, and —
    when the variables are unset — leaves behavior exactly as before. The
    password is read from a backend environment variable only and is never
    logged.
    """

    username = os.getenv("NULLTRACE_BOOTSTRAP_ADMIN_USERNAME", "").strip()
    password = os.getenv("NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD", "")
    if not username or not password:
        return
    if not service.setup_mode():
        # Users already exist; never overwrite or reset them.
        return
    try:
        service.create_user(username, password, "admin", platform_admin=True)
    except ServiceError as exc:
        _logger.error("First-admin bootstrap skipped: %s", exc)
        return
    _logger.info(
        "Bootstrapped first admin '%s' from environment; setup mode closed.",
        username,
    )


def create_app(db_path: Path | None = None) -> FastAPI:
    service = AssessmentService(
        db_path or Path(os.getenv("NULLTRACE_DB_PATH", str(DEFAULT_DB_PATH)))
    )
    _maybe_bootstrap_admin(service)

    app = FastAPI(
        title="NullTrace AI",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_DEV_ORIGINS,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=[
            "Content-Type",
            "X-API-Token",
            "X-Session-Token",
            "X-Workspace-Id",
        ],
    )

    def selected_workspace(request: Request, own: int, platform_admin: bool) -> int:
        """The workspace a request works in.

        Everyone works in their own workspace. A platform administrator may
        name another one in ``X-Workspace-Id``, which is how an operator
        sets up and runs an engagement for a customer.
        """

        raw = request.headers.get("X-Workspace-Id")
        if raw is None or raw.strip() == "":
            return own
        try:
            wanted = int(raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="X-Workspace-Id must be a number."
            ) from exc
        if wanted == own:
            return own
        if not platform_admin:
            raise HTTPException(
                status_code=403,
                detail="Only a platform administrator can work in another workspace.",
            )
        if service.db.get_workspace(wanted) is None:
            raise HTTPException(status_code=404, detail="Workspace not found.")
        return wanted

    def get_principal(request: Request) -> Principal:
        """Resolve the caller to a Principal, or raise 401.

        A valid session header always wins. Otherwise, in setup mode (no
        users yet) the caller is treated as a local admin so the platform
        can be bootstrapped; an optional ``NULLTRACE_API_TOKEN`` adds a
        shared-secret guard to that open window. Once any user exists,
        setup mode ends and a session is mandatory.
        """

        token = request.headers.get("X-Session-Token")
        if token:
            user = service.resolve_session(token)
            if user is not None:
                platform_admin = bool(user["platform_admin"])
                return Principal(
                    name=str(user["username"]),
                    role=Role(user["role"]),
                    authenticated=True,
                    workspace_id=selected_workspace(
                        request, int(user["workspace_id"]), platform_admin
                    ),
                    platform_admin=platform_admin,
                )

        if service.setup_mode():
            expected = os.getenv("NULLTRACE_API_TOKEN")
            if expected and request.headers.get("X-API-Token") != expected:
                raise HTTPException(status_code=401, detail="Invalid API token.")
            return Principal(
                name="setup",
                role=Role.ADMIN,
                authenticated=False,
                workspace_id=selected_workspace(request, DEFAULT_WORKSPACE_ID, True),
                platform_admin=True,
            )

        raise HTTPException(status_code=401, detail="Authentication required.")

    def require_role(minimum: Role) -> Callable[[Request], Principal]:
        def dependency(request: Request) -> Principal:
            principal = get_principal(request)
            if not role_at_least(principal.role, minimum):
                raise HTTPException(
                    status_code=403,
                    detail=f"This action requires at least the "
                    f"'{minimum.value}' role.",
                )
            return principal

        return dependency

    def require_platform_admin(request: Request) -> Principal:
        principal = get_principal(request)
        if not principal.platform_admin:
            raise HTTPException(
                status_code=403,
                detail="This action requires a platform administrator.",
            )
        return principal

    guarded = Depends(require_role(Role.VIEWER))
    PPlatform = Annotated[Principal, Depends(require_platform_admin)]
    PView = Annotated[Principal, Depends(require_role(Role.VIEWER))]
    PAnalyst = Annotated[Principal, Depends(require_role(Role.ANALYST))]
    PResearcher = Annotated[Principal, Depends(require_role(Role.RESEARCHER))]
    PAdmin = Annotated[Principal, Depends(require_role(Role.ADMIN))]

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def workspace_view(workspace_id: int) -> dict[str, Any]:
        row = service.db.get_workspace(workspace_id)
        if row is None:  # deleted while a session was still open
            raise HTTPException(status_code=401, detail="Authentication required.")
        return {"id": row["id"], "name": row["name"], "slug": row["slug"]}

    # ------------------------------------------------------------------
    # Meta
    # ------------------------------------------------------------------

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/version")
    def version() -> dict[str, str]:
        return {"project": "NullTrace AI", "version": __version__}

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    @app.get("/api/auth/status")
    def auth_status(request: Request) -> dict[str, Any]:
        token = request.headers.get("X-Session-Token")
        user = service.resolve_session(token) if token else None
        return {
            "setup_mode": service.setup_mode(),
            "authenticated": user is not None,
            "user": (
                {
                    "username": user["username"],
                    "role": user["role"],
                    "platform_admin": bool(user["platform_admin"]),
                    "workspace": workspace_view(int(user["workspace_id"])),
                }
                if user
                else None
            ),
        }

    @app.post("/api/auth/login")
    def login(payload: LoginRequest, request: Request) -> dict[str, Any]:
        known = service.db.get_user_by_name(payload.username.strip())
        workspace_id = int(known["workspace_id"]) if known else DEFAULT_WORKSPACE_ID

        try:
            token = service.authenticate(payload.username, payload.password)
        except AuthError as exc:
            service.audit(
                workspace_id,
                payload.username,
                "login",
                f"from {client_ip(request)}",
                "fail",
            )
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        service.audit(
            workspace_id, payload.username, "login", f"from {client_ip(request)}"
        )
        user = service.db.get_user_by_name(payload.username.strip())
        assert user is not None
        return {
            "token": token,
            "role": user["role"],
            "username": user["username"],
            "platform_admin": bool(user["platform_admin"]),
            "workspace": workspace_view(int(user["workspace_id"])),
        }

    @app.post("/api/auth/logout")
    def logout(request: Request) -> Response:
        token = request.headers.get("X-Session-Token")
        if token:
            user = service.resolve_session(token)
            service.logout(token)
            if user is not None:
                service.audit(
                    int(user["workspace_id"]), str(user["username"]), "logout", ""
                )
        return Response(status_code=204)

    @app.get("/api/auth/me")
    def me(principal: PView) -> dict[str, Any]:
        return {
            "username": principal.name,
            "role": principal.role.value,
            "authenticated": principal.authenticated,
            "platform_admin": principal.platform_admin,
            "workspace": workspace_view(principal.workspace_id),
            "encryption": service.db.encryption_enabled,
        }

    # ------------------------------------------------------------------
    # Secrets vault (workspace admin) and encryption status
    # ------------------------------------------------------------------

    @app.get("/api/secrets")
    def list_secrets(principal: PAdmin) -> list[dict[str, Any]]:
        """Names, hosts and use. No endpoint returns a secret's value."""

        return service.list_secrets(principal.workspace_id)

    @app.post("/api/secrets", status_code=201)
    def create_secret(payload: SecretCreate, principal: PAdmin) -> dict[str, Any]:
        try:
            secret_id = service.create_secret(
                principal.workspace_id,
                payload.name,
                payload.value,
                payload.hosts,
                principal.name,
            )
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id,
            principal.name,
            "secret.create",
            f"name={payload.name.strip()}",
        )
        return {"id": secret_id, "name": payload.name.strip()}

    @app.delete("/api/secrets/{secret_id}", status_code=204)
    def delete_secret(secret_id: int, principal: PAdmin) -> Response:
        try:
            name = service.delete_secret(principal.workspace_id, secret_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "secret.delete", f"name={name}"
        )
        return Response(status_code=204)

    @app.get("/api/encryption")
    def encryption_status(principal: PPlatform) -> dict[str, Any]:
        """Installation-wide: how much stored data is encrypted."""

        return service.encryption_status()

    # ------------------------------------------------------------------
    # User management (admin)
    # ------------------------------------------------------------------

    @app.get("/api/users")
    def list_users(principal: PAdmin) -> list[dict[str, Any]]:
        return service.list_users(principal.workspace_id)

    @app.post("/api/users", status_code=201)
    def create_user(payload: UserCreate, request: Request) -> dict[str, Any]:
        # The very first user may be created in setup mode (no auth yet);
        # afterwards, only an admin may create users, and only in the
        # workspace that admin works in.
        if service.setup_mode():
            principal = get_principal(request)
        else:
            principal = require_role(Role.ADMIN)(request)

        workspace_id = payload.workspace_id or principal.workspace_id

        if not principal.platform_admin and (
            workspace_id != principal.workspace_id or payload.platform_admin
        ):
            raise HTTPException(
                status_code=403,
                detail="This action requires a platform administrator.",
            )

        try:
            user_id = service.create_user(
                payload.username,
                payload.password,
                payload.role,
                workspace=workspace_id,
                # In setup mode the service decides: the first administrator
                # administers the installation.
                platform_admin=(
                    True
                    if payload.platform_admin
                    else None
                    if service.setup_mode()
                    else False
                ),
            )
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        service.audit(
            workspace_id,
            principal.name,
            "user.create",
            f"username={payload.username} role={payload.role} "
            f"platform_admin={payload.platform_admin}",
        )
        return {"id": user_id}

    @app.patch("/api/users/{user_id}/disable")
    def disable_user(
        user_id: int, principal: PAdmin, disabled: bool = True
    ) -> Response:
        try:
            service.set_user_disabled(
                principal.workspace_id,
                user_id,
                disabled,
                by_platform_admin=principal.platform_admin,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        service.audit(
            principal.workspace_id,
            principal.name,
            "user.disable",
            f"user_id={user_id} disabled={disabled}",
        )
        return Response(status_code=204)

    @app.get("/api/audit")
    def audit_log(principal: PAdmin) -> list[dict[str, Any]]:
        return service.list_audit(principal.workspace_id)

    # ------------------------------------------------------------------
    # Workspaces (platform administrator)
    # ------------------------------------------------------------------

    @app.get("/api/workspaces")
    def list_workspaces(principal: PPlatform) -> list[dict[str, Any]]:
        return service.list_workspaces()

    @app.post("/api/workspaces", status_code=201)
    def create_workspace(
        payload: WorkspaceCreate, principal: PPlatform
    ) -> dict[str, Any]:
        try:
            workspace = service.create_workspace(payload.name)
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        service.audit(
            DEFAULT_WORKSPACE_ID,
            principal.name,
            "workspace.create",
            f"id={workspace['id']} slug={workspace['slug']}",
        )
        return workspace

    @app.delete("/api/workspaces/{workspace_id}")
    def delete_workspace(
        workspace_id: int,
        principal: PPlatform,
        confirm: Annotated[str, Query(max_length=80)] = "",
    ) -> dict[str, Any]:
        try:
            removed = service.delete_workspace(workspace_id, confirm)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        service.audit(
            DEFAULT_WORKSPACE_ID,
            principal.name,
            "workspace.delete",
            f"id={workspace_id} removed={removed}",
        )
        return {"deleted": workspace_id, "removed": removed}

    # ------------------------------------------------------------------
    # Modules
    # ------------------------------------------------------------------

    @app.get("/api/modules", dependencies=[guarded])
    def modules() -> list[dict[str, Any]]:
        return service.list_modules()

    # ------------------------------------------------------------------
    # Demo Target Lab
    # ------------------------------------------------------------------

    @app.get("/api/demo-targets", dependencies=[guarded])
    def demo_targets() -> list[dict[str, Any]]:
        return service.list_demo_targets()

    # ------------------------------------------------------------------
    # Targets
    # ------------------------------------------------------------------

    @app.get("/api/targets")
    def list_targets(principal: PView) -> list[dict[str, Any]]:
        return service.list_targets(principal.workspace_id)

    @app.post("/api/targets", status_code=201)
    def create_target(payload: TargetCreate, principal: PResearcher) -> dict[str, Any]:
        target_type = payload.type.strip().lower()
        api_key_env = payload.api_key_env

        if payload.api_key_secret.strip():
            api_key_env = api_key_env or ""
        elif api_key_env is None:
            # Keep the historical default for OpenAI-compatible targets;
            # local and custom endpoints default to "no credential".
            api_key_env = {
                "openai": "OPENAI_API_KEY",
                "openai_compatible": "OPENAI_API_KEY",
                "anthropic": "ANTHROPIC_API_KEY",
            }.get(target_type, "")

        try:
            target_id = service.create_target(
                principal.workspace_id,
                name=payload.name,
                base_url=payload.base_url,
                model=payload.model,
                api_key_env=api_key_env,
                timeout=payload.timeout,
                max_requests=payload.max_requests,
                allow_network=payload.allow_network,
                target_type=target_type,
                system_prompt=payload.system_prompt,
                instrument=payload.instrument,
                canaries=payload.canaries,
                secrets=payload.secrets,
                private_data=payload.private_data,
                actions=payload.actions,
                auth_header=payload.auth_header,
                auth_scheme=payload.auth_scheme,
                max_tokens=payload.max_tokens,
                temperature=payload.temperature,
                http_body=payload.http_body,
                response_path=payload.response_path,
                response_format=payload.response_format,
                conversation=payload.conversation,
                session_header=payload.session_header,
                allow_private_network=payload.allow_private_network,
                api_key_secret=payload.api_key_secret,
            )
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "target.create",
            f"name={payload.name} type={target_type} "
            f"credential={'vault' if payload.api_key_secret.strip() else 'env'} "
            f"network_authorized={payload.allow_network} "
            f"private_network={payload.allow_private_network} "
            f"instrumented={payload.instrument}",
        )
        return {"id": target_id}

    @app.get("/api/target-options")
    def target_options(principal: PView) -> dict[str, Any]:
        return service.target_options(principal.workspace_id)

    @app.delete("/api/targets/{target_id}", status_code=204)
    def delete_target(target_id: int, principal: PResearcher) -> Response:
        try:
            service.delete_target(principal.workspace_id, target_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id,
            principal.name,
            "target.delete",
            f"target_id={target_id}",
        )
        return Response(status_code=204)

    # ------------------------------------------------------------------
    # Assessments
    # ------------------------------------------------------------------

    @app.get("/api/assessments")
    def list_assessments(principal: PView) -> list[dict[str, Any]]:
        return service.list_assessments(principal.workspace_id)

    @app.post("/api/assessments", status_code=201)
    def create_assessment(
        payload: AssessmentCreate, principal: PResearcher
    ) -> dict[str, Any]:
        try:
            record = service.start_assessment(
                principal.workspace_id,
                target_id=payload.target_id,
                profile=payload.profile,
                modules=payload.modules,
                max_requests=payload.max_requests,
                timeout=payload.timeout,
                allow_network=payload.allow_network,
                secure_variant=payload.secure_variant,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "assessment.create",
            f"id={record['id']} target={payload.target_id} "
            f"profile={payload.profile}",
        )
        return record

    @app.delete("/api/assessments/{assessment_id}", status_code=204)
    def delete_assessment(assessment_id: str, principal: PResearcher) -> Response:
        try:
            result = service.delete_assessments(
                principal.workspace_id, [assessment_id]
            )
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if result["skipped_running"]:
            raise HTTPException(
                status_code=409,
                detail=(
                    "This assessment is still running and cannot be "
                    "deleted yet."
                ),
            )

        if result["not_found"]:
            raise HTTPException(
                status_code=404, detail="Assessment not found."
            )

        service.audit(
            principal.workspace_id,
            principal.name,
            "assessment.delete",
            f"id={assessment_id}",
        )
        return Response(status_code=204)

    @app.post("/api/assessments/delete-batch")
    def delete_assessments_batch(
        payload: AssessmentDeleteBatch, principal: PResearcher
    ) -> dict[str, Any]:
        try:
            result = service.delete_assessments(principal.workspace_id, payload.ids)
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "assessment.delete_batch",
            f"requested={len(payload.ids)} deleted={result['deleted_count']}",
        )
        return result

    @app.get("/api/assessments/{assessment_id}")
    def get_assessment(assessment_id: str, principal: PView) -> dict[str, Any]:
        try:
            return service.get_assessment(principal.workspace_id, assessment_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/assessments/{assessment_id}/findings")
    def assessment_findings(
        assessment_id: str, principal: PView
    ) -> list[dict[str, Any]]:
        try:
            service.get_assessment(principal.workspace_id, assessment_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        return service.query_findings(
            principal.workspace_id, assessment_id=assessment_id
        )

    @app.get("/api/assessments/{assessment_id}/report")
    def download_report(
        assessment_id: str,
        principal: PView,
        format: Annotated[str, Query(pattern="^(json|markdown)$")] = "json",
    ) -> Response:
        try:
            content, media_type, filename = service.render_report(
                principal.workspace_id, assessment_id, format
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "report.download",
            f"assessment={assessment_id} format={format}",
        )

        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"'
            },
        )

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    @app.get("/api/findings")
    def list_findings(
        principal: PView,
        severity: str | None = None,
        confidence: str | None = None,
        category: str | None = None,
        validation_status: str | None = None,
        assessment_id: str | None = None,
        search: str | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 200,
    ) -> list[dict[str, Any]]:
        return service.query_findings(
            principal.workspace_id,
            severity=severity,
            confidence=confidence,
            category=category,
            validation_status=validation_status,
            assessment_id=assessment_id,
            search=search,
            limit=limit,
        )

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str, principal: PView) -> dict[str, Any]:
        try:
            return service.get_finding(principal.workspace_id, finding_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.patch("/api/findings/{finding_id}/review")
    def review_finding(
        finding_id: str, payload: FindingReview, principal: PAnalyst
    ) -> dict[str, Any]:
        try:
            result = service.review_finding(
                principal.workspace_id,
                finding_id,
                validation_status=payload.validation_status,
                note=payload.note,
            )
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ServiceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        service.audit(
            principal.workspace_id, principal.name, "finding.review",
            f"id={finding_id} status={payload.validation_status}",
        )
        return result

    # ------------------------------------------------------------------
    # AI CVE catalogue (bundled NVD snapshot; reference data, not findings)
    # ------------------------------------------------------------------

    @app.get("/api/cves", dependencies=[guarded])
    def list_cves(
        search: Annotated[str | None, Query(max_length=200)] = None,
        severity: Annotated[str | None, Query(max_length=20)] = None,
        category: Annotated[str | None, Query(max_length=100)] = None,
        year: Annotated[int | None, Query(ge=1999, le=2100)] = None,
        kev: bool | None = None,
        relevance: Annotated[str | None, Query(max_length=20)] = None,
        sort: Annotated[str, Query(max_length=20)] = "published_desc",
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        if sort not in cve_catalogue.SORTS:
            raise HTTPException(status_code=400, detail="Unknown sort order.")
        return cve_catalogue.query(
            search=search,
            severity=severity,
            category=category,
            year=year,
            kev=kev,
            relevance=relevance,
            sort=sort,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/cves/summary", dependencies=[guarded])
    def cve_summary() -> dict[str, Any]:
        return cve_catalogue.summary()

    @app.get("/api/cves/{cve_id}", dependencies=[guarded])
    def get_cve(cve_id: str) -> dict[str, Any]:
        record = cve_catalogue.get(cve_id)
        if record is None:
            raise HTTPException(
                status_code=404, detail="CVE not in the bundled catalogue."
            )
        return record

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    @app.get("/api/dashboard/summary")
    def dashboard_summary(principal: PView) -> dict[str, Any]:
        return service.dashboard_summary(principal.workspace_id)

    @app.get("/api/dashboard/analytics")
    def dashboard_analytics(principal: PView) -> dict[str, Any]:
        return service.dashboard_analytics(principal.workspace_id)

    # ------------------------------------------------------------------
    # Frontend (built SPA, if present)
    # ------------------------------------------------------------------

    dist = Path(
        os.getenv("NULLTRACE_FRONTEND_DIST", "frontend/dist")
    ).resolve()

    if dist.is_dir() and (dist / "index.html").is_file():
        app.mount(
            "/assets",
            StaticFiles(directory=dist / "assets"),
            name="assets",
        )

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not found.")

            candidate = (dist / full_path).resolve()

            if (
                full_path
                and candidate.is_file()
                and candidate.is_relative_to(dist)
            ):
                return FileResponse(candidate)

            return FileResponse(dist / "index.html")

    return app
