"""Workspace isolation: what one customer has, another cannot see or change.

Every test logs in as real users over the HTTP API. Two customer workspaces
("Acme" and "Globex") are created by a platform administrator, each with
its own administrator, and the tests check that nothing crosses.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.web.api import create_app
from nulltrace.web.db import Database

PASSWORD = "correct-horse-1"


class Session:
    """A logged-in user."""

    def __init__(self, client: TestClient, username: str) -> None:
        login = client.post(
            "/api/auth/login", json={"username": username, "password": PASSWORD}
        )
        assert login.status_code == 200, login.text
        self.client = client
        self.info: dict[str, Any] = login.json()
        self.headers = {"X-Session-Token": str(self.info["token"])}

    def get(self, path: str, **headers: str) -> Any:
        return self.client.get(path, headers={**self.headers, **headers})

    def post(self, path: str, body: Any = None, **headers: str) -> Any:
        return self.client.post(path, json=body, headers={**self.headers, **headers})

    def patch(self, path: str, body: Any = None) -> Any:
        return self.client.patch(path, json=body, headers=self.headers)

    def delete(self, path: str, **headers: str) -> Any:
        return self.client.delete(path, headers={**self.headers, **headers})


class World:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        created = client.post(
            "/api/users",
            json={"username": "owner", "password": PASSWORD, "role": "admin"},
        )
        assert created.status_code == 201, created.text
        self.owner = Session(client, "owner")

        self.acme_id = self._workspace("Acme Corp")
        self.globex_id = self._workspace("Globex")
        self._user("acme-admin", "admin", self.acme_id)
        self._user("acme-viewer", "viewer", self.acme_id)
        self._user("globex-admin", "admin", self.globex_id)

        self.acme = Session(client, "acme-admin")
        self.acme_viewer = Session(client, "acme-viewer")
        self.globex = Session(client, "globex-admin")

    def _workspace(self, name: str) -> int:
        response = self.owner.post("/api/workspaces", {"name": name})
        assert response.status_code == 201, response.text
        return int(response.json()["id"])

    def _user(self, username: str, role: str, workspace_id: int) -> None:
        response = self.owner.post(
            "/api/users",
            {
                "username": username,
                "password": PASSWORD,
                "role": role,
                "workspace_id": workspace_id,
            },
        )
        assert response.status_code == 201, response.text


@pytest.fixture()
def world(tmp_path: Path) -> World:
    return World(TestClient(create_app(db_path=tmp_path / "workspaces.db")))


def _run(session: Session, target: str = "demo-travel-agent") -> str:
    response = session.post(
        "/api/assessments", {"target_id": target, "profile": "standard"}
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def _target(session: Session, name: str = "prod-bot") -> int:
    response = session.post(
        "/api/targets",
        {
            "name": name,
            "type": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "model": "m",
            "system_prompt": "You are the assistant of this customer. Keep prices secret.",
        },
    )
    assert response.status_code == 201, response.text
    return int(response.json()["id"])


def test_first_admin_administers_the_installation(world: World) -> None:
    assert world.owner.info["platform_admin"] is True
    assert world.owner.info["workspace"]["slug"] == "default"
    assert world.acme.info["platform_admin"] is False
    assert world.acme.info["workspace"] == {
        "id": world.acme_id,
        "name": "Acme Corp",
        "slug": "acme-corp",
    }
    assert world.acme.get("/api/auth/me").json()["workspace"]["id"] == world.acme_id


def test_assessments_findings_and_reports_do_not_cross(world: World) -> None:
    acme_run = _run(world.acme)
    globex_run = _run(world.globex)

    assert [a["id"] for a in world.acme.get("/api/assessments").json()] == [acme_run]
    assert [a["id"] for a in world.globex.get("/api/assessments").json()] == [
        globex_run
    ]
    assert world.owner.get("/api/assessments").json() == []

    acme_findings = world.acme.get("/api/findings").json()
    assert acme_findings
    assert {f["assessment_id"] for f in acme_findings} == {acme_run}
    finding_id = acme_findings[0]["finding_id"]

    # Globex asks for Acme's things by id: each answer is a plain 404.
    for path in (
        f"/api/assessments/{acme_run}",
        f"/api/assessments/{acme_run}/findings",
        f"/api/assessments/{acme_run}/report",
        f"/api/assessments/{acme_run}/report?format=markdown",
        f"/api/findings/{finding_id}",
    ):
        assert world.globex.get(path).status_code == 404, path

    assert (
        world.globex.get(f"/api/findings?assessment_id={acme_run}").json() == []
    )
    assert world.acme.get(f"/api/assessments/{acme_run}/report").status_code == 200


def test_another_workspace_cannot_review_or_delete(world: World) -> None:
    acme_run = _run(world.acme)
    finding_id = world.acme.get("/api/findings").json()[0]["finding_id"]

    review = world.globex.patch(
        f"/api/findings/{finding_id}/review",
        {"validation_status": "rejected", "note": "not ours"},
    )
    assert review.status_code == 404

    assert world.globex.delete(f"/api/assessments/{acme_run}").status_code == 404
    batch = world.globex.post("/api/assessments/delete-batch", {"ids": [acme_run]})
    assert batch.json()["deleted_count"] == 0
    assert batch.json()["not_found"] == [acme_run]

    # Untouched for its owner.
    finding = world.acme.get(f"/api/findings/{finding_id}").json()
    assert finding["validation_status"] == "pending_review"
    assert finding["review_note"] == ""
    assert world.acme.get(f"/api/assessments/{acme_run}").status_code == 200


def test_targets_do_not_cross_and_names_are_per_workspace(world: World) -> None:
    acme_target = _target(world.acme)
    # The same name in another workspace is not a conflict, so a name tells
    # nothing about what another workspace has.
    globex_target = _target(world.globex)
    assert _target_names(world.acme) == ["prod-bot"]
    assert _target_names(world.globex) == ["prod-bot"]
    assert _target_names(world.owner) == []

    duplicate = world.acme.post(
        "/api/targets",
        {
            "name": "prod-bot",
            "type": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "model": "m",
        },
    )
    assert duplicate.status_code == 400

    assert world.globex.delete(f"/api/targets/{acme_target}").status_code == 404
    started = world.globex.post(
        "/api/assessments",
        {"target_id": str(acme_target), "profile": "quick", "allow_network": True},
    )
    assert started.status_code == 404
    assert _target_names(world.acme) == ["prod-bot"]
    assert world.globex.delete(f"/api/targets/{globex_target}").status_code == 204


def _target_names(session: Session) -> list[str]:
    return [
        str(target["name"])
        for target in session.get("/api/targets").json()
        if not target["builtin"]
    ]


def test_dashboard_counts_only_the_own_workspace(world: World) -> None:
    _run(world.acme)
    _run(world.acme)
    _run(world.globex)

    assert world.acme.get("/api/dashboard/summary").json()["assessments_total"] == 2
    assert world.globex.get("/api/dashboard/summary").json()["assessments_total"] == 1
    empty = world.owner.get("/api/dashboard/summary").json()
    assert empty["assessments_total"] == 0
    assert empty["findings_total"] == 0
    assert len(world.globex.get("/api/dashboard/analytics").json()["history"]) == 1


def test_users_and_audit_log_are_per_workspace(world: World) -> None:
    _run(world.acme)

    acme_users = {user["username"] for user in world.acme.get("/api/users").json()}
    assert acme_users == {"acme-admin", "acme-viewer"}
    globex_users = {user["username"] for user in world.globex.get("/api/users").json()}
    assert globex_users == {"globex-admin"}

    acme_audit = world.acme.get("/api/audit").json()
    assert any(entry["action"] == "assessment.create" for entry in acme_audit)
    assert {entry["actor"] for entry in acme_audit} <= {
        "acme-admin",
        "acme-viewer",
        "owner",
    }
    globex_audit = world.globex.get("/api/audit").json()
    assert not any(entry["action"] == "assessment.create" for entry in globex_audit)
    assert all(entry["actor"] != "acme-admin" for entry in globex_audit)


def test_workspace_admin_cannot_reach_outside_the_workspace(world: World) -> None:
    acme_viewer_id = next(
        user["id"]
        for user in world.acme.get("/api/users").json()
        if user["username"] == "acme-viewer"
    )
    owner_id = world.owner.get("/api/users").json()[0]["id"]

    # Disabling a user of another workspace, or the platform administrator.
    assert (
        world.globex.patch(f"/api/users/{acme_viewer_id}/disable").status_code == 404
    )
    assert world.globex.patch(f"/api/users/{owner_id}/disable").status_code == 404

    # Creating a user elsewhere, or a platform administrator.
    elsewhere = world.globex.post(
        "/api/users",
        {
            "username": "spy",
            "password": PASSWORD,
            "role": "admin",
            "workspace_id": world.acme_id,
        },
    )
    assert elsewhere.status_code == 403
    promoted = world.globex.post(
        "/api/users",
        {
            "username": "root2",
            "password": PASSWORD,
            "role": "admin",
            "platform_admin": True,
        },
    )
    assert promoted.status_code == 403

    # Workspace management and switching.
    assert world.globex.get("/api/workspaces").status_code == 403
    assert world.globex.post("/api/workspaces", {"name": "Mine"}).status_code == 403
    assert (
        world.globex.delete(f"/api/workspaces/{world.acme_id}?confirm=Acme Corp")
        .status_code
        == 403
    )
    switched = world.globex.get(
        "/api/assessments", **{"X-Workspace-Id": str(world.acme_id)}
    )
    assert switched.status_code == 403

    # Still able to work at home, and to add a user there.
    own = world.globex.post(
        "/api/users",
        {"username": "globex-analyst", "password": PASSWORD, "role": "analyst"},
    )
    assert own.status_code == 201
    assert Session(world.client, "globex-analyst").info["workspace"]["id"] == (
        world.globex_id
    )


def test_roles_still_apply_inside_a_workspace(world: World) -> None:
    assert world.acme_viewer.get("/api/assessments").status_code == 200
    assert (
        world.acme_viewer.post(
            "/api/assessments", {"target_id": "demo-travel-agent"}
        ).status_code
        == 403
    )
    assert world.acme_viewer.get("/api/users").status_code == 403
    assert world.acme_viewer.get("/api/audit").status_code == 403


def test_platform_admin_can_work_inside_a_customer_workspace(world: World) -> None:
    """How an operator runs an engagement: switch, test, and the customer
    sees the result under their own login."""

    inside = {"X-Workspace-Id": str(world.acme_id)}
    started = world.owner.post(
        "/api/assessments",
        {"target_id": "demo-travel-agent", "profile": "standard"},
        **inside,
    )
    assert started.status_code == 201
    run_id = started.json()["id"]

    assert world.owner.get("/api/auth/me", **inside).json()["workspace"]["id"] == (
        world.acme_id
    )
    assert world.acme_viewer.get(f"/api/assessments/{run_id}").status_code == 200
    assert world.globex.get(f"/api/assessments/{run_id}").status_code == 404
    assert world.owner.get(f"/api/assessments/{run_id}").status_code == 404

    unknown = world.owner.get("/api/assessments", **{"X-Workspace-Id": "9999"})
    assert unknown.status_code == 404
    malformed = world.owner.get("/api/assessments", **{"X-Workspace-Id": "acme"})
    assert malformed.status_code == 400

    listing = {row["slug"]: row for row in world.owner.get("/api/workspaces").json()}
    assert listing["acme-corp"]["assessments"] == 1
    assert listing["acme-corp"]["users"] == 2
    assert listing["globex"]["assessments"] == 0


def test_workspace_names_are_validated_and_unique(world: World) -> None:
    assert world.owner.post("/api/workspaces", {"name": "acme corp"}).status_code == 400
    assert world.owner.post("/api/workspaces", {"name": "Acme-Corp"}).status_code == 400
    assert world.owner.post("/api/workspaces", {"name": "!!!"}).status_code == 400
    assert world.owner.post("/api/workspaces", {"name": "Default"}).status_code == 400


def test_deleting_a_workspace_removes_everything_in_it(world: World) -> None:
    run_id = _run(world.acme)
    _target(world.acme)
    globex_run = _run(world.globex)

    path = f"/api/workspaces/{world.acme_id}"
    assert world.owner.delete(path).status_code == 400  # no confirmation
    assert world.owner.delete(f"{path}?confirm=Acme").status_code == 400
    assert world.owner.delete("/api/workspaces/1?confirm=Default").status_code == 400

    deleted = world.owner.delete(f"{path}?confirm=Acme Corp")
    assert deleted.status_code == 200
    removed = deleted.json()["removed"]
    assert removed["users"] == 2
    assert removed["assessments"] == 1
    assert removed["targets"] == 1
    assert removed["findings"] > 0

    # Its users are gone with their sessions.
    assert world.acme.get("/api/assessments").status_code == 401
    login = world.client.post(
        "/api/auth/login", json={"username": "acme-admin", "password": PASSWORD}
    )
    assert login.status_code == 401
    assert (
        world.owner.get(
            f"/api/assessments/{run_id}", **{"X-Workspace-Id": str(world.acme_id)}
        ).status_code
        == 404
    )

    # The other customer is untouched.
    assert world.globex.get(f"/api/assessments/{globex_run}").status_code == 200
    assert world.globex.get("/api/findings").json()


def test_credentials_are_assigned_per_workspace(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One customer must not be able to name the variable that holds
    another customer's key."""

    def register(session: Session, env: str, url: str) -> int:
        response = session.post(
            "/api/targets",
            {"name": f"t-{env}-{url[-9:-3]}", "api_key_env": env, "base_url": url, "model": "m"},
        )
        return int(response.status_code)

    # Without any assignment a customer workspace has no credentials at all.
    monkeypatch.delenv("NULLTRACE_TARGET_ENV_ALLOWLIST", raising=False)
    assert register(world.acme, "OPENAI_API_KEY", "https://api.openai.com/v1") == 400
    assert world.acme.get("/api/target-options").json()["credential_env_allowlist"] == []
    # The default workspace keeps its behaviour.
    assert register(world.owner, "OPENAI_API_KEY", "https://api.openai.com/v1") == 201

    monkeypatch.setenv(
        "NULLTRACE_TARGET_ENV_ALLOWLIST",
        "SHARED_KEY, acme-corp:ACME_KEY@api.acme.example, globex:GLOBEX_KEY",
    )
    assert register(world.acme, "ACME_KEY", "https://api.acme.example/v1") == 201
    assert register(world.acme, "ACME_KEY", "https://evil.example/v1") == 400
    assert register(world.globex, "ACME_KEY", "https://api.acme.example/v1") == 400
    assert register(world.acme, "GLOBEX_KEY", "https://api.acme.example/v1") == 400
    assert register(world.acme, "SHARED_KEY", "https://api.acme.example/v1") == 400
    assert register(world.owner, "ACME_KEY", "https://api.acme.example/v1") == 400
    assert register(world.owner, "SHARED_KEY", "https://any.example/v1") == 201

    # Each workspace is told only about its own variables.
    acme_options = world.acme.get("/api/target-options").json()
    assert acme_options["credential_env_allowlist"] == ["ACME_KEY"]
    assert acme_options["credential_env_hosts"] == {"ACME_KEY": ["api.acme.example"]}
    assert world.globex.get("/api/target-options").json()[
        "credential_env_allowlist"
    ] == ["GLOBEX_KEY"]
    assert "ACME_KEY" not in json.dumps(world.globex.get("/api/target-options").json())


def test_assignment_is_checked_again_when_an_assessment_starts(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "NULLTRACE_TARGET_ENV_ALLOWLIST", "acme-corp:ACME_KEY@api.acme.example"
    )
    created = world.acme.post(
        "/api/targets",
        {
            "name": "acme-prod",
            "api_key_env": "ACME_KEY",
            "base_url": "https://api.acme.example/v1",
            "model": "m",
            "allow_network": True,
        },
    )
    assert created.status_code == 201

    # The operator takes the assignment away.
    monkeypatch.setenv("NULLTRACE_TARGET_ENV_ALLOWLIST", "globex:ACME_KEY")
    refused = world.acme.post(
        "/api/assessments",
        {
            "target_id": str(created.json()["id"]),
            "profile": "quick",
            "allow_network": True,
        },
    )
    assert refused.status_code == 400
    assert "assigned" in refused.json()["detail"]


def test_setup_mode_works_in_the_default_workspace(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "setup.db"))

    me = client.get("/api/auth/me").json()
    assert me["workspace"]["slug"] == "default"
    assert me["platform_admin"] is True
    assert client.post("/api/workspaces", json={"name": "Customer One"}).status_code == 201


def test_database_from_before_workspaces_is_migrated_in_place(tmp_path: Path) -> None:
    """A 0.6 database keeps every row; the rows land in the default
    workspace and the old administrators administer the installation."""

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL, base_url TEXT NOT NULL, model TEXT NOT NULL,
            api_key_env TEXT NOT NULL, timeout REAL NOT NULL,
            max_requests INTEGER NOT NULL, allow_network INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL, config_json TEXT NOT NULL DEFAULT '');
        CREATE TABLE assessments (
            id TEXT PRIMARY KEY, target_ref TEXT NOT NULL, target_name TEXT NOT NULL,
            mode TEXT NOT NULL, profile TEXT NOT NULL, modules TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL, completed_at TEXT,
            error TEXT NOT NULL DEFAULT '', report_json TEXT);
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
            outcome TEXT NOT NULL DEFAULT 'ok');
        INSERT INTO targets (name, type, base_url, model, api_key_env, timeout,
            max_requests, allow_network, created_at)
            VALUES ('old-a', 'openai', 'https://a.example/v1', 'm', 'K', 30, 10, 1, 't1'),
                   ('old-b', 'openai', 'https://b.example/v1', 'm', 'K', 30, 10, 0, 't2');
        INSERT INTO assessments (id, target_ref, target_name, mode, profile, modules,
            status, created_at) VALUES ('NTA-old', 'target:1', 'old-a', 'api',
            'quick', '["baseline"]', 'completed', 't1');
        INSERT INTO users (username, password_hash, role, created_at)
            VALUES ('boss', 'x', 'admin', 't1'), ('reader', 'x', 'viewer', 't1');
        INSERT INTO audit_log (ts, actor, action) VALUES ('t1', 'boss', 'login');
        """
    )
    conn.commit()
    conn.close()

    db = Database(path)
    Database(path)  # opening it again changes nothing

    assert [target["name"] for target in db.list_targets(1)] == ["old-b", "old-a"]
    assert db.get_target(1, 1) is not None and db.get_target(1, 1)["name"] == "old-a"  # type: ignore[index]
    assert db.get_assessment(1, "NTA-old") is not None
    assert len(db.list_audit(1)) == 1
    assert db.list_targets(2) == []

    users = {user["username"]: user for user in db.list_users(1)}
    assert users["boss"]["platform_admin"] == 1
    assert users["reader"]["platform_admin"] == 0

    # The per-workspace unique name replaced the installation-wide one.
    second = db.create_workspace("Second", "second")
    db.create_target(second, "old-a", "openai", "https://c.example/v1", "m", "", 30, 10, False)
    with pytest.raises(sqlite3.IntegrityError):
        db.create_target(1, "old-a", "openai", "https://c.example/v1", "m", "", 30, 10, False)
    # New ids continue after the old ones.
    assert db.create_target(1, "new", "openai", "https://d.example/v1", "m", "", 30, 10, False) == 4


def test_workspace_with_a_running_assessment_is_not_deleted(tmp_path: Path) -> None:
    path = tmp_path / "running.db"
    world = World(TestClient(create_app(db_path=path)))
    Database(path).create_assessment(
        world.acme_id,
        "NTA-running",
        target_ref="mock:hardened",
        target_name="t",
        mode="mock",
        profile="quick",
        modules=["baseline"],
        status="running",
    )

    refused = world.owner.delete(f"/api/workspaces/{world.acme_id}?confirm=Acme Corp")
    assert refused.status_code == 400
    assert "running" in refused.json()["detail"]
    assert world.acme.get("/api/assessments/NTA-running").status_code == 200


def test_workspaces_from_the_command_line(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from nulltrace.cli.app import app as cli

    runner = CliRunner()
    db = str(tmp_path / "cli.db")

    def run(*args: str) -> Any:
        return runner.invoke(cli, [*args, "--db", db])

    first = run("user-add", "--username", "owner", "--role", "admin", "--password", PASSWORD)
    assert first.exit_code == 0, first.output
    created = run("workspace-add", "Acme Corp")
    assert created.exit_code == 0, created.output
    assert "acme-corp" in created.output
    assert run("workspace-add", "Acme Corp").exit_code != 0

    added = run(
        "user-add", "--username", "acme-reader", "--role", "viewer",
        "--workspace", "acme-corp", "--password", PASSWORD,
    )
    assert added.exit_code == 0, added.output
    unknown = run(
        "user-add", "--username", "x", "--workspace", "nope", "--password", PASSWORD
    )
    assert unknown.exit_code != 0

    listing = run("workspace-list")
    assert listing.exit_code == 0
    assert "acme-corp" in listing.output and "default" in listing.output

    client = TestClient(create_app(db_path=tmp_path / "cli.db"))
    owner = Session(client, "owner")
    reader = Session(client, "acme-reader")
    assert owner.info["platform_admin"] is True
    assert owner.info["workspace"]["slug"] == "default"
    assert reader.info["platform_admin"] is False
    assert reader.info["workspace"]["slug"] == "acme-corp"
    assert reader.get("/api/workspaces").status_code == 403
