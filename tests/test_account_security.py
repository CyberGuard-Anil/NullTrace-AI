"""Account security: sign-in limits, passwords, two-step sign-in, user
management, browser security headers and request limits."""

import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from nulltrace.web import auth, crypto
from nulltrace.web.api import create_app
from nulltrace.web.db import Database
from nulltrace.web.limits import Throttle

ADMIN_PASSWORD = "long-harbour-42"
USER_PASSWORD = "quiet-meadow-17"


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "accounts.db"


@pytest.fixture
def client(path: Path) -> TestClient:
    return TestClient(create_app(db_path=path))


def _login(client: TestClient, username: str, password: str, code: str = "") -> Any:
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password, "code": code},
    )


def _headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = _login(client, username, password)
    assert response.status_code == 200, response.text
    return {"X-Session-Token": response.json()["token"]}


def _owner(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/users",
        json={"username": "root", "password": ADMIN_PASSWORD, "role": "admin"},
    )
    assert response.status_code == 201, response.text
    return _headers(client, "root", ADMIN_PASSWORD)


def _add(
    client: TestClient, owner: dict[str, str], name: str, role: str = "viewer"
) -> int:
    response = client.post(
        "/api/users",
        headers=owner,
        json={"username": name, "password": USER_PASSWORD, "role": role},
    )
    assert response.status_code == 201, response.text
    return int(response.json()["id"])


def _current_code(client: TestClient, headers: dict[str, str], password: str) -> str:
    """Start two-step setup and return a code the authenticator would show."""

    setup = client.post(
        "/api/auth/mfa/setup", headers=headers, json={"password": password}
    )
    assert setup.status_code == 200, setup.text
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")
    return auth.totp_code(setup.json()["secret"], auth.totp_counter())


# ----------------------------------------------------------------------
# Primitives
# ----------------------------------------------------------------------


def test_totp_matches_the_rfc_6238_test_vector() -> None:
    # RFC 6238 appendix B, SHA-1, time 59: 94287082 (the last six digits).
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert auth.totp_code(secret, 59 // 30) == "287082"
    assert auth.verify_totp(secret, "287 082", now=59) == 1
    # One period of clock drift either way is accepted, two are not.
    assert auth.verify_totp(secret, "287082", now=59 + 30) == 1
    assert auth.verify_totp(secret, "287082", now=59 + 90) is None
    # A code is good once.
    assert auth.verify_totp(secret, "287082", now=59, last_counter=1) is None
    assert auth.verify_totp(secret, "28708", now=59) is None
    assert auth.verify_totp(secret, "abcdef", now=59) is None


def test_password_rules_do_not_repeat_the_password() -> None:
    for password, username in (
        ("short", "sam"),
        ("password123", "sam"),
        ("aaaaaaaaaaaa", "sam"),
        ("sam-is-the-best", "sam"),
    ):
        with pytest.raises(ValueError) as excinfo:
            auth.check_password_policy(password, username)
        assert password not in str(excinfo.value)
    auth.check_password_policy("quiet-meadow-17", "sam")


def test_throttle_allows_a_fixed_number_per_window() -> None:
    now = [100.0]
    throttle = Throttle(3, 60, clock=lambda: now[0])
    assert [throttle.allow("a") for _ in range(3)] == [0.0, 0.0, 0.0]
    assert throttle.allow("a") > 0
    assert throttle.allow("b") == 0.0  # each key is counted on its own
    now[0] += 61
    assert throttle.allow("a") == 0.0
    assert Throttle(0, 60).allow("anything") == 0.0  # 0 turns a limit off


# ----------------------------------------------------------------------
# The first account
# ----------------------------------------------------------------------


def test_the_first_account_must_be_an_administrator(client: TestClient) -> None:
    refused = client.post(
        "/api/users",
        json={"username": "sam", "password": USER_PASSWORD, "role": "viewer"},
    )
    assert refused.status_code == 400
    assert client.get("/api/auth/status").json()["setup_mode"] is True

    _owner(client)
    assert client.get("/api/auth/status").json()["setup_mode"] is False


def test_weak_passwords_are_refused_without_being_echoed(client: TestClient) -> None:
    owner = _owner(client)
    for weak in ("short", "password123", "viewer-one-two"):
        response = client.post(
            "/api/users",
            headers=owner,
            json={"username": "viewer", "password": weak, "role": "viewer"},
        )
        assert response.status_code == 400, response.text
        assert weak not in response.text


# ----------------------------------------------------------------------
# Sign-in limits
# ----------------------------------------------------------------------


def test_repeated_failed_sign_ins_are_locked_out(client: TestClient) -> None:
    owner = _owner(client)
    _add(client, owner, "sam")

    for _ in range(5):
        assert _login(client, "sam", "not-the-password").status_code == 401

    # Even the right password is refused now, and the response says when
    # to come back.
    locked = _login(client, "sam", USER_PASSWORD)
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0

    # Another account from the same address is not locked.
    assert _login(client, "root", ADMIN_PASSWORD).status_code == 200

    # A sign-in that succeeds clears the count for that account.
    client.app.state.throttles["login_pair"].reset("sam|testclient")  # type: ignore[attr-defined]
    client.app.state.throttles["login_name"].reset("sam")  # type: ignore[attr-defined]
    assert _login(client, "sam", USER_PASSWORD).status_code == 200


def test_the_caller_address_comes_from_trusted_proxies_only(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = TestClient(create_app(db_path=path))
    _owner(client)

    def failures_from(forwarded: str) -> None:
        for _ in range(5):
            _login_from(client, forwarded, "wrong-password-1")

    def _login_from(c: TestClient, forwarded: str, password: str) -> Any:
        return c.post(
            "/api/auth/login",
            headers={"X-Forwarded-For": forwarded},
            json={"username": "root", "password": password},
        )

    # Not told about a proxy: the header is ignored, so a caller cannot
    # dodge the limit by inventing addresses.
    for index in range(5):
        _login_from(client, f"203.0.113.{index}", "wrong-password-1")
    assert _login_from(client, "203.0.113.99", ADMIN_PASSWORD).status_code == 429

    # Behind one proxy: the last entry is the caller, whatever precedes it.
    monkeypatch.setenv("NULLTRACE_TRUSTED_PROXY_HOPS", "1")
    behind = TestClient(create_app(db_path=path))
    failures_from("10.9.9.9, 198.51.100.7")
    for _ in range(5):
        _login_from(behind, "1.1.1.1, 198.51.100.7", "wrong-password-1")
    assert _login_from(behind, "2.2.2.2, 198.51.100.7", ADMIN_PASSWORD).status_code == 429
    assert _login_from(behind, "198.51.100.7, 198.51.100.8", ADMIN_PASSWORD).status_code == 200


def test_api_requests_are_rate_limited(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_RATE_LIMIT_PER_MINUTE", "5")
    client = TestClient(create_app(db_path=path))
    owner = _owner(client)  # two requests without a session

    statuses = [
        client.get("/api/modules", headers=owner).status_code for _ in range(7)
    ]
    assert statuses[:5] == [200] * 5
    assert statuses[5:] == [429, 429]
    limited = client.get("/api/modules", headers=owner)
    assert "Retry-After" in limited.headers
    # The health check stays reachable for the platform's monitoring.
    assert client.get("/api/health").status_code == 200


# ----------------------------------------------------------------------
# Passwords
# ----------------------------------------------------------------------


def test_changing_your_own_password(client: TestClient) -> None:
    owner = _owner(client)
    _add(client, owner, "sam")
    here = _headers(client, "sam", USER_PASSWORD)
    elsewhere = _headers(client, "sam", USER_PASSWORD)

    def change(current: str, new: str, headers: dict[str, str] = here) -> Any:
        return client.post(
            "/api/auth/password",
            headers=headers,
            json={"current_password": current, "new_password": new},
        )

    assert change("not-the-password", "brand-new-pass-9").status_code == 403
    weak = change(USER_PASSWORD, "password123")
    assert weak.status_code == 400 and "password123" not in weak.text
    assert change(USER_PASSWORD, USER_PASSWORD).status_code == 400
    assert change(USER_PASSWORD, "brand-new-pass-9", headers={}).status_code == 401

    assert change(USER_PASSWORD, "brand-new-pass-9").status_code == 204

    # This session goes on, every other one is signed out.
    assert client.get("/api/auth/me", headers=here).status_code == 200
    assert client.get("/api/auth/me", headers=elsewhere).status_code == 401
    assert _login(client, "sam", USER_PASSWORD).status_code == 401
    assert _login(client, "sam", "brand-new-pass-9").status_code == 200

    actions = [e["action"] for e in client.get("/api/audit", headers=owner).json()]
    assert "password.change" in actions


def test_an_administrator_resets_a_password(client: TestClient) -> None:
    owner = _owner(client)
    sam = _add(client, owner, "sam", "analyst")
    old_session = _headers(client, "sam", USER_PASSWORD)

    reset = client.post(
        f"/api/users/{sam}/password",
        headers=owner,
        json={"new_password": "temporary-pass-31"},
    )
    assert reset.status_code == 204
    assert client.get("/api/auth/me", headers=old_session).status_code == 401

    signed_in = _login(client, "sam", "temporary-pass-31")
    assert signed_in.json()["must_change_password"] is True
    session = {"X-Session-Token": signed_in.json()["token"]}

    # Nothing but the account pages works until the password is replaced.
    blocked = client.get("/api/findings", headers=session)
    assert blocked.status_code == 403 and "password" in blocked.json()["detail"]
    assert client.get("/api/auth/me", headers=session).json()["must_change_password"]

    changed = client.post(
        "/api/auth/password",
        headers=session,
        json={"current_password": "temporary-pass-31", "new_password": "my-own-pass-77"},
    )
    assert changed.status_code == 204
    assert client.get("/api/findings", headers=session).status_code == 200

    listed = {u["username"]: u for u in client.get("/api/users", headers=owner).json()}
    assert listed["sam"]["must_change_password"] is False


# ----------------------------------------------------------------------
# Managing users
# ----------------------------------------------------------------------


def test_roles_can_be_changed_and_users_deleted(client: TestClient) -> None:
    owner = _owner(client)
    sam = _add(client, owner, "sam")
    session = _headers(client, "sam", USER_PASSWORD)

    assert client.post("/api/targets", headers=session, json={}).status_code == 403
    promoted = client.patch(
        f"/api/users/{sam}/role", headers=owner, json={"role": "researcher"}
    )
    assert promoted.status_code == 204
    assert client.get("/api/auth/me", headers=session).json()["role"] == "researcher"
    assert (
        client.patch(
            f"/api/users/{sam}/role", headers=owner, json={"role": "emperor"}
        ).status_code
        == 400
    )
    # Not something a non-administrator can do, to anyone.
    assert (
        client.patch(
            f"/api/users/{sam}/role", headers=session, json={"role": "admin"}
        ).status_code
        == 403
    )

    assert client.delete(f"/api/users/{sam}", headers=owner).status_code == 204
    assert client.get("/api/auth/me", headers=session).status_code == 401
    assert _login(client, "sam", USER_PASSWORD).status_code == 401
    assert client.delete(f"/api/users/{sam}", headers=owner).status_code == 404


def test_an_administrator_cannot_lock_themselves_out(client: TestClient) -> None:
    owner = _owner(client)
    me = next(
        u["id"]
        for u in client.get("/api/users", headers=owner).json()
        if u["username"] == "root"
    )
    assert client.patch(f"/api/users/{me}/disable", headers=owner).status_code == 403
    assert client.delete(f"/api/users/{me}", headers=owner).status_code == 403
    assert (
        client.patch(
            f"/api/users/{me}/role", headers=owner, json={"role": "viewer"}
        ).status_code
        == 403
    )
    assert client.get("/api/auth/status").json()["setup_mode"] is False
    assert client.get("/api/auth/me", headers=owner).status_code == 200


def test_user_management_stays_inside_the_workspace(client: TestClient) -> None:
    owner = _owner(client)
    acme = client.post("/api/workspaces", headers=owner, json={"name": "Acme"}).json()
    inside = {**owner, "X-Workspace-Id": str(acme["id"])}
    response = client.post(
        "/api/users",
        headers=inside,
        json={"username": "acme-admin", "password": USER_PASSWORD, "role": "admin"},
    )
    assert response.status_code == 201
    acme_admin = _headers(client, "acme-admin", USER_PASSWORD)
    sam = _add(client, owner, "sam")  # in the default workspace
    root = next(
        u["id"]
        for u in client.get("/api/users", headers=owner).json()
        if u["username"] == "root"
    )

    for user_id in (sam, root):
        assert client.delete(f"/api/users/{user_id}", headers=acme_admin).status_code == 404
        assert client.delete(f"/api/users/{user_id}/mfa", headers=acme_admin).status_code == 404
        assert (
            client.post(
                f"/api/users/{user_id}/password",
                headers=acme_admin,
                json={"new_password": "taken-over-pass-1"},
            ).status_code
            == 404
        )
        assert (
            client.patch(
                f"/api/users/{user_id}/role", headers=acme_admin, json={"role": "viewer"}
            ).status_code
            == 404
        )
    assert _login(client, "sam", USER_PASSWORD).status_code == 200


# ----------------------------------------------------------------------
# Two-step sign-in
# ----------------------------------------------------------------------


def test_two_step_sign_in(client: TestClient) -> None:
    owner = _owner(client)
    _add(client, owner, "sam")
    session = _headers(client, "sam", USER_PASSWORD)
    other_session = _headers(client, "sam", USER_PASSWORD)

    wrong = client.post(
        "/api/auth/mfa/setup", headers=session, json={"password": "not-the-password"}
    )
    assert wrong.status_code == 403

    code = _current_code(client, session, USER_PASSWORD)
    # Started but not confirmed: sign-in is unchanged.
    assert _login(client, "sam", USER_PASSWORD).status_code == 200
    assert (
        client.post(
            "/api/auth/mfa/enable", headers=session, json={"code": "000000"}
        ).status_code
        == 400
    )

    enabled = client.post("/api/auth/mfa/enable", headers=session, json={"code": code})
    assert enabled.status_code == 200, enabled.text
    recovery = enabled.json()["recovery_codes"]
    assert len(recovery) == 8 and len(set(recovery)) == 8
    # Sessions opened with the password alone end.
    assert client.get("/api/auth/me", headers=other_session).status_code == 401
    me = client.get("/api/auth/me", headers=session).json()
    assert me["mfa_enabled"] is True and me["recovery_codes_left"] == 8

    # The password alone is the first of two steps now.
    first = _login(client, "sam", USER_PASSWORD)
    assert first.status_code == 401 and first.json()["mfa_required"] is True
    assert "token" not in first.json()
    # A wrong password does not reveal that a second step exists.
    assert "mfa_required" not in _login(client, "sam", "not-the-password").json()

    # The code that confirmed the setup was used: it does not work again.
    assert _login(client, "sam", USER_PASSWORD, code).status_code == 401
    assert _login(client, "sam", USER_PASSWORD, "000000").status_code == 401

    # A recovery code works, once.
    assert _login(client, "sam", USER_PASSWORD, recovery[0]).status_code == 200
    assert _login(client, "sam", USER_PASSWORD, recovery[0]).status_code == 401
    assert client.get("/api/auth/me", headers=session).json()["recovery_codes_left"] == 7

    listed = {u["username"]: u for u in client.get("/api/users", headers=owner).json()}
    assert listed["sam"]["mfa_enabled"] is True and listed["root"]["mfa_enabled"] is False

    # Turning it off needs the password and a code.
    client.app.state.throttles["login_pair"].reset("sam|testclient")  # type: ignore[attr-defined]
    refused = client.post(
        "/api/auth/mfa/disable",
        headers=session,
        json={"password": USER_PASSWORD, "code": "000000"},
    )
    assert refused.status_code == 403
    off = client.post(
        "/api/auth/mfa/disable",
        headers=session,
        json={"password": USER_PASSWORD, "code": recovery[1]},
    )
    assert off.status_code == 204
    assert _login(client, "sam", USER_PASSWORD).status_code == 200

    # Nothing about the secret or the codes is in any listing or the audit log.
    everything = (
        client.get("/api/users", headers=owner).text
        + client.get("/api/audit", headers=owner).text
        + client.get("/api/auth/me", headers=session).text
    )
    assert all(item not in everything for item in recovery)


def test_a_valid_code_signs_in_and_cannot_be_replayed(client: TestClient) -> None:
    owner = _owner(client)
    _add(client, owner, "sam")
    session = _headers(client, "sam", USER_PASSWORD)
    setup = client.post(
        "/api/auth/mfa/setup", headers=session, json={"password": USER_PASSWORD}
    ).json()
    # Confirm with the previous period's code, so the current one is still
    # unused for the sign-in below.
    earlier = auth.totp_code(setup["secret"], auth.totp_counter() - 1)
    assert (
        client.post(
            "/api/auth/mfa/enable", headers=session, json={"code": earlier}
        ).status_code
        == 200
    )

    now = auth.totp_code(setup["secret"], auth.totp_counter(time.time()))
    assert _login(client, "sam", USER_PASSWORD, now).status_code == 200
    assert _login(client, "sam", USER_PASSWORD, now).status_code == 401


def test_an_administrator_can_reset_two_step_sign_in(client: TestClient) -> None:
    owner = _owner(client)
    sam = _add(client, owner, "sam")
    session = _headers(client, "sam", USER_PASSWORD)
    code = _current_code(client, session, USER_PASSWORD)
    client.post("/api/auth/mfa/enable", headers=session, json={"code": code})
    assert _login(client, "sam", USER_PASSWORD).status_code == 401

    assert client.delete(f"/api/users/{sam}/mfa", headers=session).status_code == 403
    assert client.delete(f"/api/users/{sam}/mfa", headers=owner).status_code == 204
    assert client.get("/api/auth/me", headers=session).status_code == 401
    assert _login(client, "sam", USER_PASSWORD).status_code == 200
    actions = [e["action"] for e in client.get("/api/audit", headers=owner).json()]
    assert "user.mfa_reset" in actions and "mfa.enable" in actions


def test_two_step_sign_in_can_be_required(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_REQUIRE_MFA", "admin")
    client = TestClient(create_app(db_path=path))
    owner = _owner(client)

    me = client.get("/api/auth/me", headers=owner).json()
    assert me["mfa_setup_required"] is True
    blocked = client.get("/api/targets", headers=owner)
    assert blocked.status_code == 403 and "two-step" in blocked.json()["detail"]

    code = _current_code(client, owner, ADMIN_PASSWORD)
    assert (
        client.post("/api/auth/mfa/enable", headers=owner, json={"code": code}).status_code
        == 200
    )
    assert client.get("/api/targets", headers=owner).status_code == 200

    # "admin" covers administrators only.
    _add(client, owner, "sam")
    sam = _headers(client, "sam", USER_PASSWORD)
    assert client.get("/api/targets", headers=sam).status_code == 200

    monkeypatch.setenv("NULLTRACE_REQUIRE_MFA", "all")
    assert client.get("/api/targets", headers=sam).status_code == 403


def test_the_authenticator_secret_is_encrypted_at_rest(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(crypto.MASTER_KEY_ENV, crypto.generate_key())
    client = TestClient(create_app(db_path=path))
    owner = _owner(client)
    setup = client.post(
        "/api/auth/mfa/setup", headers=owner, json={"password": ADMIN_PASSWORD}
    ).json()
    code = auth.totp_code(setup["secret"], auth.totp_counter())
    recovery = client.post(
        "/api/auth/mfa/enable", headers=owner, json={"code": code}
    ).json()["recovery_codes"]

    raw = b"".join(
        candidate.read_bytes()
        for candidate in (path, path.with_name(path.name + "-wal"))
        if candidate.exists()
    )
    assert setup["secret"].encode() not in raw
    assert all(item.encode() not in raw for item in recovery)

    # And it still works after a restart.
    again = TestClient(create_app(db_path=path))
    assert _login(again, "root", ADMIN_PASSWORD, recovery[0]).status_code == 200


# ----------------------------------------------------------------------
# Browser security headers and request limits
# ----------------------------------------------------------------------


def test_responses_carry_security_headers(client: TestClient) -> None:
    response = client.get("/api/version")
    headers = response.headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    policy = headers["Content-Security-Policy"]
    assert "default-src 'self'" in policy and "frame-ancestors 'none'" in policy
    assert "script-src 'self';" in policy  # no inline or third-party script
    assert "Strict-Transport-Security" not in headers  # plain HTTP here

    secure = client.get("/api/version", headers={"X-Forwarded-Proto": "https"})
    assert "max-age=" in secure.headers["Strict-Transport-Security"]

    # Refusals carry them too.
    assert client.get("/api/nothing-here").headers["X-Frame-Options"] == "DENY"


def test_oversized_request_bodies_are_refused(client: TestClient) -> None:
    owner = _owner(client)
    response = client.post(
        "/api/targets",
        headers=owner,
        json={"name": "big", "system_prompt": "x" * (1024 * 1024 + 10)},
    )
    assert response.status_code == 413


# ----------------------------------------------------------------------
# Assessments: restart recovery and limits
# ----------------------------------------------------------------------


def _running(path: Path, workspace: int, run_id: str) -> None:
    Database(path).create_assessment(
        workspace,
        run_id,
        target_ref="target:1",
        target_name="bot",
        mode="api",
        profile="quick",
        modules=["baseline"],
        status="running",
    )


def test_runs_interrupted_by_a_restart_are_closed(path: Path) -> None:
    client = TestClient(create_app(db_path=path))
    _running(path, 1, "NTA-interrupted1")
    assert client.get("/api/assessments/NTA-interrupted1").json()["status"] == "running"

    restarted = TestClient(create_app(db_path=path))
    record = restarted.get("/api/assessments/NTA-interrupted1").json()
    assert record["status"] == "failed"
    assert "Interrupted" in record["error"]


def test_a_workspace_cannot_occupy_the_server(
    path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_MAX_RUNNING_PER_WORKSPACE", "1")
    client = TestClient(create_app(db_path=path))
    target = client.post(
        "/api/targets",
        json={
            "name": "bot",
            "type": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "model": "m",
            "allow_network": True,
        },
    )
    assert target.status_code == 201, target.text
    _running(path, 1, "NTA-alreadyrun01")

    refused = client.post(
        "/api/assessments",
        json={"target_id": str(target.json()["id"]), "allow_network": True},
    )
    assert refused.status_code == 429, refused.text
    assert "Retry-After" in refused.headers
    # The built-in offline targets finish at once and are not limited.
    offline = client.get("/api/demo-targets").json()[0]["id"]
    assert (
        client.post("/api/assessments", json={"target_id": offline}).status_code == 201
    )
