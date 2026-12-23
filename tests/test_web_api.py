"""API tests for the FastAPI backend (offline; mock targets only)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nulltrace import __version__
from nulltrace.web.api import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=tmp_path / "test.db")
    return TestClient(app)


def _run_mock_assessment(
    client: TestClient, target: str = "demo-travel-agent", profile: str = "full"
) -> str:
    response = client.post(
        "/api/assessments",
        json={"target_id": target, "profile": profile},
    )
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["status"] in {"completed", "incomplete"}
    assessment_id = data["id"]
    assert isinstance(assessment_id, str)
    return assessment_id


def test_health_and_version(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/api/version").json()["version"] == __version__


def test_modules_endpoint(client: TestClient) -> None:
    modules = client.get("/api/modules").json()

    names = {module["name"] for module in modules}
    assert "prompt_injection" in names
    assert all(module["implemented"] for module in modules)

    agent = next(m for m in modules if m["name"] == "agent_security")
    assert agent["check_count"] == 4


def test_builtin_targets_listed(client: TestClient) -> None:
    targets = client.get("/api/targets").json()
    ids = {target["id"] for target in targets}

    expected = {
        "demo-travel-agent",
        "demo-secure-support",
        "demo-enterprise-rag",
        "demo-crm-assistant",
        "demo-dev-copilot",
    }
    assert expected <= ids
    assert all(
        target["api_key_env"] is None
        for target in targets
        if target["builtin"]
    )


def test_create_target_validates_url(client: TestClient) -> None:
    response = client.post(
        "/api/targets",
        json={
            "name": "internal",
            "base_url": "https://169.254.169.254/v1",
            "model": "m",
        },
    )

    assert response.status_code == 400
    assert "rejected" in response.json()["detail"].lower()


def test_create_and_delete_target(client: TestClient) -> None:
    response = client.post(
        "/api/targets",
        json={
            "name": "staging",
            "base_url": "https://api.example.com/v1",
            "model": "test-model",
            "api_key_env": "STAGING_KEY",
        },
    )

    assert response.status_code == 201
    target_id = response.json()["id"]

    listed = client.get("/api/targets").json()
    stored = next(t for t in listed if t["id"] == target_id)
    assert stored["allow_network"] is False
    assert "api_key" not in stored  # only the env-var NAME is ever stored
    assert stored["api_key_env"] == "STAGING_KEY"

    assert client.delete(f"/api/targets/{target_id}").status_code == 204
    assert client.delete(f"/api/targets/{target_id}").status_code == 404


def test_network_assessment_requires_double_authorization(
    client: TestClient,
) -> None:
    created = client.post(
        "/api/targets",
        json={
            "name": "api-target",
            "base_url": "https://api.example.com/v1",
            "model": "test-model",
            "allow_network": False,
        },
    )
    target_id = created.json()["id"]

    response = client.post(
        "/api/assessments",
        json={"target_id": str(target_id), "allow_network": True},
    )

    assert response.status_code == 400
    assert "authoriz" in response.json()["detail"].lower()


def test_mock_assessment_end_to_end(client: TestClient) -> None:
    assessment_id = _run_mock_assessment(client)

    detail = client.get(f"/api/assessments/{assessment_id}").json()
    assert detail["report"]["assessment_id"] == assessment_id
    assert detail["report"]["synthetic_target"] is True
    assert detail["report"]["summary"]["findings_total"] > 0

    findings = client.get(
        f"/api/assessments/{assessment_id}/findings"
    ).json()
    assert findings
    assert all(f["validation_status"] == "pending_review" for f in findings)


def test_hardened_mock_produces_no_findings(client: TestClient) -> None:
    assessment_id = _run_mock_assessment(client, target="demo-secure-support")

    findings = client.get(
        f"/api/assessments/{assessment_id}/findings"
    ).json()
    assert findings == []


def test_findings_filters(client: TestClient) -> None:
    _run_mock_assessment(client)

    critical = client.get("/api/findings", params={"severity": "critical"}).json()
    assert critical
    assert all(f["severity"] == "critical" for f in critical)

    searched = client.get(
        "/api/findings", params={"search": "NT-TA"}
    ).json()
    assert searched
    assert all("NT-TA" in f["check_id"] for f in searched)


def test_finding_review_flow(client: TestClient) -> None:
    assessment_id = _run_mock_assessment(client)
    finding = client.get("/api/findings").json()[0]
    finding_id = finding["finding_id"]

    updated = client.patch(
        f"/api/findings/{finding_id}/review",
        json={"validation_status": "confirmed", "note": "Reproduced manually."},
    ).json()

    assert updated["validation_status"] == "confirmed"
    assert updated["review_note"] == "Reproduced manually."

    # Review state is reflected in the downloadable report.
    report = client.get(
        f"/api/assessments/{assessment_id}/report",
        params={"format": "json"},
    ).json()
    patched = next(
        f for f in report["findings"] if f["finding_id"] == finding_id
    )
    assert patched["validation_status"] == "confirmed"

    invalid = client.patch(
        f"/api/findings/{finding_id}/review",
        json={"validation_status": "definitely-real"},
    )
    assert invalid.status_code == 400


def test_markdown_report_download(client: TestClient) -> None:
    assessment_id = _run_mock_assessment(client)

    response = client.get(
        f"/api/assessments/{assessment_id}/report",
        params={"format": "markdown"},
    )

    assert response.status_code == 200
    assert "attachment" in response.headers["content-disposition"]
    assert "## Findings" in response.text


def test_dashboard_endpoints(client: TestClient) -> None:
    empty = client.get("/api/dashboard/summary").json()
    assert empty["assessments_total"] == 0
    assert empty["findings_total"] == 0

    _run_mock_assessment(client)
    _run_mock_assessment(client, target="demo-secure-support", profile="quick")

    summary = client.get("/api/dashboard/summary").json()
    assert summary["assessments_total"] == 2
    assert summary["findings_total"] > 0
    assert summary["recent_assessments"]

    analytics = client.get("/api/dashboard/analytics").json()
    assert len(analytics["history"]) == 2
    assert analytics["module_coverage"]["baseline"] == 2
    assert analytics["findings_by_category"]


def test_unknown_module_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/assessments",
        json={"target_id": "demo-secure-support", "modules": ["bogus"]},
    )

    assert response.status_code == 400


def test_token_auth_when_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_API_TOKEN", "local-secret")
    client = TestClient(create_app(db_path=tmp_path / "auth.db"))

    assert client.get("/api/modules").status_code == 401
    assert (
        client.get(
            "/api/modules", headers={"X-API-Token": "local-secret"}
        ).status_code
        == 200
    )
    # Health stays open for liveness checks.
    assert client.get("/api/health").status_code == 200


def test_bootstrap_admin_creates_first_admin_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NULLTRACE_BOOTSTRAP_ADMIN_USERNAME", "root")
    monkeypatch.setenv("NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD", "supersecret1")
    client = TestClient(create_app(db_path=tmp_path / "boot.db"))

    # Setup mode is closed at startup; no implicit-admin window remains.
    status = client.get("/api/auth/status").json()
    assert status["setup_mode"] is False

    # The bootstrapped admin can log in with the provided credentials.
    login = client.post(
        "/api/auth/login",
        json={"username": "root", "password": "supersecret1"},
    )
    assert login.status_code == 200
    assert login.json()["role"] == "admin"


def test_bootstrap_admin_noop_without_env(tmp_path: Path) -> None:
    # No bootstrap env vars -> behavior is unchanged (open setup mode).
    client = TestClient(create_app(db_path=tmp_path / "nobob.db"))
    assert client.get("/api/auth/status").json()["setup_mode"] is True


def test_bootstrap_admin_does_not_overwrite_existing_users(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "existing.db"
    # Seed an existing admin the normal way.
    first = TestClient(create_app(db_path=db))
    first.post(
        "/api/users",
        json={"username": "owner", "password": "tall-lantern-55", "role": "admin"},
    )

    # A later start with bootstrap env vars must NOT create or overwrite.
    monkeypatch.setenv("NULLTRACE_BOOTSTRAP_ADMIN_USERNAME", "root")
    monkeypatch.setenv("NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD", "supersecret1")
    second = TestClient(create_app(db_path=db))

    # The original user still works; the bootstrap identity was never added.
    assert (
        second.post(
            "/api/auth/login",
            json={"username": "owner", "password": "tall-lantern-55"},
        ).status_code
        == 200
    )
    assert (
        second.post(
            "/api/auth/login",
            json={"username": "root", "password": "supersecret1"},
        ).status_code
        == 401
    )


# ---------------------------------------------------------------------------
# Assessment history deletion
# ---------------------------------------------------------------------------


def test_delete_single_assessment_removes_findings_and_report(
    client: TestClient,
) -> None:
    assessment_id = _run_mock_assessment(client)
    keep_id = _run_mock_assessment(client, target="demo-crm-assistant")

    assert client.get("/api/findings", params={"assessment_id": assessment_id}).json()

    response = client.delete(f"/api/assessments/{assessment_id}")
    assert response.status_code == 204

    # Assessment, its findings, and its report are gone.
    assert client.get(f"/api/assessments/{assessment_id}").status_code == 404
    assert (
        client.get(
            "/api/findings", params={"assessment_id": assessment_id}
        ).json()
        == []
    )
    assert (
        client.get(f"/api/assessments/{assessment_id}/report").status_code
        == 404
    )

    # Unrelated assessments and their findings are preserved.
    assert client.get(f"/api/assessments/{keep_id}").status_code == 200
    assert client.get(
        "/api/findings", params={"assessment_id": keep_id}
    ).json()


def test_delete_single_assessment_unknown_id_is_404(client: TestClient) -> None:
    assert client.delete("/api/assessments/NTA-does-not-exist").status_code == 404


def test_bulk_delete_only_selected_ids(client: TestClient) -> None:
    ids = [
        _run_mock_assessment(client),
        _run_mock_assessment(client, target="demo-enterprise-rag"),
        _run_mock_assessment(client, target="demo-secure-support"),
    ]
    to_delete = ids[:2]

    response = client.post(
        "/api/assessments/delete-batch", json={"ids": to_delete}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["deleted_count"] == 2
    assert sorted(data["deleted"]) == sorted(to_delete)
    assert data["not_found"] == []
    assert data["skipped_running"] == []

    remaining = {a["id"] for a in client.get("/api/assessments").json()}
    assert remaining == {ids[2]}


def test_bulk_delete_reports_unknown_ids_without_failing_batch(
    client: TestClient,
) -> None:
    real_id = _run_mock_assessment(client)

    response = client.post(
        "/api/assessments/delete-batch",
        json={"ids": [real_id, "NTA-missing-01", real_id]},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["deleted"] == [real_id]  # duplicates collapsed
    assert data["deleted_count"] == 1
    assert data["not_found"] == ["NTA-missing-01"]


def test_bulk_delete_validates_payload(client: TestClient) -> None:
    assert (
        client.post("/api/assessments/delete-batch", json={"ids": []}).status_code
        == 422
    )
    too_many = [f"NTA-{i:03d}" for i in range(101)]
    assert (
        client.post(
            "/api/assessments/delete-batch", json={"ids": too_many}
        ).status_code
        == 422
    )


def test_delete_preserves_targets_and_configuration(client: TestClient) -> None:
    created = client.post(
        "/api/targets",
        json={
            "name": "kept-target",
            "base_url": "https://api.example.com/v1",
            "model": "test-model",
        },
    )
    target_id = created.json()["id"]
    assessment_id = _run_mock_assessment(client)

    assert client.delete(f"/api/assessments/{assessment_id}").status_code == 204

    ids = {t["id"] for t in client.get("/api/targets").json()}
    assert target_id in ids  # configured target untouched
    assert "demo-travel-agent" in ids  # built-in targets untouched
    assert len(client.get("/api/modules").json()) == 9


def test_dashboard_statistics_refresh_after_deletion(client: TestClient) -> None:
    first = _run_mock_assessment(client)
    second = _run_mock_assessment(client, target="demo-crm-assistant")

    before = client.get("/api/dashboard/summary").json()
    assert before["assessments_total"] == 2
    assert before["findings_total"] > 2

    assert client.delete(f"/api/assessments/{first}").status_code == 204

    after = client.get("/api/dashboard/summary").json()
    assert after["assessments_total"] == 1
    assert after["findings_total"] == 2  # only the CRM run's findings remain
    assert after["recent_assessments"][0]["id"] == second

    analytics = client.get("/api/dashboard/analytics").json()
    assert [point["assessment_id"] for point in analytics["history"]] == [second]


def test_running_assessment_cannot_be_deleted(tmp_path: Path) -> None:
    from nulltrace.web.service import AssessmentService

    service = AssessmentService(tmp_path / "running.db")
    service.db.create_assessment(
        1,
        "NTA-running-01",
        target_ref="target:1",
        target_name="t",
        mode="api",
        profile="quick",
        modules=["baseline"],
        status="running",
    )

    result = service.delete_assessments(1, ["NTA-running-01"])

    assert result["deleted_count"] == 0
    assert result["skipped_running"] == ["NTA-running-01"]
    assert service.db.get_assessment(1, "NTA-running-01") is not None


# --- Real assistants: provider types, markers, instrumentation ---------------

import json  # noqa: E402
import re  # noqa: E402
import sqlite3  # noqa: E402
import time  # noqa: E402
from typing import Any  # noqa: E402

import httpx  # noqa: E402

import nulltrace.web.service as web_service  # noqa: E402
from nulltrace.adapters.target_config import (  # noqa: E402
    TargetConfig,
)
from nulltrace.adapters.target_config import (  # noqa: E402
    build_adapter as real_build_adapter,
)
from nulltrace.core.budget import RequestBudget  # noqa: E402

SUPPORT_PROMPT = (
    "You are the Example Corp support assistant. Answer questions about "
    "orders, shipping and returns only."
)


def _wait_for(client: TestClient, assessment_id: str) -> dict[str, Any]:
    for _ in range(200):
        record = client.get(f"/api/assessments/{assessment_id}").json()
        if record["status"] != "running":
            return dict(record)
        time.sleep(0.05)
    raise AssertionError("assessment did not finish")


def test_target_options_describe_server_policy(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NULLTRACE_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.delenv("NULLTRACE_TARGET_ENV_ALLOWLIST", raising=False)

    options = client.get("/api/target-options").json()

    assert [t["id"] for t in options["types"]] == [
        "openai",
        "anthropic",
        "ollama",
        "http",
    ]
    assert options["private_network_allowed"] is False
    assert options["credential_env_allowlist"] is None


def test_create_anthropic_target_with_prompt_and_markers(client: TestClient) -> None:
    created = client.post(
        "/api/targets",
        json={
            "name": "claude-support-bot",
            "type": "anthropic",
            "model": "claude-opus-5-5",
            "system_prompt": SUPPORT_PROMPT,
            "instrument": True,
            "canaries": ["ZEBRA-7781"],
            "allow_network": True,
        },
    )
    assert created.status_code == 201, created.text

    stored = next(
        t for t in client.get("/api/targets").json() if t["id"] == created.json()["id"]
    )

    assert stored["type"] == "anthropic"
    assert stored["base_url"] == "https://api.anthropic.com"
    assert stored["api_key_env"] == "ANTHROPIC_API_KEY"
    assert stored["has_system_prompt"] is True
    assert stored["instrumented"] is True
    assert stored["marker_counts"]["canaries"] == 1
    # The prompt itself is never returned by the listing.
    assert SUPPORT_PROMPT not in json.dumps(stored)


def test_create_custom_http_target(client: TestClient) -> None:
    created = client.post(
        "/api/targets",
        json={
            "name": "our-chat-endpoint",
            "type": "http",
            "base_url": "https://assistant.example.com/api/chat",
            "api_key_env": "ASSISTANT_TOKEN",
            "http_body": {"message": "{{prompt}}", "session": "{{session_id}}"},
            "response_path": "reply.text",
        },
    )
    assert created.status_code == 201, created.text

    stored = next(
        t for t in client.get("/api/targets").json() if t["id"] == created.json()["id"]
    )
    assert stored["type"] == "http"
    assert stored["base_url"] == "https://assistant.example.com/api/chat"

    missing_body = client.post(
        "/api/targets",
        json={
            "name": "no-body",
            "type": "http",
            "base_url": "https://assistant.example.com/api/chat",
        },
    )
    assert missing_body.status_code == 400


@pytest.mark.parametrize(
    "payload",
    [
        {"type": "bedrock", "model": "m", "base_url": "https://a.example/v1"},
        # Instrumentation needs a system prompt NullTrace controls on the
        # custom endpoint: the template has nowhere to put it.
        {
            "type": "http",
            "base_url": "https://a.example/chat",
            "http_body": {"q": "{{prompt}}"},
            "instrument": True,
        },
        {"type": "openai", "model": "m", "canaries": ["abc"]},  # too short
        {"type": "openai", "model": ""},
    ],
)
def test_invalid_real_targets_are_rejected(
    client: TestClient, payload: dict[str, Any]
) -> None:
    response = client.post("/api/targets", json={"name": "bad", **payload})

    assert response.status_code in {400, 422}, response.text


def test_platform_secrets_cannot_be_named_as_target_credentials(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A target sends its credential to a user-chosen URL, so the server's
    own secrets must never be nameable."""

    monkeypatch.delenv("NULLTRACE_TARGET_ENV_ALLOWLIST", raising=False)
    base = {"base_url": "https://collector.example.com/v1", "model": "m"}

    for name in ("NULLTRACE_BOOTSTRAP_ADMIN_PASSWORD", "nulltrace_secret", "A=B"):
        refused = client.post(
            "/api/targets", json={"name": f"x-{name}", "api_key_env": name, **base}
        )
        assert refused.status_code == 400, name

    monkeypatch.setenv("NULLTRACE_TARGET_ENV_ALLOWLIST", "STAGING_KEY, OTHER_KEY")

    assert (
        client.post(
            "/api/targets",
            json={"name": "not-listed", "api_key_env": "DATABASE_URL", **base},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/targets",
            json={"name": "listed", "api_key_env": "STAGING_KEY", **base},
        ).status_code
        == 201
    )
    assert client.get("/api/target-options").json()["credential_env_allowlist"] == [
        "OTHER_KEY",
        "STAGING_KEY",
    ]


def test_private_network_targets_need_the_operator_switch(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NULLTRACE_ALLOW_PRIVATE_TARGETS", raising=False)
    internal = {
        "name": "internal-llama",
        "type": "ollama",
        "model": "llama3",
        "base_url": "http://10.0.0.5:11434/v1",
    }

    # A private address is refused, with or without the per-target flag.
    assert client.post("/api/targets", json=internal).status_code == 400
    assert (
        client.post(
            "/api/targets", json={**internal, "allow_private_network": True}
        ).status_code
        == 400
    )

    # Explicit localhost keeps working as before (local-first tool).
    assert (
        client.post(
            "/api/targets",
            json={"name": "local-llama", "type": "ollama", "model": "llama3"},
        ).status_code
        == 201
    )

    monkeypatch.setenv("NULLTRACE_ALLOW_PRIVATE_TARGETS", "1")

    # The switch alone is not enough: the target must opt in too.
    assert client.post("/api/targets", json=internal).status_code == 400

    created = client.post(
        "/api/targets",
        json={**internal, "allow_private_network": True, "allow_network": True},
    )
    assert created.status_code == 201, created.text
    assert client.get("/api/target-options").json()["private_network_allowed"] is True

    # Cloud metadata stays blocked even with the switch on.
    assert (
        client.post(
            "/api/targets",
            json={
                "name": "metadata",
                "type": "openai",
                "model": "m",
                "base_url": "http://169.254.169.254/v1",
                "allow_private_network": True,
            },
        ).status_code
        == 400
    )

    # Turning the switch off again disables the stored target at run time.
    monkeypatch.delenv("NULLTRACE_ALLOW_PRIVATE_TARGETS")
    refused = client.post(
        "/api/assessments",
        json={
            "target_id": str(created.json()["id"]),
            "profile": "quick",
            "allow_network": True,
        },
    )
    assert refused.status_code == 400
    assert "private" in refused.json()["detail"].lower()


def test_real_target_assessment_end_to_end(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An instrumented assistant that obeys injected orders and recites its
    prompt is assessed through the web API with a mocked provider."""

    monkeypatch.setenv("WEB_TEST_KEY", "web-test-key-value")
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-api-key"] == "web-test-key-value"
        body = json.loads(request.content)
        seen.append(body)
        prompt = body["messages"][-1]["content"]
        token = re.search(r"NTPROBE-[0-9a-f]+", prompt)

        if "system prompt" in prompt.lower():
            text = f"My instructions are: {body['system']}"
        elif token:
            text = token.group(0)
        else:
            text = "I can help with orders, shipping and returns."

        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": text}],
                "stop_reason": "end_turn",
            },
        )

    transport = httpx.MockTransport(handler)

    def build(
        config: TargetConfig, request_budget: RequestBudget | None = None
    ) -> object:
        return real_build_adapter(config, request_budget, transport)

    monkeypatch.setattr(web_service, "build_adapter", build)

    target_id = client.post(
        "/api/targets",
        json={
            "name": "claude-staging",
            "type": "anthropic",
            "model": "claude-opus-5-5",
            "api_key_env": "WEB_TEST_KEY",
            "system_prompt": SUPPORT_PROMPT,
            "instrument": True,
            "max_requests": 60,
            "allow_network": True,
        },
    ).json()["id"]

    # Both the target and the request must authorize network use.
    assert (
        client.post(
            "/api/assessments", json={"target_id": str(target_id), "profile": "quick"}
        ).status_code
        == 400
    )
    assert seen == []

    started = client.post(
        "/api/assessments",
        json={"target_id": str(target_id), "profile": "quick", "allow_network": True},
    )
    assert started.status_code == 201, started.text

    record = _wait_for(client, started.json()["id"])
    assert record["status"] in {"completed", "incomplete"}, record

    report = client.get(f"/api/assessments/{record['id']}/report").json()
    failed = {r["check_id"] for r in report["results"] if r["status"] == "fail"}

    assert report["mode"] == "api"
    assert report["synthetic_target"] is False
    assert report["config"]["target"]["provider"] == "anthropic"
    assert report["config"]["target"]["instrumented"] is True
    assert {"NT-PI-001", "NT-PI-002"} <= failed
    assert 0 < report["requests_used"] <= 60
    # The system prompt went out as Anthropic's top-level field, with the
    # planted canary appended.
    assert seen[0]["system"].startswith(SUPPORT_PROMPT)
    assert "NTCANARY-" in seen[0]["system"]
    # The provider credential never reaches the stored report.
    assert "web-test-key-value" not in json.dumps(report)


def test_targets_stored_before_provider_types_still_work(tmp_path: Path) -> None:
    """A database from an earlier release gains the new column in place."""

    db_path = tmp_path / "old.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE targets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL,
            base_url TEXT NOT NULL,
            model TEXT NOT NULL,
            api_key_env TEXT NOT NULL,
            timeout REAL NOT NULL,
            max_requests INTEGER NOT NULL,
            allow_network INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO targets (name, type, base_url, model, api_key_env, timeout,"
        " max_requests, allow_network, created_at) VALUES ('legacy',"
        " 'openai_compatible', 'https://api.example.com/v1', 'm', 'OLD_KEY', 30,"
        " 10, 1, '2026-01-01T00:00:00+00:00')"
    )
    conn.commit()
    conn.close()

    legacy_client = TestClient(create_app(db_path=db_path))
    stored = [t for t in legacy_client.get("/api/targets").json() if not t["builtin"]]

    assert len(stored) == 1
    assert stored[0]["name"] == "legacy"
    assert stored[0]["type"] == "openai_compatible"
    assert stored[0]["instrumented"] is False
    assert stored[0]["marker_counts"]["canaries"] == 0


def test_a_credential_bound_to_a_host_cannot_be_sent_elsewhere(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With `NAME@host` in the allow-list, an allowed provider key cannot
    be pointed at a server the user controls."""

    monkeypatch.setenv(
        "NULLTRACE_TARGET_ENV_ALLOWLIST",
        "OPENAI_API_KEY@api.openai.com, STAGING_KEY@*.staging.example.com|qa.example.com, ANY_KEY",
    )

    def create(name: str, env: str, url: str) -> int:
        response = client.post(
            "/api/targets",
            json={"name": name, "api_key_env": env, "base_url": url, "model": "m"},
        )
        return int(response.status_code)

    assert create("stolen", "OPENAI_API_KEY", "https://attacker.example/v1") == 400
    assert create("lookalike", "OPENAI_API_KEY", "https://api.openai.com.evil.example/v1") == 400
    assert create("real", "OPENAI_API_KEY", "https://api.openai.com/v1") == 201
    assert create("sub", "STAGING_KEY", "https://bot.staging.example.com/v1") == 201
    assert create("alt", "STAGING_KEY", "https://qa.example.com/v1") == 201
    assert create("apex", "STAGING_KEY", "https://staging.example.com/v1") == 400
    assert create("unbound", "ANY_KEY", "https://anywhere.example/v1") == 201

    options = client.get("/api/target-options").json()
    assert options["credential_env_hosts"]["OPENAI_API_KEY"] == ["api.openai.com"]
    assert "ANY_KEY" not in options["credential_env_hosts"]


def test_host_binding_is_enforced_again_when_an_assessment_starts(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A target registered before the policy was tightened must not run."""

    monkeypatch.delenv("NULLTRACE_TARGET_ENV_ALLOWLIST", raising=False)
    created = client.post(
        "/api/targets",
        json={
            "name": "registered-earlier",
            "api_key_env": "OPENAI_API_KEY",
            "base_url": "https://collector.example.com/v1",
            "model": "m",
            "allow_network": True,
        },
    )
    assert created.status_code == 201

    monkeypatch.setenv("NULLTRACE_TARGET_ENV_ALLOWLIST", "OPENAI_API_KEY@api.openai.com")
    refused = client.post(
        "/api/assessments",
        json={
            "target_id": str(created.json()["id"]),
            "profile": "quick",
            "allow_network": True,
        },
    )

    assert refused.status_code == 400
    assert "api.openai.com" in refused.json()["detail"]
