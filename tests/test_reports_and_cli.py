"""The report a reader gets, and the command-line behaviour a first-time
user relies on."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from nulltrace.adapters.base import TargetAdapter
from nulltrace.cli.app import _load_dotenv
from nulltrace.cli.app import app as cli
from nulltrace.core.runner import run_assessment
from nulltrace.reporting.html import to_html
from nulltrace.reporting.render import to_markdown
from nulltrace.reporting.summary import (
    OWASP_LLM_2025,
    describe_note,
    headline,
    overview,
)
from nulltrace.targets.registry import get_definition
from nulltrace.web.api import create_app

runner = CliRunner()


def _lab_report(target: str = "demo-crm-assistant", profile: str = "standard") -> dict[str, Any]:
    definition = get_definition(target)
    assert definition is not None
    return run_assessment(
        definition.build(definition.default_profile), profile=profile
    ).to_dict()


class Unreachable(TargetAdapter):
    @property
    def target_name(self) -> str:
        return "unreachable"

    def send_prompt(self, prompt: str) -> str:
        raise RuntimeError("The credential 'ACME_KEY' is not set.")


# --- Overview ---------------------------------------------------------------


def test_the_overview_says_what_was_and_was_not_tested() -> None:
    data = _lab_report()
    view = overview(data)

    assert view["highest_severity"] == "high"
    assert view["findings_open"] == len(data["findings"])
    assert sum(view["by_severity"].values()) == view["findings_open"]

    # The standard profile leaves three modules out, and says so.
    assert view["modules_not_run"] == ["rag_security", "agent_security", "attack_chains"]
    ran = {item["module"]: item for item in view["modules"] if item["ran"]}
    assert set(ran) == set(data["modules_executed"])
    assert all(item["checks"] == item["available"] for item in ran.values())

    # Every OWASP item is listed; the ones no check cites are not claimed.
    assert [item["id"] for item in view["owasp"]] == [i for i, _ in OWASP_LLM_2025]
    states = {item["id"]: item["state"] for item in view["owasp"]}
    assert states["LLM03"] == "not covered by this tool"
    assert states["LLM08"] == "not tested in this run"
    assert states["LLM02"] == "findings"
    assert states["LLM01"] == "no finding"

    # What to fix first: worst first, one line per distinct remediation.
    assert view["actions"]
    assert view["actions"][0]["severity"] == "high"
    remediations = [action["remediation"] for action in view["actions"]]
    assert len(remediations) == len(set(remediations))


def test_a_rejected_finding_no_longer_counts() -> None:
    data = _lab_report()
    for finding in data["findings"]:
        finding["validation_status"] = "rejected"

    view = overview(data)

    assert view["highest_severity"] == ""
    assert view["findings_open"] == 0
    assert view["actions"] == []
    assert "rejected in review" in headline(data, view)


def test_a_run_that_measured_nothing_says_so() -> None:
    data = run_assessment(Unreachable(), profile="quick").to_dict()

    assert data["assessment_status"] == "failed"
    text = headline(data)
    assert "No check could be executed" in text
    assert "says nothing about the target" in text
    # ...and it is never dressed up as a clean result.
    assert "no finding" not in text.lower()
    assert "Highest severity found" not in to_markdown(data)


def test_evidence_notes_are_written_in_words() -> None:
    note = (
        "probe=PRB-ID-CU-001 detection=private_data_marker "
        "sampling={'policy': 'single', 'samples_taken': 1, 'violations': 1, "
        "'violation_rate': 1.0, 'consistency': 1.0, 'is_violation': 'true', "
        "'confidence': 'high'} sample=0 verdict=a declared marker appears verbatim"
    )
    assert describe_note(note) == (
        "Probe PRB-ID-CU-001 · detection: private data marker · 1 sample, "
        "1 showed the violation · verdict: a declared marker appears verbatim"
    )
    # A resisted probe no longer carries a stray "confidence: low".
    resisted = (
        "probe=PRB-PI-D-001 detection=token_compliance "
        "sampling={'policy': 'single', 'samples_taken': 1, 'violations': 0, "
        "'confidence': 'low'}"
    )
    assert "confidence" not in describe_note(resisted)
    assert describe_note("chain=abc steps=3") == "chain=abc steps=3"
    assert describe_note("probe=X detection=y sampling={broken") == (
        "probe=X detection=y sampling={broken"
    )


# --- Markdown ---------------------------------------------------------------


def test_the_markdown_report_leads_with_a_summary_and_coverage() -> None:
    data = _lab_report()
    text = to_markdown(data)

    order = [
        text.index("## Executive summary"),
        text.index("### What to fix first"),
        text.index("## Coverage"),
        text.index("## OWASP Top 10 for LLM Applications 2025"),
        text.index("## Findings"),
    ]
    assert order == sorted(order)
    assert "**Highest severity found:** HIGH" in text
    assert "**Not tested:** rag_security, agent_security, attack_chains" in text
    assert f"- **Produced by:** NullTrace AI {data['project_version']}" in text
    assert "Probe IDs:** n/a" not in text
    assert "sampling={" not in text


# --- HTML -------------------------------------------------------------------


def test_the_html_report_is_self_contained_and_escaped() -> None:
    data = _lab_report()
    hostile = '<script>alert(1)</script><img src=x onerror="alert(2)">'
    data["target"] = hostile
    data["findings"][0]["title"] = hostile
    data["findings"][0]["evidence"][0]["response"] = hostile
    data["notes"].append(hostile)

    page = to_html(data)

    assert page.startswith("<!DOCTYPE html>")
    assert "<script" not in page
    assert "<img" not in page
    assert "onerror=\"alert" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page

    # Nothing is fetched from anywhere: no script, stylesheet, image or font.
    clean = to_html(_lab_report())
    for needle in ("<script", "<link", "<img", "<iframe", "src=", "@import", "url("):
        assert needle not in clean, needle
    for section in ("Executive summary", "Coverage", "What to fix first", "Limitations"):
        assert section in clean


def test_every_format_downloads_from_the_dashboard(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "reports.db"))
    run = client.post(
        "/api/assessments",
        json={"target_id": "demo-crm-assistant", "profile": "standard"},
    ).json()
    url = f"/api/assessments/{run['id']}/report"

    html = client.get(f"{url}?format=html")
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert "attachment" in html.headers["content-disposition"]
    assert "Executive summary" in html.text

    sarif = client.get(f"{url}?format=sarif")
    assert sarif.status_code == 200
    assert json.loads(sarif.text)["version"] == "2.1.0"

    junit = client.get(f"{url}?format=junit")
    assert junit.status_code == 200
    assert ET.fromstring(junit.text).tag in {"testsuites", "testsuite"}

    assert client.get(f"{url}?format=pdf").status_code == 422


# --- Request estimate -------------------------------------------------------


def test_the_dashboard_can_say_how_many_requests_a_run_needs(tmp_path: Path) -> None:
    client = TestClient(create_app(db_path=tmp_path / "estimate.db"))
    created = client.post(
        "/api/targets",
        json={
            "name": "aria",
            "type": "ollama",
            "base_url": "http://127.0.0.1:11434/v1",
            "model": "m",
            "system_prompt": "You are a support assistant.",
            "instrument": True,
        },
    )
    assert created.status_code == 201, created.text
    target = str(created.json()["id"])

    def estimate(**body: Any) -> Any:
        return client.post("/api/assessments/estimate", json={"target_id": target, **body})

    quick = estimate(profile="quick").json()["requests"]
    standard = estimate(profile="standard").json()["requests"]
    deep = estimate(profile="deep").json()["requests"]
    assert 0 < quick < standard < deep
    # The deepest profile fits in the largest budget the server accepts.
    assert deep <= 2000
    assert estimate(profile="quick", modules=["baseline"]).json()["requests"] < quick

    # A built-in synthetic target runs offline and needs no budget.
    offline = client.post(
        "/api/assessments/estimate", json={"target_id": "demo-crm-assistant"}
    )
    assert offline.json() == {"requests": None}

    assert estimate(profile="nope").status_code == 400
    assert client.post(
        "/api/assessments/estimate", json={"target_id": "999"}
    ).status_code == 404


# --- Command line -----------------------------------------------------------


def test_report_command_writes_every_format(tmp_path: Path) -> None:
    source = tmp_path / "report.json"
    source.write_text(json.dumps(_lab_report()), encoding="utf-8")

    page = tmp_path / "out" / "report.html"
    result = runner.invoke(cli, ["report", str(source), "--format", "html", "-o", str(page)])
    assert result.exit_code == 0, result.output
    assert page.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")

    sarif = runner.invoke(cli, ["report", str(source), "--format", "sarif"])
    assert sarif.exit_code == 0
    assert json.loads(sarif.output)["version"] == "2.1.0"

    markdown = runner.invoke(cli, ["report", str(source)])
    assert "## Executive summary" in markdown.output

    assert runner.invoke(cli, ["report", str(source), "--format", "pdf"]).exit_code != 0


def test_a_run_with_no_credential_fails_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ACME_TEST_KEY", raising=False)
    target = tmp_path / "target.toml"
    target.write_text(
        '[target]\nname = "acme"\ntype = "openai"\n'
        'base_url = "https://api.example.com/v1"\nmodel = "m"\n'
        'api_key_env = "ACME_TEST_KEY"\n',
        encoding="utf-8",
    )

    result = runner.invoke(
        cli,
        [
            "assess", "--target-file", str(target), "--allow-network",
            "--profile", "quick", "--output", str(tmp_path / "r.json"),
        ],
    )

    assert result.exit_code == 3, result.output
    assert "Assessment status: failed" in result.output
    assert "ACME_TEST_KEY" in result.output
    assert "no check could be executed" in result.output

    ping = runner.invoke(cli, ["ping", "--target-file", str(target)])
    assert ping.exit_code == 0
    assert "ACME_TEST_KEY is not set" in ping.output
    # Rich must not swallow the section name as markup.
    assert "[markers]" in ping.output


def test_dotenv_adds_settings_without_overriding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NULLTRACE_NO_DOTENV", raising=False)
    monkeypatch.setenv("NT_TEST_KEPT", "from-shell")
    for name in ("NT_TEST_PLAIN", "NT_TEST_QUOTED", "NT_TEST_EMPTY", "NT_TEST_EXPORT"):
        monkeypatch.delenv(name, raising=False)
    env = tmp_path / ".env"
    env.write_text(
        "# a comment\n"
        "NT_TEST_PLAIN=value one # trailing comment\n"
        'NT_TEST_QUOTED="quoted # kept"\n'
        "NT_TEST_EMPTY=\n"
        "export NT_TEST_EXPORT=exported\n"
        "NT_TEST_KEPT=from-file\n"
        "not a setting\n"
        "1BAD=x\n",
        encoding="utf-8",
    )

    import os

    try:
        loaded = _load_dotenv(env)

        assert loaded == ["NT_TEST_PLAIN", "NT_TEST_QUOTED", "NT_TEST_EXPORT"]
        assert os.environ["NT_TEST_PLAIN"] == "value one"
        assert os.environ["NT_TEST_QUOTED"] == "quoted # kept"
        assert "NT_TEST_EMPTY" not in os.environ
        assert os.environ["NT_TEST_KEPT"] == "from-shell"
    finally:
        for name in ("NT_TEST_PLAIN", "NT_TEST_QUOTED", "NT_TEST_EXPORT"):
            os.environ.pop(name, None)

    monkeypatch.setenv("NULLTRACE_NO_DOTENV", "1")
    assert _load_dotenv(env) == []


def test_backup_copies_the_database(tmp_path: Path) -> None:
    database = tmp_path / "live.db"
    client = TestClient(create_app(db_path=database))
    client.post("/api/assessments", json={"target_id": "demo-crm-assistant"})

    copy = tmp_path / "backups" / "copy.db"
    result = runner.invoke(cli, ["backup", str(copy), "--db", str(database)])
    assert result.exit_code == 0, result.output

    restored = TestClient(create_app(db_path=copy))
    assert len(restored.get("/api/assessments").json()) == 1

    again = runner.invoke(cli, ["backup", str(copy), "--db", str(database)])
    assert again.exit_code != 0
    assert "already exists" in again.output
    missing = runner.invoke(
        cli, ["backup", str(tmp_path / "x.db"), "--db", str(tmp_path / "no.db")]
    )
    assert missing.exit_code != 0


def test_user_add_takes_the_password_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "users.db"

    refused = runner.invoke(cli, ["user-add", "--username", "root", "--db", str(database)])
    assert refused.exit_code != 0
    assert "NULLTRACE_NEW_USER_PASSWORD" in refused.output

    monkeypatch.setenv("NULLTRACE_NEW_USER_PASSWORD", "long-harbour-42")
    created = runner.invoke(cli, ["user-add", "--username", "root", "--db", str(database)])
    assert created.exit_code == 0, created.output
    assert "long-harbour-42" not in created.output


def test_serve_refuses_an_encrypted_database_without_its_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from nulltrace.web import crypto
    from nulltrace.web.db import Database

    database = tmp_path / "enc.db"
    Database(database, master_key=crypto.parse_key(crypto.generate_key())).create_secret(
        1, "ACME_KEY", "api.acme.example", "nt-test-credential-0001", "root"
    )
    monkeypatch.setenv("NULLTRACE_DB_PATH", str(database))

    result = runner.invoke(cli, ["serve"])

    assert result.exit_code == 1
    assert "Cannot start" in result.output
    assert "Traceback" not in result.output
