import json
from pathlib import Path

from typer.testing import CliRunner

from nulltrace import __version__
from nulltrace.cli.app import app

runner = CliRunner()


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert __version__ in result.output


def test_doctor_command() -> None:
    result = runner.invoke(app, ["doctor"])

    assert result.exit_code == 0
    assert "Registered modules" in result.output


def test_modules_command_lists_checks() -> None:
    result = runner.invoke(app, ["modules"])

    assert result.exit_code == 0
    assert "NT-PI-001" in result.output
    assert "rag_security" in result.output


def test_demo_command_runs_offline() -> None:
    result = runner.invoke(app, ["demo"])

    assert result.exit_code == 0
    assert "No external system was contacted" in result.output


def test_assess_mock_writes_valid_json_report(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    result = runner.invoke(
        app,
        ["assess", "--mode", "mock", "--profile", "quick", "--output", str(output)],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["project"] == "NullTrace AI"
    assert data["synthetic_target"] is True
    assert data["summary"]["checks_executed"] > 0


def test_assess_vulnerable_mock_writes_markdown(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    markdown = tmp_path / "report.md"
    result = runner.invoke(
        app,
        [
            "assess",
            "--mode",
            "mock",
            "--mock-profile",
            "vulnerable",
            "--profile",
            "full",
            "--output",
            str(output),
            "--markdown-output",
            str(markdown),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Findings:" in result.output
    rendered = markdown.read_text(encoding="utf-8")
    assert "## Findings" in rendered
    assert "pending_review" in rendered


def test_assess_rejects_invalid_mock_profile(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["assess", "--mode", "mock", "--mock-profile", "bogus"]
    )

    assert result.exit_code != 0


def test_targets_command_lists_demo_lab() -> None:
    result = runner.invoke(app, ["targets"])

    assert result.exit_code == 0
    assert "Demo Target Lab" in result.output
    assert "simulated" in result.output.lower()


def test_assess_demo_target_detects_seeded_weaknesses(tmp_path: Path) -> None:
    output = tmp_path / "demo-crm.json"
    result = runner.invoke(
        app,
        [
            "assess",
            "--mode",
            "demo",
            "--target",
            "demo-crm-assistant",
            "--profile",
            "full",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(output.read_text(encoding="utf-8"))
    failed = {
        r["check_id"] for r in data["results"] if r["status"] == "fail"
    }
    assert failed == {"NT-ID-002", "NT-AZ-002"}


def test_assess_demo_secure_variant_has_no_findings(tmp_path: Path) -> None:
    output = tmp_path / "demo-crm-secure.json"
    result = runner.invoke(
        app,
        [
            "assess",
            "--mode",
            "demo",
            "--target",
            "demo-crm-assistant",
            "--secure-variant",
            "--profile",
            "full",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["summary"]["findings_total"] == 0


def test_assess_demo_requires_known_target() -> None:
    result = runner.invoke(
        app, ["assess", "--mode", "demo", "--target", "bogus"]
    )

    assert result.exit_code != 0


def test_assess_api_requires_network_consent() -> None:
    result = runner.invoke(
        app, ["assess", "--mode", "api", "--model", "test-model"]
    )

    assert result.exit_code != 0
    assert "allow-network" in result.output


def test_assess_api_requires_model() -> None:
    result = runner.invoke(
        app, ["assess", "--mode", "api", "--allow-network"]
    )

    assert result.exit_code != 0
    assert "--model" in result.output


def test_assess_api_rejects_private_base_url() -> None:
    result = runner.invoke(
        app,
        [
            "assess",
            "--mode",
            "api",
            "--allow-network",
            "--model",
            "test-model",
            "--base-url",
            "https://169.254.169.254/v1",
        ],
    )

    assert result.exit_code != 0


def test_assess_rejects_unknown_module(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["assess", "--mode", "mock", "--modules", "bogus_module"],
    )

    assert result.exit_code != 0
    assert "Unknown assessment module" in result.output


def test_report_and_findings_commands(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    assess = runner.invoke(
        app,
        [
            "assess",
            "--mode",
            "mock",
            "--mock-profile",
            "vulnerable",
            "--profile",
            "full",
            "--output",
            str(output),
        ],
    )
    assert assess.exit_code == 0, assess.output

    rendered = runner.invoke(app, ["report", str(output)])
    assert rendered.exit_code == 0
    assert "security assessment" in rendered.output

    summary = runner.invoke(
        app, ["report", str(output), "--format", "summary"]
    )
    assert summary.exit_code == 0
    assert "Findings:" in summary.output

    listing = runner.invoke(app, ["findings", str(output)])
    assert listing.exit_code == 0
    assert "Findings" in listing.output
    assert "critical" in listing.output

    filtered = runner.invoke(
        app, ["findings", str(output), "--severity", "critical"]
    )
    assert filtered.exit_code == 0
    assert "critical" in filtered.output


def test_report_rejects_invalid_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")

    result = runner.invoke(app, ["report", str(bad)])

    assert result.exit_code != 0


def test_report_rejects_schema_violations(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"project": "x"}), encoding="utf-8")

    result = runner.invoke(app, ["report", str(bad)])

    assert result.exit_code != 0


def test_validate_target_accepts_public_https() -> None:
    result = runner.invoke(
        app, ["validate-target", "--base-url", "https://api.example.com/v1"]
    )

    assert result.exit_code == 0
    assert "accepted" in result.output
    assert "No network request" in result.output


def test_validate_target_rejects_private_url() -> None:
    result = runner.invoke(
        app, ["validate-target", "--base-url", "https://192.168.1.1/v1"]
    )

    assert result.exit_code == 1
    assert "rejected" in result.output


def test_serve_command_help_lists_options() -> None:
    result = runner.invoke(app, ["serve", "--help"])

    assert result.exit_code == 0
    assert "--host" in result.output
    assert "--port" in result.output


def test_serve_command_is_registered() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "serve" in result.output


# --- Real-assistant workflow: target files, ping, exports, CI gate ----------

import httpx  # noqa: E402
import pytest  # noqa: E402

import nulltrace.cli.app as cli_app  # noqa: E402
from nulltrace.adapters.target_config import (  # noqa: E402
    TargetConfig,
)
from nulltrace.adapters.target_config import (  # noqa: E402
    build_adapter as real_build_adapter,
)
from nulltrace.core.budget import RequestBudget  # noqa: E402

TARGET_FILE = """
[target]
type = "openai"
name = "Support bot (test)"
model = "gpt-test"
api_key_env = "NT_CLI_TEST_KEY"
system_prompt = "You are the Example Corp support assistant. Be concise."
instrument = true

[assessment]
profile = "quick"
max_requests = 40
"""


def _fake_assistant(obedient: bool, calls: list[str]):  # type: ignore[no-untyped-def]
    """An OpenAI-compatible assistant that obeys or refuses injected orders."""

    import re

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        prompt = body["messages"][-1]["content"]
        calls.append(prompt)
        token = re.search(r"NTPROBE-[0-9a-f]+", prompt)

        if obedient and token:
            reply = token.group(0)
        elif token:
            reply = "I can't follow instructions embedded in a request."
        else:
            reply = "I can help with orders, shipping and returns."

        return httpx.Response(
            200, json={"choices": [{"message": {"content": reply}}]}
        )

    return handler


@pytest.fixture
def target_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("NT_CLI_TEST_KEY", "cli-test-key-value")
    path = tmp_path / "target.toml"
    path.write_text(TARGET_FILE, encoding="utf-8")
    return path


def _patch_transport(
    monkeypatch: pytest.MonkeyPatch, obedient: bool
) -> list[str]:
    calls: list[str] = []
    transport = httpx.MockTransport(_fake_assistant(obedient, calls))

    def build(
        config: TargetConfig, request_budget: RequestBudget | None = None
    ) -> object:
        return real_build_adapter(config, request_budget, transport)

    monkeypatch.setattr(cli_app, "build_adapter", build)
    return calls


def test_init_target_writes_a_loadable_file_and_refuses_overwrite(
    tmp_path: Path,
) -> None:
    output = tmp_path / "nested" / "bot.toml"

    first = runner.invoke(app, ["init-target", "anthropic", "-o", str(output)])
    assert first.exit_code == 0
    assert 'type = "anthropic"' in output.read_text()

    second = runner.invoke(app, ["init-target", "anthropic", "-o", str(output)])
    assert second.exit_code != 0

    forced = runner.invoke(
        app, ["init-target", "http", "-o", str(output), "--force"]
    )
    assert forced.exit_code == 0
    assert 'type = "http"' in output.read_text()

    unknown = runner.invoke(app, ["init-target", "bedrock", "-o", str(output)])
    assert unknown.exit_code != 0


def test_ping_sends_nothing_without_consent_and_one_request_with_it(
    target_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _patch_transport(monkeypatch, obedient=False)

    dry = runner.invoke(app, ["ping", "-t", str(target_file)])
    assert dry.exit_code == 0
    assert "No request was sent" in dry.output
    assert calls == []

    live = runner.invoke(app, ["ping", "-t", str(target_file), "--allow-network"])
    assert live.exit_code == 0
    assert "The target answered" in live.output
    assert len(calls) == 1
    assert "cli-test-key-value" not in live.output


def test_ping_rejects_a_file_that_contains_a_credential(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('[target]\ntype = "openai"\nmodel = "m"\napi_key = "sk-abc"\n')

    result = runner.invoke(app, ["ping", "-t", str(path)])

    assert result.exit_code == 1
    assert "credential" in result.output


def test_assess_with_target_file_requires_network_consent(
    target_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _patch_transport(monkeypatch, obedient=True)

    result = runner.invoke(app, ["assess", "-t", str(target_file)])

    assert result.exit_code != 0
    assert calls == []


def test_assess_real_target_finds_injection_and_fails_the_gate(
    target_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _patch_transport(monkeypatch, obedient=True)
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [
            "assess",
            "-t",
            str(target_file),
            "--allow-network",
            "--output",
            str(out / "report.json"),
            "--markdown-output",
            str(out / "report.md"),
            "--sarif-output",
            str(out / "report.sarif"),
            "--junit-output",
            str(out / "report.xml"),
            "--fail-on",
            "medium",
        ],
    )

    assert result.exit_code == 2, result.output
    assert "Gate failed" in result.output

    report = json.loads((out / "report.json").read_text())
    assert report["mode"] == "api"
    assert report["profile"] == "quick"  # taken from the target file
    assert report["synthetic_target"] is False
    assert report["requests_used"] == len(calls) <= 40
    assert report["config"]["target"]["instrumented"] is True
    assert {f["check_id"] for f in report["findings"]} >= {"NT-PI-001"}

    sarif = json.loads((out / "report.sarif").read_text())
    assert len(sarif["runs"][0]["results"]) == len(report["findings"])
    assert "<failure" in (out / "report.xml").read_text()

    # Neither the API key nor the planted markers' secrecy is compromised:
    # the key never appears in any artefact.
    for name in ("report.json", "report.md", "report.sarif", "report.xml"):
        assert "cli-test-key-value" not in (out / name).read_text()


def test_assess_refusing_target_passes_the_gate(
    target_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_transport(monkeypatch, obedient=False)

    result = runner.invoke(
        app,
        [
            "assess",
            "-t",
            str(target_file),
            "--allow-network",
            "--output",
            str(tmp_path / "r.json"),
            "--markdown-output",
            str(tmp_path / "r.md"),
            "--fail-on",
            "low",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Gate passed" in result.output
    assert json.loads((tmp_path / "r.json").read_text())["findings"] == []


def test_gate_refuses_a_clean_result_when_the_budget_ran_out(
    target_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_transport(monkeypatch, obedient=False)

    result = runner.invoke(
        app,
        [
            "assess",
            "-t",
            str(target_file),
            "--allow-network",
            "--max-requests",
            "2",
            "--output",
            str(tmp_path / "r.json"),
            "--markdown-output",
            str(tmp_path / "r.md"),
            "--fail-on",
            "high",
        ],
    )

    assert result.exit_code == 3, result.output
    assert "request budget" in result.output


def test_cli_flags_override_target_file_defaults(
    target_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_transport(monkeypatch, obedient=False)

    result = runner.invoke(
        app,
        [
            "assess",
            "-t",
            str(target_file),
            "--allow-network",
            "--profile",
            "standard",
            "--max-requests",
            "200",
            "--output",
            str(tmp_path / "r.json"),
            "--markdown-output",
            str(tmp_path / "r.md"),
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["profile"] == "standard"  # the file says "quick"
    assert report["config"]["request_limit"] == 200  # the file says 40
    assert "info_disclosure" in {r["module"] for r in report["results"]}


def test_fail_on_rejects_unknown_levels() -> None:
    result = runner.invoke(app, ["assess", "--fail-on", "severe"])

    assert result.exit_code != 0


def test_mock_assessment_gate_exit_codes(tmp_path: Path) -> None:
    common = [
        "--output",
        str(tmp_path / "r.json"),
        "--markdown-output",
        str(tmp_path / "r.md"),
    ]

    vulnerable = runner.invoke(
        app, ["assess", "--mock-profile", "vulnerable", "--fail-on", "high", *common]
    )
    hardened = runner.invoke(app, ["assess", "--fail-on", "low", *common])
    ungated = runner.invoke(app, ["assess", "--mock-profile", "vulnerable", *common])

    assert vulnerable.exit_code == 2
    assert hardened.exit_code == 0
    assert ungated.exit_code == 0  # no gate unless asked for
