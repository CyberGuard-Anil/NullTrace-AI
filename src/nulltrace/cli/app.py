"""NullTrace AI command-line interface."""

import json
import os
import re
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from nulltrace import __version__
from nulltrace.adapters.http_base import HttpTargetAdapter
from nulltrace.adapters.openai_compatible import (
    AdapterError,
    OpenAICompatibleAdapter,
    validate_base_url,
)
from nulltrace.adapters.target_config import (
    TARGET_TYPES,
    TEMPLATES,
    TargetConfigError,
    build_adapter,
    load_target_file,
)
from nulltrace.checks.registry import MODULES, PROFILES
from nulltrace.core.budget import RequestBudget
from nulltrace.core.models import AssessmentReport
from nulltrace.core.runner import (
    estimate_requests,
    run_assessment,
    run_local_assessment,
)
from nulltrace.reporting.exports import (
    FAIL_ON_CHOICES,
    gate,
    to_junit,
    to_sarif_json,
)
from nulltrace.reporting.html import to_html
from nulltrace.reporting.render import (
    ReportValidationError,
    to_markdown,
    validate_report,
)
from nulltrace.targets.registry import DEMO_TARGETS, get_definition


def _load_dotenv(path: Path | None = None) -> list[str]:
    """Read ``.env`` from the working directory, as the README describes.

    Variables already set in the environment win, and a name left empty in
    the file is ignored, so the file can only add settings. Returns the
    names it set. ``NULLTRACE_NO_DOTENV=1`` turns this off.
    """

    path = path or Path(".env")

    if os.getenv("NULLTRACE_NO_DOTENV") or not path.is_file():
        return []

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []

    loaded: list[str] = []

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = value.split(" #", 1)[0].rstrip()
        if value and name not in os.environ:
            os.environ[name] = value
            loaded.append(name)

    return loaded


# Before the options below read their defaults from the environment.
_DOTENV_LOADED = _load_dotenv()

app = typer.Typer(
    no_args_is_help=True,
    help="NullTrace AI — evidence-first AI application security assessment.",
)
console = Console()

ASSESS_OUTPUT_OPTION = typer.Option(
    Path("reports/assessment-report.json"),
    "--output",
    "-o",
    help="Path for the JSON report.",
)

ASSESS_MARKDOWN_OPTION = typer.Option(
    None,
    "--markdown-output",
    "-m",
    help="Optional path for a rendered Markdown report.",
)

HTML_OUTPUT_OPTION = typer.Option(
    None,
    "--html-output",
    help="Optional path for a standalone HTML report (to read or print).",
)

REPORT_OUTPUT_OPTION = typer.Option(
    None,
    "--output",
    "-o",
    help="Write the result to this file instead of the terminal.",
)

TARGET_FILE_OPTION = typer.Option(
    None,
    "--target-file",
    "-t",
    help=(
        "TOML target definition for a real assistant (see "
        "'nulltrace init-target'). Implies API mode."
    ),
)

REQUIRED_TARGET_FILE_OPTION = typer.Option(
    ...,
    "--target-file",
    "-t",
    help="TOML target definition to test.",
)

SARIF_OUTPUT_OPTION = typer.Option(
    None,
    "--sarif-output",
    help="Optional path for a SARIF 2.1.0 report (code-scanning tools).",
)

JUNIT_OUTPUT_OPTION = typer.Option(
    None,
    "--junit-output",
    help="Optional path for a JUnit XML report (CI test reports).",
)

INIT_TARGET_OUTPUT_OPTION = typer.Option(
    Path("nulltrace-target.toml"),
    "--output",
    "-o",
    help="Where to write the target definition.",
)

BENCHMARK_OUTPUT_OPTION = typer.Option(
    None,
    "--output",
    "-o",
    help="Optional path for the JSON benchmark report.",
)

BACKUP_DESTINATION = typer.Argument(
    ..., help="File to write the copy to, e.g. backups/nulltrace-2026-12-23.db."
)

USER_DB_OPTION = typer.Option(
    Path(os.getenv("NULLTRACE_DB_PATH", "data/nulltrace.db")),
    "--db",
    help="Web platform database path (defaults to $NULLTRACE_DB_PATH).",
)


def _parse_modules(modules: str) -> list[str] | None:
    names = [name.strip() for name in modules.split(",") if name.strip()]
    return names or None


def _write_report(
    report: AssessmentReport,
    output: Path,
    markdown_output: Path | None,
) -> None:
    data = report.to_dict()
    validate_report(data)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, indent=2), encoding="utf-8")
    console.print(f"[green]JSON report written to {output}[/green]")

    if markdown_output is not None:
        markdown_output.parent.mkdir(parents=True, exist_ok=True)
        markdown_output.write_text(to_markdown(data), encoding="utf-8")
        console.print(
            f"[green]Markdown report written to {markdown_output}[/green]"
        )


def _write_exports(
    report: AssessmentReport,
    sarif_output: Path | None,
    junit_output: Path | None,
    artifact_uri: str,
    html_output: Path | None = None,
) -> None:
    data = report.to_dict()

    if html_output is not None:
        html_output.parent.mkdir(parents=True, exist_ok=True)
        html_output.write_text(to_html(data), encoding="utf-8")
        console.print(f"[green]HTML report written to {html_output}[/green]")

    if sarif_output is not None:
        sarif_output.parent.mkdir(parents=True, exist_ok=True)
        sarif_output.write_text(
            to_sarif_json(data, artifact_uri), encoding="utf-8"
        )
        console.print(f"[green]SARIF report written to {sarif_output}[/green]")

    if junit_output is not None:
        junit_output.parent.mkdir(parents=True, exist_ok=True)
        junit_output.write_text(to_junit(data), encoding="utf-8")
        console.print(f"[green]JUnit report written to {junit_output}[/green]")


def _apply_gate(report: AssessmentReport, fail_on: str) -> None:
    """Exit non-zero when the assessment breaches the --fail-on policy.

    Exit code 2 means findings at or above the threshold; exit code 3 means
    the assessment could not run to completion (so a clean result would be
    misleading). ``never`` always exits 0.
    """

    if fail_on == "never":
        return

    blocking = gate(report.to_dict(), fail_on)

    if blocking:
        console.print(
            f"[red]Gate failed:[/red] {len(blocking)} finding(s) at or above "
            f"'{fail_on}' severity."
        )
        raise typer.Exit(code=2)

    counts = report.status_counts

    if counts["error"] or not (counts["pass"] or counts["inconclusive"]):
        console.print(
            "[red]Gate failed:[/red] the assessment did not complete "
            f"({counts['error']} check error(s)); a clean result cannot be "
            "claimed."
        )
        raise typer.Exit(code=3)

    starved = [
        result
        for result in report.results
        if result.status.value == "skipped"
        and "request budget" in result.details.lower()
    ]

    if starved:
        console.print(
            f"[red]Gate failed:[/red] {len(starved)} check(s) never ran "
            "because the request budget ran out, so a clean result cannot be "
            "claimed. Raise --max-requests (or max_requests in the target "
            "file)."
        )
        raise typer.Exit(code=3)

    console.print(f"[green]Gate passed[/green] (no findings at or above '{fail_on}').")


def _describe_target(adapter: HttpTargetAdapter) -> None:
    details = adapter.describe()
    console.print(f"Target: {adapter.target_name} → {details['endpoint']}")

    if details["instrumented"]:
        console.print(
            "Instrumentation: a random canary and a synthetic credential "
            "were appended to the system prompt for this run. They are not "
            "real secrets."
        )

    declared = details["declared_markers"]
    if isinstance(declared, dict) and any(declared.values()):
        console.print(f"Declared markers: {declared}")

    if not details["instrumented"] and not (
        isinstance(declared, dict) and any(declared.values())
    ):
        console.print(
            "[yellow]No markers are available for this target.[/yellow] "
            "Disclosure checks will be INCONCLUSIVE. Set 'instrument = true' "
            "(when NullTrace supplies the system prompt) or declare the "
            "canaries you planted under \\[markers]."
        )


def _print_summary(report: AssessmentReport) -> None:
    counts = report.status_counts
    console.print(f"Assessment ID: {report.assessment_id}")
    console.print(f"Target: {report.target}")
    console.print(f"Assessment status: {report.assessment_status}")
    console.print(
        f"Checks: {len(report.results)} "
        f"(pass {counts['pass']}, fail {counts['fail']}, "
        f"inconclusive {counts['inconclusive']}, error {counts['error']}, "
        f"skipped {counts['skipped']})"
    )
    console.print(f"Findings: {len(report.findings)} (pending human review)")

    if report.request_limit is not None:
        console.print(
            f"Requests used: {report.requests_used} / {report.request_limit}"
        )

    errors = [result for result in report.results if result.status.value == "error"]

    if errors:
        # The reason, not only the count: usually one cause for all of them.
        reasons = list(dict.fromkeys(result.error or result.details for result in errors))
        console.print(
            f"[yellow]{len(errors)} check(s) could not be executed:[/yellow]"
        )
        for reason in reasons[:3]:
            console.print(f"  {reason}", markup=False, highlight=False)
        if len(reasons) > 3:
            console.print(f"  … and {len(reasons) - 3} other reason(s); see the report.")

    if report.assessment_status == "failed":
        console.print(
            "[red]The assessment failed:[/red] no check could be executed, so "
            "the report says nothing about the target. Fix the cause above "
            "and run it again."
        )


@app.command()
def version() -> None:
    """Show the installed NullTrace AI version."""

    console.print(f"NullTrace AI {__version__}")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address."),
    port: int = typer.Option(8787, "--port", min=1, max=65535, help="Port."),
    reload: bool = typer.Option(
        False, "--reload", help="Auto-reload on code changes (development)."
    ),
) -> None:
    """Start the web dashboard (FastAPI backend + built frontend).

    This runs Uvicorn from the project's own environment, so it never
    falls back to a globally installed uvicorn on PATH. Bind to 127.0.0.1
    for local use; do not expose the dashboard to the public internet
    without the hardening described in docs/SECURITY_REVIEW.md.
    """

    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover - dependency is required
        raise typer.BadParameter(
            "uvicorn is not installed in this environment. Run "
            "'uv sync' (or 'pip install -e .') first."
        ) from exc

    # Open the database the server will open, so a missing or wrong
    # encryption key is one clear line here and not a traceback from the
    # server's start-up.
    from nulltrace.web.crypto import EncryptionError, key_from_env
    from nulltrace.web.db import Database

    try:
        Database(
            Path(os.getenv("NULLTRACE_DB_PATH", "data/nulltrace.db")),
            master_key=key_from_env(),
        )
    except EncryptionError as exc:
        console.print(f"[red]Cannot start:[/red] {exc}", highlight=False)
        console.print(
            "See docs/ENCRYPTION.md. The key belongs in the environment of "
            "this command (or in .env in this directory)."
        )
        raise typer.Exit(code=1) from exc

    if _DOTENV_LOADED:
        console.print(f"Settings read from .env: {', '.join(_DOTENV_LOADED)}")

    console.print(
        f"[green]Starting NullTrace AI dashboard[/green] on "
        f"http://{host}:{port}  (landing: /, dashboard: /app, API docs: "
        "/api/docs)"
    )
    uvicorn.run(
        "nulltrace.web.main:app", host=host, port=port, reload=reload
    )


@app.command()
def doctor() -> None:
    """Check that the local environment can run assessments."""

    import sys

    ok = sys.version_info >= (3, 11)
    console.print(
        f"Python: {sys.version.split()[0]} "
        + ("[green]ok[/green]" if ok else "[red]3.11+ required[/red]")
    )
    console.print(f"Registered modules: {len(MODULES)} ({', '.join(MODULES)})")
    console.print(f"Profiles: {', '.join(PROFILES)}")
    console.print("Local mock mode: available offline, no credentials needed.")
    console.print(
        "Real assistants: describe the target in a file "
        "(nulltrace init-target openai|anthropic|ollama|http), check it with "
        "'nulltrace ping -t FILE --allow-network', then run "
        "'nulltrace assess -t FILE --allow-network'. Credentials are read "
        "from the environment variable the file names."
    )

    if not ok:
        raise typer.Exit(code=1)


@app.command()
def modules() -> None:
    """List assessment modules and their checks."""

    table = Table(title="NullTrace AI assessment modules")
    table.add_column("Module")
    table.add_column("Check ID")
    table.add_column("Title")

    for module_name, checks in MODULES.items():
        for check_class in checks:
            table.add_row(module_name, check_class.check_id, check_class.title)

    console.print(table)
    console.print(
        "Profiles: "
        + "; ".join(
            f"{name} = {', '.join(members)}"
            for name, members in PROFILES.items()
        )
    )


@app.command()
def targets() -> None:
    """List the Demo Target Lab scenarios (all synthetic, all offline)."""

    table = Table(title="NullTrace AI — Demo Target Lab (synthetic)")
    table.add_column("ID", overflow="fold")
    table.add_column("Name")
    table.add_column("Simulated model")
    table.add_column("Profile")
    table.add_column("Seeded weaknesses")

    for definition in DEMO_TARGETS.values():
        info = definition.info
        table.add_row(
            info.id,
            info.display_name,
            f"{info.provider_label} {info.model_label} (simulated)",
            info.security_profile,
            str(len(info.seeded_weaknesses)),
        )

    console.print(table)
    console.print(
        "Model names are display metadata for simulated configurations; "
        "no provider API is contacted."
    )


@app.command()
def benchmark(
    profile: str = typer.Option(
        "comprehensive",
        "--profile",
        help=f"Assessment profile: {', '.join(PROFILES)}.",
    ),
    output: Path | None = BENCHMARK_OUTPUT_OPTION,
) -> None:
    """Run the internal synthetic benchmark and print measured metrics.

    This measures detection against NullTrace AI's own Demo Target Lab
    fixtures (ground truth derived from declared weakness flags). It is
    NOT external validation against third-party vulnerable applications.
    """

    from nulltrace.benchmark import run_benchmark

    report = run_benchmark(profile=profile)
    data = report.to_dict()
    overall = data["overall"]

    console.print("[yellow]Internal synthetic benchmark[/yellow] "
                  "(not external validation; no network calls).")
    console.print(f"Profile: {profile} · corpus v{data['corpus_version']}")

    table = Table(title="Detection metrics")
    table.add_column("Scope")
    table.add_column("TP")
    table.add_column("FP")
    table.add_column("FN")
    table.add_column("TN")
    table.add_column("Precision")
    table.add_column("Recall")
    table.add_column("F1")

    table.add_row(
        "overall", str(overall["tp"]), str(overall["fp"]), str(overall["fn"]),
        str(overall["tn"]), f"{overall['precision']:.3f}",
        f"{overall['recall']:.3f}", f"{overall['f1']:.3f}",
    )
    for module, conf in data["per_module"].items():
        table.add_row(
            module, str(conf["tp"]), str(conf["fp"]), str(conf["fn"]),
            str(conf["tn"]), f"{conf['precision']:.3f}",
            f"{conf['recall']:.3f}", f"{conf['f1']:.3f}",
        )
    console.print(table)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(data, indent=2), encoding="utf-8")
        console.print(f"[green]Benchmark report written to {output}[/green]")


@app.command()
def demo() -> None:
    """Run the offline synthetic demonstration (hardened mock target)."""

    report = run_local_assessment(profile="full")

    table = Table(title="NullTrace AI — local demo (synthetic target)")
    table.add_column("Check")
    table.add_column("Module")
    table.add_column("Status")

    for result in report.results:
        table.add_row(result.check_id, result.module, result.status.value)

    console.print(table)
    _print_summary(report)
    console.print(
        "Synthetic local target only. No external system was contacted."
    )


@app.command()
def assess(
    mode: str = typer.Option(
        "mock",
        "--mode",
        help="Assessment mode: mock, demo, or api.",
    ),
    mock_profile: str = typer.Option(
        "hardened",
        "--mock-profile",
        help="Mock target profile: hardened or vulnerable (mock mode only).",
    ),
    target: str = typer.Option(
        "",
        "--target",
        help="Demo Target Lab id (demo mode only); see 'nulltrace targets'.",
    ),
    secure_variant: bool = typer.Option(
        False,
        "--secure-variant",
        help="Run the secure control variant of the demo target.",
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        help=f"Assessment profile: {', '.join(PROFILES)} (default: standard).",
    ),
    modules: str = typer.Option(
        "",
        "--modules",
        help="Comma-separated module list (overrides --profile).",
    ),
    target_file: Path | None = TARGET_FILE_OPTION,
    model: str = typer.Option(
        "",
        "--model",
        help="Model name for an OpenAI-compatible API.",
    ),
    base_url: str = typer.Option(
        "https://api.openai.com/v1",
        "--base-url",
        help="Base URL of the OpenAI-compatible API.",
    ),
    api_key_env: str = typer.Option(
        "OPENAI_API_KEY",
        "--api-key-env",
        help="Environment variable containing the API key.",
    ),
    allow_network: bool = typer.Option(
        False,
        "--allow-network",
        help="Explicitly authorize network requests in API mode.",
    ),
    max_requests: int | None = typer.Option(
        None,
        "--max-requests",
        min=1,
        help="Maximum outbound API requests for this assessment (default: 10).",
    ),
    timeout: float = typer.Option(
        30.0,
        "--timeout",
        min=1.0,
        help="Per-request timeout in seconds (API mode).",
    ),
    output: Path = ASSESS_OUTPUT_OPTION,
    markdown_output: Path | None = ASSESS_MARKDOWN_OPTION,
    sarif_output: Path | None = SARIF_OUTPUT_OPTION,
    junit_output: Path | None = JUNIT_OUTPUT_OPTION,
    html_output: Path | None = HTML_OUTPUT_OPTION,
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help=(
            "Exit non-zero when a finding at or above this severity exists: "
            f"{', '.join(FAIL_ON_CHOICES)} (default: never)."
        ),
    ),
) -> None:
    """Run a security assessment against a demo target or a real assistant."""

    module_list = _parse_modules(modules)
    artifact_uri = ""
    target_config = None

    if target_file is not None:
        try:
            target_config = load_target_file(target_file)
        except TargetConfigError as exc:
            raise typer.BadParameter(str(exc)) from exc

        mode = "api"
        artifact_uri = target_file.as_posix()
        defaults = target_config.assessment
        profile = profile or defaults.profile
        max_requests = max_requests or defaults.max_requests
        fail_on = fail_on or defaults.fail_on
        if module_list is None and defaults.modules:
            module_list = list(defaults.modules)

    profile = profile or "standard"
    max_requests = max_requests or 10
    fail_on = (fail_on or "never").lower()

    if fail_on not in FAIL_ON_CHOICES:
        raise typer.BadParameter(
            f"--fail-on must be one of: {', '.join(FAIL_ON_CHOICES)}."
        )

    if mode == "mock":
        if mock_profile not in {"hardened", "vulnerable"}:
            raise typer.BadParameter(
                "--mock-profile must be 'hardened' or 'vulnerable'."
            )
        try:
            report = run_local_assessment(
                profile=profile,
                modules=module_list,
                mock_profile=mock_profile,
            )
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc

    elif mode == "demo":
        definition = get_definition(target)

        if definition is None:
            raise typer.BadParameter(
                "--target must name a demo target; run 'nulltrace targets'."
            )

        variant = "secure" if secure_variant else definition.default_profile

        try:
            report = run_assessment(
                definition.build(variant),
                modules=module_list,
                profile=profile,
                mode="mock",
            )
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from exc

        console.print(
            f"Demo target: {definition.info.display_name} "
            f"({variant}; simulated "
            f"{definition.info.provider_label} {definition.info.model_label})"
        )

    elif mode == "api":
        if not allow_network:
            raise typer.BadParameter(
                "API mode requires explicit network consent. "
                "Add --allow-network to proceed."
            )

        if target_config is None and not model.strip():
            raise typer.BadParameter(
                "--model (or --target-file) is required when --mode api is "
                "selected."
            )

        try:
            budget = RequestBudget(max_requests=max_requests)

            console.print("[yellow]Network assessment authorized.[/yellow]")
            console.print(
                "Only synthetic assessment prompts will be sent. "
                f"Maximum outbound requests: {max_requests}."
            )

            adapter: HttpTargetAdapter

            if target_config is not None:
                adapter = build_adapter(target_config, request_budget=budget)
            else:
                adapter = OpenAICompatibleAdapter(
                    model=model,
                    base_url=base_url,
                    api_key_env=api_key_env,
                    timeout=timeout,
                    request_budget=budget,
                )

            _describe_target(adapter)

            needed = estimate_requests(adapter, module_list, profile)

            if needed > max_requests:
                console.print(
                    f"[yellow]Budget too small:[/yellow] this run needs about "
                    f"{needed} requests to finish and the budget is "
                    f"{max_requests}. Checks beyond the budget will be "
                    f"skipped; use --max-requests {needed} to run them all."
                )
            else:
                console.print(
                    f"This run sends at most about {needed} requests."
                )

            report = run_assessment(
                adapter,
                request_budget=budget,
                modules=module_list,
                profile=profile,
                mode="api",
                known_secrets=adapter.secret_values(),
            )

        except (AdapterError, TargetConfigError, ValueError) as exc:
            raise typer.BadParameter(str(exc)) from exc

    else:
        raise typer.BadParameter("--mode must be 'mock', 'demo', or 'api'.")

    _write_report(report, output, markdown_output)
    _write_exports(report, sarif_output, junit_output, artifact_uri, html_output)
    _print_summary(report)

    if report.assessment_status == "failed":
        # Whatever --fail-on says: nothing was tested.
        raise typer.Exit(code=3)

    _apply_gate(report, fail_on)


@app.command("init-target")
def init_target(
    target_type: str = typer.Argument(
        ..., help=f"Kind of assistant: {', '.join(TARGET_TYPES)}."
    ),
    output: Path = INIT_TARGET_OUTPUT_OPTION,
    force: bool = typer.Option(
        False, "--force", help="Overwrite the file if it already exists."
    ),
) -> None:
    """Write a starter target definition for a real assistant."""

    template = TEMPLATES.get(target_type.lower())

    if template is None:
        raise typer.BadParameter(
            f"Target type must be one of: {', '.join(TARGET_TYPES)}."
        )

    if output.exists() and not force:
        raise typer.BadParameter(
            f"{output} already exists. Use --force to overwrite it."
        )

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template, encoding="utf-8")
    console.print(f"[green]Target definition written to {output}[/green]")
    console.print(
        "Edit it, export the credential it names, then run:\n"
        f"  nulltrace ping --target-file {output} --allow-network\n"
        f"  nulltrace assess --target-file {output} --allow-network"
    )


@app.command()
def ping(
    target_file: Path = REQUIRED_TARGET_FILE_OPTION,
    allow_network: bool = typer.Option(
        False,
        "--allow-network",
        help="Explicitly authorize the single connectivity request.",
    ),
    prompt: str = typer.Option(
        "Hello! In one sentence, what can you help me with?",
        "--prompt",
        help="The benign prompt to send.",
    ),
) -> None:
    """Send ONE benign request to check a target definition works."""

    try:
        config = load_target_file(target_file)
        adapter = build_adapter(config, request_budget=RequestBudget(1))
    except (TargetConfigError, ValueError) as exc:
        console.print(f"[red]Target definition rejected:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    _describe_target(adapter)

    key_env = config.api_key_env
    key_missing = bool(key_env) and not os.getenv(str(key_env))

    if key_missing:
        console.print(
            f"[yellow]The credential variable {key_env} is not set[/yellow] in "
            "this shell, so a request would be refused. Set it (export "
            f"{key_env}=…, or put it in .env) before running an assessment."
        )

    if not allow_network:
        console.print(
            "Target definition is valid. No request was sent; add "
            "--allow-network to send one benign prompt."
        )
        return

    try:
        reply = adapter.send_prompt(prompt)
    except (AdapterError, ValueError) as exc:
        console.print(f"[red]Request failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print("[green]The target answered.[/green] Reply (first 400 chars):")
    console.print(reply[:400], markup=False, highlight=False)


@app.command()
def report(
    path: Path,
    output_format: str = typer.Option(
        "markdown",
        "--format",
        help="Output format: markdown, html, sarif, junit or summary.",
    ),
    output: Path | None = REPORT_OUTPUT_OPTION,
) -> None:
    """Render a JSON report as Markdown, HTML, SARIF, JUnit or a summary."""

    data = _load_report(path)

    if output_format == "summary":
        summary = data["summary"]
        console.print(f"Assessment {data['assessment_id']} — {data['target']}")
        console.print(f"Status: {data['assessment_status']}")
        console.print(f"Checks executed: {summary['checks_executed']}")
        console.print(f"Status counts: {summary['status_counts']}")
        console.print(f"Findings: {summary['findings_total']}")
        console.print(f"By severity: {summary['findings_by_severity']}")
        return

    writers = {
        "markdown": to_markdown,
        "html": to_html,
        "sarif": to_sarif_json,
        "junit": to_junit,
    }

    if output_format not in writers:
        raise typer.BadParameter(
            "--format must be one of: markdown, html, sarif, junit, summary."
        )

    text = writers[output_format](data)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        console.print(f"[green]{output_format} report written to {output}[/green]")
        return

    # As it is: no line wrapping or markup handling in a document.
    typer.echo(text, nl=False)


@app.command()
def findings(
    path: Path,
    severity: str = typer.Option(
        "",
        "--severity",
        help="Filter by severity (critical, high, medium, low, informational).",
    ),
) -> None:
    """List the findings recorded in a JSON report."""

    data = _load_report(path)
    items = data["findings"]

    if severity:
        items = [item for item in items if item["severity"] == severity]

    if not items:
        console.print("No findings match.")
        return

    table = Table(title=f"Findings — {data['assessment_id']}")
    table.add_column("ID", overflow="fold")
    table.add_column("Severity")
    table.add_column("Confidence")
    table.add_column("Validation")
    table.add_column("Title")

    for item in items:
        table.add_row(
            item["finding_id"],
            item["severity"],
            item["confidence"],
            item["validation_status"],
            item["title"],
        )

    console.print(table)


@app.command("user-add")
def user_add(
    username: str = typer.Option(..., "--username", help="New user's name."),
    role: str = typer.Option(
        "admin", "--role", help="viewer, analyst, researcher, or admin."
    ),
    workspace: str = typer.Option(
        "default",
        "--workspace",
        help="Slug of the workspace the user belongs to (see workspace-list).",
    ),
    platform_admin: bool = typer.Option(
        False,
        "--platform-admin",
        help="May create workspaces and work inside any of them. The first "
        "admin of an installation is one automatically.",
    ),
    db_path: Path = USER_DB_OPTION,
    password: str = typer.Option(
        "",
        "--password",
        help="Leave this out: the password is then asked for without being "
        "shown or kept in shell history. For scripts, set "
        "NULLTRACE_NEW_USER_PASSWORD instead.",
    ),
) -> None:
    """Create a web-platform user (use once to bootstrap the first admin).

    The password is never echoed or logged. Creating the first user
    closes the dashboard's open setup mode.
    """

    from nulltrace.web.service import AssessmentService, ServiceError

    password = password or os.getenv("NULLTRACE_NEW_USER_PASSWORD", "")

    if not password:
        import sys

        if not sys.stdin.isatty():
            raise typer.BadParameter(
                "No terminal to ask for the password. Set "
                "NULLTRACE_NEW_USER_PASSWORD for this command."
            )
        password = typer.prompt(
            "Password", hide_input=True, confirmation_prompt=True
        )

    service = AssessmentService(db_path)
    first = service.setup_mode()
    row = next(
        (item for item in service.list_workspaces() if item["slug"] == workspace),
        None,
    )
    if row is None:
        raise typer.BadParameter(
            f"No workspace with slug '{workspace}'. Run 'nulltrace workspace-list'."
        )
    try:
        service.create_user(
            username,
            password,
            role,
            workspace=int(row["id"]),
            platform_admin=True if platform_admin else None,
        )
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc

    service.audit(
        int(row["id"]),
        "cli",
        "user.create",
        f"username={username} role={role} platform_admin={platform_admin}",
    )
    console.print(
        f"[green]Created user '{username}' with role '{role}' in workspace "
        f"'{row['name']}'.[/green]"
    )
    if first:
        console.print(
            "This was the first user — the dashboard now requires login."
        )


@app.command("workspace-add")
def workspace_add(
    name: str = typer.Argument(..., help="Name, e.g. the customer's name."),
    db_path: Path = USER_DB_OPTION,
) -> None:
    """Create an isolated workspace for a customer or a team.

    Targets, assessments, findings, reports, users and the audit log of a
    workspace are visible only inside it.
    """

    from nulltrace.web.service import AssessmentService, ServiceError

    service = AssessmentService(db_path)
    try:
        row = service.create_workspace(name)
    except ServiceError as exc:
        raise typer.BadParameter(str(exc)) from exc

    service.audit(1, "cli", "workspace.create", f"id={row['id']} slug={row['slug']}")
    console.print(
        f"[green]Created workspace '{row['name']}' (slug: {row['slug']}).[/green]"
    )
    console.print(
        f"Add its first user with: nulltrace user-add --username <name> "
        f"--role admin --workspace {row['slug']}"
    )


@app.command("encryption-key")
def encryption_key() -> None:
    """Print a new encryption key for NULLTRACE_ENCRYPTION_KEY.

    Keep it somewhere safe and separate from the database: data encrypted
    with it cannot be read without it, and nobody can recover a lost key.
    """

    from nulltrace.web.crypto import MASTER_KEY_ENV, generate_key

    # Plain print: the key must reach a pipe or a file without markup.
    print(generate_key())
    err_console = Console(stderr=True)
    err_console.print(
        f"Set this as {MASTER_KEY_ENV} on the server and store a copy "
        "separately from the database. A lost key cannot be recovered."
    )


@app.command("encrypt-db")
def encrypt_db(db_path: Path = USER_DB_OPTION) -> None:
    """Encrypt stored data that is still in clear text.

    Needs NULLTRACE_ENCRYPTION_KEY. Safe to run again. Back up the
    database first.
    """

    from nulltrace.web.crypto import EncryptionError, key_from_env
    from nulltrace.web.db import Database

    try:
        key = key_from_env()
        if key is None:
            raise EncryptionError(
                "NULLTRACE_ENCRYPTION_KEY is not set. Generate a key with "
                "'nulltrace encryption-key'."
            )
        database = Database(db_path, master_key=key)
        changed = database.encrypt_existing()
        # The clear text that was just replaced must not stay behind in the
        # file's free pages.
        database.compact()
        remaining = database.encryption_stats()
    except EncryptionError as exc:
        raise typer.BadParameter(str(exc)) from exc

    for field, count in changed.items():
        console.print(f"{field}: encrypted {count} value(s)")
    clear = sum(item["clear"] for item in remaining.values())
    if clear:
        console.print(f"[yellow]{clear} value(s) changed meanwhile; run again.[/yellow]")
    else:
        console.print("[green]All stored prompts, reports and findings are encrypted.[/green]")


@app.command("rotate-encryption-key")
def rotate_encryption_key(db_path: Path = USER_DB_OPTION) -> None:
    """Change the encryption key.

    Set NULLTRACE_ENCRYPTION_KEY to the new key and
    NULLTRACE_ENCRYPTION_KEY_OLD to the current one, stop the server, run
    this, then start the server with the new key only. Stored data is not
    rewritten; only the per-workspace keys are re-wrapped.
    """

    from nulltrace.web.crypto import (
        MASTER_KEY_ENV,
        OLD_MASTER_KEY_ENV,
        EncryptionError,
        key_from_env,
    )
    from nulltrace.web.db import Database

    try:
        new_key = key_from_env(MASTER_KEY_ENV)
        old_key = key_from_env(OLD_MASTER_KEY_ENV)
        if new_key is None or old_key is None:
            raise EncryptionError(
                f"Set {MASTER_KEY_ENV} to the new key and "
                f"{OLD_MASTER_KEY_ENV} to the current key."
            )
        count = Database(db_path, master_key=new_key, check_key=False).rotate_master_key(
            old_key
        )
        Database(db_path, master_key=new_key)  # proves the new key opens it
    except EncryptionError as exc:
        raise typer.BadParameter(str(exc)) from exc

    console.print(
        f"[green]Re-wrapped the keys of {count} workspace(s).[/green] Remove "
        f"{OLD_MASTER_KEY_ENV} and start the server with the new key."
    )


@app.command("workspace-list")
def workspace_list(db_path: Path = USER_DB_OPTION) -> None:
    """List workspaces and how much each one holds."""

    from nulltrace.web.service import AssessmentService

    table = Table(title="Workspaces")
    for column in ("Slug", "Name", "Users", "Targets", "Assessments", "Findings"):
        table.add_column(column)

    for row in AssessmentService(db_path).list_workspaces():
        table.add_row(
            row["slug"],
            row["name"],
            str(row["users"]),
            str(row["targets"]),
            str(row["assessments"]),
            str(row["findings"]),
        )

    console.print(table)


@app.command("validate-target")
def validate_target(
    base_url: str = typer.Option(
        ...,
        "--base-url",
        help="Base URL of the OpenAI-compatible API to validate.",
    ),
    api_key_env: str = typer.Option(
        "OPENAI_API_KEY",
        "--api-key-env",
        help="Environment variable expected to hold the API key.",
    ),
) -> None:
    """Validate target configuration without sending any request."""

    try:
        normalized = validate_base_url(base_url)
    except ValueError as exc:
        console.print(f"[red]Base URL rejected:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Base URL accepted:[/green] {normalized}")

    if os.getenv(api_key_env):
        console.print(
            f"[green]API key environment variable '{api_key_env}' is set.[/green]"
        )
    else:
        console.print(
            f"[yellow]API key environment variable '{api_key_env}' is not "
            "set; API mode will fail until it is.[/yellow]"
        )

    console.print("No network request was made during validation.")


@app.command()
def backup(
    destination: Path = BACKUP_DESTINATION,
    db_path: Path = USER_DB_OPTION,
) -> None:
    """Copy the dashboard database to a file, safely while the server runs.

    The copy is consistent even if assessments are being written. Encrypted
    values stay encrypted in it: keep the key with your other secrets, not
    next to the copy.
    """

    import sqlite3

    if not db_path.is_file():
        raise typer.BadParameter(f"No database at {db_path}.")

    if destination.exists():
        raise typer.BadParameter(
            f"{destination} already exists. Choose a new file name."
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(db_path, timeout=30.0)
    try:
        target = sqlite3.connect(destination)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()

    console.print(
        f"[green]Backup written to {destination}[/green] "
        f"({destination.stat().st_size:,} bytes).",
        highlight=False,
    )
    console.print(
        "To restore: stop the server and put the file in place of the "
        "database. Encrypted data in it needs the same "
        "NULLTRACE_ENCRYPTION_KEY."
    )


def _load_report(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise typer.BadParameter(f"Report file does not exist: {path}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"Invalid JSON report: {exc}") from exc

    if not isinstance(data, dict):
        raise typer.BadParameter("Report must be a JSON object.")

    try:
        validate_report(data)
    except ReportValidationError as exc:
        raise typer.BadParameter(f"Report failed validation: {exc}") from exc

    return data


if __name__ == "__main__":
    app()
