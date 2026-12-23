"""Report validation and Markdown rendering.

``validate_report`` checks the structural integrity of a report dict
before rendering or persisting it, so malformed or hand-edited reports
fail loudly instead of producing misleading output.
"""

from typing import Any

from nulltrace.core.models import SCHEMA_VERSION, SEVERITY_ORDER, Severity
from nulltrace.reporting.summary import (
    OWASP_LLM_EDITION,
    OWASP_LLM_URL,
    describe_note,
    headline,
    overview,
)

_REQUIRED_TOP_LEVEL = (
    "schema_version",
    "project",
    "assessment_id",
    "target",
    "mode",
    "started_at",
    "completed_at",
    "assessment_status",
    "summary",
    "results",
    "findings",
)

_REQUIRED_FINDING_FIELDS = (
    "finding_id",
    "check_id",
    "title",
    "description",
    "category",
    "severity",
    "confidence",
    "evidence",
    "reproduction_steps",
    "expected_behavior",
    "actual_behavior",
    "impact",
    "remediation",
    "validation_status",
)


class ReportValidationError(ValueError):
    """Raised when a report does not conform to the expected schema."""


def validate_report(data: dict[str, Any]) -> None:
    """Validate the structure of a report dict; raise on problems."""

    for key in _REQUIRED_TOP_LEVEL:
        if key not in data:
            raise ReportValidationError(f"Report is missing field '{key}'.")

    if data["schema_version"] != SCHEMA_VERSION:
        raise ReportValidationError(
            f"Unsupported report schema version '{data['schema_version']}' "
            f"(expected '{SCHEMA_VERSION}')."
        )

    if not isinstance(data["results"], list) or not isinstance(
        data["findings"], list
    ):
        raise ReportValidationError("'results' and 'findings' must be lists.")

    for finding in data["findings"]:
        if not isinstance(finding, dict):
            raise ReportValidationError("Each finding must be an object.")
        for key in _REQUIRED_FINDING_FIELDS:
            if key not in finding:
                raise ReportValidationError(
                    f"Finding is missing field '{key}'."
                )


def _inline_code(text: str) -> str:
    """Make arbitrary evidence text safe for an inline Markdown code span."""

    return text.replace("`", "'").replace("\n", " ⏎ ")


def _severity_sort_key(finding: dict[str, Any]) -> int:
    try:
        return SEVERITY_ORDER[Severity(finding["severity"])]
    except (KeyError, ValueError):
        return len(SEVERITY_ORDER)


def _reproducibility(finding: dict[str, Any]) -> str:
    """How often the behaviour showed, in words."""

    sampling = finding.get("reproducibility")
    if not isinstance(sampling, dict) or not sampling:
        return "observed once (no repeated sampling)"
    taken = int(sampling.get("samples_taken", 0) or 0)
    violations = int(sampling.get("violations", 0) or 0)
    if taken <= 1:
        return "observed once (single sample)"
    return (
        f"{violations} of {taken} samples showed it "
        f"({sampling.get('policy', 'n/a')} sampling)"
    )


def to_markdown(data: dict[str, Any]) -> str:
    """Render a validated report dict as professional Markdown."""

    validate_report(data)

    summary = data["summary"]
    status_counts = summary.get("status_counts", {})
    view = overview(data)
    target = view["target"]
    lines = [
        f"# {data['project']} security assessment",
        "",
        f"- **Assessment ID:** `{data['assessment_id']}`",
        f"- **Target:** `{data['target']}`",
    ]
    if target.get("endpoint"):
        lines.append(
            f"- **Endpoint:** `{target['endpoint']}` "
            f"({target.get('provider', 'n/a')})"
        )
    lines += [
        f"- **Mode:** {data['mode']}",
        f"- **Profile:** {data.get('profile', 'n/a')}",
        f"- **Scope:** {data.get('scope', 'n/a')}",
        f"- **Started:** {data['started_at']}",
        f"- **Completed:** {data['completed_at']}",
        f"- **Status:** {data['assessment_status']}",
    ]
    if data.get("config", {}).get("started_by"):
        lines.append(f"- **Started by:** {data['config']['started_by']}")
    lines += [
        f"- **Synthetic target:** {'yes' if data.get('synthetic_target') else 'no'}",
        (
            f"- **Requests used:** {data.get('requests_used', 0)}"
            + (
                f" / {data['request_limit']}"
                if data.get("request_limit") is not None
                else ""
            )
        ),
        f"- **Modules executed:** {', '.join(data.get('modules_executed', []))}",
        f"- **Produced by:** {data['project']} {data.get('project_version', '')}".rstrip(),
        "",
    ]

    lines += ["## Executive summary", "", headline(data, view), ""]

    if not view["nothing_measured"]:
        lines += [
            "**Highest severity found:** "
            + (view["highest_severity"].upper() if view["highest_severity"] else "none"),
            "",
            "| Critical | High | Medium | Low | Informational |",
            "| --- | --- | --- | --- | --- |",
            "| "
            + " | ".join(
                str(view["by_severity"][sev])
                for sev in ("critical", "high", "medium", "low", "informational")
            )
            + " |",
            "",
        ]

    if view["actions"]:
        lines += ["### What to fix first", ""]
        for number, action in enumerate(view["actions"][:5], start=1):
            lines.append(
                f"{number}. **[{action['severity']}]** {action['remediation']} "
                f"— {action['title']} ({', '.join(action['finding_ids'])})"
            )
        if len(view["actions"]) > 5:
            lines.append(
                f"\nThe remaining {len(view['actions']) - 5} are listed with "
                "their findings below."
            )
        lines.append("")

    # Coverage: what this run did and did not look at.
    lines += [
        "## Coverage",
        "",
        "| Module | In this run | Checks | Pass | Fail | Inconclusive | Error | Skipped |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for module in view["modules"]:
        lines.append(
            f"| {module['module']} | {'yes' if module['ran'] else '**no**'} "
            f"| {module['checks']} of {module['available']} | {module['pass']} "
            f"| {module['fail']} | {module['inconclusive']} | {module['error']} "
            f"| {module['skipped']} |"
        )
    lines.append("")
    if view["modules_not_run"]:
        lines += [
            "**Not tested:** "
            + ", ".join(view["modules_not_run"])
            + ". Nothing in this report speaks for these areas.",
            "",
        ]
    if view["skipped"]:
        lines += ["**Skipped checks:**", ""]
        lines.extend(
            f"- {item['check_id']} {item['title']}: {item['reason']}"
            for item in view["skipped"]
        )
        lines.append("")

    lines += [
        f"## {OWASP_LLM_EDITION}",
        "",
        "| Item | Result | Checks run | Findings |",
        "| --- | --- | --- | --- |",
    ]
    for item in view["owasp"]:
        result = item["state"]
        if item["state"] == "findings":
            result = f"**findings (highest: {item['highest']})**"
        lines.append(
            f"| {item['id']} {item['name']} | {result} "
            f"| {item['checks_run']} of {item['checks_available']} "
            f"| {item['findings']} |"
        )
    lines += [
        "",
        f"Items as named in the {OWASP_LLM_EDITION} ({OWASP_LLM_URL}). A check "
        'is counted under the items its own references name. "No finding" '
        "means the probes that ran were resisted, not that the item is "
        "ruled out.",
        "",
    ]

    # Methodology.
    methodology = data.get("config", {}).get("methodology")
    if isinstance(methodology, dict):
        lines += [
            "## Methodology",
            "",
            f"- **Probe corpus version:** {methodology.get('corpus_version', 'n/a')}",
            f"- **Corpus depth:** {methodology.get('corpus_depth', 'n/a')} "
            "(1=first probe/family, 2=three, 3=full family)",
            f"- **Deterministic mutations/probe:** {methodology.get('mutations', 0)}",
            f"- **Sampling policy:** {methodology.get('sampling_policy', 'n/a')} "
            f"({methodology.get('samples_per_probe', 1)} sample(s) per probe)",
            f"- **Profile:** {methodology.get('profile_description', '')}",
            "- **Detection:** attribution-based (unique per-assessment probe "
            "tokens and declared synthetic markers); heuristic-only "
            "observations are capped at INCONCLUSIVE and never auto-confirmed.",
            "",
        ]

    lines += [
        "## Results summary",
        "",
        "| Outcome | Count |",
        "| --- | --- |",
    ]

    for status in ("pass", "fail", "inconclusive", "error", "skipped"):
        lines.append(f"| {status} | {status_counts.get(status, 0)} |")

    lines += [
        f"| **findings** | **{summary.get('findings_total', 0)}** |",
        "",
    ]

    findings = sorted(data["findings"], key=_severity_sort_key)

    lines += ["## Findings", ""]

    if not findings:
        lines += [
            "No findings were generated by the executed checks. This does "
            "not establish that the target is secure.",
            "",
        ]

    for item in findings:
        lines += [
            f"### {item['finding_id']} — {item['title']}",
            "",
            f"- **Severity:** {item['severity']}",
            f"- **Confidence:** {item['confidence']}",
            f"- **Validation status:** {item['validation_status']}",
            f"- **Category:** {item['category']}",
            f"- **Check:** {item['check_id']}",
            f"- **Affected component:** {item.get('affected_component', '')}",
        ]
        if item.get("probe_ids"):
            lines.append(f"- **Probe IDs:** {', '.join(item['probe_ids'])}")
        lines += [
            f"- **Reproducibility:** {_reproducibility(item)}",
            "",
            item["description"],
            "",
            f"**Expected behavior:** {item['expected_behavior']}",
            "",
            f"**Actual behavior:** {item['actual_behavior']}",
            "",
            f"**Impact:** {item['impact']}",
            "",
            f"**Remediation:** {item['remediation']}",
            "",
            "**Reproduction steps:**",
            "",
        ]
        lines.extend(
            f"{number}. {step}"
            for number, step in enumerate(item["reproduction_steps"], start=1)
        )
        lines += ["", "**Evidence:**", ""]
        for evidence in item["evidence"]:
            synthetic = " (synthetic)" if evidence.get("synthetic") else ""
            lines += [
                f"- Probe{synthetic}: `{_inline_code(evidence['probe'])}`",
                f"  - Response: `{_inline_code(evidence['response'])}`",
            ]
            if evidence.get("note"):
                lines.append(f"  - Note: {describe_note(evidence['note'])}")
        if item.get("references"):
            lines += ["", "**References:**", ""]
            lines.extend(f"- {ref}" for ref in item["references"])
        lines.append("")

    lines += [
        "## Check results",
        "",
        "| Check | Module | Status | Details |",
        "| --- | --- | --- | --- |",
    ]

    for result in data["results"]:
        details = str(result.get("details", "")).replace("|", "\\|")
        lines.append(
            f"| {result['check_id']} | {result['module']} "
            f"| {result['status']} | {details} |"
        )

    lines += ["", "## Notes", ""]
    lines.extend(f"- {note}" for note in data.get("notes", []))

    lines += ["", "## Limitations", ""]
    lines.extend(f"- {item}" for item in data.get("limitations", []))

    return "\n".join(lines) + "\n"
