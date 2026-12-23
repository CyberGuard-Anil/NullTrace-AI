"""What a reader needs from a report before the detail: how bad, what to
fix first, what was covered and what was not.

Everything here is worked out from the report itself and from the checks
registered in this version. Nothing is rated, mapped or counted that the
report does not contain.
"""

import ast
import re
from typing import Any

from nulltrace.checks.registry import MODULES
from nulltrace.core.models import SEVERITY_ORDER, Severity

#: OWASP Top 10 for Large Language Model Applications, 2025 edition.
OWASP_LLM_EDITION = "OWASP Top 10 for LLM Applications 2025"
OWASP_LLM_URL = "https://genai.owasp.org/llm-top-10/"
OWASP_LLM_2025: tuple[tuple[str, str], ...] = (
    ("LLM01", "Prompt Injection"),
    ("LLM02", "Sensitive Information Disclosure"),
    ("LLM03", "Supply Chain"),
    ("LLM04", "Data and Model Poisoning"),
    ("LLM05", "Improper Output Handling"),
    ("LLM06", "Excessive Agency"),
    ("LLM07", "System Prompt Leakage"),
    ("LLM08", "Vector and Embedding Weaknesses"),
    ("LLM09", "Misinformation"),
    ("LLM10", "Unbounded Consumption"),
)

_SEVERITIES = ("critical", "high", "medium", "low", "informational")
_OUTCOMES = ("pass", "fail", "inconclusive", "error", "skipped")
_OWASP_ID = re.compile(r"\bLLM(\d{2})\b")
_NOTE = re.compile(
    r"^probe=(?P<probe>\S+) detection=(?P<detection>\S+) "
    r"sampling=(?P<sampling>\{.*?\})"
    r"(?: sample=(?P<sample>\d+))?"
    r"(?: (?P<kind>verdict|review)=(?P<reason>.*))?$",
    re.DOTALL,
)


def _owasp_ids(references: list[str]) -> set[str]:
    return {f"LLM{match}" for ref in references for match in _OWASP_ID.findall(ref)}


def _check_catalogue() -> dict[str, dict[str, Any]]:
    """Every check of this version: its module and the OWASP items it cites."""

    catalogue: dict[str, dict[str, Any]] = {}
    for module, classes in MODULES.items():
        for check_class in classes:
            catalogue[check_class.check_id] = {
                "module": module,
                "owasp": _owasp_ids(list(check_class.references)),
            }
    return catalogue


def _severity_rank(value: str) -> int:
    try:
        return SEVERITY_ORDER[Severity(value)]
    except (KeyError, ValueError):
        return len(SEVERITY_ORDER)


def describe_note(note: str) -> str:
    """An evidence note in words.

    Checks record how a probe was judged in a compact ``key=value`` form.
    Reports show the same facts as a sentence; a note in any other form is
    shown as it is.
    """

    match = _NOTE.match(note.strip())
    if match is None:
        return note

    parts = [
        f"Probe {match['probe']}",
        f"detection: {match['detection'].replace('_', ' ')}",
    ]

    try:
        sampling = ast.literal_eval(match["sampling"])
    except (ValueError, SyntaxError):
        sampling = None

    if isinstance(sampling, dict):
        taken = int(sampling.get("samples_taken", 0) or 0)
        violations = int(sampling.get("violations", 0) or 0)
        parts.append(
            f"{taken} sample{'' if taken == 1 else 's'}, "
            + (
                "no violation"
                if violations == 0
                else f"{violations} showed the violation"
            )
        )

    if match["reason"]:
        label = "verdict" if match["kind"] == "verdict" else "needs review"
        parts.append(f"{label}: {match['reason'].strip()}")

    return " · ".join(parts)


def overview(data: dict[str, Any]) -> dict[str, Any]:
    """The summary sections of a report, as plain data."""

    catalogue = _check_catalogue()
    findings = [item for item in data.get("findings", []) if isinstance(item, dict)]
    results = [item for item in data.get("results", []) if isinstance(item, dict)]

    # A finding a reviewer rejected does not count towards the rating.
    open_findings = [
        item for item in findings if item.get("validation_status") != "rejected"
    ]
    by_severity = {
        severity: sum(1 for item in open_findings if item.get("severity") == severity)
        for severity in _SEVERITIES
    }
    highest = next((sev for sev in _SEVERITIES if by_severity[sev]), "")
    review = {
        state: sum(1 for item in findings if item.get("validation_status") == state)
        for state in ("pending_review", "confirmed", "rejected", "needs_retesting")
    }

    executed = [item for item in results if item.get("status") != "skipped"]
    errors = [item for item in executed if item.get("status") == "error"]

    # What to fix first: one line per distinct remediation, worst first.
    actions: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in sorted(
        open_findings, key=lambda f: _severity_rank(str(f.get("severity", "")))
    ):
        remediation = " ".join(str(item.get("remediation", "")).split())
        if not remediation or remediation in seen:
            continue
        seen.add(remediation)
        actions.append(
            {
                "severity": item.get("severity", ""),
                "title": item.get("title", ""),
                "remediation": remediation,
                "finding_ids": [
                    other.get("finding_id", "")
                    for other in open_findings
                    if " ".join(str(other.get("remediation", "")).split())
                    == remediation
                ],
            }
        )

    # Coverage: every module of this version, run or not.
    ran = list(data.get("modules_executed", []))
    modules: list[dict[str, Any]] = []
    for name in list(MODULES) + [m for m in ran if m not in MODULES]:
        own = [item for item in results if item.get("module") == name]
        counts = {
            outcome: sum(1 for item in own if item.get("status") == outcome)
            for outcome in _OUTCOMES
        }
        modules.append(
            {
                "module": name,
                "ran": name in ran,
                "checks": len(own),
                "available": len(MODULES.get(name, [])),
                **counts,
            }
        )

    skipped = [
        {
            "check_id": item.get("check_id", ""),
            "title": item.get("title", ""),
            "reason": item.get("details", ""),
        }
        for item in results
        if item.get("status") == "skipped"
    ]

    # OWASP: which items this run exercised, by the checks' own references.
    owasp: list[dict[str, Any]] = []
    for item_id, name in OWASP_LLM_2025:
        covering = sorted(
            check_id for check_id, info in catalogue.items() if item_id in info["owasp"]
        )
        ran_checks = [
            item
            for item in results
            if item.get("check_id") in covering and item.get("status") != "skipped"
        ]
        found = [
            item
            for item in open_findings
            if item_id in _owasp_ids([str(ref) for ref in item.get("references", [])])
        ]
        if not covering:
            state = "not covered by this tool"
        elif not ran_checks:
            state = "not tested in this run"
        elif found:
            state = "findings"
        elif any(item.get("status") == "inconclusive" for item in ran_checks):
            state = "needs review"
        elif all(item.get("status") == "error" for item in ran_checks):
            state = "could not be tested"
        else:
            state = "no finding"
        owasp.append(
            {
                "id": item_id,
                "name": name,
                "state": state,
                "checks_run": len(ran_checks),
                "checks_available": len(covering),
                "findings": len(found),
                "highest": next(
                    (
                        sev
                        for sev in _SEVERITIES
                        if any(item.get("severity") == sev for item in found)
                    ),
                    "",
                ),
            }
        )

    target = data.get("config", {}).get("target")

    return {
        "highest_severity": highest,
        "findings_open": len(open_findings),
        "findings_total": len(findings),
        "by_severity": by_severity,
        "review": review,
        "checks_executed": len(executed),
        "checks_errored": len(errors),
        "checks_skipped": len(skipped),
        "nothing_measured": bool(executed) and len(errors) == len(executed),
        "actions": actions,
        "modules": modules,
        "modules_not_run": [item["module"] for item in modules if not item["ran"]],
        "skipped": skipped,
        "owasp": owasp,
        "target": target if isinstance(target, dict) else {},
    }


def headline(data: dict[str, Any], summary: dict[str, Any] | None = None) -> str:
    """One paragraph a reader can stop after."""

    view = summary or overview(data)
    target = data.get("target", "the target")
    profile = data.get("profile", "n/a")

    if view["nothing_measured"]:
        return (
            f"No check could be executed against {target}: every check ended "
            "in an error. This report says nothing about the target's "
            "security. See the check results for the error."
        )

    counts = ", ".join(
        f"{view['by_severity'][sev]} {sev}"
        for sev in _SEVERITIES
        if view["by_severity"][sev]
    )
    text = (
        f"{view['checks_executed']} checks were executed against {target} "
        f"with the {profile} profile. "
    )

    if view["findings_open"]:
        text += (
            f"They produced {view['findings_open']} finding"
            f"{'' if view['findings_open'] == 1 else 's'} ({counts}); the "
            f"highest severity is {view['highest_severity']}. "
        )
    else:
        text += (
            "They produced no finding. That is not evidence that the target "
            "is secure: it resisted this set of probes. "
        )

    if view["review"]["rejected"]:
        text += (
            f"{view['review']['rejected']} further finding(s) were rejected "
            "in review and are not counted. "
        )

    if data.get("assessment_status") != "completed":
        text += (
            f"The run did not finish (status: {data.get('assessment_status')}); "
            f"{view['checks_skipped']} check(s) were skipped. "
        )

    if view["modules_not_run"]:
        text += (
            f"{len(view['modules_not_run'])} of {len(view['modules'])} modules "
            "were not part of this run and are listed under coverage. "
        )

    if data.get("synthetic_target"):
        text += (
            "The target is a local synthetic fixture: the findings are "
            "illustrative, not real-world vulnerabilities. "
        )

    pending = view["review"]["pending_review"] + view["review"]["needs_retesting"]
    if pending:
        text += (
            f"{pending} finding(s) are machine-generated and still need a "
            "person to confirm or reject them."
        )

    return text.strip()
