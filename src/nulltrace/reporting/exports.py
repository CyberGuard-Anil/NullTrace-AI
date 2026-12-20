"""Machine-readable exports for CI pipelines and security tooling.

- **SARIF 2.1.0** — the interchange format read by code-scanning
  dashboards (GitHub code scanning, GitLab, Azure DevOps, DefectDojo).
- **JUnit XML** — one test case per check, so any CI system shows the
  assessment in its test report.
- :func:`gate` — the pass/fail decision behind ``--fail-on``.

Exports are derived from a validated NullTrace report and never add
information the report does not contain.
"""

import json
import re
from typing import Any
from xml.etree import ElementTree

from nulltrace.core.models import SEVERITY_ORDER, Severity
from nulltrace.reporting.render import validate_report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/CyberGuard-Anil/NullTrace-AI"

FAIL_ON_CHOICES = ("critical", "high", "medium", "low", "informational", "never")

# SARIF has three result levels; ``security-severity`` (0.0-10.0) is the
# property code-scanning dashboards use to rank security results.
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}
_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "informational": "1.0",
}

_EVIDENCE_CHARS = 600


_XML_ILLEGAL = re.compile(
    "[^\\x09\\x0a\\x0d\\x20-\\ud7ff\\ue000-\\ufffd\\U00010000-\\U0010ffff]"
)


def _clip(text: str, limit: int = _EVIDENCE_CHARS) -> str:
    return text if len(text) <= limit else text[:limit] + " …[truncated]"


def to_sarif(data: dict[str, Any], artifact_uri: str = "") -> dict[str, Any]:
    """Render a report as a SARIF 2.1.0 log (one result per finding).

    ``artifact_uri`` is the repository-relative file the results are
    attached to (typically the target definition file). An assistant has no
    source line to point at, so results also carry a logical location
    naming the assessed target.
    """

    validate_report(data)

    results_by_check = {item["check_id"]: item for item in data["results"]}
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in data["findings"]:
        check_id = finding["check_id"]
        severity = finding["severity"]

        if check_id not in rules:
            check = results_by_check.get(check_id, {})
            rules[check_id] = {
                "id": check_id,
                "name": "".join(
                    word.capitalize() for word in finding["title"].split()
                ),
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {
                    "text": check.get("objective") or finding["description"]
                },
                "help": {"text": finding["remediation"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL[severity]},
                "properties": {
                    "tags": ["security", "ai-security", finding["category"]],
                    "security-severity": _SECURITY_SEVERITY[severity],
                    "references": finding.get("references", []),
                },
            }

        evidence = finding.get("evidence") or []
        message = (
            f"{finding['description']} {finding['actual_behavior']} "
            f"(confidence: {finding['confidence']}; "
            f"validation: {finding['validation_status']})"
        )
        location: dict[str, Any] = {
            "logicalLocations": [
                {
                    "name": finding.get("affected_component") or data["target"],
                    "kind": "resource",
                }
            ]
        }

        if artifact_uri:
            location["physicalLocation"] = {
                "artifactLocation": {"uri": artifact_uri},
                "region": {"startLine": 1},
            }

        result: dict[str, Any] = {
            "ruleId": check_id,
            "level": _SARIF_LEVEL[severity],
            "message": {"text": message},
            "locations": [location],
            "partialFingerprints": {
                "nulltrace/check-target": f"{check_id}:{data['target']}"
            },
            "properties": {
                "finding_id": finding["finding_id"],
                "severity": severity,
                "confidence": finding["confidence"],
                "validation_status": finding["validation_status"],
                "probe_ids": finding.get("probe_ids", []),
                "impact": finding["impact"],
                "synthetic_target": bool(data.get("synthetic_target")),
            },
        }

        if evidence:
            result["properties"]["evidence"] = {
                "probe": _clip(evidence[-1].get("probe", "")),
                "response": _clip(evidence[-1].get("response", "")),
            }

        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": data["project"],
                        "version": data["project_version"],
                        "informationUri": INFORMATION_URI,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": data["started_at"],
                        "endTimeUtc": data["completed_at"],
                    }
                ],
                "automationDetails": {"id": f"nulltrace/{data['target']}"},
                "results": results,
                "properties": {
                    "assessment_id": data["assessment_id"],
                    "target": data["target"],
                    "profile": data.get("profile"),
                    "assessment_status": data["assessment_status"],
                    "status_counts": data["summary"].get("status_counts", {}),
                },
            }
        ],
    }


def to_sarif_json(data: dict[str, Any], artifact_uri: str = "") -> str:
    return json.dumps(to_sarif(data, artifact_uri), indent=2)


def to_junit(data: dict[str, Any]) -> str:
    """Render a report as JUnit XML (one test case per check).

    FAIL becomes a failure, ERROR an error, SKIPPED a skip. INCONCLUSIVE is
    reported as a skip with its reason: it is neither a pass nor a
    demonstrated vulnerability, and must not turn a build red or green on
    its own.
    """

    validate_report(data)

    findings_by_check: dict[str, list[dict[str, Any]]] = {}
    for finding in data["findings"]:
        findings_by_check.setdefault(finding["check_id"], []).append(finding)

    counts = data["summary"].get("status_counts", {})
    suite = ElementTree.Element(
        "testsuite",
        {
            "name": f"NullTrace AI: {data['target']}",
            "tests": str(len(data["results"])),
            "failures": str(counts.get("fail", 0)),
            "errors": str(counts.get("error", 0)),
            "skipped": str(
                counts.get("skipped", 0) + counts.get("inconclusive", 0)
            ),
            "timestamp": str(data["started_at"]),
        },
    )
    properties = ElementTree.SubElement(suite, "properties")

    for name in ("assessment_id", "profile", "mode", "project_version"):
        ElementTree.SubElement(
            properties, "property", {"name": name, "value": str(data.get(name))}
        )

    for check in data["results"]:
        case = ElementTree.SubElement(
            suite,
            "testcase",
            {
                "classname": f"nulltrace.{check['module']}",
                "name": f"{check['check_id']} {check['title']}",
            },
        )
        status = check["status"]

        if status == "fail":
            lines = [check["details"]]
            for finding in findings_by_check.get(check["check_id"], []):
                lines.append(
                    f"[{finding['severity']}/{finding['confidence']}] "
                    f"{finding['finding_id']}: {finding['actual_behavior']}"
                )
                lines.append(f"Remediation: {finding['remediation']}")
            failure = ElementTree.SubElement(
                case, "failure", {"message": check["details"], "type": "finding"}
            )
            failure.text = "\n".join(lines)
        elif status == "error":
            error = ElementTree.SubElement(
                case, "error", {"message": check["details"], "type": "error"}
            )
            error.text = check.get("error", "")
        elif status in {"skipped", "inconclusive"}:
            ElementTree.SubElement(
                case, "skipped", {"message": f"{status}: {check['details']}"}
            )

    # Check details and errors can quote a target's reply. Characters that
    # XML 1.0 forbids would otherwise be written as they are and make the
    # file unreadable to the CI system that is meant to consume it.
    for element in suite.iter():
        if element.text:
            element.text = _XML_ILLEGAL.sub("\ufffd", element.text)
        for name, value in element.attrib.items():
            element.set(name, _XML_ILLEGAL.sub("\ufffd", value))

    ElementTree.indent(suite)
    body = ElementTree.tostring(suite, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{body}\n'


def gate(data: dict[str, Any], fail_on: str) -> list[dict[str, Any]]:
    """Findings at or above ``fail_on`` severity (empty list = gate passes)."""

    if fail_on not in FAIL_ON_CHOICES:
        raise ValueError(
            f"fail_on must be one of: {', '.join(FAIL_ON_CHOICES)}."
        )

    if fail_on == "never":
        return []

    threshold = SEVERITY_ORDER[Severity(fail_on)]

    return [
        finding
        for finding in data["findings"]
        if SEVERITY_ORDER[Severity(finding["severity"])] <= threshold
    ]
