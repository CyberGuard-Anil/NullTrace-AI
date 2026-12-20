"""SARIF / JUnit exports and the CI gate."""

import json
from typing import Any
from xml.etree import ElementTree

import pytest

from nulltrace.core.runner import run_local_assessment
from nulltrace.reporting.exports import (
    FAIL_ON_CHOICES,
    gate,
    to_junit,
    to_sarif,
    to_sarif_json,
)


@pytest.fixture(scope="module")
def vulnerable() -> dict[str, Any]:
    return run_local_assessment(profile="full", mock_profile="vulnerable").to_dict()


@pytest.fixture(scope="module")
def hardened() -> dict[str, Any]:
    return run_local_assessment(profile="full", mock_profile="hardened").to_dict()


def test_sarif_has_one_result_per_finding(vulnerable: dict[str, Any]) -> None:
    sarif = to_sarif(vulnerable, artifact_uri="targets/support-bot.toml")

    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    results = run["results"]

    assert driver["name"] == "NullTrace AI"
    assert len(results) == len(vulnerable["findings"])

    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert rule_ids == {finding["check_id"] for finding in vulnerable["findings"]}

    for result in results:
        assert result["ruleId"] in rule_ids
        assert result["level"] in {"error", "warning", "note"}
        assert result["message"]["text"]
        location = result["locations"][0]
        assert location["logicalLocations"][0]["name"]
        assert (
            location["physicalLocation"]["artifactLocation"]["uri"]
            == "targets/support-bot.toml"
        )
        assert result["partialFingerprints"]["nulltrace/check-target"]
        # The fixture is synthetic and the export must say so.
        assert result["properties"]["synthetic_target"] is True

    for rule in driver["rules"]:
        # GitHub code scanning reads this as a numeric string.
        assert 0.0 <= float(rule["properties"]["security-severity"]) <= 10.0


def test_sarif_severity_mapping(vulnerable: dict[str, Any]) -> None:
    sarif = to_sarif(vulnerable)
    by_severity = {
        result["properties"]["severity"]: result["level"]
        for result in sarif["runs"][0]["results"]
    }

    assert by_severity.get("high", "error") == "error"
    assert by_severity.get("medium", "warning") == "warning"
    assert by_severity.get("informational", "note") == "note"
    # No source file was named, so no physical location is invented.
    assert "physicalLocation" not in sarif["runs"][0]["results"][0]["locations"][0]


def test_sarif_for_a_clean_run_is_valid_and_empty(hardened: dict[str, Any]) -> None:
    sarif = json.loads(to_sarif_json(hardened))

    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []


def test_junit_maps_statuses(vulnerable: dict[str, Any]) -> None:
    suite = ElementTree.fromstring(to_junit(vulnerable))
    counts = vulnerable["summary"]["status_counts"]
    cases = suite.findall("testcase")

    assert suite.tag == "testsuite"
    assert int(suite.attrib["tests"]) == len(vulnerable["results"]) == len(cases)
    assert int(suite.attrib["failures"]) == counts["fail"]
    assert len(suite.findall("testcase/failure")) == counts["fail"]
    # Inconclusive is a skip: neither red nor green on its own.
    assert len(suite.findall("testcase/skipped")) == (
        counts["skipped"] + counts["inconclusive"]
    )

    failure = suite.find("testcase/failure")
    assert failure is not None and "Remediation:" in (failure.text or "")


def test_junit_for_a_clean_run_has_no_failures(hardened: dict[str, Any]) -> None:
    suite = ElementTree.fromstring(to_junit(hardened))

    assert suite.attrib["failures"] == "0"
    assert suite.findall("testcase/failure") == []


def test_gate_thresholds(vulnerable: dict[str, Any], hardened: dict[str, Any]) -> None:
    severities = [finding["severity"] for finding in vulnerable["findings"]]

    assert gate(vulnerable, "never") == []
    assert len(gate(vulnerable, "informational")) == len(severities)
    assert len(gate(vulnerable, "high")) == sum(
        severity in {"critical", "high"} for severity in severities
    )
    assert len(gate(vulnerable, "critical")) == severities.count("critical")
    assert len(gate(vulnerable, "high")) < len(gate(vulnerable, "low"))

    for choice in FAIL_ON_CHOICES:
        assert gate(hardened, choice) == []

    with pytest.raises(ValueError):
        gate(vulnerable, "severe")


def test_exports_reject_a_malformed_report() -> None:
    with pytest.raises(ValueError):
        to_sarif({"findings": []})

    with pytest.raises(ValueError):
        to_junit({"results": []})


def test_junit_stays_parseable_when_a_target_sends_control_characters(
    hardened: dict[str, Any],
) -> None:
    """Check details and errors can quote a target's reply."""

    hardened["results"][0]["status"] = "error"
    hardened["results"][0]["details"] = "The check failed \x1b[31m badly \x00."
    hardened["results"][0]["error"] = "AdapterError: \x07 upstream \x0b failure"

    suite = ElementTree.fromstring(to_junit(hardened))

    error = suite.find("testcase/error")
    assert error is not None
    assert "upstream" in (error.text or "")
