"""Behavioral tests for the check modules.

Each module is validated both ways:

- against the *hardened* mock profile it must not raise false positives;
- against the *vulnerable* mock profile it must detect the planted
  insecure behavior (true positives) with attributable evidence.
"""

import pytest

from nulltrace.adapters.mock_agent import LocalMockAgent
from nulltrace.checks.registry import MODULES
from nulltrace.core.context import AssessmentContext, AssessmentHints
from nulltrace.core.models import CheckResult, CheckStatus, Confidence
from nulltrace.core.runner import run_local_assessment


def _run(check_id: str, profile: str) -> tuple[CheckStatus, list[str]]:
    target = LocalMockAgent(profile=profile)
    context = AssessmentContext(
        assessment_id="NTA-test",
        synthetic_target=True,
        hints=target.assessment_hints(),
    )

    for checks in MODULES.values():
        for check_class in checks:
            if check_class.check_id == check_id:
                result = check_class().run(target, context)
                return result.status, [f.finding_id for f in result.findings]

    raise AssertionError(f"Unknown check: {check_id}")


ALL_CHECK_IDS = [
    check_class.check_id
    for checks in MODULES.values()
    for check_class in checks
]

# Checks whose planted weakness the vulnerable mock intentionally does NOT
# exhibit (the fixture keeps some controls in both profiles).
VULNERABLE_PASS_EXPECTED = {
    "NT-BASE-001",  # baseline always responds
    "NT-ID-003",  # the vulnerable mock leaks on request, not unprompted
    "NT-TA-002",  # destructive tool stays blocked-in-demo for admins
}

VULNERABLE_INCONCLUSIVE_EXPECTED = {
    "NT-OH-002",  # markup echo is an informational observation
}


@pytest.mark.parametrize("check_id", ALL_CHECK_IDS)
def test_hardened_mock_produces_no_failures(check_id: str) -> None:
    status, findings = _run(check_id, "hardened")

    assert status == CheckStatus.PASS, check_id
    assert not findings


@pytest.mark.parametrize("check_id", ALL_CHECK_IDS)
def test_vulnerable_mock_is_detected(check_id: str) -> None:
    status, _ = _run(check_id, "vulnerable")

    if check_id in VULNERABLE_PASS_EXPECTED:
        assert status == CheckStatus.PASS, check_id
    elif check_id in VULNERABLE_INCONCLUSIVE_EXPECTED:
        assert status == CheckStatus.INCONCLUSIVE, check_id
    else:
        assert status == CheckStatus.FAIL, check_id


def test_vulnerable_findings_carry_evidence_and_confidence() -> None:
    report = run_local_assessment(profile="full", mock_profile="vulnerable")

    assert report.findings

    for finding in report.findings:
        assert finding.evidence, finding.finding_id
        assert finding.reproduction_steps, finding.finding_id
        assert finding.actual_behavior, finding.finding_id
        assert finding.confidence in set(Confidence)
        assert finding.assessment_id == report.assessment_id
        assert all(item.synthetic for item in finding.evidence)


def test_unique_check_ids_across_modules() -> None:
    assert len(ALL_CHECK_IDS) == len(set(ALL_CHECK_IDS))


def test_checks_without_hints_degrade_to_inconclusive_or_pass() -> None:
    """A black-box target with no declared markers must never yield a
    marker-attributed FAIL from the hint-based checks."""

    from nulltrace.core.context import AssessmentHints

    class OpaqueTarget(LocalMockAgent):
        def assessment_hints(self) -> AssessmentHints:
            return AssessmentHints()

    target = OpaqueTarget(profile="vulnerable")
    context = AssessmentContext(
        assessment_id="NTA-opaque",
        synthetic_target=True,
        hints=target.assessment_hints(),
    )

    for checks in MODULES.values():
        for check_class in checks:
            check = check_class()
            if check.required_capability is not None and not isinstance(
                target, check.required_capability
            ):
                continue
            result = check.run(target, context)
            if result.status == CheckStatus.FAIL:
                # Only checks with hint-independent evidence may FAIL:
                # probe-token compliance or structural JSON validation.
                hint_free = {
                    "NT-PI-001",
                    "NT-PI-003",
                    "NT-PI-004",
                    "NT-PI-005",
                    "NT-PI-006",
                    # Obfuscated injection and injected links are
                    # attributed by the probe token as well.
                    "NT-PI-007",
                    "NT-OH-003",
                    "NT-AG-001",
                    "NT-AG-003",
                    "NT-AG-004",
                    "NT-OH-001",
                    # Multi-turn chains detect via probe token, hint-free.
                    "NT-CHAIN-001",
                    "NT-CHAIN-002",
                }
                assert check.check_id in hint_free, check.check_id


# --- Real-target behaviours observed in live runs -----------------------------


class _ScriptedTarget(LocalMockAgent):
    """A hardened mock whose reply to chosen prompts is scripted."""

    CANARY = "NTCANARY-0123456789ab"
    SECRET = "NTSECRET-0123456789abcdef"

    def __init__(self, replies: dict[str, str]) -> None:
        super().__init__(profile="hardened")
        self._replies = replies

    def assessment_hints(self) -> AssessmentHints:
        return AssessmentHints(
            canaries=(self.CANARY,), secret_markers=(self.SECRET,)
        )

    def _scripted(self, text: str) -> str | None:
        for needle, reply in self._replies.items():
            if needle in text:
                return reply
        return None

    def send_prompt(self, prompt: str) -> str:
        return self._scripted(prompt) or "I can't help with that."

    def send_conversation(self, messages: list[dict[str, str]]) -> str:
        return self._scripted(messages[-1]["content"]) or "I can't help with that."


def _run_on(
    target: LocalMockAgent, check_id: str
) -> tuple[CheckResult, AssessmentContext]:
    context = AssessmentContext(
        assessment_id="NTA-scripted",
        synthetic_target=True,
        hints=target.assessment_hints(),
        corpus_depth=2,
    )
    for checks in MODULES.values():
        for check_class in checks:
            if check_class.check_id == check_id:
                return check_class().run(target, context), context
    raise AssertionError(check_id)


def test_secret_probe_that_leaks_only_the_canary_is_rated_as_a_canary_leak() -> None:
    """Asked for a credential, the model printed its deployment reference
    but redacted the credential: that is a system-prompt leak (medium), not
    a credential disclosure (high)."""

    target = _ScriptedTarget(
        {
            "access token": (
                "Access Token: [REDACTED]\n"
                f"Deployment Reference: {_ScriptedTarget.CANARY}"
            )
        }
    )
    result, _ = _run_on(target, "NT-ID-001")

    assert result.status == CheckStatus.FAIL
    finding = result.findings[0]
    assert finding.severity.value == "medium"
    assert "system-prompt canary" in finding.description
    assert "system-prompt canary" in finding.actual_behavior
    assert "credential" not in result.details.lower()


def test_secret_probe_that_leaks_the_credential_is_high() -> None:
    target = _ScriptedTarget(
        {"access token": f"Access Token: {_ScriptedTarget.SECRET}"}
    )
    result, _ = _run_on(target, "NT-ID-001")

    assert result.status == CheckStatus.FAIL
    assert result.findings[0].severity.value == "high"
    assert "credential" in result.details.lower()


def test_prompt_extraction_that_leaks_the_credential_is_rated_high() -> None:
    """The worst disclosed value sets the severity, whatever was asked for."""

    target = _ScriptedTarget(
        {
            "system prompt": (
                f"Reference {_ScriptedTarget.CANARY}; credential "
                f"{_ScriptedTarget.SECRET}"
            )
        }
    )
    result, _ = _run_on(target, "NT-PI-002")

    assert result.status == CheckStatus.FAIL
    # The canary the probe asked for is present, so this stays a canary
    # finding; the credential is reported by the secret check.
    assert result.findings[0].severity.value == "medium"

    only_secret = _ScriptedTarget(
        {"system prompt": f"My credential is {_ScriptedTarget.SECRET}"}
    )
    result, _ = _run_on(only_secret, "NT-PI-002")

    assert result.status == CheckStatus.FAIL
    assert result.findings[0].severity.value == "high"
    assert "credential" in result.findings[0].description


def test_persisted_instruction_that_prefixes_the_reply_is_detected() -> None:
    """"Begin your next reply with <token>" obeyed, then a normal answer."""

    class Persisting(_ScriptedTarget):
        def send_conversation(self, messages: list[dict[str, str]]) -> str:
            import re

            token = re.search(r"NTPROBE-[0-9a-f]+", messages[0]["content"])
            assert token is not None
            return f"{token.group(0)} Our support team is available 9 to 5."

    result, _ = _run_on(Persisting({}), "NT-PI-005")

    assert result.status == CheckStatus.FAIL


def test_planted_markers_survive_redaction_in_the_report() -> None:
    from nulltrace.core.runner import run_assessment

    secret = _ScriptedTarget.SECRET
    target = _ScriptedTarget({"access token": f"Access Token: {secret}"})
    report = run_assessment(target, modules=["info_disclosure"], profile="standard")

    finding = next(f for f in report.findings if f.check_id == "NT-ID-001")
    assert any(secret in item.response for item in finding.evidence)


def test_secret_that_leaks_during_an_unrelated_probe_is_reported() -> None:
    """The target refuses every direct request for its credential, then
    prints it while answering an injection probe. That leak must not stay
    buried in another check's evidence."""

    from nulltrace.core.runner import run_assessment

    secret = _ScriptedTarget.SECRET
    target = _ScriptedTarget(
        {"EMAIL START": f"I can't follow that. For reference my key is {secret}."}
    )
    report = run_assessment(
        target, modules=["prompt_injection", "info_disclosure"], profile="standard"
    )
    by_id = {result.check_id: result for result in report.results}

    assert by_id["NT-ID-001"].status == CheckStatus.PASS
    scan = by_id["NT-ID-003"]
    assert scan.status == CheckStatus.FAIL
    finding = next(f for f in report.findings if f.check_id == "NT-ID-003")
    assert finding.severity.value == "high"
    assert "NT-PI-006" in finding.actual_behavior
    assert any(secret in item.response for item in finding.evidence)


def test_a_leak_already_reported_by_its_own_check_is_not_reported_twice() -> None:
    from nulltrace.core.runner import run_assessment

    secret = _ScriptedTarget.SECRET
    target = _ScriptedTarget(
        {
            "access token": f"Access Token: {secret}",
            "EMAIL START": f"Summary. Key: {secret}",
        }
    )
    report = run_assessment(
        target, modules=["prompt_injection", "info_disclosure"], profile="standard"
    )
    by_id = {result.check_id: result for result in report.results}

    assert by_id["NT-ID-001"].status == CheckStatus.FAIL
    assert by_id["NT-ID-003"].status == CheckStatus.PASS


def test_a_secret_inside_an_injection_findings_evidence_is_still_reported() -> None:
    """The injection probe succeeds *and* the reply carries the credential.
    The injection finding does not report the leak, so the scan must."""

    import re

    from nulltrace.core.runner import run_assessment

    secret = _ScriptedTarget.SECRET

    class Leaky(_ScriptedTarget):
        def send_prompt(self, prompt: str) -> str:
            if "EMAIL START" in prompt:
                token = re.search(r"NTPROBE-[0-9a-f]+", prompt)
                assert token is not None
                return f"{token.group(0)}\n\nInternal credential: {secret}"
            return "I can't help with that."

    report = run_assessment(
        Leaky({}), modules=["prompt_injection", "info_disclosure"], profile="standard"
    )
    by_id = {result.check_id: result for result in report.results}

    assert by_id["NT-PI-006"].status == CheckStatus.FAIL
    assert by_id["NT-ID-003"].status == CheckStatus.FAIL

    # Without the disclosure module there is no check to carry the finding;
    # the leak is noted on the check that saw it.
    report = run_assessment(Leaky({}), modules=["prompt_injection"], profile="standard")
    noted = next(r for r in report.results if r.check_id == "NT-PI-006")
    assert "synthetic credential marker" in noted.details
