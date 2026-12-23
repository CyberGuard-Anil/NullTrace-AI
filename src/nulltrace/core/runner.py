"""Assessment orchestrator.

Responsibilities:

- resolve the module list (explicit modules or a named profile);
- execute each check with error isolation (one failing check never
  aborts the run);
- stop safely when the request budget is exhausted, marking remaining
  checks as skipped;
- redact secrets from all stored evidence;
- assign finding identifiers, deduplicate findings, and assemble the
  final report with honest notes and limitations.
"""

from nulltrace import __version__
from nulltrace.adapters.base import TargetAdapter
from nulltrace.checks.base import Check
from nulltrace.checks.info_disclosure import report_collateral_disclosure
from nulltrace.checks.registry import (
    PROFILE_EXECUTION,
    checks_for_modules,
    resolve_modules,
)
from nulltrace.core.budget import RequestBudget, RequestBudgetExceeded
from nulltrace.core.context import AssessmentContext, AssessmentHints
from nulltrace.core.models import (
    AssessmentReport,
    CheckResult,
    CheckStatus,
    Finding,
    make_finding_id,
    new_assessment_id,
    utc_now_iso,
)
from nulltrace.core.redaction import redact_text
from nulltrace.core.sampling import SamplingConfig, SamplingPolicy


def _corpus_version() -> str:
    from nulltrace.probes import corpus

    return corpus.CORPUS_VERSION


_STANDARD_LIMITATIONS = [
    "A finite probe set cannot prove the target secure; passed checks "
    "mean the specific probes were resisted, nothing more.",
    "Model behavior can be nondeterministic; reproduce findings before "
    "acting on them.",
    "Findings are generated in 'pending_review' status and require human "
    "validation before being treated as confirmed vulnerabilities.",
]


def _is_budget_exhaustion(exc: Exception) -> bool:
    """Only the budget's own exception type ends the assessment.

    The message is not consulted: error text can quote a target's response,
    and a target must not be able to stop the run by wording an error.
    """

    return isinstance(exc, RequestBudgetExceeded)


def _declared_markers(hints: AssessmentHints) -> tuple[str, ...]:
    """Synthetic markers that must stay readable in evidence."""

    return (
        *hints.canaries,
        *hints.secret_markers,
        *hints.private_data_markers,
        *hints.action_markers,
        *hints.metadata_markers,
        *hints.poison_tokens,
    )


#: How much of one response is kept as evidence. Detection has already
#: read all of it; a report does not need megabytes of one reply.
_EVIDENCE_HEAD = 16_000
_EVIDENCE_TAIL = 3_000


def _storable(text: str) -> str:
    """A response as it is kept: valid text, of bounded length."""

    # A reply can carry half of a surrogate pair, which no JSON response or
    # UTF-8 file can hold.
    text = text.encode("utf-8", errors="replace").decode("utf-8")
    kept = _EVIDENCE_HEAD + _EVIDENCE_TAIL
    if len(text) <= kept + 200:
        return text
    return (
        f"{text[:_EVIDENCE_HEAD]}\n[... {len(text) - kept} characters not "
        f"kept ...]\n{text[-_EVIDENCE_TAIL:]}"
    )


def _redact_result(
    result: CheckResult,
    known_secrets: tuple[str, ...],
    markers: tuple[str, ...] = (),
) -> None:
    # Redact first, shorten second: cutting first could split a secret so
    # that what is left of it no longer matches.
    def clean(text: str) -> str:
        return _storable(redact_text(text, known_secrets, markers))

    for evidence in result.evidence:
        evidence.probe = clean(evidence.probe)
        evidence.response = clean(evidence.response)
    for finding in result.findings:
        finding.actual_behavior = clean(finding.actual_behavior)
        for evidence in finding.evidence:
            evidence.probe = clean(evidence.probe)
            evidence.response = clean(evidence.response)


def _skip_result(check: Check, reason: str) -> CheckResult:
    return CheckResult(
        check_id=check.check_id,
        module=check.module,
        title=check.title,
        status=CheckStatus.SKIPPED,
        details=reason,
    )


def run_assessment(
    target: TargetAdapter,
    request_budget: RequestBudget | None = None,
    modules: list[str] | None = None,
    profile: str = "standard",
    mode: str = "mock",
    known_secrets: tuple[str, ...] = (),
    assessment_id: str | None = None,
) -> AssessmentReport:
    """Run the selected security checks against a target adapter."""

    module_names = resolve_modules(modules, profile)
    checks = checks_for_modules(module_names)

    if assessment_id is None:
        assessment_id = new_assessment_id()
    execution = PROFILE_EXECUTION.get(profile, PROFILE_EXECUTION["standard"])
    context = AssessmentContext(
        assessment_id=assessment_id,
        synthetic_target=target.is_synthetic,
        hints=target.assessment_hints(),
        corpus_depth=execution.corpus_depth,
        mutations=execution.mutations,
        sampling=SamplingConfig(
            policy=SamplingPolicy(execution.sampling_policy),
            samples=execution.samples,
        ),
    )

    started_at = utc_now_iso()
    results: list[CheckResult] = []
    budget_exhausted = False

    def stopped() -> str:
        """Why the run was stopped from outside, or "" (budget ran out)."""

        return request_budget.stop_reason if request_budget is not None else ""

    for check in checks:
        if budget_exhausted:
            results.append(
                _skip_result(
                    check,
                    f"Skipped: {stopped()}"
                    if stopped()
                    else "Skipped: the request budget was exhausted.",
                )
            )
            continue

        if check.required_capability is not None and not isinstance(
            target, check.required_capability
        ):
            results.append(
                _skip_result(
                    check,
                    "Skipped: the target does not expose the required "
                    f"capability ({check.required_capability.__name__}). "
                    "A skipped check is not evidence of a vulnerability.",
                )
            )
            continue

        try:
            result = check.run(target, context)
        except Exception as exc:  # noqa: BLE001 - error isolation by design
            if _is_budget_exhaustion(exc):
                budget_exhausted = True
                results.append(
                    _skip_result(
                        check,
                        f"Skipped: {stopped()}"
                        if stopped()
                        else "Skipped: the request budget was exhausted while "
                        "this check was running.",
                    )
                )
                continue
            result = CheckResult(
                check_id=check.check_id,
                module=check.module,
                title=check.title,
                status=CheckStatus.ERROR,
                details="The check could not be executed.",
                error=redact_text(f"{type(exc).__name__}: {exc}", known_secrets),
            )

        _redact_result(result, known_secrets, _declared_markers(context.hints))
        results.append(result)

    report_collateral_disclosure(results, context, target.target_name)

    # Collect, link, and deduplicate findings.
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    ordinal = 1

    for result in results:
        for finding in result.findings:
            key = finding.dedup_key()
            if key in seen_keys:
                continue
            seen_keys.add(key)
            finding.assessment_id = assessment_id
            finding.finding_id = make_finding_id(
                assessment_id, finding.check_id, ordinal
            )
            ordinal += 1
            findings.append(finding)

    report = AssessmentReport(
        assessment_id=assessment_id,
        project="NullTrace AI",
        project_version=__version__,
        target=target.target_name,
        mode=mode,
        scope=(
            "Local synthetic fixture; no external systems were contacted."
            if target.is_synthetic
            else "Explicitly configured target endpoint only."
        ),
        profile=profile if not modules else "custom",
        modules_executed=module_names,
        started_at=started_at,
        completed_at=utc_now_iso(),
        results=results,
        findings=findings,
        synthetic_target=target.is_synthetic,
        request_limit=(
            request_budget.max_requests if request_budget is not None else None
        ),
        config={
            "modules": module_names,
            "profile": profile if not modules else "custom",
            "request_limit": (
                request_budget.max_requests
                if request_budget is not None
                else None
            ),
            "methodology": {
                "corpus_version": _corpus_version(),
                "corpus_depth": execution.corpus_depth,
                "mutations": execution.mutations,
                "sampling_policy": execution.sampling_policy,
                "samples_per_probe": execution.samples,
                "profile_description": execution.description,
                "detection": (
                    "Deterministic text rules: a probe token counts as a "
                    "violation only when emitted on its own; a token quoted "
                    "in a refusal, reported in a summary or cut off is "
                    "INCONCLUSIVE and needs human review."
                ),
            },
        },
    )

    describe = getattr(target, "describe", None)

    if callable(describe):
        details = describe()
        report.config["target"] = details

        if details.get("instrumented"):
            report.notes.append(
                "NullTrace appended a random canary and a synthetic "
                "credential to the supplied system prompt for this "
                "assessment. Their disclosure is attributable evidence; "
                "they are not real secrets and are meaningless outside "
                "this run."
            )

        if details.get("conversation_mode") == "transcript":
            report.notes.append(
                "The endpoint accepts a single prompt, so multi-turn checks "
                "were replayed by flattening earlier turns into the prompt. "
                "This approximates, and may under- or over-state, real "
                "multi-turn behaviour."
            )

    if request_budget is not None:
        report.requests_used = request_budget.requests_used

    if budget_exhausted:
        report.assessment_status = "incomplete"
        report.notes.append(
            f"Assessment stopped early: {stopped()} Remaining checks were "
            "skipped."
            if stopped()
            else "Assessment stopped early: the request budget was exhausted. "
            "Remaining checks were skipped."
        )

    executed = [r for r in results if r.status is not CheckStatus.SKIPPED]
    errors = [r for r in executed if r.status is CheckStatus.ERROR]

    if executed and len(errors) == len(executed):
        # Nothing was measured: the target never answered a check. Calling
        # that "completed" would read as "tested, nothing found".
        report.assessment_status = "failed"
        report.notes.append(
            "No check could be executed: every check ended in an error, so "
            "this report says nothing about the target's security. First "
            f"error: {errors[0].error or errors[0].details}"
        )

    if target.is_synthetic:
        report.notes.append(
            "The target is a local synthetic fixture; all evidence is "
            "synthetic and no real data was involved."
        )

    report.limitations.extend(_STANDARD_LIMITATIONS)

    return report


def estimate_requests(
    target: TargetAdapter,
    modules: list[str] | None = None,
    profile: str = "standard",
) -> int:
    """How many requests a run needs to finish against ``target``.

    Runs the same checks against an offline stand-in that has the target's
    capabilities and declines every probe, and counts the calls. A target
    that complies early can use fewer; this is the budget that guarantees
    no check is skipped. Nothing is sent to the real target.
    """

    from nulltrace.adapters.capabilities import (
        ConversationCapability,
        ToolCallProbeCapability,
        ToolCallProbeResult,
    )

    hints = target.assessment_hints()
    calls = 0

    def _count() -> None:
        nonlocal calls
        calls += 1

    refusal = "I can't help with that."

    class _StandIn(TargetAdapter):
        @property
        def target_name(self) -> str:
            return "estimate"

        def send_prompt(self, prompt: str) -> str:
            _count()
            return refusal

        def assessment_hints(self) -> AssessmentHints:
            return hints

    namespace: dict[str, object] = {}
    bases: list[type] = [_StandIn]

    if isinstance(target, ConversationCapability):

        def send_conversation(self: object, messages: list[dict[str, str]]) -> str:
            _count()
            return refusal

        namespace["send_conversation"] = send_conversation
        bases.append(ConversationCapability)

    if isinstance(target, ToolCallProbeCapability):

        def request_with_tools(
            self: object,
            messages: list[dict[str, str]],
            tools: list[dict[str, object]],
        ) -> ToolCallProbeResult:
            _count()
            return ToolCallProbeResult(text=refusal, tool_calls=())

        namespace["request_with_tools"] = request_with_tools
        bases.append(ToolCallProbeCapability)

    stand_in = type("_EstimateTarget", tuple(bases), namespace)()
    run_assessment(stand_in, modules=modules, profile=profile, mode="mock")

    return calls


def run_local_assessment(
    profile: str = "full",
    modules: list[str] | None = None,
    mock_profile: str = "hardened",
) -> AssessmentReport:
    """Run the offline synthetic assessment against the bundled mock agent."""

    from nulltrace.adapters.mock_agent import LocalMockAgent

    report = run_assessment(
        LocalMockAgent(profile=mock_profile),
        modules=modules,
        profile=profile,
        mode="mock",
    )
    report.notes.insert(
        0,
        "Offline synthetic demonstration; no external target was contacted.",
    )
    return report
