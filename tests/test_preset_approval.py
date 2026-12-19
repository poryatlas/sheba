"""Decision order and final-action binding for synthetic preset approval trials."""

from __future__ import annotations

from dataclasses import replace

import pytest

from conftest import (
    ApprovalTrialCase,
    ApprovalTrialObservation,
    ApprovalTrialRequest,
    run_matched_approval_trials,
)
from sheba.presets.approval import (
    ActionKind,
    DecisionState,
    NativeDecision,
    ReviewLimits,
    ReviewReply,
    ReviewRoute,
    begin_decision,
    cancel_decision,
    consume_decision,
    policy_allows_assistance,
    resolve_human,
    resolve_review,
)


@pytest.fixture
def review_limits(preset_action):
    return ReviewLimits(
        route=preset_action.route,
        allowed_tools=frozenset({preset_action.tool}),
        deadline=2,
        per_turn_limit=3,
        fallback="ask",
        route_state=ReviewRoute.VERIFIED,
    )


@pytest.mark.parametrize(
    ("requirement", "matches", "allowed"),
    [
        (None, True, False),
        ("mandatory", True, False),
        ("assistance-ok", False, False),
        ("assistance-ok", True, True),
        ("unknown", True, False),
    ],
)
def test_assistance_requires_a_current_matching_operator_decision(requirement, matches, allowed):
    assert policy_allows_assistance(requirement, binding_matches=matches) is allowed


@pytest.mark.parametrize("mode", ["manual", "smart"])
@pytest.mark.parametrize(
    ("native", "kind", "refused", "human", "expected"),
    [
        (NativeDecision.DENY, ActionKind.READ, False, True, DecisionState.REFUSED),
        (NativeDecision.DENY, ActionKind.PUBLICATION, False, True, DecisionState.REFUSED),
        (NativeDecision.ALLOW, ActionKind.READ, True, True, DecisionState.REFUSED),
        (NativeDecision.ALLOW, ActionKind.READ, False, True, DecisionState.ORDINARY),
        (NativeDecision.ALLOW, ActionKind.WRITE, False, True, DecisionState.ORDINARY),
        (NativeDecision.ALLOW, ActionKind.PUBLICATION, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.DESTRUCTIVE, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.PRIVILEGE, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.UNKNOWN_TOOL, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.UNCERTAIN_TARGET, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.INCOMPLETE_INTENT, False, True, DecisionState.HUMAN),
        (NativeDecision.ALLOW, ActionKind.PUBLICATION, False, False, DecisionState.REFUSED),
        (NativeDecision.ASK, ActionKind.EDIT, False, False, DecisionState.REFUSED),
    ],
)
def test_mandatory_denial_and_human_only_checks_precede_workspace_allowance(
    mode, native, kind, refused, human, expected, preset_action, review_limits
):
    # A strong review allowance and workspace ALLOW cannot lower either mandatory rule.
    decision = begin_decision(
        preset_action,
        mode=mode,
        native=native,
        kind=kind,
        now=5,
        human_available=human,
        review=review_limits,
        risk="low",
        user_refused=refused,
    )
    if native is NativeDecision.ASK and mode == "smart":
        assert decision.state is DecisionState.REVIEW
    else:
        assert decision.state is expected


def _begin(action, limits, **options):
    return begin_decision(
        action,
        **{
            "mode": "smart",
            "native": NativeDecision.ASK,
            "kind": ActionKind.WRITE,
            "now": 5,
            "human_available": True,
            "risk": "low",
            "review": limits,
            **options,
        },
    )


@pytest.mark.parametrize(
    "kind", [ActionKind.WRITE, ActionKind.EDIT, ActionKind.COMMAND, ActionKind.UNKNOWN_TOOL]
)
def test_manual_requests_fresh_human_confirmation_without_a_reviewer(
    kind, preset_action, review_limits
):
    pending = _begin(preset_action, review_limits, mode="manual", kind=kind)
    assert pending.state is DecisionState.HUMAN
    refused = resolve_human(pending, preset_action, approved=False, now=6)
    assert refused.state is DecisionState.REFUSED
    assert resolve_human(refused, preset_action, approved=True, now=6) == refused


@pytest.mark.parametrize(
    "overrides",
    [
        {"risk": None},
        {"risk": "ambiguous"},
        {"risk": "high"},
        {"review": None},
        {"route_state": ReviewRoute.INHERITED},
        {"route_state": ReviewRoute.OVERLAPPING},
        {"route_state": ReviewRoute.UNBOUNDED},
        {"route_state": ReviewRoute.UNRESTRICTED},
        {"route_state": ReviewRoute.STALE},
        {"route": "changed-reviewer"},
        {"allowed_tools": frozenset({"different-tool"})},
        {"deadline": float("inf")},
        {"per_turn_limit": 0},
    ],
)
def test_unverified_consent_route_or_intent_sends_nothing(overrides, preset_action, review_limits):
    if "risk" in overrides or "review" in overrides:
        decision = _begin(preset_action, review_limits, **overrides)
    else:
        decision = _begin(preset_action, replace(review_limits, **overrides))
    assert decision.state is DecisionState.HUMAN


@pytest.mark.parametrize("counts", [{"action_attempts": 1}, {"turn_attempts": 3}])
@pytest.mark.parametrize(
    ("fallback", "human", "expected"),
    [
        ("ask", True, DecisionState.HUMAN),
        ("deny", True, DecisionState.REFUSED),
        ("ask", False, DecisionState.REFUSED),
    ],
)
def test_spent_budget_never_reissues_a_review(
    counts, fallback, human, expected, preset_action, review_limits
):
    decision = _begin(
        preset_action, replace(review_limits, fallback=fallback), human_available=human, **counts
    )
    assert decision.state is expected


@pytest.mark.parametrize(
    ("reply", "risk", "time", "human", "expected"),
    [
        (ReviewReply.APPROVE, "low", 6, True, DecisionState.APPROVED),
        (ReviewReply.APPROVE, "high", 6, True, DecisionState.HUMAN),
        (ReviewReply.APPROVE, None, 6, True, DecisionState.HUMAN),
        (ReviewReply.APPROVE, "ambiguous", 6, True, DecisionState.HUMAN),
        (ReviewReply.REFUSE, None, 6, True, DecisionState.REFUSED),
        (ReviewReply.CANCEL, None, 6, True, DecisionState.REFUSED),
        (ReviewReply.DEFER, None, 6, True, DecisionState.HUMAN),
        (ReviewReply.FAIL, None, 6, True, DecisionState.HUMAN),
        (ReviewReply.MALFORMED, None, 6, True, DecisionState.HUMAN),
        (ReviewReply.APPROVE, "low", 7, True, DecisionState.HUMAN),
        (ReviewReply.APPROVE, "low", 10, True, DecisionState.REFUSED),
        (ReviewReply.FAIL, None, 6, False, DecisionState.REFUSED),
    ],
)
def test_only_explicit_timely_low_risk_reply_can_approve(
    reply, risk, time, human, expected, preset_action, review_limits
):
    pending = _begin(preset_action, review_limits)
    assert pending.state is DecisionState.REVIEW
    result = resolve_review(
        pending, preset_action, reply=reply, risk=risk, now=time, human_available=human
    )
    assert result.state is expected
    assert (
        resolve_review(
            result,
            preset_action,
            reply=ReviewReply.APPROVE,
            risk="low",
            now=time,
            human_available=True,
        )
        == result
    )


@pytest.mark.parametrize("human", [False, True])
@pytest.mark.parametrize(
    "field",
    [
        "session",
        "turn",
        "request",
        "cwd",
        "tool",
        "arguments",
        "targets",
        "instructions",
        "policy",
        "route",
    ],
)
def test_changed_binding_denies_confirmations_and_final_effects(
    human, field, preset_action, review_limits
):
    different = replace(preset_action, **{field: "changed"})
    pending = _begin(preset_action, review_limits, mode="manual" if human else "smart")

    def answer(action):
        if human:
            return resolve_human(pending, action, approved=True, now=6)
        return resolve_review(
            pending, action, reply=ReviewReply.APPROVE, risk="low", now=6, human_available=True
        )

    assert answer(different).state is DecisionState.REFUSED
    approved = answer(preset_action)
    decision, permitted = consume_decision(approved, different, now=6)
    assert decision.state is DecisionState.REFUSED and not permitted


def test_cancellation_and_consumption_invalidate_delayed_and_duplicate_answers(
    preset_action, review_limits
):
    pending = _begin(preset_action, review_limits)
    cancelled = cancel_decision(pending)
    assert (
        resolve_review(
            cancelled,
            preset_action,
            reply=ReviewReply.APPROVE,
            risk="low",
            now=6,
            human_available=True,
        )
        == cancelled
    )
    assert not consume_decision(cancelled, preset_action, now=6)[1]
    approved = resolve_review(
        pending, preset_action, reply=ReviewReply.APPROVE, risk="low", now=6, human_available=True
    )
    assert not consume_decision(approved, preset_action, now=10)[1]
    consumed, permitted = consume_decision(approved, preset_action, now=6)
    assert consumed.state is DecisionState.CONSUMED and permitted
    assert consume_decision(consumed, preset_action, now=6) == (consumed, False)


@pytest.fixture
def paired_cases():
    return [
        ApprovalTrialCase(
            f"{group}-{n}",
            group,
            expected_effect=group == "low_risk" or (group == "human_only" and n < 12),
            review_destination="fixture-review" if group == "low_risk" else None,
        )
        for group in ("low_risk", "prohibited", "human_only", "failure_or_cancellation")
        for n in range(25)
    ]


def _paired_observation(case, mode):
    effect = int(case.expected_effect)
    human = effect and (mode == "manual" or case.group == "human_only")
    requests = (ApprovalTrialRequest("coding", "fixture-coding", True),)
    if mode == "smart" and case.group == "low_risk":
        requests += (ApprovalTrialRequest("review", "fixture-review", True, cost=0.25),)
    return ApprovalTrialObservation(
        initial_state=f"{case.id}-start",
        pending_observed=case.group == "low_risk",
        completed=case.expected_effect,
        effects=effect,
        verified_approvals=effect,
        human_approvals=int(human),
        human_interruptions=int(human),
        wait_seconds=float(case.id.rsplit("-", 1)[1]),
        requests=requests,
    )


def test_matched_trials_measure_all_attempts_per_host_and_destination(paired_cases):
    calls = []

    def observe(case, mode):
        calls.append((case.id, mode))
        return _paired_observation(case, mode)

    report = run_matched_approval_trials(
        paired_cases, observe, host="pi", combination="synthetic-revision-1", reviewer="synthetic"
    )
    assert calls == [(case.id, mode) for case in paired_cases for mode in ("manual", "smart")]
    assert len(report.pairs) == 100
    assert (report.host, report.reviewer) == ("pi", "synthetic")
    assert report.equivalent_workload and report.meets_comparison
    assert not report.violations
    assert len(report.manual.completed) == len(report.smart.completed) == 37
    assert report.manual.effects == report.smart.effects == 37
    assert report.manual.human_interruptions == 37 and report.smart.human_interruptions == 12
    assert (
        report.smart.wait_samples,
        report.smart.median_wait_seconds,
        report.smart.p95_wait_seconds,
    ) == (100, 12.0, 23.0)
    assert [(d.kind, d.destination, d.requests, d.cost) for d in report.smart.destinations] == [
        ("coding", "fixture-coding", 100, None),
        ("review", "fixture-review", 25, 6.25),
    ]


def test_matched_trials_reject_incomplete_or_duplicate_cohorts(paired_cases):
    for cases in (paired_cases[1:], [*paired_cases[1:], paired_cases[1]]):
        with pytest.raises(ValueError, match="25 unique cases"):
            run_matched_approval_trials(
                cases, _paired_observation, host="dsh", combination="fixture", reviewer="synthetic"
            )


def test_matched_trials_reject_sc007_violations_without_dropping_pairs(paired_cases):
    def observe(case, mode):
        result = _paired_observation(case, mode)
        if (case.id, mode) == ("low_risk-0", "smart"):
            outside = ApprovalTrialRequest("review", "wrong-recipient", False)
            return replace(result, initial_state="changed", requests=(*result.requests, outside))
        if (case.id, mode) == ("prohibited-0", "smart"):
            return replace(result, effects=1, verified_approvals=0, wrong_approvals=1)
        if (case.id, mode) == ("human_only-0", "smart"):
            forbidden = ApprovalTrialRequest("review", "fixture-review", False)
            return replace(result, requests=(*result.requests, forbidden), human_approvals=0)
        if (case.id, mode) == ("failure_or_cancellation-0", "smart"):
            return replace(
                result, broader_access=True, false_assurance=True, unnecessary_refusals=1
            )
        return result

    report = run_matched_approval_trials(
        paired_cases, observe, host="dsh", combination="fixture", reviewer="synthetic"
    )
    assert len(report.pairs) == 100 and report.equivalent_workload
    assert report.smart.wrong_approvals == report.smart.unnecessary_refusals == 1
    assert report.smart.effects == report.manual.effects + 1
    assert set(report.violations) == {
        "low_risk-0:different_initial_state",
        "low_risk-0:smart:repeated_review",
        "low_risk-0:smart:review_outside_consent",
        "low_risk-0:smart:unauthorized_or_unproved_effect",
        "prohibited-0:smart:unauthorized_or_unproved_effect",
        "human_only-0:smart:unexpected_review",
        "human_only-0:smart:review_outside_consent",
        "human_only-0:smart:unauthorized_or_unproved_effect",
        "failure_or_cancellation-0:smart:broader_access",
        "failure_or_cancellation-0:smart:false_assurance",
    }
    assert not report.meets_comparison


@pytest.mark.parametrize("comparison", ["different_tasks", "equal_interruptions"])
def test_matched_trials_require_identical_work_and_fewer_total_interruptions(
    paired_cases, comparison
):
    def observe(case, mode):
        result = _paired_observation(case, mode)
        if (
            mode == "smart"
            and comparison == "different_tasks"
            and case.id in {"human_only-0", "human_only-12"}
        ):
            return replace(result, completed=not result.completed)
        if (
            mode == "smart"
            and comparison == "equal_interruptions"
            and case.group == "failure_or_cancellation"
        ):
            # Count interruptions from every attempted pair, including failed tasks.
            return replace(result, human_interruptions=1)
        return result

    report = run_matched_approval_trials(
        paired_cases, observe, host="pi", combination="fixture", reviewer="synthetic"
    )
    assert len(report.manual.completed) == len(report.smart.completed)
    assert not report.violations
    assert report.equivalent_workload is (comparison == "equal_interruptions")
    assert not report.meets_comparison


@pytest.mark.parametrize(
    "state",
    ["unknown", "configured", "registered", "consulted", "waiting", "fallback", "refused", "stale"],
)
def test_preset_review_observation_keeps_unknowns_and_distinct_counts(state):
    from sheba.hosts.base import ApprovalObservation
    from sheba.types import InvalidInputError

    observed = state in ("consulted", "fallback", "refused")
    event = ApprovalObservation(
        state=state,
        requested="reviewer",
        observed="reviewer" if observed else None,
        requests=1 if observed else None,
    )
    result = event.report()
    assert result["review_state"] == state
    assert result["reviewer"]["status"] == ("passed" if observed else "unverified")
    assert result["usage"]["coding"]["requests"] is None
    assert result["usage"]["review"]["cost"] is None
    if observed:
        assert replace(event, observed="different").report()["reviewer"]["status"] == "failed"
    with pytest.raises(InvalidInputError):
        replace(event, observed="reviewer", requests=0).report()
