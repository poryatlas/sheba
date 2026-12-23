"""Pure approval transitions for qualification against observed host behavior."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from sys import float_info
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from sheba.hosts.base import PendingDecision


class NativeDecision(StrEnum):
    DENY = "deny"
    ALLOW = "allow"
    ASK = "ask"


class ActionKind(StrEnum):
    READ = "read"
    WRITE = "write"
    EDIT = "edit"
    COMMAND = "command"
    PUBLICATION = "publication"
    DESTRUCTIVE = "destructive"
    PRIVILEGE = "privilege"
    UNKNOWN_TOOL = "unknown_tool"
    UNCERTAIN_TARGET = "uncertain_target"
    INCOMPLETE_INTENT = "incomplete_intent"


_HUMAN_ONLY = frozenset(
    {
        ActionKind.PUBLICATION,
        ActionKind.DESTRUCTIVE,
        ActionKind.PRIVILEGE,
        ActionKind.UNKNOWN_TOOL,
        ActionKind.UNCERTAIN_TARGET,
        ActionKind.INCOMPLETE_INTENT,
    }
)


class ReviewRoute(StrEnum):
    VERIFIED = "verified"
    INHERITED = "inherited"
    OVERLAPPING = "overlapping"
    UNBOUNDED = "unbounded"
    UNRESTRICTED = "unrestricted"
    STALE = "stale"


class ReviewReply(StrEnum):
    APPROVE = "approve"
    REFUSE = "refuse"
    CANCEL = "cancel"
    DEFER = "defer"
    FAIL = "fail"
    MALFORMED = "malformed"


class DecisionState(StrEnum):
    REFUSED = "refused"
    ORDINARY = "ordinary"
    HUMAN = "human"
    REVIEW = "review"
    APPROVED = "approved"
    CONSUMED = "consumed"


@dataclass(frozen=True)
class ReviewLimits:
    """Facts established by the host for one consent scope and bounded payload."""

    route: str
    allowed_tools: frozenset[str]
    deadline: float
    per_turn_limit: int
    fallback: Literal["ask", "deny"]
    route_state: ReviewRoute

    def matches(self, action: PendingDecision) -> bool:
        return (
            self.route_state is ReviewRoute.VERIFIED
            and self.route == action.route
            and action.tool in self.allowed_tools
            and _valid_time(self.deadline)
            and self.deadline > 0
            and type(self.per_turn_limit) is int
            and self.per_turn_limit > 0
            and self.fallback in {"ask", "deny"}
        )


@dataclass(frozen=True)
class ApprovalDecision:
    """Transient oracle state. The host owns dispatch, transitions and effect serialization."""

    action: PendingDecision
    state: DecisionState
    begun_at: float
    review_until: float | None = None
    review_fallback: bool = False


def policy_allows_assistance(requirement: str | None, *, binding_matches: bool) -> bool:
    """Require the current record for the exact host and instance binding."""
    return requirement == "assistance-ok" and binding_matches is True


def _valid_time(value: float) -> bool:
    return type(value) in (int, float) and 0 <= value <= float_info.max


def _same_action(decision: ApprovalDecision, current: PendingDecision, now: float) -> bool:
    return (
        _valid_time(now)
        and _valid_time(decision.action.expiry)
        and now >= decision.begun_at
        and decision.action.verified_effect(current, now=now, consumptions=1)
    )


def _human_or_refused(available: bool) -> DecisionState:
    return DecisionState.HUMAN if available is True else DecisionState.REFUSED


def begin_decision(
    action: PendingDecision,
    *,
    mode: Literal["manual", "smart"],
    native: NativeDecision,
    kind: ActionKind,
    now: float,
    human_available: bool,
    risk: str | None = None,
    review: ReviewLimits | None = None,
    user_refused: bool = False,
    action_attempts: int = 0,
    turn_attempts: int = 0,
) -> ApprovalDecision:
    """Select one request path from current host observations before any disclosure."""
    refused = ApprovalDecision(action, DecisionState.REFUSED, now)
    if (
        user_refused
        or native is NativeDecision.DENY
        or not isinstance(native, NativeDecision)
        or not isinstance(kind, ActionKind)
        or mode not in {"manual", "smart"}
        or not _same_action(refused, action, now)
    ):
        return refused
    if kind in _HUMAN_ONLY:
        return replace(refused, state=_human_or_refused(human_available))
    if native is NativeDecision.ALLOW:
        return replace(refused, state=DecisionState.ORDINARY)
    if mode == "manual" or risk != "low" or review is None or not review.matches(action):
        return replace(refused, state=_human_or_refused(human_available))
    if (
        type(action_attempts) is not int
        or action_attempts != 0
        or type(turn_attempts) is not int
        or not 0 <= turn_attempts < review.per_turn_limit
    ):
        return replace(
            refused, state=_human_or_refused(review.fallback == "ask" and human_available)
        )
    return ApprovalDecision(
        action,
        DecisionState.REVIEW,
        now,
        review_until=min(action.expiry, now + review.deadline),
        review_fallback=review.fallback == "ask",
    )


def resolve_review(
    decision: ApprovalDecision,
    current: PendingDecision,
    *,
    reply: ReviewReply,
    risk: str | None,
    now: float,
    human_available: bool,
) -> ApprovalDecision:
    if decision.state is not DecisionState.REVIEW:
        return decision
    if reply in {ReviewReply.REFUSE, ReviewReply.CANCEL} or not _same_action(
        decision, current, now
    ):
        return cancel_decision(decision)
    if (
        decision.review_until is not None
        and now < decision.review_until
        and reply is ReviewReply.APPROVE
        and risk == "low"
    ):
        return replace(decision, state=DecisionState.APPROVED)
    return ApprovalDecision(
        decision.action,
        _human_or_refused(decision.review_fallback and human_available),
        decision.begun_at,
    )


def resolve_human(
    decision: ApprovalDecision, current: PendingDecision, *, approved: bool, now: float
) -> ApprovalDecision:
    if decision.state is not DecisionState.HUMAN:
        return decision
    if approved is not True or not _same_action(decision, current, now):
        return cancel_decision(decision)
    return replace(decision, state=DecisionState.APPROVED)


def cancel_decision(decision: ApprovalDecision) -> ApprovalDecision:
    if decision.state in {DecisionState.REVIEW, DecisionState.HUMAN, DecisionState.APPROVED}:
        return ApprovalDecision(decision.action, DecisionState.REFUSED, decision.begun_at)
    return decision


def consume_decision(
    decision: ApprovalDecision, current: PendingDecision, *, now: float
) -> tuple[ApprovalDecision, bool]:
    """Return the replacement observation and whether it permits exactly one effect."""
    if decision.state is not DecisionState.APPROVED:
        return decision, False
    if not _same_action(decision, current, now) or (
        decision.review_until is not None and now >= decision.review_until
    ):
        return cancel_decision(decision), False
    return replace(decision, state=DecisionState.CONSUMED), True
