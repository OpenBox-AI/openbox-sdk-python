"""Result contracts — Verdict, GuardrailsResult, EvaluationResult, ApprovalResult.

Pure, import-safe module: no network, crypto, OTel, logging, wall-clock, or
random. Strict dataclass constructors AND loose ``from_dict()`` parsers are
both public so callers can work with typed values or raw backend dicts.

Parsing preserves ``raw`` so nothing the backend sent is ever lost, and stays
tolerant of unknown keys (field-shape drift from Core must not crash SDKs).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__all__ = [
    "Verdict",
    "GuardrailsResult",
    "EvaluationResult",
    "ApprovalResult",
    "Patch",
    "PatchDirective",
    "handle_patch",
    "parse_wire_verdict",
]


class Verdict(str, Enum):
    """5-tier graduated response. Priority: HALT > BLOCK > REQUIRE_APPROVAL > CONSTRAIN > ALLOW."""

    ALLOW = "allow"
    CONSTRAIN = "constrain"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"
    HALT = "halt"

    @classmethod
    def from_string(cls, value: str | None) -> Verdict:
        """Parse with v1.0 compat: 'continue'→ALLOW, 'stop'→HALT, 'require-approval'→REQUIRE_APPROVAL."""
        if value is None:
            return cls.ALLOW
        normalized = value.lower().replace("-", "_")
        if normalized == "continue":
            return cls.ALLOW
        if normalized == "stop":
            return cls.HALT
        if normalized in ("require_approval", "request_approval"):
            return cls.REQUIRE_APPROVAL
        try:
            return cls(normalized)
        except ValueError:
            return cls.ALLOW

    @property
    def priority(self) -> int:
        """Priority for aggregation: HALT=5, BLOCK=4, REQUIRE_APPROVAL=3, CONSTRAIN=2, ALLOW=1."""
        return {
            Verdict.ALLOW: 1,
            Verdict.CONSTRAIN: 2,
            Verdict.REQUIRE_APPROVAL: 3,
            Verdict.BLOCK: 4,
            Verdict.HALT: 5,
        }[self]

    @classmethod
    def highest_priority(cls, verdicts: list[Verdict]) -> Verdict:
        """Get highest priority verdict from list. Returns ALLOW if empty."""
        return max(verdicts, key=lambda v: v.priority) if verdicts else cls.ALLOW

    def should_stop(self) -> bool:
        """True if BLOCK or HALT."""
        return self in (Verdict.BLOCK, Verdict.HALT)

    def requires_approval(self) -> bool:
        """True if REQUIRE_APPROVAL."""
        return self == Verdict.REQUIRE_APPROVAL


# The exact strings Core sends in ``verdict`` (Verdict.MarshalJSON →
# VerdictToAction): lowercase, unpadded, one per verdict.
_WIRE_VERDICTS: dict[str, Verdict] = {v.value: v for v in Verdict}
# ``action``: the same five (what Core puts there today) plus the v1.0
# spellings an older Core sent before ``verdict`` existed.
_WIRE_ACTIONS: dict[str, Verdict] = {
    **_WIRE_VERDICTS,
    "continue": Verdict.ALLOW,
    "stop": Verdict.HALT,
    "require-approval": Verdict.REQUIRE_APPROVAL,
}


@dataclass
class GuardrailsResult:
    """Guardrails check result from the governance API.

    Contains redacted input/output that should replace the original activity
    data, plus validation results that can block execution.
    """

    redacted_input: Any = None  # Redacted activity_input/activity_output (JSON-decoded)
    input_type: str = ""  # "activity_input" or "activity_output"
    raw_logs: dict[str, Any] | None = None  # Raw logs from guardrails evaluation
    validation_passed: bool = True  # If False, execution should be stopped
    reasons: list[dict[str, str]] = field(default_factory=list)  # [{type, field, reason}]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardrailsResult:
        return cls(
            redacted_input=data.get("redacted_input"),
            input_type=data.get("input_type", ""),
            raw_logs=data.get("raw_logs"),
            validation_passed=data.get("validation_passed", True),
            reasons=data.get("reasons") or [],
        )

    def get_reason_strings(self) -> list[str]:
        """Extract just the 'reason' field from each reason object."""
        return [r.get("reason", "") for r in self.reasons if r.get("reason")]


# Sentinel distinguishing an absent ``patch`` field from a present JSON ``null``.
# ``dict.get("patch")`` would collapse both to None; membership via this sentinel does not.
_MISSING = object()

# JS Number.MAX_SAFE_INTEGER. Integral numbers must fit within +/- this bound so ``new_input`` can
# never silently change across FE, backend, Core, and Python (json.loads yields arbitrary-precision
# ``int`` and ``float('inf')``, both broader than JS).
_MAX_SAFE_INTEGER = 2**53 - 1


def _numbers_are_safe(value: Any) -> bool:
    """Every number (recursively) must be finite and, if integral, within the JS-safe range.

    ``bool`` is a subclass of ``int`` but is not a number here; a nested bool is a plain leaf
    (top-level ``new_input`` booleans are rejected separately by :func:`_parse_patch`).
    """
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return abs(value) <= _MAX_SAFE_INTEGER
    if isinstance(value, float):
        if math.isinf(value) or math.isnan(value):
            return False
        if value.is_integer():
            return abs(value) <= _MAX_SAFE_INTEGER
        return True
    if isinstance(value, dict):
        return all(_numbers_are_safe(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return all(_numbers_are_safe(v) for v in value)
    return True


@dataclass
class Patch:
    """Optional remediation hint carried on a BLOCK verdict (policy-produced or admin-patch).

    ``new_input`` may be null | str | number | list | dict (boolean rejected). A present
    ``new_input`` of ``None`` is a valid patch (reuses the original input) and is distinct
    from an absent ``patch`` field.
    """

    new_input: Any = None


@dataclass
class PatchDirective:
    """Caller-facing view of a BLOCK with patch, surfaced only via :func:`handle_patch`.

    It is a remediation hint, not proof that a patch was evaluated or executed.
    """

    new_input: Any = None
    governance_event_id: str | None = None
    reason: str | None = None


def _parse_patch(container: dict[str, Any]) -> Patch | None:
    """Parse an optional ``patch`` from a result dict against the frozen wire contract.

    Returns a patch only when ``patch`` is present, is a dict whose ONLY key is ``new_input``,
    and ``new_input`` is null/str/number/list/dict (boolean rejected) with every number finite and,
    if integral, within the JS-safe integer range. An absent field, a JSON ``null`` field, or any
    contract violation yields ``None`` (treated as absent — never an error). A present
    ``new_input`` of ``None`` is preserved as a valid patch.
    """
    patch = container.get("patch", _MISSING)
    if patch is _MISSING or not isinstance(patch, dict):
        return None
    # Exactly the single key new_input (also guarantees new_input is present, not merely null).
    if set(patch.keys()) != {"new_input"}:
        return None
    new_input = patch["new_input"]
    # bool is a subclass of int — reject a boolean new_input BEFORE the number check.
    if isinstance(new_input, bool):
        return None
    if not _numbers_are_safe(new_input):
        return None
    return Patch(new_input=new_input)


@dataclass
class EvaluationResult:
    """Response from a governance evaluation.

    ``guardrails`` and ``guardrails_result`` are the SAME object —
    ``guardrails_result`` is a read-only compatibility alias; there is no way
    for the two to diverge.

    Optional transport/diagnostic fields default to falsy values so strict
    construction stays terse.
    """

    verdict: Verdict
    reason: str | None = None
    policy_id: str | None = None
    risk_score: float = 0.0
    metadata: dict[str, Any] | None = None
    governance_event_id: str | None = None
    guardrails: GuardrailsResult | None = None
    approval_id: str | None = None
    approval_expiration_time: str | None = None
    trust_tier: str | None = None
    alignment_score: float | None = None
    behavioral_violations: list[str] | None = None
    constraints: list[dict[str, Any]] | None = None
    # True when the SDK's fail-open produced this result, or when Core says one of
    # its own checks fell back (any verdict, BLOCK included).
    fallback_used: bool = False
    diagnostics: list[Any] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    patch: Patch | None = None  # Optional BLOCK remediation hint; None = absent

    @property
    def guardrails_result(self) -> GuardrailsResult | None:
        """Alias of ``guardrails`` (same object)."""
        return self.guardrails

    @property
    def action(self) -> str:
        """Backward compat: return the v1.0 action string derived from verdict."""
        if self.verdict == Verdict.ALLOW:
            return "continue"
        if self.verdict == Verdict.HALT:
            return "stop"
        if self.verdict == Verdict.REQUIRE_APPROVAL:
            return "require-approval"
        return self.verdict.value

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvaluationResult:
        """Parse a governance response dict (v1.0 and v1.1 compatible).

        Verdict-first with v1.0 ``action`` fallback — the approval
        *action-precedence* change applies to :class:`ApprovalResult` only.
        Unknown keys are preserved in ``raw``, never an error.
        """
        guardrails = None
        if data.get("guardrails_result"):
            guardrails = GuardrailsResult.from_dict(data["guardrails_result"])
        elif data.get("guardrails"):
            guardrails = GuardrailsResult.from_dict(data["guardrails"])

        verdict = Verdict.from_string(data.get("verdict") or data.get("action", "continue"))

        return cls(
            verdict=verdict,
            reason=data.get("reason"),
            policy_id=data.get("policy_id"),
            risk_score=data.get("risk_score", 0.0),
            metadata=data.get("metadata"),
            governance_event_id=data.get("governance_event_id"),
            guardrails=guardrails,
            approval_id=data.get("approval_id"),
            approval_expiration_time=data.get("approval_expiration_time"),
            trust_tier=data.get("trust_tier"),
            alignment_score=data.get("alignment_score"),
            behavioral_violations=data.get("behavioral_violations"),
            constraints=data.get("constraints"),
            fallback_used=bool(data.get("fallback_used", False)),
            diagnostics=data.get("diagnostics") or [],
            raw=dict(data),
            patch=_parse_patch(data),
        )

    @classmethod
    def fallback_allow(cls, reason: str) -> EvaluationResult:
        """Allow-shaped result for fail-open network-error paths.

        ``fallback_used=True`` marks it as a fallback so callers can tell a
        policy ALLOW from an unreachable-Core ALLOW. A network error must never
        silently flip BLOCK→ALLOW without this marker.
        """
        return cls(verdict=Verdict.ALLOW, reason=reason, fallback_used=True)


@dataclass
class ApprovalResult:
    """Normalized HITL approval-poll response.

    Decision-source precedence: **``action`` wins over ``verdict``** when both
    are present.

    When NEITHER field is present, ``verdict`` is ``None`` (pending-unknown) —
    never auto-ALLOW. Expired approvals block unless the backend explicitly
    returned an allow-shaped verdict/action.
    """

    verdict: Verdict | None = None
    action: str | None = None
    reason: str | None = None
    approval_id: str | None = None
    approval_expiration_time: str | None = None
    expired: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    patch: Patch | None = None  # Present only on an admin-patch BLOCK

    @staticmethod
    def _parse_decision(value: Any) -> Verdict | None:
        """Exact, fail-safe decision parsing: anything not spelled exactly as
        Core sends it (see ``_WIRE_ACTIONS``) is None — still pending. The
        evaluate-path leniency of ``Verdict.from_string`` (unknown -> ALLOW)
        is never used at the human-approval trust boundary."""
        return _WIRE_ACTIONS.get(value) if isinstance(value, str) else None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApprovalResult:
        action = data.get("action")
        # Empty/whitespace action is absent; it must not shadow ``verdict``.
        if not isinstance(action, str) or not action.strip():
            action = None
        verdict_source = action if action is not None else data.get("verdict")
        verdict = cls._parse_decision(verdict_source)
        return cls(
            verdict=verdict,
            action=action,
            reason=data.get("reason"),
            # Normalize ``id`` → ``approval_id``.
            approval_id=data.get("approval_id") or data.get("id"),
            approval_expiration_time=data.get("approval_expiration_time"),
            expired=bool(data.get("expired", False)),
            raw=dict(data),
            patch=_parse_patch(data),
        )

    @property
    def allow_shaped(self) -> bool:
        """True when the backend explicitly returned an allow verdict/action."""
        return self.verdict == Verdict.ALLOW

    def is_blocking(self) -> bool:
        """True when this response must stop the operation.

        Expired approvals are blocking unless explicitly allow-shaped; an
        explicit BLOCK/HALT verdict is blocking regardless of expiry.
        """
        if self.expired:
            return not self.allow_shaped
        return self.verdict is not None and self.verdict.should_stop()

    def is_pending(self) -> bool:
        """True while the approval decision is still outstanding.

        Absent verdict/action (``None``) is pending — never auto-ALLOW.
        REQUIRE_APPROVAL and CONSTRAIN keep polling.
        """
        if self.expired:
            return False
        if self.verdict is None:
            return True
        return self.verdict in (Verdict.REQUIRE_APPROVAL, Verdict.CONSTRAIN)


def parse_wire_verdict(data: Any) -> Verdict | None:
    """The verdict of a successful (2xx) Core evaluate body — the ONE source of
    truth for it — or None when the body is malformed. A malformed 200 is a
    contract violation the caller must block.

    Exact values only: no trimming, no case folding, no aliases in
    ``verdict``. Core serialises ``verdict`` as one of five lowercase strings
    and never null or absent (``openbox-core`` ``internal/content/
    governance.go``: ``GovernanceVerdictPublicResponse.Verdict`` is a plain
    string set from ``Verdict.String()``, since 2026-01-23). So:

    - ``verdict`` present → it must be exactly one of ``_WIRE_VERDICTS``;
      null, padded (``" block "``), mixed case (``"Block"``), an alias or
      any other value is malformed. ``action`` is never consulted then.
    - ``verdict`` absent → a Core older than 2026-01-23 sent only ``action``
      (``"continue"``/``"stop"``); it is used only when exactly one of
      ``_WIRE_ACTIONS``.

    ``EvaluationResult.from_dict`` stays lenient for callers holding their
    own dicts; on the wire its unknown-reads-as-ALLOW default would turn
    schema drift into a silent ALLOW.
    """
    if not isinstance(data, dict):
        return None
    if "verdict" in data:
        value = data["verdict"]
        return _WIRE_VERDICTS.get(value) if isinstance(value, str) else None
    value = data.get("action")
    return _WIRE_ACTIONS.get(value) if isinstance(value, str) else None


def handle_patch(
    result: EvaluationResult | ApprovalResult,
) -> PatchDirective | None:
    """Opt-in, pure inspector: surface a patch directive from a BLOCK with patch.

    Returns a :class:`PatchDirective` ONLY for ``verdict == Verdict.BLOCK`` with a present, valid
    ``patch``. Returns ``None`` for plain BLOCK, every non-BLOCK verdict (including HALT),
    a pending/``None`` verdict, and an expired :class:`ApprovalResult`.

    This does NOT change enforcement: importing or exposing it never auto-applies the patch. A
    caller must invoke it explicitly, and it makes no claim that a replacement was evaluated or
    executed.

    The gate is deliberately ``verdict == Verdict.BLOCK`` — NOT ``is_blocking()`` /
    ``verdict.should_stop()``, which also match HALT (and, for approvals, expired results) and would
    violate the wire-contract invariant that HALT always strips the patch.
    """
    # A stale/expired poll result must not surface a directive, even if verdict == BLOCK.
    if isinstance(result, ApprovalResult) and result.expired:
        return None
    # ApprovalResult.verdict may be None (pending); the != BLOCK comparison handles that. Using
    # getattr keeps this safe if a caller passes an unexpected object.
    if getattr(result, "verdict", None) != Verdict.BLOCK:
        return None

    patch = result.patch
    if patch is None:
        return None

    # governance_event_id is typed on EvaluationResult; ApprovalResult carries it only in raw.
    if isinstance(result, EvaluationResult):
        governance_event_id = result.governance_event_id
    else:
        governance_event_id = result.raw.get("governance_event_id") or result.raw.get("id")

    return PatchDirective(
        new_input=patch.new_input,
        governance_event_id=governance_event_id,
        reason=result.reason,
    )
