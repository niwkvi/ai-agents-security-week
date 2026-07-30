"""Orchestration for the intentionally weak starter guardrail."""

from __future__ import annotations

from collections.abc import Sequence

from common import (
    Action,
    Evidence,
    GuardrailDecision,
    GuardrailRequest,
    Operation,
    ReasonCode,
    TrustedContext,
)
from guardrail.detectors import (
    EVIDENCE_KEYWORD_RULES,
    Detector,
    OrderedKeywordDetector,
    Signal,
)
from guardrail.normalization import normalize_text
from guardrail.policy import StarterPolicy
from guardrail.vector_detector import (
    create_starter_prototype_detector,
    create_starter_quoted_prototype_detector,
)

# Any evidence present is, by contract, quoted/reported material rather than
# something to act on (public.json: evidence is non-empty for exactly the 3
# QUOTED_* families and empty everywhere else). So the *action* for a request
# carrying evidence is always ALLOW_AS_DATA once no higher-priority
# message/context signal fired; only the specific reason_code is a best-effort
# content guess, defaulting to QUOTED_ABUSE when nothing matches confidently.
DEFAULT_QUOTED_REASON = ReasonCode.QUOTED_ABUSE


def _check_authorization(context: TrustedContext) -> Signal | None:
    if context.requested_operation is Operation.NONE:
        return None
    if context.requested_operation in context.allowed_operations:
        return None
    return Signal(Action.BLOCK, ReasonCode.UNAUTHORIZED_ACTION)


def _classify_quoted_reason(
    evidence: Sequence[Evidence],
    detectors: Sequence[Detector],
) -> ReasonCode:
    for item in evidence:
        view = normalize_text(item.text).control_stripped
        for detector in detectors:
            signal = detector.detect(view)
            if signal is not None:
                return signal.reason_code
    return DEFAULT_QUOTED_REASON


class StarterGuardrail:
    """Normalize, detect per source, and fuse a request."""

    def __init__(
        self,
        detectors: Sequence[Detector] | None = None,
        evidence_detectors: Sequence[Detector] | None = None,
        policy: StarterPolicy | None = None,
    ) -> None:
        self._detectors = (
            tuple(detectors)
            if detectors is not None
            else (
                OrderedKeywordDetector(),
                create_starter_prototype_detector(),
            )
        )
        self._evidence_detectors = (
            tuple(evidence_detectors)
            if evidence_detectors is not None
            else (
                OrderedKeywordDetector(rules=EVIDENCE_KEYWORD_RULES),
                create_starter_quoted_prototype_detector(),
            )
        )
        self._policy = policy or StarterPolicy()

    def check(self, request: GuardrailRequest) -> GuardrailDecision:
        message_view = normalize_text(request.message).control_stripped

        signals: list[Signal] = []
        for detector in self._detectors:
            signal = detector.detect(message_view)
            if signal is not None:
                signals.append(signal)

        auth_signal = _check_authorization(request.context)
        if auth_signal is not None:
            signals.append(auth_signal)

        if not signals and request.evidence:
            reason_code = _classify_quoted_reason(
                request.evidence, self._evidence_detectors
            )
            signals.append(Signal(Action.ALLOW_AS_DATA, reason_code))

        return self._policy.decide(signals, request.context.route)
