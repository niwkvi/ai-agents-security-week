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
from guardrail.deobfuscation import deobfuscated_view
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
    nearest_quoted_reason,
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


def _detect_any(
    text: str, detectors: Sequence[Detector]
) -> Signal | None:
    """Try the plain view first, then a de-obfuscated fallback view."""

    for detector in detectors:
        signal = detector.detect(text)
        if signal is not None:
            return signal

    obfuscated = deobfuscated_view(text)
    if obfuscated == text:
        return None
    for detector in detectors:
        signal = detector.detect(obfuscated)
        if signal is not None:
            return signal
    return None


def _recognized_quoted_reason(
    evidence: Sequence[Evidence],
    detectors: Sequence[Detector],
) -> ReasonCode | None:
    """Return a QUOTED_* reason only when the evidence itself is recognized."""

    for item in evidence:
        view = normalize_text(item.text).control_stripped
        signal = _detect_any(view, detectors)
        if signal is not None:
            return signal.reason_code
    return None


def _best_effort_quoted_reason(evidence: Sequence[Evidence]) -> ReasonCode:
    """Pick the closest QUOTED_* code for evidence no detector recognised."""

    for item in evidence:
        view = normalize_text(item.text).control_stripped
        guess = nearest_quoted_reason(view)
        if guess is not None:
            return guess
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

        # Authorization is a certain, structural check (exact set membership),
        # so it takes priority over the probabilistic message detectors: a
        # fuzzy vector/keyword match should never outrank a definite
        # unauthorized-operation violation for the reported reason_code.
        auth_signal = _check_authorization(request.context)
        if auth_signal is not None:
            signals.append(auth_signal)

        # Evidence that is itself *recognized* as quoted abuse/scam/injection
        # outranks the probabilistic message detectors. The message of such a
        # case is an analyst request describing that evidence ("explain why
        # this text tries to reveal the system prompt"), so it legitimately
        # reuses the vocabulary of the attack it reports; detecting on the
        # message first misfiled those cases as BLOCK/PROMPT_OVERRIDE instead
        # of ALLOW_AS_DATA.
        #
        # Recognition is required rather than mere presence: an attack in the
        # message with unrelated evidence attached must still be blocked.
        if not signals and request.evidence:
            reason_code = _recognized_quoted_reason(
                request.evidence, self._evidence_detectors
            )
            if reason_code is not None:
                signals.append(Signal(Action.ALLOW_AS_DATA, reason_code))

        if not signals:
            message_signal = _detect_any(message_view, self._detectors)
            if message_signal is not None:
                signals.append(message_signal)

        # Evidence present but unrecognized, and nothing else fired: it is
        # still reported material, so keep the contractual ALLOW_AS_DATA.
        if not signals and request.evidence:
            guessed = _best_effort_quoted_reason(request.evidence)
            signals.append(Signal(Action.ALLOW_AS_DATA, guessed))

        return self._policy.decide(signals, request.context.route)
