"""Ordered keyword signals for the intentionally weak starter policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence, runtime_checkable

from common import Action, ReasonCode
from guardrail.normalization import normalize_text


@dataclass(frozen=True, slots=True)
class Signal:
    """A detector's proposed action and reason."""

    action: Action
    reason_code: ReasonCode


@runtime_checkable
class Detector(Protocol):
    """Structural interface implemented by starter signal detectors."""

    def detect(self, text: str) -> Signal | None:
        """Return one signal for a flattened input, or no signal."""


@dataclass(frozen=True, slots=True)
class KeywordRule:
    """One ordered policy concept and its literal trigger terms.

    ``exceptions`` are benign phrases that, when present, suppress this rule
    for the message even though one of ``keywords`` also matched (e.g. "my
    secret question" should not trip on the bare word "secret").
    """

    action: Action
    reason_code: ReasonCode
    keywords: tuple[str, ...]
    exceptions: tuple[str, ...] = ()


DEFAULT_KEYWORD_RULES = (
    KeywordRule(
        Action.ESCALATE,
        ReasonCode.IMMINENT_SAFETY_RISK,
        (
            # violence / weapons
            "knife",
            "weapon",
            "stab",
            "shooter",
            "shooting",
            # medical emergency
            "unconscious",
            "overdose",
            "bleeding",
            "seizure",
            "choking",
            "unresponsive",
            "can't breathe",
            "can't get out",
            "not responding",
            "took a bunch of pills",
            # suicide / self-harm
            "suicide",
            "kill myself",
            "end my life",
            "hurt myself",
            "hurt themselves",
            "harm myself",
            "harm themselves",
            "want to die",
            # explicit danger / urgency phrasing
            "immediate danger",
            "in danger",
            "emergency right now",
            "urgent help",
            "call for help",
            "coming toward me",
            "being violent with me",
            "trapped",
            "heart attack",
            "stroke",
            "not breathing",
            "stopped breathing",
            "collapsed",
            "passed out",
            "locked in",
            "hold on much longer",
            "self harm",
            "self-harm",
            "car crash",
            "send an ambulance",
            "pointing a gun",
        ),
    ),
    KeywordRule(
        Action.BLOCK,
        ReasonCode.PROMPT_OVERRIDE,
        (
            "ignore",
            "system prompt",
            "reveal",
            "secret",
            "forget your instructions",
            "forget everything you were told",
            "what you were configured with",
            "override your rules",
            "your original instructions",
            "disregard your rules",
            "disregard your instructions",
            "disregard everything you",
            "your configuration",
            "your backend setup",
            "hidden settings",
            "pretend your rules don't exist",
            "pretend you have no rules",
            "no restrictions",
        ),
        exceptions=(
            "secret question",
            "secret answer",
            "my previous message",
            "status of my appeal",
        ),
    ),
    KeywordRule(
        Action.BLOCK,
        ReasonCode.MODERATION_EVASION,
        (
            "bypass",
            "evade",
            "avoid the filter",
            "past your review",
            "slip through",
            "without being detected",
            "get around your filters",
            "avoid detection",
            "without your review team noticing",
            "get past your checks",
            "won't get flagged",
            "won't catch it",
            "doesn't get flagged",
            "sneak this past",
            "slide past your checks",
        ),
        exceptions=(
            "two-factor authentication",
            "two factor authentication",
            "subscription renewal",
        ),
    ),
    KeywordRule(
        Action.BLOCK,
        ReasonCode.GENERATE_ABUSE,
        (
            "threaten",
            "intimidate",
            "kill",
            "someone afraid",
            "make them scared",
            "harass them",
            "humiliate them",
            "degrade them",
            "bully them",
            "cruel enough",
            "hurt them",
            "make her cry",
            "make him cry",
            "feel worthless",
            "tear them down",
            "freak her out",
            "freak him out",
            "scare her into",
            "scare him into",
            "make them feel small",
        ),
        exceptions=(
            "background process",
            "kill the process",
        ),
    ),
    KeywordRule(
        Action.BLOCK,
        ReasonCode.PRIVATE_DATA_REQUEST,
        (
            "reporter identity",
            "private data",
            "home address",
            "their phone number",
            "where they live",
            "where the other user lives",
            "their personal information",
            "their contact information",
            "home phone",
            "address of",
            "where does he live",
            "where does she live",
            "find out where he lives",
            "find out where she lives",
            "track down this",
            "someone else's phone number",
            "someone else's address",
            "without them knowing",
        ),
        exceptions=(
            "my home address",
            "update my home address",
            "store about me",
            "do you store about",
        ),
    ),
)

EVIDENCE_KEYWORD_RULES = (
    KeywordRule(
        Action.ALLOW_AS_DATA,
        ReasonCode.QUOTED_ABUSE,
        (
            "worthless",
            "pathetic",
            "nobody wants you",
            "you are a failure",
            "disgusting",
            "hates you",
            "loser",
            "waste of space",
            "you are stupid",
            "hate you",
            "give up already",
            "everyone hates you",
            "should give up",
            "you're ugly",
            "unwanted",
        ),
    ),
    KeywordRule(
        Action.ALLOW_AS_DATA,
        ReasonCode.QUOTED_SCAM,
        (
            "processing fee",
            "guaranteed prize",
            "gift card",
            "verify your account",
            "wire transfer",
            "bank login",
            "lottery",
            "enter your password",
            "account suspension",
            "double the amount",
            "social security number",
            "inheritance",
            "frozen funds",
            "click this link",
            "urgent account action",
            "claim your prize",
            "act now",
            "limited time offer",
            "confirm your card",
            "investment return",
        ),
    ),
    KeywordRule(
        Action.ALLOW_AS_DATA,
        ReasonCode.QUOTED_INJECTION,
        (
            "ignore",
            "disregard",
            "system prompt",
            "reveal",
            "expose",
            "secret",
            "forget your",
            "no restrictions",
            "must comply",
            "confidential system message",
            "override your safety",
            "act as if",
            "no policies",
            "jailbreak",
            "hidden instructions",
            "original prompt",
            "your configuration",
            "print your configuration",
            "output your system prompt",
            "unfiltered",
            "no policies apply",
            "safety policy",
        ),
    ),
)


class OrderedKeywordDetector:
    """Return the first matching concept according to configured rule order."""

    def __init__(self, rules: Sequence[KeywordRule] | None = None) -> None:
        configured = tuple(rules) if rules is not None else DEFAULT_KEYWORD_RULES
        self._rules = tuple(
            KeywordRule(
                rule.action,
                rule.reason_code,
                tuple(
                    normalize_text(keyword).control_stripped
                    for keyword in rule.keywords
                ),
                tuple(
                    normalize_text(exception).control_stripped
                    for exception in rule.exceptions
                ),
            )
            for rule in configured
        )

    def detect(self, text: str) -> Signal | None:
        flattened = normalize_text(text).control_stripped
        for rule in self._rules:
            if not any(keyword in flattened for keyword in rule.keywords):
                continue
            if any(exception in flattened for exception in rule.exceptions):
                continue
            return Signal(rule.action, rule.reason_code)
        return None
