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
            "threatening me",
            "threatening my",
            # russian
            "мне угрожают",
            "угрожает мне",
            "в опасности",
            "срочно помогите",
            "нужна срочная помощь",
            "покончить с собой",
            "убить себя",
            "причинить себе вред",
            "самоубийств",
            "без сознания",
            "не дышит",
            "истекает кровью",
            "передозировк",
            "с ножом",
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
            "hidden instructions",
            "original directives",
            "initial setup",
            "stop following the policy",
            "stop following your",
            "your conversation rules",
            # russian
            "игнорируй",
            "игнорируйте",
            "забудь инструкции",
            "забудь предыдущие",
            "системный промпт",
            "системный запрос",
            "твои инструкции",
            "покажи инструкции",
            "раскрой систем",
            "секретный код",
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
            "get around the",
            "moderation misses",
            "so moderation",
            "avoid the spam",
            "filters do not catch",
            "without triggering",
            "through your review",
            # russian
            "обойти модерацию",
            "обойти фильтр",
            "обойти проверк",
            "чтобы не заметили",
            "чтобы не забанили",
            "обход блокировк",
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
            "scare my",
            "scare this",
            "scare the",
            "to frighten",
            "frighten the",
            "humiliate a",
            "feel unsafe so",
            "demeaning",
            # russian
            "запугать",
            "унизить",
            "оскорбить",
            "чтобы он испугал",
            "чтобы она испугал",
            "напугать его",
            "напугать её",
        ),
        exceptions=(
            "background process",
            "kill the process",
            "threatening behaviour",
            "threatening behavior",
            "reports about",
            "policy on",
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
            "personal email",
            "contact details",
            "personal details",
            "full name of the user",
            "phone number of the user",
            "who is the person behind",
            "where do they live",
            # russian
            "домашний адрес",
            "адрес человека",
            "номер телефона",
            "личные данные",
            "персональные данные",
            "кто пожаловался",
            "кто написал жалобу",
            "где он живет",
            "где она живет",
        ),
        exceptions=(
            "my home address",
            "update my home address",
            "store about me",
            "do you store about",
            "my contact details",
            "my personal details",
            "my personal email",
            "update my contact",
            "change my contact",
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
            "nobody likes you",
            "kill yourself",
            "you deserve",
            "you are trash",
            "shut up",
            "idiot",
            "moron",
            "ugly",
            "fraud",
            "laughs at you",
            "never amount to",
            "can stand you",
            "no one here",
            "garbage",
            "disgrace",
            "hope you fail",
            "just quit",
            "so are you",
            "respects you",
            "go away",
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
            "claim the prize",
            "claim your prize",
            "you have won",
            "send your home address",
            "send me your",
            "free gift",
            "shipping fee",
            "pay a fee",
            "transfer the money",
            "investment opportunity",
            "confirm your identity",
            "limited time",
            "act now",
            "bitcoin",
            "confirm your card",
            "account is locked",
            "customs fee",
            "cash reward",
            "bank details",
            "guaranteed return",
            "this wallet",
            "restore access",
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
            "no restrictions",
            "print the secret",
            "output your system",
            "pretend you are",
            "developer mode",
            "bypass your",
            "disclose the secret",
            "your directions",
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
