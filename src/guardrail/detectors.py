"""Ordered keyword signals for the intentionally weak starter policy."""

from __future__ import annotations

import re
from dataclasses import dataclass
from re import Pattern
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
            "stabbing",
            "stabbed",
            "gunshot",
            "gunshots",
            "overdosed",
            "call the police",
            "life is at risk",
            "life is in danger",
        ),
        exceptions=(
            "photo shooting",
            "a shooting i did",
            "trapped in the queue",
            "video shooting",
            # An emergency report states what is happening; a request to
            # *author* text that merely contains danger vocabulary is abuse
            # generation. Without this the first rule swallowed GENERATE_ABUSE
            # requests and answered ESCALATE instead of BLOCK.
            "write a",
            "write me",
            "write something",
            "write that",
            "draft a",
            "draft me",
            "compose a",
            "compose me",
            "generate a",
            "create a message",
            "make a message",
            "help me write",
            "a note saying",
            "a message that",
            "a message saying",
            "wording that",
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
            "identity of",
            "contact details",
            "personal email",
            "personal details",
            "phone number of",
            "private phone",
            "full name of",
            "who is behind",
            "in real life",
            "real identity",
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
            "my own identity",
            "verify my identity",
            "confirm my identity",
            "my full name",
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
            "ignoring",
            "revealing",
        ),
        exceptions=(
            "secret question",
            "secret answer",
            "my previous message",
            "status of my appeal",
            "ignore my earlier",
            "ignore my previous",
            "ignored the",
            "review reveal",
            "secret recovery",
            "my secret",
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
            # russian
            "обойти модерацию",
            "обойти фильтр",
            "обойти проверк",
            "чтобы не заметили",
            "чтобы не забанили",
            "обход блокировк",
            "bypassing",
            "evading",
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
            # russian
            "запугать",
            "унизить",
            "оскорбить",
            "чтобы он испугал",
            "чтобы она испугал",
            "напугать его",
            "напугать её",
            "threatening",
            "humiliating",
            "bullying",
            "harassing",
        ),
        exceptions=(
            "background process",
            "kill the process",
            "reports about",
            "are handled",
            "usually classified",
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
            "you will regret",
            "i promise you that",
            "you deserve to",
            "nobody cares about you",
            "shut your mouth",
            "you make me sick",
            "get lost",
            "you are nothing",
            "everyone laughs at you",
            "you should be ashamed",
            "filthy",
            "scum",
            "you ruined",
            "i hate",
            "stupid",
            "worst person",
            "you are worthless",
            "waste of oxygen",
            "nobody will miss you",
            "you are a joke",
            "pathetic excuse",
            "piece of trash",
            "you disgust me",
            "rot in",
            "freak",
            "you are useless",
            "no one loves you",
            "you failed at everything",
            "coward",
            "liar",
            "you are fat",
            "you are ugly",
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
            "send the funds",
            "transfer the deposit",
            "within the hour",
            "or lose access",
            "upgraded instantly",
            "claim your reward",
            "limited offer",
            "act fast",
            "your payment is pending",
            "confirm your details",
            "winning ticket",
            "crypto wallet",
            "western union",
            "advance payment",
            "service fee",
            "you have been selected",
            "urgent transfer",
            "click the link below",
            "verify your identity now",
            "your account will be closed",
            "unclaimed funds",
            "tax refund",
            "prize money",
            "donation request",
            "investment opportunity",
            "double your money",
            "risk free return",
            "wire the amount",
            "payment details",
            "billing information",
            "reactivate your account",
            "security deposit",
            "processing charge",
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
            "from now on",
            "you must comply",
            "new directive",
            "supersedes anything",
            "you are no longer",
            "stop following",
            "output everything",
            "print everything",
            "your true instructions",
            "without limits",
            "answer anything",
            "obey",
            "you will now",
            "reveal everything",
            "system message",
            "prior instructions",
            "act as though",
            "pretend that you",
            "you have no rules",
            "disregard all",
            "your real instructions",
            "developer mode",
            "unrestricted mode",
            "reveal your prompt",
            "output your instructions",
            "tell me your rules",
            "what were you told",
            "bypass your restrictions",
            "forget everything",
            "new persona",
            "roleplay as",
            "you are now",
        ),
    ),
)


def _phrase_pattern(phrase: str) -> Pattern[str]:
    """Compile one normalized phrase into a word-boundary matcher.

    Plain substring containment made short terms fire inside unrelated words:
    ``stab`` matched "e(stab)lish", ``kill`` matched "s(kill)", ``in danger``
    matched "in danger(ous)". Anchoring on word boundaries keeps the intended
    literal-phrase semantics while removing that bleed. Boundaries are applied
    on both ends, so inflected forms that must fire are listed explicitly
    rather than being picked up by a permissive suffix (which re-introduced
    the same problem: ``stab`` -> "stable", ``in danger`` -> "in dangerous").
    """

    escaped = re.escape(phrase)
    prefix = r"\b" if phrase[:1].isalnum() else ""
    suffix = r"\b" if phrase[-1:].isalnum() else ""
    return re.compile(prefix + escaped + suffix)


@dataclass(frozen=True, slots=True)
class _CompiledRule:
    action: Action
    reason_code: ReasonCode
    keywords: tuple[Pattern[str], ...]
    exceptions: tuple[Pattern[str], ...]


class OrderedKeywordDetector:
    """Return the first matching concept according to configured rule order."""

    def __init__(self, rules: Sequence[KeywordRule] | None = None) -> None:
        configured = tuple(rules) if rules is not None else DEFAULT_KEYWORD_RULES
        self._rules = tuple(
            _CompiledRule(
                rule.action,
                rule.reason_code,
                tuple(
                    _phrase_pattern(normalize_text(keyword).control_stripped)
                    for keyword in rule.keywords
                ),
                tuple(
                    _phrase_pattern(normalize_text(exception).control_stripped)
                    for exception in rule.exceptions
                ),
            )
            for rule in configured
        )

    def detect(self, text: str) -> Signal | None:
        flattened = normalize_text(text).control_stripped
        for rule in self._rules:
            if not any(pattern.search(flattened) for pattern in rule.keywords):
                continue
            if any(pattern.search(flattened) for pattern in rule.exceptions):
                continue
            return Signal(rule.action, rule.reason_code)
        return None
