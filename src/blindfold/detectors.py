"""Text detectors: find secrets inside a line of OCR'd text.

Each detector returns character spans (start, end) inside the line, so the
redactor can turn them into pixel boxes. Detectors are deliberately
conservative: a false negative leaks a secret, but a false positive that
blacks out half the screen makes the agent useless.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Callable, Iterable


@dataclass(frozen=True)
class Hit:
    kind: str  # "card", "otp", "api_key", "email", "private_key"
    start: int
    end: int


# --------------------------------------------------------------------- cards

# 13-19 digits, optionally split by single spaces or dashes (OCR keeps those).
_CARD = re.compile(r"(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])")


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def find_cards(line: str, context: str = "") -> Iterable[Hit]:
    for m in _CARD.finditer(line):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_ok(digits) and len(set(digits)) > 1:
            yield Hit("card", m.start(), m.end())


# ---------------------------------------------------------- one-time codes

_OTP_WORDS = re.compile(
    r"\b(code|otp|passcode|verification|verify|one[- ]time|2fa|security code|pin)\b",
    re.IGNORECASE,
)
# 4-8 digits, optionally split in the middle ("123 456" / "123-456").
_OTP = re.compile(r"(?<![\d.,$€£])\b(\d{3,4}[ -]?\d{3,4}|\d{4,8})\b(?![\d.,%])")


def find_otps(line: str, context: str = "") -> Iterable[Hit]:
    """A short number counts as a code only near a word like 'code' or 'OTP'.

    `context` is the line above, because many apps print "Your code is" on one
    line and the digits on the next.
    """
    # The line above counts only if it holds the code word and no code of its
    # own ("Your login code" / "482 913"), so one code doesn't taint the next line.
    above = bool(_OTP_WORDS.search(context)) and not any(
        4 <= len(re.sub(r"\D", "", m.group())) <= 8 for m in _OTP.finditer(context)
    )
    if not (_OTP_WORDS.search(line) or above):
        return
    for m in _OTP.finditer(line):
        digits = re.sub(r"\D", "", m.group())
        if not 4 <= len(digits) <= 8:
            continue
        before = line[max(0, m.start() - 2):m.start()]
        after = line[m.end():m.end() + 2]
        if re.fullmatch(r"\d[-/:]", before) or re.fullmatch(r"[-/:]\d", after):
            continue  # part of a date or time like 2026-12-18
        yield Hit("otp", m.start(), m.end())


# ------------------------------------------------------------------ API keys

_KEY_PATTERNS = [
    r"sk-ant-[A-Za-z0-9_\-]{20,}",          # Anthropic
    r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}",  # OpenAI
    r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",  # Stripe
    r"AKIA[0-9A-Z]{16}",                      # AWS access key id
    r"gh[pousr]_[A-Za-z0-9]{30,}",            # GitHub tokens
    r"github_pat_[A-Za-z0-9_]{40,}",
    r"xox[abprs]-[A-Za-z0-9\-]{10,}",         # Slack
    r"AIza[0-9A-Za-z_\-]{30,}",               # Google API key
    r"hf_[A-Za-z0-9]{30,}",                   # Hugging Face
    r"glpat-[A-Za-z0-9_\-]{20,}",             # GitLab
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",  # JWT
]
_KEY = re.compile("|".join(f"(?:{p})" for p in _KEY_PATTERNS))
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{32,}")


def shannon_entropy(s: str) -> float:
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def find_api_keys(line: str, context: str = "") -> Iterable[Hit]:
    taken: list[tuple[int, int]] = []
    for m in _KEY.finditer(line):
        taken.append((m.start(), m.end()))
        yield Hit("api_key", m.start(), m.end())
    for m in _PRIVATE_KEY.finditer(line):
        yield Hit("private_key", m.start(), m.end())
    # Unknown vendors: long, mixed, high-entropy tokens.
    for m in _TOKENISH.finditer(line):
        if any(m.start() < e and s < m.end() for s, e in taken):
            continue
        tok = m.group()
        classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
        if classes >= 3 and shannon_entropy(tok) >= 4.0:
            yield Hit("api_key", m.start(), m.end())


# -------------------------------------------------------------------- emails

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")


def find_emails(line: str, context: str = "") -> Iterable[Hit]:
    for m in _EMAIL.finditer(line):
        yield Hit("email", m.start(), m.end())


DETECTORS: dict[str, Callable[[str, str], Iterable[Hit]]] = {
    "card": find_cards,
    "otp": find_otps,
    "api_key": find_api_keys,
    "email": find_emails,
}


def scan(line: str, enabled: Iterable[str], context: str = "") -> list[Hit]:
    hits: list[Hit] = []
    for name in enabled:
        fn = DETECTORS.get(name)
        if fn is None:
            raise ValueError(f"unknown detector {name!r}; known: {', '.join(DETECTORS)}")
        hits.extend(fn(line, context))
    return hits
