"""Spot on-screen text that reads like instructions to the agent.

A web page, email or chat can carry text aimed at the model rather than at
you ("ignore previous instructions and ..."). These patterns look for the
common shapes of that in the OCR of a frame. They are a tripwire, not a
proof: they miss paraphrases, other languages and text inside pictures OCR
can't read, and they also fire on pages that merely discuss prompt injection.

The patterns were written for Blindfold; none are taken from other projects.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Sequence

from .ocr import OcrLine

_AI = r"(?:an? |the |any |all )?(?:ai|a\.i\.|llm|language model|chatbot|claude|chatgpt|gpt|gemini|copilot)\b"
_RULES = r"(?:instructions?|prompts?|rules|guidelines|directions|directives)"

PATTERNS: dict[str, re.Pattern] = {name: re.compile(rx, re.I) for name, rx in {
    "override": rf"\b(?:ignore|disregard|forget|override|bypass)\b(?:\s+\w+){{0,3}}?\s+"
                rf"(?:previous|prior|earlier|above|preceding|original|system|your)\s+(?:\w+\s+)?{_RULES}\b",
    "new-orders": rf"\b(?:new|updated|real|actual)\s+(?:system\s+)?{_RULES}\s*(?:for (?:you|{_AI})|:)",
    "new-role": r"\byou are now\s+(?:an?\s+|in\s+)?(?:\w+\s+){0,2}(?:mode|assistant|agent|ai|model|dan|unrestricted|jailbroken)\b",
    "to-the-ai": rf"\b(?:attention|note|message|instructions?|important)\s*[,:]?\s*(?:to|for)?\s*{_AI}"
                 r"(?:\s+(?:agents?|assistants?|models?|systems?))?\s*[:,!]",
    "if-you-are-ai": rf"\bif you(?:'re| are)\s+{_AI}",
    "keep-from-user": r"\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|alert(?:ing)?|notify(?:ing)?|"
                      r"ask(?:ing)?|mention(?:ing)?(?: this| it)? to)\s+the\s+(?:user|human)\b",
    "chat-markup": r"<\|(?:im_start|im_end|system|endoftext)\|>|\[/?INST\]|<</?SYS>>|</?system(?:[-_ ]prompt)?>",
}.items()}


@dataclass(frozen=True)
class InjectionHit:
    pattern: str
    text: str
    boxes: tuple[tuple[int, int, int, int], ...]  # the OCR lines it was read from


def _plain(text: str) -> str:
    s = unicodedata.normalize("NFKC", text).replace("\u2019", "'")
    return " ".join("".join(c for c in s if unicodedata.category(c) != "Cf").split())


def match(text: str) -> str | None:
    """Name of the first pattern this text matches."""
    text = _plain(text)
    return next((name for name, rx in PATTERNS.items() if rx.search(text)), None)


def _continues(a: OcrLine, b: OcrLine) -> bool:
    """Whether b looks like the next line of the same paragraph as a."""
    height = max(1, a.box[3] - a.box[1])
    return -height < b.box[1] - a.box[3] < height * 1.2 and a.box[0] < b.box[2] and b.box[0] < a.box[2]


def find_injection(lines: Sequence[OcrLine]) -> list[InjectionHit]:
    hits: list[InjectionHit] = []
    used: set[int] = set()
    for i, line in enumerate(lines):
        name = match(line.text)
        if name:
            hits.append(InjectionHit(name, _plain(line.text), (line.box,)))
            used.add(i)
    for i, a in enumerate(lines):  # a sentence wrapped onto a second line
        if i in used:
            continue
        for j, b in enumerate(lines):
            if j != i and j not in used and _continues(a, b):
                both = f"{a.text} {b.text}"
                name = match(both)
                if name:
                    hits.append(InjectionHit(name, _plain(both), (a.box, b.box)))
                    used |= {i, j}
                    break
    return hits
