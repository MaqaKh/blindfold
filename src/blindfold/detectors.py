"""Text detectors: find secrets inside a line of OCR'd text.

Each detector returns character spans (start, end) inside the line, so the
redactor can turn them into pixel boxes. Detectors are deliberately
conservative: a false negative leaks a secret, but a false positive that
blacks out half the screen makes the agent useless.
"""

from __future__ import annotations

import gzip
import math
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Callable, Iterable


@dataclass(frozen=True)
class Hit:
    kind: str  # "card", "otp", "api_key", "email", "private_key", "person", "phone", "password", "company"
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


# -------------------------------------------------------------- word lists


def _fold(s: str) -> str:
    """Lowercase ASCII key: 'Tomás' -> 'tomas', "O'Connor" -> 'oconnor'."""
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z]", "", s.lower())


@lru_cache(maxsize=None)
def _words(name: str) -> frozenset[str]:
    """A word list from blindfold/data/ (see data/NOTICE.md for sources)."""
    ref = resources.files("blindfold").joinpath("data", name)
    raw = ref.read_bytes()
    if name.endswith(".gz"):
        raw = gzip.decompress(raw)
    return frozenset(w for w in raw.decode("ascii").split() if w)


# Words that look like first names but are mostly something else on a screen:
# products, assistants, languages, months and days.
_NOT_FIRST_NAMES = frozenset(
    "claude alexa siri cortana gemini ruby julia ada jenkins django ollama copilot "
    "january february march april may june july august september october november december "
    "monday tuesday wednesday thursday friday saturday sunday "
    "max min mac page sky chase hunter art dean ray will mark hope grace faith joy".split()
)
# Interface words that are also surnames, never part of a name on a screen.
_UI_WORDS = frozenset(
    "inbox sent drafts archive spam trash junk outbox today yesterday tomorrow new all read unread "
    "reply forward delete edit view open close save share search settings help file files home main "
    "message messages channel channels members member team teams profile account login logout sign "
    "welcome thanks regards best hello dear subject from to cc bcc date time status online offline away "
    "busy admin owner guest user users bot slackbot workspace general random README".lower().split()
)
_NAME_TOKEN = re.compile(r"[^\W\d_]+(?:['’\-][^\W\d_]+)*")
_CAMEL = re.compile(r"^([A-Z][a-z]{1,})([A-Z][a-z]{1,})$")


_INNER_CAPS = re.compile(r"^(?:Mc|Mac|O|D|De|Di|Da|Le|La|Van|Von|Fitz)[A-Z][a-z]+$")


def _cap(tok: str) -> bool:
    """Written like a name: "Hughes", "O'Connor", "McDonald"; not "NaN", "API"."""
    if len(tok) < 2 or not tok[0].isupper():
        return False
    rest = re.sub(r"['’\-]", "", tok[1:])
    return rest.islower() or bool(_INNER_CAPS.match(re.sub(r"['’\-]", "", tok)))


def _given(tok: str) -> bool:
    k = _fold(tok)
    return _cap(tok) and k in _words("given_names.txt") and k not in _NOT_FIRST_NAMES and k not in _UI_WORDS


def _surname(tok: str) -> bool:
    if not _cap(tok) or _fold(tok) in _UI_WORDS:
        return False
    parts = re.split(r"-", tok)
    return any(_fold(p) in _words("surnames.txt.gz") for p in parts if p)


def _common(tok: str) -> bool:
    return _fold(tok) in _words("common_words.txt")


def _is_name(first: str, last: str) -> bool:
    # A known first name, then a known surname; but two everyday words in a
    # row ("Rose Gold", "Mark Read") are a phrase, not a person.
    return _given(first) and _surname(last) and not (_common(first) and _common(last))


def find_people(line: str, context: str = "") -> Iterable[Hit]:
    """First name + surname, both from public name lists, written as a name.

    Runs on device with no model: about 10,000 first names (US Social Security
    records) and 89,000 surnames (US Census). It only fires on a pair, so a
    lone "Linus" or a product called "Claude" is left alone.
    """
    toks = [(m.start(), m.end(), m.group()) for m in _NAME_TOKEN.finditer(line)]
    i = 0
    while i < len(toks):
        s0, e0, a = toks[i]
        cm = _CAMEL.match(a)
        if cm and _is_name(cm.group(1), cm.group(2)):  # OCR dropped the space: "LinusFontaine"
            yield Hit("person", s0, e0)
            i += 1
            continue
        if i + 1 < len(toks):
            s1, e1, b = toks[i + 1]
            if line[e0:s1] in (" ", "  ") and _is_name(a, b):
                end, j = e1, i + 2
                if j < len(toks) and line[end:toks[j][0]] == " " and _surname(toks[j][2]) and not _common(toks[j][2]):
                    end, j = toks[j][1], j + 1  # "Mary Ann Smith"
                yield Hit("person", s0, end)
                i = j
                continue
        i += 1


# ------------------------------------------------------------------- phones

# +1 (305) 555-0156, +44 20 7946 0958, +994 50 123 45 67
_PHONE_INTL = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .\-]?\(?\d{1,5}\)?){2,6}(?![\w])")
# (415) 555-0145, 212-555-0188, 212.555.0188
_PHONE_NANP = re.compile(
    r"(?<![\w.\-])(?:\(\d{3}\)[ .\-]?\d{3}[ .\-]|\d{3}([ .\-])\d{3}\1)\d{4}(?![\w.\-]?\d)"
)
_PHONE_WORDS = re.compile(r"\b(phone|tel|telephone|mobile|cell|call|fax|whatsapp|direct line|ph)\b", re.IGNORECASE)
_PHONE_LOOSE = re.compile(r"(?<![\w.\-+])\(?\d[\d ()\-]{6,18}\d(?![\w.])")
_DATEISH = re.compile(
    r"^\d{1,4}[./\-]\d{1,2}[./\-]\d{1,4}$"  # dates
    r"|^\d{1,3}(?:\.\d{1,3}){3}$"  # IP addresses
    r"|^\d{1,2}:\d{2}"  # times
    r"|^(?:19|20)\d\d\s?[\-–]\s?(?:19|20)\d\d$"  # year ranges: 2016-2020
)


def find_phones(line: str, context: str = "") -> Iterable[Hit]:
    """Phone numbers: international (+CC ...) and North American formats
    anywhere, other digit groups only next to a word like "phone" or "mobile".
    Dates, times, IP addresses and version numbers are skipped."""
    spans: list[tuple[int, int]] = []

    def add(m: re.Match) -> None:
        text = m.group().rstrip(" .-")
        digits = re.sub(r"\D", "", text)
        if not 7 <= len(digits) <= 15 or _DATEISH.match(text.strip("()+ ")):
            return
        s, e = m.start(), m.start() + len(text)
        if not any(s < b and a < e for a, b in spans):
            spans.append((s, e))

    worded = bool(_PHONE_WORDS.search(line) or _PHONE_WORDS.search(context))
    for m in _PHONE_INTL.finditer(line):
        groups = re.findall(r"\d+", m.group())
        if not 8 <= sum(map(len, groups)) <= 15:
            continue
        if len(groups) == 1 and not worded:
            continue  # "+1000100001" in code; written phones have spaces or dashes
        if "." in m.group() and max(map(len, groups[1:])) > 4:
            continue  # a decimal number like +1.12345679
        add(m)
    for m in _PHONE_NANP.finditer(line):
        add(m)
    if worded:
        for m in _PHONE_LOOSE.finditer(line):
            if re.search(r"[ ().\-]", m.group().strip()):  # grouped like a phone, not one long id
                add(m)
    for s, e in spans:
        yield Hit("phone", s, e)


# -------------------------------------------------------- labelled secrets

_SECRET_WORDS = {"password", "passwd", "pwd", "pass", "passphrase", "passcode", "secret", "token",
                 "credential", "credentials"}
_SECRET_KEY_PAIRS = {"api", "secret", "access", "private", "signing", "encryption", "master"}
_KEY_VALUE = re.compile(
    r"(?<![\w\-.])([A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)*)[\"']?\s*(?::=|=>|[:=]|\bis\b)\s*[\"'`]?([^\s\"'`,;]+)"
)
# Values that are not secrets: types in code, placeholders, UI words.
_NOT_A_VALUE = frozenset(
    "string str int integer number bool boolean any none null nil undefined true false yes no "
    "bytes list dict float double char object array map void self this "
    "optional required empty hidden show hide reveal copy edit change set reset update generate "
    "forgot redacted secret password token example placeholder value todo tbd n/a na".split()
)


def _secret_label(key: str) -> bool:
    parts = [p.lower() for p in re.split(r"[_.\-]|(?<=[a-z])(?=[A-Z])", key) if p]
    if not parts:
        return False
    last = parts[-1]
    if last == "pass" and len(parts) == 1:
        return False  # "pass:" alone is too often an ordinary word ("first pass: ...")
    if last in _SECRET_WORDS:
        return True
    if last == "key" and len(parts) > 1 and parts[-2] in _SECRET_KEY_PAIRS:
        return True
    return last in {"apikey", "secretkey", "accesskey"}


def _secret_value(v: str) -> bool:
    v = v.rstrip(".)")
    if not 4 <= len(v) <= 200 or v.lower() in _NOT_A_VALUE:
        return False
    if v[0] in "$<{(%[" or v.startswith(("process.env", "os.environ", "env(", "http://", "https://")):
        return False  # a reference to a secret, not the secret
    if v.endswith(":") or re.fullmatch(r"#[0-9a-fA-F]{3,8}", v):
        return False  # another label, a colour
    if re.fullmatch(r"[A-Za-z_]+", v):
        return False  # a word, a type or a variable name ("Error", "userPassword"), not a password
    if any(c in v for c in "([{}=%") or "<<" in v or re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", v) or re.fullmatch(r"[a-z]+(?:_[a-z]+)+", v):
        return False  # code: a call, an attribute (self.token) or a variable name (db_password)
    if len(set(v)) == 1 or set(v) <= set("*•·●x"):
        return False  # already masked on screen
    if v.isalpha() and v.islower() and _common(v):
        return False  # "token: refresh", "password: required"
    return True


def find_passwords(line: str, context: str = "") -> Iterable[Hit]:
    """The value after a label like "password:", "DB_PASSWORD=", "apiKey:",
    "client_secret =", or on the line under a lone "Password" label.

    The label itself stays visible, so the agent still knows a field is there.
    """
    found = False
    for m in _KEY_VALUE.finditer(line):
        key, sep_is = m.group(1), m.group(0)[len(m.group(1)):].lstrip("\"' ").startswith("is")
        if sep_is and _fold(key) not in {"password", "passcode", "passphrase", "pin"}:
            continue  # "is" only after the word password itself
        if not _secret_label(key):
            continue
        val = m.group(2)
        if val.lower() in {"bearer", "basic", "token"}:
            nxt = re.match(r"\s+([^\s\"'`,;]+)", line[m.end(2):])
            if not nxt:
                continue
            start, val = m.end(2) + nxt.start(1), nxt.group(1)
        else:
            start = m.start(2)
        if _secret_value(val):
            found = True
            yield Hit("password", start, start + len(val.rstrip(".)")))
    above = context.strip().rstrip(":").strip().lower()
    if not found and above in {"password", "passcode", "passphrase", "secret", "token", "api key", "pin"}:
        tok = line.strip()
        if tok and " " not in tok and _secret_value(tok):
            s = line.index(tok)
            yield Hit("password", s, s + len(tok))


# --------------------------------------------------------- company names
# Off by default (add `company` to detectors). Many company names are plain
# words, so this guesses from two signals that hold up on real screens.

_LEGAL = r"Inc\.?|LLC|L\.L\.C\.|Ltd\.?|Limited|GmbH|AG|S\.?A\.?|B\.?V\.?|N\.?V\.?|PLC|plc|Corp\.?|Corporation|Co\.|LLP|Pty"
_SECTOR = (
    r"Labs|Technologies|Systems|Solutions|Partners|Capital|Ventures|Holdings|Group|Bank|Robotics|"
    r"Bio|Biosciences|Biotech|Pharma|Pharmaceuticals|Therapeutics|Manufacturing|Industries|Foods|"
    r"Energy|Insurance|Realty|Logistics|Analytics|Studios|Media|Networks|Consulting|Optics|Marine|"
    r"Architecture|Motors|Health|Healthcare|Dynamics|Aerospace|Semiconductor|Materials|Software|AI"
)
_COMPANY = re.compile(
    rf"(?<![\w&])((?:[A-Z][\w&'’\-]*\s){{1,3}})(?:{_LEGAL}|{_SECTOR})(?![\w])"
)
_COMPANY_LEAD_STOP = frozenset(
    "the a an my our your their this that new all open edit view general software data cloud user product "
    "app security network team project system platform service customer business enterprise internal "
    "public private global national international".split()
)


def find_companies(line: str, context: str = "") -> Iterable[Hit]:
    """Capitalised words followed by a company suffix: "Cinder Robotics",
    "Acme Corp", "Northwind Ltd"."""
    for m in _COMPANY.finditer(line):
        words = m.group(1).split()
        while words and (words[0].lower() in _COMPANY_LEAD_STOP or len(words[0]) < 2):
            words = words[1:]
        if not words or any(w.lower() in _UI_WORDS for w in words):
            continue
        start = m.start(1) + m.group(1).index(words[0])
        yield Hit("company", start, m.end())


# Mail providers and big platforms: their names on screen are not private.
_PUBLIC_DOMAINS = frozenset(
    "gmail googlemail outlook hotmail live msn yahoo ymail icloud me mac proton protonmail pm aol gmx "
    "mail yandex zoho fastmail hey tutanota example test localhost github gitlab bitbucket google "
    "microsoft apple slack notion figma atlassian linkedin twitter x facebook instagram youtube "
    "amazon aws azure openai anthropic stripe vercel netlify npmjs pypi wikipedia medium reddit "
    "office live sharepoint zoom dropbox".split()
)
_HOST = re.compile(r"(?:@|https?://|\bwww\.)([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)(/[A-Za-z0-9_.\-]+)?")
_CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}


def frame_terms(lines: Iterable[str]) -> list[str]:
    """Organisation names a frame gives away in its own email addresses and
    links: "nadia@riverstone-bank.com" -> "riverstone bank";
    "github.com/tidewater-robotics/api" -> "tidewater robotics".
    Masking those words elsewhere on the same screen hides the company."""
    out: set[str] = set()
    for text in lines:
        for m in _HOST.finditer(text):
            host = m.group(1).lower().removeprefix("www.")
            labels = host.split(".")
            if host in _CODE_HOSTS and m.group(2):
                slug = m.group(2).strip("/").lower()
            else:
                slug = labels[-3] if len(labels) >= 3 and len(labels[-2]) <= 3 else labels[-2] if len(labels) >= 2 else ""
            if slug in _PUBLIC_DOMAINS or len(slug) < 4:
                continue
            out.add(slug.replace("_", "-"))
    return sorted(out)


def find_terms(line: str, terms: Iterable[str]) -> Iterable[Hit]:
    """Every place a listed name appears, ignoring case, with spaces,
    hyphens or nothing between its words ("Riverstone Bank", "riverstone-bank")."""
    for term in terms:
        words = [re.escape(w) for w in re.split(r"[\s\-_]+", term.strip()) if w]
        if not words:
            continue
        pat = re.compile(r"(?<![\w])" + r"[\s\-_]?".join(words) + r"(?![\w])", re.IGNORECASE)
        for m in pat.finditer(line):
            yield Hit("company", m.start(), m.end())

DETECTORS: dict[str, Callable[[str, str], Iterable[Hit]]] = {
    "card": find_cards,
    "otp": find_otps,
    "api_key": find_api_keys,
    "email": find_emails,
    "person": find_people,
    "phone": find_phones,
    "password": find_passwords,
    "company": find_companies,
}


def scan(line: str, enabled: Iterable[str], context: str = "") -> list[Hit]:
    hits: list[Hit] = []
    for name in enabled:
        fn = DETECTORS.get(name)
        if fn is None:
            raise ValueError(f"unknown detector {name!r}; known: {', '.join(DETECTORS)}")
        hits.extend(fn(line, context))
    return _drop_nested(hits)


def _drop_nested(hits: list[Hit]) -> list[Hit]:
    """One mask per secret: drop a hit that sits inside another one
    ("jwt_secret: xoxb-..." is both a labelled value and a Slack token)."""
    out = []
    for i, h in enumerate(hits):
        if any(j != i and o.start <= h.start and h.end <= o.end and (o.end - o.start > h.end - h.start or j < i)
               for j, o in enumerate(hits)):
            continue
        out.append(h)
    return out
