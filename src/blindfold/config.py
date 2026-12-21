"""blindfold.yaml: what to hide, where to forward, what to allow, ask or block.

The file format is versioned (`version: 1`) and documented in docs/policy.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

POLICY_VERSION = 1
PRESETS_DIR = Path(__file__).with_name("presets")
DETECTOR_NAMES = (
    "card", "otp", "api_key", "email", "person", "phone", "password", "url", "address",
    "company", "repo", "channel",
)
# On unless blindfold.yaml lists its own. `company`, `repo` and `channel` are
# opt-in: many company names are plain words, and an agent at work in a code
# host or a chat app often needs to read repo and channel names.
DEFAULT_DETECTORS = ("card", "otp", "api_key", "email", "person", "phone", "password", "url", "address")
DECISIONS = ("allow", "ask", "block")
ACTION_KINDS = ("click", "type", "key")
ACTION_MODES = ("flag", "ask", "block")
ASK_WITH = ("auto", "macos", "terminal", "deny")
ON_INJECTION = ("ask", "redact", "flag", "off")
RECEIPTS_KEY = ("auto", "keychain", "off")

def clean_app_name(name: str) -> str:
    """App name as a person would type it.

    macOS can put invisible format characters in a window's owner name
    (WhatsApp's is reported as "\u200eWhatsApp", with a left-to-right mark).
    Drop every Unicode format character (category Cf: LRM, RLM, zero-width
    spaces, BOM and the like), apply NFKC and collapse whitespace.
    """
    s = unicodedata.normalize("NFKC", str(name))
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return " ".join(s.split())


def app_key(name: str) -> str:
    """Key used to compare app names: cleaned, then casefolded."""
    return clean_app_name(name).casefold()


DEFAULT_UPSTREAMS = {
    # Requests to /anthropic/... go to Anthropic, /openrouter/... to OpenRouter,
    # /ollama/... to a local Ollama; everything else goes to "default".
    "default": "https://api.openai.com",
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "openrouter": "https://openrouter.ai/api",
    "deepseek": "https://api.deepseek.com",
    "ollama": "http://127.0.0.1:11434",
}

DEFAULT_RISKY_WORDS = ["send", "pay", "submit", "purchase", "buy", "delete", "transfer", "confirm"]


@dataclass
class Region:
    """A fixed screen area to black out, in screen points.

    Negative `x` counts from the right edge, negative `y` from the bottom.
    """

    name: str
    x: float
    y: float
    width: float
    height: float


@dataclass
class StaticWindow:
    app: str
    x: float
    y: float
    width: float
    height: float


@dataclass(frozen=True)
class ActionRule:
    """One allow / ask / block rule for the actions a model sends back."""

    name: str
    decision: str  # allow | ask | block
    kinds: tuple[str, ...] = ()  # click, type, key; empty = any
    apps: tuple[str, ...] = ()  # the app the action lands in
    blocked_app: bool | None = None  # lands in an app from blocked_apps
    target_text: tuple[str, ...] = ()  # words at or next to the click / field
    detects: tuple[str, ...] = ()  # typed text holds a card, otp, api_key, email
    keys: tuple[str, ...] = ()  # key combos, e.g. cmd+q
    source: str = "blindfold.yaml"


@dataclass(frozen=True)
class AlwaysAllow:
    """Don't ask when this rule asks about this app. Never overrides a block."""

    rule: str
    app: str


def parse_always_allow(value: Any) -> list[AlwaysAllow]:
    out = []
    for i, d in enumerate(value or []):
        if not isinstance(d, dict) or set(d) != {"rule", "app"} or not all(isinstance(v, str) and v for v in d.values()):
            raise ValueError(f"always_allow[{i}] must be a mapping with rule and app")
        out.append(AlwaysAllow(d["rule"], clean_app_name(d["app"])))
    return out


_RULE_KEYS = {"name", "decision", "when"}
_WHEN_KEYS = {"kind", "app", "blocked_app", "target_text", "detects", "keys"}


def _str_list(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, (str, int)) for v in value):
        raise ValueError(f"{where} must be a string or a list of strings")
    return tuple(str(v) for v in value)


def parse_rule(d: Any, source: str = "blindfold.yaml", index: int = 0) -> ActionRule:
    where = f"action_rules[{index}] in {source}"
    if not isinstance(d, dict):
        raise ValueError(f"{where} must be a mapping with name, decision and when")
    unknown = set(d) - _RULE_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown keys {', '.join(sorted(unknown))}")
    name = str(d.get("name") or f"rule-{index + 1}")
    where = f"rule {name!r} in {source}"
    decision = str(d.get("decision", "")).lower()
    if decision not in DECISIONS:
        raise ValueError(f"{where}: decision must be one of {', '.join(DECISIONS)}")
    when = d.get("when") or {}
    if not isinstance(when, dict):
        raise ValueError(f"{where}: when must be a mapping")
    unknown = set(when) - _WHEN_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown conditions {', '.join(sorted(unknown))}")
    kinds = tuple(k.lower() for k in _str_list(when.get("kind"), f"{where}: kind"))
    kinds = tuple(k for k in kinds if k != "any")
    bad = set(kinds) - set(ACTION_KINDS)
    if bad:
        raise ValueError(f"{where}: unknown kind {', '.join(sorted(bad))}; use {', '.join(ACTION_KINDS)}")
    detects = _str_list(when.get("detects"), f"{where}: detects")
    bad = set(detects) - set(DETECTOR_NAMES)
    if bad:
        raise ValueError(f"{where}: unknown detector {', '.join(sorted(bad))}; use {', '.join(DETECTOR_NAMES)}")
    blocked = when.get("blocked_app")
    if blocked is not None and not isinstance(blocked, bool):
        raise ValueError(f"{where}: blocked_app must be true or false")
    return ActionRule(
        name=name,
        decision=decision,
        kinds=kinds,
        apps=tuple(clean_app_name(a) for a in _str_list(when.get("app"), f"{where}: app")),
        blocked_app=blocked,
        target_text=_str_list(when.get("target_text"), f"{where}: target_text"),
        detects=detects,
        keys=_str_list(when.get("keys"), f"{where}: keys"),
        source=source,
    )


def preset_names() -> list[str]:
    return sorted(p.stem for p in PRESETS_DIR.glob("*.yaml"))


def load_preset(name: str) -> dict[str, Any]:
    path = PRESETS_DIR / f"{name}.yaml"
    if not name or "/" in name or "\\" in name or not path.is_file():
        raise ValueError(f"unknown preset {name!r}; available: {', '.join(preset_names())}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    unknown = set(data) - _PRESET_KEYS
    if unknown:  # pragma: no cover - guards the shipped files
        raise ValueError(f"preset {name}: unknown keys {', '.join(sorted(unknown))}")
    return data


_PRESET_KEYS = {"version", "description", "blocked_apps", "detectors", "regions", "action_rules"}


@dataclass
class Policy:
    version: int = POLICY_VERSION
    # Ready-made rule sets from blindfold/presets/, merged into this policy.
    presets: list[str] = field(default_factory=list)
    blocked_apps: list[str] = field(default_factory=list)
    detectors: list[str] = field(default_factory=lambda: list(DEFAULT_DETECTORS))
    # Names always masked wherever they show (your employer, clients,
    # projects), matched ignoring case, with spaces or hyphens between words.
    company_names: list[str] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    risky_words: list[str] = field(default_factory=lambda: list(DEFAULT_RISKY_WORDS))
    # What happens to a risky action no rule decides: flag (log it),
    # ask (hold the reply and ask you), block (hold it and tell the agent why).
    action_mode: str = "flag"
    # On-screen text that reads like instructions to the agent: ask (before
    # every action while the model can see it), redact (black it out),
    # flag (log it only) or off.
    on_injection: str = "ask"
    # allow / ask / block rules for clicks, typing and key presses.
    action_rules: list[ActionRule] = field(default_factory=list)
    # Asks answered for good: {rule, app} pairs, added from the ask dialog.
    always_allow: list[AlwaysAllow] = field(default_factory=list)
    # How "ask" asks: auto | macos (a dialog) | terminal | deny (never ask; hold).
    ask_with: str = "auto"
    # Seconds to wait for an answer. No answer means no.
    ask_timeout: float = 30.0
    upstreams: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))
    host: str = "127.0.0.1"
    port: int = 7777
    log_dir: Path = field(default_factory=lambda: Path.home() / ".blindfold")
    # Sign every audit record with a key from the macOS Keychain:
    # auto (on a Mac) | keychain | off (hash chain only).
    receipts_key: str = "auto"
    ocr: str = "auto"  # auto | vision | rapidocr | none
    windows: str = "auto"  # auto | quartz | static | none
    static_windows: list[StaticWindow] = field(default_factory=list)
    # Screen size in points, for `windows: static` (Quartz reads it itself).
    screen_width: float | None = None
    screen_height: float | None = None
    # If an image can't be cleaned (bad data, OCR crash), block the request
    # instead of letting the raw frame through.
    fail_closed: bool = True
    label_boxes: bool = True
    thumbnail_width: int = 480
    # Also keep every cleaned frame at full size (after masking, never the
    # raw frame) in log_dir/frames/full, for `blindfold replay`. Off by
    # default: full frames take far more disk than thumbnails.
    save_full_frames: bool = False

    path = None  # the file this came from, if any (no annotation: not a setting)

    def is_blocked_app(self, app: str) -> bool:
        a = app_key(app)
        return bool(a) and any(app_key(b) == a for b in self.blocked_apps)

    def fingerprint(self) -> str:
        """SHA-256 of the parts of the policy that decide what is masked and
        what is allowed. Written into every decision in the audit log, so a
        receipt shows which policy made it."""
        body = {
            "version": self.version,
            "presets": self.presets,
            "blocked_apps": sorted(app_key(a) for a in self.blocked_apps),
            "detectors": sorted(self.detectors),
            "company_names": sorted(n.casefold() for n in self.company_names),
            "regions": [asdict(r) for r in self.regions],
            "risky_words": sorted(w.lower() for w in self.risky_words),
            "action_mode": self.action_mode,
            "on_injection": self.on_injection,
            "action_rules": [asdict(r) for r in self.action_rules],
            "always_allow": sorted([a.rule, app_key(a.app)] for a in self.always_allow),
            "ask_with": self.ask_with,
            "ask_timeout": self.ask_timeout,
            "fail_closed": self.fail_closed,
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _region(d: dict[str, Any]) -> Region:
    return Region(
        name=str(d.get("name", "region")),
        x=float(d["x"]),
        y=float(d["y"]),
        width=float(d["width"]),
        height=float(d["height"]),
    )


def load_policy(path: str | os.PathLike | None = None) -> Policy:
    """Load blindfold.yaml. With no path, look in ./ then ~/.config/blindfold/."""
    candidates = (
        [Path(path)]
        if path
        else [Path("blindfold.yaml"), Path.home() / ".config" / "blindfold" / "blindfold.yaml"]
    )
    data: dict[str, Any] = {}
    found = None
    for p in candidates:
        if p.is_file():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            found = p.resolve()
            break
    else:
        if path:
            raise FileNotFoundError(path)
    pol = policy_from_dict(data)
    pol.path = found
    return pol


def policy_from_dict(data: dict[str, Any]) -> Policy:
    pol = Policy()
    if not isinstance(data, dict):
        raise ValueError("blindfold.yaml must be a mapping of settings")
    known = set(Policy.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown keys in blindfold.yaml: {', '.join(sorted(unknown))}")
    version = data.get("version", POLICY_VERSION)
    if version != POLICY_VERSION:
        raise ValueError(
            f"blindfold.yaml is policy version {version!r}; this Blindfold reads version {POLICY_VERSION}"
        )
    for key, value in data.items():
        if key == "version":
            pol.version = POLICY_VERSION
        elif key == "presets":
            pol.presets = list(_str_list(value, "presets"))
        elif key == "detectors":
            pol.detectors = list(_str_list(value, "detectors"))
            bad = set(pol.detectors) - set(DETECTOR_NAMES)
            if bad:
                raise ValueError(f"unknown detector {', '.join(sorted(bad))}; use {', '.join(DETECTOR_NAMES)}")
        elif key == "company_names":
            pol.company_names = [n.strip() for n in _str_list(value, "company_names") if n.strip()]
        elif key == "action_rules":
            if not isinstance(value or [], list):
                raise ValueError("action_rules must be a list")
            pol.action_rules = [parse_rule(r, "blindfold.yaml", i) for i, r in enumerate(value or [])]
        elif key == "always_allow":
            if not isinstance(value or [], list):
                raise ValueError("always_allow must be a list")
            pol.always_allow = parse_always_allow(value)
        elif key == "action_mode":
            if value not in ACTION_MODES:
                raise ValueError(f"action_mode must be one of {', '.join(ACTION_MODES)}")
            pol.action_mode = value
        elif key == "ask_with":
            if value not in ASK_WITH:
                raise ValueError(f"ask_with must be one of {', '.join(ASK_WITH)}")
            pol.ask_with = value
        elif key == "on_injection":
            value = "off" if value is False else value  # YAML reads a bare `off` as false
            if value not in ON_INJECTION:
                raise ValueError(f"on_injection must be one of {', '.join(ON_INJECTION)}")
            pol.on_injection = value
        elif key == "receipts_key":
            value = "off" if value is False else value  # YAML reads a bare `off` as false
            if value not in RECEIPTS_KEY:
                raise ValueError(f"receipts_key must be one of {', '.join(RECEIPTS_KEY)}")
            pol.receipts_key = value
        elif key == "ask_timeout":
            pol.ask_timeout = float(value)
            if not 1 <= pol.ask_timeout <= 600:
                raise ValueError("ask_timeout must be between 1 and 600 seconds")
        elif key == "regions":
            pol.regions = [_region(r) for r in value or []]
        elif key == "static_windows":
            pol.static_windows = [
                StaticWindow(
                    app=str(w["app"]),
                    x=float(w["x"]),
                    y=float(w["y"]),
                    width=float(w["width"]),
                    height=float(w["height"]),
                )
                for w in value or []
            ]
        elif key == "upstreams":
            pol.upstreams = {**DEFAULT_UPSTREAMS, **{k: str(v).rstrip("/") for k, v in value.items()}}
        elif key == "log_dir":
            pol.log_dir = Path(os.path.expanduser(str(value)))
        else:
            setattr(pol, key, value)
    apply_presets(pol)
    return pol


def apply_presets(pol: Policy) -> None:
    """Merge each listed preset into the policy.

    Blocked apps, detectors and regions are added to yours (no duplicates).
    A preset's rules go after your own rules, in the order the presets are
    listed, so a rule you write always gets the first say.
    """
    seen_apps = {app_key(a) for a in pol.blocked_apps}
    for name in pol.presets:
        data = load_preset(name)
        for a in data.get("blocked_apps") or []:
            if app_key(a) not in seen_apps:
                pol.blocked_apps.append(str(a))
                seen_apps.add(app_key(a))
        for d in data.get("detectors") or []:
            if d not in pol.detectors:
                pol.detectors.append(d)
        names = {r.name for r in pol.regions}
        for r in data.get("regions") or []:
            if r.get("name") not in names:
                pol.regions.append(_region(r))
        pol.action_rules.extend(
            parse_rule(r, f"preset:{name}", i) for i, r in enumerate(data.get("action_rules") or [])
        )
