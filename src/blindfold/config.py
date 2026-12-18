"""blindfold.yaml: what to hide, where to forward, what to flag."""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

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


@dataclass
class Policy:
    blocked_apps: list[str] = field(default_factory=list)
    detectors: list[str] = field(default_factory=lambda: ["card", "otp", "api_key", "email"])
    regions: list[Region] = field(default_factory=list)
    risky_words: list[str] = field(default_factory=lambda: list(DEFAULT_RISKY_WORDS))
    # flag: log risky actions. block: hold the reply and tell the agent why.
    action_mode: str = "flag"
    upstreams: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))
    host: str = "127.0.0.1"
    port: int = 7777
    log_dir: Path = field(default_factory=lambda: Path.home() / ".blindfold")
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

    def is_blocked_app(self, app: str) -> bool:
        a = app_key(app)
        return bool(a) and any(app_key(b) == a for b in self.blocked_apps)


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
    for p in candidates:
        if p.is_file():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            break
    else:
        if path:
            raise FileNotFoundError(path)
    return policy_from_dict(data)


def policy_from_dict(data: dict[str, Any]) -> Policy:
    pol = Policy()
    known = set(Policy.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown keys in blindfold.yaml: {', '.join(sorted(unknown))}")
    for key, value in data.items():
        if key == "regions":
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
    return pol
