"""Standing answers to an `ask`: for a while, or for good.

  - A timed grant ("stop asking about WhatsApp for 15 minutes") lives in this
    process only. It ends when its time is up, when Blindfold stops, or as
    soon as blindfold.yaml changes in any way.
  - "Always" is written to blindfold.yaml as an `always_allow` entry, where
    you can see it and delete it.

Both only ever skip a question. They never override a `block`.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import yaml

from .config import AlwaysAllow, app_key, parse_always_allow

ONCE = "once"
ALWAYS = "always"
DURATIONS: dict[str, float | None] = {"15m": 15 * 60, "1h": 60 * 60, "session": None}


@dataclass(frozen=True)
class Choice:
    key: str  # once | 15m | 1h | session | always
    label: str


def choices_for(asks: Iterable[tuple[str | None, str | None]], can_save: bool) -> list[Choice]:
    """What the person may pick for these (rule, app) asks, narrowest first.
    Anything wider than once needs every action to land in a known app."""
    asks = list(asks)
    out = [Choice(ONCE, "Allow once")]
    if not asks or not all(rule and app for rule, app in asks):
        return out
    apps = " and ".join(dict.fromkeys(app for _, app in asks))
    out += [
        Choice("15m", f"Stop asking about {apps} for 15 minutes"),
        Choice("1h", f"Stop asking about {apps} for 1 hour"),
        Choice("session", f"Stop asking about {apps} until Blindfold stops"),
    ]
    if can_save:
        what = ", ".join(dict.fromkeys(f"{rule} in {app}" for rule, app in asks))
        out.append(Choice(ALWAYS, f"Always allow {what} (saved in blindfold.yaml)"))
    return out


class Grants:
    def __init__(self, config: Path | None = None, wall: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic):
        self.config, self.wall, self.mono = config, wall, mono
        self._lock = threading.Lock()
        self._until: dict[str, tuple[str, float, float] | tuple[str, None, None]] = {}
        self._stamp = self._read_stamp()

    def _read_stamp(self) -> str | None:
        if self.config is None:
            return None
        try:
            return hashlib.sha256(self.config.read_bytes()).hexdigest()
        except OSError:
            return "unreadable"

    def _expire(self) -> None:
        stamp = self._read_stamp()
        if stamp != self._stamp:
            self._stamp = stamp
            self._until.clear()
        # Both clocks: the monotonic one stops while the Mac sleeps, and the
        # wall clock can be set back.
        for app, (_, wall, mono) in list(self._until.items()):
            if wall is not None and (self.wall() >= wall or self.mono() >= mono):
                del self._until[app]

    def add(self, apps: Iterable[str], key: str) -> None:
        seconds = DURATIONS[key]
        with self._lock:
            self._expire()
            for app in apps:
                self._until[app_key(app)] = (
                    (key, None, None) if seconds is None
                    else (key, self.wall() + seconds, self.mono() + seconds))

    def covers(self, app: str | None) -> str | None:
        """The grant (15m, 1h, session) that covers this app right now."""
        if not app:
            return None
        with self._lock:
            self._expire()
            hit = self._until.get(app_key(app))
            return hit[0] if hit else None


def save_always_allow(path: Path, entries: Iterable[AlwaysAllow]) -> list[AlwaysAllow]:
    """Add entries to `always_allow` in blindfold.yaml, leaving every other
    line as it is. Returns what was added. Raises ValueError, with the file
    untouched, if the result wouldn't read back as exactly that change."""
    path = Path(path).resolve()
    text = path.read_text(encoding="utf-8")
    before = yaml.safe_load(text) or {}
    have = parse_always_allow(before.get("always_allow"))
    new = [e for e in dict.fromkeys(entries) if e not in have]
    if not new:
        return []
    # JSON strings are valid YAML, and quote whatever an app name may hold.
    items = [f"  - {{rule: {json.dumps(e.rule)}, app: {json.dumps(e.app, ensure_ascii=False)}}}" for e in new]
    lines = text.splitlines()
    at = next((i for i, l in enumerate(lines) if l.startswith("always_allow:")), None)
    if at is None:
        lines += ["", "# Added from Blindfold's ask dialog. Delete a line to be asked again.", "always_allow:", *items]
    elif lines[at].split("#")[0].strip() in ("always_allow:", "always_allow: []"):
        lines[at] = "always_allow:"
        lines[at + 1:at + 1] = items
    else:
        raise ValueError("always_allow in blindfold.yaml isn't a plain list; add the entry by hand")
    result = "\n".join(lines) + "\n"
    try:
        after = yaml.safe_load(result)
        ok = (parse_always_allow(after.pop("always_allow")) in (new + have, have + new)
              and after == {k: v for k, v in before.items() if k != "always_allow"})
    except (yaml.YAMLError, ValueError, AttributeError, KeyError):
        ok = False
    if not ok:
        raise ValueError("couldn't add to always_allow without disturbing blindfold.yaml; add the entry by hand")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".blindfold-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(result)
        os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except OSError:
        os.unlink(tmp)
        raise
    return new
