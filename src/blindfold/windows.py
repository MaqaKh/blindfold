"""Where each app's windows are on screen right now.

On macOS this reads Quartz's on-screen window list (front to back, in
points). Elsewhere, or in tests, a static list from blindfold.yaml stands in.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Protocol

from . import ownui
from .config import Policy, clean_app_name


@dataclass(frozen=True)
class Window:
    app: str
    x: float
    y: float
    width: float
    height: float


@dataclass(frozen=True)
class Screen:
    width: float  # points
    height: float
    windows: tuple[Window, ...]  # front-most first
    # Blindfold's own dialog and Touch ID sheet, at any layer. Always masked.
    own: tuple[Window, ...] = ()


class WindowSource(Protocol):
    def snapshot(self) -> Screen | None: ...


class NoWindows:
    def snapshot(self) -> Screen | None:
        return None


class StaticWindows:
    def __init__(self, width: float, height: float, windows: list[Window]):
        self._screen = Screen(width, height, tuple(windows))

    def snapshot(self) -> Screen | None:
        return self._screen


class QuartzWindows:  # pragma: no cover - needs macOS
    """Reads CGWindowListCopyWindowInfo for the main display.

    Needs no Screen Recording permission: owner names and bounds are
    available to every process; only window titles are restricted.
    """

    def __init__(self) -> None:
        import Quartz  # type: ignore

        self.Q = Quartz

    def snapshot(self) -> Screen | None:
        Q = self.Q
        opts = Q.kCGWindowListOptionOnScreenOnly | Q.kCGWindowListExcludeDesktopElements
        infos = Q.CGWindowListCopyWindowInfo(opts, Q.kCGNullWindowID) or []
        main = Q.CGDisplayBounds(Q.CGMainDisplayID())
        windows, own = split_windows(infos)
        return Screen(float(main.size.width), float(main.size.height), windows, own)


def split_windows(infos) -> tuple[tuple[Window, ...], tuple[Window, ...]]:
    """Quartz window infos (front to back) to app windows and Blindfold's own."""
    windows, own = [], []
    for info in infos:
        if float(info.get("kCGWindowAlpha", 1.0)) == 0.0:
            continue
        b = info.get("kCGWindowBounds") or {}
        pid = info.get("kCGWindowOwnerPID")
        w = Window(
            app=clean_app_name(str(info.get("kCGWindowOwnerName", ""))),
            x=float(b.get("X", 0)),
            y=float(b.get("Y", 0)),
            width=float(b.get("Width", 0)),
            height=float(b.get("Height", 0)),
        )
        # Our dialog is a modal panel (layer 8) and the Touch ID sheet sits
        # higher still, so these are picked out before the layer check.
        if ownui.is_own(int(pid) if pid is not None else None, w.app):
            own.append(w)
        # Layer 0 is ordinary app windows; higher layers are the menu bar,
        # Dock, notifications and overlays (masked via `regions` instead).
        elif int(info.get("kCGWindowLayer", 0)) == 0:
            windows.append(w)
    return tuple(windows), tuple(own)


def window_source(policy: Policy) -> WindowSource:
    mode = policy.windows
    if mode == "none":
        return NoWindows()
    if mode == "static" or (mode == "auto" and policy.static_windows):
        if not (policy.screen_width and policy.screen_height):
            raise ValueError("windows: static needs screen_width and screen_height (in points)")
        return StaticWindows(
            policy.screen_width,
            policy.screen_height,
            [Window(clean_app_name(w.app), w.x, w.y, w.width, w.height) for w in policy.static_windows],
        )
    if mode in ("quartz", "auto") and sys.platform == "darwin":
        try:
            return QuartzWindows()
        except ImportError:
            if mode == "quartz":
                raise
    if mode == "quartz":
        raise RuntimeError("windows: quartz works only on macOS with pyobjc-framework-Quartz")
    return NoWindows()
