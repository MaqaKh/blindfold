"""Windows Blindfold itself puts on screen while it asks.

They are masked in every frame, whatever the policy says, so the agent never
sees the question it is waiting on, or the Touch ID sheet behind Allow.

  - the ask dialog: an `osascript` process Blindfold started, known by its pid
  - the Touch ID / password sheet: drawn by the system's `coreautha`, counted
    as ours only while Blindfold is asking for it
"""

from __future__ import annotations

import threading
from contextlib import contextmanager

AUTH_SHEET_OWNER = "coreautha"

_lock = threading.Lock()
_pids: set[int] = set()
_authenticating = 0


@contextmanager
def showing(pid: int):
    """A process of ours has a window up for as long as this block runs."""
    with _lock:
        _pids.add(pid)
    try:
        yield
    finally:
        with _lock:
            _pids.discard(pid)


@contextmanager
def authenticating():
    """Blindfold is waiting on Touch ID or the Mac password."""
    global _authenticating
    with _lock:
        _authenticating += 1
    try:
        yield
    finally:
        with _lock:
            _authenticating -= 1


def is_own(owner_pid: int | None, owner_name: str) -> bool:
    with _lock:
        if owner_pid is not None and owner_pid in _pids:
            return True
        return _authenticating > 0 and owner_name == AUTH_SHEET_OWNER
