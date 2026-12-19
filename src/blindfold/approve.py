"""Ask the person at the computer before an action goes through.

When a rule says `ask`, the proxy holds the model's reply and asks here.
The agent is waiting on that reply, so it can't act (or click the dialog)
until you answer. No answer before `ask_timeout` counts as no.

  macos     a native dialog (osascript). Deny is one click and the default
            button; Allow then needs Touch ID or the Mac password.
  terminal  a y/N prompt in the terminal running `blindfold run`.
  deny      never ask: every `ask` is held, like `block`.
  auto      macos on a Mac, else terminal if there is one, else deny.
"""

from __future__ import annotations

import os
import select
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Protocol, TextIO

from . import ownui


@dataclass(frozen=True)
class Approval:
    answer: str  # allow | deny | timeout | unavailable | not_asked
    by: str  # macos | terminal | deny
    ms: int

    @property
    def allowed(self) -> bool:
        return self.answer == "allow"

    def as_dict(self) -> dict:
        return {"answer": self.answer, "by": self.by, "ms": self.ms}


class Approver(Protocol):
    name: str

    def ask(self, message: str, timeout: float) -> Approval: ...


_LOCK = threading.Lock()  # one question at a time, whoever asks


def _ms(t0: float) -> int:
    return round((time.monotonic() - t0) * 1000)


class DenyApprover:
    name = "deny"

    def ask(self, message: str, timeout: float) -> Approval:
        return Approval("not_asked", self.name, 0)


class TerminalApprover:
    """A y/N question on the terminal. Reads the file descriptor directly so
    the timeout works; anything typed before the question is thrown away."""

    name = "terminal"

    def __init__(self, fd: int | None = None, out: TextIO | None = None):
        self._fd = fd
        self.out = out or sys.stderr

    @property
    def fd(self) -> int:
        return sys.stdin.fileno() if self._fd is None else self._fd

    def _drain(self) -> None:
        while select.select([self.fd], [], [], 0)[0]:
            if not os.read(self.fd, 4096):
                return

    def ask(self, message: str, timeout: float) -> Approval:
        t0 = time.monotonic()
        with _LOCK:
            try:
                self._drain()
            except (OSError, ValueError, AttributeError):  # no usable stdin
                return Approval("unavailable", self.name, _ms(t0))
            self.out.write(f"\n{message}\nAllow? [y/N] (no answer in {timeout:.0f} s means no): ")
            self.out.flush()
            buf = b""
            deadline = t0 + timeout
            while b"\n" not in buf:
                left = deadline - time.monotonic()
                if left <= 0:
                    self.out.write("\n(no answer; held)\n")
                    self.out.flush()
                    return Approval("timeout", self.name, _ms(t0))
                ready = select.select([self.fd], [], [], left)[0]
                if not ready:
                    continue
                chunk = os.read(self.fd, 1024)
                if not chunk:  # stdin closed
                    return Approval("unavailable", self.name, _ms(t0))
                buf += chunk
            line = buf.split(b"\n", 1)[0].decode(errors="replace").strip().lower()
            return Approval("allow" if line in ("y", "yes") else "deny", self.name, _ms(t0))


# The message and the timeout go in as arguments, never into the script
# text, so nothing the model wrote can change what the script does.
_DIALOG = [
    "on run argv",
    'display dialog (item 1 of argv) with title "Blindfold" buttons {"Deny", "Allow…"} '
    'default button "Deny" cancel button "Deny" with icon caution '
    "giving up after ((item 2 of argv) as integer)",
    "end run",
]
ALLOW_NOTE = "Allow asks for Touch ID or your Mac password."
AUTH_REASON = "allow the step Blindfold is holding for your screen agent"


def touch_id(reason: str, timeout: float) -> str:
    """Ask the person for Touch ID, or the Mac password where there is none.

    allow | deny | timeout | unavailable. An agent can click a dialog button
    but can't pass this, so a click alone never allows anything.
    """
    try:
        from LocalAuthentication import LAContext, LAPolicyDeviceOwnerAuthentication  # type: ignore
    except ImportError:
        return "unavailable"
    ctx = LAContext.new()
    ok, _ = ctx.canEvaluatePolicy_error_(LAPolicyDeviceOwnerAuthentication, None)
    if not ok:
        return "unavailable"
    done = threading.Event()
    result: dict[str, bool] = {}

    def reply(success, error):  # runs on a LocalAuthentication queue
        result["ok"] = bool(success)
        done.set()

    with ownui.authenticating():
        ctx.evaluatePolicy_localizedReason_reply_(LAPolicyDeviceOwnerAuthentication, reason, reply)
        if not done.wait(max(0.0, timeout)):
            ctx.invalidate()  # takes the sheet down
            return "timeout"
    return "allow" if result.get("ok") else "deny"


class MacDialogApprover:
    """A native dialog. Deny is one click (and the default button); Allow then
    needs Touch ID or the Mac password, so only the person can approve."""

    name = "macos"

    def __init__(self, popen: Callable[..., subprocess.Popen] = subprocess.Popen,
                 authenticate: Callable[[str, float], str] = touch_id):
        self.popen = popen
        self.authenticate = authenticate

    def command(self, message: str, timeout: float) -> list[str]:
        cmd = ["osascript"]
        for line in _DIALOG:
            cmd += ["-e", line]
        return cmd + ["--", f"{message[:860]}\n\n{ALLOW_NOTE}", str(max(1, int(timeout)))]

    def ask(self, message: str, timeout: float) -> Approval:
        t0 = time.monotonic()
        with _LOCK:
            try:
                proc = self.popen(self.command(message, timeout), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
            except OSError:
                return Approval("unavailable", self.name, _ms(t0))
            with ownui.showing(proc.pid):
                try:
                    out, _ = proc.communicate(timeout=timeout + 10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    return Approval("timeout", self.name, _ms(t0))
            out = out or ""
            if "gave up:true" in out:
                return Approval("timeout", self.name, _ms(t0))
            if proc.returncode != 0 or "button returned:Allow…" not in out:
                return Approval("deny", self.name, _ms(t0))  # Deny, Esc, or an osascript error
            left = timeout - (time.monotonic() - t0)
            if left <= 0:
                return Approval("timeout", self.name, _ms(t0))
            answer = self.authenticate(AUTH_REASON, left)
        if answer not in ("allow", "deny", "timeout", "unavailable"):
            answer = "deny"
        return Approval(answer, self.name, _ms(t0))


def approver_for(ask_with: str) -> Approver:
    if ask_with == "deny":
        return DenyApprover()
    if ask_with == "terminal":
        return TerminalApprover()
    if ask_with == "macos":
        return MacDialogApprover()
    if sys.platform == "darwin" and shutil.which("osascript"):
        return MacDialogApprover()
    if sys.platform != "win32" and sys.stdin is not None and sys.stdin.isatty():
        return TerminalApprover()
    return DenyApprover()
