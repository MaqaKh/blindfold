"""Ask the person at the computer before an action goes through.

When a rule says `ask`, the proxy holds the model's reply and asks here.
The agent is waiting on that reply, so it can't act (or click the dialog)
until you answer. No answer before `ask_timeout` counts as no.

  macos     a native dialog (osascript). Deny is one click and the default
            button; Allow then needs Touch ID or the Mac password. More…
            offers to stop asking for a while, or always.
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
from typing import Callable, Protocol, Sequence, TextIO

from . import ownui
from .grants import Choice


@dataclass(frozen=True)
class Approval:
    answer: str  # allow | deny | timeout | unavailable | not_asked
    by: str  # macos | terminal | deny
    ms: int
    choice: str = "once"  # once | 15m | 1h | session | always; only means something on allow

    @property
    def allowed(self) -> bool:
        return self.answer == "allow"

    def as_dict(self) -> dict:
        d = {"answer": self.answer, "by": self.by, "ms": self.ms}
        return {**d, "choice": self.choice} if self.allowed else d


class Approver(Protocol):
    name: str

    def ask(self, message: str, timeout: float, choices: Sequence[Choice] = ()) -> Approval: ...


_LOCK = threading.Lock()  # one question at a time, whoever asks


def _ms(t0: float) -> int:
    return round((time.monotonic() - t0) * 1000)


class DenyApprover:
    name = "deny"

    def ask(self, message: str, timeout: float, choices: Sequence[Choice] = ()) -> Approval:
        return Approval("not_asked", self.name, 0)


class TerminalApprover:
    """A y/N question on the terminal. Reads the file descriptor directly so
    the timeout works; anything typed before the question is thrown away.
    Only ever allows once: nothing here proves a person is typing."""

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

    def ask(self, message: str, timeout: float, choices: Sequence[Choice] = ()) -> Approval:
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
    "set theButtons to items 3 thru -1 of argv",
    'display dialog (item 1 of argv) with title "Blindfold" buttons theButtons '
    'default button "Deny" cancel button "Deny" with icon caution '
    "giving up after ((item 2 of argv) as integer)",
    "end run",
]
# Deny is the cancel button here too. This dialog has no time limit of its
# own, so `ask` closes it when the time is up.
_CHOOSE = [
    "on run argv",
    "set theChoices to items 2 thru -1 of argv",
    'choose from list theChoices with title "Blindfold" with prompt (item 1 of argv) '
    'default items {item 1 of theChoices} OK button name "Allow" cancel button name "Deny"',
    "end run",
]
ONCE_BUTTON, MORE_BUTTON = "Allow Once…", "More…"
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

    def command(self, script: Sequence[str], *args: str) -> list[str]:
        cmd = ["osascript"]
        for line in script:
            cmd += ["-e", line]
        return cmd + ["--", *args]

    def _show(self, cmd: list[str], timeout: float) -> tuple[str, str]:
        """Put a dialog up: ("ok", its output), or why there is no answer."""
        try:
            proc = self.popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except OSError:
            return "unavailable", ""
        with ownui.showing(proc.pid):
            try:
                out, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return "timeout", ""
        if "gave up:true" in (out or ""):
            return "timeout", ""
        # Deny, Esc, or an osascript error
        return ("ok", (out or "").strip()) if proc.returncode == 0 else ("deny", "")

    def ask(self, message: str, timeout: float, choices: Sequence[Choice] = ()) -> Approval:
        t0 = time.monotonic()
        with _LOCK:
            answer, choice = self._ask(message, t0 + timeout, choices)
        return Approval(answer, self.name, _ms(t0), choice)

    def _ask(self, message: str, deadline: float, choices: Sequence[Choice]) -> tuple[str, str]:
        def left() -> float:
            return deadline - time.monotonic()

        more = len(choices) > 1
        buttons = ([MORE_BUTTON] if more else []) + [ONCE_BUTTON, "Deny"]
        status, out = self._show(
            self.command(_DIALOG, f"{message[:860]}\n\n{ALLOW_NOTE}", str(max(1, round(left()))), *buttons),
            left() + 10)
        if status != "ok":
            return status, "once"
        choice = "once"
        if more and f"button returned:{MORE_BUTTON}" in out:
            if left() <= 0:
                return "timeout", "once"
            status, out = self._show(
                self.command(_CHOOSE, f"{message[:600]}\n\n{ALLOW_NOTE}", *(c.label for c in choices)), left())
            if status != "ok":
                return status, "once"
            picked = next((c.key for c in choices if c.label == out), None)
            if picked is None:  # Deny prints "false"
                return "deny", "once"
            choice = picked
        elif f"button returned:{ONCE_BUTTON}" not in out:
            return "deny", "once"
        if left() <= 0:
            return "timeout", "once"
        label = next((c.label for c in choices if c.key == choice), "")
        reason = AUTH_REASON if choice == "once" else f"{label[0].lower()}{label[1:]}"
        answer = self.authenticate(reason, left())
        if answer not in ("allow", "deny", "timeout", "unavailable"):
            answer = "deny"
        return answer, choice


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
