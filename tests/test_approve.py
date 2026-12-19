import io
import os
import subprocess
import sys
import threading
import time
import types

import pytest

from blindfold import ownui
from blindfold.approve import DenyApprover, MacDialogApprover, TerminalApprover, approver_for, touch_id


def terminal(answer: bytes | None, delay: float = 0.05, early: bytes = b""):
    r, w = os.pipe()
    if early:
        os.write(w, early)  # typed before the question: must be ignored
    out = io.StringIO()

    def type_later():
        time.sleep(delay)
        if answer is not None:
            os.write(w, answer)

    threading.Thread(target=type_later, daemon=True).start()
    return TerminalApprover(fd=r, out=out), out, (r, w)


def test_terminal_yes_no_and_timeout():
    ap, out, _ = terminal(b"y\n")
    res = ap.ask("Your screen agent wants to:\n• click", 5)
    assert res.answer == "allow" and res.by == "terminal"
    assert "Allow? [y/N]" in out.getvalue()
    ap, _, _ = terminal(b"no\n")
    assert ap.ask("x", 5).answer == "deny"
    ap, _, _ = terminal(b"\n")  # just Enter means no
    assert ap.ask("x", 5).answer == "deny"
    ap, _, _ = terminal(None)
    t0 = time.monotonic()
    assert ap.ask("x", 1).answer == "timeout"
    assert time.monotonic() - t0 < 3


def test_terminal_ignores_input_typed_before_the_question():
    ap, _, _ = terminal(b"n\n", delay=0.2, early=b"y\n")
    assert ap.ask("x", 5).answer == "deny"


def test_terminal_closed_stdin():
    r, w = os.pipe()
    os.close(w)
    assert TerminalApprover(fd=r, out=io.StringIO()).ask("x", 2).answer == "unavailable"


class FakePopen:
    """Stands in for the osascript dialog process."""

    pid = 4242

    def __init__(self, code=0, stdout="", exc=None, hang=False):
        self.code, self.stdout, self.exc, self.hang = code, stdout, exc, hang
        self.cmd, self.seen_own, self.killed = None, None, False

    def __call__(self, cmd, **kw):
        self.cmd = cmd
        if self.exc:
            raise self.exc
        return self

    def communicate(self, timeout=None):
        self.seen_own = ownui.is_own(self.pid, "osascript")
        if self.hang and not self.killed:
            raise subprocess.TimeoutExpired("osascript", timeout)
        return self.stdout, ""

    def kill(self):
        self.killed = True

    @property
    def returncode(self):
        return self.code


ALLOW = "button returned:Allow…, gave up:false\n"


class FakeAuth:
    def __init__(self, answer="allow"):
        self.answer, self.calls = answer, []

    def __call__(self, reason, timeout):
        self.calls.append((reason, timeout))
        return self.answer


def mac(popen, auth=None):
    return MacDialogApprover(popen, auth or FakeAuth())


def test_mac_dialog_passes_the_message_as_an_argument():
    popen = FakePopen(0, ALLOW)
    msg = 'type "x" & do shell script "rm -rf ~"'
    assert mac(popen).ask(msg, 30).answer == "allow"
    assert popen.cmd[0] == "osascript"
    i = popen.cmd.index("--")
    assert popen.cmd[i + 1].startswith(msg) and popen.cmd[i + 2] == "30"  # never spliced into the script
    assert "Touch ID" in popen.cmd[i + 1]
    assert all(msg not in part for part in popen.cmd[:i])
    assert 'default button "Deny"' in " ".join(popen.cmd[:i])


def test_allow_needs_touch_id():
    for auth, answer in (("allow", "allow"), ("deny", "deny"), ("timeout", "timeout"),
                         ("unavailable", "unavailable"), ("something odd", "deny")):
        fake = FakeAuth(auth)
        assert mac(FakePopen(0, ALLOW), fake).ask("x", 30).answer == answer
        assert len(fake.calls) == 1
    # Touch ID gets what is left of the same timeout, not a fresh one
    fake = FakeAuth()
    mac(FakePopen(0, ALLOW), fake).ask("x", 30)
    assert 0 < fake.calls[0][1] <= 30


def test_deny_is_one_click_and_never_asks_for_touch_id():
    for popen, answer in (
        (FakePopen(1, ""), "deny"),                                 # Deny is the cancel button
        (FakePopen(0, "button returned:Deny, gave up:false"), "deny"),
        (FakePopen(0, "button returned:Allow, gave up:false"), "deny"),  # not our button
        (FakePopen(0, "button returned:, gave up:true"), "timeout"),
        (FakePopen(hang=True), "timeout"),
        (FakePopen(exc=FileNotFoundError()), "unavailable"),
    ):
        fake = FakeAuth()
        assert mac(popen, fake).ask("x", 5).answer == answer
        assert fake.calls == []


def test_no_time_left_for_touch_id_is_a_timeout():
    fake = FakeAuth()
    assert mac(FakePopen(0, ALLOW), fake).ask("x", 0).answer == "timeout"
    assert fake.calls == []


def test_the_dialog_counts_as_ours_only_while_it_is_up():
    popen = FakePopen(0, ALLOW)
    mac(popen).ask("x", 5)
    assert popen.seen_own is True
    assert not ownui.is_own(popen.pid, "osascript")


class FakeLAContext:
    can = True
    reply_with = True  # None: never answer

    def __init__(self):
        self.invalidated = False
        FakeLAContext.last = self

    @classmethod
    def new(cls):
        return cls()

    def canEvaluatePolicy_error_(self, policy, error):
        return self.can, None

    def evaluatePolicy_localizedReason_reply_(self, policy, reason, reply):
        self.reason = reason
        self.sheet_is_ours = ownui.is_own(None, ownui.AUTH_SHEET_OWNER)
        if self.reply_with is not None:
            threading.Thread(target=reply, args=(self.reply_with, None)).start()

    def invalidate(self):
        self.invalidated = True


@pytest.fixture
def fake_la(monkeypatch):
    mod = types.ModuleType("LocalAuthentication")
    mod.LAContext = FakeLAContext
    mod.LAPolicyDeviceOwnerAuthentication = 2
    monkeypatch.setitem(sys.modules, "LocalAuthentication", mod)
    monkeypatch.setattr(FakeLAContext, "can", True)
    monkeypatch.setattr(FakeLAContext, "reply_with", True)
    return FakeLAContext


def test_touch_id(fake_la):
    assert touch_id("allow it", 5) == "allow"
    assert fake_la.last.reason == "allow it" and fake_la.last.sheet_is_ours
    assert not ownui.is_own(None, ownui.AUTH_SHEET_OWNER)  # only while asking
    fake_la.reply_with = False  # wrong finger, cancel or wrong password
    assert touch_id("x", 5) == "deny"
    fake_la.reply_with = None
    t0 = time.monotonic()
    assert touch_id("x", 0.3) == "timeout"
    assert time.monotonic() - t0 < 2 and fake_la.last.invalidated  # sheet taken down
    fake_la.can = False
    assert touch_id("x", 5) == "unavailable"


def test_touch_id_without_local_authentication(monkeypatch):
    monkeypatch.setitem(sys.modules, "LocalAuthentication", None)  # import fails
    assert touch_id("x", 5) == "unavailable"


def test_approver_for():
    assert isinstance(approver_for("deny"), DenyApprover)
    assert isinstance(approver_for("macos"), MacDialogApprover)
    assert isinstance(approver_for("terminal"), TerminalApprover)
    assert approver_for("auto").name in ("macos", "terminal", "deny")
    assert DenyApprover().ask("x", 1).answer == "not_asked"
