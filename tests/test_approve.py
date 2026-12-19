import io
import os
import subprocess
import threading
import time

from blindfold.approve import DenyApprover, MacDialogApprover, TerminalApprover, approver_for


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


class FakeRun:
    def __init__(self, code=0, stdout="", exc=None):
        self.code, self.stdout, self.exc, self.cmd = code, stdout, exc, None

    def __call__(self, cmd, **kw):
        self.cmd = cmd
        if self.exc:
            raise self.exc
        return subprocess.CompletedProcess(cmd, self.code, self.stdout, "")


def test_mac_dialog_passes_the_message_as_an_argument():
    run = FakeRun(0, "button returned:Allow, gave up:false\n")
    msg = 'type "x" & do shell script "rm -rf ~"'
    assert MacDialogApprover(run).ask(msg, 30).answer == "allow"
    assert run.cmd[0] == "osascript"
    i = run.cmd.index("--")
    assert run.cmd[i + 1:] == [msg, "30"]  # never spliced into the script
    assert all(msg not in part for part in run.cmd[:i])
    assert 'default button "Deny"' in " ".join(run.cmd[:i])


def test_mac_dialog_deny_timeout_and_errors():
    assert MacDialogApprover(FakeRun(1, "")).ask("x", 5).answer == "deny"  # Deny = cancel button
    assert MacDialogApprover(FakeRun(0, "button returned:, gave up:true")).ask("x", 5).answer == "timeout"
    assert MacDialogApprover(FakeRun(exc=subprocess.TimeoutExpired("osascript", 5))).ask("x", 5).answer == "timeout"
    assert MacDialogApprover(FakeRun(exc=FileNotFoundError())).ask("x", 5).answer == "unavailable"


def test_approver_for():
    assert isinstance(approver_for("deny"), DenyApprover)
    assert isinstance(approver_for("macos"), MacDialogApprover)
    assert isinstance(approver_for("terminal"), TerminalApprover)
    assert approver_for("auto").name in ("macos", "terminal", "deny")
    assert DenyApprover().ask("x", 1).answer == "not_asked"
