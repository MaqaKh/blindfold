"""Allow once, for a while, or always. All of them skip an ask, never a block."""

import pytest
import yaml
from fastapi.testclient import TestClient

from blindfold.approve import Approval
from blindfold.audit import AuditLog, read_records
from blindfold.config import AlwaysAllow, load_policy, policy_from_dict
from blindfold.grants import Grants, choices_for, save_always_allow
from blindfold.proxy import create_app
from blindfold.receipts import format_receipt, receipts
from blindfold.windows import StaticWindows

from .conftest import FakeOcr
from .test_proxy import Upstream
from .test_proxy_rules import PAY, chat_body, tool_calls


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def test_choices_go_from_narrow_to_wide():
    assert [c.key for c in choices_for([("r", "WhatsApp")], True)] == ["once", "15m", "1h", "session", "always"]
    assert [c.key for c in choices_for([("r", "WhatsApp")], False)] == ["once", "15m", "1h", "session"]
    assert [c.key for c in choices_for([("r", "WhatsApp"), ("r", None)], True)] == ["once"]  # app unknown
    both = choices_for([("r", "Mail"), ("r", "WhatsApp"), ("r", "Mail")], True)
    assert both[1].label == "Stop asking about Mail and WhatsApp for 15 minutes"


def test_grants_run_out_on_either_clock():
    for moved in ("wall", "mono"):
        wall, mono = Clock(), Clock()
        g = Grants(None, wall, mono)
        g.add(["\u200eWhatsApp"], "15m")
        g.add(["Mail"], "session")
        assert g.covers("WhatsApp") == "15m" and g.covers("Safari") is None and g.covers(None) is None
        clock = wall if moved == "wall" else mono  # asleep, or clock set back: one of them stands still
        clock.t += 15 * 60
        assert g.covers("whatsapp") is None and g.covers("Mail") == "session"


def test_grants_end_when_the_policy_file_changes(tmp_path):
    f = tmp_path / "blindfold.yaml"
    f.write_text("port: 1\n")
    g = Grants(f)
    g.add(["Mail"], "session")
    assert g.covers("Mail")
    f.write_text("port: 2\n")
    assert g.covers("Mail") is None
    g.add(["Mail"], "1h")
    f.unlink()
    assert g.covers("Mail") is None


CONFIG = """# my settings
port: 7777   # keep

action_rules:
  - {name: mine, decision: ask, when: {app: Notes}}
"""


def test_always_is_added_without_touching_the_rest(tmp_path):
    f = tmp_path / "blindfold.yaml"
    f.write_text(CONFIG)
    f.chmod(0o600)
    a, b = AlwaysAllow("mine", "Notes"), AlwaysAllow("other", 'Odd "app": #1')
    assert save_always_allow(f, [a, a]) == [a]
    assert save_always_allow(f, [b, a]) == [b]
    assert save_always_allow(f, [b]) == []
    assert f.read_text().startswith(CONFIG) and f.stat().st_mode & 0o777 == 0o600
    assert set(load_policy(f).always_allow) == {a, b}
    assert [p.name for p in tmp_path.iterdir()] == ["blindfold.yaml"]


def test_always_leaves_a_file_it_cant_extend_alone(tmp_path):
    f = tmp_path / "blindfold.yaml"
    text = "always_allow: [{rule: r, app: A}]\n"
    f.write_text(text)
    with pytest.raises(ValueError, match="by hand"):
        save_always_allow(f, [AlwaysAllow("mine", "Notes")])
    assert f.read_text() == text


def test_bad_always_allow_entries_are_rejected():
    for bad in ([{"rule": "r"}], ["x"], [{"rule": "r", "app": ""}], "x"):
        with pytest.raises(ValueError, match="always_allow"):
            policy_from_dict({"always_allow": bad})


# ---------------------------------------------------------------- the proxy


def send(client, desktop):
    return client.post("/v1/chat/completions", json=chat_body(desktop))


class Picks:
    name = "fake"

    def __init__(self, choice):
        self.choice, self.asked = choice, []

    def ask(self, message, timeout, choices=()):
        self.asked.append([c.key for c in choices])
        return Approval("allow", self.name, 1, self.choice)


def stack(tmp_path, desktop, choice, **extra):
    f = tmp_path / "blindfold.yaml"
    f.write_text(yaml.safe_dump({
        "blocked_apps": ["1Password"], "log_dir": str(tmp_path / "log"), "ocr": "none",
        "action_rules": [{"name": "ask-pay", "decision": "ask", "when": {"target_text": ["pay"]}}], **extra}))
    p = load_policy(f)
    up, approver = Upstream(), Picks(choice)
    up.reply = tool_calls(PAY)
    client = TestClient(create_app(
        p, ocr=FakeOcr(desktop), upstream_transport=up.transport, audit=AuditLog(p.log_dir), approver=approver,
        windows=StaticWindows(desktop.screen.width, desktop.screen.height, list(desktop.screen.windows))))
    return client, p, f, approver, up


@pytest.mark.parametrize("choice, times", [("once", 2), ("15m", 1), ("session", 1), ("always", 1)])
def test_the_next_ask_depends_on_the_choice(tmp_path, desktop, choice, times):
    client, p, f, approver, _ = stack(tmp_path, desktop, choice)
    assert send(client, desktop).status_code == 200
    assert send(client, desktop).status_code == 200
    assert len(approver.asked) == times and approver.asked[0] == ["once", "15m", "1h", "session", "always"]
    saved = load_policy(f).always_allow
    assert saved == ([AlwaysAllow("ask-pay", "Google Chrome")] if choice == "always" else [])
    lines = [format_receipt(r) for r in receipts(p.log_dir / "audit.jsonl") if r.kind == "action"]
    assert "ASK→ALLOWED" in lines[0] and (choice == "once" or f"({choice})" in lines[0])
    assert ("not asked: allowed" in lines[1]) == (choice != "once")


def test_editing_the_policy_ends_a_session_grant(tmp_path, desktop):
    client, _, f, approver, _ = stack(tmp_path, desktop, "session")
    send(client, desktop)
    f.write_text(f.read_text() + "# touched\n")
    send(client, desktop)
    assert len(approver.asked) == 2


def test_grants_and_always_never_override_a_block(tmp_path, desktop):
    client, _, _, approver, up = stack(
        tmp_path, desktop, "session",
        action_rules=[{"name": "no-quit", "decision": "block", "when": {"keys": ["cmd+q"]}},
                      {"name": "ask-pay", "decision": "ask", "when": {"target_text": ["pay"]}}],
        always_allow=[{"rule": "no-quit", "app": "Google Chrome"}, {"rule": "no-quit", "app": "Notes"}])
    send(client, desktop)  # grants the app for the session
    up.reply = tool_calls(("key", {"keys": "cmd+q"}))
    assert send(client, desktop).status_code == 403
    assert len(approver.asked) == 1


def test_a_failed_save_allows_once_and_says_so(tmp_path, desktop, monkeypatch):
    client, p, f, approver, _ = stack(tmp_path, desktop, "always")

    def nope(*a):
        raise OSError("read-only")

    monkeypatch.setattr("blindfold.proxy.save_always_allow", nope)
    assert send(client, desktop).status_code == 200
    assert send(client, desktop).status_code == 200
    assert len(approver.asked) == 2
    assert any("couldn't save" in r.get("reason", "") for r in read_records(p.log_dir / "audit.jsonl"))
