"""allow / ask / block rules, end to end through the proxy."""

import json

from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.testclient import TestClient

from blindfold.approve import Approval
from blindfold.audit import AuditLog, read_records, verify
from blindfold.config import parse_rule
from blindfold.proxy import create_app
from blindfold.receipts import receipts
from blindfold.windows import StaticWindows

from .conftest import FakeOcr, policy
from .test_proxy import Upstream, chat_body


class FakeApprover:
    name = "fake"

    def __init__(self, answer="allow"):
        self.answer = answer
        self.asked = []

    def ask(self, message, timeout, choices=()):
        self.asked.append((message, timeout))
        return Approval(self.answer, self.name, 3)


def build(tmp_path, desktop, upstream, rules=(), approver=None, **pol):
    p = policy(tmp_path, action_rules=[parse_rule(r, "test", i) for i, r in enumerate(rules)], **pol)
    app = create_app(
        p, ocr=FakeOcr(desktop),
        windows=StaticWindows(desktop.screen.width, desktop.screen.height, list(desktop.screen.windows)),
        upstream_transport=upstream.transport, audit=AuditLog(p.log_dir), approver=approver,
    )
    return TestClient(app), p


def tool_calls(*calls):
    return lambda path, body: JSONResponse({"choices": [{"message": {"tool_calls": [
        {"id": str(i), "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}
        for i, (n, a) in enumerate(calls)]}}]})


# The desktop is 2x: "Pay now" sits at about (80-300, 1080-1140) px inside Chrome,
# 1Password covers (1800-2720, 240-1240) px.
PAY = ("click", {"x": 150, "y": 1110})
IN_1P = ("click", {"x": 2200, "y": 400})
ASK_PAY = {"name": "ask-before-paying", "decision": "ask", "when": {"kind": "click", "target_text": ["pay"]}}


def kinds(p):
    return [r["kind"] for r in read_records(p.log_dir / "audit.jsonl")]


def test_ask_rule_allowed_releases_the_reply(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(PAY)
    ap = FakeApprover("allow")
    client, p = build(tmp_path, desktop, up, [ASK_PAY], ap)
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["tool_calls"]
    (msg, timeout), = ap.asked
    assert "click at (150, 1110) on 'Pay now' in Google Chrome" in msg and "ask-before-paying" in msg
    assert timeout == 30
    acts = next(x for x in read_records(p.log_dir / "audit.jsonl") if x["kind"] == "actions")
    assert acts["outcome"] == "released" and acts["approval"]["answer"] == "allow"
    assert acts["actions"][0]["decision"] == "ask" and acts["actions"][0]["rule"] == "ask-before-paying"
    assert acts["policy"] == p.fingerprint()[:16]


def test_ask_rule_denied_or_unanswered_holds_the_reply(tmp_path, desktop):
    for answer, words in (("deny", "declined"), ("timeout", "no answer within 30 s")):
        up = Upstream()
        up.reply = tool_calls(PAY)
        client, p = build(tmp_path / answer, desktop, up, [ASK_PAY], FakeApprover(answer))
        r = client.post("/v1/chat/completions", json=chat_body(desktop))
        assert r.status_code == 403 and r.json()["error"]["type"] == "blindfold_hold"
        assert words in r.json()["error"]["message"]
        held = [x for x in read_records(p.log_dir / "audit.jsonl") if x["kind"] == "held"]
        assert held[0]["rules"] == ["ask-before-paying"] and held[0]["answer"] == answer
        assert verify(p.log_dir / "audit.jsonl").ok


def test_block_rule_never_asks(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(IN_1P)
    ap = FakeApprover("allow")
    rule = {"name": "no-password-managers", "decision": "block", "when": {"app": ["1Password"]}}
    client, p = build(tmp_path, desktop, up, [rule, ASK_PAY], ap)
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 403 and "rule no-password-managers" in r.json()["error"]["message"]
    assert ap.asked == []


def test_one_blocked_action_holds_the_whole_reply_without_asking(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(PAY, IN_1P)
    ap = FakeApprover("allow")
    rule = {"name": "no-1p", "decision": "block", "when": {"blocked_app": True}}
    client, _ = build(tmp_path, desktop, up, [rule, ASK_PAY], ap)
    assert client.post("/v1/chat/completions", json=chat_body(desktop)).status_code == 403
    assert ap.asked == []


def test_safe_replies_pass_untouched_when_rules_exist(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(("click", {"x": 300, "y": 150}))  # the report title
    ap = FakeApprover("deny")
    client, _ = build(tmp_path, desktop, up, [ASK_PAY], ap)
    assert client.post("/v1/chat/completions", json=chat_body(desktop)).status_code == 200
    assert ap.asked == []


def test_streamed_reply_is_held_and_asked_about(tmp_path, desktop):
    up = Upstream()
    events = [{"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {
        "name": "click", "arguments": '{"x": 150, "y": 1110}'}}]}}]}]
    payload = b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events) + b"data: [DONE]\n\n"
    up.reply = lambda path, body: StreamingResponse(iter([payload]), media_type="text/event-stream")
    ap = FakeApprover("allow")
    client, _ = build(tmp_path, desktop, up, [ASK_PAY], ap)
    with client.stream("POST", "/v1/chat/completions", json=chat_body(desktop, stream=True)) as r:
        got = b"".join(r.iter_raw())
    assert got == payload and len(ap.asked) == 1


def test_typed_secret_is_masked_in_the_question_and_the_log(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(("type_text", {"text": "4242 4242 4242 4242"}))
    ap = FakeApprover("deny")
    rule = {"name": "ask-cards", "decision": "ask", "when": {"detects": ["card"]}}
    client, p = build(tmp_path, desktop, up, [rule], ap)
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 403
    assert "4242" not in ap.asked[0][0] and "[card]" in ap.asked[0][0]
    assert "4242 4242" not in r.text
    assert "4242 4242" not in (p.log_dir / "audit.jsonl").read_text()


def test_action_mode_ask_without_rules(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(PAY)
    ap = FakeApprover("allow")
    client, _ = build(tmp_path, desktop, up, [], ap, action_mode="ask")
    assert client.post("/v1/chat/completions", json=chat_body(desktop)).status_code == 200
    assert "click on 'Pay now'" in ap.asked[0][0]


def test_receipts_show_every_decision(tmp_path, desktop):
    up = Upstream()
    up.reply = tool_calls(PAY)
    client, p = build(tmp_path, desktop, up, [ASK_PAY], FakeApprover("deny"))
    client.post("/v1/chat/completions", json=chat_body(desktop))
    rs = list(receipts(p.log_dir / "audit.jsonl"))
    assert [(r.kind, r.decision) for r in rs] == [("mask", "masked"), ("action", "ask")]
    assert "1Password (app)" in rs[0].detail and "card" in rs[0].detail
    assert rs[1].answer == "deny" and rs[1].outcome == "held" and rs[1].rule == "ask-before-paying"
    assert all(r.verified for r in rs)


def test_a_crashing_prompt_counts_as_no(tmp_path, desktop):
    class Broken:
        name = "broken"

        def ask(self, message, timeout, choices=()):
            raise RuntimeError("no display")

    up = Upstream()
    up.reply = tool_calls(PAY)
    client, _ = build(tmp_path, desktop, up, [ASK_PAY], Broken())
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 403 and "couldn't ask them" in r.json()["error"]["message"]
