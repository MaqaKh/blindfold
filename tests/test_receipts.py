import json

from typer.testing import CliRunner

from blindfold.audit import AuditLog
from blindfold.cli import app
from blindfold.receipts import format_receipt, receipts

runner = CliRunner()


def write_log(tmp_path):
    log = AuditLog(tmp_path)
    log.append("frame", req="r1", where="messages[0]", size=[2880, 1800], in_sha256="a" * 64,
               out_sha256="b" * 64, thumb="t.jpg", cached=False,
               masks=[{"kind": "app", "label": "WhatsApp", "box": [0, 0, 10, 10]},
                      {"kind": "card", "label": "card", "box": [0, 0, 5, 5]}])
    log.append("request", req="r1", method="POST", path="v1/chat/completions", upstream="api.openai.com",
               status=200, images=1, ms=5)
    # a v0.1 record: no decision fields
    log.append("actions", req="r1", actions=[
        {"kind": "click", "x": 210, "y": 712, "text": None, "risky": True, "reasons": ["click on 'Pay'"]}])
    log.append("actions", req="r2", policy="cd0c9470c659b7df", outcome="held",
               approval={"answer": "deny", "by": "macos", "ms": 4100}, actions=[
                   {"kind": "type", "x": None, "y": None, "text": "[card]", "risky": True, "reasons": ["typing a card"],
                    "decision": "ask", "rule": "ask-cards", "source": "preset:finance", "app": "Safari"},
                   {"kind": "key", "x": None, "y": None, "text": "enter", "risky": False, "reasons": [],
                    "decision": "allow", "rule": None, "source": None}])
    log.append("refused", req="r3", path="v1/responses", reason="can't inspect the image at input[0]")
    return tmp_path / "audit.jsonl"


def test_receipts_cover_masks_actions_and_refusals(tmp_path):
    rs = list(receipts(write_log(tmp_path)))
    assert [(r.id, r.kind, r.decision) for r in rs] == [
        ("#0", "mask", "masked"), ("#2.1", "action", "flag"), ("#3.1", "action", "ask"),
        ("#3.2", "action", "allow"), ("#4", "refused", "refused")]
    assert "WhatsApp (app), card" in rs[0].detail
    assert rs[2].answer == "deny" and rs[2].rule == "ask-cards" and rs[2].policy == "cd0c9470c659b7df"
    line = format_receipt(rs[2])
    assert "ASK→DENY" in line and "rule ask-cards" in line and "'[card]'" in line
    assert "ALLOW (held)" in format_receipt(rs[3])
    assert all(r.verified for r in rs)


def test_tampered_log_marks_later_receipts_unverified(tmp_path):
    path = write_log(tmp_path)
    lines = path.read_text().splitlines()
    rec = json.loads(lines[3])
    rec["approval"]["answer"] = "allow"  # someone rewrites history
    lines[3] = json.dumps(rec, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    rs = list(receipts(path))
    assert [r.verified for r in rs] == [True, True, False, False, False]
    res = runner.invoke(app, ["receipts", "--path", str(path)])
    assert res.exit_code == 1
    assert "BROKEN" in res.output and "UNVERIFIED" in res.output


def test_receipts_command_filters_and_json(tmp_path):
    path = write_log(tmp_path)
    res = runner.invoke(app, ["receipts", "--path", str(path)])
    assert res.exit_code == 0, res.output
    assert "Hash chain intact: 5 records" in res.output and "#3.1" in res.output
    res = runner.invoke(app, ["receipts", "--path", str(path), "--only", "ask,refused"])
    assert "#3.1" in res.output and "#4" in res.output and "#0 " not in res.output
    res = runner.invoke(app, ["receipts", "--path", str(path), "--req", "r1", "--json"])
    rows = [json.loads(l) for l in res.output.splitlines()]
    assert [r["id"] for r in rows] == ["#0", "#2.1"] and rows[0]["verified"] is True
    res = runner.invoke(app, ["receipts", "--path", str(tmp_path / "nope.jsonl")])
    assert "no log yet" in res.output


def test_check_and_presets_commands(tmp_path):
    cfg = tmp_path / "blindfold.yaml"
    cfg.write_text("version: 1\npresets: [finance]\nask_with: deny\n")
    res = runner.invoke(app, ["check", "-c", str(cfg)])
    assert res.exit_code == 0, res.output
    assert "BLOCK never-type-card-numbers" in res.output and "from preset:finance" in res.output
    cfg.write_text("presets: [banking]\n")
    res = runner.invoke(app, ["check", "-c", str(cfg)])
    assert res.exit_code == 1 and "unknown preset 'banking'" in res.output
    res = runner.invoke(app, ["presets"])
    assert "password-managers" in res.output
    res = runner.invoke(app, ["presets", "finance"])
    assert "never-type-card-numbers" in res.output
    assert runner.invoke(app, ["presets", "nope"]).exit_code == 1
