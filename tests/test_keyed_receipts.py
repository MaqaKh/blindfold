"""Signed audit records: keys, rotation, verification, and refusing to act
when a record can't be written."""

import json
import subprocess

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from blindfold.audit import AuditError, AuditLog, read_records, record_hash, verify
from blindfold.cli import app as cli
from blindfold.config import policy_from_dict
from blindfold.keys import KeychainKeys, KeyStoreError, key_store
from blindfold.proxy import create_app

from .conftest import FakeOcr, MemoryKeys, png_b64, policy
from .test_proxy import Upstream


def rewrite(path, change):
    """Edit records, then rebuild the hash chain as a careful forger would."""
    recs = list(read_records(path))
    recs = change(recs) or recs
    prev = "0" * 64
    for i, r in enumerate(recs):
        r["seq"], r["prev"] = i, prev
        r["hash"] = prev = record_hash(r)
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))


def keyed(tmp_path, n=3):
    keys = MemoryKeys()
    log = AuditLog(tmp_path, keys)
    for i in range(n):
        log.append("request", n=i)
    return log, keys


def test_records_are_signed_and_survive_a_restart(tmp_path):
    log, keys = keyed(tmp_path)
    AuditLog(tmp_path, keys).append("request", n=3)
    res = verify(log.path, keys)
    assert res.ok and (res.count, res.keyed, res.kids) == (5, 5, ["k1"])
    assert keys.keys["k1"].hex() not in log.path.read_text()
    assert not verify(log.path).macs_checked  # without keys it says it didn't check


def test_a_rebuilt_hash_chain_fools_the_hashes_but_not_the_macs(tmp_path):
    log, keys = keyed(tmp_path)
    rewrite(log.path, lambda rs: rs[2].update(n=99))
    assert verify(log.path).ok
    res = verify(log.path, keys)
    assert not res.ok and "MAC mismatch" in res.error and res.bad_line == 3


def test_stripping_the_signatures_is_noticed(tmp_path):
    log, keys = keyed(tmp_path)

    def strip(rs):
        for r in rs:
            r.pop("mac"), r.pop("kid")

    rewrite(log.path, strip)
    assert not verify(log.path, keys).ok
    with pytest.raises(AuditError, match="was changed"):
        AuditLog(tmp_path, keys)


def test_a_missing_log_is_noticed_and_the_next_one_says_so(tmp_path):
    log, keys = keyed(tmp_path)
    log.path.unlink()
    assert "gone" in verify(log.path, keys).error
    AuditLog(tmp_path, keys)
    assert next(read_records(log.path))["replaces"] == "k1"
    assert verify(log.path, keys).ok


def test_an_old_unkeyed_log_gets_signed_from_here_on(tmp_path):
    AuditLog(tmp_path).append("request", n=0)
    keys = MemoryKeys()
    log = AuditLog(tmp_path, keys)
    log.append("request", n=1)
    res = verify(log.path, keys)
    assert res.ok and (res.count, res.keyed) == (3, 2)


def test_rotation_works_under_a_running_proxy(tmp_path):
    running, keys = keyed(tmp_path)
    assert AuditLog(tmp_path, keys).rotate() == ("k1", "k2")  # another process
    assert running.append("request", n=9)["kid"] == "k2"
    res = verify(running.path, keys)
    assert res.ok and res.kids == ["k1", "k2"]
    # the old key can't sign anything after the hand-over
    rewrite(running.path, lambda rs: rs[-1].update(kid="k1"))
    assert "expected key k2" in verify(running.path, keys).error


def test_fails_closed_without_the_key(tmp_path):
    log, keys = keyed(tmp_path)
    with pytest.raises(AuditError, match="receipts_key is off"):
        AuditLog(tmp_path)
    keys.keys.clear()
    assert "isn't in the Keychain" in verify(log.path, keys).error
    with pytest.raises(AuditError, match="isn't in the Keychain"):
        AuditLog(tmp_path, keys)


def test_a_log_cut_short_while_running_is_refused(tmp_path):
    log, _ = keyed(tmp_path)
    lines = log.path.read_text().splitlines(keepends=True)
    log.path.write_text("".join(lines[:2]))
    with pytest.raises(AuditError, match="cut short"):
        log.append("request", n=4)


def test_a_failed_write_leaves_no_half_line(tmp_path, monkeypatch):
    log, keys = keyed(tmp_path)
    before = log.path.read_bytes()

    def full(_fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("blindfold.audit.os.fsync", full)
    with pytest.raises(AuditError, match="No space left"):
        log.append("request", n=4)
    monkeypatch.undo()
    assert log.path.read_bytes() == before
    log.append("request", n=4)
    assert verify(log.path, keys).ok


# ---------------------------------------------------------------- the proxy


def test_nothing_leaves_when_the_log_cant_be_written(tmp_path, desktop, static_windows, monkeypatch):
    upstream = Upstream()
    sent = upstream.calls
    p = policy(tmp_path)
    audit = AuditLog(p.log_dir, MemoryKeys())
    client = TestClient(create_app(p, ocr=FakeOcr(desktop), windows=static_windows, audit=audit,
                                   upstream_transport=upstream.transport))
    body = {"messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64," + png_b64(desktop.image)}}]}]}
    assert client.post("/v1/chat/completions", json=body).status_code == 200 and len(sent) == 1

    def broken(*a, **kw):
        raise AuditError("can't write the audit log")

    monkeypatch.setattr(audit, "append", broken)
    r = client.post("/v1/chat/completions", json=body)
    assert r.status_code == 503 and r.json()["error"]["type"] == "blindfold_audit"
    assert len(sent) == 1  # the frame never left
    # no frame: the reply is what's kept from the agent
    r = client.post("/v1/chat/completions", json={"messages": []})
    assert r.status_code == 503 and "choices" not in r.text


# ---------------------------------------------------------------- the CLI


def test_cli_verify_and_rotate(tmp_path, monkeypatch):
    log, keys = keyed(tmp_path / "log")
    monkeypatch.setattr("blindfold.cli.key_store", lambda setting: keys)
    cfg = tmp_path / "blindfold.yaml"
    cfg.write_text(f"log_dir: {tmp_path / 'log'}\n")
    run = lambda *a: CliRunner().invoke(cli, ["receipts", *a, "-c", str(cfg)])
    r = run("verify")
    assert r.exit_code == 0 and "4 signatures intact" in r.output
    r = run("rotate")
    assert r.exit_code == 0 and "k1 -> k2" in r.output
    rewrite(log.path, lambda rs: rs[1].update(n=5))
    r = run("verify")
    assert r.exit_code == 1 and "BROKEN after 1 good records" in r.output
    r = run("rotate")
    assert r.exit_code == 1 and "doesn't verify" in r.output and len(keys.keys) == 2
    assert run("nonsense").exit_code == 2


# ------------------------------------------------------------- the Keychain


class FakeSecurity:
    def __init__(self, code=None):
        self.items, self.argv, self.code = {}, [], code

    def __call__(self, cmd, input=None, **kw):
        self.argv += cmd
        if self.code:
            return subprocess.CompletedProcess(cmd, self.code, "", "")
        if cmd[1] == "-i":
            parts = input.split()
            self.items[parts[parts.index("-a") + 1]] = parts[parts.index("-w") + 1]
            return subprocess.CompletedProcess(cmd, 0, "", "")
        value = self.items.get(cmd[cmd.index("-a") + 1])
        return subprocess.CompletedProcess(cmd, 0 if value else 44, (value or "") + "\n", "")


def test_keychain_keys_never_appear_in_arguments(tmp_path):
    sec = FakeSecurity()
    keys = KeychainKeys(sec)
    kid = keys.create()
    assert len(keys.get(kid)) == 32 and keys.get("nope") is None
    assert sec.items[kid] not in " ".join(sec.argv)
    assert keys.anchor(tmp_path / "a") is None
    keys.set_anchor(tmp_path / "a", {"seq": 1})
    assert keys.anchor(tmp_path / "a") == {"seq": 1} and keys.anchor(tmp_path / "b") is None


def test_a_locked_keychain_is_an_error_not_a_missing_key():
    with pytest.raises(KeyStoreError, match="unlocked"):
        KeychainKeys(FakeSecurity(code=36)).get("k1")


def test_receipts_key_setting(monkeypatch):
    assert policy_from_dict({}).receipts_key == "auto"
    assert policy_from_dict({"receipts_key": False}).receipts_key == "off"  # YAML's bare off
    with pytest.raises(ValueError, match="receipts_key"):
        policy_from_dict({"receipts_key": "file"})
    assert key_store("off") is None
    monkeypatch.setattr("blindfold.keys.sys.platform", "linux")
    assert key_store("auto") is None
    with pytest.raises(KeyStoreError):
        key_store("keychain")
