import json

from blindfold.audit import AuditLog, verify


def test_chain_verifies_and_survives_restart(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(5):
        log.append("frame", n=i)
    log2 = AuditLog(tmp_path)  # reopen, keep chaining
    log2.append("request", path="v1/chat/completions")
    res = verify(tmp_path / "audit.jsonl")
    assert res.ok and res.count == 6


def _lines(tmp_path):
    return (tmp_path / "audit.jsonl").read_text().splitlines()


def _write(tmp_path, lines):
    (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n")


def test_edit_is_detected(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(4):
        log.append("frame", n=i)
    lines = _lines(tmp_path)
    rec = json.loads(lines[1])
    rec["n"] = 99
    lines[1] = json.dumps(rec, sort_keys=True)
    _write(tmp_path, lines)
    res = verify(tmp_path / "audit.jsonl")
    assert not res.ok and res.bad_line == 2 and "hash mismatch" in res.error


def test_deleted_line_is_detected(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(4):
        log.append("frame", n=i)
    lines = _lines(tmp_path)
    del lines[2]
    _write(tmp_path, lines)
    assert not verify(tmp_path / "audit.jsonl").ok


def test_rehashed_edit_still_breaks_the_chain(tmp_path):
    from blindfold.audit import record_hash

    log = AuditLog(tmp_path)
    for i in range(4):
        log.append("frame", n=i)
    lines = _lines(tmp_path)
    rec = json.loads(lines[1])
    rec["n"] = 99
    rec["hash"] = record_hash(rec)  # attacker recomputes this line's hash
    lines[1] = json.dumps(rec, sort_keys=True)
    _write(tmp_path, lines)
    res = verify(tmp_path / "audit.jsonl")
    assert not res.ok and res.bad_line == 3 and "chain broken" in res.error
