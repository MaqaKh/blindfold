"""Append-only, hash-chained and keyed audit log.

Every line is a JSON record holding `prev` (the hash of the line before it)
and `hash` (SHA-256 of this record without its own `hash` and `mac` fields,
serialised canonically). Editing, dropping or reordering any line breaks the
chain from that point on, and `blindfold receipts verify` says where.

A hash chain alone can be rebuilt by whoever rewrites the whole file. So with
a key store, each record also holds `kid` (which key) and `mac` (HMAC-SHA256
of `hash` under that key). The first keyed record is a `key` record with event
`start`; `rotate` records hand over to a new key, signed by the old one.

Records are on disk (fsync) before `append` returns. If one can't be written
or keyed, `append` raises AuditError and the proxy lets nothing through.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from PIL import Image

from .keys import KeyStore, KeyStoreError

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows: one writer per log, please
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64


class AuditError(RuntimeError):
    """A record couldn't be written, so whatever it describes must not happen."""


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k not in ("hash", "mac")}
    return hashlib.sha256(_canonical(body)).hexdigest()


def record_mac(key: bytes, hash_: str) -> str:
    return hmac.new(key, hash_.encode(), hashlib.sha256).hexdigest()


def _next_kid(rec: dict[str, Any] | None) -> str | None:
    """The key the record after `rec` has to use. None: not keyed yet."""
    if rec is None:
        return None
    if rec.get("kind") == "key" and rec.get("event") == "rotate":
        return rec.get("new_kid")
    return rec.get("kid")


def _last_record(f) -> dict[str, Any] | None:
    """Last JSON line of an open binary file, reading back from the end."""
    end = f.seek(0, os.SEEK_END)
    buf = b""
    while end > 0:
        step = min(65536, end)
        end -= step
        f.seek(end)
        buf = f.read(step) + buf
        lines = buf.rstrip().split(b"\n")
        if len(lines) > 1 or end == 0:
            return json.loads(lines[-1]) if lines[-1].strip() else None
    return None


class AuditLog:
    def __init__(self, log_dir: Path, keys: KeyStore | None = None):
        self.dir = Path(log_dir)
        self.frames = self.dir / "frames"
        self.path = self.dir / "audit.jsonl"
        self.keys = keys
        self._known: dict[str, bytes] = {}
        self._seen = -1  # highest seq we know was written
        self._lock = threading.Lock()
        with self._open() as f:
            self._start(f)

    @contextmanager
    def _open(self):
        """The log, locked against other threads and processes (a second proxy,
        or `receipts rotate` while this one runs). Any failure is an AuditError."""
        with self._lock:
            try:
                self.frames.mkdir(parents=True, exist_ok=True)
                with self.path.open("a+b") as f:
                    if fcntl is not None:
                        fcntl.flock(f, fcntl.LOCK_EX)
                    yield f
            except (OSError, ValueError, KeyError, KeyStoreError) as e:
                raise AuditError(f"can't write the audit log {self.path}: {e}") from e

    def _key(self, kid: str) -> bytes:
        if kid not in self._known:
            key = self.keys.get(kid) if self.keys else None
            if key is None:
                raise AuditError(f"the key {kid} for {self.path} isn't in the Keychain. "
                                 "Move the log aside to start a new one.")
            self._known[kid] = key
        return self._known[kid]

    def _start(self, f) -> None:
        last = _last_record(f)
        kid = _next_kid(last)
        if self.keys is None:
            if kid:
                raise AuditError(f"{self.path} is a keyed log, but receipts_key is off. "
                                 "Move the log aside to start one without keys.")
            return
        if kid:
            self._key(kid)  # fail now, not at the first request
            return
        anchor = self.keys.anchor(self.path)
        if last is not None and anchor:
            raise AuditError(f"{self.path} had keyed records and now ends without one: it was changed. "
                             "Run `blindfold receipts verify`, then move the log aside to start a new one.")
        kid = self.keys.create()
        # A log that was moved aside or deleted leaves a trace in the next one.
        replaces = {"replaces": anchor["kid"]} if anchor else {}
        rec = self._write(f, last, kid, "key", {"event": "start", **replaces})
        self.keys.set_anchor(self.path, {"seq": rec["seq"], "hash": rec["hash"], "kid": kid})

    def _write(self, f, last: dict[str, Any] | None, kid: str | None, kind: str,
               fields: dict[str, Any]) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "seq": int(last["seq"]) + 1 if last else 0, "ts": round(time.time(), 3), "kind": kind,
            "prev": last["hash"] if last else GENESIS, **fields,
        }
        if kid:
            rec["kid"] = kid
        rec["hash"] = record_hash(rec)
        if kid:
            rec["mac"] = record_mac(self._key(kid), rec["hash"])
        size = f.seek(0, os.SEEK_END)
        try:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        except OSError:
            try:
                f.truncate(size)  # don't leave half a line behind (disk full)
            except OSError:
                pass
            raise
        self._seen = rec["seq"]
        return rec

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        with self._open() as f:
            last = _last_record(f)  # another process may have written since
            kid = _next_kid(last)
            if (int(last["seq"]) if last else -1) < self._seen or (self.keys is not None and not kid):
                raise AuditError(f"{self.path} was replaced or cut short while Blindfold was running")
            return self._write(f, last, kid, kind, fields)

    def rotate(self) -> tuple[str, str]:
        """Switch to a new key from the next record on; returns (old, new) ids.
        Old keys stay in the Keychain: they are needed to check old records."""
        if self.keys is None:
            raise AuditError("this log has no keys to rotate (receipts_key is off)")
        with self._open() as f:
            last = _last_record(f)
            old = _next_kid(last)
            if not old:
                raise AuditError(f"{self.path} has no keyed records")
            new = self.keys.create()
            self._write(f, last, old, "key", {"event": "rotate", "new_kid": new})
            return old, new

    def save_thumbnail(self, image: Image.Image, width: int) -> str:
        """Store a small JPEG of what the model saw; returns its file name.

        Only the redacted frame is ever written to disk.
        """
        thumb = image.convert("RGB")
        if thumb.width > width:
            thumb = thumb.resize((width, max(1, round(thumb.height * width / thumb.width))))
        buf = io.BytesIO()
        thumb.save(buf, format="JPEG", quality=70)
        data = buf.getvalue()
        name = hashlib.sha256(data).hexdigest()[:16] + ".jpg"
        (self.frames / name).write_bytes(data)
        return name

    def save_full_frame(self, data: bytes, mime: str) -> str:
        """Store the exact cleaned bytes that went to the model; returns a
        path relative to the frames directory.

        Callers pass the redacted frame only; the raw frame never reaches here.
        """
        ext = ".jpg" if mime == "image/jpeg" else ".png"
        full = self.frames / "full"
        full.mkdir(exist_ok=True)
        name = hashlib.sha256(data).hexdigest()[:16] + ext
        (full / name).write_bytes(data)
        return "full/" + name


@dataclass
class VerifyResult:
    ok: bool
    count: int
    error: str | None = None
    bad_line: int | None = None
    keyed: int = 0  # records that carry a MAC
    macs_checked: bool = False  # False: no key store, so only the hashes were checked
    kids: list[str] = field(default_factory=list)


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(path: Path, keys: KeyStore | None = None) -> VerifyResult:
    """Check the hash chain and, with a key store, every MAC.

    Cutting records off the end can't be seen from the file alone: what is
    left is a valid, shorter log.
    """
    path = Path(path)
    res = VerifyResult(True, 0, macs_checked=keys is not None)

    def bad(message: str, lineno: int | None = None) -> VerifyResult:
        res.ok, res.error, res.bad_line = False, message, lineno
        return res

    try:
        anchor = keys.anchor(path) if keys else None
        if not path.exists():
            return bad("the log is gone, but the Keychain says there was a keyed one") if anchor else res
        prev, kid, known = GENESIS, None, {}
        anchored = anchor is None
        with path.open(encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                n = res.count
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as e:
                    return bad(f"line {lineno} is not JSON: {e}", lineno)
                if rec.get("seq") != n:
                    return bad(f"line {lineno}: expected seq {n}, found {rec.get('seq')}", lineno)
                if rec.get("prev") != prev:
                    return bad(f"line {lineno}: chain broken (prev does not match line before)", lineno)
                if record_hash(rec) != rec.get("hash"):
                    return bad(f"line {lineno}: contents changed (hash mismatch)", lineno)
                if kid is None and ("mac" in rec or "kid" in rec):
                    if rec.get("kind") != "key" or rec.get("event") != "start" or not rec.get("kid"):
                        return bad(f"line {lineno}: keyed records begin without a start record", lineno)
                    kid = rec["kid"]
                if kid is not None:
                    if rec.get("kid") != kid or not isinstance(rec.get("mac"), str):
                        return bad(f"line {lineno}: not signed with the expected key {kid}", lineno)
                    if keys is not None:
                        if kid not in known:
                            known[kid] = keys.get(kid)
                        if known[kid] is None:
                            return bad(f"line {lineno}: the key {kid} isn't in the Keychain, can't check it", lineno)
                        if not hmac.compare_digest(record_mac(known[kid], rec["hash"]), rec["mac"]):
                            return bad(f"line {lineno}: forged or changed (MAC mismatch)", lineno)
                    if kid not in res.kids:
                        res.kids.append(kid)
                    res.keyed += 1
                if anchor and n == anchor["seq"]:
                    if rec["hash"] != anchor["hash"]:
                        return bad(f"line {lineno}: not the record the Keychain says this log was keyed at", lineno)
                    anchored = True
                kid = _next_kid(rec) if kid is not None else None
                prev = rec["hash"]
                res.count += 1
        if not anchored:
            return bad(f"the log stops before record {anchor['seq']}, where it was keyed")
    except KeyStoreError as e:
        return bad(str(e))
    return res
