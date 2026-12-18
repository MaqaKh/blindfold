"""Append-only, hash-chained audit log.

Every line is a JSON record holding `prev` (the hash of the line before it)
and `hash` (SHA-256 of this record without its own `hash` field, serialised
canonically). Editing, dropping or reordering any line breaks the chain from
that point on, and `blindfold log --verify` says where.
"""

from __future__ import annotations

import hashlib
import io
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from PIL import Image

GENESIS = "0" * 64


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


class AuditLog:
    def __init__(self, log_dir: Path):
        self.dir = Path(log_dir)
        self.frames = self.dir / "frames"
        self.frames.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "audit.jsonl"
        self._lock = threading.Lock()
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        return int(rec["seq"]) + 1, rec["hash"]

    def append(self, kind: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            rec = {"seq": self._seq, "ts": round(time.time(), 3), "kind": kind, "prev": self._prev, **fields}
            rec["hash"] = record_hash(rec)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
                f.flush()
            self._seq += 1
            self._prev = rec["hash"]
            return rec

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


def read_records(path: Path) -> Iterator[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(path: Path) -> VerifyResult:
    prev = GENESIS
    n = 0
    path = Path(path)
    if not path.exists():
        return VerifyResult(True, 0)
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                return VerifyResult(False, n, f"line {lineno} is not JSON: {e}", lineno)
            if rec.get("seq") != n:
                return VerifyResult(False, n, f"line {lineno}: expected seq {n}, found {rec.get('seq')}", lineno)
            if rec.get("prev") != prev:
                return VerifyResult(False, n, f"line {lineno}: chain broken (prev does not match line before)", lineno)
            if record_hash(rec) != rec.get("hash"):
                return VerifyResult(False, n, f"line {lineno}: contents changed (hash mismatch)", lineno)
            prev = rec["hash"]
            n += 1
    return VerifyResult(True, n)
