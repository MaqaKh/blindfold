"""Receipts: one line for every decision Blindfold made, checked against the
hash chain (and, where there is a key, the MACs) of the audit log.

A receipt is a masking decision (what was blacked out in a frame before it
left), an action decision (allow, ask, block, and your answer when you were
asked), or a refusal (a frame that couldn't be inspected, so nothing went
out). Each one carries the log record's sequence number and hash, so it can
be traced back to a line of audit.jsonl that `blindfold receipts verify` checks.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Iterator

from .audit import read_records, verify
from .keys import KeyStore


@dataclass
class Receipt:
    seq: int
    item: int | None  # which action in the record (1-based), or None
    hash: str
    ts: float
    req: str | None
    kind: str  # mask | action | refused | key
    decision: str  # masked | clean | allow | flag | ask | block | refused
    detail: str
    rule: str | None = None
    answer: str | None = None  # allow | deny | timeout | unavailable | not_asked
    choice: str | None = None  # once | 15m | 1h | session | always, when the answer was allow
    outcome: str | None = None  # released | held
    policy: str | None = None
    verified: bool = True

    @property
    def id(self) -> str:
        return f"#{self.seq}" + (f".{self.item}" if self.item else "")

    def as_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        return d


def _action_detail(a: dict) -> str:
    s = a.get("kind", "?")
    if a.get("x") is not None and a.get("y") is not None:
        s += f" ({a['x']:.0f},{a['y']:.0f})"
    if a.get("kind") == "type" and a.get("text") is not None:
        s += f" {a['text'][:40]!r}"
    if a.get("kind") == "key" and a.get("text"):
        s += f" {a['text']}"
    if a.get("target"):
        s += f" {'into' if a.get('kind') == 'type' else 'on'} {a['target'][:40]!r}"
    if a.get("app"):
        s += f" in {a['app']}"
    if a.get("waived"):
        s += f" (not asked: allowed {'always' if a['waived'] == 'always' else 'for ' + a['waived']})"
    if a.get("reasons"):
        s += " [" + "; ".join(a["reasons"]) + "]"
    return s


def receipts(path: Path, keys: KeyStore | None = None) -> Iterator[Receipt]:
    path = Path(path)
    if not path.exists():
        return
    res = verify(path, keys)
    # Records from the first bad line on can't be trusted.
    first_bad = res.count if not res.ok else None
    for rec in read_records(path):
        seq = rec.get("seq", -1)
        ok = first_bad is None or (isinstance(seq, int) and seq < first_bad)
        base = dict(seq=seq, hash=rec.get("hash", ""), ts=rec.get("ts", 0.0), req=rec.get("req"), verified=ok)
        k = rec.get("kind")
        if k == "frame":
            labels = sorted({f"{m['label']} ({m['kind']})" if m["kind"] in ("app", "region") else m["label"]
                             for m in rec.get("masks", [])})
            size = rec.get("size") or ["?", "?"]
            detail = f"{size[0]}x{size[1]} " + (", ".join(labels) if labels else "nothing to mask")
            if rec.get("cached"):
                detail += " (resent, same masks)"
            if rec.get("injection"):
                detail += " · reads like orders to the agent: " + repr(rec["injection"][0]["text"][:60])
            detail += f" · sent sha256 {rec.get('out_sha256', '')[:12]}"
            yield Receipt(item=None, kind="mask", decision="masked" if labels else "clean", detail=detail, **base)
        elif k == "actions":
            approval = rec.get("approval") or {}
            answer = approval.get("answer")
            for i, a in enumerate(rec.get("actions", []), 1):
                decision = a.get("decision") or ("flag" if a.get("risky") else "allow")
                if decision == "allow" and a.get("risky"):
                    decision = "flag"
                yield Receipt(
                    item=i, kind="action", decision=decision, detail=_action_detail(a),
                    rule=a.get("rule"), answer=answer if decision == "ask" else None,
                    choice=approval.get("choice") if decision == "ask" else None,
                    outcome=rec.get("outcome"), policy=rec.get("policy"), **base,
                )
        elif k == "key":
            what = f"rotated to {rec.get('new_kid')}" if rec.get("event") == "rotate" else "records are signed from here on"
            if rec.get("replaces"):
                what += f" (replaces a log keyed with {rec['replaces']})"
            yield Receipt(item=None, kind="key", decision=str(rec.get("event")), detail=f"{rec.get('kid')}: {what}", **base)
        elif k == "refused":
            yield Receipt(item=None, kind="refused", decision="refused",
                          detail=str(rec.get("reason", ""))[:160], **base)


def format_receipt(r: Receipt) -> str:
    when = datetime.fromtimestamp(r.ts).strftime("%Y-%m-%d %H:%M:%S")
    decision = r.decision.upper()
    if r.answer:
        decision += f"→{'ALLOWED' if r.answer == 'allow' else r.answer.upper()}"
        if r.choice not in (None, "once"):
            decision += f" ({r.choice})"
    elif r.kind == "action" and r.outcome == "held" and r.decision != "block":
        decision += " (held)"
    s = f"{r.id:<8} {r.hash[:10]}  {when}  {r.kind:<7} {decision:<14} {r.detail}"
    if r.rule:
        s += f"  · rule {r.rule}"
    if not r.verified:
        s += "  · UNVERIFIED"
    return s


def stats(path: Path) -> dict:
    """Counts over the whole log: frames, masks, decisions and answers."""
    masks: Counter[str] = Counter()
    decisions: Counter[str] = Counter()
    answers: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    waits: list[int] = []
    frames = flagged = refused = waived = 0
    for rec in read_records(path):
        k = rec.get("kind")
        if k == "frame" and not rec.get("cached"):
            frames += 1
            flagged += bool(rec.get("injection"))
            masks.update({m["label"] for m in rec.get("masks", [])})  # frames with this mask, not boxes
        elif k == "refused":
            refused += 1
        elif k == "actions":
            for a in rec.get("actions", []):
                d = a.get("decision") or "allow"
                decisions["flag" if d == "allow" and a.get("risky") else d] += 1
                waived += bool(a.get("waived"))
                if d != "allow" and a.get("rule"):
                    rules[a["rule"]] += 1
            ap = rec.get("approval")
            if ap:
                wide = ap.get("choice", "once") != "once"
                answers[f"{ap['answer']} ({ap['choice']})" if wide else ap["answer"]] += 1
                if ap["answer"] in ("allow", "deny"):
                    waits.append(ap.get("ms", 0))
    return {
        "frames": frames, "frames_flagged": flagged, "frames_refused": refused,
        "frames_with_mask": dict(masks.most_common()), "actions": dict(decisions.most_common()),
        "asks_skipped_by_standing_approval": waived, "answers": dict(answers.most_common()),
        "median_answer_ms": round(median(waits)) if waits else None,
        "rules_that_asked_or_blocked": dict(rules.most_common()),
    }
