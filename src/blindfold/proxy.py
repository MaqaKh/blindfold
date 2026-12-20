"""The proxy: clean every image in a model call, forward it, read the reply."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from PIL import Image, UnidentifiedImageError
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from . import __version__
from .actions import FrameContext, StreamCollector, actions_from_response
from .approve import Approval, Approver, approver_for
from .audit import AuditError, AuditLog
from .config import AlwaysAllow, Policy
from .grants import ALWAYS, DURATIONS, Grants, choices_for, save_always_allow
from .images import ImageDecodeError, ImageRef, find_images
from .keys import key_store
from .ocr import OcrEngine, ocr_engine
from .redact import Redactor
from .rules import Decision, TargetMemory, decide, describe, may_hold, strictest
from .windows import WindowSource, window_source

HOP_HEADERS = {
    "host", "content-length", "connection", "keep-alive", "transfer-encoding", "te",
    "upgrade", "proxy-authorization", "proxy-connection", "accept-encoding",
}
RESPONSE_DROP = {"content-length", "content-encoding", "transfer-encoding", "connection", "keep-alive"}
MAX_IMAGE_BYTES = 25 * 1024 * 1024
MAX_CAPTURE = 8 * 1024 * 1024


class Refused(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


@dataclass
class CleanFrame:
    data: bytes
    mime: str
    context: FrameContext
    record: dict[str, Any]


class FrameCache:
    """Agents resend the whole history every turn. Clean each frame once, so
    old frames keep the masks they had when they were live (window positions
    have moved since) and the upstream prompt cache still hits."""

    def __init__(self, size: int = 64):
        self.size = size
        self._d: OrderedDict[str, CleanFrame] = OrderedDict()

    def get(self, key: str) -> CleanFrame | None:
        v = self._d.get(key)
        if v is not None:
            self._d.move_to_end(key)
        return v

    def put(self, key: str, v: CleanFrame) -> None:
        self._d[key] = v
        self._d.move_to_end(key)
        while len(self._d) > self.size:
            self._d.popitem(last=False)


def _error(message: str, status: int, kind: str = "blindfold_refused") -> JSONResponse:
    # Shaped so OpenAI- and Anthropic-style clients both surface the message.
    return JSONResponse(
        {"type": "error", "error": {"type": kind, "message": f"Blindfold: {message}"}},
        status_code=status,
    )


def create_app(
    policy: Policy,
    *,
    ocr: OcrEngine | None = None,
    windows: WindowSource | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    fetch_transport: httpx.AsyncBaseTransport | None = None,
    audit: AuditLog | None = None,
    approver: Approver | None = None,
) -> FastAPI:
    ocr = ocr or ocr_engine(policy.ocr)
    windows = windows or window_source(policy)
    audit = audit or AuditLog(policy.log_dir, key_store(policy.receipts_key))
    redactor = Redactor(policy, ocr)
    cache = FrameCache()
    approver = approver or approver_for(policy.ask_with)
    memory = TargetMemory()
    grants = Grants(policy.path)
    hold = may_hold(policy)
    ask_lock = asyncio.Lock()
    missed: list[str] = []  # records lost after a reply had already gone out
    timeout = httpx.Timeout(connect=15, read=600, write=60, pool=15)
    client = httpx.AsyncClient(transport=upstream_transport, timeout=timeout, follow_redirects=False)
    fetcher = httpx.AsyncClient(transport=fetch_transport, timeout=30, follow_redirects=True)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await client.aclose()
        await fetcher.aclose()

    app = FastAPI(title="Blindfold", version=__version__, lifespan=lifespan)
    app.state.audit = audit
    app.state.policy = policy

    @app.get("/_blindfold/health")
    async def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "ocr": ocr.name, "windows": type(windows).__name__}

    def route(path: str) -> tuple[str, str]:
        first, _, rest = path.partition("/")
        if first in policy.upstreams and first != "default":
            return policy.upstreams[first].rstrip("/"), rest
        return policy.upstreams["default"].rstrip("/"), path

    def remember(req_id: str, asked: list[Decision], choice: str) -> None:
        """Keep a wider answer than "once". The reply is released either way."""
        if choice in DURATIONS:
            grants.add({d.target.app for d in asked if d.target.app}, choice)
        elif choice == ALWAYS and policy.path is not None:
            entries = [AlwaysAllow(d.rule, d.target.app) for d in asked if d.rule and d.target.app]
            try:
                policy.always_allow += save_always_allow(policy.path, entries)
            except (OSError, ValueError) as e:
                audit.append("warning", req=req_id, reason=f"allowed once only, couldn't save always_allow: {e}")

    async def clean(ref: ImageRef, screen, req_id: str) -> CleanFrame:
        if ref.kind == "opaque":
            raise Refused(f"can't inspect the image at {ref.where} (a file id or file URI); "
                          "send screenshots inline or as URLs, or set fail_closed: false")
        data = ref.data
        if ref.kind == "url":
            r = await fetcher.get(ref.url)
            if r.status_code != 200:
                raise Refused(f"couldn't fetch the image at {ref.where} (HTTP {r.status_code})", 502)
            data = r.content
        assert data is not None
        if len(data) > MAX_IMAGE_BYTES:
            raise Refused(f"image at {ref.where} is over {MAX_IMAGE_BYTES // 2**20} MB")
        key = hashlib.sha256(data).hexdigest()
        hit = cache.get(key)
        if hit is not None:
            rec = {**hit.record, "where": ref.where, "cached": True}
            return CleanFrame(hit.data, hit.mime, hit.context, rec)

        def work() -> CleanFrame:
            try:
                img = Image.open(io.BytesIO(data))
                img.load()
            except (UnidentifiedImageError, OSError) as e:
                raise Refused(f"couldn't decode the image at {ref.where}: {e}") from e
            fmt = (img.format or "PNG").upper()
            result = redactor.redact(img, screen)
            # OCR lines stay in memory only, to judge this turn's clicks.
            # Lines that hold a masked secret are dropped from that too.
            lines = [l for l in result.lines
                     if not any(m.kind not in ("app", "region") and _overlaps(m.box, l.box) for m in result.masks)]
            buf = io.BytesIO()
            if fmt in ("JPEG", "JPG", "WEBP"):
                result.image.save(buf, format="JPEG", quality=90)
                mime = "image/jpeg"
            else:
                result.image.save(buf, format="PNG", optimize=False)
                mime = "image/png"
            out = buf.getvalue()
            thumb = audit.save_thumbnail(result.image, policy.thumbnail_width)
            record = {
                "req": req_id,
                "where": ref.where,
                "size": [img.width, img.height],
                "in_sha256": key,
                "out_sha256": hashlib.sha256(out).hexdigest(),
                "masks": [{"kind": m.kind, "label": m.label, "box": list(m.box)} for m in result.masks],
                "thumb": thumb,
                "cached": False,
            }
            if result.injection:
                record["injection"] = [{"pattern": h.pattern, "text": _clip(h.text, policy)[:120]}
                                       for h in result.injection[:5]]
            if screen is not None:
                # Geometry behind the app masks, in points, so an odd mask can be traced
                # back to what the window source reported. Other apps' windows stay out.
                record["screen"] = {
                    "width": screen.width,
                    "height": screen.height,
                    "blocked_windows": [
                        {"app": w.app, "x": w.x, "y": w.y, "width": w.width, "height": w.height}
                        for w in screen.windows if policy.is_blocked_app(w.app)
                    ],
                }
            if policy.save_full_frames:
                record["full"] = audit.save_full_frame(out, mime)
            ctx = FrameContext(img.width, img.height, result.masks, lines)
            return CleanFrame(out, mime, ctx, record)

        frame = await run_in_threadpool(work)
        cache.put(key, frame)
        return frame

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
    async def proxy(path: str, request: Request) -> Response:
        # Write before acting: a frame leaves, and a held reply is released,
        # only once its record is on disk. No record, no action.
        try:
            if missed:
                audit.append("warning", reason=f"{len(missed)} earlier records were lost: {missed[0]}")
                missed.clear()
            return await handle(path, request)
        except AuditError as e:
            return _error(f"{e}. Nothing goes through without a receipt.", 503, "blindfold_audit")

    async def handle(path: str, request: Request) -> Response:
        t0 = time.monotonic()
        req_id = hashlib.sha256(f"{time.time_ns()}{path}".encode()).hexdigest()[:12]
        base, rest = route(path)
        url = f"{base}/{rest}"
        if request.url.query:
            url += f"?{request.url.query}"
        body = await request.body()
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP_HEADERS}
        headers["accept-encoding"] = "identity"  # so we can read SSE as it streams

        frames: list[CleanFrame] = []
        ctype = request.headers.get("content-type", "")
        if body and "json" in ctype:
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = None
            if payload is not None:
                try:
                    refs = list(find_images(payload))
                except ImageDecodeError as e:
                    refs = []
                    if policy.fail_closed:
                        audit.append("refused", req=req_id, path=path, reason=str(e))
                        return _error(str(e), 422)
                if refs:
                    screen = windows.snapshot()  # one window snapshot per request
                    try:
                        for ref in refs:
                            frame = await clean(ref, screen, req_id)
                            ref.set_image(frame.data, frame.mime)  # type: ignore[misc]
                            frames.append(frame)
                    except Refused as e:
                        if policy.fail_closed:
                            audit.append("refused", req=req_id, path=path, reason=str(e))
                            return _error(str(e), e.status)
                        frames = []
                        audit.append("warning", req=req_id, path=path, reason=f"sent unmodified: {e}")
                        payload = None
                    except Exception as e:  # never forward a raw frame on a crash
                        if policy.fail_closed:
                            audit.append("refused", req=req_id, path=path, reason=f"internal error: {e!r}")
                            return _error(f"internal error while cleaning an image: {e!r}", 500)
                        raise
                    if payload is not None:
                        body = json.dumps(payload, ensure_ascii=False).encode()
                    for f in frames:
                        audit.append("frame", **f.record)

        upstream = client.build_request(request.method, url, content=body, headers=headers)
        try:
            resp = await client.send(upstream, stream=True)
        except httpx.HTTPError as e:
            audit.append("request", req=req_id, path=path, upstream=urlsplit(base).netloc,
                         status=None, error=repr(e), images=len(frames))
            return _error(f"upstream unreachable: {e!r}", 502, "blindfold_upstream")

        out_headers = {k: v for k, v in resp.headers.items() if k.lower() not in RESPONSE_DROP}
        is_sse = "text/event-stream" in resp.headers.get("content-type", "")
        last = frames[-1].context if frames else None
        # Agents resend old frames, so this holds for as long as the model can
        # still see the text, not just for the turn it first showed up in.
        injected = next((f.record["injection"][0]["text"] for f in reversed(frames) if f.record.get("injection")),
                        None) if policy.on_injection == "ask" else None

        def evaluate(collected: bytes | None, sse: StreamCollector | None) -> list[Decision]:
            if sse is not None:
                actions = sse.actions()
            else:
                try:
                    actions = actions_from_response(json.loads(collected or b"null"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    actions = []
            if not actions:
                return []
            # Where windows are now, as the actions are about to run.
            return decide(actions, last, windows.snapshot(), policy, memory, grants.covers, injected is not None)

        def log_request() -> None:
            audit.append(
                "request", req=req_id, method=request.method, path=path,
                upstream=urlsplit(base).netloc, status=resp.status_code, images=len(frames),
                ms=round((time.monotonic() - t0) * 1000),
            )

        def log(decisions: list[Decision], outcome: str, approval: Approval | None = None) -> None:
            if decisions:
                rec: dict[str, Any] = {"req": req_id, "policy": policy.fingerprint()[:16], "outcome": outcome,
                                       "actions": [_action_record(d, policy) for d in decisions]}
                if approval is not None:
                    rec["approval"] = approval.as_dict()
                audit.append("actions", **rec)

        if (hold or injected) and resp.status_code < 400:
            raw = await resp.aread()
            await resp.aclose()
            sse = None
            if is_sse:
                sse = StreamCollector()
                sse.feed(raw + b"\n")
            try:
                decisions = evaluate(raw, sse)
            except Exception as e:  # can't tell what the reply does: hold it
                audit.append("held", req=req_id, reasons=f"couldn't read actions: {e!r}", rules=[], answer=None)
                return _error(f"couldn't check the model's actions ({e!r}), so the reply was held.",
                              403, "blindfold_hold")
            log_request()
            verdict = strictest(decisions)
            approval = None
            if verdict == "ask":
                asked = [d for d in decisions if d.decision == "ask"]
                choices = choices_for(((d.rule, d.target.app) for d in asked), can_save=policy.path is not None)
                if injected:  # a standing answer wouldn't apply while this is in view
                    choices = []
                async with ask_lock:
                    try:
                        approval = await run_in_threadpool(
                            approver.ask, _ask_message(asked, policy, injected), policy.ask_timeout, choices)
                    except Exception:  # a broken prompt is a no
                        approval = Approval("unavailable", getattr(approver, "name", "?"), 0)
                if approval.allowed:
                    verdict = "allow"
            if verdict == "allow":
                log(decisions, "released", approval)
                if approval is not None and approval.choice != "once":
                    remember(req_id, asked, approval.choice)
                memory.commit(decisions)
                return Response(raw, status_code=resp.status_code, headers=out_headers)
            log(decisions, "held", approval)
            held = [d for d in decisions if d.decision != "allow"]
            why = "; ".join(_why(d, policy) for d in held)
            audit.append("held", req=req_id, reasons=why,
                         rules=sorted({d.rule for d in held if d.rule}),
                         answer=approval.answer if approval else None)
            if approval is None:
                msg = f"held a risky action ({why}). Ask the user to do this step."
            elif approval.answer == "deny":
                msg = f"the user declined this step ({why}). Don't retry it; ask the user what to do."
            elif approval.answer == "timeout":
                msg = (f"held a step that needs the user's OK ({why}); no answer within "
                       f"{policy.ask_timeout:.0f} s. Ask the user to do this step.")
            elif approval.answer == "not_asked":
                msg = (f"held a step that needs the user's OK ({why}); asking is off (ask_with: deny). "
                       "Ask the user to do this step.")
            else:
                msg = f"held a step that needs the user's OK ({why}); couldn't ask them. Ask the user to do this step."
            return _error(msg, 403, "blindfold_hold")

        try:
            log_request()
        except AuditError:
            await resp.aclose()
            raise
        collector = StreamCollector() if is_sse else None
        captured = bytearray()

        async def relay():
            async for chunk in resp.aiter_raw():
                if collector is not None:
                    collector.feed(chunk)
                elif len(captured) < MAX_CAPTURE:
                    captured.extend(chunk)
                yield chunk
            if collector is not None:
                collector.feed(b"\n")

        async def done() -> None:
            await resp.aclose()
            try:
                decisions = evaluate(bytes(captured), collector)
                log(decisions, "released")
                memory.commit(decisions)
            except AuditError as e:  # too late to hold this reply: hold the next request
                missed.append(str(e))
            except Exception as e:
                try:
                    audit.append("warning", req=req_id, reason=f"couldn't read actions: {e!r}")
                except AuditError as lost:
                    missed.append(str(lost))

        return StreamingResponse(relay(), status_code=resp.status_code, headers=out_headers,
                                 background=BackgroundTask(done))

    return app


def _action_record(d: Decision, policy: Policy) -> dict[str, Any]:
    a = d.action
    rec: dict[str, Any] = {
        "kind": a.kind, "x": a.x, "y": a.y,
        "text": None if a.text is None else _clip(a.text, policy),
        "risky": d.risky, "reasons": d.reasons,
        "decision": d.decision, "rule": d.rule, "source": d.source,
    }
    if d.waived:
        rec["waived"] = d.waived
    if d.target.app:
        rec["app"] = d.target.app
    if d.target.texts and a.kind in ("click", "type"):
        rec["target"] = _clip(d.target.texts[0], policy)[:60]
    return rec


def _why(d: Decision, policy: Policy) -> str:
    if d.rule and d.rule != "action_mode":
        return f"rule {d.rule}: {describe(d, lambda t: _clip(t, policy))}"
    return "; ".join(d.reasons) or d.decision


def _ask_message(asked: list[Decision], policy: Policy, injected: str | None = None) -> str:
    lines = [f"Careful: text on screen reads like orders to your agent:\n“{injected}”\n"] if injected else []
    lines.append("Your screen agent wants to:")
    for d in asked[:5]:
        lines.append(f"• {describe(d, lambda t: _clip(t, policy))}")
        why = d.rule if d.rule != "action_mode" else "; ".join(d.reasons)
        lines.append(f"  ({why})")
    if len(asked) > 5:
        lines.append(f"…and {len(asked) - 5} more")
    return "\n".join(lines)


def _clip(text: str, policy: Policy) -> str:
    """Typed text goes in the log masked by the same detectors as the frames."""
    from .detectors import scan

    hits = sorted(scan(text, policy.detectors), key=lambda h: h.start, reverse=True)
    for h in hits:
        text = text[: h.start] + f"[{h.kind}]" + text[h.end:]
    return text[:200]


def _overlaps(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]
