"""The proxy: clean every image in a model call, forward it, read the reply."""

from __future__ import annotations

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
from .actions import FrameContext, StreamCollector, actions_from_response, judge
from .audit import AuditLog
from .config import Policy
from .images import ImageDecodeError, ImageRef, find_images
from .ocr import OcrEngine, ocr_engine
from .redact import Redactor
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
) -> FastAPI:
    ocr = ocr or ocr_engine(policy.ocr)
    windows = windows or window_source(policy)
    audit = audit or AuditLog(policy.log_dir)
    redactor = Redactor(policy, ocr)
    cache = FrameCache()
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

        def finish(collected: bytes | None, sse: StreamCollector | None) -> list:
            if sse is not None:
                actions = sse.actions()
            else:
                try:
                    actions = actions_from_response(json.loads(collected or b"null"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    actions = []
            verdicts = judge(actions, last, policy.risky_words, policy.detectors)
            audit.append(
                "request", req=req_id, method=request.method, path=path,
                upstream=urlsplit(base).netloc, status=resp.status_code, images=len(frames),
                ms=round((time.monotonic() - t0) * 1000),
            )
            if verdicts:
                audit.append("actions", req=req_id, actions=[
                    {"kind": v.action.kind, "x": v.action.x, "y": v.action.y,
                     "text": None if v.action.text is None else _clip(v.action.text, policy),
                     "risky": v.risky, "reasons": v.reasons}
                    for v in verdicts
                ])
            return verdicts

        if policy.action_mode == "block" and resp.status_code < 400:
            raw = await resp.aread()
            await resp.aclose()
            sse = None
            if is_sse:
                sse = StreamCollector()
                sse.feed(raw + b"\n")
            verdicts = finish(raw, sse)
            risky = [v for v in verdicts if v.risky]
            if risky:
                why = "; ".join(r for v in risky for r in v.reasons)
                audit.append("held", req=req_id, reasons=why)
                return _error(f"held a risky action ({why}). Ask the user to do this step.", 403, "blindfold_hold")
            return Response(raw, status_code=resp.status_code, headers=out_headers)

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
                finish(bytes(captured), collector)
            except Exception as e:  # logging must never break the agent
                audit.append("warning", req=req_id, reason=f"couldn't read actions: {e!r}")

        return StreamingResponse(relay(), status_code=resp.status_code, headers=out_headers,
                                 background=BackgroundTask(done))

    return app


def _clip(text: str, policy: Policy) -> str:
    """Typed text goes in the log masked by the same detectors as the frames."""
    from .detectors import scan

    hits = sorted(scan(text, policy.detectors), key=lambda h: h.start, reverse=True)
    for h in hits:
        text = text[: h.start] + f"[{h.kind}]" + text[h.end:]
    return text[:200]


def _overlaps(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]
