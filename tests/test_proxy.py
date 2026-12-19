import base64
import io
import json

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.testclient import TestClient
from PIL import Image

from blindfold.audit import AuditLog, read_records, verify
from blindfold.proxy import create_app

from .conftest import FakeOcr, make_desktop, png_b64, policy


class Upstream:
    """A fake model provider that records exactly what it received."""

    def __init__(self):
        self.calls = []
        self.app = FastAPI()
        self.reply = None  # override per test

        @self.app.api_route("/{path:path}", methods=["GET", "POST"])
        async def any_route(path: str, request: Request):
            body = await request.body()
            self.calls.append({"path": path, "host": request.headers.get("host"),
                               "headers": dict(request.headers), "body": body})
            if self.reply:
                return self.reply(path, body)
            return JSONResponse({"choices": [{"message": {"role": "assistant", "content": "ok"}}]})

    @property
    def transport(self):
        return httpx.ASGITransport(app=self.app)


def build(tmp_path, desktop, upstream, fetch=None, **pol):
    p = policy(tmp_path, **pol)
    from blindfold.windows import StaticWindows

    app = create_app(
        p, ocr=FakeOcr(desktop), windows=StaticWindows(desktop.screen.width, desktop.screen.height, list(desktop.screen.windows)),
        upstream_transport=upstream.transport, fetch_transport=fetch, audit=AuditLog(p.log_dir),
    )
    return TestClient(app), p


def chat_body(desktop, stream=False):
    return {"model": "gpt-x", "stream": stream, "messages": [{"role": "user", "content": [
        {"type": "text", "text": "Pay the invoice"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64," + png_b64(desktop.image)}},
    ]}]}


def sent_image(upstream, i=-1):
    body = json.loads(upstream.calls[i]["body"])
    url = body["messages"][0]["content"][1]["image_url"]["url"]
    return Image.open(io.BytesIO(base64.b64decode(url.split(",", 1)[1])))


def test_screenshot_is_cleaned_before_it_leaves(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    r = client.post("/v1/chat/completions", json=chat_body(desktop),
                    headers={"Authorization": "Bearer sk-test-key"})
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "ok"
    (call,) = up.calls
    assert call["host"] == "api.openai.com" and call["path"] == "v1/chat/completions"
    assert call["headers"]["authorization"] == "Bearer sk-test-key"
    img = sent_image(up)
    assert img.size == desktop.image.size
    assert img.getpixel((2200, 400)) == (0, 0, 0)            # 1Password blacked out
    assert img.getpixel((2400, 1100)) == (250, 240, 170)      # Notes in front: kept
    # every secret line now has black pixels over the secret part
    readable = [l.text for l in FakeOcr(desktop).read(img)]
    assert "Quarterly report checkout" in readable and "Pay now" in readable
    for secret_line in ("Card number", "Email", "OPENAI_API_KEY", "Your verification"):
        line = next(l for l in desktop.lines if l.text.startswith(secret_line))
        assert (0, 0, 0) in [c for _, c in img.crop(line.box).getcolors(1 << 20)], secret_line
    recs = list(read_records(p.log_dir / "audit.jsonl"))
    kinds = [r["kind"] for r in recs]
    assert kinds[:2] == ["frame", "request"]
    frame = recs[0]
    assert {m["kind"] for m in frame["masks"]} == {"app", "card", "email", "api_key", "otp"}
    assert (p.log_dir / "frames" / frame["thumb"]).exists()
    assert "sk-test-key" not in (p.log_dir / "audit.jsonl").read_text()
    assert verify(p.log_dir / "audit.jsonl").ok


def test_requests_without_images_pass_through_byte_for_byte(tmp_path, desktop):
    up = Upstream()
    client, _ = build(tmp_path, desktop, up)
    raw = b'{"model":"m",  "messages":[{"role":"user","content":"hi"}]}'
    client.post("/v1/chat/completions", content=raw, headers={"content-type": "application/json"})
    assert up.calls[0]["body"] == raw


def test_anthropic_route_and_headers(tmp_path, desktop):
    up = Upstream()
    client, _ = build(tmp_path, desktop, up)
    body = {"model": "claude-x", "max_tokens": 10, "messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64(desktop.image)}}]}]}
    client.post("/anthropic/v1/messages", json=body,
                headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
    (call,) = up.calls
    assert call["host"] == "api.anthropic.com" and call["path"] == "v1/messages"
    assert call["headers"]["x-api-key"] == "k" and call["headers"]["anthropic-version"] == "2023-06-01"
    src = json.loads(call["body"])["messages"][0]["content"][0]["source"]
    img = Image.open(io.BytesIO(base64.b64decode(src["data"])))
    assert img.getpixel((2200, 400)) == (0, 0, 0)


def test_url_images_are_fetched_cleaned_and_inlined(tmp_path, desktop):
    up = Upstream()
    png = base64.b64decode(png_b64(desktop.image))
    fetch = httpx.MockTransport(lambda req: httpx.Response(200, content=png, headers={"content-type": "image/png"}))
    client, _ = build(tmp_path, desktop, up, fetch=fetch)
    body = chat_body(desktop)
    body["messages"][0]["content"][1]["image_url"]["url"] = "https://cdn.example.com/shot.png"
    client.post("/v1/chat/completions", json=body)
    url = json.loads(up.calls[0]["body"])["messages"][0]["content"][1]["image_url"]["url"]
    assert url.startswith("data:image/png;base64,")
    assert sent_image(up).getpixel((2200, 400)) == (0, 0, 0)


def test_fail_closed_on_images_it_cannot_inspect(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    r = client.post("/v1/responses", json={"input": [{"role": "user", "content": [
        {"type": "input_image", "file_id": "file-abc"}]}]})
    assert r.status_code == 422 and "Blindfold" in r.json()["error"]["message"]
    r = client.post("/v1/chat/completions", json={"messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,bm90IGFuIGltYWdl"}}]}]})
    assert r.status_code == 422
    assert up.calls == []  # nothing reached the provider
    assert [r["kind"] for r in read_records(p.log_dir / "audit.jsonl")] == ["refused", "refused"]


def test_history_frames_are_cleaned_once_and_stay_identical(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    client.post("/v1/chat/completions", json=chat_body(desktop))
    a = json.loads(up.calls[0]["body"])["messages"][0]["content"][1]
    b = json.loads(up.calls[1]["body"])["messages"][0]["content"][1]
    assert a == b  # same bytes, so the provider's prompt cache still hits
    frames = [r for r in read_records(p.log_dir / "audit.jsonl") if r["kind"] == "frame"]
    assert [f["cached"] for f in frames] == [False, True]


def test_streamed_reply_is_relayed_unchanged_and_actions_logged(tmp_path, desktop):
    up = Upstream()
    events = [
        {"choices": [{"delta": {"content": "Clicking Pay now"}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"name": "click", "arguments": '{"x": 150,'}}]}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": ' "y": 1115}'}}]}}]},
    ]
    payload = b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events) + b"data: [DONE]\n\n"

    def reply(path, body):
        async def gen():
            for i in range(0, len(payload), 50):
                yield payload[i:i + 50]
        return StreamingResponse(gen(), media_type="text/event-stream")

    up.reply = reply
    client, p = build(tmp_path, desktop, up)
    with client.stream("POST", "/v1/chat/completions", json=chat_body(desktop, stream=True)) as r:
        got = b"".join(r.iter_raw())
    assert got == payload
    recs = list(read_records(p.log_dir / "audit.jsonl"))
    (acts,) = [r for r in recs if r["kind"] == "actions"]
    assert acts["actions"][0]["risky"] is True
    assert acts["actions"][0]["reasons"] == ["click on 'Pay now'"]


def test_block_mode_holds_a_risky_reply(tmp_path, desktop):
    up = Upstream()
    up.reply = lambda path, body: JSONResponse({"choices": [{"message": {"tool_calls": [
        {"id": "1", "type": "function", "function": {"name": "click", "arguments": '{"x": 2200, "y": 400}'}}]}}]})
    client, p = build(tmp_path, desktop, up, action_mode="block")
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 403
    assert "click inside blocked app 1Password" in r.json()["error"]["message"]
    assert "held" in [x["kind"] for x in read_records(p.log_dir / "audit.jsonl")]


def test_block_mode_passes_safe_replies(tmp_path, desktop):
    up = Upstream()
    client, _ = build(tmp_path, desktop, up, action_mode="block")
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 200 and r.json()["choices"][0]["message"]["content"] == "ok"


def test_upstream_errors_pass_through(tmp_path, desktop):
    up = Upstream()
    up.reply = lambda path, body: JSONResponse({"error": {"message": "bad key"}}, status_code=401)
    client, _ = build(tmp_path, desktop, up)
    r = client.post("/v1/chat/completions", json=chat_body(desktop))
    assert r.status_code == 401 and r.json()["error"]["message"] == "bad key"


def test_typed_secrets_are_masked_in_the_log(tmp_path, desktop):
    up = Upstream()
    up.reply = lambda path, body: JSONResponse({"choices": [{"message": {"content": 'type "4242 4242 4242 4242"'}}]})
    client, p = build(tmp_path, desktop, up)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    text = (p.log_dir / "audit.jsonl").read_text()
    assert "4242 4242" not in text and "[card]" in text


def test_frame_record_logs_display_size_and_blocked_window_bounds(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    client.post("/v1/chat/completions", json=chat_body(desktop), headers={"Authorization": "Bearer k"})
    frame = next(r for r in read_records(p.log_dir / "audit.jsonl") if r["kind"] == "frame")
    # Points, as the window source reported them; only blocked apps' windows.
    assert frame["screen"] == {
        "width": 1440.0, "height": 900.0,
        "blocked_windows": [{"app": "1Password", "x": 900.0, "y": 120.0, "width": 460.0, "height": 500.0}],
    }
