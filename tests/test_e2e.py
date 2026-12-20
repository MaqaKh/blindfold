"""Real sockets, real CLI, real SDKs.

Starts a fake model provider, starts `blindfold run` as a subprocess pointed at
it, and talks to Blindfold with the official OpenAI and Anthropic Python SDKs,
exactly the way a screen agent with a custom base URL would.
"""

import base64
import io
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from PIL import Image

from .conftest import SCREEN_H, SCREEN_W, WINDOWS, make_desktop, png_b64

openai = pytest.importorskip("openai")
anthropic = pytest.importorskip("anthropic")
pytest.importorskip("rapidocr_onnxruntime")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Provider:
    def __init__(self):
        self.received = []
        app = FastAPI()

        @app.post("/v1/chat/completions")
        async def chat(request: Request):
            body = await request.json()
            self.received.append(body)

            async def gen():
                import asyncio

                for word in ["I ", "see ", "a ", "checkout ", "page."]:
                    chunk = {"choices": [{"delta": {"content": word}}]}
                    yield f"data: {json.dumps(chunk)}\n\n".encode()
                    await asyncio.sleep(0.25)
                yield b"data: [DONE]\n\n"

            return StreamingResponse(gen(), media_type="text/event-stream")

        @app.post("/v1/messages")
        async def messages(request: Request):
            self.received.append(await request.json())
            return JSONResponse({"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                                 "content": [{"type": "text", "text": "done"}], "stop_reason": "end_turn",
                                 "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})

        self.port = free_port()
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        threading.Thread(target=self.server.run, daemon=True).start()
        for _ in range(100):
            if self.server.started:
                return
            time.sleep(0.05)
        raise RuntimeError("fake provider didn't start")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("e2e")
    prov = Provider()
    port = free_port()
    cfg = {
        "port": port,
        "blocked_apps": ["1Password"],
        "upstreams": {"default": f"http://127.0.0.1:{prov.port}", "anthropic": f"http://127.0.0.1:{prov.port}"},
        "log_dir": str(tmp / "log"),
        "receipts_key": "off",  # never the real Keychain in tests
        "ocr": "rapidocr",
        "windows": "static",
        "screen_width": SCREEN_W,
        "screen_height": SCREEN_H,
        "static_windows": [{"app": w.app, "x": w.x, "y": w.y, "width": w.width, "height": w.height} for w in WINDOWS],
    }
    import yaml

    (tmp / "blindfold.yaml").write_text(yaml.safe_dump(cfg))
    proc = subprocess.Popen([sys.executable, "-m", "blindfold.cli", "run", "-c", str(tmp / "blindfold.yaml")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    import httpx

    for _ in range(200):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/_blindfold/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError(proc.stdout.read())
    yield {"port": port, "provider": prov, "tmp": tmp}
    proc.terminate()
    proc.wait(10)


def decode_data_url(url: str) -> Image.Image:
    return Image.open(io.BytesIO(base64.b64decode(url.split(",", 1)[1])))


def test_openai_sdk_streaming_through_blindfold(stack):
    desk = make_desktop(2.0)
    client = openai.OpenAI(base_url=f"http://127.0.0.1:{stack['port']}/v1", api_key="sk-test")
    t0 = time.monotonic()
    stream = client.chat.completions.create(
        model="any", stream=True,
        messages=[{"role": "user", "content": [
            {"type": "text", "text": "What's on my screen?"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64," + png_b64(desk.image)}}]}],
    )
    first = None
    words = []
    for chunk in stream:
        if first is None:
            first = time.monotonic() - t0
        words.append(chunk.choices[0].delta.content or "")
    total = time.monotonic() - t0
    assert "".join(words) == "I see a checkout page."
    assert total - first > 0.8  # chunks arrived as they were produced, not all at the end

    sent = stack["provider"].received[-1]["messages"][0]["content"][1]["image_url"]["url"]
    img = decode_data_url(sent)
    assert img.getpixel((2200, 400)) == (0, 0, 0)


def test_anthropic_sdk_through_blindfold(stack):
    desk = make_desktop(2.0)
    client = anthropic.Anthropic(base_url=f"http://127.0.0.1:{stack['port']}/anthropic", api_key="k")
    msg = client.messages.create(model="any", max_tokens=10, messages=[{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64(desk.image)}},
        {"type": "text", "text": "hi"}]}])
    assert msg.content[0].text == "done"
    src = stack["provider"].received[-1]["messages"][0]["content"][0]["source"]
    img = Image.open(io.BytesIO(base64.b64decode(src["data"])))
    assert img.getpixel((2200, 400)) == (0, 0, 0)


def test_cli_log_verify_and_replay(stack):
    cfg = str(stack["tmp"] / "blindfold.yaml")
    time.sleep(0.5)  # let the last request's log line land
    out = subprocess.run([sys.executable, "-m", "blindfold.cli", "log", "-c", cfg, "--verify"],
                         capture_output=True, text=True)
    assert out.returncode == 0 and "hash chain intact" in out.stdout, out.stdout + out.stderr
    out = subprocess.run([sys.executable, "-m", "blindfold.cli", "log", "-c", cfg],
                         capture_output=True, text=True)
    assert "masked:" in out.stdout and "1Password" in out.stdout and "card" in out.stdout
    html_path = stack["tmp"] / "replay.html"
    out = subprocess.run([sys.executable, "-m", "blindfold.cli", "replay", "-c", cfg, "--out", str(html_path)],
                         capture_output=True, text=True)
    assert out.returncode == 0 and html_path.exists()
    assert "hash chain intact" in html_path.read_text()
