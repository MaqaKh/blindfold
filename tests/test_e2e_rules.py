"""Action rules through the real CLI and the official Anthropic SDK.

Starts `blindfold run` with presets and a rule, has a fake provider answer
with computer-use actions, and checks what the agent gets back. Asking is
set to `deny` here: the macOS dialog and the terminal prompt need a person.
"""

import socket
import subprocess
import sys
import threading
import time

import httpx
import pytest
import uvicorn
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .conftest import SCREEN_H, SCREEN_W, WINDOWS, make_desktop, png_b64

anthropic = pytest.importorskip("anthropic")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Provider:
    def __init__(self):
        self.next_input = {}
        app = FastAPI()

        @app.post("/v1/messages")
        async def messages(request: Request):
            await request.json()
            return JSONResponse({"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                                 "content": [{"type": "tool_use", "id": "tu_1", "name": "computer",
                                              "input": self.next_input}],
                                 "stop_reason": "tool_use", "stop_sequence": None,
                                 "usage": {"input_tokens": 1, "output_tokens": 1}})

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
    tmp = tmp_path_factory.mktemp("e2e-rules")
    prov = Provider()
    port = free_port()
    cfg = {
        "version": 1,
        "port": port,
        "presets": ["password-managers", "finance"],
        "action_rules": [{"name": "no-quitting-apps", "decision": "block", "when": {"keys": ["cmd+q"]}}],
        "ask_with": "deny",
        "upstreams": {"anthropic": f"http://127.0.0.1:{prov.port}"},
        "log_dir": str(tmp / "log"),
        "receipts_key": "off",  # never the real Keychain in tests
        "ocr": "none",
        "windows": "static",
        "screen_width": SCREEN_W,
        "screen_height": SCREEN_H,
        "static_windows": [{"app": w.app, "x": w.x, "y": w.y, "width": w.width, "height": w.height} for w in WINDOWS],
    }
    (tmp / "blindfold.yaml").write_text(yaml.safe_dump(cfg))
    proc = subprocess.Popen([sys.executable, "-m", "blindfold.cli", "run", "-c", str(tmp / "blindfold.yaml")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(200):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/_blindfold/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError(proc.stdout.read())
    yield {"port": port, "provider": prov, "cfg": str(tmp / "blindfold.yaml")}
    proc.terminate()
    proc.wait(10)


def ask(stack, action):
    stack["provider"].next_input = action
    desk = make_desktop(2.0)
    client = anthropic.Anthropic(base_url=f"http://127.0.0.1:{stack['port']}/anthropic", api_key="k", max_retries=0)
    return client.messages.create(model="any", max_tokens=10, messages=[{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64(desk.image)}},
        {"type": "text", "text": "go"}]}])


def test_allowed_action_reaches_the_agent(stack):
    msg = ask(stack, {"action": "left_click", "coordinate": [300, 150]})
    assert msg.content[0].input == {"action": "left_click", "coordinate": [300, 150]}


def test_your_rule_blocks_a_key_press(stack):
    with pytest.raises(anthropic.PermissionDeniedError, match="no-quitting-apps"):
        ask(stack, {"action": "key", "text": "super+q"})


def test_preset_blocks_clicks_in_a_password_manager(stack):
    with pytest.raises(anthropic.PermissionDeniedError, match="no-actions-in-password-managers"):
        ask(stack, {"action": "left_click", "coordinate": [2200, 400]})


def test_ask_with_deny_holds_an_ask(stack):
    with pytest.raises(anthropic.PermissionDeniedError, match="asking is off"):
        ask(stack, {"action": "type", "text": "sk-ant-api03-Q7f3Kd92LmZx81PqRt5Vw0AbQ7f3Kd92LmZx81Pq"})


def test_receipts_from_the_cli(stack):
    time.sleep(0.5)
    out = subprocess.run([sys.executable, "-m", "blindfold.cli", "receipts", "-c", stack["cfg"]],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "Hash chain intact" in out.stdout
    assert "BLOCK" in out.stdout and "rule no-quitting-apps" in out.stdout
    assert "rule no-actions-in-password-managers" in out.stdout
    assert "ASK→NOT_ASKED" in out.stdout and "sk-ant" not in out.stdout
    out = subprocess.run([sys.executable, "-m", "blindfold.cli", "log", "-c", stack["cfg"], "--verify"],
                         capture_output=True, text=True)
    assert out.returncode == 0
