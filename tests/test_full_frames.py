"""Opt-in full-size cleaned frames for `blindfold replay`."""

import base64
import json

import yaml
from PIL import Image
from typer.testing import CliRunner

from blindfold.audit import read_records
from blindfold.cli import app as cli

from .conftest import png_b64
from .test_proxy import Upstream, build, chat_body


def sent_bytes(upstream):
    body = json.loads(upstream.calls[-1]["body"])
    url = body["messages"][0]["content"][1]["image_url"]["url"]
    return base64.b64decode(url.split(",", 1)[1])


def frame_records(p):
    return [r for r in read_records(p.log_dir / "audit.jsonl") if r["kind"] == "frame"]


def test_off_by_default_only_thumbnails(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    (rec,) = frame_records(p)
    assert "full" not in rec
    assert not (p.log_dir / "frames" / "full").exists()


def test_full_frame_is_exactly_what_the_model_got(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up, save_full_frames=True)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    (rec,) = frame_records(p)
    path = p.log_dir / "frames" / rec["full"]
    assert path.read_bytes() == sent_bytes(up)  # the cleaned frame, byte for byte
    img = Image.open(path)
    assert img.size == desktop.image.size  # full size, not a thumbnail
    assert img.getpixel((2200, 400))[:3] == (0, 0, 0)  # 1Password still masked
    assert path.read_bytes() != base64.b64decode(png_b64(desktop.image))  # never the raw frame


def test_history_frames_reuse_the_saved_full_frame(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up, save_full_frames=True)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    client.post("/v1/chat/completions", json=chat_body(desktop))
    first, second = frame_records(p)
    assert second["cached"] and second["full"] == first["full"]
    assert len(list((p.log_dir / "frames" / "full").iterdir())) == 1


def _replay(tmp_path, p):
    cfg = tmp_path / "blindfold.yaml"
    cfg.write_text(yaml.safe_dump({"log_dir": str(p.log_dir)}))
    out = tmp_path / "replay.html"
    r = CliRunner().invoke(cli, ["replay", "-c", str(cfg), "--out", str(out)])
    assert r.exit_code == 0, r.output
    return out.read_text()


def test_replay_uses_full_frames_when_saved(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up, save_full_frames=True)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    (rec,) = frame_records(p)
    html = _replay(tmp_path, p)
    assert rec["full"].split("/")[-1] in html and rec["thumb"] not in html


def test_replay_falls_back_to_thumbnails(tmp_path, desktop):
    up = Upstream()
    client, p = build(tmp_path, desktop, up)
    client.post("/v1/chat/completions", json=chat_body(desktop))
    (rec,) = frame_records(p)
    assert rec["thumb"] in _replay(tmp_path, p)


def test_example_config_has_the_flag_off():
    from pathlib import Path

    data = yaml.safe_load((Path(__file__).parents[1] / "blindfold.example.yaml").read_text())
    assert data["save_full_frames"] is False
