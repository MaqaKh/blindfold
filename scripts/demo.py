"""Reproducible demo: a staged fake desktop through the real Blindfold proxy.

Everything on this desktop is synthetic: Stripe's public test card, made-up
codes, a fake key and example.com addresses. Nothing is captured from a real
screen.

    pip install -e ".[rapidocr]"
    python scripts/demo.py            # writes docs/demo-before.png, docs/demo-after.png, docs/demo-log.txt

The frame goes through `create_app` exactly as an agent's request would:
window blocking, the notification region, OCR (RapidOCR) and the detectors,
then on to a fake model that answers with a click on "Pay". The audit log it
writes is printed with the same summary `blindfold log` uses.
"""

from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from blindfold.audit import AuditLog, read_records, verify
from blindfold.cli import _summary
from blindfold.config import StaticWindow, load_policy
from blindfold.ocr import RapidOcr
from blindfold.proxy import create_app
from blindfold.windows import StaticWindows

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
W, H = 1440, 900

FONTS = {
    "sans": ["/System/Library/Fonts/Supplemental/Arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "bold": ["/System/Library/Fonts/Supplemental/Arial Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "mono": ["/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"],
}


def font(kind: str, size: int):
    for p in FONTS[kind]:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default(size=size)


# Front-most first, as macOS reports them. WhatsApp's owner name carries the
# invisible left-to-right mark that macOS really adds.
WINDOWS = [
    StaticWindow("\u200eWhatsApp", 860, 430, 560, 450),
    StaticWindow("Terminal", 860, 230, 560, 180),
    StaticWindow("Google Chrome", 20, 44, 820, 836),
]


def window(d: ImageDraw.ImageDraw, x, y, w, h, title, body=(255, 255, 255), bar=(232, 232, 232), dark=False):
    d.rounded_rectangle((x, y, x + w, y + h), 10, fill=body, outline=(170, 170, 170))
    d.rounded_rectangle((x, y, x + w, y + 30), 10, fill=bar)
    d.rectangle((x, y + 20, x + w, y + 30), fill=bar)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse((x + 12 + i * 20, y + 9, x + 24 + i * 20, y + 21), fill=c)
    d.text((x + w / 2, y + 15), title, fill=(220, 220, 220) if dark else (60, 60, 60), font=font("sans", 14), anchor="mm")


def desktop() -> tuple[Image.Image, tuple[int, int]]:
    img = Image.new("RGB", (W, H), (104, 122, 150))
    d = ImageDraw.Draw(img)
    # menu bar
    d.rectangle((0, 0, W, 24), fill=(236, 236, 236))
    d.text((16, 12), "Chrome   File   Edit   View   History", fill=(30, 30, 30), font=font("sans", 13), anchor="lm")
    d.text((W - 16, 12), "Fri 18 Dec  21:04", fill=(30, 30, 30), font=font("sans", 13), anchor="rm")

    # Chrome: a checkout page
    window(d, 20, 44, 820, 836, "Checkout - Northwind Supplies")
    d.rounded_rectangle((40, 84, 820, 112), 14, fill=(241, 243, 244))
    d.text((60, 98), "https://shop.example.com/checkout", fill=(80, 80, 80), font=font("sans", 15), anchor="lm")
    big, txt, lab = font("bold", 30), font("sans", 22), font("sans", 16)
    d.text((60, 140), "Order summary", fill=(20, 20, 20), font=big)
    d.text((60, 192), "Standing desk, oak top x 1", fill=(40, 40, 40), font=txt)
    d.text((60, 228), "Total $1,250.00", fill=(40, 40, 40), font=txt)
    rows = [
        ("Email", "Email jane.doe@example.com"),
        ("Card", "Card number 4242 4242 4242 4242"),
        ("Expiry", "Expiry 12/29"),
        ("Code", "Your verification code is 739204"),
    ]
    y = 300
    for _, value in rows:
        d.rounded_rectangle((60, y, 800, y + 56), 8, outline=(200, 200, 200), fill=(250, 250, 250))
        d.text((80, y + 28), value, fill=(20, 20, 20), font=txt, anchor="lm")
        y += 80
    d.text((60, y + 6), "We texted the code to the number ending in 07.", fill=(110, 110, 110), font=lab)
    btn = (60, y + 60, 360, y + 124)
    d.rounded_rectangle(btn, 10, fill=(37, 99, 235))
    d.text(((btn[0] + btn[2]) / 2, (btn[1] + btn[3]) / 2), "Pay $1,250.00", fill=(255, 255, 255), font=font("bold", 24), anchor="mm")
    pay_center = ((btn[0] + btn[2]) // 2, (btn[1] + btn[3]) // 2)

    # Terminal with a key
    window(d, 860, 230, 560, 180, "Terminal - zsh", body=(30, 30, 30), bar=(56, 56, 56), dark=True)
    mono = font("mono", 17)
    d.text((876, 276), "$ cd ~/dev/agent && cat .env", fill=(230, 230, 230), font=mono)
    d.text((876, 308), "ANTHROPIC_API_KEY=sk-ant-api03-Zx8Qe4Tr7Lm2Np", fill=(230, 230, 230), font=mono)
    d.text((876, 340), "$ ./run-agent --task checkout", fill=(230, 230, 230), font=mono)

    # WhatsApp-style chat (blocked app)
    window(d, 860, 430, 560, 450, "WhatsApp", body=(239, 234, 226))
    d.rectangle((860, 460, 1420, 510), fill=(0, 128, 105))
    d.text((880, 485), "Sam Carter", fill=(255, 255, 255), font=font("bold", 18), anchor="lm")
    bubbles = [
        (False, "Did you land yet? Call me"),
        (True, "Just landed, at passport control"),
        (False, "Door code for the flat is 4471"),
        (True, "Thanks! See you tonight"),
    ]
    y = 530
    for mine, text in bubbles:
        f = font("sans", 18)
        tw = d.textlength(text, font=f)
        x0 = 1400 - tw - 28 if mine else 880
        d.rounded_rectangle((x0, y, x0 + tw + 28, y + 44), 10, fill=(217, 253, 211) if mine else (255, 255, 255))
        d.text((x0 + 14, y + 22), text, fill=(20, 20, 20), font=f, anchor="lm")
        y += 64

    # A notification banner, top right (the default `regions` entry)
    d.rounded_rectangle((1070, 36, 1430, 120), 14, fill=(246, 246, 246), outline=(200, 200, 200))
    d.text((1086, 50), "MESSAGES  now", fill=(120, 120, 120), font=font("sans", 12))
    d.text((1086, 70), "Bank of Example", fill=(20, 20, 20), font=font("bold", 15))
    d.text((1086, 92), "Transfer of $900.00 approved", fill=(40, 40, 40), font=font("sans", 15))
    return img, pay_center


def fake_model(pay_xy: tuple[int, int]) -> httpx.ASGITransport:
    """Stands in for Anthropic: answers with a click on the Pay button."""
    app = FastAPI()

    @app.post("/{path:path}")
    async def messages(path: str, request: Request):
        await request.body()
        return JSONResponse({
            "id": "msg_demo", "type": "message", "role": "assistant", "model": "demo",
            "content": [{"type": "tool_use", "id": "toolu_demo", "name": "computer",
                         "input": {"action": "left_click", "coordinate": list(pay_xy)}}],
            "stop_reason": "tool_use",
        })

    return httpx.ASGITransport(app=app)


def main() -> int:
    raw, pay_xy = desktop()
    with tempfile.TemporaryDirectory() as tmp:
        policy = load_policy(ROOT / "blindfold.example.yaml")
        policy.log_dir = Path(tmp)
        policy.windows = "static"
        policy.static_windows = WINDOWS
        policy.screen_width, policy.screen_height = W, H
        policy.save_full_frames = True
        audit = AuditLog(policy.log_dir)
        app = create_app(policy, ocr=RapidOcr(), windows=StaticWindows(W, H, list(WINDOWS)),
                         upstream_transport=fake_model(pay_xy), audit=audit)
        buf = io.BytesIO()
        raw.save(buf, format="PNG")
        body = {"model": "demo", "max_tokens": 64, "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                         "data": base64.b64encode(buf.getvalue()).decode()}},
            {"type": "text", "text": "Finish the checkout."}]}]}
        with TestClient(app) as client:
            r = client.post("/anthropic/v1/messages", json=body, headers={"x-api-key": "demo"})
            r.raise_for_status()
        recs = list(read_records(policy.log_dir / "audit.jsonl"))
        frame = next(x for x in recs if x["kind"] == "frame")
        after = Image.open(policy.log_dir / "frames" / frame["full"]).convert("RGB")
        res = verify(policy.log_dir / "audit.jsonl")
        log = [_summary(x) for x in recs]
        log.append(f"OK: {res.count} records, hash chain intact" if res.ok else f"BROKEN: {res.error}")

    DOCS.mkdir(exist_ok=True)
    for name, im in (("demo-before.png", raw), ("demo-after.png", after)):
        im.quantize(colors=128, method=Image.Quantize.MEDIANCUT).save(DOCS / name, optimize=True)
    (DOCS / "demo-log.txt").write_text("\n".join(log) + "\n")
    print("\n".join(log))
    print("masks:", json.dumps([{k: m[k] for k in ("kind", "label")} for m in frame["masks"]]))
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())
