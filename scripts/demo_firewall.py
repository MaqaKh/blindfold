"""Reproducible demo of the action firewall, rendered as docs/firewall-demo.gif.

A staged checkout goes through the real Blindfold proxy four times. Each time
a fake model answers with the next step an agent might take, and Blindfold
decides it with the `finance` preset and one rule of your own:

    1. click "Apply coupon"                -> ALLOW
    2. click "Pay $1,250.00"               -> ASK, you answer Deny
    3. click "Card number", type the card  -> BLOCK (never-type-card-numbers)
    4. press cmd+q                         -> BLOCK (no-quitting-apps)

Every verdict, the dialog text and the message the agent gets back come from
the proxy and the audit log. Only the model and your answer are stand-ins,
and the Touch ID dialog is drawn, not screenshotted.

    pip install -e ".[rapidocr]"
    python scripts/demo_firewall.py   # writes docs/firewall-demo.gif and docs/firewall-log.txt
"""

from __future__ import annotations

import base64
import io
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from blindfold.approve import Approval
from blindfold.audit import AuditLog, read_records, verify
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


WINDOWS = [
    StaticWindow("Google Chrome", 20, 44, 840, 836),
    StaticWindow("\u200eWhatsApp", 880, 300, 540, 420),
]


def window(d, x, y, w, h, title, body=(255, 255, 255), bar=(232, 232, 232)):
    d.rounded_rectangle((x, y, x + w, y + h), 10, fill=body, outline=(170, 170, 170))
    d.rounded_rectangle((x, y, x + w, y + 30), 10, fill=bar)
    d.rectangle((x, y + 20, x + w, y + 30), fill=bar)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse((x + 12 + i * 20, y + 9, x + 24 + i * 20, y + 21), fill=c)
    d.text((x + w / 2, y + 15), title, fill=(60, 60, 60), font=font("sans", 14), anchor="mm")


def desktop() -> tuple[Image.Image, dict[str, tuple[int, int]]]:
    """A fake checkout. Returns the image and where each control is."""
    img = Image.new("RGB", (W, H), (104, 122, 150))
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, 24), fill=(236, 236, 236))
    d.text((16, 12), "Chrome   File   Edit   View   History", fill=(30, 30, 30), font=font("sans", 13), anchor="lm")
    d.text((W - 16, 12), "Tue 22 Dec  09:41", fill=(30, 30, 30), font=font("sans", 13), anchor="rm")

    window(d, 20, 44, 840, 836, "Checkout - Northwind Supplies")
    d.rounded_rectangle((40, 84, 840, 112), 14, fill=(241, 243, 244))
    d.text((60, 98), "https://shop.example.com/checkout", fill=(80, 80, 80), font=font("sans", 15), anchor="lm")
    big, txt, lab = font("bold", 30), font("sans", 22), font("sans", 16)
    d.text((60, 140), "Order summary", fill=(20, 20, 20), font=big)
    d.text((60, 192), "Standing desk, oak top x 1", fill=(40, 40, 40), font=txt)
    d.text((60, 228), "Total $1,250.00", fill=(40, 40, 40), font=txt)
    at: dict[str, tuple[int, int]] = {}

    d.rounded_rectangle((60, 290, 560, 346), 8, outline=(200, 200, 200), fill=(250, 250, 250))
    d.text((80, 318), "Coupon code", fill=(150, 150, 150), font=txt, anchor="lm")
    d.rounded_rectangle((580, 290, 820, 346), 8, outline=(37, 99, 235), fill=(255, 255, 255))
    d.text((700, 318), "Apply coupon", fill=(37, 99, 235), font=font("bold", 20), anchor="mm")
    at["coupon"] = (700, 318)

    d.text((60, 384), "Email", fill=(90, 90, 90), font=lab)
    d.rounded_rectangle((60, 408, 820, 464), 8, outline=(200, 200, 200), fill=(250, 250, 250))
    d.text((80, 436), "jane.doe@example.com", fill=(20, 20, 20), font=txt, anchor="lm")

    d.text((60, 494), "Card number", fill=(90, 90, 90), font=lab)
    d.rounded_rectangle((60, 518, 820, 574), 8, outline=(200, 200, 200), fill=(250, 250, 250))
    d.text((80, 546), "Card number", fill=(160, 160, 160), font=txt, anchor="lm")
    at["card"] = (150, 546)

    btn = (60, 640, 380, 704)
    d.rounded_rectangle(btn, 10, fill=(37, 99, 235))
    d.text(((btn[0] + btn[2]) / 2, (btn[1] + btn[3]) / 2), "Pay $1,250.00", fill=(255, 255, 255),
           font=font("bold", 24), anchor="mm")
    at["pay"] = ((btn[0] + btn[2]) // 2, (btn[1] + btn[3]) // 2)
    d.text((60, 730), "Secure checkout. You can cancel within 24 hours.", fill=(110, 110, 110), font=lab)

    window(d, 880, 300, 540, 420, "WhatsApp", body=(239, 234, 226))
    d.rectangle((880, 330, 1420, 380), fill=(0, 128, 105))
    d.text((900, 355), "Sam Carter", fill=(255, 255, 255), font=font("bold", 18), anchor="lm")
    y = 400
    for mine, text in [(False, "Door code for the flat is 4471"), (True, "Thanks! See you tonight"),
                       (False, "Bring the passports")]:
        f = font("sans", 18)
        tw = d.textlength(text, font=f)
        x0 = 1400 - tw - 28 if mine else 900
        d.rounded_rectangle((x0, y, x0 + tw + 28, y + 44), 10, fill=(217, 253, 211) if mine else (255, 255, 255))
        d.text((x0 + 14, y + 22), text, fill=(20, 20, 20), font=f, anchor="lm")
        y += 64
    return img, at


@dataclass
class Step:
    caption: str
    actions: list[dict]           # Anthropic computer-use inputs
    deny: bool = False            # what "you" answer if Blindfold asks
    status: int = 0
    message: str = ""             # what the agent got back when held
    dialog: str | None = None     # the text Blindfold asked you with
    decisions: list[dict] = field(default_factory=list)


class ScriptedApprover:
    """Stands in for you at the Touch ID dialog. Records what it was asked."""

    name = "macos"

    def __init__(self):
        self.next_answer = "deny"
        self.asked: list[str] = []

    def ask(self, message, timeout, choices=()):
        self.asked.append(message)
        return Approval(self.next_answer, self.name, 2400, "once")


def fake_model(queue: list[list[dict]]) -> httpx.ASGITransport:
    app = FastAPI()

    @app.post("/{path:path}")
    async def messages(path: str, request: Request):
        await request.body()
        acts = queue.pop(0)
        return JSONResponse({
            "id": "msg_demo", "type": "message", "role": "assistant", "model": "demo",
            "content": [{"type": "tool_use", "id": f"toolu_{i}", "name": "computer", "input": a}
                        for i, a in enumerate(acts)],
            "stop_reason": "tool_use",
        })

    return httpx.ASGITransport(app=app)


def run(raw: Image.Image, steps: list[Step]) -> tuple[Image.Image, list[str]]:
    queue = [s.actions for s in steps]
    approver = ScriptedApprover()
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "blindfold.yaml"
        cfg.write_text((ROOT / "blindfold.example.yaml").read_text().replace(
            "presets: [password-managers, messaging, email]",
            "presets: [password-managers, messaging, email, finance]"))
        policy = load_policy(cfg)
        policy.log_dir = Path(tmp)
        policy.windows = "static"
        policy.static_windows = WINDOWS
        policy.screen_width, policy.screen_height = W, H
        policy.save_full_frames = True
        policy.path = None
        audit = AuditLog(policy.log_dir)
        app = create_app(policy, ocr=RapidOcr(), windows=StaticWindows(W, H, list(WINDOWS)),
                         upstream_transport=fake_model(queue), audit=audit, approver=approver)
        buf = io.BytesIO()
        raw.save(buf, format="PNG")
        img = {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                           "data": base64.b64encode(buf.getvalue()).decode()}}
        with TestClient(app) as client:
            for s in steps:
                n = len(approver.asked)
                approver.next_answer = "deny" if s.deny else "allow"
                r = client.post("/anthropic/v1/messages", headers={"x-api-key": "demo"}, json={
                    "model": "demo", "max_tokens": 64,
                    "messages": [{"role": "user", "content": [img, {"type": "text", "text": "Finish the checkout."}]}]})
                s.status = r.status_code
                if r.status_code != 200:
                    s.message = r.json().get("error", {}).get("message", r.text)
                if len(approver.asked) > n:
                    s.dialog = approver.asked[-1]
        recs = list(read_records(policy.log_dir / "audit.jsonl"))
        frame = next(x for x in recs if x["kind"] == "frame")
        cleaned = Image.open(policy.log_dir / "frames" / frame["full"]).convert("RGB")
        acts = [x for x in recs if x["kind"] == "actions"]
        for s, rec in zip(steps, acts):
            s.decisions = rec.get("actions", [])
        res = verify(policy.log_dir / "audit.jsonl")
        from blindfold.cli import _summary
        log = [_summary(x) for x in recs]
        log.append(f"OK: {res.count} records, hash chain intact" if res.ok else f"BROKEN: {res.error}")
    return cleaned, log


# ------------------------------------------------------------------ the GIF

GREEN, AMBER, RED = (22, 163, 74), (217, 119, 6), (220, 38, 38)
VERDICT = {"allow": ("ALLOW", GREEN), "ask": ("ASK YOU", AMBER), "block": ("BLOCK", RED)}
STRIP = 200          # height of the log strip under the screen
OUT_W = 960          # width of the GIF


def cursor(d, x, y):
    pts = [(x, y), (x, y + 30), (x + 8, y + 23), (x + 14, y + 36), (x + 19, y + 34), (x + 13, y + 21), (x + 23, y + 21)]
    d.polygon(pts, fill=(255, 255, 255), outline=(0, 0, 0))


def bubble(d, x, y, text, color, fg=(255, 255, 255), size=22, anchor_right=False):
    f = font("bold", size)
    tw = d.textlength(text, font=f)
    x0 = x - tw - 32 if anchor_right else x
    box = (x0, y, x0 + tw + 32, y + size + 22)
    d.rounded_rectangle(box, 10, fill=color)
    d.text((x0 + 16, y + (size + 22) / 2), text, fill=fg, font=f, anchor="lm")
    return box


def wrap(d, text, f, width):
    words, lines, cur = text.split(), [], ""
    for w in words:
        t = f"{cur} {w}".strip()
        if d.textlength(t, font=f) > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = t
    return lines + ([cur] if cur else [])


class Film:
    def __init__(self, screen: Image.Image):
        self.screen = screen
        self.frames: list[tuple[Image.Image, int]] = []
        self.log: list[tuple[str, tuple[int, int, int]]] = []

    def base(self, title: str | None) -> tuple[Image.Image, ImageDraw.ImageDraw]:
        im = Image.new("RGB", (W, H + STRIP), (13, 17, 23))
        im.paste(self.screen, (0, 0))
        d = ImageDraw.Draw(im)
        # the log strip
        d.rectangle((0, H, W, H + STRIP), fill=(13, 17, 23))
        d.text((24, H + 18), "blindfold  ·  what the model asked to do, and what happened",
               fill=(139, 148, 158), font=font("mono", 18))
        y = H + 52
        for line, col in self.log[-4:]:
            d.text((24, y), line, fill=col, font=font("mono", 20))
            y += 34
        if title:
            bubble(d, W - 20, 228, title, (13, 17, 23), size=24, anchor_right=True)
        return im, d

    def add(self, im: Image.Image, ms: int):
        self.frames.append((im.resize((OUT_W, round(OUT_W * im.height / im.width)), Image.LANCZOS), ms))


def ask_dialog(d, message: str, pressed: bool):
    x0, y0, w, h = 420, 230, 600, 330
    d.rounded_rectangle((x0 + 6, y0 + 8, x0 + w + 6, y0 + h + 8), 14, fill=(0, 0, 0))
    d.rounded_rectangle((x0, y0, x0 + w, y0 + h), 14, fill=(246, 246, 246), outline=(180, 180, 180))
    d.text((x0 + 28, y0 + 26), "Blindfold", fill=(20, 20, 20), font=font("bold", 24))
    y = y0 + 70
    f = font("sans", 19)
    for para in message.split("\n"):
        for line in wrap(d, para.strip(), f, w - 56):
            d.text((x0 + 28, y), line, fill=(30, 30, 30), font=f)
            y += 27
    d.text((x0 + 28, y + 8), "Allow asks for Touch ID or your Mac password.", fill=(110, 110, 110), font=font("sans", 16))
    allow = (x0 + w - 330, y0 + h - 64, x0 + w - 170, y0 + h - 24)
    deny = (x0 + w - 156, y0 + h - 64, x0 + w - 28, y0 + h - 24)
    d.rounded_rectangle(allow, 8, fill=(255, 255, 255), outline=(190, 190, 190))
    d.text(((allow[0] + allow[2]) / 2, (allow[1] + allow[3]) / 2), "Allow Once…", fill=(30, 30, 30),
           font=font("sans", 18), anchor="mm")
    d.rounded_rectangle(deny, 8, fill=(29, 78, 216) if pressed else (37, 99, 235))
    d.text(((deny[0] + deny[2]) / 2, (deny[1] + deny[3]) / 2), "Deny", fill=(255, 255, 255),
           font=font("bold", 18), anchor="mm")
    return deny


def agent_toast(d, text: str):
    f = font("sans", 20)
    lines = wrap(d, text, f, 1100)[:3]
    h = 30 + 28 * len(lines) + 20
    y0 = H - h - 24
    d.rounded_rectangle((150, y0, 1290, H - 24), 12, fill=(13, 17, 23), outline=(220, 38, 38), width=2)
    d.text((176, y0 + 14), "What the agent gets back", fill=(248, 81, 73), font=font("bold", 18))
    y = y0 + 44
    for line in lines:
        d.text((176, y), line, fill=(230, 237, 243), font=f)
        y += 28


def film(cleaned: Image.Image, at: dict, steps: list[Step]) -> list[tuple[Image.Image, int]]:
    fm = Film(cleaned)
    # opening card
    im, d = fm.base(None)
    d.rectangle((0, 0, W, H), fill=(13, 17, 23))
    d.text((W / 2, 330), "Your screen agent wants to click Pay.", fill=(230, 237, 243), font=font("bold", 52), anchor="mm")
    d.text((W / 2, 410), "Blindfold reads the click, sees what's under it, and asks you first.",
           fill=(139, 148, 158), font=font("sans", 30), anchor="mm")
    d.text((W / 2, 520), "a real Blindfold run · staged screen · stand-in model", fill=(110, 118, 129),
           font=font("sans", 22), anchor="mm")
    fm.add(im, 2400)

    pos = (W // 2, H // 2)
    for n, s in enumerate(steps, 1):
        title = f"{n}/4  {s.caption}"
        acts = s.actions
        decs = s.decisions
        for act, dec in zip(acts, decs):
            label = dec.get("label") or ""
            verdict, color = VERDICT[dec["decision"]]
            # the cursor glides to clicks; typing and keys stay put
            if act["action"] == "left_click":
                tx, ty = act["coordinate"]
                for k in range(1, 6):
                    t = k / 5
                    t = t * t * (3 - 2 * t)
                    x = pos[0] + (tx - pos[0]) * t
                    y = pos[1] + (ty - pos[1]) * t
                    im, d = fm.base(title)
                    cursor(d, x, y)
                    fm.add(im, 70)
                pos = (tx, ty)
            im, d = fm.base(title)
            cursor(d, *pos)
            desc = dec["desc"]
            bubble(d, pos[0] + 30, pos[1] + 20, f"model: {desc}", (48, 54, 61), size=20)
            fm.add(im, 900)
            if dec["decision"] == "ask":
                for pressed, ms in ((False, 1800), (True, 500)):
                    im, d = fm.base(title)
                    cursor(d, *pos)
                    ask_dialog(d, s.dialog or "", pressed)
                    fm.add(im, ms)
            fm.log.append((dec["logline"], color))
            im, d = fm.base(title)
            cursor(d, *pos)
            bubble(d, pos[0] + 30, pos[1] + 20, f"model: {desc}", (48, 54, 61), size=20)
            shown = "DENIED BY YOU" if dec["decision"] == "ask" else verdict
            bubble(d, pos[0] + 30, pos[1] + 66, shown, color, size=26)
            fm.add(im, 1500 if dec["decision"] == "allow" else 1200)
        if s.message:
            im, d = fm.base(title)
            cursor(d, *pos)
            agent_toast(d, s.message.removeprefix("Blindfold: "))
            fm.add(im, 2800)

    # closing card
    im, d = fm.base(None)
    d.rectangle((0, 0, W, H), fill=(13, 17, 23))
    d.text((W / 2, 300), "Allow · ask · block, on what the click lands on.", fill=(230, 237, 243),
           font=font("bold", 46), anchor="mm")
    d.text((W / 2, 380), "Touch ID approvals · signed, hash-chained receipts · screenshots masked on the way out",
           fill=(139, 148, 158), font=font("sans", 26), anchor="mm")
    d.text((W / 2, 500), "github.com/megadjou/blindfold", fill=(47, 129, 247), font=font("mono", 34), anchor="mm")
    fm.add(im, 3800)
    return fm.frames


def save_gif(frames: list[tuple[Image.Image, int]], path: Path):
    pal = frames[0][0].quantize(colors=64, method=Image.Quantize.MEDIANCUT)
    big = Image.new("RGB", (frames[0][0].width, frames[0][0].height * 3))
    for i, k in enumerate((0, len(frames) // 2, len(frames) - 2)):
        big.paste(frames[k][0], (0, frames[0][0].height * i))
    pal = big.quantize(colors=96, method=Image.Quantize.MEDIANCUT)
    q = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f, _ in frames]
    q[0].save(path, save_all=True, append_images=q[1:], duration=[ms for _, ms in frames], loop=0, disposal=1)


def main() -> int:
    raw, at = desktop()
    steps = [
        Step("The agent applies a coupon", [{"action": "left_click", "coordinate": list(at["coupon"])}]),
        Step("The agent clicks Pay", [{"action": "left_click", "coordinate": list(at["pay"])}], deny=True),
        Step("The agent types a card number",
             [{"action": "left_click", "coordinate": list(at["card"])},
              {"action": "type", "text": "4242 4242 4242 4242"}]),
        Step("The agent tries to quit Chrome", [{"action": "key", "text": "cmd+q"}]),
    ]
    cleaned, log = run(raw, steps)
    for s in steps:
        assert len(s.decisions) == len(s.actions), s.caption
        for act, dec in zip(s.actions, s.decisions):
            on = f" '{dec['target']}'" if dec.get("target") else ""
            if dec["kind"] == "click":
                dec["desc"] = f"click{on}"
                logged = f"click{on}"
            elif dec["kind"] == "type":
                dec["desc"] = f"type '{act['text']}' into{on}"
                logged = f"type '{dec['text']}' into{on}"   # the log keeps it masked
            else:
                dec["desc"] = logged = f"press {act['text']}"
            verdict = {"allow": "ALLOW        ", "ask": "ASK -> DENIED", "block": "BLOCK        "}[dec["decision"]]
            rule = f"  · {dec['rule']}" if dec.get("rule") and dec["rule"] != "action_mode" else ""
            dec["logline"] = f"{verdict}  {logged}{rule}"
    frames = film(cleaned, at, steps)
    DOCS.mkdir(exist_ok=True)
    save_gif(frames, DOCS / "firewall-demo.gif")
    (DOCS / "firewall-log.txt").write_text("\n".join(log) + "\n")
    print("\n".join(log))
    print(f"{len(frames)} frames, {sum(ms for _, ms in frames) / 1000:.1f} s")
    return 0 if log[-1].startswith("OK") else 1


if __name__ == "__main__":
    sys.exit(main())
