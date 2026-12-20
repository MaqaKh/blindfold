"""A synthetic Mac desktop for tests: known windows, known text, known pixels."""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

from blindfold.config import Policy
from blindfold.ocr import OcrLine
from blindfold.windows import Screen, StaticWindows, Window

FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/Library/Fonts/Arial.ttf",
]

SCREEN_W, SCREEN_H = 1440, 900  # points

# Front-most first, as Quartz returns them.
WINDOWS = (
    Window("Notes", 1000, 450, 360, 300),      # in front of part of 1Password
    Window("1Password", 900, 120, 460, 500),   # blocked
    Window("Google Chrome", 0, 0, 1000, 760),
)
COLORS = {"Notes": (250, 240, 170), "1Password": (40, 110, 220), "Google Chrome": (255, 255, 255)}

# Text drawn inside Chrome, in points: (x, y, text)
TEXT = [
    (40, 60, "Quarterly report checkout"),
    (40, 140, "Card number 4242 4242 4242 4242"),
    (40, 220, "Email jane.doe@example.com"),
    (40, 300, "OPENAI_API_KEY=sk-proj-Q7f3Kd92LmZx81PqRt5Vw0Ab"),
    (40, 380, "Your verification code is 482913"),
    (40, 460, "Total due 1250 USD on 2026-12-18"),
    (40, 540, "Pay now"),
]
SECRETS = ["4242", "jane.doe", "sk-proj", "482913"]


def font(size: int):
    for p in FONT_PATHS:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default(size=size)


@dataclass
class Desktop:
    image: Image.Image
    screen: Screen
    lines: list[OcrLine]  # ground-truth text boxes in pixels (for FakeOcr)
    scale: float


def make_desktop(scale: float = 2.0) -> Desktop:
    img = Image.new("RGB", (int(SCREEN_W * scale), int(SCREEN_H * scale)), (90, 90, 90))
    d = ImageDraw.Draw(img)
    for w in reversed(WINDOWS):  # paint back to front
        d.rectangle(
            (w.x * scale, w.y * scale, (w.x + w.width) * scale - 1, (w.y + w.height) * scale - 1),
            fill=COLORS[w.app],
        )
    f = font(int(26 * scale))
    lines = []
    for x, y, text in TEXT:
        px, py = x * scale, y * scale
        d.text((px, py), text, fill=(0, 0, 0), font=f)
        l, t, r, b = d.textbbox((px, py), text, font=f)
        lines.append(OcrLine(text, (int(l), int(t), int(r), int(b))))
    return Desktop(img, Screen(SCREEN_W, SCREEN_H, WINDOWS), lines, scale)


class FakeOcr:
    """Returns ground-truth lines scaled to the image it is given."""

    name = "fake"

    def __init__(self, desktop: Desktop):
        self.d = desktop

    def read(self, image: Image.Image) -> list[OcrLine]:
        k = image.width / self.d.image.width
        out = []
        for line in self.d.lines:
            box = tuple(int(v * k) for v in line.box)
            # Text hidden by a black box is not readable.
            crop = image.crop(box)
            if crop.getextrema() == ((0, 0), (0, 0), (0, 0)):
                continue
            out.append(OcrLine(line.text, box))
        return out


def png_b64(image: Image.Image, fmt: str = "PNG") -> str:
    buf = io.BytesIO()
    image.save(buf, format=fmt)
    return base64.b64encode(buf.getvalue()).decode()


def policy(tmp_path: Path, **kw) -> Policy:
    p = Policy(
        blocked_apps=["1Password"],
        log_dir=tmp_path / "log",
        windows="static",
        ocr="none",
        regions=[],
    )
    for k, v in kw.items():
        setattr(p, k, v)
    return p


@pytest.fixture
def desktop() -> Desktop:
    return make_desktop(2.0)


@pytest.fixture
def static_windows() -> StaticWindows:
    return StaticWindows(SCREEN_W, SCREEN_H, list(WINDOWS))


class MemoryKeys:
    """A KeyStore that lives in the test, not in the Keychain."""

    def __init__(self):
        self.keys, self.anchors = {}, {}

    def create(self):
        kid = f"k{len(self.keys) + 1}"
        self.keys[kid] = kid.encode() * 16
        return kid

    def get(self, kid):
        return self.keys.get(kid)

    def anchor(self, log):
        return self.anchors.get(str(log))

    def set_anchor(self, log, data):
        self.anchors[str(log)] = data


@pytest.fixture(autouse=True)
def no_real_keychain(monkeypatch):
    for module in ("cli", "proxy"):
        monkeypatch.setattr(f"blindfold.{module}.key_store", lambda setting: None)
