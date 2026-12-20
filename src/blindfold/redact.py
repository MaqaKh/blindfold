"""Black out blocked windows, fixed regions and detected secrets in a frame."""

from __future__ import annotations

from dataclasses import dataclass, field

from PIL import Image, ImageDraw, ImageFont

from . import detectors
from .config import Policy, clean_app_name
from .injection import InjectionHit, find_injection
from .ocr import OcrEngine, OcrLine
from .windows import Screen

BOX_COLOR = (0, 0, 0)
LABEL_COLOR = (255, 255, 255)
OWN_LABEL = "Blindfold"  # mask label for Blindfold's own dialog and Touch ID sheet


@dataclass(frozen=True)
class Mask:
    kind: str  # "app", "region", or a detector kind ("card", "email", ...)
    label: str  # app or region name, or detector kind
    box: tuple[int, int, int, int]  # x0, y0, x1, y1 in image pixels


@dataclass
class Result:
    image: Image.Image
    masks: list[Mask]
    lines: list[OcrLine]  # OCR of the frame (blocked windows already blacked out)
    injection: list[InjectionHit] = field(default_factory=list)


def _scale(screen: Screen, image: Image.Image) -> tuple[float, float]:
    """Points to pixels. Covers Retina (2x) and agents that downscale frames."""
    return image.width / screen.width, image.height / screen.height


def _px(box_pts: tuple[float, float, float, float], sx: float, sy: float, image: Image.Image):
    x, y, w, h = box_pts
    x0 = max(0, int(x * sx))
    y0 = max(0, int(y * sy))
    x1 = min(image.width, int(round((x + w) * sx)))
    y1 = min(image.height, int(round((y + h) * sy)))
    return x0, y0, x1, y1


def window_masks(policy: Policy, screen: Screen | None, image: Image.Image) -> list[Mask]:
    """Visible parts of blocked apps' windows.

    Windows are painted back to front onto a label map, so a blocked window
    that sits behind an allowed one is only masked where it shows.
    """
    if screen is None:
        return []
    sx, sy = _scale(screen, image)
    masks = []
    # Blindfold's own dialog and Touch ID sheet float above everything: mask
    # them whole, whatever the policy blocks.
    for w in screen.own:
        x0, y0, x1, y1 = _px((w.x, w.y, w.width, w.height), sx, sy, image)
        if x1 > x0 and y1 > y0:
            masks.append(Mask("app", OWN_LABEL, (x0, y0, x1, y1)))
    if not policy.blocked_apps:
        return masks
    rects = [_px((w.x, w.y, w.width, w.height), sx, sy, image) for w in screen.windows]
    for i, w in enumerate(screen.windows):
        if not policy.is_blocked_app(w.app):
            continue
        x0, y0, x1, y1 = rects[i]
        if x1 <= x0 or y1 <= y0:
            continue
        visible = Image.new("L", image.size, 0)
        draw = ImageDraw.Draw(visible)
        draw.rectangle((x0, y0, x1 - 1, y1 - 1), fill=255)
        for j in range(i):  # windows in front of this one
            if policy.is_blocked_app(screen.windows[j].app):
                continue  # it gets its own mask anyway
            a0, b0, a1, b1 = rects[j]
            if a1 > a0 and b1 > b0:
                draw.rectangle((a0, b0, a1 - 1, b1 - 1), fill=0)
        for box in _visible_boxes(visible):
            masks.append(Mask("app", clean_app_name(w.app), box))
    return masks


def _visible_boxes(visible: Image.Image) -> list[tuple[int, int, int, int]]:
    """Split a visibility mask into horizontal bands of exact boxes.

    A plain bounding box would over-mask an L-shaped visible area (and cover
    the allowed window sitting in its corner), so we cut the mask at every
    row where its left/right extent changes.
    """
    bbox = visible.getbbox()
    if not bbox:
        return []
    x0, y0, x1, y1 = bbox
    boxes: list[tuple[int, int, int, int]] = []
    band_start, band_spans = y0, None
    for y in range(y0, y1 + 1):
        spans = _row_spans(visible, y, x0, x1) if y < y1 else None
        if spans != band_spans:
            if band_spans:
                boxes += [(a, band_start, b, y) for a, b in band_spans]
            band_start, band_spans = y, spans
    return boxes


def _row_spans(img: Image.Image, y: int, x0: int, x1: int) -> tuple[tuple[int, int], ...]:
    row = img.crop((x0, y, x1, y + 1)).tobytes()
    spans, start = [], None
    for i, v in enumerate(row):
        if v and start is None:
            start = i
        elif not v and start is not None:
            spans.append((x0 + start, x0 + i))
            start = None
    if start is not None:
        spans.append((x0 + start, x0 + len(row)))
    return tuple(spans)


def region_masks(policy: Policy, screen: Screen | None, image: Image.Image) -> list[Mask]:
    if not policy.regions:
        return []
    if screen is not None:
        sx, sy = _scale(screen, image)
        sw, sh = screen.width, screen.height
    else:  # no screen geometry: treat the frame itself as the screen
        sx = sy = 1.0
        sw, sh = image.width, image.height
    out = []
    for r in policy.regions:
        x = r.x if r.x >= 0 else sw + r.x
        y = r.y if r.y >= 0 else sh + r.y
        box = _px((x, y, r.width, r.height), sx, sy, image)
        if box[2] > box[0] and box[3] > box[1]:
            out.append(Mask("region", r.name, box))
    return out


def _span_box(line: OcrLine, start: int, end: int, pad: int = 3) -> tuple[int, int, int, int]:
    """Approximate a character span's box within a line, with padding.

    OCR gives one box per line; we split it by character position, then pad
    generously so proportional-font drift can't leave a digit showing.
    """
    x0, y0, x1, y1 = line.box
    widths = [_char_width(c) for c in line.text] or [1.0]
    unit = (x1 - x0) / sum(widths)
    left = sum(widths[:start]) * unit
    right = sum(widths[:end]) * unit
    slack = unit * 0.9  # about one narrow character either side
    sx0 = int(x0 + left - slack) - pad
    sx1 = int(x0 + right + slack) + pad
    return max(x0 - pad, sx0), y0 - pad, min(x1 + pad, sx1), y1 + pad


_NARROW = set("il.,:;'|!`ftrjI()[] ")
_WIDE = set("mwMW@%")


def _char_width(c: str) -> float:
    """Rough relative advance widths of a typical UI sans-serif font."""
    if c in _NARROW:
        return 0.35
    if c in _WIDE:
        return 0.9
    if c.isupper() or c.isdigit():
        return 0.65
    return 0.55


def text_masks(policy: Policy, lines: list[OcrLine]) -> list[Mask]:
    out = []
    # Sort top to bottom so `context` is the line above.
    ordered = sorted(lines, key=lambda l: (l.box[1], l.box[0]))
    # Company names: the ones you listed, plus (with the `company` detector)
    # the ones this frame's own email addresses and links give away.
    terms = list(policy.company_names)
    if "company" in policy.detectors:
        terms += detectors.frame_terms(l.text for l in ordered)
    prev = ""
    for line in ordered:
        hits = detectors.scan(line.text, policy.detectors, context=prev)
        if terms:
            hits += [h for h in detectors.find_terms(line.text, terms)
                     if not any(h.start < o.end and o.start < h.end for o in hits)]
        for hit in hits:
            out.append(Mask(hit.kind, hit.kind, _span_box(line, hit.start, hit.end)))
        prev = line.text
    return out


def _inside_any(box, masks: list[Mask]) -> bool:
    x0, y0, x1, y1 = box
    return any(m.box[0] <= x0 and m.box[1] <= y0 and m.box[2] >= x1 and m.box[3] >= y1 for m in masks)


def paint(image: Image.Image, masks: list[Mask], label: bool = True) -> Image.Image:
    out = image.convert("RGB")
    draw = ImageDraw.Draw(out)
    try:
        font = ImageFont.load_default(size=max(10, min(18, out.height // 50)))
    except TypeError:  # Pillow < 10.1
        font = ImageFont.load_default()
    for m in masks:
        x0, y0, x1, y1 = m.box
        x0, y0 = max(0, x0), max(0, y0)
        x1, y1 = min(out.width, x1), min(out.height, y1)
        if x1 <= x0 or y1 <= y0:
            continue
        draw.rectangle((x0, y0, x1 - 1, y1 - 1), fill=BOX_COLOR)
        if label and (x1 - x0) > 30 and (y1 - y0) > 12:
            draw.text((x0 + 4, y0 + 2), m.label, fill=LABEL_COLOR, font=font)
    return out


class Redactor:
    def __init__(self, policy: Policy, ocr: OcrEngine):
        self.policy = policy
        self.ocr = ocr

    def redact(self, image: Image.Image, screen: Screen | None) -> Result:
        masks = window_masks(self.policy, screen, image)
        masks += region_masks(self.policy, screen, image)
        # OCR the frame with blocked windows already blacked out: less work,
        # and nothing inside a blocked app is ever handed to a detector.
        pre = paint(image, masks, label=False) if masks else image.convert("RGB")
        look = self.policy.on_injection != "off"
        lines = self.ocr.read(pre) if (self.policy.detectors or self.policy.company_names or self.policy.risky_words or look) else []
        injection = find_injection(lines) if look else []
        if self.policy.on_injection == "redact":
            masks += [Mask("injection", "injection", box) for hit in injection for box in hit.boxes]
        if self.policy.detectors or self.policy.company_names:
            for m in text_masks(self.policy, lines):
                if not _inside_any(m.box, masks):
                    masks.append(m)
        return Result(paint(image, masks, label=self.policy.label_boxes), masks, lines, injection)
