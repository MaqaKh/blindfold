"""On-device OCR: Apple Vision on macOS, RapidOCR (ONNX) anywhere else."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Protocol

from PIL import Image


@dataclass(frozen=True)
class OcrLine:
    text: str
    box: tuple[int, int, int, int]  # x0, y0, x1, y1 in image pixels


class OcrEngine(Protocol):
    name: str

    def read(self, image: Image.Image) -> list[OcrLine]: ...


class NoOcr:
    name = "none"

    def read(self, image: Image.Image) -> list[OcrLine]:
        return []


class RapidOcr:
    name = "rapidocr"

    def __init__(self) -> None:
        from rapidocr_onnxruntime import RapidOCR  # type: ignore

        self._engine = RapidOCR()

    def read(self, image: Image.Image) -> list[OcrLine]:
        import numpy as np

        arr = np.asarray(image.convert("RGB"))[:, :, ::-1]  # RGB -> BGR
        result, _ = self._engine(arr)
        lines = []
        for points, text, _score in result or []:
            xs = [p[0] for p in points]
            ys = [p[1] for p in points]
            lines.append(OcrLine(str(text), (int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys)))))
        return lines


class VisionOcr:  # pragma: no cover - needs macOS
    """Apple Vision text recognition. Runs on the Neural Engine, no network."""

    name = "vision"

    def __init__(self) -> None:
        import Vision  # type: ignore  # noqa: F401
        import Quartz  # type: ignore  # noqa: F401

    def read(self, image: Image.Image) -> list[OcrLine]:
        import io

        import Quartz  # type: ignore
        import Vision  # type: ignore
        from Foundation import NSData  # type: ignore

        buf = io.BytesIO()
        image.convert("RGB").save(buf, format="PNG")
        data = NSData.dataWithBytes_length_(buf.getvalue(), len(buf.getvalue()))
        src = Quartz.CGImageSourceCreateWithData(data, None)
        cg = Quartz.CGImageSourceCreateImageAtIndex(src, 0, None)

        req = Vision.VNRecognizeTextRequest.alloc().init()
        req.setRecognitionLevel_(Vision.VNRequestTextRecognitionLevelAccurate)
        req.setUsesLanguageCorrection_(False)  # keys and card numbers aren't words
        handler = Vision.VNImageRequestHandler.alloc().initWithCGImage_options_(cg, None)
        ok, err = handler.performRequests_error_([req], None)
        if not ok:
            raise RuntimeError(f"Vision OCR failed: {err}")

        w, h = image.size
        lines = []
        for obs in req.results() or []:
            cand = obs.topCandidates_(1)
            if not cand:
                continue
            bb = obs.boundingBox()  # normalized, origin bottom-left
            x0 = bb.origin.x * w
            x1 = (bb.origin.x + bb.size.width) * w
            y1 = (1 - bb.origin.y) * h
            y0 = (1 - bb.origin.y - bb.size.height) * h
            lines.append(OcrLine(str(cand[0].string()), (int(x0), int(y0), int(x1), int(y1))))
        return lines


def ocr_engine(mode: str) -> OcrEngine:
    if mode == "none":
        return NoOcr()
    if mode in ("vision", "auto") and sys.platform == "darwin":
        try:
            return VisionOcr()
        except ImportError:
            if mode == "vision":
                raise
    if mode in ("rapidocr", "auto"):
        try:
            return RapidOcr()
        except ImportError:
            if mode == "rapidocr":
                raise
    raise RuntimeError(
        "no OCR engine available: on macOS install blindfold[mac], elsewhere blindfold[rapidocr]"
        " (or set `ocr: none` to mask app windows only)"
    )
