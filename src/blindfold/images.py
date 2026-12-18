"""Find every image in a model request body, whatever the API dialect.

Supported shapes:
  OpenAI Chat Completions  {"type": "image_url", "image_url": {"url": ...}} (or a bare string)
  OpenAI Responses         {"type": "input_image", "image_url": ...}
                           {"type": "computer_screenshot", "image_url": ...}
  Anthropic Messages       {"type": "image", "source": {"type": "base64"|"url", ...}}
                           (also nested inside tool_result content)
  Gemini generateContent   {"inlineData": {"mimeType": ..., "data": ...}}
  Ollama /api/chat         {"images": ["<base64>", ...]}

Each image is surfaced as an ImageRef with a setter, so the redactor can swap
in the cleaned frame without knowing the dialect. Images we can see but not
read (file ids, file URIs) come back as `opaque` refs so the proxy can refuse
them when `fail_closed` is on.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterator

_DATA_URL = re.compile(r"^data:(?P<mime>[\w/+.\-]+)?(?P<b64>;base64)?,(?P<data>.*)$", re.DOTALL)


@dataclass
class ImageRef:
    where: str  # JSON path, for logs
    kind: str  # "data" (bytes inline), "url" (http/https to fetch), "opaque"
    data: bytes | None
    url: str | None
    mime: str | None
    set_image: Callable[[bytes, str], None] | None  # (png_or_jpeg_bytes, mime) -> None


class ImageDecodeError(ValueError):
    pass


def _b64(s: str) -> bytes:
    try:
        return base64.b64decode(re.sub(r"\s+", "", s), validate=True)
    except (binascii.Error, ValueError) as e:
        raise ImageDecodeError(f"bad base64 image: {e}") from e


def _data_url(data: bytes, mime: str) -> str:
    return f"data:{mime};base64,{base64.b64encode(data).decode()}"


def _url_ref(where: str, url: str, assign: Callable[[str], None]) -> ImageRef:
    m = _DATA_URL.match(url)
    if m:
        if not m.group("b64"):
            raise ImageDecodeError(f"{where}: non-base64 data URL")
        return ImageRef(
            where, "data", _b64(m.group("data")), None, m.group("mime") or "image/png",
            lambda b, mime: assign(_data_url(b, mime)),
        )
    if url.startswith(("http://", "https://")):
        return ImageRef(where, "url", None, url, None, lambda b, mime: assign(_data_url(b, mime)))
    return ImageRef(where, "opaque", None, url, None, None)


def find_images(body: Any) -> Iterator[ImageRef]:
    yield from _walk(body, "$")


def _walk(node: Any, path: str) -> Iterator[ImageRef]:
    if isinstance(node, list):
        for i, item in enumerate(node):
            yield from _walk(item, f"{path}[{i}]")
        return
    if not isinstance(node, dict):
        return

    t = node.get("type")

    # OpenAI Chat Completions
    if t == "image_url" and "image_url" in node:
        iu = node["image_url"]
        if isinstance(iu, dict) and isinstance(iu.get("url"), str):
            yield _url_ref(f"{path}.image_url.url", iu["url"], lambda v, d=iu: d.__setitem__("url", v))
        elif isinstance(iu, str):
            yield _url_ref(f"{path}.image_url", iu, lambda v, d=node: d.__setitem__("image_url", v))
        return

    # OpenAI Responses
    if t in ("input_image", "computer_screenshot"):
        if isinstance(node.get("image_url"), str):
            yield _url_ref(f"{path}.image_url", node["image_url"], lambda v, d=node: d.__setitem__("image_url", v))
        else:  # file_id
            yield ImageRef(f"{path}", "opaque", None, node.get("file_id"), None, None)
        return

    # Anthropic Messages
    if t == "image" and isinstance(node.get("source"), dict):
        src = node["source"]
        st = src.get("type")
        if st == "base64":
            def set_b64(b: bytes, mime: str, s=src) -> None:
                s["data"] = base64.b64encode(b).decode()
                s["media_type"] = mime

            yield ImageRef(f"{path}.source", "data", _b64(src.get("data", "")), None,
                           src.get("media_type"), set_b64)
        elif st == "url":
            def set_url(b: bytes, mime: str, s=src) -> None:
                s.clear()
                s.update(type="base64", media_type=mime, data=base64.b64encode(b).decode())

            yield ImageRef(f"{path}.source", "url", None, src.get("url"), None, set_url)
        else:  # file
            yield ImageRef(f"{path}.source", "opaque", None, src.get("file_id"), None, None)
        return

    # Gemini
    for key in ("inlineData", "inline_data"):
        inl = node.get(key)
        if isinstance(inl, dict) and "data" in inl:
            mime = inl.get("mimeType") or inl.get("mime_type") or ""
            if mime.startswith("image/"):
                mkey = "mimeType" if "mimeType" in inl else "mime_type"

                def set_inline(b: bytes, m: str, d=inl, mk=mkey) -> None:
                    d["data"] = base64.b64encode(b).decode()
                    d[mk] = m

                yield ImageRef(f"{path}.{key}", "data", _b64(inl["data"]), None, mime, set_inline)
    for key in ("fileData", "file_data"):
        fd = node.get(key)
        if isinstance(fd, dict) and str(fd.get("mimeType", fd.get("mime_type", ""))).startswith("image/"):
            yield ImageRef(f"{path}.{key}", "opaque", None, fd.get("fileUri") or fd.get("file_uri"), None, None)

    # Ollama native
    if isinstance(node.get("images"), list) and all(isinstance(x, str) for x in node["images"]):
        imgs = node["images"]
        for i, s in enumerate(imgs):
            def set_ollama(b: bytes, m: str, lst=imgs, idx=i) -> None:
                lst[idx] = base64.b64encode(b).decode()

            yield ImageRef(f"{path}.images[{i}]", "data", _b64(s), None, None, set_ollama)

    for k, v in node.items():
        if k in ("images", "inlineData", "inline_data"):
            continue
        yield from _walk(v, f"{path}.{k}")
