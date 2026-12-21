"""Read the actions a model sends back and flag the risky ones.

v0.1 checks each returned click and keystroke against the frame the model
was shown:
  * a click inside a blocked app's window,
  * a click on on-screen text such as "Send", "Pay" or "Submit",
  * typing text that itself looks like a secret (card number, key, code).
These built-in checks mark an action risky. What then happens to it, and to
any action at all, is decided by the rules in rules.py.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from . import detectors
from .ocr import OcrLine
from .redact import Mask


@dataclass
class Action:
    kind: str  # "click", "type", "key", "other"
    x: float | None = None
    y: float | None = None
    text: str | None = None
    raw: str = ""


@dataclass
class FrameContext:
    """What the model saw in the last image of the request."""

    width: int
    height: int
    masks: list[Mask] = field(default_factory=list)
    lines: list[OcrLine] = field(default_factory=list)


_CLICK_WORDS = {"click", "left_click", "right_click", "double_click", "triple_click", "middle_click", "tap", "mouse_click"}
_TYPE_WORDS = {"type", "type_text", "input_text", "write", "keyboard_type"}
_KEY_WORDS = {"key", "keypress", "press", "hotkey", "key_press"}


def _classify(verb: str) -> str:
    v = verb.lower()
    if v in _CLICK_WORDS or v.endswith("click"):
        return "click"
    if v in _TYPE_WORDS:
        return "type"
    if v in _KEY_WORDS:
        return "key"
    return "other"


def _from_args(name: str | None, args: dict[str, Any], raw: str) -> Action:
    verb = str(args.get("action") or args.get("type") or name or "")
    kind = _classify(verb)
    if kind == "other" and name:
        kind = _classify(name)
    x = y = None
    coord = args.get("coordinate") or args.get("coordinates") or args.get("position")
    if isinstance(coord, (list, tuple)) and len(coord) >= 2:
        x, y = coord[0], coord[1]
    elif isinstance(coord, dict):
        x, y = coord.get("x"), coord.get("y")
    else:
        x, y = args.get("x"), args.get("y")
    text = args.get("text")
    if text is None and kind == "key":
        keys = args.get("keys") or args.get("key")
        text = "+".join(keys) if isinstance(keys, list) else keys
    try:
        x = float(x) if x is not None else None
        y = float(y) if y is not None else None
    except (TypeError, ValueError):
        x = y = None
    return Action(kind, x, y, None if text is None else str(text), raw)


def _parse_json_args(s: Any) -> dict[str, Any]:
    if isinstance(s, dict):
        return s
    try:
        v = json.loads(s or "{}")
        return v if isinstance(v, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


_TEXT_CLICK = re.compile(r"^\s*(?:left_|right_|double_)?(click|tap)\s*\(?\s*(-?\d+(?:\.\d+)?)\s*[, ]\s*(-?\d+(?:\.\d+)?)", re.I | re.M)
_TEXT_TYPE = re.compile(r"^\s*type\s*\(?\s*[\"'](.*?)[\"']\s*\)?\s*$", re.I | re.M)


def actions_from_text(text: str) -> list[Action]:
    """Agents that plan in plain text ("click 412 88", 'type "hello"')."""
    out = [Action("click", float(m.group(2)), float(m.group(3)), raw=m.group(0).strip()) for m in _TEXT_CLICK.finditer(text)]
    out += [Action("type", text=m.group(1), raw=m.group(0).strip()) for m in _TEXT_TYPE.finditer(text)]
    return out


def actions_from_response(body: Any) -> list[Action]:
    """Non-streamed JSON reply from any supported API."""
    out: list[Action] = []
    if not isinstance(body, dict):
        return out
    # OpenAI Chat Completions
    for ch in body.get("choices") or []:
        msg = ch.get("message") or {}
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            out.append(_from_args(fn.get("name"), _parse_json_args(fn.get("arguments")), json.dumps(tc)[:500]))
        if isinstance(msg.get("content"), str):
            out += actions_from_text(msg["content"])
    # OpenAI Responses
    for item in body.get("output") or []:
        t = item.get("type")
        if t == "computer_call":
            out.append(_from_args(None, item.get("action") or {}, json.dumps(item)[:500]))
        elif t == "function_call":
            out.append(_from_args(item.get("name"), _parse_json_args(item.get("arguments")), json.dumps(item)[:500]))
        elif t == "message":
            for c in item.get("content") or []:
                if isinstance(c.get("text"), str):
                    out += actions_from_text(c["text"])
    # Anthropic Messages
    if body.get("type") == "message" or "stop_reason" in body:
        for c in body.get("content") or []:
            if c.get("type") == "tool_use":
                out.append(_from_args(c.get("name"), c.get("input") or {}, json.dumps(c)[:500]))
            elif c.get("type") == "text":
                out += actions_from_text(c.get("text", ""))
    return [a for a in out if a.kind != "other"]


class StreamCollector:
    """Rebuilds the reply from SSE chunks of any supported API."""

    def __init__(self) -> None:
        self._buf = b""
        self.text = ""
        self.tool_calls: dict[Any, dict[str, Any]] = {}
        self.final: dict[str, Any] | None = None

    def feed(self, chunk: bytes) -> None:
        self._buf += chunk
        while b"\n" in self._buf:
            line, self._buf = self._buf.split(b"\n", 1)
            line = line.strip()
            if line.startswith(b"data:"):
                self._event(line[5:].strip())

    def _event(self, data: bytes) -> None:
        if not data or data == b"[DONE]":
            return
        try:
            ev = json.loads(data)
        except json.JSONDecodeError:
            return
        if not isinstance(ev, dict):
            return
        # OpenAI Chat Completions deltas
        for ch in ev.get("choices") or []:
            d = ch.get("delta") or {}
            if isinstance(d.get("content"), str):
                self.text += d["content"]
            for tc in d.get("tool_calls") or []:
                slot = self.tool_calls.setdefault(("oa", tc.get("index", 0)), {"name": None, "args": ""})
                fn = tc.get("function") or {}
                if fn.get("name"):
                    slot["name"] = fn["name"]
                slot["args"] += fn.get("arguments") or ""
        t = ev.get("type")
        # OpenAI Responses: the completed event carries the whole reply
        if t == "response.completed" and isinstance(ev.get("response"), dict):
            self.final = ev["response"]
        # Anthropic Messages
        if t == "content_block_start":
            cb = ev.get("content_block") or {}
            if cb.get("type") == "tool_use":
                self.tool_calls[("an", ev.get("index"))] = {"name": cb.get("name"), "args": ""}
        elif t == "content_block_delta":
            d = ev.get("delta") or {}
            if d.get("type") == "text_delta":
                self.text += d.get("text", "")
            elif d.get("type") == "input_json_delta":
                slot = self.tool_calls.setdefault(("an", ev.get("index")), {"name": None, "args": ""})
                slot["args"] += d.get("partial_json", "")

    def actions(self) -> list[Action]:
        if self.final is not None:
            return actions_from_response(self.final)
        out = [
            _from_args(tc["name"], _parse_json_args(tc["args"]), f"{tc['name']}({tc['args'][:400]})")
            for tc in self.tool_calls.values()
        ]
        out += actions_from_text(self.text)
        return [a for a in out if a.kind != "other"]


@dataclass
class Verdict:
    action: Action
    reasons: list[str]

    @property
    def risky(self) -> bool:
        return bool(self.reasons)


def _contains(box, x: float, y: float, slack: float = 0) -> bool:
    return box[0] - slack <= x <= box[2] + slack and box[1] - slack <= y <= box[3] + slack


def judge(actions: Iterable[Action], frame: FrameContext | None, risky_words: list[str],
          enabled_detectors: list[str]) -> list[Verdict]:
    words = [w.lower() for w in risky_words]
    word_re = re.compile(r"\b(" + "|".join(map(re.escape, words)) + r")\b", re.I) if words else None
    out = []
    for a in actions:
        reasons: list[str] = []
        if a.kind == "click" and frame is not None and a.x is not None and a.y is not None:
            for m in frame.masks:
                if m.kind == "app" and _contains(m.box, a.x, a.y):
                    reasons.append(f"click inside blocked app {m.label}")
                    break
            if word_re:
                for line in frame.lines:
                    if _contains(line.box, a.x, a.y, slack=6) and word_re.search(line.text):
                        reasons.append(f"click on {line.text.strip()[:40]!r}")
                        break
        if a.kind == "type" and a.text:
            # Typing a link is how an agent gets around, so `url` only masks frames.
            kinds = {h.kind for h in detectors.scan(a.text, [d for d in enabled_detectors if d != "url"])}
            if kinds:
                reasons.append("typing a " + "/".join(sorted(kinds)))
        out.append(Verdict(a, reasons))
    return out
