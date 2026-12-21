"""Action rules: allow, ask or block what the model wants to do.

A rule matches an action the model sent back (a click, typed text or a key
press) and gives it a decision. Rules are checked in order and the first one
that matches decides. Your own rules in blindfold.yaml come first, then the
rules of each preset in the order you listed them. An action no rule matches
falls back to `action_mode`: allowed if it isn't risky, otherwise flagged,
asked about or blocked.

Every condition under `when` must hold for a rule to match; a list inside a
condition matches if any of its items does. A rule with no `when` matches
every action. See docs/policy.md for the full format.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from . import detectors
from .actions import Action, FrameContext, judge
from .config import ActionRule, Policy, app_key
from .windows import Screen

# How far around a click Blindfold looks for its label, in screen points.
TARGET_RADIUS_PT = 48
# A typed text is matched against the last click's target for this long.
TARGET_TTL_S = 120.0

_MODE_DECISION = {"flag": "allow", "ask": "ask", "block": "block"}
STRICTNESS = {"allow": 0, "ask": 1, "block": 2}


@dataclass
class Target:
    """What an action lands on: the app, and the text at and around it."""

    app: str | None = None
    texts: list[str] = field(default_factory=list)
    in_mask: str | None = None  # label of a blocked-app mask under a click


@dataclass
class Decision:
    action: Action
    decision: str  # allow | ask | block
    rule: str | None  # name of the rule that decided, "action_mode", or None
    source: str | None  # "blindfold.yaml", "preset:finance", "action_mode"
    reasons: list[str]  # the built-in risk checks (risky words, blocked apps, secrets)
    target: Target
    waived: str | None = None  # an ask not asked: "always", or a timed grant (15m, 1h, session)

    @property
    def risky(self) -> bool:
        return bool(self.reasons)


class TargetMemory:
    """Remembers what the last released click landed on, so a following
    `type` can be matched against the field it is typing into."""

    def __init__(self, ttl: float = TARGET_TTL_S, clock=time.monotonic):
        self.ttl = ttl
        self.clock = clock
        self._last: Target | None = None
        self._at = 0.0

    def get(self) -> Target | None:
        if self._last is not None and self.clock() - self._at <= self.ttl:
            return self._last
        return None

    def commit(self, decisions: Iterable[Decision]) -> None:
        """Call once a reply has been released to the agent."""
        for d in decisions:
            if d.action.kind == "click":
                self._last = d.target
                self._at = self.clock()


# ------------------------------------------------------------------ targets


def _scale(frame: FrameContext | None, screen: Screen | None) -> tuple[float, float]:
    if frame is None or screen is None or not screen.width or not screen.height:
        return 1.0, 1.0
    return frame.width / screen.width, frame.height / screen.height


def _dist(box, x: float, y: float) -> float:
    dx = max(box[0] - x, 0, x - box[2])
    dy = max(box[1] - y, 0, y - box[3])
    return (dx * dx + dy * dy) ** 0.5


def click_target(a: Action, frame: FrameContext | None, screen: Screen | None) -> Target:
    t = Target()
    sx, sy = _scale(frame, screen)
    if a.x is None or a.y is None:
        t.app = screen.windows[0].app if screen and screen.windows else None
        return t
    if screen is not None and screen.windows:
        px, py = a.x / sx, a.y / sy
        for w in screen.windows:  # front-most first
            if w.x <= px <= w.x + w.width and w.y <= py <= w.y + w.height:
                t.app = w.app
                break
    if frame is not None:
        for m in frame.masks:
            if m.kind == "app" and m.box[0] <= a.x <= m.box[2] and m.box[1] <= a.y <= m.box[3]:
                t.in_mask = m.label
                t.app = t.app or m.label
                break
        radius = TARGET_RADIUS_PT * sx
        near = sorted(
            ((_dist(l.box, a.x, a.y), l.text.strip()) for l in frame.lines),
            key=lambda p: p[0],
        )
        t.texts = [text for d, text in near if d <= radius and text][:3]
    return t


def typing_target(memory: Target | None, screen: Screen | None, same_reply: bool = False) -> Target:
    """Typing and key presses go into the field the last click landed on (if
    that click was recent). A click earlier in the same reply also decides the
    app, since it brings that app to the front before the typing happens; the
    window list still shows the app that was in front for the screenshot."""
    front = screen.windows[0].app if screen and screen.windows else None
    if memory is not None:
        app = (memory.app or front) if same_reply else (front or memory.app)
        return Target(app=app, texts=list(memory.texts), in_mask=memory.in_mask)
    return Target(app=front)


# ----------------------------------------------------------------- matching

_KEY_ALIASES = {
    "command": "cmd", "super": "cmd", "meta": "cmd", "win": "cmd", "⌘": "cmd",
    "control": "ctrl", "ctl": "ctrl", "option": "alt", "opt": "alt",
    "return": "enter", "esc": "escape", "del": "delete",
}
_MODIFIERS = ["cmd", "ctrl", "alt", "shift", "fn"]


def normalize_keys(combo: str) -> str:
    """'Command+Shift+Q', 'super+shift+q' and 'SHIFT+CMD+q' all become 'cmd+shift+q'."""
    parts = [p.strip().lower() for p in re.split(r"[+\-\s]+", str(combo)) if p.strip()]
    parts = [_KEY_ALIASES.get(p, p) for p in parts]
    mods = [m for m in _MODIFIERS if m in parts]
    rest = [p for p in parts if p not in _MODIFIERS]
    return "+".join(mods + rest)


def _words_re(words: Iterable[str]) -> re.Pattern | None:
    words = [w for w in words if w]
    if not words:
        return None
    return re.compile(r"(?<!\w)(" + "|".join(re.escape(w) for w in words) + r")(?!\w)", re.I)


def mismatch(rule: ActionRule, a: Action, target: Target, policy: Policy) -> str | None:
    """Why a rule doesn't match, as its first condition that fails. None: it matches."""
    if rule.kinds and a.kind not in rule.kinds:
        return f"it's a {a.kind}, not {' or '.join(rule.kinds)}"
    if rule.apps:
        if target.app is None:
            return "the app it lands in isn't known"
        if app_key(target.app) not in {app_key(x) for x in rule.apps}:
            return f"{target.app} isn't one of its apps"
    if rule.blocked_app is not None:
        inside = bool(target.in_mask) or (target.app is not None and policy.is_blocked_app(target.app))
        if inside != rule.blocked_app:
            return "it lands in a blocked app" if inside else "it doesn't land in a blocked app"
    if rule.target_text:
        rx = _words_re(rule.target_text)
        if rx is None or not any(rx.search(t) for t in target.texts):
            near = ", ".join(repr(t[:40]) for t in target.texts)
            return f"none of its words are in {near}" if near else "no text is known at the target"
    if rule.detects:
        if a.kind != "type" or not a.text:
            return "no text is typed"
        if not detectors.scan(a.text, rule.detects):
            return f"the typed text holds no {' or '.join(rule.detects)}"
    if rule.keys:
        if a.kind != "key" or not a.text:
            return "no key is pressed"
        if normalize_keys(a.text) not in {normalize_keys(k) for k in rule.keys}:
            return f"{normalize_keys(a.text)} isn't one of its keys"
    return None


def rule_matches(rule: ActionRule, a: Action, target: Target, policy: Policy) -> bool:
    return mismatch(rule, a, target, policy) is None


def decide(
    actions: list[Action],
    frame: FrameContext | None,
    screen: Screen | None,
    policy: Policy,
    memory: TargetMemory | None = None,
    granted: Callable[[str | None], str | None] | None = None,
    injected: bool = False,
) -> list[Decision]:
    """One decision per action, in order. `granted` says whether a timed grant
    covers an app; like `always_allow`, it can only turn an ask into an allow.
    `injected`: the model can see text that reads like orders to it, so nothing
    is allowed without asking, whatever was allowed before."""
    verdicts = judge(actions, frame, policy.risky_words, policy.detectors)
    last = memory.get() if memory else None
    out: list[Decision] = []
    clicked = False  # a click earlier in this reply
    for v in verdicts:
        a = v.action
        if a.kind == "click":
            target = click_target(a, frame, screen)
            last = target  # a later `type` in the same reply goes into this field
            clicked = True
        else:
            target = typing_target(last, screen, same_reply=clicked)
        rule = next((r for r in policy.action_rules if rule_matches(r, a, target, policy)), None)
        if rule is not None:
            out.append(Decision(a, rule.decision, rule.name, rule.source, v.reasons, target))
        elif v.risky:
            out.append(Decision(a, _MODE_DECISION.get(policy.action_mode, "allow"), "action_mode",
                                "action_mode", v.reasons, target))
        else:
            out.append(Decision(a, "allow", None, None, v.reasons, target))
    for d in out:
        if injected:
            if d.decision == "allow":
                d.decision, d.rule, d.source = "ask", "on_injection", "on_injection"
        elif d.decision == "ask":
            d.waived = _waived(d, policy, granted)
            if d.waived:
                d.decision = "allow"
    return out


def _waived(d: Decision, policy: Policy, granted) -> str | None:
    app = d.target.app
    if app and any(w.rule == d.rule and app_key(w.app) == app_key(app) for w in policy.always_allow):
        return "always"
    return granted(app) if granted else None


def strictest(decisions: Iterable[Decision]) -> str:
    return max((d.decision for d in decisions), key=STRICTNESS.__getitem__, default="allow")


def may_hold(policy: Policy) -> bool:
    """Whether replies need to be read in full before the agent gets them."""
    return policy.action_mode in ("ask", "block") or any(
        r.decision in ("ask", "block") for r in policy.action_rules
    )


def describe(d: Decision, clip) -> str:
    """One line for a prompt or a receipt. `clip` masks typed secrets."""
    a = d.action
    if a.kind == "click":
        s = "click" + (f" at ({a.x:.0f}, {a.y:.0f})" if a.x is not None else "")
        if d.target.texts:
            s += f" on {d.target.texts[0][:40]!r}"
    elif a.kind == "type":
        s = f"type {clip(a.text or '')[:60]!r}"
        if d.target.texts:
            s += f" into {d.target.texts[0][:40]!r}"
    else:
        s = f"press {a.text or '?'}"
    if d.target.app:
        s += f" in {d.target.app}"
    return s


def rule_dict(r: ActionRule) -> dict[str, Any]:
    when: dict[str, Any] = {}
    if r.kinds:
        when["kind"] = list(r.kinds)
    if r.apps:
        when["app"] = list(r.apps)
    if r.blocked_app is not None:
        when["blocked_app"] = r.blocked_app
    if r.target_text:
        when["target_text"] = list(r.target_text)
    if r.detects:
        when["detects"] = list(r.detects)
    if r.keys:
        when["keys"] = list(r.keys)
    return {"name": r.name, "decision": r.decision, "when": when, "source": r.source}
