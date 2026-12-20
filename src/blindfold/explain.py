"""`blindfold explain`: what would happen to an action, and why.

A dry run through the same code the proxy uses. It asks nobody, sends
nothing, runs nothing and writes nothing to the log.
"""

from __future__ import annotations

from pathlib import Path

from .actions import Action, FrameContext
from .config import Policy
from .ocr import OcrEngine, OcrLine, ocr_engine
from .redact import Redactor
from .rules import Target, decide, describe, mismatch
from .windows import Screen, Window, window_source


def parse_action(words: list[str]) -> Action:
    kind, rest = words[0].lower() if words else "", words[1:]
    if kind == "click" and len(rest) in (0, 2):
        try:
            x, y = (float(v) for v in rest) if rest else (None, None)
            return Action("click", x, y, None, " ".join(words))
        except ValueError:
            pass
    elif kind in ("type", "key") and rest:
        return Action(kind, None, None, " ".join(rest), " ".join(words))
    raise ValueError("say what to explain: click X Y, type TEXT, or key COMBO")


class _Known:
    """Stands in for the proxy's memory of the last click."""

    def __init__(self, target: Target):
        self.target = target

    def get(self) -> Target:
        return self.target


def explain(
    policy: Policy,
    action: Action,
    *,
    screenshot: Path | None = None,
    app: str | None = None,
    text: str | None = None,
    screen: Screen | None = None,
    ocr: OcrEngine | None = None,
) -> list[str]:
    """Lines to print. `app` and `text` stand in for what is really there."""
    from .proxy import _clip

    if app:  # pretend one window of this app fills the screen
        w, h = (screen.width, screen.height) if screen else (1e6, 1e6)
        screen = Screen(w, h, (Window(app, 0, 0, w, h),))
    elif screen is None:
        screen = window_source(policy).snapshot()

    frame, injected = None, False
    if screenshot is not None:
        from PIL import Image

        with Image.open(screenshot) as img:
            res = Redactor(policy, ocr or ocr_engine(policy.ocr)).redact(img, screen)
        frame = FrameContext(res.image.width, res.image.height, res.masks, res.lines)
        injected = bool(res.injection) and policy.on_injection == "ask"
    if text and action.kind == "click":
        x, y = action.x or 0, action.y or 0
        if frame is None:
            frame = FrameContext(int(screen.width) if screen else 10**6, int(screen.height) if screen else 10**6)
        frame.lines = [OcrLine(text, (int(x), int(y), int(x) + 1, int(y) + 1))]
    memory = _Known(Target(app=app, texts=[text])) if text and action.kind == "type" else None

    (d,) = decide([action], frame, screen, policy, memory, injected=injected)  # type: ignore[arg-type]
    out = [f"Action:   {describe(d, lambda t: _clip(t, policy))}"]
    if action.kind == "click" and not d.target.texts:
        out.append("          (no text known there: add --screenshot FILE or --text WORDS)")
    if d.reasons:
        out.append(f"Risky:    {'; '.join(d.reasons)}")
    if injected:
        out.append(f"Flagged:  the screenshot reads like orders to the agent: {_clip(res.injection[0].text, policy)[:80]!r}")
    out.append("Rules, first match wins:" if policy.action_rules else "Rules:    none")
    decided = False
    for i, r in enumerate(policy.action_rules, 1):
        why = mismatch(r, action, d.target, policy)
        if why is None:
            verdict = "would match too, but an earlier rule decides" if decided else "MATCHES"
            decided = True
        else:
            verdict = f"no: {why}"
        out.append(f"  {i:>2}. {r.decision:<5} {r.name} ({r.source}): {verdict}")
    if not decided:
        out.append(f"  No rule matches, so action_mode ({policy.action_mode}) decides for risky actions; others are allowed.")

    by = {None: "nothing objects", "action_mode": f"action_mode: {policy.action_mode}",
          "on_injection": "on_injection: ask"}.get(d.rule, f"rule {d.rule}")
    if d.waived:
        out.append(f"Decision: ALLOW without asking ({by} would ask; always_allow says not to)")
    else:
        flag = " and mark it in the log" if d.decision == "allow" and d.risky else ""
        out.append(f"Decision: {d.decision.upper()}{flag} ({by})")
    if d.decision == "ask" and not injected:
        out.append("          A timed approval in a running Blindfold would skip the question; this can't see those.")
    return out
