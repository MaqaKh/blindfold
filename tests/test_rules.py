import pytest

from blindfold.actions import Action, FrameContext, actions_from_text
from blindfold.config import ActionRule, Policy, parse_rule, policy_from_dict
from blindfold.ocr import OcrLine
from blindfold.redact import Mask
from blindfold.rules import TargetMemory, decide, may_hold, normalize_keys, strictest
from blindfold.windows import Screen, Window

# A 2x frame of a 1440x900 screen: Safari in front on the left, 1Password on the right.
SCREEN = Screen(1440, 900, (
    Window("Safari", 0, 0, 900, 900),
    Window("1Password", 900, 0, 540, 900),
))
FRAME = FrameContext(
    2880, 1800,
    masks=[Mask("app", "1Password", (1800, 0, 2880, 1800))],
    lines=[
        OcrLine("Password", (100, 400, 300, 440)),     # a label just above a field
        OcrLine("Pay $1,250.00", (100, 1000, 400, 1050)),
        OcrLine("Search", (1000, 100, 1200, 140)),
    ],
)


def pol(*rules, **kw):
    p = Policy(blocked_apps=["1Password"], action_rules=[parse_rule(r, "test", i) for i, r in enumerate(rules)])
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def one(policy, text, memory=None):
    return decide(actions_from_text(text), FRAME, SCREEN, policy, memory)


def test_no_rules_keeps_v01_behaviour():
    (d,) = one(pol(), "click 200 1020")
    assert d.decision == "allow" and d.risky and d.rule == "action_mode"
    (d,) = one(pol(action_mode="block"), "click 200 1020")
    assert d.decision == "block"
    (d,) = one(pol(action_mode="ask"), "click 200 1020")
    assert d.decision == "ask"
    (d,) = one(pol(action_mode="block"), "click 1100 120")  # ordinary click
    assert d.decision == "allow" and d.rule is None


def test_first_matching_rule_wins_and_allow_can_override_risky():
    p = pol(
        {"name": "ok-pay", "decision": "allow", "when": {"kind": "click", "target_text": ["pay"], "app": "safari"}},
        {"name": "ask-pay", "decision": "ask", "when": {"target_text": ["pay"]}},
        action_mode="block",
    )
    (d,) = one(p, "click 200 1020")
    assert (d.decision, d.rule, d.target.app) == ("allow", "ok-pay", "Safari")
    assert d.risky  # still recorded as risky in the log


def test_app_rule_uses_the_window_under_the_click():
    p = pol({"name": "no-1p", "decision": "block", "when": {"app": ["1Password"]}})
    assert one(p, "click 2000 300")[0].decision == "block"
    assert one(p, "click 400 300")[0].decision == "allow"


def test_blocked_app_condition():
    p = pol({"name": "no-blocked", "decision": "block", "when": {"blocked_app": True}})
    (d,) = one(p, "click 2000 300")
    assert d.decision == "block" and d.target.in_mask == "1Password"
    # typing goes to the front app (Safari), which is not blocked
    assert one(p, 'type "hello"')[0].decision == "allow"


def test_typing_into_a_password_field_follows_the_click_in_the_same_reply():
    p = pol({"name": "pw", "decision": "ask", "when": {"kind": "type", "target_text": ["password"]}})
    ds = one(p, 'click 200 470\ntype "hunter2"')  # click just under the "Password" label
    assert [d.decision for d in ds] == ["allow", "ask"]
    assert ds[1].target.texts[0] == "Password"
    assert strictest(ds) == "ask"


def test_typing_after_a_click_into_another_app_counts_as_that_app():
    # Safari is in front for the screenshot; the reply clicks into 1Password's
    # area of the screen first, so its typing goes to 1Password, not Safari.
    p = pol({"name": "no-1p", "decision": "block", "when": {"app": ["1Password"]}})
    ds = one(p, 'click 2000 900\ntype "hunter2"')
    assert [d.target.app for d in ds] == ["1Password", "1Password"]
    assert [d.decision for d in ds] == ["block", "block"]
    # without a click in the reply, typing goes to the front app
    (d,) = one(p, 'type "hunter2"')
    assert (d.target.app, d.decision) == ("Safari", "allow")


def test_typing_follows_the_last_released_click_across_requests():
    clock = [0.0]
    mem = TargetMemory(ttl=120, clock=lambda: clock[0])
    p = pol({"name": "pw", "decision": "block", "when": {"kind": "type", "target_text": ["password"]}})
    first = one(p, "click 200 470", mem)
    mem.commit(first)
    assert one(p, 'type "hunter2"', mem)[0].decision == "block"
    clock[0] = 500  # too long ago
    assert one(p, 'type "hunter2"', mem)[0].decision == "allow"


def test_detects_and_keys():
    p = pol(
        {"name": "no-card", "decision": "block", "when": {"detects": ["card"]}},
        {"name": "no-quit", "decision": "ask", "when": {"keys": ["cmd+q"]}},
    )
    assert one(p, 'type "4242 4242 4242 4242"')[0].rule == "no-card"
    assert one(p, 'type "quarterly"')[0].decision == "allow"
    acts = [Action("key", text="super+q"), Action("key", text="Command+Q"), Action("key", text="ctrl+c")]
    assert [d.decision for d in decide(acts, FRAME, SCREEN, p)] == ["ask", "ask", "allow"]


def test_missing_window_info_never_matches_an_app_rule():
    p = pol({"name": "no-1p", "decision": "block", "when": {"app": ["1Password"]}})
    (d,) = decide(actions_from_text("click 2000 300"), None, None, p)
    assert d.decision == "allow"


def test_normalize_keys():
    assert normalize_keys("Shift+Command+Q") == normalize_keys("cmd+shift+q") == "cmd+shift+q"
    assert normalize_keys("CTRL+S") == "ctrl+s"
    assert normalize_keys("Return") == "enter"


def test_may_hold():
    assert not may_hold(Policy())
    assert may_hold(Policy(action_mode="block"))
    assert may_hold(pol({"name": "a", "decision": "ask"}))
    assert not may_hold(pol({"name": "a", "decision": "allow"}))


@pytest.mark.parametrize("rule, msg", [
    ({"name": "x", "decision": "maybe"}, "decision must be"),
    ({"name": "x", "decision": "ask", "when": {"kind": "scroll"}}, "unknown kind"),
    ({"name": "x", "decision": "ask", "when": {"detects": ["ssn"]}}, "unknown detector"),
    ({"name": "x", "decision": "ask", "when": {"apps": ["Mail"]}}, "unknown conditions apps"),
    ({"name": "x", "decision": "ask", "when": {"blocked_app": "yes"}}, "true or false"),
    ({"name": "x", "decision": "ask", "if": {}}, "unknown keys if"),
])
def test_bad_rules_are_rejected(rule, msg):
    with pytest.raises(ValueError, match=msg):
        policy_from_dict({"action_rules": [rule]})


def test_rule_defaults():
    r = parse_rule({"decision": "ASK"}, "blindfold.yaml", 2)
    assert r == ActionRule(name="rule-3", decision="ask")


def test_email_preset_asks_in_a_mail_app_even_though_its_text_is_masked():
    # Mail is a blocked app, so its window is blacked out before OCR: the frame
    # has no text inside it, and the rule must not depend on any.
    screen = Screen(1440, 900, (Window("Mail", 0, 0, 1440, 900),))
    frame = FrameContext(2880, 1800, masks=[Mask("app", "Mail", (0, 0, 2880, 1800))], lines=[])
    p = policy_from_dict({"presets": ["email"]})
    acts = actions_from_text('click 400 300\ntype "see you tomorrow"') + [Action("key", text="cmd+shift+d")]
    for d in decide(acts, frame, screen, p):
        assert (d.decision, d.rule) == ("ask", "ask-before-acting-in-mail-apps"), d.action
    # outside a mail app the preset stays out of the way
    safari = Screen(1440, 900, (Window("Safari", 0, 0, 1440, 900),))
    (d,) = decide(actions_from_text("click 400 300"), FrameContext(2880, 1800), safari, p)
    assert d.decision == "allow" and d.rule is None
