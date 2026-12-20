"""Blindfold's own ask dialog and Touch ID sheet never reach the model."""

from PIL import Image

from blindfold import ownui
from blindfold.actions import FrameContext, actions_from_text
from blindfold.config import Policy, policy_from_dict
from blindfold.redact import OWN_LABEL, window_masks
from blindfold.rules import decide
from blindfold.windows import Screen, Window, split_windows


def info(owner, pid, layer, x, y, w, h, alpha=1.0):
    return {"kCGWindowOwnerName": owner, "kCGWindowOwnerPID": pid, "kCGWindowLayer": layer,
            "kCGWindowAlpha": alpha, "kCGWindowBounds": {"X": x, "Y": y, "Width": w, "Height": h}}


# What Quartz reported on a Mac with the dialog, then the Touch ID sheet, up.
INFOS = [
    info("coreautha", 900, 1000, 734, 215, 260, 322),
    info("osascript", 4242, 8, 654, 246, 420, 148),
    info("osascript", 5151, 8, 0, 0, 300, 100),       # someone else's script dialog
    info("Safari", 300, 0, 0, 33, 1728, 999),
    info("Dock", 301, 20, 0, 0, 1728, 1117),
]


def test_split_windows_picks_out_only_our_dialog_and_sheet():
    windows, own = split_windows(INFOS)
    assert [w.app for w in windows] == ["Safari"] and own == ()  # nothing of ours is up
    with ownui.showing(4242):
        windows, own = split_windows(INFOS)
        assert own == (Window("osascript", 654, 246, 420, 148),)
        assert [w.app for w in windows] == ["Safari"]
        with ownui.authenticating():  # the system sheet counts only while we ask
            _, own = split_windows(INFOS)
            assert [w.app for w in own] == ["coreautha", "osascript"]
    assert split_windows(INFOS)[1] == ()


def test_invisible_windows_are_skipped():
    with ownui.showing(4242):
        _, own = split_windows([info("osascript", 4242, 8, 0, 0, 10, 10, alpha=0.0)])
    assert own == ()


def test_own_windows_are_masked_whatever_the_policy_blocks():
    screen = Screen(1728, 1117, (Window("Safari", 0, 33, 1728, 999),), own=(Window("osascript", 654, 246, 420, 148),))
    image = Image.new("RGB", (3456, 2234))  # 2x
    masks = window_masks(Policy(blocked_apps=[]), screen, image)
    assert [(m.kind, m.label, m.box) for m in masks] == [("app", OWN_LABEL, (1308, 492, 2148, 788))]
    masks = window_masks(Policy(blocked_apps=["Safari"]), screen, image)
    assert [m.label for m in masks][0] == OWN_LABEL and "Safari" in [m.label for m in masks]


def test_a_click_on_the_masked_dialog_lands_in_a_masked_window():
    screen = Screen(1728, 1117, (Window("Safari", 0, 33, 1728, 999),), own=(Window("osascript", 654, 246, 420, 148),))
    image = Image.new("RGB", (1728, 1117))
    frame = FrameContext(1728, 1117, masks=window_masks(Policy(), screen, image))
    p = policy_from_dict({"action_rules": [{"name": "hands-off", "decision": "block", "when": {"blocked_app": True}}]})
    (d,) = decide(actions_from_text("click 1000 380"), frame, screen, p)  # where Allow sits
    assert d.decision == "block" and d.target.in_mask == OWN_LABEL
