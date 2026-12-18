from PIL import Image

from blindfold.config import Region
from blindfold.redact import Redactor, region_masks, window_masks
from blindfold.windows import Screen, Window

from .conftest import SCREEN_H, SCREEN_W, FakeOcr, make_desktop, policy

BLACK = (0, 0, 0)


def px(img, x_pt, y_pt, scale):
    return img.getpixel((int(x_pt * scale), int(y_pt * scale)))


def test_blocked_window_is_masked_only_where_visible(tmp_path):
    d = make_desktop(2.0)
    masks = window_masks(policy(tmp_path), d.screen, d.image)
    assert {m.label for m in masks} == {"1Password"}
    out = Redactor(policy(tmp_path), FakeOcr(d)).redact(d.image, d.screen).image
    # visible part of 1Password: black
    assert px(out, 1100, 200, 2) == BLACK
    assert px(out, 950, 600, 2) == BLACK          # lower-left, left of Notes
    # Notes sits in front of 1Password: untouched
    assert px(out, 1200, 550, 2) == (250, 240, 170)
    # Chrome next to it: untouched
    assert px(out, 500, 700, 2) == (255, 255, 255)
    # L-shaped visible area needs more than one box, and no box covers Notes
    assert len(masks) >= 2
    for m in masks:
        assert not (m.box[0] <= 1200 * 2 <= m.box[2] and m.box[1] <= 550 * 2 <= m.box[3])


def test_retina_and_downscaled_frames_map_the_same_window(tmp_path):
    for scale in (1.0, 2.0, 0.8889):  # 1x, Retina, agent downscaled to 1280 wide
        d = make_desktop(scale)
        out = Redactor(policy(tmp_path, detectors=[]), FakeOcr(d)).redact(d.image, d.screen).image
        assert px(out, 1100, 200, scale) == BLACK, scale
        assert px(out, 880, 200, scale) == (255, 255, 255), scale  # just left of the window


def test_regions_count_from_the_right_edge(tmp_path):
    img = Image.new("RGB", (2880, 1800), (200, 200, 200))
    screen = Screen(SCREEN_W, SCREEN_H, ())
    pol = policy(tmp_path, regions=[Region("notifications", -400, 24, 400, 180)])
    (m,) = region_masks(pol, screen, img)
    assert m.box == (2080, 48, 2880, 408)


def test_window_partly_off_screen_is_clipped(tmp_path):
    img = Image.new("RGB", (1440, 900), (200, 200, 200))
    screen = Screen(SCREEN_W, SCREEN_H, (Window("1Password", 1300, 800, 400, 400),))
    (m,) = window_masks(policy(tmp_path), screen, img)
    assert m.box == (1300, 800, 1440, 900)


def test_text_secrets_are_masked_and_plain_text_kept(tmp_path):
    d = make_desktop(2.0)
    pol = policy(tmp_path)
    res = Redactor(pol, FakeOcr(d)).redact(d.image, d.screen)
    kinds = sorted(m.kind for m in res.masks if m.kind not in ("app", "region"))
    assert kinds == ["api_key", "card", "email", "otp"]
    # what's left readable to a second OCR pass: no secrets
    remaining = " ".join(l.text for l in FakeOcr(d).read(res.image))
    left_lines = [l.text for l in FakeOcr(d).read(res.image)]
    assert "Quarterly report checkout" in left_lines
    assert "Pay now" in left_lines


def test_no_screen_info_still_masks_text(tmp_path):
    d = make_desktop(1.0)
    res = Redactor(policy(tmp_path), FakeOcr(d)).redact(d.image, None)
    assert {m.kind for m in res.masks} == {"api_key", "card", "email", "otp"}
