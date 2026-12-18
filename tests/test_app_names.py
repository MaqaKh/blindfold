"""App names from macOS can carry invisible characters (seen on a real Mac:
WhatsApp's window owner is reported as "\u200eWhatsApp")."""

import pytest
from PIL import Image

from blindfold.config import Policy, app_key, clean_app_name
from blindfold.redact import window_masks
from blindfold.windows import Screen, Window

from .conftest import SCREEN_H, SCREEN_W, policy


@pytest.mark.parametrize(
    "raw",
    [
        "\u200eWhatsApp",  # left-to-right mark, as macOS reports it
        "WhatsApp\u200f",  # right-to-left mark
        "\ufeffWhatsApp",  # byte order mark
        "Whats\u200bApp",  # zero-width space
        "\u2066WhatsApp\u2069",  # directional isolates
        "  whatsapp ",  # case and spaces
        "\uff37hatsApp",  # fullwidth W, folded by NFKC
    ],
)
def test_hidden_characters_do_not_hide_a_blocked_app(raw):
    p = Policy(blocked_apps=["WhatsApp"])
    assert p.is_blocked_app(raw)


def test_hidden_characters_in_the_config_are_ignored_too():
    p = Policy(blocked_apps=["\u200eWhatsApp"])
    assert p.is_blocked_app("WhatsApp")


def test_other_apps_and_empty_names_are_not_blocked():
    p = Policy(blocked_apps=["WhatsApp", "\u200e"])
    assert not p.is_blocked_app("Notes")
    assert not p.is_blocked_app("WhatsApp Helper")
    assert not p.is_blocked_app("")
    assert not p.is_blocked_app("\u200e")


def test_clean_name_keeps_visible_text():
    assert clean_app_name("\u200eWhatsApp") == "WhatsApp"
    assert clean_app_name("Keychain  Access") == "Keychain Access"
    assert app_key("\u200eWHATSAPP") == "whatsapp"


def test_whatsapp_window_with_lrm_is_masked(tmp_path):
    img = Image.new("RGB", (1440, 900), (200, 200, 200))
    screen = Screen(SCREEN_W, SCREEN_H, (Window("\u200eWhatsApp", 100, 100, 400, 300),))
    masks = window_masks(policy(tmp_path, blocked_apps=["WhatsApp"]), screen, img)
    assert [m.box for m in masks] == [(100, 100, 500, 400)]


def test_lrm_window_in_front_still_counts_as_blocked_for_occlusion(tmp_path):
    img = Image.new("RGB", (1440, 900), (200, 200, 200))
    screen = Screen(
        SCREEN_W,
        SCREEN_H,
        (
            Window("\u200eWhatsApp", 100, 100, 200, 200),  # front
            Window("1Password", 100, 100, 400, 300),  # behind
        ),
    )
    masks = window_masks(policy(tmp_path, blocked_apps=["WhatsApp", "1Password"]), screen, img)
    covered = Image.new("1", (1440, 900), 0)
    for m in masks:
        covered.paste(1, m.box)
    assert covered.getpixel((150, 150)) == 1
    assert covered.getpixel((450, 350)) == 1


def test_mask_label_shows_the_clean_name(tmp_path):
    img = Image.new("RGB", (1440, 900), (200, 200, 200))
    screen = Screen(SCREEN_W, SCREEN_H, (Window("\u200eWhatsApp", 100, 100, 400, 300),))
    (m,) = window_masks(policy(tmp_path, blocked_apps=["WhatsApp"]), screen, img)
    assert m.label == "WhatsApp"
