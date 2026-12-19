from pathlib import Path

import pytest
import yaml

from blindfold.config import POLICY_VERSION, PRESETS_DIR, load_preset, policy_from_dict, preset_names

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_presets():
    assert preset_names() == ["email", "finance", "messaging", "password-managers"]
    for name in preset_names():
        data = load_preset(name)
        assert data["version"] == POLICY_VERSION and data["description"]
        # every preset builds a valid policy on its own
        pol = policy_from_dict({"presets": [name]})
        assert pol.action_rules and all(r.source == f"preset:{name}" for r in pol.action_rules)


def test_presets_merge_after_your_own_settings():
    pol = policy_from_dict({
        "version": 1,
        "blocked_apps": ["Notes", "whatsapp"],
        "detectors": ["card"],
        "presets": ["messaging", "password-managers"],
        "action_rules": [{"name": "mine", "decision": "allow", "when": {"app": "WhatsApp"}}],
    })
    assert pol.blocked_apps[:2] == ["Notes", "whatsapp"]
    assert sum(a.lower() == "whatsapp" for a in pol.blocked_apps) == 1  # no duplicates
    assert "1Password" in pol.blocked_apps and "Signal" in pol.blocked_apps
    assert pol.detectors == ["card", "api_key", "otp"]
    assert [r.name for r in pol.regions] == ["notifications"]
    assert pol.action_rules[0].name == "mine"
    assert [r.source for r in pol.action_rules][1:] == (
        ["preset:messaging"] + ["preset:password-managers"] * 3)


def test_version_is_checked():
    assert policy_from_dict({}).version == 1  # v0.1 files have no version and still load
    with pytest.raises(ValueError, match="version 2"):
        policy_from_dict({"version": 2})


def test_bad_settings_are_rejected():
    with pytest.raises(ValueError, match="unknown preset 'banking'"):
        policy_from_dict({"presets": ["banking"]})
    with pytest.raises(ValueError, match="unknown preset"):
        policy_from_dict({"presets": ["../config"]})
    with pytest.raises(ValueError, match="action_mode"):
        policy_from_dict({"action_mode": "warn"})
    with pytest.raises(ValueError, match="ask_with"):
        policy_from_dict({"ask_with": "slack"})
    with pytest.raises(ValueError, match="ask_timeout"):
        policy_from_dict({"ask_timeout": 0})


def test_fingerprint_changes_with_the_rules():
    a = policy_from_dict({"presets": ["finance"]})
    b = policy_from_dict({"presets": ["finance"]})
    c = policy_from_dict({"presets": ["finance"], "action_mode": "block"})
    assert a.fingerprint() == b.fingerprint() != c.fingerprint()


def test_docs_example_policy_loads():
    """The full example in docs/policy.md must stay valid."""
    text = (ROOT / "docs" / "policy.md").read_text()
    block = text.split("<!-- example:start -->")[1].split("<!-- example:end -->")[0]
    yml = block.split("```yaml")[1].split("```")[0]
    pol = policy_from_dict(yaml.safe_load(yml))
    assert pol.action_rules


def test_presets_dir_ships_in_the_package():
    assert PRESETS_DIR.is_dir() and PRESETS_DIR.parent.name == "blindfold"
