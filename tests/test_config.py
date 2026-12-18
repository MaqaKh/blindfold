from pathlib import Path

import pytest

from blindfold.config import load_policy, policy_from_dict

ROOT = Path(__file__).resolve().parents[1]


def test_example_config_loads():
    pol = load_policy(ROOT / "blindfold.example.yaml")
    assert "1Password" in pol.blocked_apps
    assert pol.is_blocked_app("1password")
    assert pol.upstreams["anthropic"] == "https://api.anthropic.com"
    assert pol.regions[0].x == -400
    assert (ROOT / "blindfold.example.yaml").read_text() == (ROOT / "src/blindfold/blindfold.example.yaml").read_text()


def test_unknown_keys_are_rejected():
    with pytest.raises(ValueError, match="blocked_app"):
        policy_from_dict({"blocked_app": ["typo"]})
