"""Finding L (0.2.3): config values that silently weaken or break the scanner are rejected."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_parity.config import SanitizerConfig, ShieldConfig

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("token", ["ab", "e", "...", "short7x", "........"])
def test_short_or_symbol_only_canary_tokens_are_rejected(token: str) -> None:
    with pytest.raises(ValidationError, match="active_canary_tokens"):
        SanitizerConfig(active_canary_tokens=[token])


def test_reasonable_canary_token_is_accepted() -> None:
    cfg = SanitizerConfig(active_canary_tokens=["prty_can_1"])
    assert cfg.active_canary_tokens == ["prty_can_1"]


@pytest.mark.parametrize(
    "thresholds",
    [
        {"sanitize_threshold": 0.95, "block_threshold": 0.10, "kill_threshold": 0.05},
        {"block_threshold": 0.95},  # above the default kill threshold (0.90)
        {"sanitize_threshold": 0.80},  # above the default block threshold (0.70)
    ],
)
def test_inverted_thresholds_are_rejected(thresholds: dict[str, float]) -> None:
    with pytest.raises(ValidationError, match="sanitize_threshold <= block_threshold <= kill_threshold"):
        SanitizerConfig(**thresholds)


def test_equal_and_default_thresholds_are_accepted() -> None:
    SanitizerConfig()
    SanitizerConfig(sanitize_threshold=0.5, block_threshold=0.5, kill_threshold=0.5)


def test_inverted_thresholds_rejected_from_toml(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text("[sanitizer]\nsanitize_threshold = 0.95\nblock_threshold = 0.10\nkill_threshold = 0.05\n")
    with pytest.raises(ValidationError):
        ShieldConfig.from_file(path)


@pytest.mark.parametrize(
    "name", ["LD_PRELOAD", "ld_preload", "PATH", "PYTHONPATH", "NODE_OPTIONS", "BAD-NAME", "1X", ""]
)
def test_unsafe_canary_env_var_names_are_rejected(name: str) -> None:
    with pytest.raises(ValidationError, match="canary_env_var_name"):
        ShieldConfig(canary_env_var_name=name)


def test_custom_canary_env_var_name_is_accepted() -> None:
    assert ShieldConfig(canary_env_var_name="MY_TEAM_CANARY").canary_env_var_name == "MY_TEAM_CANARY"
