"""Finding L (0.2.3): boolean settings accepted strings such as "off", "no" or "0".

Pydantic's lax mode turned them into False without a word, so `enable_audit_hash_chain = "off"`
silently disabled the hash chain and `= "on"` looked like it enabled something it did not check.
Boolean settings now take only TOML booleans.
"""

from __future__ import annotations

import tomllib

import pytest
from pydantic import ValidationError

from mcp_parity.config import ShieldConfig

pytestmark = [pytest.mark.unit, pytest.mark.security]


@pytest.mark.parametrize(
    "toml_text",
    [
        'enable_audit_hash_chain = "off"\n',
        'enable_canary_env = "no"\n',
        'enable_canary_env = "true"\n',
        "enable_canary_env = 1\n",
        '[sanitizer]\nenable_spotlighting = "0"\n',
        '[schema_lock]\nallow_implicit_tofu = "yes"\n',
        '[transport]\nallow_http_upstream = "on"\n',
    ],
)
def test_non_boolean_values_are_rejected(toml_text: str) -> None:
    with pytest.raises(ValidationError) as exc:
        ShieldConfig.model_validate(tomllib.loads(toml_text))
    assert "valid boolean" in str(exc.value)


def test_toml_booleans_still_work() -> None:
    cfg = ShieldConfig.model_validate(
        tomllib.loads(
            "enable_canary_env = false\n[sanitizer]\nenable_spotlighting = true\n"
        )
    )
    assert cfg.enable_canary_env is False
    assert cfg.sanitizer.enable_spotlighting is True
