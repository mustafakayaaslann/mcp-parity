"""HMAC secrets can be kept in their own files, apart from the TOML config (crypto_credential_agility)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_parity.config import AuthGuardConfig, ShieldConfig

pytestmark = pytest.mark.unit

SECRET = "s3cret-value-that-is-long-enough-0123456789"


def _write_config(tmp_path: Path, auth_lines: str) -> Path:
    config = tmp_path / "mcp-parity.toml"
    config.write_text(f"[auth]\n{auth_lines}\n", encoding="utf-8")
    return config


@pytest.mark.parametrize(
    ("secret_field", "file_field"),
    [("jwt_hmac_secret", "jwt_hmac_secret_file"), ("mrtr_hmac_secret", "mrtr_hmac_secret_file")],
)
def test_secret_is_read_from_its_own_file(tmp_path: Path, secret_field: str, file_field: str) -> None:
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text(SECRET + "\n", encoding="utf-8")
    config = _write_config(tmp_path, f"{file_field} = {str(secret_file)!r}")

    cfg = ShieldConfig.from_file(config)

    assert getattr(cfg.auth, secret_field) == SECRET
    assert SECRET not in config.read_text(encoding="utf-8")


def test_replacing_the_file_changes_the_secret_on_next_load(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_text(SECRET, encoding="utf-8")
    config = _write_config(tmp_path, f"jwt_hmac_secret_file = {str(secret_file)!r}")
    first = ShieldConfig.from_file(config).auth.jwt_hmac_secret

    secret_file.write_text(SECRET[::-1], encoding="utf-8")
    second = ShieldConfig.from_file(config).auth.jwt_hmac_secret

    assert first == SECRET
    assert second == SECRET[::-1]


def test_crlf_line_break_is_stripped_but_inner_whitespace_kept(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_bytes(b"  padded secret value 0123456789\r\n")

    cfg = AuthGuardConfig(jwt_hmac_secret_file=str(secret_file))

    assert cfg.jwt_hmac_secret == "  padded secret value 0123456789"


def test_dumped_config_validates_again(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_text(SECRET, encoding="utf-8")
    cfg = AuthGuardConfig(jwt_hmac_secret_file=str(secret_file))

    again = AuthGuardConfig.model_validate(cfg.model_dump())

    assert again.jwt_hmac_secret == SECRET


def test_inline_secret_and_different_file_secret_are_rejected(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_text(SECRET, encoding="utf-8")

    with pytest.raises(ValidationError, match="not both"):
        AuthGuardConfig(jwt_hmac_secret="another-secret-0123456789", jwt_hmac_secret_file=str(secret_file))


def test_missing_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="cannot read"):
        AuthGuardConfig(mrtr_hmac_secret_file=str(tmp_path / "missing.key"))


def test_empty_file_fails_closed(tmp_path: Path) -> None:
    secret_file = tmp_path / "empty.key"
    secret_file.write_text("\n", encoding="utf-8")

    with pytest.raises(ValidationError, match="empty"):
        AuthGuardConfig(mrtr_hmac_secret_file=str(secret_file))


def test_short_secret_in_file_is_rejected(tmp_path: Path) -> None:
    secret_file = tmp_path / "short.key"
    secret_file.write_text("short", encoding="utf-8")

    with pytest.raises(ValidationError, match="too short"):
        AuthGuardConfig(jwt_hmac_secret_file=str(secret_file))


def test_oversized_file_is_rejected(tmp_path: Path) -> None:
    secret_file = tmp_path / "huge.key"
    secret_file.write_bytes(b"a" * 70_000)

    with pytest.raises(ValidationError, match="larger than"):
        AuthGuardConfig(jwt_hmac_secret_file=str(secret_file))


def test_error_message_does_not_contain_secret(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_text(SECRET, encoding="utf-8")

    with pytest.raises(ValidationError) as excinfo:
        AuthGuardConfig(jwt_hmac_secret="another-secret-0123456789", jwt_hmac_secret_file=str(secret_file))

    assert SECRET not in str(excinfo.value)


def test_validation_errors_do_not_echo_inline_secrets(tmp_path: Path) -> None:
    secret_file = tmp_path / "jwt.key"
    secret_file.write_text(SECRET, encoding="utf-8")
    inline = "another-secret-0123456789"
    config = _write_config(
        tmp_path, f"jwt_hmac_secret = {inline!r}\njwt_hmac_secret_file = {str(secret_file)!r}"
    )

    with pytest.raises(ValidationError) as direct:
        AuthGuardConfig(jwt_hmac_secret=inline, jwt_hmac_secret_file=str(secret_file))
    with pytest.raises(ValidationError) as nested:
        ShieldConfig.from_file(config)

    assert inline not in str(direct.value)
    assert inline not in str(nested.value)


def test_short_inline_secret_is_not_echoed_in_error() -> None:
    inline = "short-secret"

    with pytest.raises(ValidationError) as excinfo:
        ShieldConfig.model_validate({"auth": {"mrtr_hmac_secret": inline}})

    assert "too short" in str(excinfo.value)
    assert inline not in str(excinfo.value)
