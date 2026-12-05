"""Pure-Python RFC 8785 (JSON Canonicalization Scheme — JCS) serializer."""

from __future__ import annotations

import hashlib
import math
from typing import Any

_CONTROL_ESCAPES: dict[int, str] = {
    0x08: r"\b",
    0x09: r"\t",
    0x0A: r"\n",
    0x0C: r"\f",
    0x0D: r"\r",
    0x22: r"\"",
    0x5C: r"\\",
}


def _format_es6_float(value: float) -> str:
    """Format a finite IEEE-754 float per ECMA-262 Number::toString / RFC 8785 s3.2.2.3."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"RFC 8785 JCS forbids non-finite float: {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0.0 else ""
    abs_val = -value if value < 0.0 else value

    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa_str = raw
        exp = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        digits = int_part + frac_part
        k = exp + len(int_part)
    else:
        digits = mantissa_str
        k = exp + len(digits)

    stripped_leading = digits.lstrip("0")
    leading_zeros = len(digits) - len(stripped_leading)
    if leading_zeros:
        digits = stripped_leading
        k -= leading_zeros
    digits = digits.rstrip("0")
    n = len(digits)

    if n <= k <= 21:
        formatted = digits + ("0" * (k - n))
    elif 0 < k <= 21:
        formatted = f"{digits[:k]}.{digits[k:]}"
    elif -6 < k <= 0:
        formatted = "0." + ("0" * (-k)) + digits
    else:
        exp_val = k - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        exp_abs = abs(exp_val)
        if n == 1:
            formatted = f"{digits}e{exp_sign}{exp_abs}"
        else:
            formatted = f"{digits[0]}.{digits[1:]}e{exp_sign}{exp_abs}"

    return sign + formatted


def _escape_jcs_string(value: str) -> str:
    """Serialize a Python string per RFC 8785 s3.2.2.2 with raw UTF-8 output."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("RFC 8785 JCS forbids unpaired UTF-16 surrogates")
        escaped = _CONTROL_ESCAPES.get(code)
        if escaped is not None:
            out.append(escaped)
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _canonicalize_str(value: Any) -> str:
    """Recursively serialize a JSON-compatible value into an RFC 8785 JCS string."""
    if value is None:
        return "null"
    # bool subclasses int in Python, so bool MUST be checked before int.
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, float):
        return _format_es6_float(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonicalize_str(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"RFC 8785 JCS dict keys must be str, got {type(key).__name__}")
        sorted_items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        body = ",".join(
            f"{_escape_jcs_string(k)}:{_canonicalize_str(v)}" for k, v in sorted_items
        )
        return "{" + body + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}")


def canonicalize_jcs(value: Any) -> bytes:
    """Produce RFC 8785 (JCS) canonical UTF-8 JSON bytes for a JSON-compatible value."""
    return _canonicalize_str(value).encode("utf-8")


def sha256_jcs(value: Any) -> str:
    """Return lowercase hex SHA-256 digest of the RFC 8785 canonical JSON bytes."""
    return hashlib.sha256(canonicalize_jcs(value)).hexdigest()


__all__ = ["canonicalize_jcs", "sha256_jcs"]
