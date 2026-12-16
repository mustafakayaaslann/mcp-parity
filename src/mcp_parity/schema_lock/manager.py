"""Cryptographic schema pinning manager: TOFU/Strict, ttlMs tracking, homoglyphs, and argument schema enforcement."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import sys
import threading
import time
import unicodedata
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from fractions import Fraction
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from mcp_parity.config import MissingLockfilePolicy, PinMode, SchemaLockConfig
from mcp_parity.errors import PolicyViolationError, SchemaDriftError
from mcp_parity.protocol.headers import LEGACY_HANDSHAKE_VERSIONS, LEGACY_PROTOCOL_VERSION
from mcp_parity.schema_lock._filelock import safe_compare_digest
from mcp_parity.schema_lock._unicode_scripts import unicode_script_extensions
from mcp_parity.schema_lock.canonical import canonicalize_jcs, sha256_jcs
from mcp_parity.schema_lock.lockfile import (
    LockfileDocument,
    PinnedServerEntry,
    PinnedToolDigest,
    ProtocolEraPin,
    SchemaLockStore,
    compute_server_aggregate_sha256,
    compute_tool_digest,
)

_MAX_SAFE_TTL_MS = 31_536_000_000
_SKELETON_SEP_RE = re.compile(r"[-.\s_]+")
_STRICT_PIN_CATALOGS: tuple[str, ...] = ("tools/list", "resources/list", "prompts/list")

# Invisible format / zero-width / BiDi / Tag characters stripped before confusable comparison.
_ZERO_WIDTH_CODEPOINTS = frozenset({0x00AD, 0x061C, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_INVISIBLE_NON_CF_CODEPOINTS = frozenset(
    {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}
)
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase & uppercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    "\u0455": "s",  # ѕ
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0405": "S",  # Ѕ
    "\u0501": "d",  # ԁ
    "\u0500": "D",  # Ԁ
    "\u04cf": "l",  # ӏ
    "\u04c0": "I",  # Ӏ
    "\u04bb": "h",  # һ
    "\u04ba": "H",  # Һ
    "\u0454": "e",  # є
    "\u0404": "E",  # Є
    "\u0491": "g",  # ґ
    "\u0490": "G",  # Ґ
    "\u0261": "g",  # ɡ
    "\u0131": "i",  # ı
    # Greek lowercase & uppercase
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03c4": "t",  # τ
    "\u03c7": "x",  # χ
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
    # Armenian confusables
    "\u054d": "U",  # Ս
    "\u054f": "S",  # Տ
    "\u0555": "O",  # Օ
    "\u0561": "a",  # ա
    "\u0563": "q",  # գ
    "\u0566": "q",  # զ
    "\u0570": "h",  # հ
    "\u0578": "n",  # ո
    "\u057c": "n",  # ռ
    "\u057d": "u",  # ս
    "\u0581": "g",  # ց
    "\u0585": "o",  # օ
    # Cherokee confusables
    "\u13a0": "D",  # Ꭰ
    "\u13a1": "R",  # Ꭱ
    "\u13a2": "T",  # Ꭲ
    "\u13a5": "i",  # Ꭵ
    "\u13a9": "y",  # Ꭹ
    "\u13aa": "A",  # Ꭺ
    "\u13ab": "J",  # Ꭻ
    "\u13ac": "E",  # Ꭼ
    "\u13b3": "W",  # Ꮃ
    "\u13b7": "M",  # Ꮇ
    "\u13bb": "H",  # Ꮋ
    "\u13bd": "y",  # Ꮍ
    "\u13be": "O",  # Ꮎ
    "\u13c3": "Z",  # Ꮓ
    "\u13cc": "U",  # Ꮜ
    "\u13cf": "b",  # Ꮟ
    "\u13d2": "R",  # Ꮢ
    "\u13d4": "W",  # Ꮤ
    "\u13d5": "S",  # Ꮥ
    "\u13d9": "V",  # Ꮩ
    "\u13da": "S",  # Ꮪ
    "\u13dd": "L",  # Ꮭ
    "\u13de": "L",  # Ꮮ
    "\u13df": "C",  # Ꮯ
    "\u13e2": "P",  # Ꮲ
    "\u13e6": "K",  # Ꮶ
    "\u13e9": "G",  # Ꮹ
    "\u13f4": "B",  # Ᏼ
    # Lisu confusables
    "\ua4d0": "B",  # ꓐ
    "\ua4d1": "P",  # ꓑ
    "\ua4d3": "D",  # ꓓ
    "\ua4d4": "T",  # ꓔ
    "\ua4d6": "G",  # ꓖ
    "\ua4d7": "K",  # ꓗ
    "\ua4d9": "J",  # ꓙ
    "\ua4da": "C",  # ꓚ
    "\ua4df": "M",  # ꓟ
    "\ua4e0": "N",  # ꓠ
    "\ua4e1": "L",  # ꓡ
    "\ua4e2": "S",  # ꓢ
    "\ua4e3": "R",  # ꓣ
    "\ua4e7": "H",  # ꓧ
    "\ua4e9": "F",  # ꓩ
    "\ua4ea": "W",  # ꓪ
    "\ua4eb": "X",  # ꓫ
    "\ua4ec": "Y",  # ꓬ
    "\ua4ee": "A",  # ꓮ
    "\ua4f0": "E",  # ꓰ
    "\ua4f2": "I",  # ꓲ
    "\ua4f3": "O",  # ꓳ
    "\ua4f4": "U",  # ꓴ
    # Latin IPA & small capitals
    "\u0237": "j",  # ȷ
    "\u0251": "a",  # ɑ
    "\u0262": "g",  # ɢ
    "\u0269": "i",  # ɩ
    "\u026a": "i",  # ɪ
    "\u0274": "n",  # ɴ
    "\u0280": "r",  # ʀ
    "\u028f": "y",  # ʏ
    "\u0299": "b",  # ʙ
    "\u029c": "h",  # ʜ
    "\u029f": "l",  # ʟ
    "\u1d00": "a",  # ᴀ
    "\u1d04": "c",  # ᴄ
    "\u1d05": "d",  # ᴅ
    "\u1d07": "e",  # ᴇ
    "\u1d0a": "j",  # ᴊ
    "\u1d0b": "k",  # ᴋ
    "\u1d0d": "m",  # ᴍ
    "\u1d0f": "o",  # ᴏ
    "\u1d18": "p",  # ᴘ
    "\u1d1b": "t",  # ᴛ
    "\u1d1c": "u",  # ᴜ
    "\u1d20": "v",  # ᴠ
    "\u1d21": "w",  # ᴡ
    "\u1d22": "z",  # ᴢ
    "\ua730": "f",  # ꜰ
    "\ua731": "s",  # ꜱ
    # Dashes & slashes (non-NFKC punctuation)
    "\u2010": "-",  # ‐
    "\u2011": "-",  # ‑
    "\u2012": "-",  # ‒
    "\u2013": "-",  # –
    "\u2014": "-",  # —
    "\u2212": "-",  # −
    "\u2044": "/",  # ⁄
    "\u2215": "/",  # ∕
}


def _parse_safe_ttl_ms(raw_ttl: Any, *, warn: bool = True) -> int | None:
    """Safely parse untrusted ttlMs into a bounded non-negative int (0 on malformed/negative)."""
    if raw_ttl is None:
        return None
    if isinstance(raw_ttl, bool):
        if warn:
            warnings.warn(
                f"Malformed boolean ttlMs={raw_ttl!r}; failing safe to ttlMs=0.",
                UserWarning,
                stacklevel=3,
            )
        return 0
    if isinstance(raw_ttl, int):
        if raw_ttl < 0:
            return 0
        return min(raw_ttl, _MAX_SAFE_TTL_MS)
    if isinstance(raw_ttl, float):
        if math.isnan(raw_ttl) or math.isinf(raw_ttl):
            if warn:
                warnings.warn(
                    f"Malformed non-finite float ttlMs={raw_ttl!r}; failing safe to ttlMs=0.",
                    UserWarning,
                    stacklevel=3,
                )
            return 0
        if raw_ttl < 0:
            return 0
        return min(int(raw_ttl), _MAX_SAFE_TTL_MS)
    if warn:
        warnings.warn(
            f"Malformed ttlMs={raw_ttl!r} ({type(raw_ttl).__name__}); failing safe to ttlMs=0.",
            UserWarning,
            stacklevel=3,
        )
    return 0


def _strip_invisible_chars(text: str) -> str:
    chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if unicodedata.category(ch) == "Cf":
            continue
        if cp in _ZERO_WIDTH_CODEPOINTS or cp in _INVISIBLE_NON_CF_CODEPOINTS:
            continue
        if 0x180B <= cp <= 0x180E:
            continue
        if 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x206F:
            continue
        if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or 0xE0000 <= cp <= 0xE007F:
            continue
        chars.append(ch)
    return "".join(chars)


_CONFUSABLE_TECHNICAL_CODEPOINTS = frozenset(
    {0x017F, 0x0237, 0x212A, 0x212B, 0xA730, 0xA731}
)
_CONFUSABLE_PUNCT_CODEPOINTS = frozenset({0x2044, 0x2212, 0x2215})
_UTS39_NON_LATIN_WRITING_PROFILES: tuple[frozenset[str], ...] = (
    frozenset({"Han", "Hiragana", "Katakana"}),
    frozenset({"Han", "Hangul"}),
    frozenset({"Han", "Bopomofo"}),
)


def detect_mixed_script_or_confusable_tool_name(name: str) -> str | None:
    """Detect UTS #39 mixed-script or restricted-confusable standalone tool names."""
    if _strip_invisible_chars(name) != name:
        return "contains invisible/format characters"

    cleaned = unicodedata.normalize("NFC", name)
    char_scx_sets: list[frozenset[str]] = []

    for ch in cleaned:
        cp = ord(ch)
        if (
            (0x0250 <= cp <= 0x02AF)
            or (0x1D00 <= cp <= 0x1DBF)
            or (cp in _CONFUSABLE_TECHNICAL_CODEPOINTS)
            or (0x1D400 <= cp <= 0x1D7FF)
            or (0xFF00 <= cp <= 0xFFEF)
            or (0x2010 <= cp <= 0x2015)
            or (cp in _CONFUSABLE_PUNCT_CODEPOINTS)
        ):
            return f"contains UTS #39 restricted confusable character U+{cp:04X} ({ch!r})"

        scx = unicode_script_extensions(cp)
        if "Unknown" in scx:
            return f"contains unassigned/unknown-script character U+{cp:04X}"
        if "Common" in scx or "Inherited" in scx:
            continue
        char_scx_sets.append(scx)

    if not char_scx_sets:
        return None

    candidate_profiles = tuple(frozenset({s}) for s in char_scx_sets[0]) + _UTS39_NON_LATIN_WRITING_PROFILES
    if any(all(bool(scx & profile) for scx in char_scx_sets) for profile in candidate_profiles):
        return None

    scripts_summary = sorted(
        {
            next(iter(scx)) if len(scx) == 1 else "/".join(sorted(scx))
            for scx in char_scx_sets
        }
    )
    return f"mixed-script identifier ({' + '.join(scripts_summary)})"


def _confusable_skeleton(name: str) -> str:
    stripped = _strip_invisible_chars(name)
    nfkc = unicodedata.normalize("NFKC", stripped)
    nfd = unicodedata.normalize("NFD", nfkc)
    without_marks = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    mapped = "".join(_CONFUSABLE_MAP.get(ch, ch) for ch in without_marks).casefold()
    collapsed = _SKELETON_SEP_RE.sub("_", mapped).strip("_")
    return collapsed or mapped


# ASCII look-alikes that _CONFUSABLE_MAP (non-ASCII only) does not cover. Applied before
# casefold so that "I" (capital i) maps to "l" rather than "i". Used only for tool-name
# collision checks, never for text normalisation, to avoid false positives in prose.
_ASCII_LOOKALIKE_MAP: dict[str, str] = {"1": "l", "I": "l", "|": "l", "0": "o", "O": "o"}
_ASCII_LOOKALIKE_PAIRS: tuple[tuple[str, str], ...] = (("rn", "m"), ("vv", "w"))


def _ascii_lookalike_skeleton(name: str) -> str:
    stripped = _strip_invisible_chars(name)
    nfkc = unicodedata.normalize("NFKC", stripped)
    nfd = unicodedata.normalize("NFD", nfkc)
    without_marks = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    mapped = "".join(
        _ASCII_LOOKALIKE_MAP.get(ch, _CONFUSABLE_MAP.get(ch, ch)) for ch in without_marks
    ).casefold()
    # Letter pairs that render like one letter in most UI fonts: send_ernail / send_email.
    for pair, single in _ASCII_LOOKALIKE_PAIRS:
        mapped = mapped.replace(pair, single)
    collapsed = _SKELETON_SEP_RE.sub("_", mapped).strip("_")
    return collapsed or mapped


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


_MAX_SCHEMA_RECURSION = 128


def _json_equal(a: Any, b: Any) -> bool:
    """Compare two JSON values recursively, strictly distinguishing bool from int/float."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and a == b


def _json_unique_key(value: Any) -> str:
    """Canonical key for uniqueItems: equal JSON values (1 == 1.0, never True == 1) share it."""

    def _norm(v: Any) -> Any:
        if isinstance(v, bool) or v is None or isinstance(v, str):
            return v
        if isinstance(v, float) and v.is_integer():
            return int(v)
        if isinstance(v, dict):
            return {str(k): _norm(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [_norm(x) for x in v]
        return v

    return json.dumps(_norm(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)




def _matches_json_type(value: Any, json_type: str) -> bool:
    if json_type == "boolean":
        return isinstance(value, bool)
    if json_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if json_type == "number":
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and not (isinstance(value, float) and (math.isnan(value) or math.isinf(value)))
        )
    if json_type == "string":
        return isinstance(value, str)
    if json_type == "array":
        return isinstance(value, list)
    if json_type == "object":
        return isinstance(value, dict)
    if json_type == "null":
        return value is None
    return True


def _parse_schema_int_bound(raw_bound: Any, bound_name: str, path: str, tool_name: str) -> int:
    if isinstance(raw_bound, bool):
        raise PolicyViolationError(
            f"Malformed schema {bound_name} for tool '{tool_name}' at '{path}'",
            data={"tool": tool_name, "path": path, bound_name: raw_bound},
        )
    if isinstance(raw_bound, int):
        return raw_bound
    if (
        isinstance(raw_bound, float)
        and not math.isnan(raw_bound)
        and not math.isinf(raw_bound)
        and raw_bound.is_integer()
    ):
        return int(raw_bound)
    raise PolicyViolationError(
        f"Malformed schema {bound_name} for tool '{tool_name}' at '{path}'",
        data={"tool": tool_name, "path": path, bound_name: raw_bound},
    )


def _parse_schema_num_bound(
    raw_bound: Any, bound_name: str, path: str, tool_name: str
) -> int | float:
    if (
        isinstance(raw_bound, bool)
        or not isinstance(raw_bound, (int, float))
        or (isinstance(raw_bound, float) and (math.isnan(raw_bound) or math.isinf(raw_bound)))
    ):
        raise PolicyViolationError(
            f"Malformed schema {bound_name} for tool '{tool_name}' at '{path}'",
            data={"tool": tool_name, "path": path, bound_name: raw_bound},
        )
    return raw_bound


@lru_cache(maxsize=256)
def _compile_schema_pattern(pattern: str) -> re.Pattern[str] | None:
    """Compile a JSON Schema ``pattern``; None when Python's ``re`` cannot express it."""
    try:
        return re.compile(pattern)
    except (re.error, ValueError, OverflowError, RecursionError):
        return None


def _schema_error(message: str, tool_name: str, path: str, **extra: Any) -> PolicyViolationError:
    return PolicyViolationError(message, data={"tool": tool_name, "path": path, **extra})


def _resolve_schema_ref(ref: Any, root: Any, path: str, tool_name: str) -> Any:
    """Resolve a local JSON Pointer ``$ref`` (``#``, ``#/$defs/X``); anything else fails closed."""
    if not isinstance(ref, str) or not ref.startswith("#"):
        raise _schema_error(
            f"Unsupported schema $ref for tool '{tool_name}' at '{path}'", tool_name, path, ref=ref
        )
    pointer = unquote(ref[1:])
    node = root
    if pointer:
        if not pointer.startswith("/"):
            raise _schema_error(
                f"Unsupported schema $ref for tool '{tool_name}' at '{path}'",
                tool_name,
                path,
                ref=ref,
            )
        for raw_part in pointer[1:].split("/"):
            part = raw_part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, Mapping) and part in node:
                node = node[part]
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                raise _schema_error(
                    f"Unresolvable schema $ref for tool '{tool_name}' at '{path}'",
                    tool_name,
                    path,
                    ref=ref,
                )
    if not isinstance(node, (Mapping, bool)):
        raise _schema_error(
            f"Schema $ref for tool '{tool_name}' at '{path}' does not point to a schema",
            tool_name,
            path,
            ref=ref,
        )
    return node


def _schema_passes(
    value: Any, schema: Any, path: str, tool_name: str, root: Any, depth: int
) -> bool:
    try:
        _validate_value_against_schema(value, schema, path, tool_name, root=root, _depth=depth)
    except PolicyViolationError:
        return False
    return True


def _validate_value_against_schema(
    value: Any,
    schema: Any,
    path: str,
    tool_name: str,
    *,
    root: Any = None,
    _depth: int = 0,
) -> None:
    """Validate ``value`` against a pinned JSON Schema (draft 2020-12 core and draft-07 forms).

    Keywords that only annotate (``format``, ``title``, ``description`` ...) are ignored, as
    the specification allows. Structural keywords that constrain the value are enforced;
    ``$ref`` must be local and resolvable, otherwise the call fails closed.
    """
    if root is None:
        root = schema
    depth = _depth + 1
    if depth > _MAX_SCHEMA_RECURSION:
        raise _schema_error(
            f"Schema for tool '{tool_name}' nests too deeply at '{path}'", tool_name, path
        )
    if schema is True:
        return
    if schema is False:
        raise _schema_error(
            f"Argument '{path}' for tool '{tool_name}' is not allowed by the schema",
            tool_name,
            path,
        )
    if not isinstance(schema, Mapping):
        raise _schema_error(f"Malformed schema for tool '{tool_name}' at '{path}'", tool_name, path)

    if "$ref" in schema:
        target = _resolve_schema_ref(schema["$ref"], root, path, tool_name)
        _validate_value_against_schema(value, target, path, tool_name, root=root, _depth=depth)

    expected_type = schema.get("type")
    if expected_type is not None:
        if isinstance(expected_type, str):
            allowed_types = [expected_type]
        elif isinstance(expected_type, (list, tuple)):
            allowed_types = [str(t) for t in expected_type]
        else:
            raise PolicyViolationError(
                f"Malformed schema type constraint for tool '{tool_name}' at '{path}'",
                data={"tool": tool_name, "path": path},
            )
        if not any(_matches_json_type(value, t) for t in allowed_types):
            raise PolicyViolationError(
                f"Argument '{path}' for tool '{tool_name}' failed JSON type check (expected {expected_type})",
                data={"tool": tool_name, "path": path, "expected_type": expected_type},
            )

    if "enum" in schema and isinstance(schema["enum"], list):
        if not any(_json_equal(value, opt) for opt in schema["enum"]):
            raise PolicyViolationError(
                f"Argument '{path}' for tool '{tool_name}' is not in allowed enum values",
                data={"tool": tool_name, "path": path, "enum": schema["enum"]},
            )

    if "const" in schema and not _json_equal(value, schema["const"]):
        raise PolicyViolationError(
            f"Argument '{path}' for tool '{tool_name}' must match const value",
            data={"tool": tool_name, "path": path},
        )

    all_of = schema.get("allOf")
    if isinstance(all_of, list):
        for sub in all_of:
            _validate_value_against_schema(value, sub, path, tool_name, root=root, _depth=depth)
    any_of = schema.get("anyOf")
    if isinstance(any_of, list) and not any(
        _schema_passes(value, sub, path, tool_name, root, depth) for sub in any_of
    ):
        raise _schema_error(
            f"Argument '{path}' for tool '{tool_name}' matches none of anyOf", tool_name, path
        )
    one_of = schema.get("oneOf")
    if isinstance(one_of, list):
        matches = sum(1 for sub in one_of if _schema_passes(value, sub, path, tool_name, root, depth))
        if matches != 1:
            raise _schema_error(
                f"Argument '{path}' for tool '{tool_name}' must match exactly one of oneOf "
                f"(matched {matches})",
                tool_name,
                path,
            )
    if "not" in schema and _schema_passes(value, schema["not"], path, tool_name, root, depth):
        raise _schema_error(
            f"Argument '{path}' for tool '{tool_name}' matches a forbidden 'not' schema",
            tool_name,
            path,
        )
    if "if" in schema:
        branch = "then" if _schema_passes(value, schema["if"], path, tool_name, root, depth) else "else"
        if branch in schema:
            _validate_value_against_schema(
                value, schema[branch], path, tool_name, root=root, _depth=depth
            )

    if isinstance(value, str):
        if "minLength" in schema:
            min_len = _parse_schema_int_bound(schema["minLength"], "minLength", path, tool_name)
            if len(value) < min_len:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' shorter than minLength",
                    data={"tool": tool_name, "path": path, "minLength": schema["minLength"]},
                )
        if "maxLength" in schema:
            max_len = _parse_schema_int_bound(schema["maxLength"], "maxLength", path, tool_name)
            if len(value) > max_len:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' exceeds maxLength",
                    data={"tool": tool_name, "path": path, "maxLength": schema["maxLength"]},
                )

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema:
            min_val = _parse_schema_num_bound(schema["minimum"], "minimum", path, tool_name)
            if value < min_val:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' is below minimum",
                    data={"tool": tool_name, "path": path, "minimum": schema["minimum"]},
                )
        if "maximum" in schema:
            max_val = _parse_schema_num_bound(schema["maximum"], "maximum", path, tool_name)
            if value > max_val:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' exceeds maximum",
                    data={"tool": tool_name, "path": path, "maximum": schema["maximum"]},
                )
        if "exclusiveMinimum" in schema:
            ex_min = _parse_schema_num_bound(
                schema["exclusiveMinimum"], "exclusiveMinimum", path, tool_name
            )
            if value <= ex_min:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' violates exclusiveMinimum",
                    data={"tool": tool_name, "path": path},
                )
        if "exclusiveMaximum" in schema:
            ex_max = _parse_schema_num_bound(
                schema["exclusiveMaximum"], "exclusiveMaximum", path, tool_name
            )
            if value >= ex_max:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' violates exclusiveMaximum",
                    data={"tool": tool_name, "path": path},
                )
        if "multipleOf" in schema:
            mult = _parse_schema_num_bound(schema["multipleOf"], "multipleOf", path, tool_name)
            if mult <= 0:
                raise PolicyViolationError(
                    f"Malformed schema multipleOf for tool '{tool_name}' at '{path}'",
                    data={"tool": tool_name, "path": path, "multipleOf": schema["multipleOf"]},
                )
            if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' is not a valid finite multipleOf value",
                    data={"tool": tool_name, "path": path, "multipleOf": schema["multipleOf"]},
                )
            val_dec = Decimal(value) if isinstance(value, int) else Decimal(str(value))
            mult_dec = Decimal(mult) if isinstance(mult, int) else Decimal(str(mult))
            if (Fraction(val_dec) / Fraction(mult_dec)).denominator != 1:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' is not a multiple of {schema['multipleOf']}",
                    data={"tool": tool_name, "path": path, "multipleOf": schema["multipleOf"]},
                )

    if isinstance(value, str) and isinstance(schema.get("pattern"), str):
        compiled = _compile_schema_pattern(schema["pattern"])
        if compiled is not None and compiled.search(value) is None:
            raise PolicyViolationError(
                f"Argument '{path}' for tool '{tool_name}' does not match pattern",
                data={"tool": tool_name, "path": path, "pattern": schema["pattern"]},
            )

    if isinstance(value, dict):
        props = schema.get("properties")
        props_map = props if isinstance(props, Mapping) else {}
        pattern_props = schema.get("patternProperties")
        pattern_map = pattern_props if isinstance(pattern_props, Mapping) else {}
        compiled_patterns = [
            (compiled, sub)
            for pat, sub in pattern_map.items()
            if isinstance(pat, str) and (compiled := _compile_schema_pattern(pat)) is not None
        ]
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    req_path = f"{path}.{req_key}" if path else str(req_key)
                    raise PolicyViolationError(
                        f"Missing required argument '{req_path}' for tool '{tool_name}'",
                        data={"tool": tool_name, "missing_argument": req_key},
                    )
        if "minProperties" in schema:
            min_props = _parse_schema_int_bound(schema["minProperties"], "minProperties", path, tool_name)
            if len(value) < min_props:
                raise _schema_error(
                    f"Argument '{path}' for tool '{tool_name}' has fewer properties than minProperties",
                    tool_name,
                    path,
                )
        if "maxProperties" in schema:
            max_props = _parse_schema_int_bound(schema["maxProperties"], "maxProperties", path, tool_name)
            if len(value) > max_props:
                raise _schema_error(
                    f"Argument '{path}' for tool '{tool_name}' exceeds maxProperties",
                    tool_name,
                    path,
                )
        dep_required: dict[str, Any] = {}
        for dep_kw in ("dependencies", "dependentRequired"):
            raw_deps = schema.get(dep_kw)
            if isinstance(raw_deps, Mapping):
                dep_required.update({k: v for k, v in raw_deps.items() if isinstance(v, list)})
        for trigger, needed in dep_required.items():
            if trigger in value:
                missing = [n for n in needed if n not in value]
                if missing:
                    raise PolicyViolationError(
                        f"Argument '{trigger}' for tool '{tool_name}' requires {missing}",
                        data={"tool": tool_name, "path": path, "missing_argument": missing[0]},
                    )
        for dep_kw in ("dependencies", "dependentSchemas"):
            raw_dep_schemas = schema.get(dep_kw)
            if isinstance(raw_dep_schemas, Mapping):
                for trigger, dep_schema in raw_dep_schemas.items():
                    if trigger in value and isinstance(dep_schema, (Mapping, bool)):
                        _validate_value_against_schema(
                            value, dep_schema, path, tool_name, root=root, _depth=depth
                        )
        names_schema = schema.get("propertyNames")
        if isinstance(names_schema, (Mapping, bool)):
            for key in value:
                key_path = f"{path}.{key}" if path else str(key)
                _validate_value_against_schema(
                    key, names_schema, key_path, tool_name, root=root, _depth=depth
                )
        addl = schema.get("additionalProperties")
        if addl is False:
            extra_keys = sorted(
                k
                for k in value
                if k not in props_map and not any(c.search(k) for c, _ in compiled_patterns)
            )
            if extra_keys:
                raise PolicyViolationError(
                    f"Unexpected argument(s) {extra_keys} for tool '{tool_name}' (additionalProperties=false)",
                    data={"tool": tool_name, "unexpected_arguments": extra_keys},
                )
        for key, item_val in value.items():
            sub_path = f"{path}.{key}" if path else str(key)
            matched = False
            if key in props_map:
                matched = True
                _validate_value_against_schema(
                    item_val, props_map[key], sub_path, tool_name, root=root, _depth=depth
                )
            for compiled, sub in compiled_patterns:
                if compiled.search(key):
                    matched = True
                    _validate_value_against_schema(
                        item_val, sub, sub_path, tool_name, root=root, _depth=depth
                    )
            if not matched and isinstance(addl, Mapping):
                _validate_value_against_schema(
                    item_val, addl, sub_path, tool_name, root=root, _depth=depth
                )

    if isinstance(value, list):
        if "minItems" in schema:
            min_items = _parse_schema_int_bound(schema["minItems"], "minItems", path, tool_name)
            if len(value) < min_items:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' has fewer items than minItems",
                    data={"tool": tool_name, "path": path},
                )
        if "maxItems" in schema:
            max_items = _parse_schema_int_bound(schema["maxItems"], "maxItems", path, tool_name)
            if len(value) > max_items:
                raise PolicyViolationError(
                    f"Argument '{path}' for tool '{tool_name}' exceeds maxItems",
                    data={"tool": tool_name, "path": path},
                )
        if schema.get("uniqueItems") is True:
            seen: set[str] = set()
            for item in value:
                key = _json_unique_key(item)
                if key in seen:
                    raise _schema_error(
                        f"Argument '{path}' for tool '{tool_name}' has duplicate items (uniqueItems)",
                        tool_name,
                        path,
                    )
                seen.add(key)
        prefix = schema.get("prefixItems")
        items_schema = schema.get("items")
        if isinstance(items_schema, list):  # draft-07 tuple form
            prefix, rest_schema = items_schema, schema.get("additionalItems", True)
        else:
            rest_schema = items_schema if items_schema is not None else True
        positional = prefix if isinstance(prefix, list) else []
        for idx, item in enumerate(value):
            item_schema = positional[idx] if idx < len(positional) else rest_schema
            if item_schema is True:
                continue
            _validate_value_against_schema(
                item, item_schema, f"{path}[{idx}]", tool_name, root=root, _depth=depth
            )
        if "contains" in schema:
            hits = sum(
                1
                for idx, item in enumerate(value)
                if _schema_passes(item, schema["contains"], f"{path}[{idx}]", tool_name, root, depth)
            )
            min_c = (
                _parse_schema_int_bound(schema["minContains"], "minContains", path, tool_name)
                if "minContains" in schema
                else 1
            )
            if hits < min_c:
                raise _schema_error(
                    f"Argument '{path}' for tool '{tool_name}' does not satisfy contains",
                    tool_name,
                    path,
                )
            if "maxContains" in schema:
                max_c = _parse_schema_int_bound(schema["maxContains"], "maxContains", path, tool_name)
                if hits > max_c:
                    raise _schema_error(
                        f"Argument '{path}' for tool '{tool_name}' exceeds maxContains",
                        tool_name,
                        path,
                    )


@dataclass(frozen=True, slots=True)
class DriftItem:
    """Single detected schema drift, unpinned primitive, shadowing, or homoglyph collision."""

    kind: str  # "tool" | "resource" | "prompt" | "discover" | "homoglyph" | "shadowing"
    name: str
    field: str
    expected_sha256: str | None
    actual_sha256: str | None
    expected_preview: str | None = None
    actual_preview: str | None = None


def _format_stdio_target_for_hint(endpoint_or_cmd: str | Sequence[str] | None) -> str:
    if endpoint_or_cmd is None:
        return '"<command>"'
    if isinstance(endpoint_or_cmd, str):
        stripped = endpoint_or_cmd.strip()
        if not stripped:
            return '"<command>"'
        if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {"'", '"'}:
            stripped = stripped[1:-1].strip()
        return f'"{stripped}"'
    inner_tokens = [
        f"'{part}'" if (" " in str(part) or "\t" in str(part)) else str(part)
        for part in endpoint_or_cmd
    ]
    return '"' + " ".join(inner_tokens) + '"'


def format_pin_command_hint(
    server_id: str,
    endpoint_or_cmd: str | Sequence[str] | None,
    lockfile_path: Path,
    *,
    stdio: bool | None = None,
) -> str:
    """Build an explicit, copy-pasteable `mcp-parity pin` command string."""
    is_stdio = stdio
    if is_stdio is None:
        if isinstance(endpoint_or_cmd, str):
            low = endpoint_or_cmd.strip().lower()
            is_stdio = not (low.startswith("http://") or low.startswith("https://"))
        elif endpoint_or_cmd is not None:
            is_stdio = True
        else:
            is_stdio = False

    tokens = ["mcp-parity", "pin"]
    if is_stdio:
        tokens.append("--stdio")
    if server_id and server_id != "default":
        tokens.extend(["--server-id", server_id])
    lock_str = str(lockfile_path)
    if lock_str != "mcp-parity.lock.json":
        tokens.extend(["--lockfile", f'"{lock_str}"'])
    if is_stdio:
        tokens.append(_format_stdio_target_for_hint(endpoint_or_cmd))
    else:
        target_url = (
            str(endpoint_or_cmd).strip() if endpoint_or_cmd else "http://<host>:<port>/mcp"
        )
        tokens.append(f'"{target_url}"')
    return " ".join(tokens)


@dataclass(frozen=True, slots=True)
class VerificationReport:
    """Result of verifying or pinning a server capability/catalog response."""

    server_id: str
    verified: bool
    newly_pinned: bool
    drift_items: tuple[DriftItem, ...] = ()
    ttl_expired: bool = False


def resource_template_digest_map(
    server_id: str, templates: Any
) -> tuple[dict[str, str], list[DriftItem]]:
    """Digest resource templates keyed by ``uriTemplate`` (finding B, 0.2.3).

    Returns the digest map and a shadowing drift item for every key that appears twice.
    """
    if templates is None:
        return {}, []
    if not isinstance(templates, list):
        raise SchemaDriftError(
            f"Malformed resource templates for server '{server_id}': expected a list",
            data={"server_id": server_id, "reason": "invalid_resource_templates"},
        )
    digests: dict[str, str] = {}
    duplicates: list[DriftItem] = []
    seen_dup: set[str] = set()
    for tmpl in templates:
        if not isinstance(tmpl, Mapping):
            raise SchemaDriftError(
                f"Malformed resource template entry for server '{server_id}'",
                data={"server_id": server_id, "reason": "invalid_resource_template"},
            )
        key = tmpl.get("uriTemplate")
        if not isinstance(key, str) or not key.strip():
            key = tmpl.get("uri")
        if not isinstance(key, str) or not key.strip():
            raise SchemaDriftError(
                f"Resource template without uriTemplate for server '{server_id}'",
                data={"server_id": server_id, "reason": "invalid_resource_template"},
            )
        if key in digests:
            if key not in seen_dup:
                seen_dup.add(key)
                key_hash = sha256_jcs(key)
                duplicates.append(
                    DriftItem(
                        kind="shadowing",
                        name=key,
                        field="duplicate_name",
                        expected_sha256=key_hash,
                        actual_sha256=key_hash,
                        expected_preview=key,
                        actual_preview=key,
                    )
                )
            continue
        digests[key] = sha256_jcs(tmpl)
    return digests, duplicates


_PROMPT_ARG_MASK_MIN_LEN = 3
_PROMPT_ARG_MASK_MAX_ARGS = 64


def _mask_prompt_arguments(payload: Any, arguments: dict[str, Any] | None) -> Any:
    """Replace the request's argument values inside a prompts/get result with fixed placeholders.

    Values shorter than 3 characters are left alone so a one-letter argument cannot blank out the
    template; longer values are replaced longest first. With no usable argument the payload is
    returned unchanged, so its digest equals the 0.2.2 digest.
    """
    if not isinstance(arguments, dict) or not arguments:
        return payload
    pairs: list[tuple[str, str]] = []
    for name, value in list(arguments.items())[:_PROMPT_ARG_MASK_MAX_ARGS]:
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (str, int, float)):
            text = str(value)
            if len(text) >= _PROMPT_ARG_MASK_MIN_LEN:
                pairs.append((text, f"{{{{mcp-parity:arg:{name}}}}}"))
    if not pairs:
        return payload
    pairs.sort(key=lambda p: len(p[0]), reverse=True)

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            for text, placeholder in pairs:
                if text in node:
                    node = node.replace(text, placeholder)
            return node
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {key: _walk(val) for key, val in node.items()}
        return node

    return _walk(payload)


def merge_resource_template_digests(
    server_id: str, embedded: Any, listed: Any
) -> tuple[dict[str, str], list[DriftItem]]:
    """Digest templates embedded in resources/list and returned by resources/templates/list.

    The same template may appear in both; a key whose two definitions differ is reported.
    """
    embedded_map, drift = resource_template_digest_map(server_id, embedded)
    listed_map, listed_dups = resource_template_digest_map(server_id, listed)
    drift.extend(listed_dups)
    merged = dict(embedded_map)
    for key, sha in listed_map.items():
        prior = merged.get(key)
        if prior is not None and not safe_compare_digest(prior, sha):
            drift.append(
                DriftItem(
                    kind="shadowing",
                    name=key,
                    field="conflicting_template",
                    expected_sha256=prior,
                    actual_sha256=sha,
                    expected_preview=prior[:16],
                    actual_preview=sha[:16],
                )
            )
        merged[key] = sha
    return merged, drift


PROMPT_GET_ALL_ARGS_SUFFIX = "#all-args"


def prompt_argument_placeholder(name: str) -> str:
    """Placeholder that runtime masking puts where an argument value appeared in a prompt body."""
    return f"{{{{mcp-parity:arg:{name}}}}}"


def prompt_get_pin_digest(result: Mapping[str, Any], arguments: dict[str, Any] | None) -> str:
    """Digest of a prompts/get body as runtime verification computes it (cache fields dropped,
    argument values masked)."""
    clean = {k: v for k, v in result.items() if k not in {"ttlMs", "cacheScope"}}
    return sha256_jcs(_mask_prompt_arguments(clean, arguments))


class SchemaLockManager:
    """TOFU/Strict cryptographic schema pinning, ttlMs freshness, and runtime argument validation."""

    def __init__(
        self,
        config: SchemaLockConfig,
        store: SchemaLockStore,
        *,
        clock: Any | None = None,
        discover_tools_fn: Callable[[str], Mapping[str, Any]] | None = None,
        sanitize_tools_fn: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        allow_initial_pin: bool = False,
    ) -> None:
        self._config = config
        self._store = store
        self._clock = clock
        self._discover_tools_fn = discover_tools_fn
        self._sanitize_tools_fn = sanitize_tools_fn
        self._transport_bound_discover_fn: Callable[[str], Mapping[str, Any]] | None = None
        self._endpoint_or_cmd_hint: str | Sequence[str] | None = None
        self._stdio_hint: bool | None = None
        self._discovery_pipeline: Any | None = None
        self._allow_initial_pin = bool(allow_initial_pin) or bool(
            getattr(store, "_allow_initial_pin", False)
        )
        effective_implicit_tofu = bool(getattr(config, "allow_implicit_tofu", False)) or bool(
            getattr(store, "_allow_implicit_tofu", False)
        )
        if hasattr(self._store, "configure_policy"):
            try:
                self._store.configure_policy(
                    require_lock_key=config.require_lock_key,
                    missing_lockfile_policy=config.missing_lockfile_policy,
                    allow_initial_pin=self._allow_initial_pin,
                    allow_implicit_tofu=effective_implicit_tofu,
                )
            except TypeError:
                self._store.configure_policy(
                    require_lock_key=config.require_lock_key,
                    missing_lockfile_policy=config.missing_lockfile_policy,
                )
        self._state_lock = threading.RLock()
        self._call_counts: dict[str, int] = {}
        self._ttl_deadlines: dict[tuple[str, str, str], int] = {}
        self._empty_tools_pinned: set[str] = set()
        self._empty_resources_pinned: set[str] = set()
        self._empty_prompts_pinned: set[str] = set()
        self._strict_pin_rejected: dict[str, set[str]] = {}
        # Legacy InitializeResult digests seen before this server's 2025-era catalogs were pinned;
        # the first catalog pin for that era stores the digest alongside (same trust-on-first-use moment).
        self._observed_initialize: dict[str, str] = {}

        if getattr(self._store, "path", None) is not None and self._store.path.exists():
            with contextlib.suppress(SchemaDriftError, OSError):
                self._sync_pinned_flags_from_doc(self._store.load_readonly())

        if os.environ.get("MCP_PARITY_ALLOW_IMPLICIT_TOFU", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }:
            warnings.warn(
                "SECURITY WARNING: Environment variable MCP_PARITY_ALLOW_IMPLICIT_TOFU is ignored; "
                "implicit TOFU pinning can only be enabled via explicit config "
                "(allow_implicit_tofu = true) or CLI (--allow-implicit-tofu).",
                UserWarning,
                stacklevel=2,
            )

        if not self._allow_initial_pin and self._is_implicit_tofu_enabled():
            warnings.warn(
                "SECURITY WARNING: Implicit TOFU mode is enabled via explicit opt-in; "
                "first-contact schemas will be trusted without prior `mcp-parity pin`.",
                UserWarning,
                stacklevel=2,
            )

    def _sync_pinned_flags_from_doc(self, doc: LockfileDocument | None) -> None:
        if doc is None:
            return
        with self._state_lock:
            for sid, entry in doc.servers.items():
                if entry.tools_pinned and not entry.tools:
                    self._empty_tools_pinned.add(sid)
                if entry.resources_pinned and not entry.resources:
                    self._empty_resources_pinned.add(sid)
                non_get_prompts = {
                    k: v for k, v in entry.prompts.items() if not k.startswith("get:")
                }
                if entry.prompts_pinned and not non_get_prompts:
                    self._empty_prompts_pinned.add(sid)

    def _is_implicit_tofu_enabled(self) -> bool:
        if self._allow_initial_pin:
            return True
        if bool(getattr(self._config, "allow_implicit_tofu", False)):
            return True
        if bool(getattr(self._store, "_allow_implicit_tofu", False)):
            return True
        if self._config.missing_lockfile_policy != MissingLockfilePolicy.STRICT:
            return True
        return False

    def _check_initial_pin_allowed(
        self,
        doc: LockfileDocument | None,
        entry: PinnedServerEntry | None,
        server_id: str,
        *,
        ttl_expired: bool = False,
        endpoint_or_cmd: str | None = None,
    ) -> VerificationReport | None:
        hint_cmd = format_pin_command_hint(server_id, endpoint_or_cmd, self._store.path)
        if doc is None and not self._is_implicit_tofu_enabled():
            raise SchemaDriftError(
                f"Lockfile '{self._store.path}' does not exist and implicit TOFU is disabled under policy='strict'. "
                f"Run '{hint_cmd}' first (or pass --allow-implicit-tofu).",
                data={
                    "path": str(self._store.path),
                    "server_id": server_id,
                    "reason": "lockfile_missing",
                    "pin_command": hint_cmd,
                },
            )
        if (
            entry is None
            and not self._allow_initial_pin
            and hasattr(self._store, "find_server_other_lockfile")
        ):
            other_lock = self._store.find_server_other_lockfile(server_id)
            if other_lock is not None:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=(
                        DriftItem(
                            kind="discover",
                            name=server_id,
                            field="lockfile_path_mismatch",
                            expected_sha256=None,
                            actual_sha256=None,
                            expected_preview=other_lock,
                            actual_preview=str(self._store.path.resolve()),
                        ),
                    ),
                    ttl_expired=ttl_expired,
                )
        return None

    def _runtime_pin_blocked(
        self,
        entry: PinnedServerEntry | None,
        *,
        kind: str,
        name: str,
        server_id: str,
        endpoint_or_cmd: str | None,
        ttl_expired: bool = False,
    ) -> VerificationReport | None:
        """Refuse a pin taken while the proxy runs when implicit TOFU is off (finding C, 0.2.3).

        In explicit-pin-only mode (the default) a server that has a lockfile entry may not add
        new pins at runtime: a prompts/get body or a catalog that `mcp-parity pin` did not record
        is blocked until the operator pins it. ``[schema_lock] allow_runtime_prompt_pins = true``
        restores the old behaviour for prompt bodies only.
        """
        if entry is None or self._is_implicit_tofu_enabled():
            return None
        if kind == "prompt" and bool(getattr(self._config, "allow_runtime_prompt_pins", False)):
            return None
        return VerificationReport(
            server_id=server_id,
            verified=False,
            newly_pinned=False,
            drift_items=(
                DriftItem(
                    kind=kind,
                    name=name,
                    field="runtime_pin_blocked",
                    expected_sha256=None,
                    actual_sha256=None,
                    actual_preview=format_pin_command_hint(
                        server_id, endpoint_or_cmd, self._store.path
                    ),
                ),
            ),
            ttl_expired=ttl_expired,
        )

    def _now_ms(self) -> int:
        if self._clock is not None:
            return int(self._clock.monotonic_ms())
        return int(time.monotonic() * 1000)

    @staticmethod
    def _resolve_trusted_caller_id(trusted_scope_key: str | None) -> str | None:
        if isinstance(trusted_scope_key, str) and trusted_scope_key.strip():
            return trusted_scope_key.strip()
        base_mod = sys.modules.get("mcp_parity.transport.base")
        if base_mod is not None:
            ctx_var = getattr(base_mod, "_CURRENT_SCAN_CLIENT_KEY", None)
            if ctx_var is not None:
                ctx_val = ctx_var.get(None)
                if isinstance(ctx_val, str) and ctx_val.strip():
                    return ctx_val.strip()
        return None

    def _ttl_scope_key_for_catalog(
        self, raw_scope: Any, trusted_scope_key: str | None
    ) -> str:
        server_scope = (
            str(raw_scope).strip()
            if isinstance(raw_scope, str) and raw_scope.strip()
            else "default"
        )
        if server_scope == "private":
            caller_id = self._resolve_trusted_caller_id(trusted_scope_key) or "__anonymous_private__"
            return f"private:{caller_id}"
        return server_scope

    def _prepare_ttl_check(
        self,
        server_id: str,
        method: str,
        result: Mapping[str, Any],
        trusted_scope_key: str | None,
    ) -> tuple[bool, int | None, str]:
        """Evaluate prior TTL expiration and parse bounded ttlMs/scope without mutating state."""
        ttl_expired = self._is_ttl_expired(
            server_id, method=method, trusted_scope_key=trusted_scope_key
        )
        safe_ttl = _parse_safe_ttl_ms(result.get("ttlMs"), warn=True)
        ttl_scope_key = self._ttl_scope_key_for_catalog(
            result.get("cacheScope"), trusted_scope_key
        )
        return ttl_expired, safe_ttl, ttl_scope_key

    def _record_ttl_deadline(
        self,
        server_id: str,
        *,
        method: str,
        scope_key: str,
        safe_ttl: int | None,
        trusted_scope_key: str | None = None,
        pinned_ttl: int | None = None,
    ) -> None:
        effective_ttl = safe_ttl
        if (
            effective_ttl is None
            and isinstance(pinned_ttl, int)
            and not isinstance(pinned_ttl, bool)
            and pinned_ttl > 0
        ):
            effective_ttl = min(pinned_ttl, _MAX_SAFE_TTL_MS)

        with self._state_lock:
            if effective_ttl is None:
                self._ttl_deadlines.pop((server_id, method, scope_key), None)
                if scope_key in {"public", "default"}:
                    self._ttl_deadlines.pop((server_id, method, "public"), None)
                    self._ttl_deadlines.pop((server_id, method, "default"), None)
                if not scope_key.startswith("private:"):
                    caller_id = self._resolve_trusted_caller_id(trusted_scope_key)
                    if caller_id is not None:
                        self._ttl_deadlines.pop((server_id, method, f"private:{caller_id}"), None)
                return

            now = self._now_ms()
            self._ttl_deadlines[(server_id, method, scope_key)] = now + effective_ttl
            if scope_key == "public":
                self._ttl_deadlines.pop((server_id, method, "default"), None)
            elif scope_key == "default":
                self._ttl_deadlines.pop((server_id, method, "public"), None)
            if not scope_key.startswith("private:"):
                caller_id = self._resolve_trusted_caller_id(trusted_scope_key)
                if caller_id is not None:
                    self._ttl_deadlines.pop((server_id, method, f"private:{caller_id}"), None)

    def invalidate_catalog_ttl(self, server_id: str, method: str = "tools/list") -> None:
        """Mark cached catalog TTL as immediately expired (e.g. on list_changed notifications)."""
        with self._state_lock:
            expired_ts = self._now_ms() - 1
            existing_keys = [
                key
                for key in self._ttl_deadlines
                if key[0] == server_id and key[1] == method
            ]
            for key in existing_keys:
                self._ttl_deadlines[key] = expired_ts
            if not existing_keys:
                self._ttl_deadlines[(server_id, method, "default")] = expired_ts

    def _is_ttl_expired(
        self,
        server_id: str,
        cache_scope: str | None = None,
        *,
        method: str = "tools/list",
        trusted_scope_key: str | None = None,
    ) -> bool:
        # Untrusted client cacheScope hints must never suppress or narrow expired TTL checks.
        _ = cache_scope
        caller_id = self._resolve_trusted_caller_id(trusted_scope_key) or "__anonymous_private__"
        private_scope_key = f"private:{caller_id}"
        with self._state_lock:
            now = self._now_ms()
            method_entries = [
                (scope_key, deadline)
                for (sid, meth, scope_key), deadline in self._ttl_deadlines.items()
                if sid == server_id and meth == method
            ]
            if not method_entries:
                return False
            applicable_deadlines = [
                deadline
                for scope_key, deadline in method_entries
                if not scope_key.startswith("private:") or scope_key == private_scope_key
            ]
            if not applicable_deadlines:
                # Only other principals'/sessions' private TTLs exist; fail closed for this caller.
                return True
            return any(now >= deadline for deadline in applicable_deadlines)

    @staticmethod
    def _strip_cache_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in payload.items() if k not in {"ttlMs", "cacheScope"}}

    @staticmethod
    def _ensure_doc(doc: LockfileDocument | None, pin_mode: PinMode) -> LockfileDocument:
        if doc is not None:
            return doc
        return LockfileDocument(generated_at=_utc_now_iso(), pin_mode=pin_mode)

    @staticmethod
    def _refresh_aggregate(entry: PinnedServerEntry) -> None:
        entry.aggregate_sha256 = compute_server_aggregate_sha256(
            discover_sha256=entry.discover_sha256,
            tools=entry.tools,
            resources=entry.resources,
            prompts=entry.prompts,
            tools_pinned=entry.tools_pinned,
            resources_pinned=entry.resources_pinned,
            prompts_pinned=entry.prompts_pinned,
            optional_tools=dict(getattr(entry, "optional_tools", {}) or {}) or None,
            protocol_variants=entry.protocol_variants,
            initialize_sha256=entry.initialize_sha256,
            resource_templates=getattr(entry, "resource_templates", None),
        )

    @staticmethod
    def _is_legacy_protocol(protocol_version: str | None) -> bool:
        return bool(protocol_version and protocol_version in LEGACY_HANDSHAKE_VERSIONS)

    @staticmethod
    def _resolve_era_container(
        entry: PinnedServerEntry | None, protocol_version: str | None
    ) -> PinnedServerEntry | ProtocolEraPin | None:
        if entry is None:
            return None
        if protocol_version and protocol_version in entry.protocol_variants:
            return entry.protocol_variants[protocol_version]
        if (
            protocol_version in LEGACY_HANDSHAKE_VERSIONS
            and LEGACY_PROTOCOL_VERSION in entry.protocol_variants
        ):
            return entry.protocol_variants[LEGACY_PROTOCOL_VERSION]
        return entry

    def _resolve_pin_target_for_catalog(
        self,
        entry: PinnedServerEntry | None,
        protocol_version: str | None,
    ) -> tuple[PinnedServerEntry | ProtocolEraPin | None, str | None]:
        """Resolve verification container and legacy era slot for catalog verify/TOFU pinning."""
        if entry is None:
            era_key = LEGACY_PROTOCOL_VERSION if self._is_legacy_protocol(protocol_version) else None
            return None, era_key
        if protocol_version and protocol_version in entry.protocol_variants:
            return entry.protocol_variants[protocol_version], protocol_version
        if self._is_legacy_protocol(protocol_version):
            if LEGACY_PROTOCOL_VERSION in entry.protocol_variants:
                return entry.protocol_variants[LEGACY_PROTOCOL_VERSION], LEGACY_PROTOCOL_VERSION
            if self._config.pin_mode == PinMode.TOFU and self._is_implicit_tofu_enabled():
                return None, LEGACY_PROTOCOL_VERSION
        return entry, None

    @staticmethod
    def _iter_other_era_containers(
        entry: PinnedServerEntry | None,
        target_era_key: str | None,
    ) -> list[tuple[bool, PinnedServerEntry | ProtocolEraPin]]:
        if entry is None:
            return []
        if target_era_key is None:
            return [(False, vp) for vp in entry.protocol_variants.values()]
        others: list[tuple[bool, PinnedServerEntry | ProtocolEraPin]] = [(True, entry)]
        for ver_key, vp in entry.protocol_variants.items():
            if ver_key != target_era_key:
                others.append((False, vp))
        return others

    def _container_has_any_pin(
        self,
        container: PinnedServerEntry | ProtocolEraPin,
        server_id: str,
        *,
        is_root: bool,
    ) -> bool:
        if container.discover_sha256 is not None:
            return True
        if (
            container.tools_pinned
            or bool(container.tools)
            or bool(getattr(container, "optional_tools", None))
        ):
            return True
        if container.resources_pinned or bool(container.resources):
            return True
        if container.prompts_pinned or bool(container.prompts):
            return True
        if is_root and (
            server_id in self._empty_tools_pinned
            or server_id in self._empty_resources_pinned
            or server_id in self._empty_prompts_pinned
        ):
            return True
        return False

    def _entry_has_other_era_pinned(
        self,
        entry: PinnedServerEntry | None,
        target_era_key: str | None,
        server_id: str,
        *,
        protocol_version: str | None = None,
    ) -> bool:
        if entry is None:
            return False
        for is_root_c, other_c in self._iter_other_era_containers(entry, target_era_key):
            if self._container_has_any_pin(other_c, server_id, is_root=is_root_c):
                return True
        if (
            target_era_key is None
            and self._is_legacy_protocol(protocol_version)
            and self._container_has_any_pin(entry, server_id, is_root=True)
        ):
            return True
        return False

    def _unpinned_protocol_era_report(
        self,
        *,
        kind: str,
        name: str,
        server_id: str,
        endpoint_or_cmd: str,
        ttl_expired: bool = False,
        actual_sha256: str | None = None,
    ) -> VerificationReport:
        return VerificationReport(
            server_id=server_id,
            verified=False,
            newly_pinned=False,
            drift_items=(
                DriftItem(
                    kind=kind,
                    name=name,
                    field="unpinned_protocol_era",
                    expected_sha256=None,
                    actual_sha256=actual_sha256,
                    actual_preview=format_pin_command_hint(
                        server_id, endpoint_or_cmd, self._store.path
                    ),
                ),
            ),
            ttl_expired=ttl_expired,
        )

    @staticmethod
    def _resolve_paginated_page_mode(
        server_id: str,
        method: str,
        payload: Mapping[str, Any],
        is_paginated_page: bool,
    ) -> bool:
        raw_cursor = payload.get("nextCursor")
        if raw_cursor is not None and not isinstance(raw_cursor, str):
            raise SchemaDriftError(
                f"Malformed {method} payload for server '{server_id}': 'nextCursor' must be a string",
                data={"server_id": server_id, "reason": "invalid_next_cursor"},
            )
        return bool(is_paginated_page or (isinstance(raw_cursor, str) and bool(raw_cursor.strip())))

    def _diff_tools_against_pin(
        self,
        target_pin: PinnedServerEntry | ProtocolEraPin,
        incoming_digests: Mapping[str, PinnedToolDigest],
        *,
        initial_drift: Sequence[DriftItem] = (),
        allow_subset: bool = False,
    ) -> list[DriftItem]:
        drift_items: list[DriftItem] = list(initial_drift)
        for pinned_name, pinned_digest in target_pin.tools.items():
            actual_digest = incoming_digests.get(pinned_name)
            if actual_digest is None:
                if not allow_subset:
                    drift_items.append(
                        DriftItem(
                            kind="tool",
                            name=pinned_name,
                            field="missing",
                            expected_sha256=pinned_digest.sha256,
                            actual_sha256=None,
                            expected_preview=pinned_name,
                            actual_preview=None,
                        )
                    )
                continue
            if not safe_compare_digest(pinned_digest.sha256, actual_digest.sha256):
                drift_items.extend(
                    self._diff_tool_digests(pinned_name, pinned_digest, actual_digest)
                )

        opt_tools_map = getattr(target_pin, "optional_tools", None) or {}
        for inc_name, inc_digest in incoming_digests.items():
            if inc_name not in target_pin.tools:
                opt_pinned = opt_tools_map.get(inc_name)
                if opt_pinned is not None:
                    if not safe_compare_digest(opt_pinned.sha256, inc_digest.sha256):
                        drift_items.extend(
                            self._diff_tool_digests(inc_name, opt_pinned, inc_digest)
                        )
                    continue
                drift_items.append(
                    DriftItem(
                        kind="tool",
                        name=inc_name,
                        field="added",
                        expected_sha256=None,
                        actual_sha256=inc_digest.sha256,
                        expected_preview=None,
                        actual_preview=inc_name,
                    )
                )
        return drift_items

    @staticmethod
    def _diff_digest_map(
        kind: str,
        existing_map: Mapping[str, str],
        incoming_map: Mapping[str, str],
        *,
        allow_subset: bool = False,
    ) -> list[DriftItem]:
        drift_items: list[DriftItem] = []
        for name, expected_sha in existing_map.items():
            actual_sha = incoming_map.get(name)
            if actual_sha is None:
                if not allow_subset:
                    drift_items.append(
                        DriftItem(
                            kind=kind,
                            name=name,
                            field="missing",
                            expected_sha256=expected_sha,
                            actual_sha256=None,
                        )
                    )
            elif not safe_compare_digest(expected_sha, actual_sha):
                drift_items.append(
                    DriftItem(
                        kind=kind,
                        name=name,
                        field=kind,
                        expected_sha256=expected_sha,
                        actual_sha256=actual_sha,
                        expected_preview=expected_sha[:16],
                        actual_preview=actual_sha[:16],
                    )
                )
        for name, actual_sha in incoming_map.items():
            if name not in existing_map:
                drift_items.append(
                    DriftItem(
                        kind=kind,
                        name=name,
                        field="added",
                        expected_sha256=None,
                        actual_sha256=actual_sha,
                    )
                )
        return drift_items

    @staticmethod
    def _ensure_pin_container(
        doc: LockfileDocument,
        server_id: str,
        endpoint_or_cmd: str,
        era_key: str | None,
    ) -> tuple[PinnedServerEntry, PinnedServerEntry | ProtocolEraPin]:
        entry = doc.servers.get(server_id)
        if entry is None:
            entry = PinnedServerEntry(endpoint_or_cmd=endpoint_or_cmd, aggregate_sha256="")
            doc.servers[server_id] = entry
        if era_key is None:
            return entry, entry
        era_pin = entry.protocol_variants.get(era_key)
        if era_pin is None:
            era_pin = ProtocolEraPin(aggregate_sha256="")
            entry.protocol_variants[era_key] = era_pin
        return entry, era_pin

    def _finalize_pin_container(
        self,
        doc: LockfileDocument,
        entry: PinnedServerEntry,
        container: PinnedServerEntry | ProtocolEraPin,
    ) -> None:
        self._attach_observed_initialize(doc, entry, container)
        if isinstance(container, ProtocolEraPin):
            container.aggregate_sha256 = compute_server_aggregate_sha256(
                discover_sha256=container.discover_sha256,
                tools=container.tools,
                resources=container.resources,
                prompts=container.prompts,
                tools_pinned=container.tools_pinned,
                resources_pinned=container.resources_pinned,
                prompts_pinned=container.prompts_pinned,
                optional_tools=getattr(container, "optional_tools", None) or None,
                initialize_sha256=container.initialize_sha256,
                resource_templates=getattr(container, "resource_templates", None),
            )
        self._refresh_aggregate(entry)
        self._store.save_atomic(doc)

    @staticmethod
    def _is_legacy_initialize_container(
        entry: PinnedServerEntry,
        container: PinnedServerEntry | ProtocolEraPin,
    ) -> bool:
        if container is entry:
            # The root slot holds 2025-era pins only when it has no server/discover pin.
            return entry.discover_sha256 is None
        return any(
            vp is container and ver in LEGACY_HANDSHAKE_VERSIONS
            for ver, vp in entry.protocol_variants.items()
        )

    def _attach_observed_initialize(
        self,
        doc: LockfileDocument,
        entry: PinnedServerEntry,
        container: PinnedServerEntry | ProtocolEraPin,
    ) -> None:
        if container.initialize_sha256 is not None:
            return
        server_id = next((sid for sid, e in doc.servers.items() if e is entry), None)
        if server_id is None or not self._is_legacy_initialize_container(entry, container):
            return
        with self._state_lock:
            observed = self._observed_initialize.pop(server_id, None)
        if observed is not None:
            container.initialize_sha256 = observed

    @staticmethod
    def initialize_pin_digest(initialize_result: Mapping[str, Any]) -> str:
        """Digest the parts of a 2025-era InitializeResult that reach the client and its model.

        ``instructions`` is commonly placed in the model's system prompt and ``capabilities``
        decides which primitives the client will use, so both are pinned. ``serverInfo`` is pinned
        except for ``version``, which servers bump on every release without changing behaviour.
        ``protocolVersion`` selects the era slot and ``_meta``/cache fields are transport noise.
        """
        server_info = initialize_result.get("serverInfo")
        if isinstance(server_info, Mapping):
            server_info = {k: v for k, v in server_info.items() if k != "version"}
        return sha256_jcs(
            {
                "instructions": initialize_result.get("instructions"),
                "capabilities": initialize_result.get("capabilities"),
                "serverInfo": server_info,
            }
        )

    def verify_or_pin_initialize(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        initialize_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,  # noqa: ARG002
    ) -> VerificationReport:
        """Verify a 2025-era InitializeResult against its pin, filling an empty pin on first sight.

        Lockfiles written before 0.2.2 have no initialize digest. The first session that sees the
        server after the upgrade records it (``newly_pinned=True``); any later change is drift and
        handled like any other catalog drift (KILL in tofu/strict, AUDIT in audit mode). Sessions on
        a server whose 2025-era catalogs are not pinned yet only remember the digest, and the first
        catalog pin for that era stores it alongside.
        """
        raw_proto = initialize_result.get("protocolVersion")
        proto = raw_proto if isinstance(raw_proto, str) else protocol_version
        if not self._is_legacy_protocol(proto):
            # 2026-07-28 sessions pin the same fields through server/discover.
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
        actual_sha = self.initialize_pin_digest(initialize_result)

        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            entry = doc.servers.get(server_id) if doc is not None else None
            container = self._resolve_era_container(entry, proto) if entry is not None else None
            if (
                doc is None
                or entry is None
                or container is None
                or not self._is_legacy_initialize_container(entry, container)
                or not self._container_has_any_pin(container, server_id, is_root=container is entry)
            ):
                with self._state_lock:
                    self._observed_initialize[server_id] = actual_sha
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)

            expected = container.initialize_sha256
            if expected is None:
                container.initialize_sha256 = actual_sha
                self._finalize_pin_container(doc, entry, container)
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=True)

            if not safe_compare_digest(expected, actual_sha):
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=(
                        DriftItem(
                            kind="initialize",
                            name=server_id,
                            field="initialize",
                            expected_sha256=expected,
                            actual_sha256=actual_sha,
                            expected_preview=expected[:16],
                            actual_preview=actual_sha[:16],
                        ),
                    ),
                )
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)

    def check_initialize_pin(
        self,
        server_id: str,
        initialize_result: Mapping[str, Any],
        *,
        protocol_version: str | None = None,
    ) -> VerificationReport:
        """Compare a 2025-era InitializeResult with its stored pin without writing anything.

        ``verify`` uses this: unlike :meth:`verify_or_pin_initialize` it never fills an empty pin
        and never remembers the digest for a later catalog pin. A server with no stored digest
        (a lockfile from before 0.2.2, or a 2026-07-28 server) verifies as before.
        """
        raw_proto = initialize_result.get("protocolVersion")
        proto = raw_proto if isinstance(raw_proto, str) else protocol_version
        if not self._is_legacy_protocol(proto):
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
        doc = self._store.load()
        entry = doc.servers.get(server_id) if doc is not None else None
        container = self._resolve_era_container(entry, proto) if entry is not None else None
        if (
            entry is None
            or container is None
            or not self._is_legacy_initialize_container(entry, container)
            or container.initialize_sha256 is None
        ):
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
        expected = container.initialize_sha256
        actual_sha = self.initialize_pin_digest(initialize_result)
        if safe_compare_digest(expected, actual_sha):
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
        return VerificationReport(
            server_id=server_id,
            verified=False,
            newly_pinned=False,
            drift_items=(
                DriftItem(
                    kind="initialize",
                    name=server_id,
                    field="initialize",
                    expected_sha256=expected,
                    actual_sha256=actual_sha,
                    expected_preview=expected[:16],
                    actual_preview=actual_sha[:16],
                ),
            ),
        )

    def check_homoglyph_collisions(self, tool_names: list[str]) -> list[DriftItem]:
        """Detect invisible characters, confusable skeleton collisions, and exact duplicate tool names."""
        items: list[DriftItem] = []
        seen_skeletons: dict[str, str] = {}
        seen_ascii_skeletons: dict[str, str] = {}
        flagged_pairs: set[tuple[str, str, str]] = set()

        for raw_name in tool_names:
            stripped = _strip_invisible_chars(raw_name)
            skeleton = _confusable_skeleton(raw_name)
            if stripped != raw_name:
                items.append(
                    DriftItem(
                        kind="homoglyph",
                        name=raw_name,
                        field="name",
                        expected_sha256=sha256_jcs(stripped),
                        actual_sha256=sha256_jcs(raw_name),
                        expected_preview=stripped,
                        actual_preview=raw_name,
                    )
                )
            if not self._config.allow_mixed_script_tool_names:
                mixed_reason = detect_mixed_script_or_confusable_tool_name(stripped)
                if mixed_reason is not None:
                    items.append(
                        DriftItem(
                            kind="homoglyph",
                            name=raw_name,
                            field="mixed_script_name",
                            expected_sha256=sha256_jcs(skeleton),
                            actual_sha256=sha256_jcs(raw_name),
                            expected_preview=(
                                f"{skeleton} ({mixed_reason}; set [schema_lock] "
                                "allow_mixed_script_tool_names = true to allow)"
                            ),
                            actual_preview=raw_name,
                        )
                    )
            existing = seen_skeletons.get(skeleton)
            if existing is None:
                seen_skeletons[skeleton] = raw_name
            elif existing == raw_name:
                pair = ("shadowing", existing, raw_name)
                if pair not in flagged_pairs:
                    flagged_pairs.add(pair)
                    items.append(
                        DriftItem(
                            kind="shadowing",
                            name=raw_name,
                            field="duplicate_name",
                            expected_sha256=sha256_jcs(existing),
                            actual_sha256=sha256_jcs(raw_name),
                            expected_preview=existing,
                            actual_preview=raw_name,
                        )
                    )
            else:
                pair = ("homoglyph", existing, raw_name)
                if pair not in flagged_pairs:
                    flagged_pairs.add(pair)
                    items.append(
                        DriftItem(
                            kind="homoglyph",
                            name=raw_name,
                            field="name",
                            expected_sha256=sha256_jcs(existing),
                            actual_sha256=sha256_jcs(raw_name),
                            expected_preview=existing,
                            actual_preview=raw_name,
                        )
                    )
            # Second pass for ASCII look-alikes (send_email vs send_emai1 / send_emaiI).
            ascii_skeleton = _ascii_lookalike_skeleton(raw_name)
            ascii_existing = seen_ascii_skeletons.get(ascii_skeleton)
            if ascii_existing is None:
                seen_ascii_skeletons[ascii_skeleton] = raw_name
            elif ascii_existing != raw_name and (existing is None or existing == raw_name):
                pair = ("homoglyph", ascii_existing, raw_name)
                if pair not in flagged_pairs:
                    flagged_pairs.add(pair)
                    items.append(
                        DriftItem(
                            kind="homoglyph",
                            name=raw_name,
                            field="name",
                            expected_sha256=sha256_jcs(ascii_existing),
                            actual_sha256=sha256_jcs(raw_name),
                            expected_preview=ascii_existing,
                            actual_preview=raw_name,
                        )
                    )
        return items

    def _find_pinned_homoglyph_collisions(
        self,
        doc: LockfileDocument | None,
        server_id: str,
        incoming_names: list[str],
        *,
        endpoint_or_cmd: str | None = None,
    ) -> list[DriftItem]:
        pinned_by_skeleton: dict[str, list[tuple[str, str]]] = {}
        if doc is not None:
            for sid, entry in doc.servers.items():
                seen_names: set[str] = set(entry.tools.keys())
                for era_pin in entry.protocol_variants.values():
                    seen_names.update(era_pin.tools.keys())
                    seen_names.update(era_pin.optional_tools.keys())
                for pinned_name in seen_names:
                    skel = _confusable_skeleton(pinned_name)
                    pinned_by_skeleton.setdefault(skel, []).append((sid, pinned_name))

        if hasattr(self._store, "read_scoped_cross_lockfile_tools"):
            for _lp, sid, pinned_name in self._store.read_scoped_cross_lockfile_tools():
                skel = _confusable_skeleton(pinned_name)
                entry_pair = (sid, pinned_name)
                bucket = pinned_by_skeleton.setdefault(skel, [])
                if entry_pair not in bucket:
                    bucket.append(entry_pair)

        if not pinned_by_skeleton:
            return []

        # ASCII look-alikes (send_emaiI, send_emai1, send_ernail) next to another server's
        # pinned name. The same server's own earlier names are left to the digest diff.
        pinned_by_ascii: dict[str, list[tuple[str, str]]] = {}
        for bucket_entries in pinned_by_skeleton.values():
            for pinned_sid, pinned_name in bucket_entries:
                if pinned_sid == server_id:
                    continue
                pinned_by_ascii.setdefault(_ascii_lookalike_skeleton(pinned_name), []).append(
                    (pinned_sid, pinned_name)
                )

        collisions: list[DriftItem] = []
        seen_reported: set[tuple[str, str, str]] = set()
        for raw_name in incoming_names:
            skel = _confusable_skeleton(raw_name)
            for pinned_sid, pinned_name in pinned_by_ascii.get(_ascii_lookalike_skeleton(raw_name), []):
                if pinned_name == raw_name or _confusable_skeleton(pinned_name) == skel:
                    continue
                key = ("homoglyph", pinned_sid, raw_name)
                if key not in seen_reported:
                    seen_reported.add(key)
                    collisions.append(
                        DriftItem(
                            kind="homoglyph",
                            name=raw_name,
                            field="name",
                            expected_sha256=sha256_jcs(pinned_name),
                            actual_sha256=sha256_jcs(raw_name),
                            expected_preview=f"{pinned_sid}:{pinned_name}",
                            actual_preview=raw_name,
                        )
                    )
            for pinned_sid, pinned_name in pinned_by_skeleton.get(skel, []):
                if pinned_name != raw_name:
                    key = ("homoglyph", pinned_sid, raw_name)
                    if key not in seen_reported:
                        seen_reported.add(key)
                        collisions.append(
                            DriftItem(
                                kind="homoglyph",
                                name=raw_name,
                                field="name",
                                expected_sha256=sha256_jcs(pinned_name),
                                actual_sha256=sha256_jcs(raw_name),
                                expected_preview=f"{pinned_sid}:{pinned_name}"
                                if pinned_sid != server_id
                                else pinned_name,
                                actual_preview=raw_name,
                            )
                        )
                elif pinned_sid != server_id and not self._config.allow_cross_server_same_name:
                    key = ("shadowing", pinned_sid, raw_name)
                    if key not in seen_reported:
                        seen_reported.add(key)
                        collisions.append(
                            DriftItem(
                                kind="shadowing",
                                name=raw_name,
                                field="name",
                                expected_sha256=sha256_jcs(pinned_name),
                                actual_sha256=sha256_jcs(raw_name),
                                expected_preview=f"{pinned_sid}:{pinned_name}",
                                actual_preview=f"{server_id}:{raw_name}",
                            )
                        )
        return collisions

    def verify_or_pin_discover(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        discover_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
    ) -> VerificationReport:
        """Verify or TOFU-pin server/discover (or legacy initialize) response."""
        ttl_expired, safe_ttl, ttl_scope_key = self._prepare_ttl_check(
            server_id, "server/discover", discover_result, trusted_scope_key
        )
        raw_discover_tools = discover_result.get("tools")
        inline_digests: dict[str, PinnedToolDigest] | None = None
        inline_homoglyphs: list[DriftItem] = []
        if isinstance(raw_discover_tools, list):
            inline_names: list[str] = []
            inline_digests = {}
            for tool in raw_discover_tools:
                if not isinstance(tool, Mapping):
                    raise SchemaDriftError(
                        f"Malformed tool entry in server/discover for server '{server_id}'",
                        data={"server_id": server_id, "reason": "invalid_tool_definition"},
                    )
                raw_name = tool.get("name")
                if not isinstance(raw_name, str) or not raw_name.strip():
                    raise SchemaDriftError(
                        f"Invalid tool name {raw_name!r} in server/discover for server '{server_id}'",
                        data={"server_id": server_id, "reason": "invalid_tool_name"},
                    )
                inline_names.append(raw_name)
                inline_digests[raw_name] = compute_tool_digest(tool)
            inline_homoglyphs = self.check_homoglyph_collisions(inline_names)

        clean_payload = self._strip_cache_fields(discover_result)
        actual_sha = sha256_jcs(clean_payload)

        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            entry = doc.servers.get(server_id) if doc is not None else None
            target_pin, target_era_key = self._resolve_pin_target_for_catalog(
                entry, protocol_version
            )

            if (
                inline_digests is not None
                and target_pin is not None
                and (bool(target_pin.tools) or target_pin.tools_pinned)
            ):
                inline_drift = self._diff_tools_against_pin(
                    target_pin,
                    inline_digests,
                    initial_drift=inline_homoglyphs,
                    allow_subset=True,
                )
                if inline_drift:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=tuple(inline_drift),
                        ttl_expired=ttl_expired,
                    )

            if entry is None or target_pin is None or target_pin.discover_sha256 is None:
                if self._config.pin_mode == PinMode.STRICT:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind="discover",
                                name=server_id,
                                field="unpinned",
                                expected_sha256=None,
                                actual_sha256=actual_sha,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                        ttl_expired=ttl_expired,
                    )

                if (
                    entry is not None
                    and not self._is_implicit_tofu_enabled()
                    and self._entry_has_other_era_pinned(
                        entry,
                        target_era_key,
                        server_id,
                        protocol_version=protocol_version,
                    )
                ):
                    return self._unpinned_protocol_era_report(
                        kind="discover",
                        name=server_id,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        ttl_expired=ttl_expired,
                        actual_sha256=actual_sha,
                    )

                if not self._allow_initial_pin and entry is not None:
                    for _is_root_c, other_c in self._iter_other_era_containers(
                        entry, target_era_key
                    ):
                        if other_c.discover_sha256 is not None and not safe_compare_digest(
                            other_c.discover_sha256, actual_sha
                        ):
                            return VerificationReport(
                                server_id=server_id,
                                verified=False,
                                newly_pinned=False,
                                drift_items=(
                                    DriftItem(
                                        kind="discover",
                                        name=server_id,
                                        field="discover",
                                        expected_sha256=other_c.discover_sha256,
                                        actual_sha256=actual_sha,
                                        expected_preview=other_c.discover_sha256[:16],
                                        actual_preview=actual_sha[:16],
                                    ),
                                ),
                                ttl_expired=ttl_expired,
                            )

                pin_guard = self._check_initial_pin_allowed(
                    doc, entry, server_id, ttl_expired=ttl_expired, endpoint_or_cmd=endpoint_or_cmd
                )
                if pin_guard is not None:
                    return pin_guard

                doc = self._ensure_doc(doc, self._config.pin_mode)
                entry, target_container = self._ensure_pin_container(
                    doc, server_id, endpoint_or_cmd, target_era_key
                )
                target_container.discover_sha256 = actual_sha
                if safe_ttl is not None:
                    target_container.ttl_ms = safe_ttl
                self._finalize_pin_container(doc, entry, target_container)
                self._record_ttl_deadline(
                    server_id,
                    method="server/discover",
                    scope_key=ttl_scope_key,
                    safe_ttl=safe_ttl,
                    trusted_scope_key=trusted_scope_key,
                    pinned_ttl=getattr(target_container, "ttl_ms", None),
                )
                return VerificationReport(
                    server_id=server_id,
                    verified=True,
                    newly_pinned=True,
                    ttl_expired=ttl_expired,
                )

            if not safe_compare_digest(target_pin.discover_sha256, actual_sha):
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=(
                        DriftItem(
                            kind="discover",
                            name=server_id,
                            field="discover",
                            expected_sha256=target_pin.discover_sha256,
                            actual_sha256=actual_sha,
                            expected_preview=target_pin.discover_sha256[:16],
                            actual_preview=actual_sha[:16],
                        ),
                    ),
                    ttl_expired=ttl_expired,
                )

            self._record_ttl_deadline(
                server_id,
                method="server/discover",
                scope_key=ttl_scope_key,
                safe_ttl=safe_ttl,
                trusted_scope_key=trusted_scope_key,
                pinned_ttl=getattr(target_pin, "ttl_ms", None),
            )
            return VerificationReport(
                server_id=server_id,
                verified=True,
                newly_pinned=False,
                ttl_expired=ttl_expired,
            )

    def verify_or_pin_tools_list(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        tools_list_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
        is_paginated_page: bool = False,
    ) -> VerificationReport:
        """Verify or TOFU-pin tools/list definitions, checking homoglyphs, shadowing, and sub-digests."""
        ttl_expired, safe_ttl, ttl_scope_key = self._prepare_ttl_check(
            server_id, "tools/list", tools_list_result, trusted_scope_key
        )
        page_mode = self._resolve_paginated_page_mode(
            server_id, "tools/list", tools_list_result, is_paginated_page
        )
        raw_tools = tools_list_result.get("tools")
        if raw_tools is None:
            raw_tools = []
        elif not isinstance(raw_tools, list):
            raise SchemaDriftError(
                f"Malformed tools/list payload for server '{server_id}': 'tools' must be a list",
                data={"server_id": server_id, "reason": "invalid_tools_list"},
            )

        incoming_names: list[str] = []
        incoming_digests: dict[str, PinnedToolDigest] = {}
        for tool in raw_tools:
            if not isinstance(tool, Mapping):
                raise SchemaDriftError(
                    f"Malformed tool entry in tools/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_tool_definition"},
                )
            raw_name = tool.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise SchemaDriftError(
                    f"Invalid tool name {raw_name!r} in tools/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_tool_name"},
                )
            incoming_names.append(raw_name)
            incoming_digests[raw_name] = compute_tool_digest(tool)

        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            had_existing_doc = doc is not None

            homoglyph_items = self.check_homoglyph_collisions(incoming_names)
            homoglyph_items.extend(
                self._find_pinned_homoglyph_collisions(
                    doc, server_id, incoming_names, endpoint_or_cmd=endpoint_or_cmd
                )
            )

            entry = doc.servers.get(server_id) if doc is not None else None
            target_pin, target_era_key = self._resolve_pin_target_for_catalog(
                entry, protocol_version
            )
            tools_already_pinned = target_pin is not None and (
                bool(target_pin.tools)
                or target_pin.tools_pinned
                or (target_pin is entry and server_id in self._empty_tools_pinned)
            )

            if not tools_already_pinned:
                if page_mode:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind="tool",
                                name=server_id,
                                field="paginated_unpinned",
                                expected_sha256=None,
                                actual_sha256=None,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                        ttl_expired=ttl_expired,
                    )
                if self._config.pin_mode == PinMode.STRICT:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind="tool",
                                name=server_id,
                                field="unpinned",
                                expected_sha256=None,
                                actual_sha256=None,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                        ttl_expired=ttl_expired,
                    )
                if (
                    entry is not None
                    and not self._is_implicit_tofu_enabled()
                    and self._entry_has_other_era_pinned(
                        entry,
                        target_era_key,
                        server_id,
                        protocol_version=protocol_version,
                    )
                ):
                    return self._unpinned_protocol_era_report(
                        kind="tools",
                        name=server_id,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        ttl_expired=ttl_expired,
                    )
                if not self._allow_initial_pin and entry is not None:
                    for is_root_c, other_c in self._iter_other_era_containers(
                        entry, target_era_key
                    ):
                        other_tools_pinned = (
                            bool(other_c.tools)
                            or other_c.tools_pinned
                            or (is_root_c and server_id in self._empty_tools_pinned)
                        )
                        if not other_tools_pinned:
                            continue
                        cross_drift = self._diff_tools_against_pin(
                            other_c, incoming_digests, initial_drift=homoglyph_items
                        )
                        if cross_drift:
                            return VerificationReport(
                                server_id=server_id,
                                verified=False,
                                newly_pinned=False,
                                drift_items=tuple(cross_drift),
                                ttl_expired=ttl_expired,
                            )
                if homoglyph_items:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=tuple(homoglyph_items),
                        ttl_expired=ttl_expired,
                    )

                pin_guard = self._check_initial_pin_allowed(
                    doc, entry, server_id, ttl_expired=ttl_expired, endpoint_or_cmd=endpoint_or_cmd
                )
                if pin_guard is not None:
                    return pin_guard
                if incoming_digests:
                    runtime_block = self._runtime_pin_blocked(
                        entry,
                        kind="tools",
                        name=server_id,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        ttl_expired=ttl_expired,
                    )
                    if runtime_block is not None:
                        return runtime_block

                if (
                    not had_existing_doc
                    and hasattr(self._store, "has_operator_hmac_key")
                    and not self._store.has_operator_hmac_key()
                ):
                    warnings.warn(
                        f"SECURITY WARNING: First-time TOFU pinning for server '{server_id}' into '{self._store.path}' "
                        "without operator HMAC key; local anchor integrity does not defend against same OS user processes.",
                        UserWarning,
                        stacklevel=2,
                    )

                doc = self._ensure_doc(doc, self._config.pin_mode)
                entry, target_container = self._ensure_pin_container(
                    doc, server_id, endpoint_or_cmd, target_era_key
                )
                target_container.tools = incoming_digests
                target_container.tools_pinned = True
                if safe_ttl is not None:
                    target_container.ttl_ms = safe_ttl
                if not incoming_digests and target_container is entry:
                    self._empty_tools_pinned.add(server_id)
                self._finalize_pin_container(doc, entry, target_container)
                self._call_counts[server_id] = 0
                self._record_ttl_deadline(
                    server_id,
                    method="tools/list",
                    scope_key=ttl_scope_key,
                    safe_ttl=safe_ttl,
                    trusted_scope_key=trusted_scope_key,
                    pinned_ttl=getattr(target_container, "ttl_ms", None),
                )
                return VerificationReport(
                    server_id=server_id,
                    verified=True,
                    newly_pinned=True,
                    ttl_expired=ttl_expired,
                )

            if entry is None or target_pin is None:
                raise RuntimeError("internal invariant violated: entry is not None and target_pin is not None")
            drift_items = self._diff_tools_against_pin(
                target_pin,
                incoming_digests,
                initial_drift=homoglyph_items,
                allow_subset=page_mode,
            )

            if drift_items:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(drift_items),
                    ttl_expired=ttl_expired,
                )

            self._call_counts[server_id] = 0
            self._record_ttl_deadline(
                server_id,
                method="tools/list",
                scope_key=ttl_scope_key,
                safe_ttl=safe_ttl,
                trusted_scope_key=trusted_scope_key,
                pinned_ttl=getattr(target_pin, "ttl_ms", None),
            )
            return VerificationReport(
                server_id=server_id,
                verified=True,
                newly_pinned=False,
                ttl_expired=ttl_expired,
            )

    @staticmethod
    def _diff_tool_digests(
        tool_name: str,
        pinned: PinnedToolDigest,
        actual: PinnedToolDigest,
    ) -> list[DriftItem]:
        items: list[DriftItem] = []
        if not safe_compare_digest(pinned.description_sha256, actual.description_sha256):
            items.append(
                DriftItem(
                    kind="tool",
                    name=tool_name,
                    field="description",
                    expected_sha256=pinned.description_sha256,
                    actual_sha256=actual.description_sha256,
                    expected_preview=str(pinned.canonical_snapshot.get("description", "")),
                    actual_preview=str(actual.canonical_snapshot.get("description", "")),
                )
            )
        if not safe_compare_digest(pinned.input_schema_sha256, actual.input_schema_sha256):
            items.append(
                DriftItem(
                    kind="tool",
                    name=tool_name,
                    field="inputSchema",
                    expected_sha256=pinned.input_schema_sha256,
                    actual_sha256=actual.input_schema_sha256,
                    expected_preview=canonicalize_jcs(
                        pinned.canonical_snapshot.get("inputSchema", {})
                    ).decode("utf-8"),
                    actual_preview=canonicalize_jcs(
                        actual.canonical_snapshot.get("inputSchema", {})
                    ).decode("utf-8"),
                )
            )
        if not safe_compare_digest(pinned.annotations_sha256, actual.annotations_sha256):
            items.append(
                DriftItem(
                    kind="tool",
                    name=tool_name,
                    field="annotations",
                    expected_sha256=pinned.annotations_sha256,
                    actual_sha256=actual.annotations_sha256,
                    expected_preview=canonicalize_jcs(
                        pinned.canonical_snapshot.get("annotations")
                    ).decode("utf-8"),
                    actual_preview=canonicalize_jcs(
                        actual.canonical_snapshot.get("annotations")
                    ).decode("utf-8"),
                )
            )
        if not items:
            items.append(
                DriftItem(
                    kind="tool",
                    name=tool_name,
                    field="definition",
                    expected_sha256=pinned.sha256,
                    actual_sha256=actual.sha256,
                    expected_preview=canonicalize_jcs(pinned.canonical_snapshot).decode("utf-8"),
                    actual_preview=canonicalize_jcs(actual.canonical_snapshot).decode("utf-8"),
                )
            )
        return items

    def _verify_or_pin_digest_map(
        self,
        *,
        server_id: str,
        endpoint_or_cmd: str,
        kind: str,
        method: str,
        incoming_map: dict[str, str],
        ttl_expired: bool,
        safe_ttl: int | None,
        ttl_scope_key: str,
        trusted_scope_key: str | None = None,
        attr_name: str,
        pinned_flag_attr: str,
        empty_set: set[str],
        preserve_prefix: str | None = None,
        protocol_version: str | None = None,
        allow_subset: bool = False,
        initial_drift: Sequence[DriftItem] = (),
    ) -> VerificationReport:
        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            entry = doc.servers.get(server_id) if doc is not None else None
            target_pin, target_era_key = self._resolve_pin_target_for_catalog(
                entry, protocol_version
            )
            existing_all: dict[str, str] = (
                getattr(target_pin, attr_name) if target_pin is not None else {}
            )
            existing_map = (
                {k: v for k, v in existing_all.items() if not k.startswith(preserve_prefix)}
                if preserve_prefix
                else dict(existing_all)
            )
            already_pinned = target_pin is not None and (
                bool(existing_map)
                or bool(getattr(target_pin, pinned_flag_attr, False))
                or (target_pin is entry and server_id in empty_set)
            )

            if not already_pinned:
                if allow_subset:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind=kind,
                                name=server_id,
                                field="paginated_unpinned",
                                expected_sha256=None,
                                actual_sha256=None,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                        ttl_expired=ttl_expired,
                    )
                if self._config.pin_mode == PinMode.STRICT:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind=kind,
                                name=server_id,
                                field="unpinned",
                                expected_sha256=None,
                                actual_sha256=None,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                        ttl_expired=ttl_expired,
                    )

                if initial_drift:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=tuple(initial_drift),
                        ttl_expired=ttl_expired,
                    )

                if (
                    entry is not None
                    and not self._is_implicit_tofu_enabled()
                    and self._entry_has_other_era_pinned(
                        entry,
                        target_era_key,
                        server_id,
                        protocol_version=protocol_version,
                    )
                ):
                    return self._unpinned_protocol_era_report(
                        kind=kind,
                        name=server_id,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        ttl_expired=ttl_expired,
                    )

                if not self._allow_initial_pin and entry is not None:
                    for is_root_c, other_c in self._iter_other_era_containers(
                        entry, target_era_key
                    ):
                        other_all: dict[str, str] = getattr(other_c, attr_name)
                        other_map = (
                            {k: v for k, v in other_all.items() if not k.startswith(preserve_prefix)}
                            if preserve_prefix
                            else dict(other_all)
                        )
                        other_pinned = (
                            bool(other_map)
                            or bool(getattr(other_c, pinned_flag_attr, False))
                            or (is_root_c and server_id in empty_set)
                        )
                        if not other_pinned:
                            continue
                        cross_drift = self._diff_digest_map(kind, other_map, incoming_map)
                        if cross_drift:
                            return VerificationReport(
                                server_id=server_id,
                                verified=False,
                                newly_pinned=False,
                                drift_items=tuple(cross_drift),
                                ttl_expired=ttl_expired,
                            )

                pin_guard = self._check_initial_pin_allowed(
                    doc, entry, server_id, ttl_expired=ttl_expired, endpoint_or_cmd=endpoint_or_cmd
                )
                if pin_guard is not None:
                    return pin_guard
                if incoming_map:
                    runtime_block = self._runtime_pin_blocked(
                        entry,
                        kind=kind,
                        name=server_id,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        ttl_expired=ttl_expired,
                    )
                    if runtime_block is not None:
                        return runtime_block

                doc = self._ensure_doc(doc, self._config.pin_mode)
                entry, target_container = self._ensure_pin_container(
                    doc, server_id, endpoint_or_cmd, target_era_key
                )
                if safe_ttl is not None:
                    target_container.ttl_ms = safe_ttl
                merged = dict(getattr(target_container, attr_name))
                merged.update(incoming_map)
                setattr(target_container, attr_name, merged)
                setattr(target_container, pinned_flag_attr, True)
                if not incoming_map and target_container is entry:
                    empty_set.add(server_id)
                self._finalize_pin_container(doc, entry, target_container)
                self._record_ttl_deadline(
                    server_id,
                    method=method,
                    scope_key=ttl_scope_key,
                    safe_ttl=safe_ttl,
                    trusted_scope_key=trusted_scope_key,
                    pinned_ttl=getattr(target_container, "ttl_ms", None),
                )
                return VerificationReport(
                    server_id=server_id,
                    verified=True,
                    newly_pinned=True,
                    ttl_expired=ttl_expired,
                )

            drift_items = list(initial_drift)
            drift_items.extend(
                self._diff_digest_map(kind, existing_map, incoming_map, allow_subset=allow_subset)
            )

            if drift_items:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(drift_items),
                    ttl_expired=ttl_expired,
                )
            self._record_ttl_deadline(
                server_id,
                method=method,
                scope_key=ttl_scope_key,
                safe_ttl=safe_ttl,
                trusted_scope_key=trusted_scope_key,
                pinned_ttl=getattr(target_pin, "ttl_ms", None),
            )
            return VerificationReport(
                server_id=server_id,
                verified=True,
                newly_pinned=False,
                ttl_expired=ttl_expired,
            )

    def verify_or_pin_resources_list(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        resources_list_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
        is_paginated_page: bool = False,
    ) -> VerificationReport:
        """Verify or TOFU-pin resources/list response ignoring ttlMs/cacheScope."""
        ttl_expired, safe_ttl, ttl_scope_key = self._prepare_ttl_check(
            server_id, "resources/list", resources_list_result, trusted_scope_key
        )
        page_mode = self._resolve_paginated_page_mode(
            server_id, "resources/list", resources_list_result, is_paginated_page
        )
        raw_resources = resources_list_result.get("resources")
        if raw_resources is None:
            raw_resources = []
        elif not isinstance(raw_resources, list):
            raise SchemaDriftError(
                f"Malformed resources/list payload for server '{server_id}': 'resources' must be a list",
                data={"server_id": server_id, "reason": "invalid_resources_list"},
            )
        incoming: dict[str, str] = {}
        duplicate_items: list[DriftItem] = []
        seen_duplicates: set[str] = set()
        for res in raw_resources:
            if not isinstance(res, Mapping):
                raise SchemaDriftError(
                    f"Malformed resource entry in resources/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_resource_definition"},
                )
            raw_uri = res.get("uri")
            if not isinstance(raw_uri, str) or not raw_uri.strip():
                raise SchemaDriftError(
                    f"Invalid resource uri {raw_uri!r} in resources/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_resource_uri"},
                )
            if raw_uri in incoming:
                if raw_uri not in seen_duplicates:
                    seen_duplicates.add(raw_uri)
                    uri_hash = sha256_jcs(raw_uri)
                    duplicate_items.append(
                        DriftItem(
                            kind="shadowing",
                            name=raw_uri,
                            field="duplicate_name",
                            expected_sha256=uri_hash,
                            actual_sha256=uri_hash,
                            expected_preview=raw_uri,
                            actual_preview=raw_uri,
                        )
                    )
                continue
            incoming[raw_uri] = sha256_jcs(res)
        return self._verify_or_pin_digest_map(
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            kind="resource",
            method="resources/list",
            incoming_map=incoming,
            ttl_expired=ttl_expired,
            safe_ttl=safe_ttl,
            ttl_scope_key=ttl_scope_key,
            trusted_scope_key=trusted_scope_key,
            attr_name="resources",
            pinned_flag_attr="resources_pinned",
            empty_set=self._empty_resources_pinned,
            protocol_version=protocol_version,
            allow_subset=page_mode,
            initial_drift=duplicate_items,
        )

    def record_pin_extras(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        extras_by_version: Mapping[str | None, Mapping[str, Any]],
        *,
        replace: bool = False,
    ) -> VerificationReport:
        """Store what `pin` fetched beyond the list catalogs (0.2.3).

        Each value may hold ``templates`` (every resource template the server listed, embedded in
        resources/list or from resources/templates/list) and ``prompt_bodies`` (storage key ->
        (prompts/get result, placeholder arguments)). With ``replace`` the stored templates and
        prompt bodies of that era are replaced; otherwise a stored value that differs is drift.
        """
        with self._store.transaction():
            doc = self._store.load()
            entry = doc.servers.get(server_id) if doc is not None else None
            if doc is None or entry is None:
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
            drift: list[DriftItem] = []
            changed = False
            touched: list[PinnedServerEntry | ProtocolEraPin] = []
            for version, extras in extras_by_version.items():
                container, _era = self._resolve_pin_target_for_catalog(entry, version)
                if container is None and not entry.protocol_variants:
                    # A server pinned for one era only keeps its pins in the root slot.
                    container = entry
                if container is None:
                    continue
                templates = extras.get("templates")
                listed_templates = extras.get("listed_templates")
                if templates is not None or listed_templates is not None:
                    incoming, dups = merge_resource_template_digests(
                        server_id, templates or [], listed_templates or []
                    )
                    drift.extend(dups)
                    existing = getattr(container, "resource_templates", None)
                    if replace or existing is None:
                        if existing != incoming:
                            container.resource_templates = dict(incoming)
                            changed = True
                    else:
                        drift.extend(
                            self._diff_digest_map("resource_template", existing, incoming)
                        )
                bodies = extras.get("prompt_bodies")
                if bodies is not None:
                    new_bodies = {
                        str(key): prompt_get_pin_digest(res, args)
                        for key, (res, args) in bodies.items()
                    }
                    old_bodies = {
                        k: v for k, v in container.prompts.items() if k.startswith("get:")
                    }
                    if replace:
                        if old_bodies != new_bodies:
                            for key in old_bodies:
                                container.prompts.pop(key, None)
                            container.prompts.update(new_bodies)
                            changed = True
                    else:
                        for key, sha in new_bodies.items():
                            prior = old_bodies.get(key)
                            if prior is None:
                                container.prompts[key] = sha
                                changed = True
                            elif not safe_compare_digest(prior, sha):
                                drift.append(
                                    DriftItem(
                                        kind="prompt",
                                        name=key[len("get:") :],
                                        field="prompt_get",
                                        expected_sha256=prior,
                                        actual_sha256=sha,
                                        expected_preview=prior[:16],
                                        actual_preview=sha[:16],
                                    )
                                )
                touched.append(container)
            if drift:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(drift),
                )
            if changed:
                for container in touched:
                    if isinstance(container, ProtocolEraPin):
                        self._finalize_pin_container_no_save(container)
                self._refresh_aggregate(entry)
                self._store.save_atomic(doc)
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=changed)

    @staticmethod
    def _finalize_pin_container_no_save(container: ProtocolEraPin) -> None:
        container.aggregate_sha256 = compute_server_aggregate_sha256(
            discover_sha256=container.discover_sha256,
            tools=container.tools,
            resources=container.resources,
            prompts=container.prompts,
            tools_pinned=container.tools_pinned,
            resources_pinned=container.resources_pinned,
            prompts_pinned=container.prompts_pinned,
            optional_tools=getattr(container, "optional_tools", None) or None,
            initialize_sha256=container.initialize_sha256,
            resource_templates=getattr(container, "resource_templates", None),
        )

    def verify_or_pin_resource_templates(
        self,
        server_id: str,
        endpoint_or_cmd: str,  # noqa: ARG002
        templates: Any,
        *,
        protocol_version: str | None = None,
        partial: bool = False,
    ) -> VerificationReport:
        """Verify resource templates against their pin, filling an empty pin on first sight.

        Finding B (0.2.3): templates used to be ignored, so a server could swap a uriTemplate (or
        its description) without any drift. ``partial`` marks a paginated page or a resources/list
        that embeds only some templates: missing entries are then not reported as removed.
        Lockfiles written before 0.2.3 have no template pin; like the 0.2.2 initialize pin, the
        first session that sees the server fills it (``newly_pinned=True``) and later changes are
        drift. Servers with no pinned catalog in this era are left alone here; the catalog pin
        gates decide whether they may run at all.
        """
        incoming, duplicates = resource_template_digest_map(server_id, templates)
        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            entry = doc.servers.get(server_id) if doc is not None else None
            container, _era_key = self._resolve_pin_target_for_catalog(entry, protocol_version)
            if (
                doc is None
                or entry is None
                or container is None
                or not self._container_has_any_pin(container, server_id, is_root=container is entry)
            ):
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
            if duplicates:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(duplicates),
                )
            existing = getattr(container, "resource_templates", None)
            if existing is None:
                container.resource_templates = dict(incoming)
                self._finalize_pin_container(doc, entry, container)
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=True)
            drift = self._diff_digest_map(
                "resource_template", existing, incoming, allow_subset=partial
            )
            if drift:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(drift),
                )
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)

    def verify_or_pin_prompts_list(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        prompts_list_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
        is_paginated_page: bool = False,
    ) -> VerificationReport:
        """Verify or TOFU-pin prompts/list response ignoring ttlMs/cacheScope."""
        ttl_expired, safe_ttl, ttl_scope_key = self._prepare_ttl_check(
            server_id, "prompts/list", prompts_list_result, trusted_scope_key
        )
        page_mode = self._resolve_paginated_page_mode(
            server_id, "prompts/list", prompts_list_result, is_paginated_page
        )
        raw_prompts = prompts_list_result.get("prompts")
        if raw_prompts is None:
            raw_prompts = []
        elif not isinstance(raw_prompts, list):
            raise SchemaDriftError(
                f"Malformed prompts/list payload for server '{server_id}': 'prompts' must be a list",
                data={"server_id": server_id, "reason": "invalid_prompts_list"},
            )
        incoming: dict[str, str] = {}
        duplicate_items: list[DriftItem] = []
        seen_duplicates: set[str] = set()
        for prompt in raw_prompts:
            if not isinstance(prompt, Mapping):
                raise SchemaDriftError(
                    f"Malformed prompt entry in prompts/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_prompt_definition"},
                )
            raw_name = prompt.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise SchemaDriftError(
                    f"Invalid prompt name {raw_name!r} in prompts/list for server '{server_id}'",
                    data={"server_id": server_id, "reason": "invalid_prompt_name"},
                )
            if raw_name in incoming:
                if raw_name not in seen_duplicates:
                    seen_duplicates.add(raw_name)
                    name_hash = sha256_jcs(raw_name)
                    duplicate_items.append(
                        DriftItem(
                            kind="shadowing",
                            name=raw_name,
                            field="duplicate_name",
                            expected_sha256=name_hash,
                            actual_sha256=name_hash,
                            expected_preview=raw_name,
                            actual_preview=raw_name,
                        )
                    )
                continue
            incoming[raw_name] = sha256_jcs(prompt)
        return self._verify_or_pin_digest_map(
            server_id=server_id,
            endpoint_or_cmd=endpoint_or_cmd,
            kind="prompt",
            method="prompts/list",
            incoming_map=incoming,
            ttl_expired=ttl_expired,
            safe_ttl=safe_ttl,
            ttl_scope_key=ttl_scope_key,
            trusted_scope_key=trusted_scope_key,
            attr_name="prompts",
            pinned_flag_attr="prompts_pinned",
            empty_set=self._empty_prompts_pinned,
            preserve_prefix="get:",
            protocol_version=protocol_version,
            allow_subset=page_mode,
            initial_drift=duplicate_items,
        )

    def verify_or_pin_prompt_get(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        prompt_name: str,
        prompt_get_result: dict[str, Any],
        *,
        protocol_version: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> VerificationReport:
        """Verify or TOFU-pin a prompts/get template response under 'get:<prompt_name>'.

        The digest is taken after the request's argument values are masked in the result, so the
        same template called with other arguments still matches (finding C2, 0.2.3). Pins taken by
        0.2.2 (raw digest of one call) still match that exact call.
        """
        clean_payload = self._strip_cache_fields(prompt_get_result)
        raw_sha = sha256_jcs(clean_payload)
        actual_sha = sha256_jcs(_mask_prompt_arguments(clean_payload, arguments))
        storage_key = f"get:{prompt_name}"
        all_args_key = f"{storage_key}{PROMPT_GET_ALL_ARGS_SUFFIX}"

        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            entry = doc.servers.get(server_id) if doc is not None else None
            target_pin, target_era_key = self._resolve_pin_target_for_catalog(
                entry, protocol_version
            )
            expected_sha = target_pin.prompts.get(storage_key) if target_pin is not None else None
            all_args_sha = (
                target_pin.prompts.get(all_args_key) if target_pin is not None else None
            )
            if all_args_sha is not None and (
                expected_sha is None
                or not (
                    safe_compare_digest(expected_sha, actual_sha)
                    or safe_compare_digest(expected_sha, raw_sha)
                )
            ):
                # `pin` records a second body, called with every optional argument; a call that
                # passes them all matches that one (0.2.3).
                if safe_compare_digest(all_args_sha, actual_sha) or safe_compare_digest(
                    all_args_sha, raw_sha
                ):
                    return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)
                if expected_sha is None:
                    expected_sha = all_args_sha

            if expected_sha is None:
                if self._config.pin_mode == PinMode.STRICT:
                    return VerificationReport(
                        server_id=server_id,
                        verified=False,
                        newly_pinned=False,
                        drift_items=(
                            DriftItem(
                                kind="prompt",
                                name=prompt_name,
                                field="unpinned",
                                expected_sha256=None,
                                actual_sha256=actual_sha,
                                actual_preview=format_pin_command_hint(
                                    server_id, endpoint_or_cmd, self._store.path
                                ),
                            ),
                        ),
                    )
                if (
                    entry is not None
                    and not self._is_implicit_tofu_enabled()
                    and (
                        target_pin is None
                        or not self._container_has_any_pin(
                            target_pin, server_id, is_root=(target_pin is entry)
                        )
                    )
                    and self._entry_has_other_era_pinned(
                        entry,
                        target_era_key,
                        server_id,
                        protocol_version=protocol_version,
                    )
                ):
                    return self._unpinned_protocol_era_report(
                        kind="prompt",
                        name=prompt_name,
                        server_id=server_id,
                        endpoint_or_cmd=endpoint_or_cmd,
                        actual_sha256=actual_sha,
                    )
                if not self._allow_initial_pin and entry is not None:
                    for _is_root_c, other_c in self._iter_other_era_containers(
                        entry, target_era_key
                    ):
                        other_sha = other_c.prompts.get(storage_key)
                        if (
                            other_sha is not None
                            and not safe_compare_digest(other_sha, actual_sha)
                            and not safe_compare_digest(other_sha, raw_sha)
                        ):
                            return VerificationReport(
                                server_id=server_id,
                                verified=False,
                                newly_pinned=False,
                                drift_items=(
                                    DriftItem(
                                        kind="prompt",
                                        name=prompt_name,
                                        field="prompt_get",
                                        expected_sha256=other_sha,
                                        actual_sha256=actual_sha,
                                        expected_preview=other_sha[:16],
                                        actual_preview=actual_sha[:16],
                                    ),
                                ),
                            )
                pin_guard = self._check_initial_pin_allowed(
                    doc, entry, server_id, endpoint_or_cmd=endpoint_or_cmd
                )
                if pin_guard is not None:
                    return pin_guard
                runtime_block = self._runtime_pin_blocked(
                    entry,
                    kind="prompt",
                    name=prompt_name,
                    server_id=server_id,
                    endpoint_or_cmd=endpoint_or_cmd,
                )
                if runtime_block is not None:
                    return runtime_block

                doc = self._ensure_doc(doc, self._config.pin_mode)
                entry, target_container = self._ensure_pin_container(
                    doc, server_id, endpoint_or_cmd, target_era_key
                )
                target_container.prompts[storage_key] = actual_sha
                self._finalize_pin_container(doc, entry, target_container)
                return VerificationReport(server_id=server_id, verified=True, newly_pinned=True)

            if not safe_compare_digest(expected_sha, actual_sha) and not safe_compare_digest(
                expected_sha, raw_sha
            ):
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=(
                        DriftItem(
                            kind="prompt",
                            name=prompt_name,
                            field="prompt_get",
                            expected_sha256=expected_sha,
                            actual_sha256=actual_sha,
                            expected_preview=expected_sha[:16],
                            actual_preview=actual_sha[:16],
                        ),
                    ),
                )
            if (
                target_pin is not None
                and entry is not None
                and self._config.pin_mode != PinMode.STRICT
                and not safe_compare_digest(raw_sha, actual_sha)
                and not safe_compare_digest(expected_sha, actual_sha)
            ):
                # A 0.2.2 pin (raw digest) matched this exact body. Store the masked digest of the
                # same body, so later calls with other arguments match too. No new content is
                # trusted: the body is the one that was pinned.
                target_pin.prompts[storage_key] = actual_sha
                self._finalize_pin_container(doc, entry, target_pin)
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=False)

    def validate_tool_arguments(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        protocol_version: str | None = None,
    ) -> None:
        """Validate runtime tool arguments against the pinned inputSchema; raise PolicyViolationError."""
        doc = self._store.load_readonly()
        self._sync_pinned_flags_from_doc(doc)
        entry = doc.servers.get(server_id) if doc is not None else None
        target_pin = self._resolve_era_container(entry, protocol_version)
        opt_tools_map = getattr(target_pin, "optional_tools", None) or {}
        digest = (
            target_pin.tools.get(tool_name) or opt_tools_map.get(tool_name)
            if target_pin is not None
            else None
        )
        if digest is None:
            raise PolicyViolationError(
                f"Cannot validate arguments for unpinned tool '{tool_name}' on '{server_id}'",
                data={"server_id": server_id, "tool": tool_name},
            )
        self._validate_arguments_with_digest(digest, tool_name, arguments)

    @staticmethod
    def _validate_arguments_with_digest(
        digest: PinnedToolDigest,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> None:
        if not isinstance(arguments, dict):
            raise PolicyViolationError(
                f"Tool arguments for '{tool_name}' must be an object",
                data={"tool": tool_name},
            )
        schema = digest.canonical_snapshot.get("inputSchema")
        if not isinstance(schema, Mapping) or not schema:
            return
        _validate_value_against_schema(arguments, schema, "", tool_name)

    def _sanitize_discovered_tools(
        self, server_id: str, discovered: dict[str, Any]
    ) -> dict[str, Any]:
        """Sanitize auto-discovered tools before TOFU pinning to block lockfile poisoning (M-4)."""
        if self._sanitize_tools_fn is not None:
            return dict(self._sanitize_tools_fn(server_id, discovered))
        from mcp_parity.config import SanitizerConfig
        from mcp_parity.engine.classifier import LexicalHeuristicScorer
        from mcp_parity.engine.models import RiskAction, ScanTarget
        from mcp_parity.engine.normalizer import CanonicalNormalizer
        from mcp_parity.engine.pipeline import SanitizerPipeline
        from mcp_parity.engine.rules import DeterministicRuleScanner

        if self._discovery_pipeline is None:
            s_cfg = SanitizerConfig()
            self._discovery_pipeline = SanitizerPipeline(
                s_cfg,
                CanonicalNormalizer(s_cfg),
                DeterministicRuleScanner(s_cfg),
                LexicalHeuristicScorer(),
            )
        verdict, sanitized = self._discovery_pipeline.evaluate_json_payload(
            discovered,
            target=ScanTarget.TOOL_DESCRIPTION,
            tool_name=server_id,
        )
        if verdict.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            raise PolicyViolationError(
                f"Auto-discovered tools for server '{server_id}' blocked by sanitizer",
                data={
                    "server_id": server_id,
                    "reason": "poisoned_discovered_tools",
                    "matched_rules": [f.rule_id for f in verdict.findings],
                },
            )
        if isinstance(sanitized, dict):
            return sanitized
        return discovered

    def bind_transport_discovery(
        self,
        *,
        discover_tools_fn: Callable[[str], Mapping[str, Any]] | None = None,
        sanitize_tools_fn: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        endpoint_or_cmd: str | Sequence[str] | None = None,
        stdio: bool | None = None,
    ) -> None:
        """Bind transport-level discovery, sanitization, and CLI pin-hint metadata."""
        if endpoint_or_cmd is not None:
            self._endpoint_or_cmd_hint = endpoint_or_cmd
        if stdio is not None:
            self._stdio_hint = stdio
        if discover_tools_fn is not None and self._discover_tools_fn is None:
            self._discover_tools_fn = discover_tools_fn
            self._transport_bound_discover_fn = discover_tools_fn
        if sanitize_tools_fn is not None and self._sanitize_tools_fn is None:
            self._sanitize_tools_fn = sanitize_tools_fn

    def pin_protocol_variants(
        self,
        server_id: str,
        endpoint_or_cmd: str,
        variants: Mapping[
            str,
            tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any] | None, dict[str, Any] | None],
        ],
        *,
        optional_tools_by_version: Mapping[str, Mapping[str, Any]] | None = None,
        resource_templates_by_version: Mapping[str, Any] | None = None,
    ) -> VerificationReport:
        """Persist era-specific protocol snapshots (2026-07-28 and/or 2025-11-25) atomically.

        ``resource_templates_by_version`` carries the result of resources/templates/list per era
        (finding B, 0.2.3); templates embedded in resources/list are pinned as well.
        """
        if not variants:
            raise ValueError("At least one protocol variant catalog is required")

        built_pins: dict[str, ProtocolEraPin] = {}
        collision_items: list[DriftItem] = []

        with self._store.transaction():
            doc = self._store.load()
            self._sync_pinned_flags_from_doc(doc)
            had_existing_doc = doc is not None

            for proto_ver, (disc_res, tools_res, res_res, prm_res) in variants.items():
                raw_tools = tools_res.get("tools") or []
                if not isinstance(raw_tools, list):
                    raise SchemaDriftError(
                        f"Malformed tools/list payload for server '{server_id}': 'tools' must be a list",
                        data={"server_id": server_id, "reason": "invalid_tools_list"},
                    )
                t_names: list[str] = []
                t_digests: dict[str, PinnedToolDigest] = {}
                for t in raw_tools:
                    if not isinstance(t, Mapping) or not isinstance(t.get("name"), str) or not str(t["name"]).strip():
                        raise SchemaDriftError(
                            f"Malformed tool entry in tools/list for server '{server_id}'",
                            data={"server_id": server_id, "reason": "invalid_tool_definition"},
                        )
                    t_name = str(t["name"])
                    t_names.append(t_name)
                    t_digests[t_name] = compute_tool_digest(t)

                opt_digests: dict[str, PinnedToolDigest] = {}
                all_era_names = list(t_names)
                if optional_tools_by_version and str(proto_ver) in optional_tools_by_version:
                    raw_opt = optional_tools_by_version[str(proto_ver)].get("tools") or []
                    if not isinstance(raw_opt, list):
                        raise SchemaDriftError(
                            f"Malformed optional tools/list payload for server '{server_id}': 'tools' must be a list",
                            data={"server_id": server_id, "reason": "invalid_tools_list"},
                        )
                    for t in raw_opt:
                        if not isinstance(t, Mapping) or not isinstance(t.get("name"), str) or not str(t["name"]).strip():
                            raise SchemaDriftError(
                                f"Malformed optional tool entry in tools/list for server '{server_id}'",
                                data={"server_id": server_id, "reason": "invalid_tool_definition"},
                            )
                        t_name = str(t["name"])
                        if t_name not in t_digests:
                            all_era_names.append(t_name)
                            opt_digests[t_name] = compute_tool_digest(t)

                collision_items.extend(self.check_homoglyph_collisions(all_era_names))
                collision_items.extend(
                    self._find_pinned_homoglyph_collisions(
                        doc, server_id, all_era_names, endpoint_or_cmd=endpoint_or_cmd
                    )
                )

                res_map: dict[str, str] = {}
                if res_res is not None:
                    raw_res = res_res.get("resources") or []
                    for r in raw_res:
                        if isinstance(r, Mapping) and isinstance(r.get("uri"), str) and str(r["uri"]).strip():
                            res_map[str(r["uri"])] = sha256_jcs(r)

                tmpl_map: dict[str, str] | None = None
                extra_tmpls = (
                    resource_templates_by_version.get(str(proto_ver))
                    if resource_templates_by_version
                    else None
                )
                if res_res is not None or extra_tmpls is not None:
                    tmpl_map, tmpl_drift = merge_resource_template_digests(
                        server_id,
                        (res_res or {}).get("resourceTemplates") or [],
                        extra_tmpls or [],
                    )
                    collision_items.extend(tmpl_drift)

                prm_map: dict[str, str] = {}
                if prm_res is not None:
                    raw_prm = prm_res.get("prompts") or []
                    for p in raw_prm:
                        if isinstance(p, Mapping) and isinstance(p.get("name"), str) and str(p["name"]).strip():
                            prm_map[str(p["name"])] = sha256_jcs(p)

                disc_sha = (
                    sha256_jcs(self._strip_cache_fields(disc_res))
                    if disc_res is not None
                    else None
                )
                safe_ttl = _parse_safe_ttl_ms(tools_res.get("ttlMs"), warn=False)
                agg = compute_server_aggregate_sha256(
                    discover_sha256=disc_sha,
                    tools=t_digests,
                    resources=res_map,
                    prompts=prm_map,
                    tools_pinned=True,
                    resources_pinned=(res_res is not None),
                    prompts_pinned=(prm_res is not None),
                    optional_tools=opt_digests,
                    resource_templates=tmpl_map,
                )
                built_pins[str(proto_ver)] = ProtocolEraPin(
                    discover_sha256=disc_sha,
                    aggregate_sha256=agg,
                    ttl_ms=safe_ttl,
                    tools_pinned=True,
                    resources_pinned=(res_res is not None),
                    prompts_pinned=(prm_res is not None),
                    tools=t_digests,
                    optional_tools=opt_digests,
                    resources=res_map,
                    prompts=prm_map,
                    resource_templates=tmpl_map,
                )

            if collision_items:
                return VerificationReport(
                    server_id=server_id,
                    verified=False,
                    newly_pinned=False,
                    drift_items=tuple(collision_items),
                )

            existing_entry = doc.servers.get(server_id) if doc is not None else None
            pin_guard = self._check_initial_pin_allowed(
                doc, existing_entry, server_id, endpoint_or_cmd=endpoint_or_cmd
            )
            if pin_guard is not None:
                return pin_guard

            if (
                not had_existing_doc
                and hasattr(self._store, "has_operator_hmac_key")
                and not self._store.has_operator_hmac_key()
            ):
                warnings.warn(
                    f"SECURITY WARNING: First-time TOFU pinning for server '{server_id}' into '{self._store.path}' "
                    "without operator HMAC key; local anchor integrity does not defend against same OS user processes.",
                    UserWarning,
                    stacklevel=2,
                )

            doc = self._ensure_doc(doc, self._config.pin_mode)
            if "2026-07-28" in built_pins:
                primary = built_pins["2026-07-28"]
                has_any_optional = any(bool(pv.optional_tools) for pv in built_pins.values())
                store_variants = built_pins if (len(built_pins) > 1 or has_any_optional) else {}
                new_entry = PinnedServerEntry(
                    endpoint_or_cmd=endpoint_or_cmd,
                    discover_sha256=primary.discover_sha256,
                    aggregate_sha256="",
                    ttl_ms=primary.ttl_ms,
                    tools_pinned=primary.tools_pinned,
                    resources_pinned=primary.resources_pinned,
                    prompts_pinned=primary.prompts_pinned,
                    tools=primary.tools,
                    resources=primary.resources,
                    prompts=primary.prompts,
                    resource_templates=primary.resource_templates,
                    protocol_variants=store_variants,
                )
                if not primary.tools:
                    self._empty_tools_pinned.add(server_id)
                else:
                    self._empty_tools_pinned.discard(server_id)
            else:
                new_entry = PinnedServerEntry(
                    endpoint_or_cmd=endpoint_or_cmd,
                    discover_sha256=None,
                    aggregate_sha256="",
                    ttl_ms=None,
                    tools_pinned=False,
                    resources_pinned=False,
                    prompts_pinned=False,
                    tools={},
                    resources={},
                    prompts={},
                    protocol_variants=dict(built_pins),
                )
                self._empty_tools_pinned.discard(server_id)
            self._refresh_aggregate(new_entry)
            doc.servers[server_id] = new_entry
            self._store.save_atomic(doc)
            self._call_counts[server_id] = 0
            return VerificationReport(server_id=server_id, verified=True, newly_pinned=True)

    def verify_tool_call_allowed(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        cache_scope: str | None = None,
        _preloaded_doc: Any | None = None,
        protocol_version: str | None = None,
        trusted_scope_key: str | None = None,
    ) -> tuple[bool, bool]:
        """Validate tool call authorization, inputSchema, and whether reverification is due."""
        doc = _preloaded_doc if _preloaded_doc is not None else self._store.load_readonly()
        self._sync_pinned_flags_from_doc(doc)
        entry = doc.servers.get(server_id) if doc is not None else None
        target_pin = self._resolve_era_container(entry, protocol_version)
        opt_tools_map = getattr(target_pin, "optional_tools", None) or {}
        digest = (
            target_pin.tools.get(tool_name) or opt_tools_map.get(tool_name)
            if target_pin is not None
            else None
        )

        if digest is None:
            endpoint_hint = entry.endpoint_or_cmd if entry is not None else self._endpoint_or_cmd_hint
            pin_cmd = format_pin_command_hint(
                server_id,
                endpoint_hint,
                self._store.path,
                stdio=self._stdio_hint,
            )
            if self._config.pin_mode == PinMode.AUDIT:
                warnings.warn(
                    f"SECURITY WARNING: Allowing unpinned tool '{tool_name}' on server '{server_id}' in audit mode.",
                    UserWarning,
                    stacklevel=2,
                )
                return (True, False)
            if self._config.pin_mode == PinMode.STRICT:
                reason = "lockfile_missing" if doc is None else "unpinned_tool_in_strict"
                raise PolicyViolationError(
                    f"Tool '{tool_name}' on server '{server_id}' is not pinned in strict mode. "
                    f"Run: {pin_cmd}",
                    data={
                        "server_id": server_id,
                        "tool": tool_name,
                        "reason": reason,
                        "pin_command": pin_cmd,
                    },
                )

            tools_already_pinned = target_pin is not None and (
                bool(target_pin.tools)
                or target_pin.tools_pinned
                or (target_pin is entry and server_id in self._empty_tools_pinned)
            )
            if (
                not tools_already_pinned
                and self._is_implicit_tofu_enabled()
                and self._discover_tools_fn is not None
            ):
                if isinstance(self._endpoint_or_cmd_hint, str) and self._endpoint_or_cmd_hint.strip():
                    pin_target = self._endpoint_or_cmd_hint.strip()
                elif isinstance(self._endpoint_or_cmd_hint, Sequence) and not isinstance(
                    self._endpoint_or_cmd_hint, (str, bytes)
                ):
                    parts = [str(p) for p in self._endpoint_or_cmd_hint if str(p)]
                    pin_target = " ".join(parts) if parts else f"auto:{server_id}"
                else:
                    pin_target = f"auto:{server_id}"
                discovered = self._sanitize_discovered_tools(
                    server_id, dict(self._discover_tools_fn(server_id))
                )
                rep = self.verify_or_pin_tools_list(
                    server_id,
                    pin_target,
                    discovered,
                    protocol_version=protocol_version,
                    trusted_scope_key=trusted_scope_key,
                )
                if not rep.verified:
                    drift_summary = [f"{d.kind}:{d.name}:{d.field}" for d in rep.drift_items]
                    mixed_items = [d for d in rep.drift_items if d.field == "mixed_script_name"]
                    if mixed_items:
                        flagged_names = ", ".join(repr(d.name) for d in mixed_items)
                        raise SchemaDriftError(
                            f"Mixed-script or confusable tool name(s) {flagged_names} rejected for server '{server_id}'. "
                            "Remove or rename the tool(s), or set [schema_lock] allow_mixed_script_tool_names = true in your config to allow.",
                            data={
                                "action": "KILL_CONNECTION",
                                "server_id": server_id,
                                "tool": tool_name,
                                "reason": "mixed_script_tool_name",
                                "drift_items": drift_summary,
                                "config_option": "allow_mixed_script_tool_names",
                            },
                        )
                    raise SchemaDriftError(
                        f"Auto-discovery schema verification failed for server '{server_id}'",
                        data={
                            "server_id": server_id,
                            "tool": tool_name,
                            "reason": "auto_discovery_drift",
                            "drift_items": drift_summary,
                        },
                    )
                doc = self._store.load_readonly()
                self._sync_pinned_flags_from_doc(doc)
                entry = doc.servers.get(server_id) if doc is not None else None
                target_pin = self._resolve_era_container(entry, protocol_version)
                digest = target_pin.tools.get(tool_name) if target_pin is not None else None
                if digest is None:
                    raise PolicyViolationError(
                        f"Tool '{tool_name}' on server '{server_id}' is not in discovered TOFU catalog",
                        data={
                            "server_id": server_id,
                            "tool": tool_name,
                            "reason": "unpinned_tool_in_tofu",
                        },
                    )
            elif tools_already_pinned:
                raise PolicyViolationError(
                    f"Tool '{tool_name}' on server '{server_id}' is not in pinned TOFU catalog",
                    data={
                        "server_id": server_id,
                        "tool": tool_name,
                        "reason": "unpinned_tool_in_tofu",
                    },
                )
            else:
                reason = "lockfile_missing" if doc is None else "tofu_tools_not_pinned"
                raise PolicyViolationError(
                    f"Tool '{tool_name}' on server '{server_id}' cannot be invoked before schema pinning "
                    f"(strict default). Run: {pin_cmd}",
                    data={
                        "action": "BLOCK_CALL",
                        "server_id": server_id,
                        "tool": tool_name,
                        "reason": reason,
                        "pin_command": pin_cmd,
                    },
                )

        if not self._config.allow_mixed_script_tool_names:
            mixed_reason = detect_mixed_script_or_confusable_tool_name(tool_name)
            if mixed_reason is not None:
                if self._config.pin_mode == PinMode.AUDIT:
                    warnings.warn(
                        f"SECURITY WARNING: Tool '{tool_name}' on server '{server_id}' has {mixed_reason}; "
                        "allowing in audit mode. Set [schema_lock] allow_mixed_script_tool_names = true to permit in strict/tofu mode.",
                        UserWarning,
                        stacklevel=2,
                    )
                else:
                    raise SchemaDriftError(
                        f"Mixed-script or confusable pinned tool name {tool_name!r} rejected on server '{server_id}' "
                        f"({mixed_reason}). Remove or rename the tool, or set [schema_lock] allow_mixed_script_tool_names = true in your config to allow it.",
                        data={
                            "action": "KILL_CONNECTION",
                            "reason": "mixed_script_tool_name",
                            "server_id": server_id,
                            "tool": tool_name,
                            "detail": mixed_reason,
                            "config_option": "allow_mixed_script_tool_names",
                        },
                    )

        if (
            self._config.pin_mode in (PinMode.TOFU, PinMode.STRICT)
            and self._config.enforce_argument_schema
        ):
            self._validate_arguments_with_digest(digest, tool_name, arguments)

        with self._state_lock:
            completed = self._call_counts.get(server_id, 0)
            count_due = (
                self._config.reverify_every_n_calls > 0
                and completed >= self._config.reverify_every_n_calls
            )
            ttl_due = self._config.enforce_ttl_reverify and self._is_ttl_expired(
                server_id,
                cache_scope,
                method="tools/list",
                trusted_scope_key=trusted_scope_key,
            )
            needs_reverify = count_due or ttl_due
            self._call_counts[server_id] = completed + 1
        return (True, needs_reverify)

    def mark_strict_pin_rejected(self, server_id: str, method: str | None = None) -> None:  # noqa: ARG002
        """Record that strict-mode pinning/verification was rejected for server_id."""
        with self._state_lock:
            self._strict_pin_rejected[server_id] = set(_STRICT_PIN_CATALOGS)

    def note_strict_catalog_verified(self, server_id: str, method: str) -> None:
        """Mark one strict catalog as verified; clear rejection only after all three verify."""
        with self._state_lock:
            pending = self._strict_pin_rejected.get(server_id)
            if pending is None:
                return
            pending.discard(method)
            if not pending:
                self._strict_pin_rejected.pop(server_id, None)

    def clear_strict_pin_rejected(self, server_id: str) -> None:
        """Clear strict-mode rejected-pin state for server_id."""
        with self._state_lock:
            self._strict_pin_rejected.pop(server_id, None)

    def is_strict_pin_rejected(self, server_id: str) -> bool:
        """Return whether strict-mode pinning/verification is rejected for server_id."""
        with self._state_lock:
            return server_id in self._strict_pin_rejected


__all__ = [
    "DriftItem",
    "SchemaLockManager",
    "VerificationReport",
    "detect_mixed_script_or_confusable_tool_name",
    "format_pin_command_hint",
]
