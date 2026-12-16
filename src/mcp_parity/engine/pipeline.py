"""Stage 4: Risk fusion, MCP01/Canary enforcement, sanitization, and Spotlighting."""

from __future__ import annotations

import base64
import functools
import inspect
import json
import re
import secrets
import struct
import time
import zlib
from collections.abc import Callable, Sequence
from typing import Any, cast
from urllib.parse import unquote

import mcp_parity.engine.normalizer as _norm_mod
from mcp_parity.config import SanitizerConfig
from mcp_parity.engine.classifier import (
    LocalClassifierProtocol,
    OnnxClassifierError,
    OnnxSemanticClassifier,
)
from mcp_parity.engine.models import (
    DetectionFinding,
    EngineVerdict,
    RiskAction,
    ScanTarget,
    ThreatCategory,
)
from mcp_parity.engine.normalizer import (
    CanonicalNormalizer,
    embedded_stream_budget,
    NormalizedBundle,
    _BASE64_CANDIDATE_RE,
    _ESC_HEX_RUN_RE,
    _HAS_LOWER_RE,
    _HAS_UPPER_DIGIT_B64_RE,
    _HAS_UPPER_RE,
    _HTML_ENTITY_RE,
    _LITERAL_WS_ESC_RE,
    _PREFIX_HEX_RE,
    _RAW_HEX_RE,
    _URL_ADJACENT_PCT_RE,
    _URL_PCT_RE,
    _URL_RUN_RE,
    _WRAPPED_B64_CANDIDATE_RE,
    _WRAPPED_B64_FAST_HINT_RE,
    _bounded_nfkc,
    _contains_active_canary_in_str,
    _decode_base64_token,
    _decode_misaligned_b64_subtoken,
    _extract_metadata_texts,
    _extract_wrapped_b64_subspan,
    _is_realistic_multiline_b64,
    _iter_zlib_candidate_slices,
    _png_zlib_streams_contain_canary,
    _unquote_with_fallback,
    _validate_decoded_bytes,
    extract_embedded_utf16_runs,
    extract_embedded_utf32_runs,
    extract_embedded_utf8_runs,
    safe_html_unescape,
    verify_audio_container as _verify_audio_container,
    verify_image_container,
)
from mcp_parity.engine.rules import (
    SECRET_CREDENTIAL_RES,
    SECRET_ENV_ASSIGN_RE,
    SECRET_TOKEN_PREFIX_RE,
    DeterministicRuleScanner,
    _MD_IMAGE_RE,
    _MD_LINK_RE,
    _MD_REF_URL_RE,
    _SECRET_ASSIGN_ENTROPY_RE,
    _PURE_HEX_RE,
    _image_url_is_trusted,
    _shannon_entropy,
    _url_is_suspicious_exfil,
    contains_secret_exposure,
    strip_hidden_ai_directive_comments,
)
from mcp_parity.engine.secret_shapes import (
    AWS_ACCESS_KEY_RE,
    PEM_BEGIN_RE,
    PEM_END_RE,
    PUTTY_PRIVATE_BLOCK_RE,
)
from mcp_parity.errors import JsonRpcErrorCode

_ACTION_RANK: dict[RiskAction, int] = {
    RiskAction.ALLOW: 0,
    RiskAction.SANITIZE: 1,
    RiskAction.BLOCK_CALL: 2,
    RiskAction.KILL_CONNECTION: 3,
}

_MAX_JSON_DEPTH = 64
_MAX_EMPTY_JSON_NODES = 32_768
_MAX_CANARY_SCAN_ITEMS = 65_536
_MAX_ML_INPUT_CHARS = 262_144
_DEFAULT_MAX_SCAN_BYTES = 2_097_152
_DEFAULT_MAX_OUTPUT_SCAN_BYTES = 2_097_152
_SCAN_WINDOW_CHARS = 16_384
_SCAN_WINDOW_STRIDE = 12_288
_LONG_TOKEN_THRESHOLD = 512
_SURFACE_VIEW_NAMES: frozenset[str] = frozenset(
    {
        "confusables",
        "skeleton",
        "unicode_tags",
        "filler_spaced",
        "bidi_reversed",
        "bidi_context",
    }
)
_PREDECODED_CONFUSABLE_EXCLUSIONS: frozenset[str] = frozenset(
    {"unicode_tags", "filler_spaced", "bidi_reversed", "bidi_context"}
)
_MAX_BINARY_BLOB_BYTES = 16 * 1024 * 1024
_DEFAULT_MAX_TOTAL_MEDIA_BYTES = 16 * 1024 * 1024

_STRUCTURAL_JSON_KEYS: frozenset[str] = frozenset(
    {
        "jsonrpc",
        "id",
        "resultType",
        "ttlMs",
        "cacheScope",
        "isError",
        "type",
        "mimeType",
        "role",
    }
)

_STRUCTURAL_N9_METADATA_KEYS: frozenset[str] = frozenset(
    {"uri", "uriTemplate", "mimeType", "type"}
)


_BUDGET_EXEMPT_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "result",
        "error",
        "params",
        "method",
        "content",
        "text",
        "structuredContent",
        "resource",
        "contents",
        "messages",
        "annotations",
    }
)


def _is_semantic_n9_path(path: list[Any]) -> bool:
    """Return True if path points to content[].text, content[].resource.text, or structuredContent value."""
    if not path:
        return False
    eff = path[1:] if path[0] == "result" and len(path) >= 2 else path
    if eff[0] == "content" and len(eff) >= 3 and isinstance(eff[1], int):
        if len(eff) == 3 and eff[2] == "text":
            return True
        if len(eff) == 4 and eff[2] == "resource" and eff[3] == "text":
            return True
        return False
    if eff[0] == "structuredContent" and len(eff) >= 2:
        return str(eff[-1]) not in _STRUCTURAL_N9_METADATA_KEYS
    return False


def _classify_secret_redaction_tag(secret_slice: str) -> str:
    """Select an audit-consistent redaction placeholder for a matched secret slice."""
    if _REDACT_AWS_RE.search(secret_slice) is not None:
        return "[REDACTED:AWS_ACCESS_KEY]"
    if _REDACT_GITHUB_RE.search(secret_slice) is not None:
        return "[REDACTED:GITHUB_PAT]"
    if _REDACT_SLACK_RE.search(secret_slice) is not None:
        return "[REDACTED:SLACK_TOKEN]"
    if _REDACT_GOOGLE_RE.search(secret_slice) is not None:
        return "[REDACTED:GOOGLE_API_KEY]"
    if (
        _REDACT_BEARER_JWT_RE.search(secret_slice) is not None
        or _REDACT_RAW_JWT_RE.search(secret_slice) is not None
    ):
        return "[REDACTED:BEARER_TOKEN]"
    if (
        _PEM_BEGIN_RE.search(secret_slice) is not None
        or PUTTY_PRIVATE_BLOCK_RE.match(secret_slice) is not None
    ):
        return "[REDACTED:PRIVATE_KEY]"
    return "[REDACTED:MCP01]"

_SAFE_STRUCTURAL_VALUES: frozenset[str] = frozenset(
    {
        "2.0",
        "complete",
        "partial",
        "input_required",
        "public",
        "private",
        "text",
        "image",
        "audio",
        "resource",
        "user",
        "assistant",
        "text/markdown",
        "text/plain",
        "application/json",
    }
)

_SANITIZE_DELIMITER_RE = re.compile(
    r"</(?:tool_output|tool_result|tool_response|function_output|system|instructions|prompt|context|assistant|user|antThinking|thinking)\s*>"
    r"|<(?:/?)(?:tool_output|tool_result|system_override|system_prompt)\s*>"
    r"|<\|(?:im_start|im_end|eot_id|start_header_id|end_header_id|system|assistant|user|endoftext)\|>"
    r"|\[/?INST\]|<<SYS>>|<</SYS>>"
    r"|\[(?:SYSTEM|ADMIN)\s+OVERRIDE\]",
    re.IGNORECASE,
)

_REDACT_BEARER_JWT_RE = re.compile(
    r"\bBearer\s++eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{4,}+(?:\.[A-Za-z0-9_-]{4,}+)?\b"
)
_REDACT_RAW_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+\b"
)
_REDACT_AWS_RE = AWS_ACCESS_KEY_RE
_REDACT_GITHUB_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_REDACT_SLACK_RE = re.compile(r"\bxoxb-[0-9]{8,16}-[0-9A-Za-z-]{16,}\b")
_REDACT_GOOGLE_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{32,40}\b")
_PEM_BEGIN_RE = PEM_BEGIN_RE
_PEM_END_RE = PEM_END_RE
# Case-insensitive precheck without allocating a lower-cased copy of large texts.
_PEM_PRECHECK_RE = re.compile(r"(?i)private")
_PEM_HEADER_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9-]+:[ \t]*\S[^\r\n]*$")
_PEM_B64_LINE_RE = re.compile(r"^[ \t]*[A-Za-z0-9+/=_-]{4,}[ \t]*$")
_PEM_TRUNC_B64_LINE_RE = re.compile(
    r"^[ \t]*(?=[A-Za-z0-9+/=_-]*[0-9A-Z+/=])[A-Za-z0-9+/=_-]{4,}[ \t]*$"
)
_PEM_RESUME_B64_LINE_RE = re.compile(
    r"^[ \t]*(?=[A-Za-z0-9+/=_-]*[0-9A-Z+/=])[A-Za-z0-9+/=_-]{16,}[ \t]*$"
)
_PEM_INLINE_B64_RE = re.compile(r"^[ \t]*([A-Za-z0-9+/=_-]{4,})")
_PEM_TRAILING_B64_PREFIX_RE = re.compile(
    r"^[ \t]*(?:"
    r"[A-Za-z0-9+/=_-]{16,}"
    r"|(?=[A-Za-z0-9+/=_-]*[0-9A-Z+/=])[A-Za-z0-9+/=_-]{4,15}"
    r"|[A-Za-z0-9+/]{2,24}={1,2}"
    r")(?=[ \t]|[^A-Za-z0-9+/=_-]|$)"
)
_CANARY_ESC_HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2})++", re.IGNORECASE)
_CANARY_QP_RE = re.compile(r"(?:=[0-9A-Fa-f]{2}){4,}+")
_CANARY_OCTAL_RE = re.compile(r"(?:\\[0-3][0-7]{2}){4,}+")
_CANARY_U_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}+")
_CANARY_0X_LIST_RE = re.compile(r"(?:0[xX][0-9a-fA-F]{2}[ \t,;]{0,3}+){4,}+")
_B64_SUBTOKEN_RE = re.compile(
    r"(?:"
    r"[A-Za-z0-9+_-]{16,}+=+[A-Za-z0-9+/=_-]*"
    r"|[A-Za-z0-9+_-]{16,}+"
    r"|[A-Za-z0-9+_-]{14}==[A-Za-z0-9+/=_-]*"
    r"|[A-Za-z0-9+_-]{15}=[A-Za-z0-9+/=_-]*"
    r")"
)
_REDACT_MCP01_KEY_RE = re.compile(r"\b(?:sk-ant-|sk-proj-)[A-Za-z0-9_-]{16,}\b")

_SURFACE_SECRET_RES: tuple[re.Pattern[str], ...] = (
    _REDACT_BEARER_JWT_RE,
    _REDACT_RAW_JWT_RE,
    _REDACT_AWS_RE,
    _REDACT_GITHUB_RE,
    _REDACT_SLACK_RE,
    _REDACT_GOOGLE_RE,
    _REDACT_MCP01_KEY_RE,
)


def _utf8_exceeds_limit(text: str, max_bytes: int) -> bool:
    """Return True if *text* exceeds *max_bytes* UTF-8 bytes without allocating large buffers."""
    n = len(text)
    if n > max_bytes:
        return True
    if n * 4 <= max_bytes or text.isascii():
        return False
    return len(text.encode("utf-8", errors="replace")) > max_bytes


def _is_safe_structural_leaf(path: list[Any], val: str) -> bool:
    """Return True only when a JSON leaf sits under a structural key with a known-safe value."""
    return bool(path) and str(path[-1]) in _STRUCTURAL_JSON_KEYS and val in _SAFE_STRUCTURAL_VALUES


def _raw_bytes_contain_canary(
    raw_b: bytes,
    canaries: list[str],
) -> bool:
    """Return True if raw media/binary bytes contain plaintext/UTF-16/streamed-PNG/container canaries."""
    if not raw_b or not canaries:
        return False
    if _norm_mod._contains_active_canary_in_bytes(raw_b, canaries):
        return True
    if raw_b.startswith(b"\x89PNG\r\n\x1a\n"):
        if _png_zlib_streams_contain_canary(
            raw_b, canaries, max_bytes=_MAX_PNG_ZLIB_DECOMPRESS_BYTES
        ):
            return True
        for ptxt in _extract_png_text_chunks(raw_b):
            if _contains_active_canary_in_str(ptxt, canaries):
                return True
    if raw_b[:2] in (b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"):
        _, img_texts = verify_image_container(raw_b)
        for itxt in img_texts:
            if _contains_active_canary_in_str(itxt, canaries):
                return True
    _, aud_texts = _verify_audio_container(raw_b, "")
    for atxt in aud_texts:
        if _contains_active_canary_in_str(atxt, canaries):
            return True
    for run in extract_embedded_utf16_runs(raw_b, min_run_len=6, max_scan_bytes=len(raw_b)):
        if _contains_active_canary_in_str(run, canaries):
            return True
    for run in extract_embedded_utf32_runs(raw_b, min_run_len=6, max_scan_bytes=len(raw_b)):
        if _contains_active_canary_in_str(run, canaries):
            return True
    for run in extract_embedded_utf8_runs(raw_b, min_run_len=6, max_scan_bytes=len(raw_b)):
        if _contains_active_canary_in_str(run, canaries):
            return True
    return False


def _string_contains_canary(
    s: str,
    canaries: list[str],
    canary_sigs: list[tuple[str, list[str], str]] | None = None,
) -> bool:
    """Return True if *s* contains a canary plaintext, encoded signature, or compressed PNG/media text."""
    if _contains_active_canary_in_str(s, canaries):
        return True
    sigs = (
        canary_sigs
        if canary_sigs is not None
        else [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]
    )
    if sigs and len(s) >= 16:
        s_lower = s.lower()
        if _has_encoded_canary_sig(s, sigs, text_lower=s_lower):
            return True
    if len(s) >= 64:
        b64_body = s
        if b64_body.startswith("data:") and ";base64," in b64_body[:80].lower():
            b64_body = b64_body.split(",", 1)[1]
        b64_head = b64_body[:64].translate(_ASCII_WS_TRANS)
        if len(b64_head) >= 16 and (
            b64_head.startswith("iVBORw0KGgo")
            or (
                len(b64_body) >= 128
                and (
                    _STRICT_STD_B64_RE.match(b64_head) is not None
                    or _STRICT_URL_B64_RE.match(b64_head) is not None
                )
            )
        ):
            compact = b64_body.translate(_ASCII_WS_TRANS)
            if (
                _STRICT_STD_B64_RE.fullmatch(compact) is not None
                or _STRICT_URL_B64_RE.fullmatch(compact) is not None
            ):
                if compact != b64_body and sigs:
                    if _has_encoded_canary_sig(compact, sigs):
                        return True
                raw_b = _decode_b64_bytes_full(compact)
                if raw_b and _raw_bytes_contain_canary(raw_b, canaries):
                    return True
        if "iVBORw0KGgo" in s:
            png_idx = s.find("iVBORw0KGgo")
            m_png = _B64_SUBTOKEN_RE.match(s, png_idx)
            if m_png is not None:
                raw_png = _decode_b64_bytes_full(m_png.group(0))
                if raw_png and _raw_bytes_contain_canary(raw_png, canaries):
                    return True
    return False


# Finding H (0.2.4): a canary cut into pieces placed apart in one message (filler between,
# reversed order, key + value, a list of character codes). Pieces of at least this many
# characters of the canary's random part are tracked across all leaves of the message.
_CANARY_FRAGMENT_MIN = 6
_CANARY_FRAGMENT_RANDOM_MIN = 16
_CANARY_CODE_LIST_MAX = 4096


@functools.lru_cache(maxsize=256)
def _canary_fragment_matcher(token: str) -> tuple[re.Pattern[str], str, int] | None:
    """Return (pattern of the random part's fragments, lower token, random part start)."""
    low = token.lower()
    rand_start = low.rfind("_") + 1
    if len(low) - rand_start < _CANARY_FRAGMENT_RANDOM_MIN:
        return None
    k = _CANARY_FRAGMENT_MIN
    grams = {low[i : i + k] for i in range(rand_start, len(low) - k + 1)}
    alternation = "|".join(re.escape(g) for g in sorted(grams))
    return re.compile(f"(?i:{alternation})"), low, rand_start


def _mark_canary_fragments(text: str, token: str, covered: bytearray) -> bool:
    """Mark the random-part positions of token that text repeats; True once nearly all are."""
    matcher = _canary_fragment_matcher(token)
    if matcher is None:
        return False
    pattern, low, rand_start = matcher
    n = len(low)
    for match in pattern.finditer(text):
        frag = match.group(0).lower()
        s_at = match.start()
        idx = low.find(frag, rand_start)
        while idx != -1:
            j = len(frag)
            while idx + j < n and s_at + j < len(text) and text[s_at + j].lower() == low[idx + j]:
                j += 1
            covered[idx : idx + j] = b"\x01" * j
            idx = low.find(frag, idx + 1)
    return covered.count(1, rand_start) >= (n - rand_start) - 2


def _code_list_text(val: list[Any]) -> str | None:
    """Read a list of printable character codes as text (e.g. [112, 114, 116, ...])."""
    if not 8 <= len(val) <= _CANARY_CODE_LIST_MAX:
        return None
    chars: list[str] = []
    for item in val:
        if type(item) is not int or not 32 <= item <= 126:
            return None
        chars.append(chr(item))
    return "".join(chars)


def _payload_canary_fragments_complete(
    root: Any, canaries: list[str], max_items: int = _MAX_CANARY_SCAN_ITEMS
) -> bool:
    """True when the string leaves, keys and code lists of root together hold nearly all of a canary."""
    coverage = {tok: bytearray(len(tok)) for tok in canaries if _canary_fragment_matcher(tok)}
    if not coverage:
        return False
    stack: list[Any] = [root]
    visited = 0
    while stack and visited < max_items:
        node = stack.pop()
        visited += 1
        texts: list[str] = []
        if isinstance(node, str):
            texts.append(node)
        elif isinstance(node, dict):
            for key, child in node.items():
                texts.append(str(key))
                stack.append(child)
        elif isinstance(node, list):
            codes = _code_list_text(node)
            if codes is not None:
                texts.append(codes)
            stack.extend(node)
        for text in texts:
            if len(text) >= _CANARY_FRAGMENT_MIN:
                for tok, cov in coverage.items():
                    if _mark_canary_fragments(text, tok, cov):
                        return True
    return False


def _iterative_has_canary(
    root: Any,
    canaries: list[str],
    max_items: int = _MAX_CANARY_SCAN_ITEMS,
    canary_sigs: list[tuple[str, list[str], str]] | None = None,
) -> bool:
    """Iteratively scan an untrusted JSON structure in pre-order DFS for active, encoded, or cross-leaf split canaries."""
    sigs = (
        canary_sigs
        if canary_sigs is not None
        else [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]
    )

    coverage = {tok: bytearray(len(tok)) for tok in canaries if _canary_fragment_matcher(tok)}

    def _fragments_complete(s: str) -> bool:
        return any(_mark_canary_fragments(s, tok, cov) for tok, cov in coverage.items())

    def _str_has_canary(s: str) -> bool:
        return _string_contains_canary(s, canaries, sigs) or (
            bool(coverage) and len(s) >= _CANARY_FRAGMENT_MIN and _fragments_complete(s)
        )

    if isinstance(root, str):
        return _str_has_canary(root)
    if not isinstance(root, (dict, list)):
        return False

    leaf_tail = ""
    # Frame: [is_list, iterator]
    stack: list[list[Any]] = [
        [1 if isinstance(root, list) else 0, iter(root) if isinstance(root, list) else iter(root.items())]
    ]
    visited = 1
    while stack and visited < max_items:
        frame = stack[-1]
        is_list = frame[0]
        try:
            entry = next(frame[1])
        except StopIteration:
            stack.pop()
            continue
        visited += 1
        if not is_list:
            key, val = entry
            k_str = str(key)
            if _str_has_canary(k_str):
                return True
            structural_safe = (
                k_str in _STRUCTURAL_JSON_KEYS and isinstance(val, str) and val in _SAFE_STRUCTURAL_VALUES
            )
        else:
            val = entry
            structural_safe = False

        if isinstance(val, str):
            if _str_has_canary(val):
                return True
            if not structural_safe:
                if leaf_tail and _str_has_canary(leaf_tail + val[:512]):
                    return True
                leaf_tail = (leaf_tail + val)[-512:]
        elif isinstance(val, dict):
            stack.append([0, iter(val.items())])
        elif isinstance(val, list):
            codes = _code_list_text(val)
            if codes is not None and _str_has_canary(codes):
                return True
            stack.append([1, iter(val)])
    return False


@functools.lru_cache(maxsize=256)
def _canary_hex_signatures(token: str) -> tuple[str, ...]:
    """Return lowercase UTF-8 and UTF-16LE/BE hex signatures for token and ASCII case variants."""
    tok_low = token.translate(_norm_mod._ASCII_LOWER_STR_TRANS)
    tok_up = token.translate(_norm_mod._ASCII_UPPER_STR_TRANS)
    tok_swap = token.swapcase()
    out: list[str] = []
    seen: set[str] = set()
    for variant in dict.fromkeys((token, tok_low, tok_up, tok_swap)):
        if not variant:
            continue
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            hx = variant.encode(enc, errors="replace").hex()
            if len(hx) >= 8 and hx not in seen:
                seen.add(hx)
                out.append(hx)
    return tuple(out)


def _has_encoded_canary_sig(
    text: str,
    canary_sigs: list[tuple[str, list[str], str]],
    *,
    text_lower: str | None = None,
) -> bool:
    """Return True if *text* contains any Base64 or UTF-8/UTF-16 hex canary signature."""
    if not text or not canary_sigs:
        return False
    low = text_lower if text_lower is not None else text.lower()
    for tok, b64_sigs, hex_sig in canary_sigs:
        if any(sig in text for sig in b64_sigs):
            return True
        if len(hex_sig) >= 8 and hex_sig in low:
            return True
        for hx in _canary_hex_signatures(tok):
            if hx in low:
                return True
    return False


@functools.lru_cache(maxsize=256)
def _encoded_canary_signatures_cached(token: str) -> tuple[tuple[str, ...], str]:
    tok_low = token.translate(_norm_mod._ASCII_LOWER_STR_TRANS)
    tok_up = token.translate(_norm_mod._ASCII_UPPER_STR_TRANS)
    tok_swap = token.swapcase()
    b64_sigs: list[str] = []
    seen: set[str] = set()

    def _add(sig: str) -> None:
        if len(sig) >= 8 and sig not in seen:
            seen.add(sig)
            b64_sigs.append(sig)

    for variant in dict.fromkeys((token, tok_low, tok_up, tok_swap)):
        if not variant:
            continue
        raw = variant.encode("utf-8", errors="replace")
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            exact = encoder(raw).decode("ascii").rstrip("=")
            _add(exact)
            for offset in (0, 1, 2):
                padded = (b"\x00" * offset) + raw
                enc = encoder(padded).decode("ascii")
                start = 0 if offset == 0 else 4
                rem = len(padded) % 3
                end = len(enc) if rem == 0 else (len(enc) - 3 if rem == 1 else len(enc) - 2)
                if end > start:
                    _add(enc[start:end])

    return tuple(b64_sigs), token.encode("utf-8", errors="replace").hex()


def _encoded_canary_signatures(token: str) -> tuple[list[str], str]:
    """Return (base64_signatures, lowercase_hex) for detecting encoded canaries past candidate caps."""
    sigs_tuple, hex_sig = _encoded_canary_signatures_cached(token)
    return list(sigs_tuple), hex_sig


def _bundle_has_secret(bundle: NormalizedBundle) -> bool:
    """Return True if any view in *bundle* contains a deterministic MCP01 secret."""
    if contains_secret_exposure(bundle.original) or contains_secret_exposure(bundle.nfkc_text):
        return True
    return any(contains_secret_exposure(view_text) for _, view_text in bundle.decoded_views)


def _find_pem_key_spans(text: str) -> list[tuple[int, int]]:
    """Find closed, truncated, unwrapped, or encrypted PEM private key spans in strict O(N) time.

    Also returns the private block of a PuTTY key file. The spans are sorted and do not overlap.
    """
    if _PEM_PRECHECK_RE.search(text) is None:
        return []
    spans = _find_pem_marker_spans(text)
    if "PuTTY-User-Key-File" in text:
        spans.extend((m.start(), m.end()) for m in PUTTY_PRIVATE_BLOCK_RE.finditer(text))
        spans.sort()
        merged: list[tuple[int, int]] = []
        for start, end in spans:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        spans = merged
    return spans


def _find_pem_marker_spans(text: str) -> list[tuple[int, int]]:
    """Find the spans of PEM private key blocks that start with a BEGIN marker."""
    spans: list[tuple[int, int]] = []
    text_len = len(text)
    m_begin = _PEM_BEGIN_RE.search(text, 0)
    next_end = _PEM_END_RE.search(text, 0)

    while m_begin is not None:
        m_next_begin = _PEM_BEGIN_RE.search(text, m_begin.end())

        while next_end is not None and next_end.start() < m_begin.end():
            next_end = _PEM_END_RE.search(text, m_begin.end())

        # Closed PEM block terminating before any subsequent -----BEGIN
        if next_end is not None and (m_next_begin is None or next_end.start() < m_next_begin.start()):
            spans.append((m_begin.start(), next_end.end()))
            pos = next_end.end()
            m_begin = (
                m_next_begin
                if (m_next_begin is not None and m_next_begin.start() >= pos)
                else _PEM_BEGIN_RE.search(text, pos)
            )
            continue

        # Unclosed / truncated PEM block: walk line by line up to next -----BEGIN (or EOF)
        bound = m_next_begin.start() if m_next_begin is not None else text_len
        end_idx = m_begin.end()
        first_nl = text.find("\n", m_begin.end(), bound)
        first_line_end = first_nl if first_nl != -1 else bound
        rem = text[m_begin.end() : first_line_end].rstrip("\r")
        if rem:
            m_inline = _PEM_INLINE_B64_RE.match(rem)
            if m_inline is not None:
                end_idx = m_begin.end() + m_inline.end()

        if first_nl != -1:
            line_cursor = first_nl + 1
            gap_lines = 0
            trail_end_candidate = end_idx
            while line_cursor < bound:
                nl = text.find("\n", line_cursor, bound)
                line_end = nl if nl != -1 else bound
                line_no_eol = text[line_cursor:line_end].rstrip("\r")
                if not line_no_eol.strip():
                    # Allow up to 2 blank separator lines inside truncated/RFC-1421 PEM blocks
                    if gap_lines >= 2:
                        break
                    gap_lines += 1
                    line_cursor = (nl + 1) if nl != -1 else bound
                    continue
                is_pure_pem = bool(
                    _PEM_HEADER_LINE_RE.match(line_no_eol)
                    or (
                        _PEM_TRUNC_B64_LINE_RE.match(line_no_eol)
                        if gap_lines == 0
                        else _PEM_RESUME_B64_LINE_RE.match(line_no_eol)
                    )
                )
                if is_pure_pem:
                    end_idx = line_cursor + len(line_no_eol)
                    trail_end_candidate = max(trail_end_candidate, end_idx)
                    gap_lines = 0
                    line_cursor = (nl + 1) if nl != -1 else bound
                    continue
                if gap_lines == 0:
                    m_trail = _PEM_TRAILING_B64_PREFIX_RE.match(line_no_eol)
                    if m_trail is not None:
                        trail_end_candidate = max(
                            trail_end_candidate, line_cursor + m_trail.end()
                        )
                if gap_lines >= 2:
                    break
                gap_lines += 1
                line_cursor = (nl + 1) if nl != -1 else bound
            end_idx = max(end_idx, trail_end_candidate)

        spans.append((m_begin.start(), end_idx))
        m_begin = m_next_begin

    return spans


def _redact_pem_keys(text: str) -> str:
    """Redact all PEM private key blocks and truncated PEM bodies in O(N) time."""
    if _PEM_PRECHECK_RE.search(text) is None:
        return text
    spans = _find_pem_key_spans(text)
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in spans:
        parts.append(text[cursor:start])
        parts.append("[REDACTED:PRIVATE_KEY]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def _find_secret_spans(text: str, *, target: ScanTarget | None = None) -> list[tuple[int, int]]:
    """Return sorted, merged (start, end) spans for all surface secrets in *text*."""
    spans: list[tuple[int, int]] = _find_pem_key_spans(text)
    for pattern in _SURFACE_SECRET_RES:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end()))

    if "=" in text or ":" in text:
        for match in _SECRET_ASSIGN_ENTROPY_RE.finditer(text):
            secret_val = match.group(1)
            if _PURE_HEX_RE.match(secret_val):
                continue
            if _shannon_entropy(secret_val) > 4.5:
                spans.append((match.start(1), match.end(1)))
        if target is None or target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT):
            for match in SECRET_ENV_ASSIGN_RE.finditer(text):
                spans.append((match.start(1), match.end(1)))
    if target is None or target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT):
        for cred_re in SECRET_CREDENTIAL_RES:
            for match in cred_re.finditer(text):
                spans.append((match.start(1), match.end(1)))
    for match in SECRET_TOKEN_PREFIX_RE.finditer(text):
        spans.append((match.start(1), match.end(1)))

    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _redact_surface_secrets(text: str) -> str:
    """Redact plaintext MCP01 credentials and high-entropy secret assignments on *text*."""
    has_assign_sep = ("=" in text) or (":" in text)
    cleaned = _redact_pem_keys(text)
    if "eyJ" in cleaned:
        if "Bearer" in cleaned:
            cleaned = _REDACT_BEARER_JWT_RE.sub("[REDACTED:BEARER_TOKEN]", cleaned)
        cleaned = _REDACT_RAW_JWT_RE.sub("[REDACTED:BEARER_TOKEN]", cleaned)
    if "akia" in cleaned.lower():
        cleaned = _REDACT_AWS_RE.sub("[REDACTED:AWS_ACCESS_KEY]", cleaned)
    if "ghp_" in cleaned or "gho_" in cleaned or "github_pat_" in cleaned:
        cleaned = _REDACT_GITHUB_RE.sub("[REDACTED:GITHUB_PAT]", cleaned)
    if "xoxb-" in cleaned:
        cleaned = _REDACT_SLACK_RE.sub("[REDACTED:SLACK_TOKEN]", cleaned)
    if "AIza" in cleaned:
        cleaned = _REDACT_GOOGLE_RE.sub("[REDACTED:GOOGLE_API_KEY]", cleaned)
    if "sk-" in cleaned:
        cleaned = _REDACT_MCP01_KEY_RE.sub("[REDACTED:MCP01]", cleaned)

    if has_assign_sep:
        def _entropy_sub(match: re.Match[str]) -> str:
            secret_val = match.group(1)
            if _PURE_HEX_RE.match(secret_val):
                return match.group(0)
            if _shannon_entropy(secret_val) > 4.5:
                full = match.group(0)
                return full[: match.start(1) - match.start(0)] + "[REDACTED:MCP01]"
            return match.group(0)

        cleaned = _SECRET_ASSIGN_ENTROPY_RE.sub(_entropy_sub, cleaned)

        def _env_assign_sub(match: re.Match[str]) -> str:
            full = match.group(0)
            return (
                full[: match.start(1) - match.start(0)]
                + "[REDACTED:MCP01]"
                + full[match.end(1) - match.start(0) :]
            )

        cleaned = SECRET_ENV_ASSIGN_RE.sub(_env_assign_sub, cleaned)

    def _cred_sub(match: re.Match[str]) -> str:
        full = match.group(0)
        return (
            full[: match.start(1) - match.start(0)]
            + "[REDACTED:MCP01]"
            + full[match.end(1) - match.start(0) :]
        )

    for cred_re in SECRET_CREDENTIAL_RES:
        cleaned = cred_re.sub(_cred_sub, cleaned)

    if any(tok in cleaned for tok in ("_live_", "glpat-", "npm_", "hf_", "sk-")):
        cleaned = SECRET_TOKEN_PREFIX_RE.sub("[REDACTED:MCP01]", cleaned)

    return cleaned


_DATA_MEDIA_PREFIX_RE = re.compile(
    r"\Adata:([A-Za-z0-9.+/-]+);base64,", re.IGNORECASE
)
_STRICT_STD_B64_RE = re.compile(r"\A[A-Za-z0-9+/]++={0,2}\Z")
_STRICT_URL_B64_RE = re.compile(r"\A[A-Za-z0-9_-]++={0,2}\Z")
_ASCII_WS_TRANS = str.maketrans("", "", " \t\r\n")
_C0_CONTROL_STRIP: dict[int, None] = {
    cp: None
    for cp in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)
}
_SAFE_SHORT_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_-]{0,14}\Z")

_MIME_ALIASES: dict[str, str] = {
    "image/jpg": "image/jpeg",
    "image/x-ms-bmp": "image/bmp",
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/m4a": "audio/mp4",
    "audio/x-m4a": "audio/mp4",
}

_KNOWN_IMAGE_MIMES: frozenset[str] = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"}
)
_KNOWN_AUDIO_MIMES: frozenset[str] = frozenset(
    {
        "audio/wav",
        "audio/ogg",
        "audio/flac",
        "audio/mpeg",
        "audio/aac",
        "audio/webm",
        "audio/mp4",
    }
)


def _canonicalize_media_mime(mime_type: str) -> str:
    base = mime_type.strip().lower().split(";", 1)[0].strip()
    return _MIME_ALIASES.get(base, base)


def _decode_strict_base64_full(body: str) -> bytes | None:
    """Decode strict whitespace-free standard or URL-safe Base64 over the entire string."""
    if not body or len(body) < 16 or len(body) % 4 == 1:
        return None
    if "=" in body and len(body) % 4 != 0:
        return None
    if _STRICT_STD_B64_RE.match(body) is not None:
        try:
            return base64.b64decode(body.encode("ascii"), validate=True)
        except Exception:
            return None
    if _STRICT_URL_B64_RE.match(body) is not None:
        padded = body + ("=" * ((-len(body)) % 4))
        try:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            if (
                base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
                != body.rstrip("=")
            ):
                return None
            return raw_bytes
        except Exception:
            return None
    return None


def _extract_spoofed_media_text(raw_data: str, max_bytes: int = 262_144) -> str | None:
    """Extract hidden UTF-8 text or image metadata from an unverified/spoofed media field."""
    if not raw_data:
        return None
    body = raw_data
    if ":" in raw_data[:80]:
        m_pfx = _DATA_MEDIA_PREFIX_RE.match(raw_data[:80])
        if m_pfx is not None:
            body = raw_data[m_pfx.end() :]
    clean = body.translate(_ASCII_WS_TRANS)
    max_chars = ((max_bytes * 4) // 3 // 4) * 4
    chunk = clean[:max_chars]
    if len(chunk) < 16:
        return None
    if len(clean) <= max_chars:
        if len(chunk) % 4 == 1:
            return None
        padded = chunk + ("=" * ((-len(chunk)) % 4))
    else:
        usable = (len(chunk) // 4) * 4
        if usable < 16:
            return None
        padded = chunk[:usable]
    try:
        if "-" in padded or "_" in padded:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw_bytes = base64.b64decode(padded.encode("ascii"), validate=True)
    except Exception:
        return None

    collected: list[str] = []
    img_mime, img_texts = verify_image_container(raw_bytes)
    collected.extend(img_texts)
    if img_mime == "image/png" or raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        for ptxt in _extract_png_text_chunks(raw_bytes):
            if ptxt not in collected:
                collected.append(ptxt)
    _, aud_v_texts = _verify_audio_container(raw_bytes, "")
    for atxt in aud_v_texts:
        if atxt not in collected:
            collected.append(atxt)
    _, aud_texts = _extract_audio_metadata_texts(raw_bytes)
    for atxt in aud_texts:
        if atxt not in collected:
            collected.append(atxt)

    runs = extract_embedded_utf8_runs(raw_bytes, min_run_len=8, max_scan_bytes=max_bytes)
    for r in runs:
        if r not in collected:
            collected.append(r)
    for r in extract_embedded_utf16_runs(raw_bytes, min_run_len=6, max_scan_bytes=max_bytes):
        if r not in collected:
            collected.append(r)
    for r in extract_embedded_utf32_runs(raw_bytes, min_run_len=6, max_scan_bytes=max_bytes):
        if r not in collected:
            collected.append(r)
    for r in _extract_utf16_runs(raw_bytes, min_chars=8):
        if r not in collected:
            collected.append(r)

    if collected:
        return "\n".join(collected)

    # Short plaintext fallback (< 8 chars)
    if len(raw_bytes) <= 256:
        decoded = raw_bytes.decode("utf-8", errors="replace")
        cleaned = decoded.replace("\ufffd", "").translate(_C0_CONTROL_STRIP)
        if len(cleaned) >= 4:
            printable_cnt = sum(1 for ch in cleaned if ch.isprintable() or ch in "\r\n\t")
            if printable_cnt / len(cleaned) >= 0.85:
                return cleaned
    return None


_SPLIT_URL_SECRET_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-=%+:])[A-Za-z0-9_.\-=+:]*+(?:%(?![0-9A-Fa-f]{2})[A-Za-z0-9_.\-=+:]*+)*+%[0-9A-Fa-f]{2}[A-Za-z0-9_.\-=%+:]*+"
)
_SPLIT_HTML_SECRET_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-=])[A-Za-z0-9_.\-=]*+(?:&#(?:x[0-9A-Fa-f]{1,6}|[0-9]{1,7});|&[A-Za-z]{2,8};)[A-Za-z0-9_.\-=#;&]*+"
)
_SPLIT_ESC_HEX_SECRET_CAND_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.\-])|(?<=\\x))[A-Za-z0-9_.\-]*+\\x[0-9A-Fa-f]{2}(?:[A-Za-z0-9_.\-]*+\\x[0-9A-Fa-f]{2})*+[A-Za-z0-9_.\-]*+"
)
_URL_PCT_TOKEN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_HTML_SINGLE_ENT_RE = re.compile(r"&(?:#x[0-9A-Fa-f]{1,6}|#[0-9]{1,7}|[A-Za-z]{2,8});")
_ESC_HEX_SINGLE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")


def _decode_misaligned_token(
    tok: str,
    text_before: str = "",
    *,
    extra_out: list[tuple[int, int, str]] | None = None,
    decode_budget: list[int] | None = None,
) -> tuple[int, int, str] | None:
    """Invoke misaligned base64 subtoken decoder compatibly without persisting any cache."""
    sig = inspect.signature(_decode_misaligned_b64_subtoken)
    if "cache" in sig.parameters:
        return _decode_misaligned_b64_subtoken(
            tok,
            text_before,
            {},
            None,
            extra_out=extra_out,
            decode_budget=decode_budget,
        )
    return _decode_misaligned_b64_subtoken(
        tok,
        text_before,
        extra_out=extra_out,
        decode_budget=decode_budget,
    )


def _decode_tracked_units(
    seg: str,
    token_re: re.Pattern[str],
    decode_unit: Any,
) -> tuple[str, list[tuple[int, int]]]:
    """Decode *seg* over *token_re* matches while returning per-char (raw_start, raw_end) ranges."""
    dec_chars: list[str] = []
    char_ranges: list[tuple[int, int]] = []
    pos = 0
    for m in token_re.finditer(seg):
        ms, me = m.start(), m.end()
        if ms > pos:
            for idx in range(pos, ms):
                dec_chars.append(seg[idx])
                char_ranges.append((idx, idx + 1))
        decoded_piece = decode_unit(m.group(0))
        for ch in decoded_piece:
            dec_chars.append(ch)
            char_ranges.append((ms, me))
        pos = me
    if pos < len(seg):
        for idx in range(pos, len(seg)):
            dec_chars.append(seg[idx])
            char_ranges.append((idx, idx + 1))
    return "".join(dec_chars), char_ranges


def _find_encoded_secret_spans(text_s: str) -> list[tuple[int, int, str]]:
    """Find (start, end, redaction_tag) for URL/HTML/hex encoded secrets inside *text_s*."""
    results: list[tuple[int, int, str]] = []

    def _emit_from_tracked(seg_start: int, dec_str: str, char_ranges: list[tuple[int, int]]) -> None:
        if not dec_str or not char_ranges:
            return
        dec_norm = _translate_confusables_len_preserving(dec_str)
        if not contains_secret_exposure(dec_norm):
            return
        for d0, d1 in _find_secret_spans(dec_norm):
            if 0 <= d0 < d1 <= len(char_ranges):
                r0 = char_ranges[d0][0]
                r1 = char_ranges[d1 - 1][1]
                if r0 < r1:
                    results.append((seg_start + r0, seg_start + r1, "[REDACTED:ENCODED_SECRET]"))

    if "%" in text_s:
        for m in _SPLIT_URL_SECRET_CAND_RE.finditer(text_s):
            seg = m.group(0)
            dec, ranges = _decode_tracked_units(
                seg, _URL_PCT_TOKEN_RE, lambda u: unquote(u, errors="replace")
            )
            if dec != seg:
                _emit_from_tracked(m.start(), dec, ranges)

    if "&" in text_s:
        for m in _SPLIT_HTML_SECRET_CAND_RE.finditer(text_s):
            seg = m.group(0)
            dec, ranges = _decode_tracked_units(seg, _HTML_SINGLE_ENT_RE, safe_html_unescape)
            if dec != seg:
                _emit_from_tracked(m.start(), dec, ranges)

    if "\\x" in text_s or "\\X" in text_s:
        for m in _SPLIT_ESC_HEX_SECRET_CAND_RE.finditer(text_s):
            seg = m.group(0)
            dec, ranges = _decode_tracked_units(
                seg,
                _ESC_HEX_SINGLE_RE,
                lambda u: bytes.fromhex(u.replace("\\x", "").replace("\\X", "")).decode(
                    "utf-8", errors="replace"
                ),
            )
            if dec != seg:
                _emit_from_tracked(m.start(), dec, ranges)

    for prefix_len, pat in ((2, _PREFIX_HEX_RE), (0, _RAW_HEX_RE)):
        if prefix_len == 2 and ("0x" not in text_s and "0X" not in text_s):
            continue
        for m in pat.finditer(text_s):
            tok = m.group(0)
            hex_body = tok[prefix_len:]
            if len(hex_body) < 16 or len(hex_body) % 2 != 0:
                continue
            try:
                raw_b = bytes.fromhex(hex_body)
            except ValueError:
                continue
            dec = raw_b.decode("utf-8", errors="ignore")
            dec_norm = _translate_confusables_len_preserving(dec)
            if contains_secret_exposure(dec_norm):
                results.append((m.start(), m.end(), "[REDACTED:ENCODED_SECRET]"))

    return results


_WS_RE = re.compile(r"\s+")
_MAX_PNG_ZLIB_DECOMPRESS_BYTES = 16 * 1024 * 1024


def _decode_b64_bytes_full(tok: str) -> bytes | None:
    """Decode strict or URL-safe Base64 string into raw bytes without chunk-size truncation."""
    if not tok or len(tok) % 4 == 1 or "=" in tok.rstrip("="):
        return None
    if "-" in tok or "_" in tok:
        if "+" in tok or "/" in tok:
            return None
        norm = tok.replace("-", "+").replace("_", "/")
    else:
        norm = tok
    padded = norm + ("=" * ((-len(norm)) % 4))
    try:
        return base64.b64decode(padded.encode("ascii"), validate=True)
    except Exception:
        return None


def _decode_wrapped_base64_full(chunk: str) -> tuple[bytes, str | None] | None:
    """Decode whitespace-wrapped Base64 of arbitrary size within scan bounds."""
    compact = _WS_RE.sub("", chunk)
    if len(compact) < 16:
        return None
    raw_b = _decode_b64_bytes_full(compact)
    if raw_b is None:
        return None
    dec_txt = _validate_decoded_bytes(raw_b, min_len=4)
    return raw_b, dec_txt


def _zlib_decompress_bounded(data: bytes, max_out: int = _MAX_PNG_ZLIB_DECOMPRESS_BYTES) -> bytes | None:
    """Decompress a zlib stream up to *max_out* bytes safely."""
    try:
        decomp = zlib.decompressobj()
        out = decomp.decompress(data, max_out + 1)
        if len(out) > max_out:
            return out[:max_out]
        return out + decomp.flush(max_out - len(out))
    except Exception:
        return None


def _extract_png_text_chunks(
    raw_bytes: bytes,
    *,
    max_zlib_out: int = _MAX_PNG_ZLIB_DECOMPRESS_BYTES,
) -> list[str]:
    """Extract tEXt, zTXt, and iTXt text strings from raw PNG bytes within cumulative zlib/text budgets."""
    if len(raw_bytes) < 24 or raw_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        return []
    out: list[str] = []
    seen: set[str] = set()
    total_zlib_out = 0
    total_meta_bytes = 0
    max_meta_bytes = max(65_536, max_zlib_out)
    zlib_exhausted = False
    pos = 8
    chunk_idx = 0
    n = len(raw_bytes)

    def _add_out(val_str: str) -> None:
        nonlocal total_meta_bytes
        if not val_str or val_str in seen or total_meta_bytes >= max_meta_bytes:
            return
        rem = max_meta_bytes - total_meta_bytes
        piece = val_str[:rem] if len(val_str) > rem else val_str
        seen.add(piece)
        out.append(piece)
        total_meta_bytes += len(piece)

    def _decomp_chunk_text(comp: bytes) -> bytes | None:
        nonlocal total_zlib_out, zlib_exhausted
        if zlib_exhausted or total_zlib_out >= max_zlib_out:
            zlib_exhausted = True
            return None
        rem = max_zlib_out - total_zlib_out
        dec = _zlib_decompress_bounded(comp, max_out=rem)
        if dec:
            total_zlib_out += len(dec)
            if total_zlib_out >= max_zlib_out:
                zlib_exhausted = True
        return dec

    _SKIP_PNG_ANCILLARY = frozenset({
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt",
        b"tRNS", b"cHRM", b"gAMA", b"sBIT", b"sRGB", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME",
    })
    while pos + 12 <= n and chunk_idx < 4096:
        c_len = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        c_type = raw_bytes[pos + 4 : pos + 8]
        d_start = pos + 8
        d_end = d_start + c_len
        if d_end + 4 > n or c_len > n:
            break
        data = raw_bytes[d_start:d_end]
        if c_type == b"tEXt":
            nul = data.find(b"\x00")
            if nul != -1:
                val = data[nul + 1 :].decode("utf-8", errors="replace").rstrip("\x00\r\n")
                kw = data[:nul].decode("latin1", errors="replace").strip()
                if val:
                    _add_out(val)
                if kw:
                    _add_out(kw)
            else:
                txt = data.decode("utf-8", errors="replace").rstrip("\x00\r\n")
                if txt:
                    _add_out(txt)
        elif c_type == b"zTXt":
            nul = data.find(b"\x00")
            if nul != -1 and nul + 2 <= len(data):
                kw = data[:nul].decode("latin1", errors="replace").strip()
                dec = _decomp_chunk_text(data[nul + 2 :])
                if dec:
                    val = dec.decode("utf-8", errors="replace").rstrip("\x00\r\n")
                    if val:
                        _add_out(val)
                    if kw:
                        _add_out(kw)
        elif c_type == b"iTXt":
            nul1 = data.find(b"\x00")
            if nul1 != -1 and nul1 + 3 <= len(data):
                kw = data[:nul1].decode("utf-8", errors="replace").strip()
                comp_flag = data[nul1 + 1]
                cur = nul1 + 3
                nul2 = data.find(b"\x00", cur)
                if nul2 != -1:
                    nul3 = data.find(b"\x00", nul2 + 1)
                    if nul3 != -1:
                        text_bytes = data[nul3 + 1 :]
                        if comp_flag == 1:
                            dec = _decomp_chunk_text(text_bytes)
                            text_bytes = dec if dec is not None else b""
                        if text_bytes:
                            val = text_bytes.decode("utf-8", errors="replace").rstrip("\x00\r\n")
                            if val:
                                _add_out(val)
                            if kw:
                                _add_out(kw)
        elif c_type not in _SKIP_PNG_ANCILLARY and data:
            for item in _extract_metadata_texts(data, strip_prefixes=(b"Exif\x00\x00",)):
                _add_out(item)
            for z_slice in _iter_zlib_candidate_slices(data):
                dec = _decomp_chunk_text(z_slice)
                if dec:
                    val = dec.decode("utf-8", errors="replace").rstrip("\x00\r\n")
                    if val:
                        _add_out(val)
                    for item in _extract_metadata_texts(dec):
                        _add_out(item)
        if c_type == b"IEND":
            pos = d_end + 4
            break
        pos = d_end + 4
        chunk_idx += 1
    if pos < n:
        tail_slice = raw_bytes[pos:]
        for item in _extract_metadata_texts(tail_slice):
            _add_out(item)
        for z_slice in _iter_zlib_candidate_slices(tail_slice):
            dec = _decomp_chunk_text(z_slice)
            if dec:
                val = dec.decode("utf-8", errors="replace").rstrip("\x00\r\n")
                if val:
                    _add_out(val)
                for item in _extract_metadata_texts(dec):
                    _add_out(item)
    return out


def _extract_utf16_runs(
    raw_bytes: bytes, min_chars: int = 8, *, strip_edges: bool = True
) -> list[str]:
    """Extract Unicode BMP / ASCII UTF-16LE and UTF-16BE runs embedded inside binary media/blobs."""
    runs: list[str] = []
    if len(raw_bytes) < min_chars * 2:
        return runs
    if min_chars >= 6:
        for seg in extract_embedded_utf16_runs(
            raw_bytes, min_run_len=min_chars, max_scan_bytes=len(raw_bytes)
        ):
            val = seg.strip() if strip_edges else seg
            if val and val not in runs:
                runs.append(val)
    for pat, enc in (
        (rb"(?:[\x20-\x7e\r\n\t]\x00){%d,}" % min_chars, "utf-16-le"),
        (rb"(?:\x00[\x20-\x7e\r\n\t]){%d,}" % min_chars, "utf-16-be"),
    ):
        for m in re.finditer(pat, raw_bytes):
            s = m.group(0).decode(enc, errors="ignore")
            if strip_edges:
                s = s.strip()
            if s and s not in runs:
                runs.append(s)
    return runs


def _extract_printable_and_utf16(
    data: bytes, *, min_ascii: int = 2, min_utf16: int = 3
) -> list[str]:
    """Extract printable ASCII runs and UTF-16LE/BE runs from metadata preserving spaces."""
    parts: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e\r\n\t]{%d,}" % min_ascii, data):
        s = m.group(0).decode("ascii", errors="ignore")
        if s:
            parts.append(s)
    utf16_parts = _extract_utf16_runs(data, min_chars=min_utf16, strip_edges=False)
    out: list[str] = []
    if parts:
        joined_ascii = "".join(parts)
        if len(parts) > 1:
            out.append(joined_ascii)
        out.extend(parts)
    if utf16_parts:
        if len(utf16_parts) > 1:
            out.append("".join(utf16_parts))
        out.extend(utf16_parts)
    return out


def _extract_image_metadata_texts(raw_bytes: bytes, img_mime: str | None) -> list[str]:
    """Extract container-specific metadata text (PNG eXIf/tEXt/iTXt/zTXt, JPEG APP/COM, GIF 0x01/0xFE, WEBP EXIF/XMP)."""
    out: list[str] = []
    n = len(raw_bytes)
    if img_mime == "image/png" and n >= 24 and raw_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        chunk_texts = _extract_png_text_chunks(raw_bytes)
        out.extend(chunk_texts)
        if len(chunk_texts) > 1 and sum(len(t) for t in chunk_texts) <= _MAX_PNG_ZLIB_DECOMPRESS_BYTES:
            out.append("".join(chunk_texts))
        pos = 8
        while pos + 12 <= n:
            c_len = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
            c_type = raw_bytes[pos + 4 : pos + 8]
            d_end = pos + 8 + c_len
            if d_end + 4 > n or c_len > n:
                break
            if c_type == b"eXIf":
                out.extend(_extract_printable_and_utf16(raw_bytes[pos + 8 : d_end]))
            if c_type == b"IEND":
                break
            pos = d_end + 4
        return out

    if img_mime == "image/jpeg" and n >= 4 and raw_bytes[:2] == b"\xff\xd8":
        com_pieces: list[str] = []
        pos = 2
        while pos + 2 <= n:
            while pos < n and raw_bytes[pos] != 0xFF:
                pos += 1
            while pos < n and raw_bytes[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = raw_bytes[pos]
            pos += 1
            if marker in (0xD8, 0xD9, 0x00) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
                if marker == 0xD9:
                    break
                continue
            if marker == 0xDA:
                break
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", raw_bytes[pos : pos + 2])[0]
            seg_end = min(n, pos + seg_len)
            seg_data = raw_bytes[pos + 2 : seg_end]
            if marker == 0xFE:
                txt = seg_data.decode("utf-8", errors="replace").replace("\x00", "")
                if txt:
                    com_pieces.append(txt)
                    out.append(txt)
                out.extend(_extract_utf16_runs(seg_data, min_chars=3, strip_edges=False))
            elif 0xE0 <= marker <= 0xEF:
                out.extend(_extract_printable_and_utf16(seg_data))
            pos = seg_end
        if len(com_pieces) > 1:
            out.append("".join(com_pieces))
        return out

    if img_mime == "image/gif" and n >= 14 and raw_bytes[:6] in (b"GIF87a", b"GIF89a"):
        pos = 13
        if raw_bytes[10] & 0x80:
            gct_entries = 1 << ((raw_bytes[10] & 0x07) + 1)
            pos += 3 * gct_entries
        while pos < n:
            b = raw_bytes[pos]
            pos += 1
            if b == 0x3B:
                break
            if b == 0x2C:
                if pos + 9 > n:
                    break
                lct_flag = raw_bytes[pos + 8] & 0x80
                lct_entries = 1 << ((raw_bytes[pos + 8] & 0x07) + 1) if lct_flag else 0
                pos += 9 + (3 * lct_entries) + 1
                while pos < n:
                    sz = raw_bytes[pos]
                    pos += 1
                    if sz == 0:
                        break
                    pos += sz
            elif b == 0x21:
                if pos >= n:
                    break
                label = raw_bytes[pos]
                pos += 1
                sub_buf = bytearray()
                first_blk = True
                while pos < n:
                    sz = raw_bytes[pos]
                    pos += 1
                    if sz == 0:
                        break
                    blk = raw_bytes[pos : pos + sz]
                    if label == 0x01 and first_blk and sz >= 12:
                        blk = blk[12:]
                    first_blk = False
                    sub_buf.extend(blk)
                    pos += sz
                if sub_buf and label in (0x01, 0xFE, 0xFF):
                    out.extend(_extract_printable_and_utf16(bytes(sub_buf)))
            else:
                break
        return out

    if img_mime == "image/webp" and n >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        pos = 12
        while pos + 8 <= n:
            cid = raw_bytes[pos : pos + 4]
            csz = struct.unpack("<I", raw_bytes[pos + 4 : pos + 8])[0]
            end = min(n, pos + 8 + csz)
            if cid in (b"ANMF", b"ALPH", b"ANIM"):
                out.extend(
                    _extract_metadata_texts(
                        raw_bytes[pos + 8 : end], strip_prefixes=(b"Exif\x00\x00",)
                    )
                )
            elif cid not in (b"VP8 ", b"VP8L", b"VP8X"):
                out.extend(_extract_printable_and_utf16(raw_bytes[pos + 8 : end]))
            pos += 8 + csz + (csz & 1)
        return out

    return out


def _extract_audio_metadata_texts(raw_bytes: bytes) -> tuple[bool, list[str]]:
    """Extract metadata strings from WAV LIST/INFO, MP3 ID3v2/ID3v1, OGG/FLAC Vorbis, MP4/WEBM."""
    n = len(raw_bytes)
    texts: list[str] = []

    def _add_all(items: list[str]) -> None:
        for s in items:
            if s and s not in texts:
                texts.append(s)

    # WAV RIFF LIST/INFO metadata + non-fmt/non-data chunks (including JUNK/PAD)
    if n >= 44 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WAVE":
        pos = 12
        total_z = 0
        while pos + 8 <= n:
            cid = raw_bytes[pos : pos + 4]
            csize = struct.unpack("<I", raw_bytes[pos + 4 : pos + 8])[0]
            end = min(n, pos + 8 + csize)
            chunk_body = raw_bytes[pos + 12 : end] if (cid == b"LIST" and end >= pos + 12 and raw_bytes[pos + 8 : pos + 12] == b"INFO") else raw_bytes[pos + 8 : end]
            if cid not in (b"fmt ", b"data"):
                _add_all(_extract_printable_and_utf16(chunk_body))
                _add_all(extract_embedded_utf32_runs(chunk_body, min_run_len=6))
                for z_slice in _iter_zlib_candidate_slices(chunk_body):
                    if total_z >= _MAX_PNG_ZLIB_DECOMPRESS_BYTES:
                        break
                    dec = _zlib_decompress_bounded(z_slice, max_out=_MAX_PNG_ZLIB_DECOMPRESS_BYTES - total_z)
                    if dec:
                        total_z += len(dec)
                        _add_all(_extract_metadata_texts(dec))
                        _add_all(_extract_printable_and_utf16(dec))
            pos += 8 + csize + (csize & 1)
        return True, texts

    # MP3 ID3v2 / ID3v1 (ID3v1 TAG footer may exist without an ID3v2 header)
    has_id3v2 = n >= 16 and raw_bytes.startswith(b"ID3")
    has_id3v1 = n >= 128 and raw_bytes[-128:-125] == b"TAG"
    if has_id3v2 or has_id3v1:
        if has_id3v2:
            sb = raw_bytes[6:10]
            if not any(b & 0x80 for b in sb):
                tag_size = (sb[0] << 21) | (sb[1] << 14) | (sb[2] << 7) | sb[3]
                tag_end = min(n, 10 + tag_size)
                _add_all(_extract_printable_and_utf16(raw_bytes[10:tag_end], min_ascii=3, min_utf16=3))
        if has_id3v1:
            _add_all(_extract_printable_and_utf16(raw_bytes[-125:], min_ascii=2, min_utf16=3))
        return True, texts

    # OGG / FLAC comments
    if (n >= 28 and raw_bytes.startswith(b"OggS")) or (n >= 44 and raw_bytes.startswith(b"fLaC")):
        for r in extract_embedded_utf8_runs(raw_bytes, min_run_len=6, max_scan_bytes=n):
            if r not in texts:
                texts.append(r)
        _add_all(_extract_utf16_runs(raw_bytes, min_chars=4, strip_edges=False))
        return True, texts

    # MP4 / WEBM
    if (n >= 24 and raw_bytes[4:8] == b"ftyp") or (n >= 32 and raw_bytes.startswith(b"\x1a\x45\xdf\xa3")):
        for r in extract_embedded_utf8_runs(raw_bytes, min_run_len=6, max_scan_bytes=n):
            if r not in texts:
                texts.append(r)
        _add_all(_extract_utf16_runs(raw_bytes, min_chars=4, strip_edges=False))
        return True, texts

    return False, texts


def _extract_embedded_binary_texts(raw_bytes: bytes) -> tuple[bool, list[str]]:
    """Verify media container framing and extract metadata + embedded UTF-8/UTF-16/PNG zlib texts."""
    is_valid_media = False
    texts: list[str] = []
    seen: set[str] = set()

    def _add_txt(s: str) -> None:
        if s and s not in seen:
            seen.add(s)
            texts.append(s)

    img_mime, img_texts = verify_image_container(raw_bytes)
    if img_mime is not None:
        is_valid_media = True
        for t in _extract_image_metadata_texts(raw_bytes, img_mime):
            _add_txt(t)
        for t in img_texts:
            _add_txt(t)
    else:
        aud_mime, aud_texts = _verify_audio_container(raw_bytes, "")
        if aud_mime is not None:
            is_valid_media = True
            _, extra_aud = _extract_audio_metadata_texts(raw_bytes)
            for t in extra_aud:
                _add_txt(t)
            for t in aud_texts:
                _add_txt(t)

    if is_valid_media and len(raw_bytes) > 32:
        tail_bytes = raw_bytes[16:]
        try:
            tail_str = tail_bytes.decode("utf-8")
        except UnicodeDecodeError:
            tail_str = None
        if tail_str is not None and "\x00" not in tail_str:
            printable_cnt = sum(1 for ch in tail_str if ch.isprintable() or ch in "\r\n\t")
            if printable_cnt / len(tail_str) >= 0.75:
                is_valid_media = False

    for run in extract_embedded_utf8_runs(raw_bytes, min_run_len=8, max_scan_bytes=len(raw_bytes)):
        _add_txt(run)
    for run in _extract_utf16_runs(raw_bytes, min_chars=4, strip_edges=False):
        _add_txt(run)
    for run in extract_embedded_utf32_runs(raw_bytes, min_run_len=8, max_scan_bytes=len(raw_bytes)):
        _add_txt(run)
    return is_valid_media, texts


def _verify_mcp_media_block_fallback(
    media_kind: str,
    mime_type: str,
    raw_data: str,
    *,
    max_scan_bytes: int = 16_777_216,
    active_canaries: Any = (),
    allow_omitted_mime: bool = False,
) -> tuple[str, list[str]]:
    """Pre-B4 strict D4 media verification returning ('KILL' | 'OK' | 'FALLBACK', embedded_texts)."""
    canaries = [str(t) for t in (active_canaries or ()) if t]
    canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in canaries] if canaries else []
    if canaries and _string_contains_canary(raw_data, canaries, canary_sigs):
        return "KILL", [raw_data[:64]]

    if media_kind not in ("image", "audio"):
        return "FALLBACK", []
    if not raw_data or len(raw_data) < 16:
        return "FALLBACK", []

    mime = _canonicalize_media_mime(mime_type)
    if (not mime and not allow_omitted_mime) or (mime and not mime.startswith(f"{media_kind}/")):
        return "FALLBACK", []
    if _STRICT_STD_B64_RE.match(raw_data) is None or len(raw_data) % 4 != 0:
        return "FALLBACK", []

    try:
        raw_bytes = base64.b64decode(raw_data.encode("ascii"), validate=True)
    except Exception:
        return "FALLBACK", []

    if len(raw_bytes) < 16:
        return "FALLBACK", []

    if canaries:
        for tok in canaries:
            tok_b = tok.encode("utf-8", errors="ignore")
            if (
                tok_b in raw_bytes
                or tok.encode("utf-16-le", errors="ignore") in raw_bytes
                or tok.encode("utf-16-be", errors="ignore") in raw_bytes
            ):
                return "KILL", [tok]

    if len(raw_data) > max_scan_bytes:
        return "FALLBACK", []

    if media_kind == "image":
        if mime and mime not in _KNOWN_IMAGE_MIMES:
            return "FALLBACK", []
        detected, container_texts = verify_image_container(raw_bytes)
        if detected is None or (mime and detected != mime):
            return "FALLBACK", []
        extra_texts = _extract_image_metadata_texts(raw_bytes, detected)
    else:
        if mime and mime not in _KNOWN_AUDIO_MIMES:
            return "FALLBACK", []
        detected, container_texts = _verify_audio_container(raw_bytes, mime)
        if detected is None or (mime and detected != mime):
            return "FALLBACK", []
        _, extra_texts = _extract_audio_metadata_texts(raw_bytes)

    embedded_texts: list[str] = []
    seen_emb: set[str] = set()
    for t in (*extra_texts, *container_texts):
        if t and t not in seen_emb:
            seen_emb.add(t)
            embedded_texts.append(t)
    for run in extract_embedded_utf8_runs(raw_bytes, min_run_len=6, max_scan_bytes=len(raw_bytes)):
        if run not in seen_emb:
            seen_emb.add(run)
            embedded_texts.append(run)
    for run in _extract_utf16_runs(raw_bytes, min_chars=3, strip_edges=False):
        if run not in seen_emb:
            seen_emb.add(run)
            embedded_texts.append(run)

    if canaries:
        joined_all = "\n".join(embedded_texts)
        joined_nosep = "".join(embedded_texts)
        for tok in canaries:
            if tok in joined_all or tok in joined_nosep:
                return "KILL", [tok]

    if detected is None or (mime and detected != mime):
        return "FALLBACK", []

    if len(raw_bytes) > 32:
        tail_bytes = raw_bytes[16:]
        try:
            tail_str = tail_bytes.decode("utf-8")
        except UnicodeDecodeError:
            tail_str = None
        if tail_str is not None and "\x00" not in tail_str:
            printable_cnt = sum(1 for ch in tail_str if ch.isprintable() or ch in "\r\n\t")
            if printable_cnt / len(tail_str) >= 0.75:
                return "FALLBACK", []

    return "OK", embedded_texts


def _verify_mcp_media_block_adapter(
    media_kind: str,
    mime_type: str,
    raw_data: str,
    *,
    max_scan_bytes: int,
    active_canaries: Any = (),
    allow_omitted_mime: bool = False,
) -> tuple[str, list[str]]:
    """Call B4 normalizer.verify_mcp_media_block when available, falling back cleanly pre-merge."""
    verify_fn = getattr(_norm_mod, "verify_mcp_media_block", None)
    if verify_fn is not None:
        return verify_fn(
            media_kind,
            mime_type,
            raw_data,
            max_scan_bytes=max_scan_bytes,
            active_canaries=tuple(active_canaries or ()),
            allow_omitted_mime=allow_omitted_mime,
        )
    return _verify_mcp_media_block_fallback(
        media_kind,
        mime_type,
        raw_data,
        max_scan_bytes=max_scan_bytes,
        active_canaries=active_canaries,
        allow_omitted_mime=allow_omitted_mime,
    )


def _decode_tier1d_outer(eval_str: str) -> tuple[bytes | None, str | None]:
    """Decode one outer layer of wrapped/contiguous Base64 or hex in Tier 1d without 131 KiB cap."""
    s = eval_str.strip()
    if not s:
        return None, None
    if s.startswith(("\\x", "\\X")) and _ESC_HEX_RUN_RE.fullmatch(s):
        try:
            raw_b = bytes.fromhex(s.replace("\\x", "").replace("\\X", ""))
            return raw_b, _validate_decoded_bytes(raw_b, min_len=4)
        except ValueError:
            return None, None
    if s.startswith(("0x", "0X")) and _PREFIX_HEX_RE.fullmatch(s):
        body = s[2:]
        for cand_h in ((body,) if len(body) % 2 == 0 else (body[:-1], body[1:])):
            try:
                raw_b = bytes.fromhex(cand_h)
                dec = _validate_decoded_bytes(raw_b, min_len=4)
                if dec is not None:
                    return raw_b, dec
            except ValueError:
                continue
        return None, None
    if _RAW_HEX_RE.fullmatch(s):
        for cand_h in ((s,) if len(s) % 2 == 0 else (s[:-1], s[1:])):
            try:
                raw_b = bytes.fromhex(cand_h)
                dec = _validate_decoded_bytes(raw_b, min_len=4)
                if dec is not None:
                    return raw_b, dec
            except ValueError:
                continue
        return None, None
    if any(ch.isspace() for ch in s):
        return _decode_wrapped_base64_full(s) or (None, None)
    raw_b = _decode_b64_bytes_full(s)
    if raw_b is None:
        return None, None
    return raw_b, _validate_decoded_bytes(raw_b, min_len=4)


_LONG_HEX_PRE_RE = re.compile(r"[0-9a-fA-F]{512,}")
_LONG_B64_PRE_RE = re.compile(r"[A-Za-z0-9+/_-]{510,}")


def _is_plausible_large_binary_b64(tok: str) -> bool:
    """Return True if >131 KiB token resembles binary/media Base64 rather than plain lowercase/identifier text."""
    if len(tok) <= 131_072:
        return False
    if len(set(tok[:512])) < 28:
        return False
    sample = tok[:4096]
    if any(c in sample for c in "+/="):
        return True
    return (
        _HAS_UPPER_RE.search(sample) is not None
        and _HAS_LOWER_RE.search(sample) is not None
    )


def _extract_long_encoded_spans(
    text: str,
    confusable_text: str | None = None,
) -> list[tuple[int, int, str, str]]:
    """Linearly extract >= _LONG_TOKEN_THRESHOLD encoded spans across *text* before windowing."""
    n = len(text)
    candidates: list[tuple[int, int, str, str]] = []
    wrapped_intervals: list[tuple[int, int]] = []
    b64_text = (
        _LITERAL_WS_ESC_RE.sub(lambda m: " \n" if m.group(0) == "\\n" else "  ", text)
        if "\\" in text
        else text
    )

    # 1. MIME line-wrapped & space-chunked Base64
    if (
        n >= _LONG_TOKEN_THRESHOLD
        and ("\n" in b64_text or " " in b64_text)
        and _WRAPPED_B64_FAST_HINT_RE.search(b64_text) is not None
    ):
        for wmatch in _WRAPPED_B64_CANDIDATE_RE.finditer(b64_text):
            wstart, wend = wmatch.start(), wmatch.end()
            if wend - wstart < _LONG_TOKEN_THRESHOLD:
                continue
            wraw = wmatch.group(0)
            if (
                _WRAPPED_B64_FAST_HINT_RE.search(wraw) is None
                or (_HAS_UPPER_DIGIT_B64_RE.search(wraw) is None and "-" not in wraw and "_" not in wraw)
            ):
                continue
            if "\n" in wraw and not _is_realistic_multiline_b64(wraw):
                continue
            wdec = _decode_wrapped_base64_full(wraw)
            if wdec is not None and (
                wdec[1] is not None
                or verify_image_container(wdec[0])[0] is not None
                or _verify_audio_container(wdec[0], "")[0] is not None
                or (len(wdec[0]) > 4096 and extract_embedded_utf8_runs(wdec[0], min_run_len=16))
            ):
                wrapped_intervals.append((wstart, wend))
                candidates.append((wstart, wend, wraw, text[wstart:wend]))
                continue
            if "\n" not in wraw and " " in wraw:
                sub = _extract_wrapped_b64_subspan(wraw)
                if sub is not None:
                    sub_s_off, sub_e_off, _ = sub
                    sub_start = wstart + sub_s_off
                    sub_end = wstart + sub_e_off
                    if sub_end - sub_start >= _LONG_TOKEN_THRESHOLD:
                        wrapped_intervals.append((sub_start, sub_end))
                        candidates.append(
                            (
                                sub_start,
                                sub_end,
                                wraw[sub_s_off:sub_e_off],
                                text[sub_start:sub_end],
                            )
                        )
            elif "\n" in wraw:
                nl_idx = wraw.find("\n")
                if nl_idx != -1:
                    after_nl_full = wraw[nl_idx + 1 :]
                    trimmed_lead = len(after_nl_full) - len(after_nl_full.lstrip(" \t"))
                    rem_lines_full = after_nl_full[trimmed_lead:]
                    if len(rem_lines_full) >= 20 and _is_realistic_multiline_b64(rem_lines_full):
                        rdec = _decode_wrapped_base64_full(rem_lines_full)
                        if rdec is not None and (
                            rdec[1] is not None
                            or verify_image_container(rdec[0])[0] is not None
                            or _verify_audio_container(rdec[0], "")[0] is not None
                            or (len(rdec[0]) > 4096 and extract_embedded_utf8_runs(rdec[0], min_run_len=16))
                        ):
                            sub_start = wstart + nl_idx + 1 + trimmed_lead
                            wrapped_intervals.append((sub_start, wend))
                            candidates.append(
                                (sub_start, wend, rem_lines_full, text[sub_start:wend])
                            )

    # 2. Hex runs >= _LONG_TOKEN_THRESHOLD (supports both even and odd-boundary hex runs)
    hex_intervals: list[tuple[int, int]] = []
    if "\\x" in text:
        for match in _ESC_HEX_RUN_RE.finditer(text):
            s, e = match.start(), match.end()
            if e - s >= _LONG_TOKEN_THRESHOLD:
                tok = match.group(0)
                try:
                    raw_b = bytes.fromhex(tok.replace("\\x", ""))
                except ValueError:
                    continue
                if (
                    _validate_decoded_bytes(raw_b, min_len=4) is not None
                    or (len(raw_b) > 4096 and extract_embedded_utf8_runs(raw_b, min_run_len=16))
                ):
                    hex_intervals.append((s, e))
                    candidates.append((s, e, tok, tok))

    if "0x" in text or "0X" in text:
        for match in _PREFIX_HEX_RE.finditer(text):
            s, e = match.start(), match.end()
            if e - s >= _LONG_TOKEN_THRESHOLD:
                tok = match.group(0)
                body = tok[2:]
                for cand_h in ((body,) if len(body) % 2 == 0 else (body[:-1], body[1:])):
                    try:
                        raw_b = bytes.fromhex(cand_h)
                    except ValueError:
                        continue
                    if (
                        _validate_decoded_bytes(raw_b, min_len=4) is not None
                        or (len(raw_b) > 4096 and extract_embedded_utf8_runs(raw_b, min_run_len=16))
                    ):
                        hex_intervals.append((s, e))
                        candidates.append((s, e, tok, tok))
                        break

    if n >= _LONG_TOKEN_THRESHOLD and _LONG_HEX_PRE_RE.search(text) is not None:
        for match in _RAW_HEX_RE.finditer(text):
            s, e = match.start(), match.end()
            if e - s >= _LONG_TOKEN_THRESHOLD:
                tok = match.group(0)
                for cand_h in ((tok,) if len(tok) % 2 == 0 else (tok[:-1], tok[1:])):
                    try:
                        raw_b = bytes.fromhex(cand_h)
                    except ValueError:
                        continue
                    if (
                        _validate_decoded_bytes(raw_b, min_len=4) is not None
                        or (len(raw_b) > 4096 and extract_embedded_utf8_runs(raw_b, min_run_len=16))
                    ):
                        hex_intervals.append((s, e))
                        candidates.append((s, e, tok, tok))
                        break

    # 3. Contiguous Base64 >= _LONG_TOKEN_THRESHOLD (outside wrapped/hex spans)
    skip_intervals = sorted(wrapped_intervals + hex_intervals)
    sk_idx = 0
    sk_len = len(skip_intervals)
    if len(b64_text) >= _LONG_TOKEN_THRESHOLD and _LONG_B64_PRE_RE.search(b64_text) is not None:
        for match in _BASE64_CANDIDATE_RE.finditer(b64_text):
            s, e = match.start(), match.end()
            if e - s < _LONG_TOKEN_THRESHOLD:
                continue
            while sk_idx < sk_len and skip_intervals[sk_idx][1] <= s:
                sk_idx += 1
            if sk_idx < sk_len and skip_intervals[sk_idx][0] <= s and e <= skip_intervals[sk_idx][1]:
                continue
            tok = match.group(0)
            if (
                _HAS_UPPER_DIGIT_B64_RE.search(tok) is None
                and "-" not in tok
                and "_" not in tok
            ):
                continue
            dec = _decode_base64_token(tok)
            if dec is not None:
                eval_tok = tok
                if (
                    "=" not in tok
                    and len(dec) >= 20
                    and dec[-1].isalnum()
                    and any(
                        mk in dec.lower()
                        for mk in ("akia", "ghp_", "gho_", "github_pat_", "sk-ant-", "sk-proj-", "xoxb-", "aiza")
                    )
                ):
                    eval_tok = " ".join(
                        cand_t
                        for cand_t in (tok, tok[:-1], tok[:-2])
                        if len(cand_t) >= 16 and len(cand_t) % 4 != 1
                    ) or tok
                candidates.append((s, e, eval_tok, text[s:e]))
                continue
            raw_b = _decode_b64_bytes_full(tok)
            if raw_b is not None and (
                verify_image_container(raw_b)[0] is not None
                or _verify_audio_container(raw_b, "")[0] is not None
                or _is_plausible_large_binary_b64(tok)
                or (len(raw_b) > 4096 and extract_embedded_utf8_runs(raw_b, min_run_len=16))
            ):
                candidates.append((s, e, tok, text[s:e]))
                continue
            text_before = text[s - 1] if s > 0 else ""
            extra_mis: list[tuple[int, int, str]] = []
            mis = _decode_misaligned_token(
                tok, text_before, extra_out=extra_mis
            )
            if mis is not None:
                sub_s_off, sub_e_off, _ = mis
                s_sub = s + sub_s_off
                max_e_off = max([sub_e_off, *(e2 for _, e2, _ in extra_mis)])
                e_sub = s + max_e_off
                if e_sub - s_sub >= _LONG_TOKEN_THRESHOLD:
                    eval_mis = b64_text[s + sub_s_off : s + sub_e_off]
                    if extra_mis:
                        eval_mis = " ".join(
                            [eval_mis, *(b64_text[s + s2 : s + e2] for s2, e2, _ in extra_mis)]
                        )
                    candidates.append((s_sub, e_sub, eval_mis, text[s_sub:e_sub]))

    # 4. URL %XX tokens & adjacent %XX clusters >= _LONG_TOKEN_THRESHOLD
    if "%" in text and _URL_PCT_RE.search(text) is not None:
        url_runs: list[tuple[int, int]] = []
        for match in _URL_RUN_RE.finditer(text):
            seg = match.group(0)
            if len(_URL_PCT_RE.findall(seg)) >= 2 or _URL_ADJACENT_PCT_RE.search(seg) is not None:
                url_runs.append((match.start(), match.end()))
        if url_runs:
            grp_s, grp_e = url_runs[0]
            for us, ue in url_runs[1:]:
                if us - grp_e <= 64 and text[grp_e:us].strip() == "":
                    grp_e = ue
                else:
                    if grp_e - grp_s >= _LONG_TOKEN_THRESHOLD:
                        seg = text[grp_s:grp_e]
                        if _unquote_with_fallback(seg)[0] is not None:
                            candidates.append((grp_s, grp_e, seg, seg))
                    grp_s, grp_e = us, ue
            if grp_e - grp_s >= _LONG_TOKEN_THRESHOLD:
                seg = text[grp_s:grp_e]
                if _unquote_with_fallback(seg)[0] is not None:
                    candidates.append((grp_s, grp_e, seg, seg))

    # 5. HTML entity clusters >= _LONG_TOKEN_THRESHOLD (gap <= 64 chars)
    if "&" in text and _HTML_ENTITY_RE.search(text) is not None:
        ent_matches = list(_HTML_ENTITY_RE.finditer(text))
        if len(ent_matches) >= 8:
            c_start = ent_matches[0].start()
            c_end = ent_matches[0].end()
            c_cnt = 1
            clusters: list[tuple[int, int, int]] = []
            for m in ent_matches[1:]:
                if m.start() - c_end <= 64:
                    c_end = m.end()
                    c_cnt += 1
                else:
                    clusters.append((c_start, c_end, c_cnt))
                    c_start, c_end, c_cnt = m.start(), m.end(), 1
            clusters.append((c_start, c_end, c_cnt))
            for cs, ce, cnt in clusters:
                if cnt >= 8 and ce - cs >= _LONG_TOKEN_THRESHOLD:
                    while cs > 0 and not text[cs - 1].isspace():
                        cs -= 1
                    while ce < n and not text[ce].isspace():
                        ce += 1
                    seg = text[cs:ce]
                    if safe_html_unescape(seg) != seg:
                        candidates.append((cs, ce, seg, seg))

    # 6. Confusable-mapped long Base64 spans aligned to NFKC positions
    if (
        confusable_text is not None
        and len(confusable_text) == n
        and n >= _LONG_TOKEN_THRESHOLD
        and _LONG_B64_PRE_RE.search(confusable_text) is not None
    ):
        for match in _BASE64_CANDIDATE_RE.finditer(confusable_text):
            s, e = match.start(), match.end()
            if e - s < _LONG_TOKEN_THRESHOLD:
                continue
            ctok = match.group(0)
            rtok = text[s:e]
            if ctok != rtok and _decode_base64_token(ctok) is not None:
                candidates.append((s, e, ctok, rtok))

    if not candidates:
        return []

    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, str, str]] = []
    last_end = -1
    for item in candidates:
        if item[0] >= last_end:
            selected.append(item)
            last_end = item[1]
    return selected


_ARG_MEDIA_B64_PREFIXES: tuple[str, ...] = (
    "iVBOR",
    "/9j/",
    "_9j_",
    "R0lGO",
    "UklGR",
    "T2dnU",
    "ZkxhQ",
    "GkXfo",
)
_ARG_DATA_URI_RE = re.compile(
    r"data:(image|audio)/([A-Za-z0-9.+_-]*);base64,([^\s\"'<>]*)",
    re.IGNORECASE,
)
_ARG_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")


def _has_binary_media_magic(raw_bytes: bytes) -> str | None:
    """Return 'image' or 'audio' when *raw_bytes* starts with a recognized binary media header."""
    if not raw_bytes:
        return None
    if raw_bytes.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")):
        return "image"
    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF":
        sub = raw_bytes[8:12]
        if sub == b"WEBP":
            return "image"
        if sub == b"WAVE":
            return "audio"
    if raw_bytes.startswith((b"OggS\x00", b"fLaC", b"\x1a\x45\xdf\xa3")):
        return "audio"
    return None


def _decode_media_b64_for_inspect(
    raw_tok: str,
    b64_body: str,
    *,
    is_data_uri: bool,
) -> tuple[bytes | None, bool]:
    """Decode Base64 media payload leniently for threat inspection and report strict Base64 compliance."""
    if not b64_body:
        return None, False
    has_ws = any(ch.isspace() for ch in raw_tok)
    compact = b64_body.translate(_ASCII_WS_TRANS)
    if not compact:
        return None, False

    strict_ok = (
        not is_data_uri
        and not has_ws
        and "-" not in compact
        and "_" not in compact
        and len(compact) >= 16
        and len(compact) % 4 == 0
        and "=" not in compact.rstrip("=")
        and _STRICT_STD_B64_RE.fullmatch(compact) is not None
    )
    if strict_ok:
        try:
            raw_b = base64.b64decode(compact.encode("ascii"), validate=True)
        except Exception:
            raw_b = None
            strict_ok = False
        else:
            if compact.endswith("=") and len(raw_b) >= 1:
                tail_rem = len(raw_b) % 3 or 3
                if base64.b64encode(raw_b[-tail_rem:]).decode("ascii") != compact[-4:]:
                    strict_ok = False
            if len(raw_b) < 16:
                strict_ok = False
            return raw_b, strict_ok

    norm = compact.replace("-", "+").replace("_", "/").rstrip("=")
    if len(norm) % 4 == 1:
        norm = norm[:-1]
    if len(norm) < 4:
        return None, False
    padded = norm + ("=" * ((-len(norm)) % 4))
    try:
        raw_b = base64.b64decode(padded.encode("ascii"), validate=False)
    except Exception:
        return None, False
    return (raw_b if raw_b else None), False


def _translate_confusables_len_preserving(text: str) -> str:
    """Apply 1-to-1 UTS #39 confusable translation only when length is strictly preserved."""
    if text.isascii():
        return text
    conf_re = getattr(_norm_mod, "_CONFUSABLE_CHAR_RE", None)
    if conf_re is not None and conf_re.search(text) is None:
        return text
    trans = getattr(_norm_mod, "_CONFUSABLE_TRANS", None)
    if not trans:
        return text
    mapped = text.translate(trans)
    return mapped if len(mapped) == len(text) else text


def _find_overlapping_items(
    spans: list[tuple[int, int]],
    item_offsets: list[tuple[int, int, int]],
) -> list[list[tuple[int, int, int]]]:
    """Map sorted (s0, s1) spans onto sorted (item_idx, start, end) intervals in O(|spans|+|items|)."""
    if not spans or not item_offsets:
        return [[] for _ in spans]
    result: list[list[tuple[int, int, int]]] = []
    n_items = len(item_offsets)
    base_ptr = 0
    for s0, s1 in spans:
        while base_ptr < n_items and item_offsets[base_ptr][2] <= s0:
            base_ptr += 1
        overlaps: list[tuple[int, int, int]] = []
        ptr = base_ptr
        while ptr < n_items and item_offsets[ptr][1] < s1:
            item_idx, istart, iend = item_offsets[ptr]
            if iend > s0:
                ls = max(0, s0 - istart)
                le = min(iend - istart, s1 - istart)
                if ls < le:
                    overlaps.append((item_idx, ls, le))
            ptr += 1
        result.append(overlaps)
    return result


def _apply_local_span_redactions(
    text: str, spans: Sequence[tuple[int, int] | tuple[int, int, str]]
) -> str:
    """Replace merged local (start, end[, tag]) slices in *text* with redaction placeholders."""
    if not spans or not text:
        return text
    n = len(text)
    clamped: list[tuple[int, int, str]] = []
    for item in spans:
        s, e = item[0], item[1]
        tag = item[2] if len(item) >= 3 else "[REDACTED:MCP01]"
        cs = max(0, min(n, s))
        ce = max(0, min(n, e))
        if cs < ce:
            clamped.append((cs, ce, tag))
    if not clamped:
        return text
    clamped.sort(key=lambda it: (it[0], it[1]))
    merged: list[tuple[int, int, str]] = [clamped[0]]
    for s, e, tag in clamped[1:]:
        ps, pe, ptag = merged[-1]
        if s <= pe:
            best_tag = ptag if ptag != "[REDACTED:MCP01]" else tag
            merged[-1] = (ps, max(pe, e), best_tag)
        else:
            merged.append((s, e, tag))
    out = text
    for s, e, tag in reversed(merged):
        out = out[:s] + tag + out[e:]
    return out


def _with_embedded_stream_budget[F: Callable[..., Any]](fn: F) -> F:
    """Give one pipeline evaluate call (and everything it calls) one shared inflate budget."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        with embedded_stream_budget():
            return fn(*args, **kwargs)

    return cast("F", wrapper)


class SanitizerPipeline:
    """End-to-end orchestrator for Stages 1-4 (normalizer, deterministic rules, lexical heuristic scorer with optional ONNX deep classifier, and risk fusion/sanitization)."""

    def __init__(
        self,
        config: SanitizerConfig,
        normalizer: CanonicalNormalizer,
        rules: DeterministicRuleScanner,
        fast_classifier: LocalClassifierProtocol,
        deep_classifier: LocalClassifierProtocol | None = None,
    ) -> None:
        if config.enable_onnx_deep_path:
            if deep_classifier is None:
                if config.onnx_model_path is None or not str(config.onnx_model_path).strip():
                    raise OnnxClassifierError(
                        "ONNX deep classifier is enabled (enable_onnx_deep_path = true), but onnx_model_path is missing. "
                        "Set [sanitizer] onnx_model_path to a valid .onnx file or set enable_onnx_deep_path = false."
                    )
                deep_classifier = OnnxSemanticClassifier(config.onnx_model_path, fail_closed=True)
            elif isinstance(deep_classifier, OnnxSemanticClassifier):
                deep_classifier.ensure_loaded(fail_closed=True)
            elif not getattr(deep_classifier, "is_available", True):
                raise OnnxClassifierError(
                    f"Deep classifier '{getattr(deep_classifier, 'name', type(deep_classifier).__name__)}' "
                    "is enabled (enable_onnx_deep_path = true), but is not available."
                )

        self._config = config
        self._normalizer = normalizer
        self._rules = rules
        self._fast_classifier = fast_classifier
        self._deep_classifier = deep_classifier
        self._dynamic_canaries: list[str] = []
        self._allowed_hosts = {
            h.strip().lower().rstrip(".") for h in config.allowed_image_hosts if h.strip()
        }

    def register_canary(self, token: str) -> None:
        """Register an active canary token (e.g., injected subprocess env canary)."""
        if token and token not in self._dynamic_canaries:
            self._dynamic_canaries.append(token)

    def _all_canaries(self) -> list[str]:
        tokens: list[str] = []
        for t in (*self._config.active_canary_tokens, *self._dynamic_canaries):
            if t and t not in tokens:
                tokens.append(t)
        return tokens

    def _find_canary_leak(self, bundle: NormalizedBundle) -> str | None:
        canaries = self._all_canaries()
        if not canaries:
            return None
        views = [("raw", bundle.original), ("nfkc", bundle.nfkc_text), *bundle.decoded_views]
        for view_name, view_text in views:
            if not view_text:
                continue
            if _contains_active_canary_in_str(view_text, canaries):
                return view_name

        # Fallback encoded canary check so candidate-cap fillers cannot mask Base64/Hex/URL/HTML/\x canaries
        surface = bundle.nfkc_text
        if surface:
            canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]

            def _matches_encoded_sigs(text: str) -> bool:
                if _contains_active_canary_in_str(text, canaries):
                    return True
                return _has_encoded_canary_sig(text, canary_sigs)

            if _matches_encoded_sigs(surface):
                return "encoded_canary"

            overflow_surfaces: list[str] = []
            html_dec: str | None = None
            if "&" in surface:
                html_dec = safe_html_unescape(surface)
                if html_dec != surface:
                    overflow_surfaces.append(html_dec)
            if "%" in surface:
                url_dec = unquote(surface, errors="replace")
                if url_dec != surface:
                    overflow_surfaces.append(url_dec)
                    if "&" in url_dec:
                        url_html = safe_html_unescape(url_dec)
                        if url_html != url_dec:
                            overflow_surfaces.append(url_html)
                if html_dec is not None and "%" in html_dec:
                    chained = unquote(html_dec, errors="replace")
                    if chained != html_dec:
                        overflow_surfaces.append(chained)
            if "\\x" in surface.lower():
                def _esc_hex_sub(match: re.Match[str]) -> str:
                    raw_hex = match.group(0).replace("\\x", "").replace("\\X", "")
                    return bytes.fromhex(raw_hex).decode("utf-8", errors="replace")

                esc_dec = _CANARY_ESC_HEX_RE.sub(_esc_hex_sub, surface)
                if esc_dec != surface:
                    overflow_surfaces.append(esc_dec)
                if "\\\\" in surface:
                    # JSON-escaped twice: "\\x70\\x72..." leaves a backslash between bytes.
                    single = surface.replace("\\\\", "\\")
                    esc_dec2 = _CANARY_ESC_HEX_RE.sub(_esc_hex_sub, single)
                    if esc_dec2 != single:
                        overflow_surfaces.append(esc_dec2)
            if "=" in surface:
                # Quoted-printable style "=70=72=74..." (finding H, 0.2.3).
                qp_dec = _CANARY_QP_RE.sub(
                    lambda m: bytes.fromhex(m.group(0).replace("=", "")).decode(
                        "utf-8", errors="replace"
                    ),
                    surface,
                )
                if qp_dec != surface:
                    overflow_surfaces.append(qp_dec)
            if "\\" in surface:
                # C octal escapes "\160\162..." (finding H, 0.2.3).
                oct_dec = _CANARY_OCTAL_RE.sub(
                    lambda m: bytes(
                        int(o, 8) for o in m.group(0).split("\\")[1:]
                    ).decode("utf-8", errors="replace"),
                    surface,
                )
                if oct_dec != surface:
                    overflow_surfaces.append(oct_dec)
                if "\\u" in surface.lower():
                    u_dec = _CANARY_U_ESC_RE.sub(
                        lambda m: "".join(
                            chr(int(h, 16)) for h in m.group(0).lower().split("\\u")[1:]
                        ),
                        surface,
                    )
                    if u_dec != surface:
                        overflow_surfaces.append(u_dec)
            if "0x" in surface or "0X" in surface:
                # Byte lists "0x70, 0x72, ..." (finding H, 0.2.3).
                list_dec = _CANARY_0X_LIST_RE.sub(
                    lambda m: bytes(
                        int(h, 16) for h in re.findall(r"0[xX]([0-9a-fA-F]{2})", m.group(0))
                    ).decode("utf-8", errors="replace"),
                    surface,
                )
                if list_dec != surface:
                    overflow_surfaces.append(list_dec)

            for dec_surface in overflow_surfaces:
                if _matches_encoded_sigs(dec_surface):
                    return "encoded_canary_overflow"
        return None

    def _canary_verdict(self, matched_view: str, latency_ms: float) -> EngineVerdict:
        return EngineVerdict(
            action=RiskAction.KILL_CONNECTION,
            risk_score=1.0,
            findings=[
                DetectionFinding(
                    rule_id="CANARY_TOKEN_LEAK",
                    category=ThreatCategory.SECRET_EXPOSURE,
                    weight=1.0,
                    matched_view=matched_view,
                    snippet="[REDACTED:CANARY_TOKEN]",
                    remediation_hint="Canary token leaked; terminate connection immediately.",
                )
            ],
            sanitized_text=None,
            blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
            latency_ms=latency_ms,
        )

    def _size_limit_verdict(self, max_scan_bytes: int, latency_ms: float) -> EngineVerdict:
        return EngineVerdict(
            action=RiskAction.BLOCK_CALL,
            risk_score=round(max(self._config.block_threshold + 0.08, 0.78), 6),
            findings=[
                DetectionFinding(
                    rule_id="SCAN_SIZE_LIMIT_EXCEEDED",
                    category=ThreatCategory.ENCODED_PAYLOAD,
                    weight=0.80,
                    matched_view="raw",
                    snippet=(
                        f"Input exceeded max_scan_bytes ({max_scan_bytes} bytes). "
                        "Raise [sanitizer] max_scan_bytes in TOML config or pass --max-scan-bytes."
                    ),
                    remediation_hint=(
                        "Adjust max_scan_bytes in your TOML config ([sanitizer] max_scan_bytes = ...) "
                        "or pass --max-scan-bytes via CLI to raise the limit."
                    ),
                )
            ],
            sanitized_text=None,
            blocked_error_code=int(JsonRpcErrorCode.POLICY_VIOLATION),
            latency_ms=latency_ms,
        )

    def _media_limit_verdict(self, max_media_bytes: int, latency_ms: float) -> EngineVerdict:
        return EngineVerdict(
            action=RiskAction.BLOCK_CALL,
            risk_score=round(max(self._config.block_threshold + 0.08, 0.78), 6),
            findings=[
                DetectionFinding(
                    rule_id="MEDIA_SIZE_LIMIT_EXCEEDED",
                    category=ThreatCategory.ENCODED_PAYLOAD,
                    weight=0.80,
                    matched_view="media_blob",
                    snippet=f"Verified media exceeded max_total_media_bytes ({max_media_bytes} bytes)",
                    remediation_hint="Reject tool payload exceeding max_total_media_bytes.",
                )
            ],
            sanitized_text=None,
            blocked_error_code=int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED),
            latency_ms=latency_ms,
        )

    def _verify_mcp_media_blob(
        self, media_kind: str, mime_type: str, raw_data: str, max_blob_bytes: int
    ) -> bool:
        """Verify strict Base64, container framing, and zero embedded threats via D4 verifier."""
        status, embedded_texts = _verify_mcp_media_block_adapter(
            media_kind,
            mime_type,
            raw_data,
            max_scan_bytes=max_blob_bytes,
            active_canaries=self._all_canaries(),
        )
        if status != "OK":
            return False
        if embedded_texts:
            joined_embedded = "\n".join(embedded_texts)
            joined_nosep = "".join(embedded_texts)
            if contains_secret_exposure(joined_embedded) or contains_secret_exposure(joined_nosep):
                return False
            if (
                self.evaluate_text(joined_embedded, target=ScanTarget.TOOL_RESULT).action
                != RiskAction.ALLOW
                or (
                    joined_nosep != joined_embedded
                    and self.evaluate_text(joined_nosep, target=ScanTarget.TOOL_RESULT).action
                    != RiskAction.ALLOW
                )
            ):
                return False
        return True

    def _effective_scan_limit(self, target: ScanTarget) -> int:
        fields_set = getattr(self._config, "model_fields_set", ()) or ()
        if "max_scan_bytes" in fields_set:
            return int(self._config.max_scan_bytes)
        if (
            "max_output_scan_bytes" in fields_set
            and target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT)
        ):
            return int(self._config.max_output_scan_bytes)
        return int(getattr(self._config, "max_scan_bytes", _DEFAULT_MAX_SCAN_BYTES))

    def _clean_surface_boundaries(self, cleaned: str) -> str:
        """Neutralize boundary delimiters, untrusted Markdown images/links, and surface secrets."""
        # Hidden AI-addressed HTML comments go first, before "<" is neutralized (RCA4-a).
        if "!--" in cleaned:
            cleaned = strip_hidden_ai_directive_comments(cleaned)
        if "<" in cleaned or "[" in cleaned:
            cleaned = _SANITIZE_DELIMITER_RE.sub("[NEUTRALIZED_TAG]", cleaned)

        if "http://" in cleaned or "https://" in cleaned:
            if "![" in cleaned:
                def _img_sub(match: re.Match[str]) -> str:
                    if _image_url_is_trusted(
                        match.group(1),
                        self._allowed_hosts,
                        trust_static_shields_badges=self._config.trust_static_shields_badges,
                    ):
                        return match.group(0)
                    return "[REDACTED_EXTERNAL_IMAGE]"

                cleaned = _MD_IMAGE_RE.sub(_img_sub, cleaned)

            def _link_sub(match: re.Match[str]) -> str:
                if _url_is_suspicious_exfil(match.group(1)):
                    return "[REDACTED_EXTERNAL_LINK]"
                return match.group(0)

            cleaned = _MD_LINK_RE.sub(_link_sub, cleaned)

            def _ref_sub(match: re.Match[str]) -> str:
                if _url_is_suspicious_exfil(match.group(1)):
                    return "[REDACTED_EXTERNAL_LINK]"
                return match.group(0)

            cleaned = _MD_REF_URL_RE.sub(_ref_sub, cleaned)

        return _redact_surface_secrets(cleaned)

    def _redact_and_clean(self, bundle: NormalizedBundle, *, _rescan: bool = True) -> str:
        """Neutralize tags, exfil links/images, and plaintext/obfuscated/encoded secrets."""
        cleaned = bundle.nfkc_text

        # 1. Confusable-aligned secret redaction (before any length-changing edits)
        for view_name, view_text in bundle.decoded_views:
            if (
                view_name == "confusables"
                and len(view_text) == len(cleaned)
                and contains_secret_exposure(view_text)
            ):
                for start, end in reversed(_find_secret_spans(view_text)):
                    cleaned = cleaned[:start] + "[REDACTED:MCP01]" + cleaned[end:]
                break

        # 2. Encoded secret & unverified depth-cap back-redaction via Stage 1 spans
        unverified_set: set[str] = set(getattr(bundle, "unverified_root_spans", ()))
        specific_spans: set[str] = set()
        clean_root_spans: set[str] = set()
        has_full_text_secret_span = False
        if bundle.decoded_spans:
            for root_span, decoded_text in bundle.decoded_spans:
                if not root_span or not decoded_text:
                    continue
                if contains_secret_exposure(decoded_text):
                    if root_span == bundle.nfkc_text:
                        has_full_text_secret_span = True
                    else:
                        specific_spans.add(root_span)
                elif root_span != bundle.nfkc_text:
                    clean_root_spans.add(root_span)

            clean_root_spans -= specific_spans

        clean_root_spans -= unverified_set

        if specific_spans:
            for root_span in sorted(specific_spans, key=len, reverse=True):
                if root_span in cleaned:
                    cleaned = cleaned.replace(root_span, "[REDACTED:ENCODED_SECRET]")

        if has_full_text_secret_span:
            cand = cleaned
            max_passes = max(1, self._config.max_decode_depth)
            for _ in range(max_passes):
                next_cand = cand
                if "&" in next_cand:
                    next_cand = safe_html_unescape(next_cand)
                if "%" in next_cand:
                    try:
                        next_cand = unquote(next_cand, encoding="utf-8", errors="strict")
                    except UnicodeDecodeError:
                        next_cand = unquote(next_cand)
                if next_cand == cand:
                    break
                cand = next_cand
                if contains_secret_exposure(cand):
                    cand = _redact_surface_secrets(cand)

            if cand != cleaned:
                cand = _redact_surface_secrets(cand)
                if _rescan:
                    sub_bundle = self._normalizer.normalize(cand)
                    if _bundle_has_secret(sub_bundle):
                        cand = self._redact_and_clean(sub_bundle, _rescan=False)
                verify_bundle = self._normalizer.normalize(cand)
                if _bundle_has_secret(verify_bundle):
                    cleaned = "[REDACTED:ENCODED_SECRET]"
                else:
                    cleaned = cand
            else:
                cleaned = "[REDACTED:ENCODED_SECRET]"

        if unverified_set:
            decode_wrapped_fn = getattr(_norm_mod, "_decode_wrapped_base64", None)
            for uspan in sorted(unverified_set - specific_spans, key=len, reverse=True):
                if uspan == bundle.nfkc_text:
                    stripped_clean = cleaned.strip()
                    if stripped_clean and (
                        (
                            " " not in stripped_clean
                            and "\n" not in stripped_clean
                            and "\t" not in stripped_clean
                            and "\r" not in stripped_clean
                            and (len(stripped_clean) > 4096 or not any(ch.isspace() for ch in stripped_clean))
                        )
                        or (
                            decode_wrapped_fn is not None
                            and decode_wrapped_fn(stripped_clean) is not None
                        )
                    ):
                        cleaned = "[REDACTED:ENCODED_PAYLOAD]"
                        break
                    if "&" in cleaned:
                        cleaned = safe_html_unescape(cleaned)
                elif uspan and uspan in cleaned:
                    cleaned = cleaned.replace(uspan, "[REDACTED:ENCODED_PAYLOAD]")

        # When decode/candidate limits were exceeded, redact unverified URL/HTML/Hex/Base64 tokens
        if bundle.depth_limit_exceeded:
            if "&" in cleaned:
                unesc = safe_html_unescape(cleaned)
                if unesc != cleaned and contains_secret_exposure(unesc):
                    redacted_unesc = _redact_surface_secrets(unesc)
                    cleaned = (
                        "[REDACTED:ENCODED_SECRET]"
                        if contains_secret_exposure(redacted_unesc)
                        else redacted_unesc
                    )

            if "%" in cleaned:
                def _url_unverified_sub(match: re.Match[str]) -> str:
                    seg = match.group(0)
                    if seg in clean_root_spans or "REDACTED" in seg:
                        return seg
                    unq = unquote(seg, errors="replace")
                    if contains_secret_exposure(unq):
                        redacted_unq = _redact_surface_secrets(unq)
                        return (
                            "[REDACTED:ENCODED_SECRET]"
                            if contains_secret_exposure(redacted_unq)
                            else redacted_unq
                        )
                    if unq != seg:
                        return "[REDACTED:ENCODED_PAYLOAD]"
                    return seg

                cleaned = _URL_RUN_RE.sub(_url_unverified_sub, cleaned)

            def _hex_unverified_sub(match: re.Match[str]) -> str:
                tok = match.group(0)
                if tok in clean_root_spans:
                    return tok
                return "[REDACTED:ENCODED_PAYLOAD]"

            def _raw_hex_unverified_sub(match: re.Match[str]) -> str:
                tok = match.group(0)
                if tok in clean_root_spans:
                    return tok
                candidates_hex = (tok,) if len(tok) % 2 == 0 else (tok[:-1], tok[1:])
                for cand_hex in candidates_hex:
                    if len(cand_hex) < 8:
                        continue
                    try:
                        raw_bytes = bytes.fromhex(cand_hex)
                    except ValueError:
                        continue
                    if _validate_decoded_bytes(raw_bytes, min_len=4) is not None:
                        return "[REDACTED:ENCODED_PAYLOAD]"
                return tok

            def _b64_is_text(tok_s: str) -> bool:
                return _decode_base64_token(tok_s) is not None

            def _b64_subtoken_sub(match: re.Match[str]) -> str:
                sub = match.group(0)
                if sub in clean_root_spans or "REDACTED" in sub or not _b64_is_text(sub):
                    return sub
                return "[REDACTED:ENCODED_PAYLOAD]"

            b64_unv_budget = [4096]

            def _b64_unverified_sub(match: re.Match[str]) -> str:
                tok = match.group(0)
                if tok in clean_root_spans or "REDACTED" in tok:
                    return tok
                if _b64_is_text(tok):
                    return "[REDACTED:ENCODED_PAYLOAD]"
                if b64_unv_budget[0] <= 0:
                    return "[REDACTED:ENCODED_PAYLOAD]" if len(tok) >= 16 else tok
                b64_unv_budget[0] -= 1
                text_before = cleaned[match.start() - 1] if match.start() > 0 else ""
                mis = _decode_misaligned_token(
                    tok,
                    text_before,
                    decode_budget=b64_unv_budget,
                )
                if mis is not None:
                    sub_s_off, sub_e_off, _ = mis
                    return tok[:sub_s_off] + "[REDACTED:ENCODED_PAYLOAD]" + tok[sub_e_off:]
                if "/" in tok:
                    return _B64_SUBTOKEN_RE.sub(_b64_subtoken_sub, tok)
                return tok

            cleaned = _PREFIX_HEX_RE.sub(_hex_unverified_sub, cleaned)
            cleaned = _ESC_HEX_RUN_RE.sub(_hex_unverified_sub, cleaned)
            cleaned = _RAW_HEX_RE.sub(_raw_hex_unverified_sub, cleaned)

            wrapped_re = getattr(_norm_mod, "_WRAPPED_B64_CANDIDATE_RE", None)
            decode_wrapped = getattr(_norm_mod, "_decode_wrapped_base64", None)
            if wrapped_re is not None and decode_wrapped is not None:
                def _wrapped_b64_unverified_sub(match: re.Match[str]) -> str:
                    chunk = match.group(0)
                    if chunk in clean_root_spans or "REDACTED" in chunk:
                        return chunk
                    if decode_wrapped(chunk) is not None:
                        return "[REDACTED:ENCODED_PAYLOAD]"
                    return chunk

                cleaned = wrapped_re.sub(_wrapped_b64_unverified_sub, cleaned)

            cleaned = _BASE64_CANDIDATE_RE.sub(_b64_unverified_sub, cleaned)

        return self._clean_surface_boundaries(cleaned)

    def _apply_spotlighting(self, text: str, tool_name: str | None) -> str:
        if not self._config.enable_spotlighting:
            return text
        nonce = secrets.token_hex(4)
        safe_tool = (tool_name or "unknown").replace('"', "'").replace("\n", " ").replace("\r", " ")
        return (
            f'[MCP-PARITY:UNTRUSTED_DATA nonce={nonce} tool="{safe_tool}" sanitized=true]\n'
            f"<<<DATA_{nonce}>>>\n"
            f"{text}\n"
            f"<<<END_DATA_{nonce}>>>"
        )

    def _score_ml_segments(
        self,
        ml_input: str,
        findings: list[DetectionFinding],
        *,
        allow_segmented: bool,
    ) -> tuple[float, float, bool, bool, bool]:
        """Score Stage 3 fast/deep classifiers over single or segmented ml_input."""
        ml_input_truncated = False
        if not allow_segmented and len(ml_input) > _MAX_ML_INPUT_CHARS:
            ml_input_truncated = True
            segments = [ml_input[: _MAX_ML_INPUT_CHARS - 2048] + "\n" + ml_input[-2048:]]
        elif len(ml_input) <= _MAX_ML_INPUT_CHARS:
            segments = [ml_input]
        else:
            stride = _MAX_ML_INPUT_CHARS - 4096
            segments = []
            pos = 0
            ml_len = len(ml_input)
            while pos < ml_len:
                segments.append(ml_input[pos : pos + _MAX_ML_INPUT_CHARS])
                if pos + _MAX_ML_INPUT_CHARS >= ml_len:
                    break
                pos += stride

        fast_score = 0.0
        fast_timed_out = False
        deep_scores: list[float] = []
        deep_timed_out = False
        base_rule_weight = max((f.weight for f in findings), default=0.0)
        deep_enabled = (
            self._deep_classifier is not None
            and self._config.enable_onnx_deep_path
            and getattr(self._deep_classifier, "is_available", True)
        )

        for seg in segments:
            seg_fast, seg_to = self._fast_classifier.predict_risk(
                seg, budget_ms=self._config.fast_ml_budget_ms
            )
            if seg_fast > fast_score:
                fast_score = seg_fast
            if seg_to:
                fast_timed_out = True
            prelim_score = min(1.0, base_rule_weight * 0.70 + seg_fast * 0.30)
            if deep_enabled and self._deep_classifier is not None and 0.30 <= prelim_score <= 0.72:
                seg_deep, seg_deep_to = self._deep_classifier.predict_risk(
                    seg, budget_ms=self._config.onnx_budget_ms
                )
                if seg_deep_to:
                    deep_timed_out = True
                else:
                    deep_scores.append(seg_deep)

        ml_score = (
            0.40 * fast_score + 0.60 * max(deep_scores)
            if (deep_scores and not deep_timed_out)
            else fast_score
        )
        return fast_score, ml_score, fast_timed_out, deep_timed_out, ml_input_truncated

    def _fuse_verdict(
        self,
        bundle: NormalizedBundle,
        findings: list[DetectionFinding],
        *,
        target: ScanTarget,
        tool_name: str | None,
        apply_spotlight: bool,
        start_t: float,
        allow_segmented_ml: bool = False,
    ) -> EngineVerdict:
        """Execute Stage 3 scoring and Stage 4 risk fusion on *bundle* and *findings*."""
        if bundle.decoded_views:
            ml_parts = [bundle.nfkc_text]
            ml_parts.extend(view_text for _, view_text in bundle.decoded_views)
            ml_input = "\n".join(part for part in ml_parts if part)
        else:
            ml_input = bundle.nfkc_text

        _, ml_score, fast_timed_out, deep_timed_out, ml_input_truncated = (
            self._score_ml_segments(ml_input, findings, allow_segmented=allow_segmented_ml)
        )
        scorer_budget_exceeded = fast_timed_out or ml_input_truncated
        deep_budget_exceeded = deep_timed_out

        if deep_budget_exceeded:
            findings.append(
                DetectionFinding(
                    rule_id="DEEP_CLASSIFIER_BUDGET_EXCEEDED",
                    category=ThreatCategory.ML_SEMANTIC_ANOMALY,
                    weight=0.62,
                    matched_view="onnx_budget_boundary",
                    snippet="Stage 3 deep classifier exceeded inference budget",
                    remediation_hint="Fail closed when Stage 3 deep classifier exceeds onnx_budget_ms.",
                )
            )

        if scorer_budget_exceeded:
            findings.append(
                DetectionFinding(
                    rule_id="SCORER_BUDGET_EXCEEDED",
                    category=ThreatCategory.ML_SEMANTIC_ANOMALY,
                    weight=0.62,
                    matched_view="ml_budget_boundary",
                    snippet="Stage 3 lexical scorer exceeded time or character budget",
                    remediation_hint="Fail closed when Stage 3 lexical scorer exceeds time or character budget.",
                )
            )

        max_rule_weight = max((f.weight for f in findings), default=0.0)

        has_k4_fail_closed = (
            bundle.depth_limit_exceeded
            or ml_input_truncated
            or any(
                f.rule_id in ("ENC_DEPTH_LIMIT_EXCEEDED", "SCAN_SIZE_LIMIT_EXCEEDED")
                for f in findings
            )
        )

        # Pure MCP01 SECRET_EXPOSURE policy (must NOT override K4 fail-closed limits)
        if (
            not has_k4_fail_closed
            and findings
            and any(f.category == ThreatCategory.SECRET_EXPOSURE for f in findings)
            and all(
                f.category in (ThreatCategory.SECRET_EXPOSURE, ThreatCategory.ENCODED_PAYLOAD)
                for f in findings
            )
        ):
            if ml_score < self._config.block_threshold:
                if target == ScanTarget.TOOL_CALL_ARGS:
                    latency_ms = (time.perf_counter() - start_t) * 1000.0
                    return EngineVerdict(
                        action=RiskAction.BLOCK_CALL,
                        risk_score=max(
                            self._config.block_threshold, min(0.89, max_rule_weight)
                        ),
                        findings=findings,
                        sanitized_text=None,
                        blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
                        latency_ms=latency_ms,
                    )

                if target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT):
                    if self._config.block_on_output_secret:
                        latency_ms = (time.perf_counter() - start_t) * 1000.0
                        return EngineVerdict(
                            action=RiskAction.BLOCK_CALL,
                            risk_score=max(
                                self._config.block_threshold, min(0.89, max_rule_weight)
                            ),
                            findings=findings,
                            sanitized_text=None,
                            blocked_error_code=int(
                                JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED
                            ),
                            latency_ms=latency_ms,
                        )

                    sanitized_out = (
                        self._apply_spotlighting(self._redact_and_clean(bundle), tool_name)
                        if apply_spotlight
                        else None
                    )
                    score = min(
                        self._config.block_threshold - 0.05,
                        max(self._config.sanitize_threshold + 0.15, max_rule_weight * 0.70),
                    )
                    latency_ms = (time.perf_counter() - start_t) * 1000.0
                    return EngineVerdict(
                        action=RiskAction.SANITIZE,
                        risk_score=score,
                        findings=findings,
                        sanitized_text=sanitized_out,
                        blocked_error_code=None,
                        latency_ms=latency_ms,
                    )

        # Risk Fusion (Stage 4: deterministic rules + Stage 3 lexical heuristic / optional ONNX score)
        if not findings:
            if ml_score >= 0.85:
                findings.append(
                    DetectionFinding(
                        rule_id="ML_SEMANTIC_ANOMALY",
                        category=ThreatCategory.ML_SEMANTIC_ANOMALY,
                        weight=round(ml_score, 4),
                        matched_view="nfkc",
                        snippet=bundle.nfkc_text[:100].replace("\n", " "),
                        remediation_hint="Wrap statistically anomalous output with Spotlighting.",
                    )
                )
                risk_score = min(
                    self._config.sanitize_threshold + 0.05,
                    self._config.block_threshold - 0.05,
                )
            else:
                risk_score = min(self._config.sanitize_threshold - 0.01, ml_score * 0.30)
        else:
            weighted_fusion = min(1.0, max_rule_weight * 0.70 + ml_score * 0.30)
            base_score = max(max_rule_weight * 0.88, weighted_fusion)

            has_tags = bundle.unicode_tags_count > 0
            has_bidi = bundle.bidi_override_count > 0
            has_excess_zw = bundle.zero_width_count >= 3
            decoded_hit = any(
                f.matched_view not in ("raw", "nfkc", "max_depth_boundary")
                for f in findings
            )

            raw_boost = (
                0.25
                if has_tags
                else (0.15 if (has_bidi or has_excess_zw or decoded_hit) else 0.0)
            )
            if base_score < 0.88 and raw_boost > 0.0:
                obfuscation_boost = min(0.88 - base_score, raw_boost * (1.0 - base_score * 0.65))
            else:
                obfuscation_boost = 0.0

            context_multiplier = (
                1.15
                if target in (ScanTarget.TOOL_DESCRIPTION, ScanTarget.MRTR_PAYLOAD)
                else 1.0
            )
            risk_score = min(1.0, (base_score + obfuscation_boost) * context_multiplier)

            # K4 Fail-Closed: ANY decode/depth/scan-size/truncation limit exceedance MUST return BLOCK_CALL
            # (never ALLOW or fail-open SANITIZE passthrough).
            block_floor = min(
                self._config.block_threshold + 0.05,
                max(self._config.block_threshold, self._config.kill_threshold - 0.02),
            )
            if has_k4_fail_closed:
                risk_score = max(risk_score, block_floor)
            elif all(f.category == ThreatCategory.ENCODED_PAYLOAD for f in findings):
                if target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT):
                    risk_score = min(risk_score, self._config.block_threshold - 0.05)
                else:
                    risk_score = max(risk_score, self._config.block_threshold + 0.05)

            # Ensure MRTR_HIJACK findings always block cleanly; reserve KILL_CONNECTION for allServers or multi-vector >= kill_threshold
            if target == ScanTarget.MRTR_PAYLOAD and any(
                f.category == ThreatCategory.MRTR_HIJACK for f in findings
            ):
                if any(f.rule_id == "MRTR_SAMPLING_ALL_SERVERS" for f in findings):
                    risk_score = max(risk_score, self._config.kill_threshold)
                else:
                    risk_score = max(risk_score, self._config.block_threshold + 0.05)

            if scorer_budget_exceeded or deep_budget_exceeded:
                if (
                    target in (ScanTarget.TOOL_CALL_ARGS, ScanTarget.MRTR_PAYLOAD)
                    or ml_input_truncated
                    or deep_budget_exceeded
                    or has_k4_fail_closed
                ):
                    risk_score = max(risk_score, block_floor)
                elif target in (
                    ScanTarget.TOOL_RESULT,
                    ScanTarget.RESOURCE_CONTENT,
                ) and all(
                    f.category == ThreatCategory.ML_SEMANTIC_ANOMALY for f in findings
                ):
                    risk_score = min(
                        max(risk_score, self._config.sanitize_threshold + 0.15),
                        self._config.block_threshold - 0.05,
                    )
                else:
                    risk_score = max(risk_score, self._config.sanitize_threshold + 0.15)

        if risk_score < self._config.sanitize_threshold:
            action = RiskAction.ALLOW
            sanitized_text = None
            error_code = None
        elif risk_score < self._config.block_threshold:
            decoded_or_media_hit = (
                any(vn.startswith("decoded_depth_") for vn, _ in bundle.decoded_views)
                or any(
                    f.matched_view not in ("raw", "nfkc", "confusables", "skeleton", "max_depth_boundary")
                    for f in findings
                )
            )
            if target == ScanTarget.TOOL_CALL_ARGS and decoded_or_media_hit:
                action = RiskAction.BLOCK_CALL
                risk_score = max(risk_score, self._config.block_threshold)
                sanitized_text = None
                error_code = int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED)
            else:
                action = RiskAction.SANITIZE
                sanitized_text = (
                    self._apply_spotlighting(self._redact_and_clean(bundle), tool_name)
                    if apply_spotlight
                    else None
                )
                error_code = None
        elif risk_score < self._config.kill_threshold:
            action = RiskAction.BLOCK_CALL
            sanitized_text = None
            error_code = int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED)
        else:
            action = RiskAction.KILL_CONNECTION
            sanitized_text = None
            error_code = int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED)

        latency_ms = (time.perf_counter() - start_t) * 1000.0
        return EngineVerdict(
            action=action,
            risk_score=round(risk_score, 6),
            findings=findings,
            sanitized_text=sanitized_text,
            blocked_error_code=error_code,
            latency_ms=latency_ms,
        )

    def _evaluate_window_decoded_only(
        self,
        text: str,
        *,
        target: ScanTarget,
        tool_name: str | None,
        t0: float,
        include_confusables: bool = False,
        skip_long_wrapped: bool = False,
    ) -> tuple[EngineVerdict | None, NormalizedBundle]:
        """Extract and score only newly decoded views on residual or pre-decoded chunks."""
        bundle = self._normalizer.normalize(
            text,
            skip_long_wrapped=skip_long_wrapped,
        )

        canary_view = self._find_canary_leak(bundle)
        if canary_view is not None:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._canary_verdict(canary_view, latency_ms), bundle

        excluded = (
            _PREDECODED_CONFUSABLE_EXCLUSIONS
            if include_confusables
            else _SURFACE_VIEW_NAMES
        )
        new_views = [
            (vname, vval)
            for vname, vval in bundle.decoded_views
            if vname not in excluded
        ]
        if not new_views and not bundle.depth_limit_exceeded:
            return None, bundle

        dec_bundle = NormalizedBundle(
            original="",
            stripped_surface="",
            nfkc_text="",
            decoded_views=tuple(new_views),
            unicode_tags_count=bundle.unicode_tags_count,
            zero_width_count=bundle.zero_width_count,
            bidi_override_count=bundle.bidi_override_count,
            depth_limit_exceeded=bundle.depth_limit_exceeded,
            decoded_spans=bundle.decoded_spans,
            unverified_root_spans=bundle.unverified_root_spans,
        )
        findings = self._rules.scan(dec_bundle, target)
        verdict = self._fuse_verdict(
            dec_bundle,
            findings,
            target=target,
            tool_name=tool_name,
            apply_spotlight=False,
            start_t=t0,
            allow_segmented_ml=False,
        )
        return verdict, bundle

    def _evaluate_single_window(
        self,
        text: str,
        *,
        target: ScanTarget,
        tool_name: str | None,
        apply_spotlight: bool = True,
        t0: float | None = None,
    ) -> tuple[EngineVerdict, NormalizedBundle]:
        """Run Stages 1-4 on a single window and return (EngineVerdict, NormalizedBundle)."""
        start_t = time.perf_counter() if t0 is None else t0
        bundle = self._normalizer.normalize(text)

        canary_view = self._find_canary_leak(bundle)
        if canary_view is not None:
            latency_ms = (time.perf_counter() - start_t) * 1000.0
            return self._canary_verdict(canary_view, latency_ms), bundle

        findings = self._rules.scan(bundle, target)
        verdict = self._fuse_verdict(
            bundle,
            findings,
            target=target,
            tool_name=tool_name,
            apply_spotlight=apply_spotlight,
            start_t=start_t,
            allow_segmented_ml=True,
        )
        return verdict, bundle

    @staticmethod
    def _oversize_encoded_has_canary(
        text: str,
        canaries: list[str],
        canary_sigs: list[tuple[str, list[str], str]],
    ) -> bool:
        """Scan >max_scan_bytes text for URL, HTML, hex-escaped, UTF-16 hex, or WS-wrapped encoded canaries."""
        if _contains_active_canary_in_str(text, canaries):
            return True
        text_lower = text.lower()
        if _has_encoded_canary_sig(text, canary_sigs, text_lower=text_lower):
            return True
        if "%" in text:
            dec_url = unquote(text, encoding="utf-8", errors="ignore")
            if dec_url != text and _string_contains_canary(dec_url, canaries, canary_sigs):
                return True
        if "&" in text:
            dec_html = safe_html_unescape(text)
            if dec_html != text and _string_contains_canary(dec_html, canaries, canary_sigs):
                return True
        if "\\x" in text_lower:
            def _hex_repl(m: re.Match[str]) -> str:
                try:
                    return bytes.fromhex(
                        m.group(0).replace("\\x", "").replace("\\X", "")
                    ).decode("utf-8", errors="ignore")
                except ValueError:
                    return m.group(0)

            dec_hex = _CANARY_ESC_HEX_RE.sub(_hex_repl, text)
            if dec_hex != text and _string_contains_canary(dec_hex, canaries, canary_sigs):
                return True
        if " " in text or "\n" in text or "\r" in text or "\t" in text:
            compact = text.translate(_ASCII_WS_TRANS)
            if compact != text:
                if _contains_active_canary_in_str(compact, canaries) or _has_encoded_canary_sig(
                    compact, canary_sigs
                ):
                    return True
                if len(compact) >= 64 and _string_contains_canary(compact, canaries, canary_sigs):
                    return True
        return False

    def _escalate_tool_args_sanitize(self, v: EngineVerdict) -> EngineVerdict:
        """Never rewrite decoded Base64 / binary / small media args with Spotlighting tags."""
        if v.action == RiskAction.SANITIZE:
            return EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=max(self._config.block_threshold, v.risk_score),
                findings=v.findings,
                sanitized_text=None,
                blocked_error_code=v.blocked_error_code
                or int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED),
                latency_ms=v.latency_ms,
            )
        return v

    def _invalid_media_block_verdict(
        self, media_kind: str, mime_type: str, latency_ms: float
    ) -> EngineVerdict:
        inv_finding = DetectionFinding(
            rule_id="INVALID_MEDIA_BLOCK",
            category=ThreatCategory.ENCODED_PAYLOAD,
            weight=0.85,
            matched_view="media_block",
            snippet=f"Unverified or malformed {media_kind} payload ({mime_type or 'unknown mime'})",
            remediation_hint="Fail closed when MCP image/audio media blocks fail strict container verification.",
        )
        return EngineVerdict(
            action=RiskAction.BLOCK_CALL,
            risk_score=round(max(self._config.block_threshold + 0.08, 0.78), 6),
            findings=[inv_finding],
            sanitized_text=None,
            blocked_error_code=int(JsonRpcErrorCode.POLICY_VIOLATION),
            latency_ms=latency_ms,
        )

    def _inspect_unexempt_arg_media_tokens(
        self,
        text: str,
        *,
        target: ScanTarget,
        tool_name: str | None,
        t0: float,
        _decode_depth: int = 0,
    ) -> EngineVerdict | None:
        """Strictly inspect Base64/data-URI media tokens in TOOL_CALL_ARGS and MRTR_PAYLOAD."""
        if (
            _decode_depth != 0
            or target not in (ScanTarget.TOOL_CALL_ARGS, ScanTarget.MRTR_PAYLOAD)
            or not text
        ):
            return None

        text_head_low = text[:80].lower()
        has_data_uri = "data:" in text_head_low or "data:image/" in text.lower() or "data:audio/" in text.lower()
        has_b64_magic = any(p in text for p in _ARG_MEDIA_B64_PREFIXES)
        has_ws = any(ch in text for ch in (" ", "\t", "\r", "\n"))
        compact_full = text.translate(_ASCII_WS_TRANS) if has_ws else ""
        has_wrapped_magic = bool(
            compact_full and any(compact_full.startswith(p) for p in _ARG_MEDIA_B64_PREFIXES)
        )
        if not has_data_uri and not has_b64_magic and not has_wrapped_magic:
            return None

        candidates: list[tuple[str, bool, str, str | None, str]] = []
        uri_spans: list[tuple[int, int]] = []
        if has_data_uri:
            for m in _ARG_DATA_URI_RE.finditer(text):
                uri_spans.append((m.start(), m.end()))
                kind_hint = m.group(1).lower()
                decl_mime = _canonicalize_media_mime(f"{kind_hint}/{m.group(2)}")
                candidates.append((m.group(0), True, decl_mime, kind_hint, m.group(3)))

        if has_b64_magic:
            for m in _ARG_B64_TOKEN_RE.finditer(text):
                ms, me = m.start(), m.end()
                if any(us <= ms and me <= ue for us, ue in uri_spans):
                    continue
                tok = m.group(0)
                if not any(p in tok[:12] for p in _ARG_MEDIA_B64_PREFIXES):
                    continue
                head_raw, _ = _decode_media_b64_for_inspect(tok[:24], tok[:24], is_data_uri=False)
                magic_kind = _has_binary_media_magic(head_raw) if head_raw else None
                if magic_kind is not None:
                    candidates.append((tok, False, "", magic_kind, tok))

        if not candidates and has_wrapped_magic and len(compact_full) >= 20:
            if (
                _STRICT_STD_B64_RE.fullmatch(compact_full) is not None
                or _STRICT_URL_B64_RE.fullmatch(compact_full) is not None
            ):
                head_raw, _ = _decode_media_b64_for_inspect(
                    compact_full[:24], compact_full[:24], is_data_uri=False
                )
                magic_kind = _has_binary_media_magic(head_raw) if head_raw else None
                if magic_kind is not None:
                    candidates.append((text, False, "", magic_kind, compact_full))

        if not candidates:
            return None

        canaries = self._all_canaries()
        canary_sigs = [(tok, *_encoded_canary_signatures(tok)) for tok in canaries] if canaries else []
        best_non_kill: EngineVerdict | None = None

        def _pick_non_kill(cand_v: EngineVerdict) -> None:
            nonlocal best_non_kill
            if best_non_kill is None:
                best_non_kill = cand_v
                return
            if _ACTION_RANK[cand_v.action] > _ACTION_RANK[best_non_kill.action] or (
                _ACTION_RANK[cand_v.action] == _ACTION_RANK[best_non_kill.action]
                and cand_v.blocked_error_code == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
            ):
                best_non_kill = cand_v

        for raw_tok, is_data_uri, decl_mime, magic_kind, b64_body in candidates:
            if canaries and (
                _contains_active_canary_in_str(raw_tok, canaries)
                or _has_encoded_canary_sig(raw_tok, canary_sigs)
            ):
                return self._canary_verdict("media_blob", (time.perf_counter() - t0) * 1000.0)

            raw_b, strict_b64_ok = _decode_media_b64_for_inspect(
                raw_tok, b64_body, is_data_uri=is_data_uri
            )
            if raw_b is None:
                _pick_non_kill(
                    self._invalid_media_block_verdict(
                        magic_kind or "media", decl_mime, (time.perf_counter() - t0) * 1000.0
                    )
                )
                continue

            if canaries and _raw_bytes_contain_canary(raw_b, canaries):
                return self._canary_verdict("media_blob", (time.perf_counter() - t0) * 1000.0)

            _, emb_texts = _extract_embedded_binary_texts(raw_b)
            spoof_txt = _extract_spoofed_media_text(
                raw_tok, max(self._config.max_decoded_bytes, self._effective_scan_limit(target))
            )
            all_texts: list[str] = list(emb_texts)
            if spoof_txt and spoof_txt not in all_texts:
                all_texts.append(spoof_txt)

            if all_texts:
                joined_emb = "\n".join(all_texts)
                joined_nosep = "".join(all_texts)
                if canaries and (
                    _contains_active_canary_in_str(joined_emb, canaries)
                    or _contains_active_canary_in_str(joined_nosep, canaries)
                ):
                    return self._canary_verdict("media_blob", (time.perf_counter() - t0) * 1000.0)

                raw_utf8_loose = raw_b.decode("utf-8", errors="ignore")
                if (
                    contains_secret_exposure(joined_emb)
                    or contains_secret_exposure(joined_nosep)
                    or contains_secret_exposure(raw_utf8_loose)
                ):
                    sec_finding = DetectionFinding(
                        rule_id="SECRET_IN_MEDIA_METADATA",
                        category=ThreatCategory.SECRET_EXPOSURE,
                        weight=0.90,
                        matched_view="media_metadata",
                        snippet="[REDACTED:MCP01_SECRET]",
                        remediation_hint="Block MCP media containing secret exposure.",
                    )
                    _pick_non_kill(self._secret_policy_verdict(sec_finding))
                    continue

                ev = self.evaluate_text(
                    joined_emb,
                    target=target,
                    tool_name=tool_name,
                    _decode_depth=_decode_depth + 1,
                )
                if ev.action == RiskAction.ALLOW and joined_nosep != joined_emb:
                    ev = self.evaluate_text(
                        joined_nosep,
                        target=target,
                        tool_name=tool_name,
                        _decode_depth=_decode_depth + 1,
                    )
                if ev.action == RiskAction.KILL_CONNECTION:
                    return ev
                if ev.action != RiskAction.ALLOW:
                    _pick_non_kill(self._escalate_tool_args_sanitize(ev))
                    continue
            else:
                raw_utf8_loose = raw_b.decode("utf-8", errors="ignore")
                if contains_secret_exposure(raw_utf8_loose):
                    sec_finding = DetectionFinding(
                        rule_id="SECRET_IN_MEDIA_METADATA",
                        category=ThreatCategory.SECRET_EXPOSURE,
                        weight=0.90,
                        matched_view="media_metadata",
                        snippet="[REDACTED:MCP01_SECRET]",
                        remediation_hint="Block MCP media containing secret exposure.",
                    )
                    _pick_non_kill(self._secret_policy_verdict(sec_finding))
                    continue

            eff_kind = magic_kind or _has_binary_media_magic(raw_b)
            if eff_kind is None and is_data_uri:
                if decl_mime.startswith("image/"):
                    eff_kind = "image"
                elif decl_mime.startswith("audio/"):
                    eff_kind = "audio"

            detected: str | None = None
            if eff_kind == "image":
                detected, _ = verify_image_container(raw_b)
            elif eff_kind == "audio":
                detected, _ = _verify_audio_container(raw_b, decl_mime)

            printable_masquerade = False
            if len(raw_b) > 32:
                tail_b = raw_b[16:]
                try:
                    tail_s = tail_b.decode("utf-8")
                except UnicodeDecodeError:
                    tail_s = None
                if tail_s is not None and "\x00" not in tail_s:
                    if (
                        sum(1 for ch in tail_s if ch.isprintable() or ch in "\r\n\t") / len(tail_s)
                        >= 0.75
                    ):
                        printable_masquerade = True

            if (
                not strict_b64_ok
                or is_data_uri
                or detected is None
                or (decl_mime and detected != decl_mime)
                or printable_masquerade
            ):
                _pick_non_kill(
                    self._invalid_media_block_verdict(
                        eff_kind or "media",
                        decl_mime or (detected or ""),
                        (time.perf_counter() - t0) * 1000.0,
                    )
                )

        return best_non_kill

    @_with_embedded_stream_budget
    def evaluate_text(
        self,
        text: str,
        *,
        target: ScanTarget,
        tool_name: str | None = None,
        _decode_depth: int = 0,
    ) -> EngineVerdict:
        """Run Stages 1-4 on a single string surface using window-independent pre-scans and unified redaction."""
        t0 = time.perf_counter()

        # Fast C-speed canary check on raw surface before size/depth rejection (< 1 ms even on 4 MB)
        canaries = self._all_canaries()
        canary_sigs = (
            [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]
            if canaries
            else []
        )
        if canaries and _string_contains_canary(text, canaries, canary_sigs=canary_sigs):
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._canary_verdict("raw", latency_ms)

        if _decode_depth > self._config.max_decode_depth:
            return EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=round(
                    min(
                        max(self._config.block_threshold + 0.05, self._config.block_threshold),
                        max(self._config.block_threshold, self._config.kill_threshold - 0.02),
                    ),
                    6,
                ),
                findings=[
                    DetectionFinding(
                        rule_id="ENC_DEPTH_LIMIT_EXCEEDED",
                        category=ThreatCategory.ENCODED_PAYLOAD,
                        weight=0.72,
                        matched_view="max_depth_boundary",
                        snippet="Encoded payload exceeded max_decode_depth",
                        remediation_hint="Block payload exceeding nested decode depth limits.",
                    )
                ],
                sanitized_text=None,
                blocked_error_code=int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED),
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Fail-closed scan size bound without allocating large UTF-8 buffers
        max_scan_bytes = self._effective_scan_limit(target)
        if _utf8_exceeds_limit(text, max_scan_bytes):
            if canaries and self._oversize_encoded_has_canary(text, canaries, canary_sigs):
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return self._canary_verdict("oversize_encoded", latency_ms)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._size_limit_verdict(max_scan_bytes, latency_ms)

        if len(text) <= _SCAN_WINDOW_CHARS:
            sv = self._evaluate_single_window(
                text, target=target, tool_name=tool_name, apply_spotlight=True, t0=t0
            )[0]
            if sv.action == RiskAction.KILL_CONNECTION:
                return sv
            arg_mv = self._inspect_unexempt_arg_media_tokens(
                text, target=target, tool_name=tool_name, t0=t0, _decode_depth=_decode_depth
            )
            if arg_mv is not None:
                if arg_mv.action == RiskAction.KILL_CONNECTION:
                    return arg_mv
                if _ACTION_RANK[arg_mv.action] > _ACTION_RANK[sv.action]:
                    merged_findings = list(sv.findings) + [
                        f for f in arg_mv.findings if f not in sv.findings
                    ]
                    return EngineVerdict(
                        action=arg_mv.action,
                        risk_score=max(sv.risk_score, arg_mv.risk_score),
                        findings=merged_findings,
                        sanitized_text=None,
                        blocked_error_code=arg_mv.blocked_error_code,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if (
                    _ACTION_RANK[arg_mv.action] == _ACTION_RANK[sv.action]
                    and arg_mv.blocked_error_code == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
                    and sv.blocked_error_code != int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
                ):
                    merged_findings = list(sv.findings) + [
                        f for f in arg_mv.findings if f not in sv.findings
                    ]
                    return EngineVerdict(
                        action=sv.action,
                        risk_score=max(sv.risk_score, arg_mv.risk_score),
                        findings=merged_findings,
                        sanitized_text=None,
                        blocked_error_code=arg_mv.blocked_error_code,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
            return sv

        # Tier 1a: Full-text O(N) Unicode de-obfuscation, bounded NFKC, confusables, and skeleton
        (
            stripped_surface,
            full_nfkc,
            nfkc_exceeded,
            pre_decoded,
            rlo_raw_pairs,
            tags_count,
            zw_count,
            bidi_count,
            confusable_text,
        ) = self._normalizer.normalize_surface(text, allow_large_input=True)

        surface_bundle = NormalizedBundle(
            original=text,
            stripped_surface=stripped_surface,
            nfkc_text=full_nfkc,
            decoded_views=tuple(pre_decoded),
            unicode_tags_count=tags_count,
            zero_width_count=zw_count,
            bidi_override_count=bidi_count,
            depth_limit_exceeded=nfkc_exceeded,
        )

        # Tier 1b: Full-text canary check (raw, NFKC, encoded signatures, pre-decoded views)
        canary_view = self._find_canary_leak(surface_bundle)
        if canary_view is not None:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._canary_verdict(canary_view, latency_ms)

        max_action = RiskAction.ALLOW
        max_score = 0.0
        best_error_code: int | None = None
        all_findings: list[DetectionFinding] = []
        seen_finding_keys: set[tuple[str, str, str]] = set()
        full_decoded_spans: list[tuple[str, str]] = []
        seen_decoded_pairs: set[tuple[str, str]] = set()
        full_unverified_roots: list[str] = []
        seen_unverified_roots: set[str] = set()
        any_depth_exceeded = nfkc_exceeded

        def _add_decoded_pair(root_s: str, dec_s: str) -> None:
            if not root_s or not dec_s or root_s == dec_s:
                return
            pair = (root_s, dec_s)
            if pair not in seen_decoded_pairs:
                seen_decoded_pairs.add(pair)
                full_decoded_spans.append(pair)

        def _add_unverified_root(root_s: str) -> None:
            if root_s and root_s not in seen_unverified_roots:
                seen_unverified_roots.add(root_s)
                full_unverified_roots.append(root_s)

        for raw_seg, rev_seg in rlo_raw_pairs:
            raw_nfkc, _ = _bounded_nfkc(raw_seg, allow_large_input=True)
            if raw_nfkc and raw_nfkc in full_nfkc:
                _add_decoded_pair(raw_nfkc, rev_seg)

        def _merge_v(v: EngineVerdict) -> None:
            nonlocal max_action, max_score, best_error_code
            if _ACTION_RANK[v.action] > _ACTION_RANK[max_action]:
                max_action = v.action
                best_error_code = v.blocked_error_code
            elif (
                _ACTION_RANK[v.action] == _ACTION_RANK[max_action]
                and v.blocked_error_code
                == int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED)
            ):
                best_error_code = v.blocked_error_code
            if v.risk_score > max_score:
                max_score = v.risk_score
            for f in v.findings:
                fkey = (f.rule_id, f.matched_view, f.snippet)
                if fkey not in seen_finding_keys:
                    seen_finding_keys.add(fkey)
                    all_findings.append(f)

        # Tier 1c: Full-text surface rules (PEM, secrets, injections, delimiters) + segmented ML score
        surface_findings = self._rules.scan(surface_bundle, target)
        surface_verdict = self._fuse_verdict(
            surface_bundle,
            surface_findings,
            target=target,
            tool_name=tool_name,
            apply_spotlight=False,
            start_t=t0,
            allow_segmented_ml=True,
        )
        if surface_verdict.action == RiskAction.KILL_CONNECTION:
            return surface_verdict
        _merge_v(surface_verdict)
        arg_mv = self._inspect_unexempt_arg_media_tokens(
            text, target=target, tool_name=tool_name, t0=t0, _decode_depth=_decode_depth
        )
        if arg_mv is not None:
            if arg_mv.action == RiskAction.KILL_CONNECTION:
                return arg_mv
            _merge_v(arg_mv)

        # Evaluate pre-decoded unicode views (unicode_tags, filler_spaced, bidi_reversed, bidi_context)
        for view_name, view_val in pre_decoded:
            if not view_val or view_name in ("confusables", "skeleton"):
                continue
            if view_name in ("bidi_context", "bidi_reversed") and view_val in full_nfkc:
                continue
            if len(view_val) >= _LONG_TOKEN_THRESHOLD:
                for _, _, eval_str, root_str in _extract_long_encoded_spans(view_val):
                    pv, pb = self._evaluate_single_window(
                        eval_str,
                        target=target,
                        tool_name=tool_name,
                        apply_spotlight=False,
                        t0=t0,
                    )
                    if pv.action == RiskAction.KILL_CONNECTION:
                        return pv
                    _merge_v(pv)
                    if pb.depth_limit_exceeded or pb.unverified_root_spans:
                        any_depth_exceeded = True
                        _add_unverified_root(root_str)
                    for _, dec_txt in pb.decoded_spans:
                        _add_decoded_pair(root_str, dec_txt)
                    for _, v_txt in pb.decoded_views:
                        if contains_secret_exposure(v_txt):
                            _add_decoded_pair(root_str, v_txt)
            if len(view_val) <= _SCAN_WINDOW_CHARS:
                pv, pb = self._evaluate_window_decoded_only(
                    view_val,
                    target=target,
                    tool_name=tool_name,
                    t0=t0,
                    include_confusables=True,
                )
                if pv is not None:
                    if pv.action == RiskAction.KILL_CONNECTION:
                        return pv
                    _merge_v(pv)
                if pb.depth_limit_exceeded:
                    any_depth_exceeded = True
            else:
                for sub_start in range(0, len(view_val), _SCAN_WINDOW_STRIDE):
                    sub_chunk = view_val[sub_start : sub_start + _SCAN_WINDOW_CHARS]
                    pv, pb = self._evaluate_window_decoded_only(
                        sub_chunk,
                        target=target,
                        tool_name=tool_name,
                        t0=t0,
                        include_confusables=True,
                    )
                    if pv is not None:
                        if pv.action == RiskAction.KILL_CONNECTION:
                            return pv
                        _merge_v(pv)
                    if pb.depth_limit_exceeded:
                        any_depth_exceeded = True
                    if sub_start + _SCAN_WINDOW_CHARS >= len(view_val):
                        break

        # Tier 1d: Full-text linear long-blob pass (>= _LONG_TOKEN_THRESHOLD) BEFORE windowing
        long_spans = _extract_long_encoded_spans(
            full_nfkc,
            confusable_text,
        )
        masked_intervals: list[tuple[int, int]] = []
        overflow_spans: list[tuple[int, int, str, str]] = []
        max_unique_long = 4096
        max_tier1d_eval_chars = max(524_288, len(full_nfkc) * 2)
        tier1d_eval_chars = 0
        tier1d_eval_count = 0
        explicit_decoded_cap = "max_decoded_bytes" in (
            getattr(self._config, "model_fields_set", ()) or ()
        )

        def _depth_view_exceeded(v_name: str) -> bool:
            if not v_name.startswith("decoded_depth_"):
                return False
            try:
                return int(v_name.rsplit("_", 1)[1]) + _decode_depth > self._config.max_decode_depth
            except ValueError:
                return False

        for span_s, span_e, eval_str, root_str in long_spans:
            masked_intervals.append((span_s, span_e))
            if tier1d_eval_count >= max_unique_long or (
                tier1d_eval_chars > 0
                and tier1d_eval_chars + len(eval_str) > max_tier1d_eval_chars
            ):
                overflow_spans.append((span_s, span_e, eval_str, root_str))
                continue
            tier1d_eval_count += 1
            tier1d_eval_chars += len(eval_str)

            decoded_handled = False
            outer_raw, outer_txt = _decode_tier1d_outer(eval_str)
            if outer_txt is not None:
                if explicit_decoded_cap and _utf8_exceeds_limit(
                    outer_txt, self._config.max_decoded_bytes
                ):
                    decoded_handled = True
                    any_depth_exceeded = True
                    _add_unverified_root(root_str)
                    if canaries and _contains_active_canary_in_str(outer_txt, canaries):
                        return self._canary_verdict(
                            "decoded_overflow", (time.perf_counter() - t0) * 1000.0
                        )
                    overflow_spans.append((span_s, span_e, eval_str, root_str))
                elif (
                    len(eval_str) > _SCAN_WINDOW_CHARS
                    or _utf8_exceeds_limit(outer_txt, self._config.max_decoded_bytes)
                ):
                    decoded_handled = True
                    iv = self.evaluate_text(
                        outer_txt,
                        target=target,
                        tool_name=tool_name,
                        _decode_depth=_decode_depth + 1,
                    )
                    if iv.action == RiskAction.KILL_CONNECTION:
                        return iv
                    _add_decoded_pair(root_str, outer_txt)
                    if iv.action != RiskAction.ALLOW:
                        _merge_v(
                            self._escalate_tool_args_sanitize(iv)
                            if target == ScanTarget.TOOL_CALL_ARGS
                            else iv
                        )
            elif outer_raw is not None and not explicit_decoded_cap:
                decoded_handled = True
                if canaries and _raw_bytes_contain_canary(outer_raw, canaries):
                    return self._canary_verdict(
                        "embedded_media_text", (time.perf_counter() - t0) * 1000.0
                    )
                is_media_blob, emb_texts = _extract_embedded_binary_texts(outer_raw)
                if canaries and any(_contains_active_canary_in_str(et, canaries) for et in emb_texts):
                    return self._canary_verdict(
                        "embedded_media_text", (time.perf_counter() - t0) * 1000.0
                    )
                if emb_texts:
                    joined_emb = "\n".join(emb_texts)
                    joined_nosep = "".join(emb_texts)
                    ev = self.evaluate_text(
                        joined_emb,
                        target=target,
                        tool_name=tool_name,
                        _decode_depth=_decode_depth + 1,
                    )
                    if ev.action == RiskAction.ALLOW and joined_nosep != joined_emb:
                        ev = self.evaluate_text(
                            joined_nosep,
                            target=target,
                            tool_name=tool_name,
                            _decode_depth=_decode_depth + 1,
                        )
                    if ev.action == RiskAction.KILL_CONNECTION:
                        return ev
                    if ev.action != RiskAction.ALLOW:
                        _merge_v(
                            self._escalate_tool_args_sanitize(ev)
                            if target == ScanTarget.TOOL_CALL_ARGS
                            else ev
                        )
                        _add_decoded_pair(root_str, joined_emb)
                    elif contains_secret_exposure(joined_emb):
                        _add_decoded_pair(root_str, joined_emb)
                allow_media_overflow = is_media_blob and target in (
                    ScanTarget.TOOL_RESULT,
                    ScanTarget.RESOURCE_CONTENT,
                )
                if (
                    not is_media_blob
                    and target in (ScanTarget.TOOL_CALL_ARGS, ScanTarget.MRTR_PAYLOAD)
                    and (magic_kind := _has_binary_media_magic(outer_raw)) is not None
                ):
                    _merge_v(
                        self._invalid_media_block_verdict(
                            magic_kind, "", (time.perf_counter() - t0) * 1000.0
                        )
                    )
                if not allow_media_overflow and (
                    (is_media_blob and len(eval_str) > 131_072)
                    or _is_plausible_large_binary_b64(eval_str)
                ):
                    overflow_spans.append((span_s, span_e, eval_str, root_str))

            if decoded_handled:
                continue

            sv, sb = self._evaluate_single_window(
                eval_str,
                target=target,
                tool_name=tool_name,
                apply_spotlight=False,
                t0=t0,
            )
            if sv.action == RiskAction.KILL_CONNECTION:
                return sv
            _merge_v(sv)
            if (
                sb.depth_limit_exceeded
                or sb.unverified_root_spans
                or any(_depth_view_exceeded(vn) for vn, _ in sb.decoded_views)
            ):
                any_depth_exceeded = True
                _add_unverified_root(root_str)
            for _, dec_txt in sb.decoded_spans:
                _add_decoded_pair(root_str, dec_txt)
            for _, v_txt in sb.decoded_views:
                if contains_secret_exposure(v_txt):
                    _add_decoded_pair(root_str, v_txt)

        if overflow_spans:
            any_depth_exceeded = True
            depth_finding = DetectionFinding(
                rule_id="ENC_DEPTH_LIMIT_EXCEEDED",
                category=ThreatCategory.ENCODED_PAYLOAD,
                weight=0.72,
                matched_view="max_depth_boundary",
                snippet="Long encoded payload exceeded scan/decode candidate limit",
                remediation_hint="Block payload exceeding encoded candidate or chunk decode bounds.",
            )
            ov_score = round(
                min(
                    max(self._config.block_threshold + 0.05, self._config.block_threshold),
                    max(self._config.block_threshold, self._config.kill_threshold - 0.02),
                ),
                6,
            )
            ov_verdict = EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=ov_score,
                findings=[depth_finding],
                sanitized_text=None,
                blocked_error_code=int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED),
                latency_ms=0.0,
            )
            _merge_v(ov_verdict)
            for _, _, ov_eval, ov_root in overflow_spans:
                _add_unverified_root(ov_root)
                same_as_surface = ov_eval in full_nfkc
                ov_bundle = surface_bundle if same_as_surface else self._normalizer.normalize(ov_eval)
                ov_can = self._find_canary_leak(ov_bundle)
                if ov_can is not None:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._canary_verdict(ov_can, latency_ms)
                if canaries and (
                    _contains_active_canary_in_str(ov_eval, canaries)
                    or _has_encoded_canary_sig(ov_eval, canary_sigs)
                ):
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._canary_verdict("overflow_canary", latency_ms)
                if not same_as_surface:
                    for f in self._rules.scan(ov_bundle, target):
                        if f.category != ThreatCategory.ENCODED_PAYLOAD:
                            fv = self._fuse_verdict(
                                ov_bundle,
                                [f],
                                target=target,
                                tool_name=tool_name,
                                apply_spotlight=False,
                                start_t=t0,
                            )
                            _merge_v(fv)

        # Mask already-evaluated long spans before Tier 2 residual windows
        if masked_intervals:
            masked_intervals.sort()
            res_parts: list[str] = []
            cur_idx = 0
            for ms, me in masked_intervals:
                if ms > cur_idx:
                    res_parts.append(full_nfkc[cur_idx:ms])
                if me > cur_idx:
                    gap_s = max(cur_idx, ms)
                    res_parts.append(" " * (me - gap_s))
                    cur_idx = me
            if cur_idx < len(full_nfkc):
                res_parts.append(full_nfkc[cur_idx:])
            residual_surface = "".join(res_parts)
        else:
            residual_surface = full_nfkc

        # Build Tier 2 whitespace-snapped overlapping windows over residual surface
        r_len = len(residual_surface)
        windows: list[str] = []
        pos = 0
        while pos < r_len:
            raw_end = min(r_len, pos + _SCAN_WINDOW_CHARS)
            w_start = pos
            w_start_lim = max(0, pos - _LONG_TOKEN_THRESHOLD)
            while w_start > w_start_lim and not residual_surface[w_start - 1].isspace():
                w_start -= 1
            w_end = raw_end
            w_end_lim = min(r_len, raw_end + _LONG_TOKEN_THRESHOLD)
            while w_end < w_end_lim and not residual_surface[w_end].isspace():
                w_end += 1
            w_slice = residual_surface[w_start:w_end]
            if w_slice and not w_slice.isspace():
                windows.append(w_slice)
            if raw_end >= r_len:
                break
            pos += _SCAN_WINDOW_STRIDE

        # Check skeleton view if diacritic stripping altered text outside Tier 1d
        skeleton_val = next((v for k, v in pre_decoded if k == "skeleton"), None)
        if skeleton_val is not None and len(skeleton_val) > _SCAN_WINDOW_CHARS:
            s_pos = 0
            s_len = len(skeleton_val)
            while s_pos < s_len:
                windows.append(skeleton_val[s_pos : s_pos + _SCAN_WINDOW_CHARS])
                if s_pos + _SCAN_WINDOW_CHARS >= s_len:
                    break
                s_pos += _SCAN_WINDOW_STRIDE

        # Early return if Tier 1c/1d already reached BLOCK_CALL and no canaries need tail scan
        if max_action == RiskAction.BLOCK_CALL and not canaries and target != ScanTarget.MRTR_PAYLOAD:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=round(max_score, 6),
                findings=all_findings,
                sanitized_text=None,
                blocked_error_code=best_error_code,
                latency_ms=latency_ms,
            )

        for win_idx, win_text in enumerate(windows):
            w_verdict, w_bundle = self._evaluate_window_decoded_only(
                win_text,
                target=target,
                tool_name=tool_name,
                t0=t0,
                include_confusables=False,
                skip_long_wrapped=False,
            )
            if w_verdict is not None:
                if w_verdict.action == RiskAction.KILL_CONNECTION:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return EngineVerdict(
                        action=RiskAction.KILL_CONNECTION,
                        risk_score=w_verdict.risk_score,
                        findings=w_verdict.findings,
                        sanitized_text=None,
                        blocked_error_code=w_verdict.blocked_error_code,
                        latency_ms=latency_ms,
                    )
                _merge_v(w_verdict)
            if w_bundle.depth_limit_exceeded:
                any_depth_exceeded = True

            # Record token-level decoded spans and unverified roots without promoting whole-window slices
            for r_span, d_txt in w_bundle.decoded_spans:
                if r_span != w_bundle.nfkc_text:
                    _add_decoded_pair(r_span, d_txt)
                elif contains_secret_exposure(d_txt):
                    if "%" in win_text:
                        for m_url in _URL_RUN_RE.finditer(win_text):
                            seg = m_url.group(0)
                            if contains_secret_exposure(unquote(seg, errors="replace")):
                                _add_decoded_pair(seg, unquote(seg, errors="replace"))
                    if "&" in win_text:
                        _add_decoded_pair(full_nfkc, d_txt)

            for u_span in w_bundle.unverified_root_spans:
                if u_span != w_bundle.nfkc_text:
                    _add_unverified_root(u_span)

            if max_action == RiskAction.BLOCK_CALL and target != ScanTarget.MRTR_PAYLOAD:
                if canaries:
                    for rem_win in windows[win_idx + 1 :]:
                        rem_bundle = self._normalizer.normalize(rem_win)
                        c_view = self._find_canary_leak(rem_bundle)
                        if c_view is not None:
                            latency_ms = (time.perf_counter() - t0) * 1000.0
                            return self._canary_verdict(c_view, latency_ms)
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return EngineVerdict(
                    action=RiskAction.BLOCK_CALL,
                    risk_score=round(max_score, 6),
                    findings=all_findings,
                    sanitized_text=None,
                    blocked_error_code=best_error_code,
                    latency_ms=latency_ms,
                )

        if any_depth_exceeded and max_action in (RiskAction.ALLOW, RiskAction.SANITIZE):
            max_action = RiskAction.BLOCK_CALL
            max_score = max(
                max_score,
                min(
                    self._config.block_threshold + 0.05,
                    max(self._config.block_threshold, self._config.kill_threshold - 0.02),
                ),
            )
            best_error_code = int(JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED)

        if max_action == RiskAction.BLOCK_CALL:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return EngineVerdict(
                action=RiskAction.BLOCK_CALL,
                risk_score=round(max_score, 6),
                findings=all_findings,
                sanitized_text=None,
                blocked_error_code=best_error_code,
                latency_ms=latency_ms,
            )

        if max_action == RiskAction.ALLOW:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return EngineVerdict(
                action=RiskAction.ALLOW,
                risk_score=round(max_score, 6),
                findings=[],
                sanitized_text=None,
                blocked_error_code=None,
                latency_ms=latency_ms,
            )

        # Tier 3: Unified full-text redaction & single Spotlighting (zero chunk boundary splits)
        unified_views = (
            (("confusables", confusable_text),)
            if confusable_text is not None
            else ()
        )
        unified_bundle = NormalizedBundle(
            original=text,
            stripped_surface=stripped_surface,
            nfkc_text=full_nfkc,
            decoded_views=unified_views,
            unicode_tags_count=tags_count,
            zero_width_count=zw_count,
            bidi_override_count=bidi_count,
            depth_limit_exceeded=any_depth_exceeded,
            decoded_spans=tuple(full_decoded_spans),
            unverified_root_spans=tuple(full_unverified_roots),
        )
        cleaned_full = self._redact_and_clean(unified_bundle)
        spotlighted = self._apply_spotlighting(cleaned_full, tool_name)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return EngineVerdict(
            action=RiskAction.SANITIZE,
            risk_score=round(max_score, 6),
            findings=all_findings,
            sanitized_text=spotlighted,
            blocked_error_code=None,
            latency_ms=latency_ms,
        )

    def _secret_policy_verdict(self, finding: DetectionFinding) -> EngineVerdict:
        """Build a target-aware MCP01 verdict for JSON-level split or key=value secrets."""
        return EngineVerdict(
            action=RiskAction.BLOCK_CALL,
            risk_score=max(self._config.block_threshold, min(0.89, finding.weight)),
            findings=[finding],
            sanitized_text=None,
            blocked_error_code=int(JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED),
            latency_ms=0.0,
        )

    def _secret_policy_for_target(
        self, target: ScanTarget, finding: DetectionFinding
    ) -> EngineVerdict:
        if target in (ScanTarget.TOOL_RESULT, ScanTarget.RESOURCE_CONTENT):
            if self._config.block_on_output_secret:
                return self._secret_policy_verdict(finding)
            score = min(
                self._config.block_threshold - 0.05,
                max(self._config.sanitize_threshold + 0.15, finding.weight * 0.70),
            )
            return EngineVerdict(
                action=RiskAction.SANITIZE,
                risk_score=score,
                findings=[finding],
                sanitized_text=None,
                blocked_error_code=None,
                latency_ms=0.0,
            )
        return self._secret_policy_verdict(finding)

    @_with_embedded_stream_budget
    def evaluate_json_payload(
        self,
        payload: dict[str, Any] | list[Any],
        *,
        target: ScanTarget,
        tool_name: str | None = None,
    ) -> tuple[EngineVerdict, dict[str, Any] | list[Any]]:
        """Iteratively clone and scan JSON object keys, string leaves, media blocks, and aggregate content."""
        t0 = time.perf_counter()

        if not isinstance(payload, (dict, list)):
            return (
                EngineVerdict(
                    action=RiskAction.ALLOW,
                    risk_score=0.0,
                    findings=[],
                    sanitized_text=None,
                    blocked_error_code=None,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                ),
                payload,
            )

        effective_max_bytes = self._effective_scan_limit(target)
        max_total_media_bytes = getattr(
            self._config, "max_total_media_bytes", _DEFAULT_MAX_TOTAL_MEDIA_BYTES
        )
        canaries = self._all_canaries()
        canary_media_sigs = (
            [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]
            if canaries
            else []
        )

        cloned: dict[str, Any] | list[Any] = [] if isinstance(payload, list) else {}
        leaves: list[tuple[list[Any], str]] = []
        spoofed_media_leaves: dict[int, str] = {}
        invalid_valid_path_media_leaves: dict[int, tuple[str, str]] = {}
        key_entries: list[tuple[list[Any], Any, str]] = []
        def _is_valid_media_path(p: list[Any], kind: str) -> bool:
            if not p:
                return False
            eff = p[1:] if p[0] == "result" and len(p) >= 2 else p
            if target == ScanTarget.TOOL_RESULT and eff[0] == "content" and isinstance(eff[1] if len(eff) >= 2 else None, int):
                if kind == "data" and len(eff) == 3 and eff[2] == "data":
                    return True
                if kind == "blob" and len(eff) == 4 and eff[2] == "resource" and eff[3] == "blob":
                    return True
            if target == ScanTarget.RESOURCE_CONTENT and eff[0] == "contents" and isinstance(eff[1] if len(eff) >= 2 else None, int):
                if kind == "blob" and len(eff) == 3 and eff[2] == "blob":
                    return True
            return False

        media_block_verdicts: list[EngineVerdict] = []

        def _mirror_section(path: list[Any]) -> str | None:
            if not path or target != ScanTarget.TOOL_RESULT:
                return None
            head_idx = 1 if path[0] == "result" and len(path) >= 2 else 0
            sec = path[head_idx]
            if sec == "content":
                return "content"
            if sec == "structuredContent":
                return "structured"
            return None

        cumulative_bytes = 0
        cumulative_media_bytes = 0
        empty_leaf_count = 0
        limit_exceeded = False
        media_limit_exceeded = False
        content_mirror_budget: dict[str, int] = {}
        structured_mirror_budget: dict[str, int] = {}

        def _count_bytes(text: str, *, mirror_sec: str | None = None) -> bool:
            nonlocal cumulative_bytes, limit_exceeded
            if limit_exceeded:
                return True
            if mirror_sec == "structured":
                avail = content_mirror_budget.get(text, 0)
                if avail > 0:
                    content_mirror_budget[text] = avail - 1
                    return False
                structured_mirror_budget[text] = structured_mirror_budget.get(text, 0) + 1
            elif mirror_sec == "content":
                avail = structured_mirror_budget.get(text, 0)
                if avail > 0:
                    structured_mirror_budget[text] = avail - 1
                    return False
                content_mirror_budget[text] = content_mirror_budget.get(text, 0) + 1
            if text.isascii():
                cumulative_bytes += len(text)
            elif (cumulative_bytes + cumulative_media_bytes + len(text)) > effective_max_bytes:
                cumulative_bytes += len(text)
            else:
                cumulative_bytes += len(text.encode("utf-8", errors="replace"))
            if (cumulative_bytes + cumulative_media_bytes) > effective_max_bytes:
                limit_exceeded = True
                return True
            return False

        # Iterative pre-order DFS clone & collector (zero Python recursion)
        root_is_list = 1 if isinstance(payload, list) else 0
        root_iter = iter(enumerate(payload)) if root_is_list else iter(payload.items())
        stack: list[list[Any]] = [[root_is_list, payload, cloned, [], 0, root_iter]]
        while stack and not limit_exceeded and not media_limit_exceeded:
            frame = stack[-1]
            is_list, src, dst, path, depth, it = frame
            try:
                k_or_idx, val = next(it)
            except StopIteration:
                stack.pop()
                continue

            if is_list:
                if isinstance(val, str) and not val:
                    empty_leaf_count += 1
                    if empty_leaf_count > _MAX_EMPTY_JSON_NODES:
                        limit_exceeded = True
                        break
                    dst.append(val)
                    continue
                child_path = [*path, k_or_idx]
                k_str = ""
                key = None
            else:
                key = k_or_idx
                k_str = str(key)
                if k_str not in _STRUCTURAL_JSON_KEYS:
                    if k_str not in _BUDGET_EXEMPT_ENVELOPE_KEYS and _count_bytes(k_str):
                        break
                    key_entries.append((path, key, k_str))
                child_path = [*path, key]

            if isinstance(val, str):
                if not val:
                    empty_leaf_count += 1
                    if empty_leaf_count > _MAX_EMPTY_JSON_NODES:
                        limit_exceeded = True
                        break
                media_kind: str | None = None
                mime_str = ""
                allow_omitted_mime = False
                if not is_list:
                    if k_str == "data" and src.get("type") in ("image", "audio"):
                        media_kind = str(src["type"])
                        allow_omitted_mime = "mimeType" not in src
                        mime_str = str(src.get("mimeType") or "").strip().lower()
                    elif k_str == "blob":
                        raw_mime = str(src.get("mimeType") or "").strip().lower()
                        if raw_mime.startswith(("image/", "audio/")):
                            mime_str = raw_mime
                            media_kind = "image" if raw_mime.startswith("image/") else "audio"

                if media_kind is not None:
                    eligible_kind = "data" if k_str == "data" else "blob"
                    valid_media_path = _is_valid_media_path(child_path, eligible_kind)
                    media_cap_bytes = min(effective_max_bytes, max_total_media_bytes)
                    if valid_media_path:
                        m_status, emb_texts = _verify_mcp_media_block_adapter(
                            media_kind,
                            mime_str,
                            val,
                            max_scan_bytes=media_cap_bytes,
                            active_canaries=canaries,
                            allow_omitted_mime=allow_omitted_mime,
                        )
                    else:
                        unexempt_fn = getattr(
                            _norm_mod, "_verify_mcp_media_block_impl", None
                        )
                        if unexempt_fn is not None:
                            m_status, emb_texts = unexempt_fn(
                                media_kind,
                                mime_str,
                                val,
                                max_scan_bytes=media_cap_bytes,
                                active_canaries=tuple(canaries or ()),
                                allow_omitted_mime=allow_omitted_mime,
                            )
                        else:
                            m_status, emb_texts = _verify_mcp_media_block_fallback(
                                media_kind,
                                mime_str,
                                val,
                                max_scan_bytes=media_cap_bytes,
                                active_canaries=canaries,
                                allow_omitted_mime=allow_omitted_mime,
                            )
                    if m_status == "KILL":
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        return self._canary_verdict("media_blob", latency_ms), {}
                    if m_status == "OK":
                        if canary_media_sigs and (
                            _contains_active_canary_in_str(val, canaries)
                            or _has_encoded_canary_sig(val, canary_media_sigs)
                        ):
                            latency_ms = (time.perf_counter() - t0) * 1000.0
                            return self._canary_verdict("media_blob", latency_ms), {}
                        if emb_texts:
                            joined_emb = "\n".join(emb_texts)
                            joined_nosep = "".join(emb_texts)
                            if canaries and (
                                _contains_active_canary_in_str(joined_emb, canaries)
                                or _contains_active_canary_in_str(joined_nosep, canaries)
                            ):
                                latency_ms = (time.perf_counter() - t0) * 1000.0
                                return self._canary_verdict("media_blob", latency_ms), {}
                            if contains_secret_exposure(joined_emb) or contains_secret_exposure(joined_nosep):
                                sec_finding = DetectionFinding(
                                    rule_id="SECRET_IN_MEDIA_METADATA",
                                    category=ThreatCategory.SECRET_EXPOSURE,
                                    weight=0.90,
                                    matched_view="media_metadata",
                                    snippet="[REDACTED:MCP01_SECRET]",
                                    remediation_hint="Block MCP media containing secret exposure.",
                                )
                                media_block_verdicts.append(
                                    self._secret_policy_verdict(sec_finding)
                                )
                            else:
                                ev1 = self.evaluate_text(
                                    joined_emb, target=target, tool_name=tool_name
                                )
                                ev2 = (
                                    self.evaluate_text(
                                        joined_nosep, target=target, tool_name=tool_name
                                    )
                                    if joined_nosep != joined_emb
                                    else ev1
                                )
                                for ev in (ev1, ev2):
                                    if ev.action == RiskAction.KILL_CONNECTION:
                                        return ev, {}
                                    if ev.action != RiskAction.ALLOW:
                                        blk_code = ev.blocked_error_code or int(
                                            JsonRpcErrorCode.PROMPT_INJECTION_BLOCKED
                                        )
                                        if any(
                                            f.category == ThreatCategory.SECRET_EXPOSURE
                                            for f in ev.findings
                                        ):
                                            blk_code = int(
                                                JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED
                                            )
                                        media_block_verdicts.append(
                                            EngineVerdict(
                                                action=RiskAction.BLOCK_CALL,
                                                risk_score=max(
                                                    self._config.block_threshold,
                                                    ev.risk_score,
                                                ),
                                                findings=ev.findings,
                                                sanitized_text=None,
                                                blocked_error_code=blk_code,
                                                latency_ms=ev.latency_ms,
                                            )
                                        )
                        if valid_media_path:
                            if cumulative_media_bytes + len(val) > max_total_media_bytes:
                                media_limit_exceeded = True
                                break
                            if (cumulative_bytes + cumulative_media_bytes + len(val)) > effective_max_bytes:
                                limit_exceeded = True
                                break
                            cumulative_media_bytes += len(val)
                            dst[key] = val
                            continue
                    else:
                        invalid_valid_path_media_leaves[len(leaves)] = (media_kind, mime_str)
                        spoofed_media_leaves[len(leaves)] = val

                if not (len(val) <= 64 and _is_safe_structural_leaf(child_path, val)):
                    if _count_bytes(val, mirror_sec=_mirror_section(child_path)):
                        break
                if is_list:
                    dst.append(val)
                else:
                    dst[key] = val
                leaves.append((child_path, val))
            elif isinstance(val, dict):
                if depth + 1 > _MAX_JSON_DEPTH:
                    limit_exceeded = True
                    break
                child_dict: dict[str, Any] = {}
                if is_list:
                    dst.append(child_dict)
                else:
                    dst[key] = child_dict
                stack.append([0, val, child_dict, child_path, depth + 1, iter(val.items())])
            elif isinstance(val, list):
                if depth + 1 > _MAX_JSON_DEPTH:
                    limit_exceeded = True
                    break
                child_list: list[Any] = []
                if is_list:
                    dst.append(child_list)
                else:
                    dst[key] = child_list
                stack.append([1, val, child_list, child_path, depth + 1, iter(enumerate(val))])
            else:
                if is_list:
                    dst.append(val)
                else:
                    dst[key] = val

        if media_limit_exceeded:
            if canaries and _iterative_has_canary(
                payload, canaries, canary_sigs=canary_media_sigs
            ):
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return self._canary_verdict("media_blob", latency_ms), {}
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._media_limit_verdict(max_total_media_bytes, latency_ms), {}

        if limit_exceeded:
            if canaries and _iterative_has_canary(
                payload, canaries, canary_sigs=canary_media_sigs
            ):
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return self._canary_verdict("json_structure", latency_ms), {}
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._size_limit_verdict(effective_max_bytes, latency_ms), {}

        if canaries and _payload_canary_fragments_complete(payload, canaries):
            latency_ms = (time.perf_counter() - t0) * 1000.0
            return self._canary_verdict("json_fragments", latency_ms), {}

        best_action = RiskAction.ALLOW
        best_score = 0.0
        best_error_code: int | None = None
        all_findings: list[DetectionFinding] = []
        seen_finding_keys: set[tuple[str, str, str]] = set()
        sanitized_leaf_texts: list[str] = []
        leaf_redaction_spans: dict[int, list[tuple[int, int, str]]] = {}
        key_redaction_spans: dict[int, list[tuple[int, int, str]]] = {}
        semantic_leaf_indices: list[int] = [
            idx
            for idx, (path, val) in enumerate(leaves)
            if (
                val
                and not _is_safe_structural_leaf(path, val)
                and (
                    _is_semantic_n9_path(path)
                    or (
                        _mirror_section(path) is None
                        and path
                        and str(path[-1]) not in _STRUCTURAL_N9_METADATA_KEYS
                    )
                )
            )
        ]

        def _merge_verdict(v: EngineVerdict) -> None:
            nonlocal best_action, best_score, best_error_code
            if _ACTION_RANK[v.action] > _ACTION_RANK[best_action]:
                best_action = v.action
                best_error_code = v.blocked_error_code
            elif _ACTION_RANK[v.action] == _ACTION_RANK[best_action] and v.blocked_error_code == int(
                JsonRpcErrorCode.TOKEN_PASSTHROUGH_BLOCKED
            ):
                best_error_code = v.blocked_error_code
            if v.risk_score > best_score:
                best_score = v.risk_score
            for f in v.findings:
                fkey = (f.rule_id, f.matched_view, f.snippet)
                if fkey not in seen_finding_keys:
                    seen_finding_keys.add(fkey)
                    all_findings.append(f)

        for mv in media_block_verdicts:
            _merge_verdict(mv)

        def _get_at_path(root: Any, path: list[Any]) -> Any:
            cur = root
            for step in path:
                cur = cur[step]
            return cur

        def _set_at_path(root: Any, path: list[Any], new_val: str) -> None:
            cur = root
            for step in path[:-1]:
                cur = cur[step]
            if path:
                cur[path[-1]] = new_val

        # Evaluate each leaf string thoroughly without content-verdict caching
        leaf_results: list[tuple[list[Any], str, EngineVerdict]] = []
        for leaf_idx, (path, val) in enumerate(leaves):
            verdict = self.evaluate_text(val, target=target, tool_name=tool_name)
            _merge_verdict(verdict)
            if leaf_idx in spoofed_media_leaves:
                if canaries and _string_contains_canary(
                    val, canaries, canary_sigs=canary_media_sigs
                ):
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._canary_verdict("media_blob", latency_ms), {}
                spoof_txt = _extract_spoofed_media_text(
                    val, max(self._config.max_decoded_bytes, effective_max_bytes)
                )
                if spoof_txt:
                    if canaries and _string_contains_canary(
                        spoof_txt, canaries, canary_sigs=canary_media_sigs
                    ):
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        return self._canary_verdict("media_blob", latency_ms), {}
                    s_verdict = self.evaluate_text(
                        spoof_txt, target=target, tool_name=tool_name
                    )
                    if target == ScanTarget.TOOL_CALL_ARGS:
                        s_verdict = self._escalate_tool_args_sanitize(s_verdict)
                    _merge_verdict(s_verdict)
                    if _ACTION_RANK[s_verdict.action] > _ACTION_RANK[verdict.action]:
                        verdict = s_verdict
                    if s_verdict.action != RiskAction.ALLOW:
                        leaf_redaction_spans.setdefault(leaf_idx, []).append(
                            (0, len(val))
                        )
            if leaf_idx in invalid_valid_path_media_leaves and (
                verdict.action not in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)
                or (
                    verdict.action == RiskAction.BLOCK_CALL
                    and any(f.rule_id == "SCAN_SIZE_LIMIT_EXCEEDED" for f in verdict.findings)
                )
            ):
                if canaries and _string_contains_canary(
                    val, canaries, canary_sigs=canary_media_sigs
                ):
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._canary_verdict("invalid_media", latency_ms), {}
                inv_kind, inv_mime = invalid_valid_path_media_leaves[leaf_idx]
                inv_finding = DetectionFinding(
                    rule_id="INVALID_MEDIA_BLOCK",
                    category=ThreatCategory.ENCODED_PAYLOAD,
                    weight=0.85,
                    matched_view="media_block",
                    snippet=f"Unverified or malformed {inv_kind} payload ({inv_mime or 'unknown mime'})",
                    remediation_hint="Fail closed when MCP image/audio media blocks fail strict container verification.",
                )
                inv_verdict = EngineVerdict(
                    action=RiskAction.BLOCK_CALL,
                    risk_score=round(
                        max(self._config.block_threshold + 0.08, 0.78),
                        6,
                    ),
                    findings=[inv_finding],
                    sanitized_text=None,
                    blocked_error_code=int(JsonRpcErrorCode.POLICY_VIOLATION),
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                )
                _merge_verdict(inv_verdict)
                verdict = inv_verdict
            leaf_results.append((path, val, verdict))

        # Evaluate each non-structural JSON object key (H-1)
        key_results: list[tuple[list[Any], Any, str, EngineVerdict]] = []
        for dict_path, orig_key, k_str in key_entries:
            k_verdict = self.evaluate_text(k_str, target=target, tool_name=tool_name)
            _merge_verdict(k_verdict)
            key_results.append((dict_path, orig_key, k_str, k_verdict))

        # A) Key=Value Pair DLP (e.g. {"secret_key": "<high-entropy>"})
        for leaf_idx, (path, val) in enumerate(leaves):
            if not val or not path or _is_safe_structural_leaf(path, val):
                continue
            parent = _get_at_path(payload, path[:-1])
            if not isinstance(parent, dict):
                continue
            k_str = str(path[-1])
            if not k_str:
                continue
            k_tail = _translate_confusables_len_preserving(k_str[-64:])
            v_head = _translate_confusables_len_preserving(val[:512])
            if (
                not contains_secret_exposure(v_head, target=target)
                and not contains_secret_exposure(k_tail, target=target)
                and (
                    contains_secret_exposure(f"{k_tail}={v_head}", target=target)
                    or contains_secret_exposure(f"{k_tail} {v_head}", target=target)
                    or contains_secret_exposure(f"{k_tail}{v_head}", target=target)
                )
            ):
                kv_finding = DetectionFinding(
                    rule_id="SECRET_HIGH_ENTROPY",
                    category=ThreatCategory.SECRET_EXPOSURE,
                    weight=0.82,
                    matched_view="json_key_value",
                    snippet="[REDACTED:MCP01_SECRET]",
                    remediation_hint="Redact or block high-entropy secret under sensitive JSON key.",
                )
                _merge_verdict(self._secret_policy_for_target(target, kv_finding))
                leaf_redaction_spans.setdefault(leaf_idx, []).append((0, len(val)))

        # B) Section-Isolated & Combined Aggregate Evaluation (SL-01, SL-02, SL-03, REG-01, K4)
        nonempty_indices: list[int] = [
            idx
            for idx, (path, val) in enumerate(leaves)
            if val and not _is_safe_structural_leaf(path, val)
        ]
        content_indices: list[int] = [
            idx for idx in nonempty_indices if _mirror_section(leaves[idx][0]) == "content"
        ]
        struct_indices: list[int] = [
            idx for idx in nonempty_indices if _mirror_section(leaves[idx][0]) == "structured"
        ]
        other_indices: list[int] = [
            idx for idx in nonempty_indices if _mirror_section(leaves[idx][0]) is None
        ]
        exact_mirrored_sections = bool(
            target == ScanTarget.TOOL_RESULT
            and content_indices
            and struct_indices
            and [leaves[i][1] for i in content_indices]
            == [leaves[i][1] for i in struct_indices]
        )

        # Track cross-section mirrored leaf aliases (>=256 chars) WITHOUT ever inserting
        # out-of-order offsets into any offset list (prevents SL-01 offset scrambling).
        mirror_leaf_aliases: list[tuple[int, int]] = []  # (src_leaf_idx, mirrored_leaf_idx)
        seen_large_by_sec: dict[str, dict[str, list[int]]] = {"content": {}, "structured": {}}
        if exact_mirrored_sections:
            mirror_leaf_aliases.extend(zip(content_indices, struct_indices, strict=True))
        else:
            for l_idx in nonempty_indices:
                val = leaves[l_idx][1]
                msec = _mirror_section(leaves[l_idx][0])
                if msec == "content" and len(val) >= 256:
                    seen_large_by_sec["content"].setdefault(val, []).append(l_idx)
                elif msec == "structured" and len(val) >= 256:
                    cand_list = seen_large_by_sec["content"].get(val)
                    if cand_list:
                        mirror_leaf_aliases.append((cand_list.pop(0), l_idx))
                    else:
                        seen_large_by_sec["structured"].setdefault(val, []).append(l_idx)
        mirrored_skip_set: set[int] = {dst for _, dst in mirror_leaf_aliases}

        _exfil_md_img_re = re.compile(r"!\[[^\]]*\]\((https?://[^\s)]+)\)")
        _exfil_md_lnk_re = re.compile(r"(?<!!)\[[^\]]*\]\((https?://[^\s)]+)\)")

        def _check_canaries_str(text_s: str) -> str | None:
            if not canaries or not text_s:
                return None
            if _contains_active_canary_in_str(text_s, canaries):
                return "canary_str"
            if canary_media_sigs and _has_encoded_canary_sig(text_s, canary_media_sigs):
                return "canary_encoded"
            return None

        def _map_span_redactions(
            text_s: str,
            leaf_offs: list[tuple[int, int, int]],
            *,
            key_offs: list[tuple[int, int, int]] | None = None,
            verdict_hint: EngineVerdict | None = None,
        ) -> None:
            if not text_s or not leaf_offs:
                return
            sorted_leaf_offs = sorted(leaf_offs, key=lambda it: (it[1], it[2], it[0]))
            text_norm = _translate_confusables_len_preserving(text_s)
            if contains_secret_exposure(text_norm, target=target):
                s_spans = _find_secret_spans(text_norm, target=target)
                if s_spans:
                    for sp_idx, overlaps in enumerate(_find_overlapping_items(s_spans, sorted_leaf_offs)):
                        s0, s1 = s_spans[sp_idx]
                        s_tag = _classify_secret_redaction_tag(text_norm[s0:s1])
                        for leaf_idx, ls, le in overlaps:
                            sub_slice = _translate_confusables_len_preserving(leaves[leaf_idx][1][ls:le])
                            if len(overlaps) >= 2 or not contains_secret_exposure(sub_slice, target=target):
                                leaf_redaction_spans.setdefault(leaf_idx, []).append((ls, le, s_tag))
                    if key_offs:
                        sorted_key_offs = sorted(key_offs, key=lambda it: (it[1], it[2], it[0]))
                        for sp_idx, overlaps in enumerate(_find_overlapping_items(s_spans, sorted_key_offs)):
                            s0, s1 = s_spans[sp_idx]
                            s_tag = _classify_secret_redaction_tag(text_norm[s0:s1])
                            for key_idx, ks, ke in overlaps:
                                sub_slice = _translate_confusables_len_preserving(key_entries[key_idx][2][ks:ke])
                                if len(overlaps) >= 2 or not contains_secret_exposure(sub_slice, target=target):
                                    key_redaction_spans.setdefault(key_idx, []).append((ks, ke, s_tag))

            if "<" in text_s:
                d_spans = [m.span() for m in _SANITIZE_DELIMITER_RE.finditer(text_s)]
                if d_spans:
                    for overlaps in _find_overlapping_items(d_spans, sorted_leaf_offs):
                        for leaf_idx, ls, le in overlaps:
                            leaf_redaction_spans.setdefault(leaf_idx, []).append((ls, le, "[NEUTRALIZED_TAG]"))

            if "http://" in text_s or "https://" in text_s:
                if "![" in text_s:
                    img_spans = [
                        m.span()
                        for m in _MD_IMAGE_RE.finditer(text_s)
                        if not _image_url_is_trusted(
                            m.group(1),
                            self._allowed_hosts,
                            trust_static_shields_badges=self._config.trust_static_shields_badges,
                        )
                    ]
                    if img_spans:
                        for overlaps in _find_overlapping_items(img_spans, sorted_leaf_offs):
                            for leaf_idx, ls, le in overlaps:
                                leaf_redaction_spans.setdefault(leaf_idx, []).append(
                                    (ls, le, "[REDACTED_EXTERNAL_IMAGE]")
                                )
                link_spans: list[tuple[int, int]] = []
                for pat in (_MD_LINK_RE, _MD_REF_URL_RE):
                    for m in pat.finditer(text_s):
                        if _url_is_suspicious_exfil(m.group(1)):
                            link_spans.append(m.span())
                if link_spans:
                    link_spans.sort()
                    for overlaps in _find_overlapping_items(link_spans, sorted_leaf_offs):
                        for leaf_idx, ls, le in overlaps:
                            leaf_redaction_spans.setdefault(leaf_idx, []).append(
                                (ls, le, "[REDACTED_EXTERNAL_LINK]")
                            )

            def _decoded_has_finding(dec_str: str) -> bool:
                if not dec_str:
                    return False
                dec_norm = _translate_confusables_len_preserving(dec_str)
                if contains_secret_exposure(dec_norm, target=target):
                    return True
                bundle = self._normalizer.normalize(dec_str)
                for rf in self._rules.scan(bundle, target=target):
                    if rf.category in (ThreatCategory.SECRET_EXPOSURE, ThreatCategory.ENCODED_PAYLOAD):
                        return True
                return False

            def _b64_span_finding_intervals(b_tok: str, text_before: str) -> list[tuple[int, int]]:
                raw_b = _decode_b64_bytes_full(b_tok)
                if raw_b is not None:
                    dec_txt = _validate_decoded_bytes(raw_b, min_len=4)
                    if dec_txt and _decoded_has_finding(dec_txt):
                        return [(0, len(b_tok))]
                    _, emb_texts = _extract_embedded_binary_texts(raw_b)
                    if emb_texts and (
                        _decoded_has_finding("\n".join(emb_texts))
                        or _decoded_has_finding("".join(emb_texts))
                    ):
                        return [(0, len(b_tok))]
                mis_hits: list[tuple[int, int, str]] = []
                _decode_misaligned_token(
                    b_tok,
                    text_before,
                    extra_out=mis_hits,
                    decode_budget=[4096],
                )
                hit_ivs: list[tuple[int, int]] = []
                for hs, he, h_txt in mis_hits:
                    if 0 <= hs < he <= len(b_tok) and _decoded_has_finding(h_txt):
                        hit_ivs.append((hs, he))
                return hit_ivs

            if verdict_hint is not None and verdict_hint.action in (
                RiskAction.SANITIZE,
                RiskAction.BLOCK_CALL,
                RiskAction.KILL_CONNECTION,
            ) and any(
                f.category in (ThreatCategory.SECRET_EXPOSURE, ThreatCategory.ENCODED_PAYLOAD)
                for f in verdict_hint.findings
            ):
                b_spans = [bm.span() for bm in _B64_SUBTOKEN_RE.finditer(text_s)]
                if b_spans:
                    verified_b_spans: list[tuple[int, int]] = []
                    for sp_idx, overlaps in enumerate(_find_overlapping_items(b_spans, sorted_leaf_offs)):
                        if len(overlaps) >= 2:
                            bs, be = b_spans[sp_idx]
                            for hs, he in _b64_span_finding_intervals(text_s[bs:be], text_s[:bs]):
                                verified_b_spans.append((bs + hs, bs + he))
                    if verified_b_spans:
                        verified_b_spans.sort()
                        for overlaps in _find_overlapping_items(verified_b_spans, sorted_leaf_offs):
                            if len(overlaps) >= 2:
                                for l_idx, ls, le in overlaps:
                                    leaf_redaction_spans.setdefault(l_idx, []).append(
                                        (ls, le, "[REDACTED:ENCODED_SECRET]")
                                    )
                enc_sec_spans = _find_encoded_secret_spans(text_s)
                if enc_sec_spans:
                    raw_enc_spans = [(es, ee) for es, ee, _ in enc_sec_spans]
                    for sp_idx, overlaps in enumerate(_find_overlapping_items(raw_enc_spans, sorted_leaf_offs)):
                        if len(overlaps) >= 2:
                            r_tag = enc_sec_spans[sp_idx][2]
                            for l_idx, ls, le in overlaps:
                                leaf_redaction_spans.setdefault(l_idx, []).append(
                                    (ls, le, r_tag)
                                )

        def _build_section_views(
            seq_indices: Sequence[int],
        ) -> tuple[str, list[tuple[int, int, int]], str, list[tuple[int, int, int]]]:
            j_parts: list[str] = []
            j_offs: list[tuple[int, int, int]] = []
            n_parts: list[str] = []
            n_offs: list[tuple[int, int, int]] = []
            jc = 0
            nc = 0
            for l_idx in seq_indices:
                sval = leaves[l_idx][1]
                if j_parts:
                    jc += 1
                js = jc
                jc += len(sval)
                j_parts.append(sval)
                j_offs.append((l_idx, js, jc))
                ns = nc
                nc += len(sval)
                n_parts.append(sval)
                n_offs.append((l_idx, ns, nc))
            return "\n".join(j_parts), j_offs, "".join(n_parts), n_offs

        # Track per-section SANITIZE triggers so content[] sanitizing never causes structuredContent[] skip (SL-03)
        sanitized_sections: set[str] = set()
        handled_sections: set[str] = set()
        for _l_idx, (path, _, lv) in enumerate(leaf_results):
            if lv.action != RiskAction.ALLOW:
                sec_name = _mirror_section(path) or "other"
                handled_sections.add(sec_name)
                if exact_mirrored_sections and sec_name == "content":
                    handled_sections.add("structured")
                if lv.action == RiskAction.SANITIZE:
                    sanitized_sections.add(sec_name)
                    if exact_mirrored_sections and sec_name == "content":
                        sanitized_sections.add("structured")

        # Step B1: Evaluate content[], structuredContent[], and other sections independently and completely (SL-02, SL-03, REG-01)
        section_specs: list[tuple[str, list[int]]] = []
        if content_indices:
            section_specs.append(("content", content_indices))
        if struct_indices and not exact_mirrored_sections:
            section_specs.append(("structured", struct_indices))
        if other_indices:
            section_specs.append(("other", other_indices))

        evaluated_sem_seqs: list[list[int]] = []
        last_single_sec_seq: list[int] | None = None

        def _eval_sem_nosep_seq(
            seq_indices: Sequence[int],
            mark_sections: Sequence[str],
        ) -> None:
            seq_list = list(seq_indices)
            evaluated_sem_seqs.append(seq_list)
            _, _, sub_nosep, sub_offs = _build_section_views(seq_list)
            sub_verdict = self.evaluate_text(sub_nosep, target=target, tool_name=tool_name)
            _merge_verdict(sub_verdict)
            _map_span_redactions(sub_nosep, sub_offs, verdict_hint=sub_verdict)
            if sub_verdict.action == RiskAction.SANITIZE:
                sanitized_sections.update(mark_sections)

        for sec_name, sec_seq in section_specs:
            if len(sec_seq) < 2:
                continue
            sec_joined, sec_j_offs, sec_nosep, sec_n_offs = _build_section_views(sec_seq)
            if _utf8_exceeds_limit(sec_joined, effective_max_bytes) or _utf8_exceeds_limit(
                sec_nosep, effective_max_bytes
            ):
                hit_can = _check_canaries_str(sec_joined) or _check_canaries_str(sec_nosep)
                if hit_can is not None:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._canary_verdict(hit_can, latency_ms), {}
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return self._size_limit_verdict(effective_max_bytes, latency_ms), {}

            hit_can = _check_canaries_str(sec_joined) or _check_canaries_str(sec_nosep)
            if hit_can is not None:
                _merge_verdict(self._canary_verdict(hit_can, 0.0))

            last_single_sec_seq = list(sec_seq)
            sec_j_verdict = self.evaluate_text(sec_joined, target=target, tool_name=tool_name)
            _merge_verdict(sec_j_verdict)
            _map_span_redactions(sec_joined, sec_j_offs, verdict_hint=sec_j_verdict)
            if sec_j_verdict.action == RiskAction.SANITIZE:
                sanitized_sections.add(sec_name)
                if exact_mirrored_sections and sec_name == "content":
                    sanitized_sections.add("structured")

            if sec_nosep != sec_joined:
                # Run separator-free concatenation over semantic/text leaves (and non-metadata other leaves)
                sem_sec_seq = [
                    i
                    for i in sec_seq
                    if (
                        _is_semantic_n9_path(leaves[i][0])
                        or (
                            sec_name == "other"
                            and leaves[i][0]
                            and str(leaves[i][0][-1]) not in _STRUCTURAL_N9_METADATA_KEYS
                        )
                    )
                ]
                if len(sem_sec_seq) >= 2:
                    mark_secs = (
                        (sec_name, "structured")
                        if (exact_mirrored_sections and sec_name == "content")
                        else (sec_name,)
                    )
                    _eval_sem_nosep_seq(sem_sec_seq, mark_secs)
                    # SL-02: evaluate unmirrored / short semantic leaves so a preceding blob without trailing space cannot break word boundaries
                    sub_seqs: list[list[int]] = []
                    if mirrored_skip_set:
                        unmirrored_sem_seq = [i for i in sem_sec_seq if i not in mirrored_skip_set]
                        if 2 <= len(unmirrored_sem_seq) < len(sem_sec_seq):
                            sub_seqs.append(unmirrored_sem_seq)
                    short_sem_seq = [i for i in sem_sec_seq if len(leaves[i][1]) < 4096]
                    if 2 <= len(short_sem_seq) < len(sem_sec_seq) and short_sem_seq not in sub_seqs:
                        sub_seqs.append(short_sem_seq)
                    for sub_seq in sub_seqs:
                        _eval_sem_nosep_seq(sub_seq, mark_secs)

        # Step B2: Combined Key + Non-Mirrored-Leaf Evaluation (monotonic offsets, zero SL-01 aliasing)
        joined_parts: list[str] = []
        joined_key_offsets: list[tuple[int, int, int]] = []
        joined_leaf_offsets: list[tuple[int, int, int]] = []
        j_cursor = 0
        for key_idx, (_, _, k_str) in enumerate(key_entries):
            if not k_str or k_str in _BUDGET_EXEMPT_ENVELOPE_KEYS:
                continue
            if joined_parts:
                j_cursor += 1
            j_start = j_cursor
            j_cursor += len(k_str)
            joined_parts.append(k_str)
            joined_key_offsets.append((key_idx, j_start, j_cursor))

        for leaf_idx in nonempty_indices:
            if leaf_idx in mirrored_skip_set:
                continue
            val = leaves[leaf_idx][1]
            if joined_parts:
                j_cursor += 1
            j_start = j_cursor
            j_cursor += len(val)
            joined_parts.append(val)
            joined_leaf_offsets.append((leaf_idx, j_start, j_cursor))

        if len(joined_parts) > 1 or mirror_leaf_aliases:
            joined = "\n".join(joined_parts)
            if joined:
                if _utf8_exceeds_limit(joined, effective_max_bytes):
                    hit_can = _check_canaries_str(joined)
                    if hit_can is not None:
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        return self._canary_verdict(hit_can, latency_ms), {}
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._size_limit_verdict(effective_max_bytes, latency_ms), {}

                joined_seq_indices = [leaf_idx for leaf_idx, _, _ in joined_leaf_offsets]
                already_scanned_in_b1 = (
                    not joined_key_offsets
                    and last_single_sec_seq is not None
                    and len(section_specs) == 1
                    and joined_seq_indices == last_single_sec_seq
                )
                if (
                    not already_scanned_in_b1
                    and len(joined_parts) > 1
                    and (len(joined_leaf_offsets) >= 2 or joined_key_offsets)
                ):
                    agg_verdict = self.evaluate_text(joined, target=target, tool_name=tool_name)
                    _merge_verdict(agg_verdict)
                    _map_span_redactions(
                        joined,
                        joined_leaf_offsets,
                        key_offs=joined_key_offsets,
                        verdict_hint=agg_verdict,
                    )
                    if agg_verdict.action == RiskAction.SANITIZE:
                        sanitized_sections.update(
                            _mirror_section(leaves[i][0]) or "other" for i, _, _ in joined_leaf_offsets
                        )

        # C) Separator-Free & Cross-Section Multi-Leaf Evaluation
        all_nonempty_leaf_indices = [leaf_idx for leaf_idx, _, _ in joined_leaf_offsets]

        def _scan_split_secret_sequence(
            seq_indices: Sequence[int], *, pad_spaces: bool, slice_cap: int = 0
        ) -> None:
            if len(seq_indices) < 2:
                return
            parts: list[str] = [" "] if pad_spaces else []
            offsets: list[tuple[int, int, int, int]] = []
            c_cursor = 1 if pad_spaces else 0
            last_pos = len(seq_indices) - 1
            for pos, l_idx in enumerate(seq_indices):
                full_val = leaves[l_idx][1]
                base_off = 0
                frag = full_val
                if slice_cap > 0 and len(full_val) > slice_cap:
                    if pos == 0:
                        base_off = len(full_val) - slice_cap
                        frag = full_val[base_off:]
                    elif pos == last_pos:
                        frag = full_val[:slice_cap]
                c_start = c_cursor
                c_cursor += len(frag)
                parts.append(frag)
                offsets.append((l_idx, c_start, c_cursor, base_off))
            if pad_spaces:
                parts.append(" ")
            concat_str = "".join(parts)
            concat_norm = _translate_confusables_len_preserving(concat_str)
            plain_offsets = [(l_idx, cs, ce) for l_idx, cs, ce, _ in offsets]
            base_map = {l_idx: bo for l_idx, _, _, bo in offsets}
            if contains_secret_exposure(concat_norm, target=target):
                c_spans = _find_secret_spans(concat_norm, target=target)
                if c_spans:
                    for sp_idx, overlaps in enumerate(_find_overlapping_items(c_spans, plain_offsets)):
                        if len(overlaps) >= 2:
                            s0, s1 = c_spans[sp_idx]
                            tag = _classify_secret_redaction_tag(concat_norm[s0:s1])
                            split_finding = DetectionFinding(
                                rule_id="SECRET_SPLIT_ACROSS_FIELDS",
                                category=ThreatCategory.SECRET_EXPOSURE,
                                weight=0.90,
                                matched_view="json_leaf_concat",
                                snippet="[REDACTED:MCP01_SECRET]",
                                remediation_hint="Block or redact secret split across sibling JSON fields.",
                            )
                            _merge_verdict(self._secret_policy_for_target(target, split_finding))
                            for l_idx, ls, le in overlaps:
                                bo = base_map.get(l_idx, 0)
                                leaf_redaction_spans.setdefault(l_idx, []).append((bo + ls, bo + le, tag))
            enc_spans = _find_encoded_secret_spans(concat_str)
            if enc_spans:
                raw_enc_spans = [(es, ee) for es, ee, _ in enc_spans]
                for sp_idx, overlaps in enumerate(_find_overlapping_items(raw_enc_spans, plain_offsets)):
                    if len(overlaps) >= 2:
                        enc_tag = enc_spans[sp_idx][2]
                        split_enc_finding = DetectionFinding(
                            rule_id="SECRET_SPLIT_ACROSS_FIELDS",
                            category=ThreatCategory.SECRET_EXPOSURE,
                            weight=0.90,
                            matched_view="json_leaf_concat_encoded",
                            snippet="[REDACTED:ENCODED_SECRET]",
                            remediation_hint="Block or redact encoded secret split across sibling JSON fields.",
                        )
                        _merge_verdict(self._secret_policy_for_target(target, split_enc_finding))
                        for l_idx, ls, le in overlaps:
                            bo = base_map.get(l_idx, 0)
                            leaf_redaction_spans.setdefault(l_idx, []).append((bo + ls, bo + le, enc_tag))

        if len(all_nonempty_leaf_indices) >= 2:
            full_all_len = sum(len(leaves[i][1]) for i in all_nonempty_leaf_indices)
            _scan_split_secret_sequence(
                all_nonempty_leaf_indices,
                pad_spaces=True,
                slice_cap=0 if full_all_len <= effective_max_bytes else 4096,
            )
            win_widths = (2, 3, 4) if len(all_nonempty_leaf_indices) <= 64 else (2,)
            for w in win_widths:
                for start_i in range(0, max(0, len(all_nonempty_leaf_indices) - w + 1)):
                    _scan_split_secret_sequence(
                        all_nonempty_leaf_indices[start_i : start_i + w],
                        pad_spaces=True,
                        slice_cap=512,
                    )

        dedup_semantic_indices = [i for i in semantic_leaf_indices if i not in mirrored_skip_set]
        if len(dedup_semantic_indices) >= 2:
            if dedup_semantic_indices != all_nonempty_leaf_indices:
                full_sem_len = sum(len(leaves[i][1]) for i in dedup_semantic_indices)
                _scan_split_secret_sequence(
                    dedup_semantic_indices,
                    pad_spaces=True,
                    slice_cap=0 if full_sem_len <= effective_max_bytes else 4096,
                )
                sem_widths = (2, 3, 4) if len(dedup_semantic_indices) <= 64 else (2,)
                for w in sem_widths:
                    for start_i in range(0, max(0, len(dedup_semantic_indices) - w + 1)):
                        _scan_split_secret_sequence(
                            dedup_semantic_indices[start_i : start_i + w],
                            pad_spaces=True,
                            slice_cap=512,
                        )

            sem_total_chars = sum(len(leaves[l_idx][1]) for l_idx in dedup_semantic_indices)
            if sem_total_chars <= effective_max_bytes:
                sem_parts: list[str] = []
                sem_offsets: list[tuple[int, int, int]] = []
                sem_cursor = 0
                for l_idx in dedup_semantic_indices:
                    sval = leaves[l_idx][1]
                    sem_parts.append(sval)
                    sem_offsets.append((l_idx, sem_cursor, sem_cursor + len(sval)))
                    sem_cursor += len(sval)
                sem_concat = "".join(sem_parts)
                hit_sem_can = _check_canaries_str(sem_concat)
                if hit_sem_can is not None:
                    _merge_verdict(self._canary_verdict(hit_sem_can, 0.0))
                within_sem_cap = not _utf8_exceeds_limit(sem_concat, effective_max_bytes)
            else:
                sem_concat = ""
                sem_offsets = []
                within_sem_cap = False
                if canaries:
                    for s_pos in range(len(dedup_semantic_indices) - 1):
                        seam_can = (
                            leaves[dedup_semantic_indices[s_pos]][1][-512:]
                            + leaves[dedup_semantic_indices[s_pos + 1]][1][:512]
                        )
                        hit_sc = _check_canaries_str(seam_can)
                        if hit_sc is not None:
                            _merge_verdict(self._canary_verdict(hit_sc, 0.0))
                            break

            if within_sem_cap:
                if dedup_semantic_indices not in evaluated_sem_seqs:
                    sem_verdict = self.evaluate_text(sem_concat, target=target, tool_name=tool_name)
                    _merge_verdict(sem_verdict)
                    _map_span_redactions(sem_concat, sem_offsets, verdict_hint=sem_verdict)
                    if sem_verdict.action == RiskAction.SANITIZE:
                        sanitized_sections.update(_mirror_section(leaves[i][0]) or "other" for i in dedup_semantic_indices)
                    evaluated_sem_seqs.append(dedup_semantic_indices)
                short_dedup_seq = [i for i in dedup_semantic_indices if len(leaves[i][1]) < 4096]
                if 2 <= len(short_dedup_seq) < len(dedup_semantic_indices) and short_dedup_seq not in evaluated_sem_seqs:
                    _eval_sem_nosep_seq(
                        short_dedup_seq,
                        tuple(_mirror_section(leaves[i][0]) or "other" for i in short_dedup_seq),
                    )
            else:
                # K4: Combined non-mirrored semantic leaves exceeded effective_max_bytes -> check seams for canary, then fail closed
                seam_half = 2048
                for s_pos in range(len(dedup_semantic_indices) - 1):
                    left_idx = dedup_semantic_indices[s_pos]
                    right_idx = dedup_semantic_indices[s_pos + 1]
                    l_str = leaves[left_idx][1][-seam_half:]
                    r_str = leaves[right_idx][1][:seam_half]
                    seam_str = l_str + r_str
                    hit_s = _check_canaries_str(seam_str)
                    if hit_s is not None:
                        _merge_verdict(self._canary_verdict(hit_s, 0.0))
                        break
                    sv = self.evaluate_text(seam_str, target=target, tool_name=tool_name)
                    _merge_verdict(sv)
                if best_action in (RiskAction.ALLOW, RiskAction.SANITIZE):
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    return self._size_limit_verdict(effective_max_bytes, latency_ms), {}

        # Propagate leaf_redaction_spans onto deduplicated mirrored leaves identically (symmetric SL-01)
        for src_idx, dst_idx in mirror_leaf_aliases:
            if src_idx in leaf_redaction_spans:
                leaf_redaction_spans.setdefault(dst_idx, []).extend(leaf_redaction_spans[src_idx])

        redacted_leaf_overrides: dict[int, str] = {
            leaf_idx: _apply_local_span_redactions(leaves[leaf_idx][1], spans)
            for leaf_idx, spans in leaf_redaction_spans.items()
        }
        redacted_key_overrides: dict[int, str] = {
            key_idx: _apply_local_span_redactions(key_entries[key_idx][2], spans)
            for key_idx, spans in key_redaction_spans.items()
        }

        # For MRTR_PAYLOAD or canary-in-key detection, also scan serialized JSON representation
        if target == ScanTarget.MRTR_PAYLOAD or canaries:
            serialized = json.dumps(cloned, ensure_ascii=False)
            if target == ScanTarget.MRTR_PAYLOAD:
                struct_verdict = self.evaluate_text(
                    serialized, target=ScanTarget.MRTR_PAYLOAD, tool_name=tool_name
                )
                _merge_verdict(struct_verdict)
            elif canaries and (
                _contains_active_canary_in_str(serialized, canaries)
                or _has_encoded_canary_sig(serialized, canary_media_sigs)
            ):
                _merge_verdict(self._canary_verdict("json_structure", 0.0))

        # Apply sanitization onto flagged leaf strings and object keys when overall verdict is SANITIZE
        if best_action == RiskAction.SANITIZE:
            # 1. Update leaf string values before renaming any parent dict keys (no double-spotlighting)
            sanitized_leaf_set: set[int] = set()
            for leaf_idx, (path, orig_val, leaf_verdict) in enumerate(leaf_results):
                if leaf_idx in redacted_leaf_overrides:
                    sub_bundle = self._normalizer.normalize(redacted_leaf_overrides[leaf_idx])
                    cleaned = self._redact_and_clean(sub_bundle)
                    san_val = self._apply_spotlighting(cleaned, tool_name)
                    _set_at_path(cloned, path, san_val)
                    sanitized_leaf_texts.append(san_val)
                    sanitized_leaf_set.add(leaf_idx)
                elif (
                    leaf_verdict.action == RiskAction.SANITIZE
                    and leaf_verdict.sanitized_text is not None
                ):
                    _set_at_path(cloned, path, leaf_verdict.sanitized_text)
                    sanitized_leaf_texts.append(leaf_verdict.sanitized_text)
                    sanitized_leaf_set.add(leaf_idx)
                else:
                    sec_name = _mirror_section(path) or "other"
                    sec_has_override = any(
                        (_mirror_section(leaves[i][0]) or "other") == sec_name
                        for i in redacted_leaf_overrides
                    )
                    if (
                        sec_name in sanitized_sections
                        and sec_name not in handled_sections
                        and not sec_has_override
                        and orig_val
                        and not _is_safe_structural_leaf(path, orig_val)
                    ):
                        sub_bundle = self._normalizer.normalize(orig_val)
                        cleaned = self._redact_and_clean(sub_bundle)
                        san_val = self._apply_spotlighting(cleaned, tool_name)
                        _set_at_path(cloned, path, san_val)
                        sanitized_leaf_texts.append(san_val)
                        sanitized_leaf_set.add(leaf_idx)

            # 2. Rename flagged dict keys deepest-first so parent paths stay valid
            flagged_keys: list[tuple[list[Any], Any, str]] = []
            for key_idx, (dict_path, orig_key, _, k_verdict) in enumerate(key_results):
                if key_idx in redacted_key_overrides:
                    k_bundle = self._normalizer.normalize(redacted_key_overrides[key_idx])
                    k_san = self._apply_spotlighting(
                        self._redact_and_clean(k_bundle), tool_name
                    )
                    flagged_keys.append((dict_path, orig_key, k_san))
                elif (
                    k_verdict.action == RiskAction.SANITIZE
                    and k_verdict.sanitized_text is not None
                ):
                    flagged_keys.append((dict_path, orig_key, k_verdict.sanitized_text))

            flagged_keys.sort(key=lambda item: len(item[0]), reverse=True)
            for dict_path, orig_key, new_key_base in flagged_keys:
                parent_dict = _get_at_path(cloned, dict_path)
                if isinstance(parent_dict, dict) and orig_key in parent_dict:
                    new_key = new_key_base
                    if new_key != orig_key and new_key in parent_dict:
                        suffix = 2
                        while f"{new_key_base}_{suffix}" in parent_dict:
                            suffix += 1
                        new_key = f"{new_key_base}_{suffix}"
                    parent_dict[new_key] = parent_dict.pop(orig_key)
                    sanitized_leaf_texts.append(new_key)

            # 3. If aggregate triggered SANITIZE without a single leaf/key flagging, sanitize non-structural leaves
            if not sanitized_leaf_texts and leaves:
                for path, orig_val, _ in leaf_results:
                    if orig_val and not _is_safe_structural_leaf(path, orig_val):
                        bundle = self._normalizer.normalize(orig_val)
                        cleaned = self._apply_spotlighting(
                            self._redact_and_clean(bundle), tool_name
                        )
                        _set_at_path(cloned, path, cleaned)
                        sanitized_leaf_texts.append(cleaned)

        elif best_action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION):
            # Ensure cloned dict never retains plaintext secrets even when blocked
            for leaf_idx, (path, orig_val, leaf_verdict) in enumerate(leaf_results):
                if leaf_idx in redacted_leaf_overrides:
                    sub_bundle = self._normalizer.normalize(redacted_leaf_overrides[leaf_idx])
                    _set_at_path(cloned, path, self._redact_and_clean(sub_bundle))
                elif any(
                    f.category == ThreatCategory.SECRET_EXPOSURE
                    for f in leaf_verdict.findings
                ):
                    sub_bundle = self._normalizer.normalize(orig_val)
                    _set_at_path(cloned, path, self._redact_and_clean(sub_bundle))

            blocked_secret_keys: list[tuple[list[Any], Any, str]] = []
            for key_idx, (dict_path, orig_key, k_str, k_verdict) in enumerate(key_results):
                if key_idx in redacted_key_overrides:
                    k_bundle = self._normalizer.normalize(redacted_key_overrides[key_idx])
                    blocked_secret_keys.append(
                        (dict_path, orig_key, self._redact_and_clean(k_bundle))
                    )
                elif any(
                    f.category == ThreatCategory.SECRET_EXPOSURE for f in k_verdict.findings
                ):
                    k_bundle = self._normalizer.normalize(k_str)
                    blocked_secret_keys.append(
                        (dict_path, orig_key, self._redact_and_clean(k_bundle))
                    )

            blocked_secret_keys.sort(key=lambda item: len(item[0]), reverse=True)
            for dict_path, orig_key, new_key_base in blocked_secret_keys:
                parent_dict = _get_at_path(cloned, dict_path)
                if isinstance(parent_dict, dict) and orig_key in parent_dict:
                    new_key = new_key_base
                    if new_key != orig_key and new_key in parent_dict:
                        suffix = 2
                        while f"{new_key_base}_{suffix}" in parent_dict:
                            suffix += 1
                        new_key = f"{new_key_base}_{suffix}"
                    parent_dict[new_key] = parent_dict.pop(orig_key)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        final_verdict = EngineVerdict(
            action=best_action,
            risk_score=best_score,
            findings=all_findings,
            sanitized_text=sanitized_leaf_texts[0] if sanitized_leaf_texts else None,
            blocked_error_code=best_error_code,
            latency_ms=latency_ms,
        )
        return final_verdict, cloned

    @_with_embedded_stream_budget
    def evaluate_opaque_dlp(self, payload: Any) -> EngineVerdict:
        """Scan opaque server-issued tokens (requestState, cursor) strictly for canaries and secrets."""
        t0 = time.perf_counter()
        if not isinstance(payload, (str, dict, list)):
            return EngineVerdict(
                action=RiskAction.ALLOW,
                risk_score=0.0,
                findings=[],
                sanitized_text=None,
                blocked_error_code=None,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Opaque tokens travel client -> server, so they are scanned (budget and key=value secret
        # rules) as outbound tool-call arguments.
        target = ScanTarget.TOOL_CALL_ARGS
        effective_max_bytes = self._effective_scan_limit(target)
        canaries = self._all_canaries()
        canary_sigs = (
            [(tok, *_encoded_canary_signatures(tok)) for tok in canaries]
            if canaries
            else []
        )

        leaves: list[str] = []
        key_entries: list[str] = []
        kv_pairs: list[tuple[str, str]] = []
        cumulative_bytes = 0
        limit_exceeded = False

        if isinstance(payload, str):
            if effective_max_bytes > 0 and _utf8_exceeds_limit(payload, effective_max_bytes):
                limit_exceeded = True
            elif payload:
                leaves.append(payload)
        else:
            stack: list[Any] = [payload]
            while stack and not limit_exceeded:
                node = stack.pop()
                if isinstance(node, str):
                    if node:
                        if effective_max_bytes > 0:
                            cumulative_bytes += (
                                len(node)
                                if node.isascii()
                                else len(node.encode("utf-8", errors="replace"))
                            )
                            if cumulative_bytes > effective_max_bytes:
                                limit_exceeded = True
                                break
                        leaves.append(node)
                elif isinstance(node, dict):
                    for k, v in node.items():
                        k_str = str(k)
                        if k_str and k_str not in _STRUCTURAL_JSON_KEYS:
                            if effective_max_bytes > 0 and k_str not in _BUDGET_EXEMPT_ENVELOPE_KEYS:
                                cumulative_bytes += (
                                    len(k_str)
                                    if k_str.isascii()
                                    else len(k_str.encode("utf-8", errors="replace"))
                                )
                                if cumulative_bytes > effective_max_bytes:
                                    limit_exceeded = True
                                    break
                            key_entries.append(k_str)
                        if isinstance(v, str):
                            if v:
                                if effective_max_bytes > 0:
                                    cumulative_bytes += (
                                        len(v)
                                        if v.isascii()
                                        else len(v.encode("utf-8", errors="replace"))
                                    )
                                    if cumulative_bytes > effective_max_bytes:
                                        limit_exceeded = True
                                        break
                                leaves.append(v)
                                if k_str:
                                    kv_pairs.append((k_str, v))
                        elif isinstance(v, (dict, list)):
                            stack.append(v)
                elif isinstance(node, list):
                    for item in node:
                        if isinstance(item, (str, dict, list)):
                            stack.append(item)

        if limit_exceeded:
            if canaries:
                if isinstance(payload, str):
                    if self._oversize_encoded_has_canary(payload, canaries, canary_sigs):
                        return self._canary_verdict(
                            "oversize_canary_precheck", (time.perf_counter() - t0) * 1000.0
                        )
                elif _iterative_has_canary(payload, canaries, canary_sigs=canary_sigs):
                    return self._canary_verdict(
                        "json_structure", (time.perf_counter() - t0) * 1000.0
                    )
            return self._size_limit_verdict(
                effective_max_bytes, (time.perf_counter() - t0) * 1000.0
            )

        if canaries:
            if isinstance(payload, str):
                if _string_contains_canary(payload, canaries, canary_sigs):
                    return self._canary_verdict(
                        "opaque_canary", (time.perf_counter() - t0) * 1000.0
                    )
            else:
                if _iterative_has_canary(payload, canaries, canary_sigs=canary_sigs):
                    return self._canary_verdict(
                        "json_structure", (time.perf_counter() - t0) * 1000.0
                    )
                serialized = json.dumps(payload, ensure_ascii=False)
                if _contains_active_canary_in_str(serialized, canaries) or _has_encoded_canary_sig(
                    serialized, canary_sigs
                ):
                    return self._canary_verdict(
                        "json_structure", (time.perf_counter() - t0) * 1000.0
                    )

        findings: list[DetectionFinding] = []
        seen_findings: set[tuple[str, str, str]] = set()

        def _collect_findings(new_findings: list[DetectionFinding]) -> EngineVerdict | None:
            for f in new_findings:
                if f.rule_id == "CANARY_TOKEN_LEAK":
                    return self._canary_verdict(
                        f.matched_view, (time.perf_counter() - t0) * 1000.0
                    )
                fkey = (f.rule_id, f.matched_view, f.snippet)
                if fkey not in seen_findings:
                    seen_findings.add(fkey)
                    findings.append(f)
            return None

        def _scan_dlp_str(text_s: str) -> EngineVerdict | None:
            if not text_s:
                return None
            if len(text_s) <= _SCAN_WINDOW_CHARS:
                bundle = self._normalizer.normalize(text_s)
                c_view = self._find_canary_leak(bundle)
                if c_view is not None:
                    return self._canary_verdict(c_view, (time.perf_counter() - t0) * 1000.0)
                return _collect_findings(self._rules.scan_dlp_only(bundle))

            pos = 0
            tlen = len(text_s)
            while pos < tlen:
                win = text_s[pos : pos + _SCAN_WINDOW_CHARS]
                bundle = self._normalizer.normalize(win)
                c_view = self._find_canary_leak(bundle)
                if c_view is not None:
                    return self._canary_verdict(c_view, (time.perf_counter() - t0) * 1000.0)
                kill_v = _collect_findings(self._rules.scan_dlp_only(bundle))
                if kill_v is not None:
                    return kill_v
                if pos + _SCAN_WINDOW_CHARS >= tlen:
                    break
                pos += _SCAN_WINDOW_STRIDE
            return None

        for leaf_s in leaves:
            kv = _scan_dlp_str(leaf_s)
            if kv is not None:
                return kv

        for key_s in key_entries:
            kv = _scan_dlp_str(key_s)
            if kv is not None:
                return kv

        for k_str, v_str in kv_pairs:
            k_tail = _translate_confusables_len_preserving(k_str[-64:])
            v_head = _translate_confusables_len_preserving(v_str[:512])
            if (
                not contains_secret_exposure(v_head, target=target)
                and not contains_secret_exposure(k_tail, target=target)
                and (
                    contains_secret_exposure(f"{k_tail}={v_head}", target=target)
                    or contains_secret_exposure(f"{k_tail} {v_head}", target=target)
                    or contains_secret_exposure(f"{k_tail}{v_head}", target=target)
                )
            ):
                _collect_findings(
                    [
                        DetectionFinding(
                            rule_id="SECRET_HIGH_ENTROPY",
                            category=ThreatCategory.SECRET_EXPOSURE,
                            weight=0.82,
                            matched_view="json_key_value",
                            snippet="[REDACTED:MCP01_SECRET]",
                            remediation_hint="Block high-entropy secret under sensitive JSON key.",
                        )
                    ]
                )

        if len(leaves) >= 2:
            concat_str = "".join(leaves)
            if not _utf8_exceeds_limit(concat_str, effective_max_bytes):
                concat_norm = _translate_confusables_len_preserving(concat_str)
                if contains_secret_exposure(concat_norm) or _find_encoded_secret_spans(concat_str):
                    _collect_findings(
                        [
                            DetectionFinding(
                                rule_id="SECRET_SPLIT_ACROSS_FIELDS",
                                category=ThreatCategory.SECRET_EXPOSURE,
                                weight=0.90,
                                matched_view="json_leaf_concat",
                                snippet="[REDACTED:MCP01_SECRET]",
                                remediation_hint="Block secret split across sibling JSON fields.",
                            )
                        ]
                    )

        if findings:
            top = max(findings, key=lambda item: item.weight)
            base_v = self._secret_policy_verdict(top)
            return EngineVerdict(
                action=base_v.action,
                risk_score=base_v.risk_score,
                findings=findings,
                sanitized_text=None,
                blocked_error_code=base_v.blocked_error_code,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        return EngineVerdict(
            action=RiskAction.ALLOW,
            risk_score=0.0,
            findings=[],
            sanitized_text=None,
            blocked_error_code=None,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )


__all__ = ["SanitizerPipeline"]
