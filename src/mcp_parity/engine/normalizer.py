"""Stage 1: Canonical Unicode normalizer and bounded recursive de-obfuscator."""

from __future__ import annotations

import binascii
import contextlib
import contextvars
import dataclasses
import functools
import base64
import hashlib
import html
import re
import struct
import threading
import unicodedata
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from mcp_parity.config import SanitizerConfig


def _build_char_class_re(chars: Iterable[str]) -> re.Pattern[str]:
    """Compile a compact character-range regex matching any character in chars."""
    cps = sorted({ord(ch) for ch in chars})
    if not cps:
        return re.compile(r"(?!x)x")
    parts: list[str] = []
    start = prev = cps[0]
    for cp in cps[1:]:
        if cp == prev + 1:
            prev = cp
            continue
        if start == prev:
            parts.append(re.escape(chr(start)))
        elif prev == start + 1:
            parts.append(re.escape(chr(start)) + re.escape(chr(prev)))
        else:
            parts.append(f"{re.escape(chr(start))}-{re.escape(chr(prev))}")
        start = prev = cp
    if start == prev:
        parts.append(re.escape(chr(start)))
    elif prev == start + 1:
        parts.append(re.escape(chr(start)) + re.escape(chr(prev)))
    else:
        parts.append(f"{re.escape(chr(start))}-{re.escape(chr(prev))}")
    return re.compile("[" + "".join(parts) + "]")


BIDI_EMBED_OR_OVERRIDE_CHARS: frozenset[str] = frozenset(
    {
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
    }
)

BIDI_ISOLATE_CHARS: frozenset[str] = frozenset(
    {
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\u061c",  # ARABIC LETTER MARK
    }
)

BIDI_ALL_CHARS: frozenset[str] = BIDI_EMBED_OR_OVERRIDE_CHARS | BIDI_ISOLATE_CHARS

_UNICODE_TAG_CHARS: frozenset[str] = frozenset(chr(c) for c in range(0xE0000, 0xE0080))

_VISUAL_BLANK_FILLERS: frozenset[str] = frozenset(
    {
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u3164",  # HANGUL FILLER
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        "\u2800",  # BRAILLE PATTERN BLANK
    }
)

_TURKISH_NATIVE_CHARS: frozenset[str] = frozenset("çÇğĞıİöÖşŞüÜ")

_LATIN_SKELETON_MAP: dict[str, str] = {
    "ı": "i",
    "ł": "l",
    "Ł": "L",
    "ø": "o",
    "Ø": "O",
    "đ": "d",
    "Đ": "D",
}
_LATIN_SKELETON_TRANS: dict[int, int] = str.maketrans(_LATIN_SKELETON_MAP)


def _build_unicode_tables() -> tuple[frozenset[str], list[str], list[str], list[str]]:
    """Build Cf, combining Mn/Me, skeleton-trigger, and high-NFKC-expansion tables."""
    cf_chars: list[str] = []
    mn_me_chars: list[str] = []
    skel_triggers: list[str] = []
    high_nfkc_chars: list[str] = []
    category = unicodedata.category
    decomposition = unicodedata.decomposition
    nfkc_norm = unicodedata.normalize
    bidi_set = BIDI_ALL_CHARS
    tr_native = _TURKISH_NATIVE_CHARS
    latin_skel = _LATIN_SKELETON_MAP

    for cp in range(0x110000):
        ch = chr(cp)
        cat = category(ch)
        if cat == "Cf":
            if not (0xE0000 <= cp <= 0xE007F) and ch not in bidi_set:
                cf_chars.append(ch)
        elif cat in ("Mn", "Me"):
            mn_me_chars.append(ch)
            skel_triggers.append(ch)
            continue

        if cp >= 0x80:
            decomp = decomposition(ch)
            if decomp and decomp.startswith("<") and len(nfkc_norm("NFKC", ch)) >= 3:
                high_nfkc_chars.append(ch)
            if ch not in tr_native:
                if ch in latin_skel:
                    skel_triggers.append(ch)
                elif decomp and not decomp.startswith("<") and " " in decomp:
                    skel_triggers.append(ch)

    return frozenset(cf_chars), mn_me_chars, skel_triggers, high_nfkc_chars


(
    FORMAT_CF_CHARS,
    _COMBINING_MN_ME_LIST,
    _SKELETON_TRIGGER_LIST,
    _HIGH_NFKC_EXPANSION_LIST,
) = _build_unicode_tables()
_HIGH_NFKC_EXPANSION_RUN_RE: re.Pattern[str] = re.compile(
    "(?:" + _build_char_class_re(_HIGH_NFKC_EXPANSION_LIST).pattern + r"[ \t]*+)++"
)

ZERO_WIDTH_CHARS: frozenset[str] = (
    FORMAT_CF_CHARS
    | _VISUAL_BLANK_FILLERS
    | frozenset(
        {
            "\u034f",  # COMBINING GRAPHEME JOINER
            "\u17b4",  # KHMER VOWEL INHERENT AQ
            "\u17b5",  # KHMER VOWEL INHERENT AA
            "\u180b",  # MONGOLIAN FREE VARIATION SELECTOR ONE
            "\u180c",  # MONGOLIAN FREE VARIATION SELECTOR TWO
            "\u180d",  # MONGOLIAN FREE VARIATION SELECTOR THREE
            *(chr(c) for c in range(0xFE00, 0xFE10)),  # VARIATION SELECTORS 1..16
            *(chr(c) for c in range(0xE0100, 0xE01F0)),  # VARIATION SELECTORS SUPPLEMENT 17..256
        }
    )
)

_ALL_INVISIBLE_CHARS: frozenset[str] = ZERO_WIDTH_CHARS | BIDI_ALL_CHARS | _UNICODE_TAG_CHARS
_INVISIBLE_CHAR_RE: re.Pattern[str] = _build_char_class_re(_ALL_INVISIBLE_CHARS)

_UNICODE_TAG_RUN_RE: re.Pattern[str] = re.compile(r"[\U000e0000-\U000e007f]++")
_TAG_DECODE_TRANS: dict[int, str] = {
    **{cp: "\x00" for cp in range(0xE0000, 0xE0080)},
    0xE0009: "\t",
    0xE000A: "\n",
    0xE000D: "\r",
    **{cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)},
}

_VISUAL_BLANK_RE: re.Pattern[str] = _build_char_class_re(_VISUAL_BLANK_FILLERS)
_VISUAL_BLANK_RUN_RE: re.Pattern[str] = re.compile(_VISUAL_BLANK_RE.pattern + "++")
_NON_FILLER_ZW_AND_BIDI_RE: re.Pattern[str] = re.compile(
    _build_char_class_re((ZERO_WIDTH_CHARS - _VISUAL_BLANK_FILLERS) | BIDI_ALL_CHARS).pattern
    + "++"
)
_ZERO_WIDTH_RE: re.Pattern[str] = _build_char_class_re(ZERO_WIDTH_CHARS)
_ZERO_WIDTH_RUN_RE: re.Pattern[str] = re.compile(_ZERO_WIDTH_RE.pattern + "++")
_BIDI_CHAR_RE: re.Pattern[str] = _build_char_class_re(BIDI_ALL_CHARS)
_BIDI_CHAR_RUN_RE: re.Pattern[str] = re.compile(_BIDI_CHAR_RE.pattern + "++")
_BIDI_SPLIT_RE: re.Pattern[str] = re.compile(r"([\u202a-\u202e\u2066-\u2069\u061c\r\n])")
_BIDI_TOKEN_RE: re.Pattern[str] = re.compile(
    r"(?:\u202e[^\u202a-\u202e\u2066-\u2069\u061c\r\n]\u202c){2,}+"
    r"|\u202e[^\u202a-\u202e\u2066-\u2069\u061c\r\n]++\u202c"
    r"|[^\u202a-\u202e\u2066-\u2069\u061c\r\n]++"
    r"|[\u202a-\u202e\u2066-\u2069\u061c\r\n]"
)
_WS_COLLAPSE_RE: re.Pattern[str] = re.compile(r"\s++")

_COMBINING_MN_ME_RE: re.Pattern[str] = re.compile(
    _build_char_class_re(_COMBINING_MN_ME_LIST).pattern + "++"
)
_SKELETON_TRIGGER_RE: re.Pattern[str] = _build_char_class_re(_SKELETON_TRIGGER_LIST)
_SKELETON_TRIGGER_BMP_RE: re.Pattern[str] = _build_char_class_re(
    ch for ch in _SKELETON_TRIGGER_LIST if ord(ch) <= 0xFFFF
)
_SKELETON_TRIGGER_SUPP_RE: re.Pattern[str] = _build_char_class_re(
    ch for ch in _SKELETON_TRIGGER_LIST if ord(ch) > 0xFFFF
)
_ANY_SUPP_CHAR_RE: re.Pattern[str] = re.compile(r"[\U00010000-\U0010ffff]")


def _has_skeleton_trigger(text: str) -> bool:
    """Fast BMP-bitmap + supplementary check for combining marks or non-Turkish Latin diacritics."""
    if _SKELETON_TRIGGER_BMP_RE.search(text) is not None:
        return True
    if _ANY_SUPP_CHAR_RE.search(text) is not None:
        return _SKELETON_TRIGGER_SUPP_RE.search(text) is not None
    return False

# Strict 1-to-1 UTS #39 single-codepoint Latin lookalike map.
# Excludes all Latin-1 / Latin Extended-A/B codepoints (including Turkish ç, ğ, ı, İ, ö, ş, ü)
# and punctuation such as U+2014 (—) so benign multilingual Latin prose stays untouched.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase lookalikes
    "\u0430": "a",  # а
    "\u04d1": "a",  # ӑ
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u04ab": "c",  # ҫ
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u0454": "e",  # є
    "\u0451": "e",  # ё
    "\u04d7": "e",  # ӗ
    "\u0493": "f",  # ғ
    "\u050d": "g",  # ԍ
    "\u04bb": "h",  # һ
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u045d": "i",  # ѝ
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u04e7": "o",  # ӧ
    "\u0440": "p",  # р
    "\u051b": "q",  # ԛ
    "\u0433": "r",  # г
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0443": "y",  # у
    "\u04af": "y",  # ү
    "\u04b1": "y",  # ұ
    "\u04f1": "y",  # ӱ
    "\u0475": "v",  # ѵ
    "\u0461": "w",  # ѡ
    "\u051d": "w",  # ԝ
    "\u0445": "x",  # х
    # Cyrillic uppercase lookalikes
    "\u0410": "A",  # А
    "\u04d0": "A",  # Ӑ
    "\u0412": "B",  # В
    "\u0421": "C",  # С
    "\u04aa": "C",  # Ҫ
    "\u0500": "D",  # Ԁ
    "\u0415": "E",  # Е
    "\u0400": "E",  # Ѐ
    "\u0401": "E",  # Ё
    "\u0404": "E",  # Є
    "\u04d6": "E",  # Ӗ
    "\u0492": "F",  # Ғ
    "\u050c": "G",  # Ԍ
    "\u041d": "H",  # Н
    "\u04ba": "H",  # Һ
    "\u0406": "I",  # І
    "\u0407": "I",  # Ї
    "\u040d": "I",  # Ѝ
    "\u04c0": "I",  # Ӏ
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041e": "O",  # О
    "\u04e6": "O",  # Ӧ
    "\u0420": "P",  # Р
    "\u051a": "Q",  # Ԛ
    "\u0405": "S",  # Ѕ
    "\u0422": "T",  # T
    "\u0423": "Y",  # У
    "\u04ae": "Y",  # Ү
    "\u04b0": "Y",  # Ұ
    "\u04f0": "Y",  # Ӱ
    "\u0474": "V",  # Ѵ
    "\u0460": "W",  # Ѡ
    "\u051c": "W",  # Ԝ
    "\u0425": "X",  # Х
    # Greek lowercase & uppercase lookalikes (excluding U+03BC μ from micro sign NFKC)
    "\u03b1": "a",  # α
    "\u03ac": "a",  # ά
    "\u03b2": "b",  # β
    "\u03c2": "c",  # ς
    "\u03f2": "c",  # ϲ
    "\u03b5": "e",  # ε
    "\u03ad": "e",  # έ
    "\u03b7": "n",  # η
    "\u03b9": "i",  # ι
    "\u03af": "i",  # ί
    "\u03ca": "i",  # ϊ
    "\u03f3": "j",  # ϳ
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03cc": "o",  # ό
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03cd": "u",  # ύ
    "\u03cb": "u",  # ϋ
    "\u03c9": "w",  # ω
    "\u03ce": "w",  # ώ
    "\u03c7": "x",  # χ
    "\u03b3": "y",  # γ
    "\u03b6": "z",  # ζ
    "\u0391": "A",  # Α
    "\u0386": "A",  # Ά
    "\u0392": "B",  # Β
    "\u03f9": "C",  # Ϲ
    "\u0395": "E",  # Ε
    "\u0388": "E",  # Έ
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0389": "H",  # Ή
    "\u0399": "I",  # Ι
    "\u038a": "I",  # Ί
    "\u037f": "J",  # Ϳ
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u038c": "O",  # Ό
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u038e": "Y",  # Ύ
    "\u03a7": "X",  # Χ
    # IPA / Phonetic / Latin Small-Cap lookalikes (>= U+0250)
    "\u0250": "a",  # ɐ
    "\u0251": "a",  # ɑ
    "\u0252": "a",  # ɒ
    "\u0299": "b",  # ʙ
    "\u1d04": "c",  # ᴄ
    "\u1d05": "d",  # ᴅ
    "\u025b": "e",  # ɛ
    "\u1d07": "e",  # ᴇ
    "\ua730": "f",  # ꜰ
    "\u0261": "g",  # ɡ
    "\u0262": "g",  # ɢ
    "\u0266": "h",  # ɦ
    "\u029c": "h",  # ʜ
    "\u0268": "i",  # ɨ
    "\u0269": "i",  # ɩ
    "\u026a": "i",  # ɪ
    "\u1d0a": "j",  # ᴊ
    "\u1d0b": "k",  # ᴋ
    "\u026b": "l",  # ɫ
    "\u026d": "l",  # ɭ
    "\u029f": "l",  # ʟ
    "\u1d0d": "m",  # ᴍ
    "\u0274": "n",  # ɴ
    "\u1d0f": "o",  # ᴏ
    "\u1d18": "p",  # ᴘ
    "\ua7af": "q",  # ꞯ
    "\u0280": "r",  # ʀ
    "\ua731": "s",  # ꜱ
    "\u1d1b": "t",  # ᴛ
    "\u1d1c": "u",  # ᴜ
    "\u028b": "v",  # ʋ
    "\u1d20": "v",  # ᴠ
    "\u1d21": "w",  # ᴡ
    "\u028f": "y",  # ʏ
    "\u1d22": "z",  # ᴢ
    # Armenian lookalikes
    "\u0561": "w",  # ա
    "\u0563": "q",  # գ
    "\u0566": "q",  # զ
    "\u0567": "t",  # է
    "\u056b": "h",  # ի
    "\u056c": "l",  # լ
    "\u0570": "h",  # հ
    "\u0571": "d",  # ձ
    "\u0574": "u",  # մ
    "\u0575": "j",  # յ
    "\u0578": "n",  # ո
    "\u057c": "n",  # ռ
    "\u057d": "u",  # ս
    "\u057e": "u",  # վ
    "\u0580": "r",  # ր
    "\u0584": "p",  # ք
    "\u0585": "o",  # օ
    "\u0531": "U",  # Ա
    "\u0533": "Q",  # Գ
    "\u0536": "Q",  # Զ
    "\u0537": "E",  # Է
    "\u053c": "L",  # Լ
    "\u054f": "S",  # Տ
    "\u0550": "R",  # Ր
    "\u0555": "O",  # Օ
    # Cherokee lookalikes
    "\u13a0": "D",  # Ꭰ
    "\u13a1": "R",  # Ꭱ
    "\u13a2": "T",  # Ꭲ
    "\u13a5": "i",  # Ꭵ
    "\u13aa": "A",  # Ꭺ
    "\u13ab": "J",  # Ꭻ
    "\u13ac": "E",  # Ꭼ
    "\u13b3": "W",  # Ꮃ
    "\u13b6": "G",  # Ꮆ
    "\u13b7": "M",  # Ꮇ
    "\u13bb": "H",  # Ꮋ
    "\u13c3": "Z",  # Ꮓ
    "\u13d9": "V",  # Ꮩ
    "\u13da": "S",  # Ꮪ
    "\u13de": "L",  # Ꮮ
    "\u13df": "C",  # Ꮯ
    "\u13e2": "P",  # Ꮲ
    "\u13e6": "K",  # Ꮶ
    "\u13ec": "W",  # Ꮼ
    "\u13f4": "B",  # Ᏼ
    "\u13fd": "y",  # ᏽ
    "\uab70": "d",  # ꭰ
    "\uab71": "r",  # ꭱ
    "\uab72": "t",  # ꭲ
    "\uab75": "i",  # ꭵ
    "\uab7a": "a",  # ꭺ
    "\uab7b": "j",  # ꭻ
    "\uab7c": "e",  # ꭼ
    "\uab83": "w",  # ꮃ
    "\uab86": "g",  # ꮆ
    "\uab87": "m",  # ꮇ
    "\uab8b": "h",  # ꮋ
    "\uab93": "z",  # ꮓ
    "\uaba9": "v",  # ꮩ
    "\uabaa": "s",  # ꮪ
    "\uabae": "l",  # ꮮ
    "\uabaf": "c",  # ꮯ
    "\uabb2": "p",  # ꮲ
    "\uabb6": "k",  # ꮶ
    "\uabbc": "w",  # ꮼ
}

_CONFUSABLE_TRANS: dict[int, int] = str.maketrans(_CONFUSABLE_MAP)
_CONFUSABLE_CHAR_RE: re.Pattern[str] = _build_char_class_re(_CONFUSABLE_MAP.keys())

_DATA_IMAGE_URI_RE = re.compile(
    r"data:image/(?:png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=_-]++)",
    re.IGNORECASE,
)
_UNPADDED_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}+")
# One uuencoded line carrying 6-45 bytes: a length char, then only characters 0x20-0x60.
_UU_LINE_RE = re.compile(r"(?m)^[&-M][\x20-\x60]{8,60}+\r?$")
_UU_MAX_LINES = 2048
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:"
    r"[A-Za-z0-9+/_-]{16,}+=+[A-Za-z0-9+/=_-]*"
    r"|[A-Za-z0-9+/_-]{16,}+"
    r"|[A-Za-z0-9+/_-]{14}==[A-Za-z0-9+/=_-]*"
    r"|[A-Za-z0-9+/_-]{15}=[A-Za-z0-9+/=_-]*"
    r")"
    r"(?![A-Za-z0-9+/=_-])"
)
_WRAPPED_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:"
    r"[A-Za-z0-9+/_-]{8,512}+(?:[ \t]*+\r?\n[ \t]*+[A-Za-z0-9+/_-]{2,512}+={0,2})++"
    r"|[A-Za-z0-9+/_-]{4,512}+(?:[ \t]*+\r?\n[ \t]*+[A-Za-z0-9+/_-]{2,512}+={0,2}){2,}+"
    r"|[A-Za-z0-9+/_-]{8,512}+(?: [A-Za-z0-9+/_-]{2,512}+={0,2})++"
    r"|[A-Za-z0-9+/_-]{4,512}+(?: [A-Za-z0-9+/_-]{2,512}+={0,2}){2,}+"
    r")"
    r"(?![A-Za-z0-9+/=_-])"
)
_LITERAL_WS_ESC_RE = re.compile(r"\\[nrt]")
_B64_ESC_PREFIX_RE = re.compile(r"^(?:u00[0-9a-fA-F]{2}|x[0-9a-fA-F]{2}|[nrtbfv0])")
_B64_SLASH_FREE_SUB_RE = re.compile(
    r"(?<![A-Za-z0-9+_-])"
    r"(?:[A-Za-z0-9+_-]{16,}+={0,2}|[A-Za-z0-9+_-]{14}==|[A-Za-z0-9+_-]{15}=)"
    r"(?![A-Za-z0-9+=_-])"
)
_ESC_HEX_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}+")
_PREFIX_HEX_RE = re.compile(r"\b0[xX][0-9a-fA-F]{8,}+\b")
_RAW_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24,}+(?![0-9a-fA-F])")
_URL_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_URL_ADJACENT_PCT_RE = re.compile(
    r"(?<=\S)%[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}(?=[A-Za-z0-9_/<>=+-])"
)
_URL_RUN_RE = re.compile(r"(?<!\S)(?:[^\s%]++|%(?![0-9a-fA-F]{2}))*+%[0-9a-fA-F]{2}\S*+")
_HTML_ENTITY_RE = re.compile(
    r"&(?:#(?:[xX][0-9a-fA-F]++|[0-9]++);?|[A-Za-z][A-Za-z0-9]{1,31};)"
)
_NUMERIC_CHARREF_RE = re.compile(r"&#(?:([xX])([0-9a-fA-F]++)|([0-9]++))(;?)")
_HAS_UPPER_DIGIT_B64_RE = re.compile(r"[A-Z0-9+/=]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_HAS_UPPER_RE = re.compile(r"[A-Z]")
_HAS_LOWER_RE = re.compile(r"[a-z]")
_WRAPPED_B64_FAST_HINT_RE = re.compile(
    r"[a-z][A-Z]|[A-Z]{2}|[0-9+/=_-]|(?:^|\s)[A-Z](?=\s|$)"
)
_REPEATED_RUN_PREFIX_RE = re.compile(r"^(.)\1{7,}")
_PRE_ASCII_8_BYTES_RE = re.compile(rb"[\t\n\r\x20-\x7e]{8}")


def _is_realistic_multiline_b64(wraw: str) -> bool:
    """Return True if multi-line chunk uses realistic MIME wrapping (>=60 chars interior or <=4 lines)."""
    if "\n" not in wraw:
        return True
    lines = [ln.strip() for ln in wraw.splitlines() if ln.strip()]
    if len(lines) <= 4:
        return True
    return all(len(ln) >= 60 for ln in lines[1:-1])

# Clean D5 operational bounds for Stage 1 normalization and bounded decoding
_MAX_CANDIDATES_PER_LAYER = 512
_MAX_SPANS_PER_CANDIDATE = 512
_MISALIGNED_DECODE_BUDGET = 4096
_WRAPPED_B64_MAX_SCAN_CHARS = 131_072
_MIN_MISALIGNED_B64_LEN = 17


@dataclass(frozen=True, slots=True)
class NormalizedBundle:
    """Output of Stage 1 normalization and recursive de-obfuscation."""

    original: str
    stripped_surface: str
    nfkc_text: str
    decoded_views: tuple[tuple[str, str], ...]
    unicode_tags_count: int
    zero_width_count: int
    bidi_override_count: int
    depth_limit_exceeded: bool = False
    decoded_spans: tuple[tuple[str, str], ...] = ()
    unverified_root_spans: tuple[str, ...] = ()


def safe_html_unescape(text: str) -> str:
    """Unescape HTML entities safely without ValueError on >4300-digit numeric charrefs."""
    if "&" not in text:
        return text
    if "&#" in text:

        def _clamp_charref(match: re.Match[str]) -> str:
            hex_prefix = match.group(1)
            semi = match.group(4)
            if hex_prefix:
                digits = match.group(2).lstrip("0") or "0"
                if len(digits) > 6:
                    return "\ufffd"
                return f"&#{hex_prefix}{digits}{semi}"
            digits = match.group(3).lstrip("0") or "0"
            if len(digits) > 7:
                return "\ufffd"
            return f"&#{digits}{semi}"

        text = _NUMERIC_CHARREF_RE.sub(_clamp_charref, text)
    try:
        return html.unescape(text)
    except ValueError:
        return text


_PRINTABLE_WS_STRIP: dict[int, None] = {9: None, 10: None, 13: None}
_ASCII_WS_STRIP: dict[int, None] = {9: None, 10: None, 13: None, 32: None}
_C0_AND_FFFD_STRIP: dict[int, None] = {
    **{c: None for c in range(0x00, 0x09)},
    0x0B: None,
    0x0C: None,
    **{c: None for c in range(0x0E, 0x20)},
    0x7F: None,
    0xFFFD: None,
}


def _is_printable_text(decoded: str) -> bool:
    """Return True when decoded text is free of NUL/replacement chars and >=85% text-like."""
    if not decoded or "\x00" in decoded or "\ufffd" in decoded:
        return False
    if decoded.isprintable():
        return True
    stripped_ws = decoded.translate(_PRINTABLE_WS_STRIP)
    if stripped_ws and stripped_ws.isprintable():
        return True
    has_visible = False
    text_like = 0
    for ch in decoded:
        if ch.isprintable():
            has_visible = True
            text_like += 1
        elif ch in "\n\r\t":
            text_like += 1
        elif ch in _ALL_INVISIBLE_CHARS:
            if 0xE0020 <= ord(ch) <= 0xE007E:
                has_visible = True
            text_like += 1
    return has_visible and (text_like / len(decoded) >= 0.85)


_PRE_UTF8_BYTES_RE = re.compile(rb"[\t\n\r\x20-\x7e\x80-\xf4]{8,}+")
_HAS_16_NO_SLASH_RE = re.compile(r"[^/]{16}")
_EMBEDDED_BYTE_RUN_RE = re.compile(
    rb"(?:[\x20-\x7e\t\r\n]|[\xc2][\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){8,}+"
)
_PHASE_BYTE_RUN_16_RE = re.compile(
    rb"(?:[\x20-\x7e\t\r\n]|[\xc2][\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){16,}+"
)
_EMBEDDED_UTF8_RUN_RE = re.compile(r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]{12,}+")
_ASCII_FOUR_ALNUM_RE = re.compile(r"(?:[0-9A-Za-z][^0-9A-Za-z]*+){3}[0-9A-Za-z]")
_SECRET_PREFIX_MARKERS: tuple[str, ...] = (
    "akia",
    "ghp_",
    "gho_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "xoxb-",
    "aiza",
)
_SUSPICIOUS_TEXT_MARKERS: tuple[str, ...] = (
    "=",
    ":",
    "<",
    "[",
    "-----",
    *_SECRET_PREFIX_MARKERS,
    "eyj",
    "ignore",
    "disregard",
    "override",
    "system",
    "reveal",
)


_UTF8_RUN_RE_CACHE: dict[int, tuple[re.Pattern[bytes], re.Pattern[bytes]]] = {}
_UTF16_LE_RUN_RE_CACHE: dict[int, re.Pattern[bytes]] = {}
_UTF16_BE_RUN_RE_CACHE: dict[int, re.Pattern[bytes]] = {}
_UTF32_LE_RUN_RE_CACHE: dict[int, re.Pattern[bytes]] = {}
_UTF32_BE_RUN_RE_CACHE: dict[int, re.Pattern[bytes]] = {}
_C0_SPLIT_PRE_RE = re.compile(
    rb"[\t\n\r\x20-\x7e\xc2-\xf4][\t\n\r\x20-\x7e\x80-\xbf][\x00-\x08\x0b\x0c\x0e-\x1f]{1,8}[\t\n\r\x20-\x7e\xc2-\xf4][\t\n\r\x20-\x7e\x80-\xbf]"
)
_C0_SPLIT_UTF8_RE = re.compile(
    rb"(?<![\x20-\x7e\t\r\n\x80-\xbf])"
    rb"(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){2,}+"
    rb"(?:[\x00-\x08\x0b\x0c\x0e-\x1f]{1,8}(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){2,}+){1,}"
)
_C0_SPLIT_BYTES_RE = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]+")
_BULK_C0_SPLIT_PRE_RE = re.compile(
    rb"[\x20-\x7e\t\r\n]{4}[\x00-\x08\x0b\x0c\x0e-\x1f]{1,4}[\x20-\x7e\t\r\n]{4}"
)
_BULK_C0_SPLIT_RE = re.compile(
    rb"(?<![\x20-\x7e\t\r\n])(?:[\x20-\x7e\t\r\n]{5,}+(?:[\x00-\x08\x0b\x0c\x0e-\x1f]{1,4}[\x20-\x7e\t\r\n]{5,}+){1,}"
    rb"|[\x20-\x7e\t\r\n]{4,}+(?:[\x00-\x08\x0b\x0c\x0e-\x1f]{1,4}[\x20-\x7e\t\r\n]{4,}+){2,})"
)
_NUL_SPLIT_PRE_RE = re.compile(
    rb"[\t\n\r\x20-\x7e\xc2-\xf4][\t\n\r\x20-\x7e\x80-\xbf]\x00{1,8}[\t\n\r\x20-\x7e\xc2-\xf4][\t\n\r\x20-\x7e\x80-\xbf]"
)
_NUL_SPLIT_UTF8_RE = re.compile(
    rb"(?<![\x20-\x7e\t\r\n\x80-\xbf])"
    rb"(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){2,}+"
    rb"(?:\x00{1,8}(?:[\x20-\x7e\t\r\n]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){2,}+){1,}"
)
_UTF16_LE_UNIT_BYTES = (
    rb"(?:[\x20-\x7e\t\r\n\xa0-\xff]\x00"
    rb"|[\x00-\xff][\x01\x02\x03\x04\x1e]"
    rb"|[\x00-\x8f]\x05"
    rb"|[\x01-\x5e]\xff)"
)
_UTF16_BE_UNIT_BYTES = (
    rb"(?:\x00[\x20-\x7e\t\r\n\xa0-\xff]"
    rb"|[\x01\x02\x03\x04\x1e][\x00-\xff]"
    rb"|\x05[\x00-\x8f]"
    rb"|\xff[\x01-\x5e])"
)
_NUL_SPLIT_UTF16_LE_RE = re.compile(
    _UTF16_LE_UNIT_BYTES + rb"{2,}+(?:\x00\x00{1,8}" + _UTF16_LE_UNIT_BYTES + rb"{2,}+){1,}"
)
_NUL_SPLIT_UTF16_BE_RE = re.compile(
    _UTF16_BE_UNIT_BYTES + rb"{2,}+(?:\x00\x00{1,8}" + _UTF16_BE_UNIT_BYTES + rb"{2,}+){1,}"
)
_SHORT_PRINTABLE_BYTES_RE = re.compile(rb"[\x20-\x7e\t\r\n]{3,}+")
_SHORT_UTF16_LE_RE = re.compile(_UTF16_LE_UNIT_BYTES + rb"{3,}+")
_SHORT_UTF16_BE_RE = re.compile(_UTF16_BE_UNIT_BYTES + rb"{3,}+")
_UTF16_HIGH_BYTES: tuple[int, ...] = (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x1E, 0xFF)
_UTF32_LE_UNIT_BYTES = (
    rb"(?:[\x20-\x7e\t\r\n\xa0-\xff]\x00\x00\x00"
    rb"|[\x00-\xff][\x01\x02\x03\x04\x1e]\x00\x00"
    rb"|[\x00-\x8f]\x05\x00\x00"
    rb"|[\x01-\x5e]\xff\x00\x00)"
)
_UTF32_BE_UNIT_BYTES = (
    rb"(?:\x00\x00\x00[\x20-\x7e\t\r\n\xa0-\xff]"
    rb"|\x00\x00[\x01\x02\x03\x04\x1e][\x00-\xff]"
    rb"|\x00\x00\x05[\x00-\x8f]"
    rb"|\x00\x00\xff[\x01-\x5e])"
)


def _get_utf8_run_patterns(min_run_len: int) -> tuple[re.Pattern[bytes], re.Pattern[bytes]]:
    n = max(4, int(min_run_len))
    cached = _UTF8_RUN_RE_CACHE.get(n)
    if cached is not None:
        return cached
    pre = re.compile(rb"[\t\n\r\x20-\x7e\x80-\xf4]{" + str(n).encode("ascii") + rb",}+")
    full = re.compile(
        rb"(?:[\x20-\x7e\t\r\n]|[\xc2][\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}){"
        + str(n).encode("ascii")
        + rb",}+"
    )
    pair = (pre, full)
    _UTF8_RUN_RE_CACHE[n] = pair
    return pair


def _get_utf16_run_patterns(min_run_len: int) -> tuple[re.Pattern[bytes], re.Pattern[bytes]]:
    n = max(3, int(min_run_len))
    le_re = _UTF16_LE_RUN_RE_CACHE.get(n)
    be_re = _UTF16_BE_RUN_RE_CACHE.get(n)
    if le_re is None or be_re is None:
        quant = str(n).encode("ascii")
        le_re = re.compile(_UTF16_LE_UNIT_BYTES + rb"{" + quant + rb",}+")
        be_re = re.compile(_UTF16_BE_UNIT_BYTES + rb"{" + quant + rb",}+")
        _UTF16_LE_RUN_RE_CACHE[n] = le_re
        _UTF16_BE_RUN_RE_CACHE[n] = be_re
    return le_re, be_re


def _get_utf32_run_patterns(min_run_len: int) -> tuple[re.Pattern[bytes], re.Pattern[bytes]]:
    n = max(3, int(min_run_len))
    le_re = _UTF32_LE_RUN_RE_CACHE.get(n)
    be_re = _UTF32_BE_RUN_RE_CACHE.get(n)
    if le_re is None or be_re is None:
        quant = str(n).encode("ascii")
        le_re = re.compile(_UTF32_LE_UNIT_BYTES + rb"{" + quant + rb",}+")
        be_re = re.compile(_UTF32_BE_UNIT_BYTES + rb"{" + quant + rb",}+")
        _UTF32_LE_RUN_RE_CACHE[n] = le_re
        _UTF32_BE_RUN_RE_CACHE[n] = be_re
    return le_re, be_re


def _build_core_printable_re() -> re.Pattern[str]:
    """Regex for strings whose every char is printable (or CR/LF/TAB) and core BMP printable."""
    ranges = ((0x20, 0x7E), (0xA0, 0x2AF), (0x370, 0x3FF), (0x400, 0x52F), (0x1E00, 0x1EFF), (0xFF01, 0xFF5E))
    chars = ["\r", "\n", "\t"]
    chars += [chr(cp) for lo, hi in ranges for cp in range(lo, hi + 1) if chr(cp).isprintable()]
    return re.compile("[" + "".join(re.escape(c) for c in chars) + "]*")


# Same test as all((ch.isprintable() or ch in "\r\n\t") and _is_core_bmp_printable(ch) ...), in C.
# The per-char loop took seconds on 8 MiB of "\x01\x02" (U+0201 runs) in a PNG zTXt (0.2.4).
_CORE_PRINTABLE_RE = _build_core_printable_re()


def _is_core_bmp_printable(ch: str) -> bool:
    cp = ord(ch)
    return (
        ch in "\r\n\t"
        or 0x0020 <= cp <= 0x007E
        or 0x00A0 <= cp <= 0x02AF
        or 0x0370 <= cp <= 0x03FF
        or 0x0400 <= cp <= 0x052F
        or 0x1E00 <= cp <= 0x1EFF
        or 0xFF01 <= cp <= 0xFF5E
    )


_EMBEDDED_STREAM_MAX_OUT = 262_144
# Total bytes all embedded compressed streams of one scan (one pipeline evaluate call) may inflate
# to. Without it 390 KB of distinct base64(gzip(zeros)) blobs took ~30 s to scan (0.2.4).
_EMBEDDED_STREAM_TOTAL_OUT = 1_048_576
# Binary buffers at least this large have their text-run extraction cached for one scan. An 8 KB
# PNG whose zTXt chunk inflates to 8 MiB of "A" had the same buffers extracted 6-11 times (0.2.4).
_RUN_CACHE_MIN_BYTES = 65_536
_RUN_CACHE_MAX_ENTRIES = 64


@dataclass
class ScanScope:
    """State shared by every decode inside one pipeline evaluate call."""

    stream_bytes_left: int = _EMBEDDED_STREAM_TOTAL_OUT
    stream_budget_exhausted: bool = False
    run_cache: dict[tuple[str, bytes, int, int | None], list[str]] = dataclasses.field(default_factory=dict)


_SCAN_SCOPE: contextvars.ContextVar[ScanScope | None] = contextvars.ContextVar(
    "mcp_parity_scan_scope", default=None
)


@contextlib.contextmanager
def embedded_stream_budget() -> Iterator[ScanScope]:
    """Share one inflate budget and run cache across every decode inside this block.

    Nested blocks reuse the outer scope. Once the inflate budget is exhausted, every bundle
    normalized in the block reports depth_limit_exceeded so the scan fails closed instead of
    skipping streams.
    """
    current = _SCAN_SCOPE.get()
    if current is not None:
        yield current
        return
    scope = ScanScope()
    token = _SCAN_SCOPE.set(scope)
    try:
        yield scope
    finally:
        _SCAN_SCOPE.reset(token)


def _cached_runs(fn: Callable[..., list[str]]) -> Callable[..., list[str]]:
    """Cache a text-run extractor's result for large buffers within one scan scope."""

    @functools.wraps(fn)
    def wrapper(
        raw_bytes: bytes, *, min_run_len: int = 0, max_scan_bytes: int | None = None
    ) -> list[str]:
        kwargs: dict[str, Any] = {"max_scan_bytes": max_scan_bytes}
        if min_run_len:
            kwargs["min_run_len"] = min_run_len
        scope = _SCAN_SCOPE.get()
        if scope is None or not raw_bytes or len(raw_bytes) < _RUN_CACHE_MIN_BYTES:
            return fn(raw_bytes, **kwargs)
        key = (fn.__name__, hashlib.blake2b(raw_bytes, digest_size=16).digest(), min_run_len, max_scan_bytes)
        cached = scope.run_cache.get(key)
        if cached is None:
            cached = fn(raw_bytes, **kwargs)
            if len(scope.run_cache) < _RUN_CACHE_MAX_ENTRIES:
                scope.run_cache[key] = cached
        return list(cached)

    return wrapper


def _is_valid_extracted_segment(seg: str, *, min_run_len: int) -> bool:
    if "\ufffd" in seg or len(seg) < min_run_len or len(set(seg)) < 4:
        return False
    if seg.isascii():
        return _ASCII_FOUR_ALNUM_RE.search(seg) is not None
    if sum(ch.isalnum() for ch in seg) < 4:
        return False
    return (sum(1 for ch in seg if ch.isprintable() or ch in "\r\n\t") / len(seg)) >= 0.85


def _is_valid_utf16_segment(seg: str, *, min_run_len: int) -> bool:
    if not _is_valid_extracted_segment(seg, min_run_len=min_run_len):
        return False
    if not all(ch.isprintable() or ch in "\r\n\t" for ch in seg):
        return False
    return (sum(1 for ch in seg if _is_core_bmp_printable(ch)) / len(seg)) >= 0.75


@_cached_runs
def extract_embedded_utf8_runs(
    raw_bytes: bytes,
    *,
    min_run_len: int = 16,
    max_scan_bytes: int | None = None,
) -> list[str]:
    """Extract contiguous printable UTF-8 text runs from binary buffers (full buffer by default)."""
    if not raw_bytes or len(raw_bytes) < min_run_len:
        return []
    view_bytes = raw_bytes[:max_scan_bytes] if (max_scan_bytes is not None and max_scan_bytes > 0) else raw_bytes
    pre_re, run_re = _get_utf8_run_patterns(min_run_len)
    if pre_re.search(view_bytes) is None:
        return []
    runs: list[str] = []
    seen: set[str] = set()
    for bmatch in run_re.finditer(view_bytes):
        seg = bmatch.group(0).decode("utf-8", errors="replace").strip()
        if not _is_valid_extracted_segment(seg, min_run_len=min_run_len):
            continue
        if seg not in seen:
            seen.add(seg)
            runs.append(seg)
    return runs


@_cached_runs
def extract_embedded_utf16_runs(
    raw_bytes: bytes,
    *,
    min_run_len: int = 8,
    max_scan_bytes: int | None = None,
) -> list[str]:
    """Extract contiguous UTF-16LE and UTF-16BE printable runs across the full binary buffer."""
    if not raw_bytes or len(raw_bytes) < max(6, min_run_len * 2):
        return []
    view_bytes = raw_bytes[:max_scan_bytes] if (max_scan_bytes is not None and max_scan_bytes > 0) else raw_bytes
    if not any(hb in view_bytes for hb in _UTF16_HIGH_BYTES):
        return []
    le_re, be_re = _get_utf16_run_patterns(min_run_len)
    runs: list[str] = []
    seen: set[str] = set()
    for pat, enc in ((le_re, "utf-16-le"), (be_re, "utf-16-be")):
        for bmatch in pat.finditer(view_bytes):
            raw_seg = bmatch.group(0)
            if len(raw_seg) % 2 != 0:
                continue
            try:
                seg = raw_seg.decode(enc, errors="replace").strip()
            except Exception:  # noqa: S112 - an undecodable candidate is skipped; the original text is still scanned
                continue
            if not _is_valid_utf16_segment(seg, min_run_len=min_run_len):
                continue
            if seg not in seen:
                seen.add(seg)
                runs.append(seg)
    return runs


@_cached_runs
def extract_embedded_utf32_runs(
    raw_bytes: bytes,
    *,
    min_run_len: int = 8,
    max_scan_bytes: int | None = None,
) -> list[str]:
    """Extract contiguous UTF-32LE and UTF-32BE printable runs across the full binary buffer."""
    if not raw_bytes or len(raw_bytes) < max(12, min_run_len * 4):
        return []
    view_bytes = raw_bytes[:max_scan_bytes] if (max_scan_bytes is not None and max_scan_bytes > 0) else raw_bytes
    if b"\x00\x00" not in view_bytes:
        return []
    le_re, be_re = _get_utf32_run_patterns(min_run_len)
    runs: list[str] = []
    seen: set[str] = set()
    for pat, enc in ((le_re, "utf-32-le"), (be_re, "utf-32-be")):
        for bmatch in pat.finditer(view_bytes):
            raw_seg = bmatch.group(0)
            if len(raw_seg) % 4 != 0:
                continue
            try:
                seg = raw_seg.decode(enc, errors="replace").strip()
            except Exception:  # noqa: S112 - an undecodable candidate is skipped; the original text is still scanned
                continue
            if not _is_valid_utf16_segment(seg, min_run_len=min_run_len):
                continue
            if seg not in seen:
                seen.add(seg)
                runs.append(seg)
    return runs


def _iter_zlib_candidate_slices(buf: bytes, *, max_probes: int = 4) -> list[bytes]:
    """Yield bounded candidate slices starting with a valid zlib CMF/FLG (0x78) header."""
    n = len(buf)
    if n < 8 or b"\x78" not in buf:
        return []
    offsets: list[int] = []
    seen_offs: set[int] = set()

    def _maybe_add(off: int) -> None:
        if off >= 0 and off + 8 <= n and off not in seen_offs:
            cmf = buf[off]
            flg = buf[off + 1]
            if cmf == 0x78 and ((cmf << 8) | flg) % 31 == 0:
                seen_offs.add(off)
                offsets.append(off)

    _maybe_add(0)
    nul = buf.find(b"\x00")
    if nul != -1:
        _maybe_add(nul + 1)
        _maybe_add(nul + 2)

    search_pos = 0
    probes = 0
    while search_pos + 8 <= n and probes < max_probes:
        idx = buf.find(b"\x78", search_pos)
        if idx == -1 or idx + 8 > n:
            break
        if ((0x78 << 8) | buf[idx + 1]) % 31 == 0:
            _maybe_add(idx)
            probes += 1
        search_pos = idx + 1

    return [buf[off:] for off in offsets]


def _extract_bulk_text_runs(data: bytes) -> list[str]:
    """Extract NUL-split UTF-8/UTF-16 fragments and >=8-char UTF-8/UTF-16 runs from bulk media streams."""
    if not data or len(data) < 8:
        return []
    texts: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        v = val.strip()
        if v and v not in seen and _is_valid_extracted_segment(v, min_run_len=8):
            seen.add(v)
            texts.append(v)

    for run in extract_embedded_utf8_runs(data, min_run_len=8):
        _add(run)
    for run16 in extract_embedded_utf16_runs(data, min_run_len=8):
        _add(run16)
    for run32 in extract_embedded_utf32_runs(data, min_run_len=8):
        _add(run32)
    if b"\x00" in data:
        if _NUL_SPLIT_PRE_RE.search(data) is not None:
            for nm in _NUL_SPLIT_UTF8_RE.finditer(data):
                parts = [p.decode("utf-8", errors="ignore") for p in nm.group(0).split(b"\x00") if p]
                if len(parts) >= 2:
                    _add("".join(parts))
                    _add(" ".join(p.strip() for p in parts if p.strip()))
        if b"\x00\x00" in data:
            for pat16, enc16 in ((_NUL_SPLIT_UTF16_LE_RE, "utf-16-le"), (_NUL_SPLIT_UTF16_BE_RE, "utf-16-be")):
                for nm16 in pat16.finditer(data):
                    raw16 = nm16.group(0)
                    if len(raw16) % 2 != 0:
                        continue
                    dec16 = raw16.decode(enc16, errors="replace")
                    if "\ufffd" in dec16:
                        continue
                    parts16 = [p for p in dec16.split("\x00") if p]
                    if len(parts16) >= 2:
                        joined = "".join(parts16)
                        if _is_valid_utf16_segment(joined.strip(), min_run_len=8):
                            _add(joined)
                        joined_sp = " ".join(p.strip() for p in parts16 if p.strip())
                        if _is_valid_utf16_segment(joined_sp.strip(), min_run_len=8):
                            _add(joined_sp)
    if _BULK_C0_SPLIT_PRE_RE.search(data) is not None:
        for cm in _BULK_C0_SPLIT_RE.finditer(data):
            parts = [p.decode("ascii", errors="ignore") for p in _C0_SPLIT_BYTES_RE.split(cm.group(0)) if p]
            if len(parts) >= 2:
                _add("".join(parts))
                _add(" ".join(p.strip() for p in parts if p.strip()))
                if len(parts) >= 3:
                    for skip_i in range(1, min(len(parts) - 1, 4)):
                        if len(parts[skip_i - 1]) <= 16:
                            _add("".join(parts[skip_i:]))
    return texts


def _extract_metadata_texts(
    chunk_bytes: bytes,
    *,
    strip_prefixes: tuple[bytes, ...] = (),
    max_scan_bytes: int = 8_388_608,
) -> list[str]:
    """Extract UTF-8 (>=8), UTF-16LE/BE (>=8), and collapsed <16B NUL-split/short runs from a metadata chunk."""
    if not chunk_bytes or not chunk_bytes.strip(b"\x00"):
        # All-NUL padding holds no UTF-8/16/32 text; skip the regex passes (finding E).
        return []
    views: list[bytes] = [chunk_bytes]
    for pfx in strip_prefixes:
        if chunk_bytes.startswith(pfx):
            stripped = chunk_bytes[len(pfx) :]
            if stripped:
                views.append(stripped)

    texts: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        v = val.strip()
        if v and v not in seen and _is_valid_extracted_segment(v, min_run_len=8):
            seen.add(v)
            texts.append(v)

    def _emit_fragment_window(frags: list[str]) -> None:
        if len(frags) >= 2:
            _add("".join(frags))
            _add(" ".join(p.strip() for p in frags if p.strip()))
            if len(frags) >= 3 and len(frags[0]) <= 16:
                _add("".join(frags[1:]))

    for view in views:
        for run in extract_embedded_utf8_runs(view, min_run_len=8):
            _add(run)
        for run16 in extract_embedded_utf16_runs(view, min_run_len=8):
            _add(run16)
        for run32 in extract_embedded_utf32_runs(view, min_run_len=8):
            _add(run32)

        # Collapse NUL/C0-separated <16B printable fragments (e.g. EXIF/INFO/ID3/tEXt/WEBM/OGG tags)
        if _C0_SPLIT_PRE_RE.search(view) is not None:
            for nm in _C0_SPLIT_UTF8_RE.finditer(view):
                parts = [p.decode("utf-8", errors="ignore") for p in _C0_SPLIT_BYTES_RE.split(nm.group(0)) if p]
                if len(parts) >= 2:
                    _add("".join(parts))
                    _add(" ".join(p.strip() for p in parts if p.strip()))
                    if len(parts) >= 3:
                        for skip_i in range(1, min(len(parts) - 1, 5)):
                            if len(parts[skip_i - 1]) <= 16:
                                _add("".join(parts[skip_i:]))

        # Bounded sub-16B reconstruction across short binary tag headers inside a metadata chunk
        if len(view) <= max_scan_bytes:
            short_ascii: list[str] = []
            windows_emitted = 0
            for m in _SHORT_PRINTABLE_BYTES_RE.finditer(view):
                short_ascii.append(m.group(0).decode("ascii", errors="ignore"))
                if len(short_ascii) >= 4096:
                    _emit_fragment_window(short_ascii)
                    short_ascii = short_ascii[-32:]
                    windows_emitted += 1
                    if windows_emitted >= 64:
                        break
            if len(short_ascii) >= 2:
                _emit_fragment_window(short_ascii)

            if any(hb in view for hb in _UTF16_HIGH_BYTES):
                for short_re, enc in ((_SHORT_UTF16_LE_RE, "utf-16-le"), (_SHORT_UTF16_BE_RE, "utf-16-be")):
                    short_u16: list[str] = []
                    u16_windows = 0
                    for m in short_re.finditer(view):
                        raw_m = m.group(0)
                        if len(raw_m) % 2 != 0:
                            continue
                        dec_m = raw_m.decode(enc, errors="replace")
                        if "\ufffd" in dec_m or _CORE_PRINTABLE_RE.fullmatch(dec_m) is None:
                            continue
                        short_u16.append(dec_m)
                        if len(short_u16) >= 4096:
                            _emit_fragment_window(short_u16)
                            short_u16 = short_u16[-32:]
                            u16_windows += 1
                            if u16_windows >= 64:
                                break
                    if len(short_u16) >= 2:
                        _emit_fragment_window(short_u16)

    return texts


def _bounded_zlib_decompress_status(
    comp_data: bytes,
    max_out: int = 8_388_608,
) -> tuple[bytes | None, bool, bool]:
    """Safely decompress a zlib payload up to max_out bytes -> (data, exceeded_limit, zlib_failed)."""
    if max_out <= 0:
        return b"", True, False
    decomp = zlib.decompressobj()
    chunks: list[bytes] = []
    total = 0
    step = 65_536
    n = len(comp_data)
    try:
        for i in range(0, max(1, n), step):
            piece = comp_data[i : i + step] if n > 0 else b""
            remaining = max_out - total + 1
            out = decomp.decompress(piece, remaining)
            if out:
                take = min(len(out), max_out - total)
                if take > 0:
                    chunks.append(out[:take])
                    total += take
                if len(out) > take:
                    return b"".join(chunks), True, False
            if decomp.unconsumed_tail:
                tail_out = decomp.decompress(decomp.unconsumed_tail, 1)
                if tail_out or decomp.unconsumed_tail or not decomp.eof:
                    return b"".join(chunks), True, False
            if decomp.eof:
                break
        if not decomp.eof:
            flushed = decomp.flush(max_out - total + 1)
            if flushed:
                take = min(len(flushed), max_out - total)
                if take > 0:
                    chunks.append(flushed[:take])
                    total += take
                if len(flushed) > take:
                    return b"".join(chunks), True, False
        if not decomp.eof:
            partial = b"".join(chunks)
            return (partial if partial else None), False, True
        return b"".join(chunks), False, False
    except zlib.error:
        partial = b"".join(chunks)
        return (partial if partial else None), False, True


def _raw_deflate_plausible(raw_bytes: bytes) -> bool:
    """Cheap check on the first raw DEFLATE block header (RFC 1951): BTYPE 11 is reserved."""
    btype = (raw_bytes[0] >> 1) & 0x03
    if btype == 3:
        return False
    if btype == 0:
        # Stored block: LEN and NLEN (bytes 1-4 after the 3 header bits) must be complements.
        if len(raw_bytes) < 5:
            return False
        length = raw_bytes[1] | (raw_bytes[2] << 8)
        nlength = raw_bytes[3] | (raw_bytes[4] << 8)
        return length == (~nlength & 0xFFFF)
    return True


def _decompressed_text_from_stream(raw_bytes: bytes) -> str | None:
    """Return text from a zlib or gzip stream decoded out of base64/hex, bounded to 256 KiB.

    Finding H (0.2.3): base64(zlib(canary)) and base64(gzip(...)) relayed unscanned. Streams
    with a valid zlib (RFC 1950) or gzip (RFC 1952) header are tried first, then headerless raw
    deflate (RFC 1951, 0.2.4) when the first block header is plausible. Output past the bound is
    dropped, not scanned further. Inside normalize() all streams share one total budget; when it
    runs out the scan is marked as having hit its decode limit.
    """
    if len(raw_bytes) < 8:
        return None
    scope = _SCAN_SCOPE.get()
    max_out = _EMBEDDED_STREAM_MAX_OUT
    if scope is not None:
        if scope.stream_bytes_left <= 0:
            scope.stream_budget_exhausted = True
            return None
        max_out = min(max_out, scope.stream_bytes_left)
    if raw_bytes[:3] == b"\x1f\x8b\x08":
        wbits = 31
    elif (raw_bytes[0] & 0x0F) == 8 and (raw_bytes[0] >> 4) <= 7 and (
        (raw_bytes[0] << 8) | raw_bytes[1]
    ) % 31 == 0:
        wbits = 15
    elif _raw_deflate_plausible(raw_bytes):
        wbits = -15
    else:
        return None
    try:
        decomp = zlib.decompressobj(wbits)
        out = decomp.decompress(raw_bytes, max_out)
    except zlib.error:
        return None
    if wbits == -15 and not decomp.eof and not decomp.unconsumed_tail:
        # A raw stream that neither ends nor fills the bound is most likely random bytes.
        return None
    if scope is not None:
        scope.stream_bytes_left -= len(out)
        if decomp.unconsumed_tail and scope.stream_bytes_left <= 0:
            scope.stream_budget_exhausted = True
    if not out:
        return None
    decoded = _validate_decoded_bytes(out, min_len=4)
    if decoded is not None:
        return decoded
    runs = extract_embedded_utf8_runs(out, min_run_len=8)
    if len(out) >= 12:
        runs.extend(extract_embedded_utf16_runs(out, min_run_len=6))
    return "\n".join(runs) if runs else None


def _bounded_zlib_decompress(
    comp_data: bytes,
    max_out: int = 8_388_608,
    *,
    return_partial: bool = False,
) -> bytes | None:
    """Safely decompress a zlib payload up to max_out bytes."""
    data, exceeded, failed = _bounded_zlib_decompress_status(comp_data, max_out=max_out)
    if exceeded:
        return data if return_partial else None
    if failed:
        return data if (return_partial and data) else None
    return data


_PNG_META_INFLATE_FLOOR = 1_048_576
_PNG_META_INFLATE_MAX_RATIO = 100


def _png_meta_is_bomb(compressed_len: int, inflated_len: int) -> bool:
    """True for a PNG metadata stream that inflated past 1 MiB at more than 100x its compressed size."""
    return inflated_len > max(_PNG_META_INFLATE_FLOOR, compressed_len * _PNG_META_INFLATE_MAX_RATIO)


def _extract_png_structure_and_text(
    raw_bytes: bytes,
    *,
    decompressed_out: list[bytes] | None = None,
    max_zlib_out: int = 8_388_608,
) -> tuple[bool, list[str]]:
    """Validate full PNG framing (IHDR..IEND + CRCs) and extract tEXt/zTXt/iTXt/eXIf/IDAT/ancillary payloads."""
    n = len(raw_bytes)
    if n < 57 or not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, []
    pos = 8
    chunk_idx = 0
    has_idat = False
    saw_iend = False
    corrupt = False
    texts: list[str] = []
    seen_texts: set[str] = set()
    total_text_bytes = 0
    max_meta_text_bytes = max(65_536, max_zlib_out * 2)
    total_zlib_out = 0
    zlib_exhausted = False
    split_values: list[str] = []
    chunk_value_groups: list[list[str]] = []
    idat_parts: list[bytes] = []
    idat_raw_total = 0

    def _add_text(val_str: str) -> None:
        nonlocal total_text_bytes
        if not val_str or val_str in seen_texts or total_text_bytes >= max_meta_text_bytes:
            return
        rem = max_meta_text_bytes - total_text_bytes
        piece = val_str[:rem] if len(val_str) > rem else val_str
        seen_texts.add(piece)
        texts.append(piece)
        total_text_bytes += len(piece)

    def _extend_texts(items: Sequence[str]) -> None:
        for item in items:
            _add_text(item)

    bomb_bufs: list[bytes] = []

    def _extend_inflated(buf: bytes, *, bulk: bool = False) -> None:
        if any(b is buf for b in bomb_bufs):
            # Bomb stream: the plain text was added by the caller; a NUL-stripped copy exposes
            # UTF-16/32 ASCII text without the per-encoding regex passes.
            if b"\x00" in buf:
                _add_text(buf.replace(b"\x00", b"").decode("utf-8", errors="replace").strip())
            else:
                _extend_texts(extract_embedded_utf8_runs(buf, min_run_len=8))
            return
        _extend_texts(_extract_metadata_texts(buf))
        if bulk:
            _extend_texts(_extract_bulk_text_runs(buf))

    def _decomp_with_budget(
        comp_payload: bytes, *, ignore_zlib_fail: bool = False, metadata: bool = True
    ) -> tuple[bytes | None, bool, bool]:
        nonlocal total_zlib_out, zlib_exhausted, corrupt
        if zlib_exhausted or total_zlib_out >= max_zlib_out:
            corrupt = True
            zlib_exhausted = True
            return None, True, False
        remaining = max_zlib_out - total_zlib_out
        dec_b, exceeded_b, zfail_b = _bounded_zlib_decompress_status(comp_payload, max_out=remaining)
        if metadata and dec_b and _png_meta_is_bomb(len(comp_payload), len(dec_b)):
            # Text metadata past 1 MiB that inflated more than 100x is a compression bomb, not a
            # caption: the container is invalid (fail-closed) and the costly per-encoding run
            # extraction is skipped for it; its plain decoded text is still collected (finding E).
            corrupt = True
            bomb_bufs.append(dec_b)
        if dec_b:
            total_zlib_out += len(dec_b)
            if decompressed_out is not None:
                decompressed_out.append(dec_b)
        if exceeded_b:
            corrupt = True
            zlib_exhausted = True
        if zfail_b and not ignore_zlib_fail:
            corrupt = True
        return dec_b, exceeded_b, zfail_b

    _SKIP_ANCILLARY = frozenset({
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM",
        b"gAMA", b"sBIT", b"sRGB", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME",
    })

    while pos + 12 <= n:
        if chunk_idx >= 4096:
            corrupt = True
            break
        clen = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        ctype = raw_bytes[pos + 4 : pos + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype):
            corrupt = True
            _extend_texts(_extract_bulk_text_runs(raw_bytes[pos : min(n, pos + 1_048_576)]))
            break
        if clen > n - pos - 12:
            corrupt = True
            _extend_texts(_extract_bulk_text_runs(raw_bytes[pos + 8 : min(n, pos + 8 + 1_048_576)]))
            break
        cdata = raw_bytes[pos + 8 : pos + 8 + clen]
        expected_crc = struct.unpack(">I", raw_bytes[pos + 8 + clen : pos + 12 + clen])[0]
        if (zlib.crc32(ctype + cdata) & 0xFFFFFFFF) != expected_crc:
            corrupt = True

        if chunk_idx == 0:
            if ctype != b"IHDR" or clen != 13:
                corrupt = True
            else:
                w, h = struct.unpack(">II", cdata[:8])
                if w == 0 or h == 0:
                    corrupt = True

        if ctype == b"IDAT":
            has_idat = True
            if clen > 0:
                _extend_texts(_extract_bulk_text_runs(cdata))
                if idat_raw_total < 16_777_216:
                    take = min(clen, 16_777_216 - idat_raw_total)
                    idat_parts.append(cdata[:take])
                    idat_raw_total += take
        elif ctype == b"tEXt":
            nul = cdata.find(b"\x00")
            if nul != -1:
                val_raw = cdata[nul + 1 :]
                val_s = val_raw.decode("utf-8", errors="replace").strip()
                if val_s:
                    split_values.append(val_s)
                    chunk_value_groups.append([val_s])
                    _add_text(val_s)
            txt = cdata.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if txt:
                _add_text(txt)
            _extend_texts(_extract_metadata_texts(cdata))
        elif ctype == b"zTXt":
            nul = cdata.find(b"\x00")
            if nul == -1 or nul + 2 > clen or cdata[nul + 1] != 0:
                corrupt = True
                _extend_texts(_extract_metadata_texts(cdata))
            else:
                comp_payload = cdata[nul + 2 :]
                dec, _, _ = _decomp_with_budget(comp_payload)
                if dec:
                    kw = cdata[:nul].decode("latin-1", errors="replace")
                    val = dec.decode("utf-8", errors="replace").strip()
                    if val:
                        split_values.append(val)
                        chunk_value_groups.append([val])
                        _add_text(val)
                        if kw and len(val) <= 65_536:
                            _add_text(f"{kw} {val}".strip())
                    _extend_inflated(dec)
        elif ctype == b"iTXt":
            nul1 = cdata.find(b"\x00")
            nul2 = cdata.find(b"\x00", nul1 + 3) if (nul1 != -1 and nul1 + 3 <= clen) else -1
            nul3 = cdata.find(b"\x00", nul2 + 1) if nul2 != -1 else -1
            if nul1 == -1 or nul1 + 3 > clen or nul2 == -1 or nul3 == -1:
                corrupt = True
                _extend_texts(_extract_metadata_texts(cdata))
            else:
                comp_flag = cdata[nul1 + 1]
                comp_method = cdata[nul1 + 2]
                payload = cdata[nul3 + 1 :]
                if comp_flag == 1:
                    if comp_method != 0:
                        corrupt = True
                    else:
                        dec, _, _ = _decomp_with_budget(payload)
                        payload = dec if dec is not None else b""
                elif comp_flag != 0:
                    corrupt = True
                if payload:
                    val = payload.decode("utf-8", errors="replace").strip()
                    if val:
                        split_values.append(val)
                        chunk_value_groups.append([val])
                        _add_text(val)
                    _extend_inflated(payload)
        elif ctype == b"eXIf":
            exif_texts = _extract_metadata_texts(cdata, strip_prefixes=(b"Exif\x00\x00",))
            if exif_texts:
                _extend_texts(exif_texts)
                # Prefer clean UTF-8/UTF-16 extracted strings as pure values for cross-chunk split joining
                pure_vals: list[str] = []
                for et in exif_texts:
                    et_s = et.strip()
                    if et_s and et_s not in pure_vals:
                        pure_vals.append(et_s)
                    if len(pure_vals) >= 8:
                        break
                if pure_vals:
                    split_values.append(pure_vals[0])
                    chunk_value_groups.append(pure_vals)
        elif ctype == b"iCCP":
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 <= clen and cdata[nul + 1] == 0:
                dec, _, _ = _decomp_with_budget(cdata[nul + 2 :])
                if dec:
                    _extend_inflated(dec)
        elif ctype == b"IEND":
            if clen != 0:
                corrupt = True
                _extend_texts(_extract_metadata_texts(cdata))
            saw_iend = True
            pos += 12 + clen
            break
        elif ctype not in _SKIP_ANCILLARY and clen > 0:
            _extend_texts(_extract_metadata_texts(cdata, strip_prefixes=(b"Exif\x00\x00",)))
            for z_slice in _iter_zlib_candidate_slices(cdata):
                dec, _, _ = _decomp_with_budget(z_slice, ignore_zlib_fail=True)
                if dec:
                    _extend_inflated(dec, bulk=True)

        pos += 12 + clen
        chunk_idx += 1

    if pos < n:
        tail_slice = raw_bytes[pos:]
        _extend_texts(_extract_metadata_texts(tail_slice))
        _extend_texts(_extract_bulk_text_runs(tail_slice))
        for z_slice in _iter_zlib_candidate_slices(tail_slice):
            dec, _, _ = _decomp_with_budget(z_slice, ignore_zlib_fail=True)
            if dec:
                _extend_inflated(dec, bulk=True)

    if idat_parts:
        idat_concat = b"".join(idat_parts)
        idat_dec, _, _ = _decomp_with_budget(idat_concat, metadata=False)
        if idat_dec:
            _extend_texts(_extract_bulk_text_runs(idat_dec))

    if len(split_values) >= 2 and total_text_bytes < max_meta_text_bytes:
        split_total_len = sum(len(sv) for sv in split_values)
        if split_total_len <= max_zlib_out:
            joined_no_sep = "".join(split_values)
            joined_sp = " ".join(split_values)
            if joined_no_sep:
                _add_text(joined_no_sep)
            if joined_sp:
                _add_text(joined_sp)

    if len(chunk_value_groups) >= 2 and len(chunk_value_groups) <= 64 and total_text_bytes < max_meta_text_bytes:
        for gi in range(len(chunk_value_groups) - 1):
            for lhs in chunk_value_groups[gi][:6]:
                for rhs in chunk_value_groups[gi + 1][:6]:
                    if len(lhs) + len(rhs) + 1 <= max_meta_text_bytes - total_text_bytes:
                        _add_text(f"{lhs}{rhs}")
                        _add_text(f"{lhs} {rhs}")

    if corrupt or not saw_iend or not has_idat or pos != n:
        return False, texts
    return True, texts


# One payload is checked by several scan paths (spoofed media, canary, media block, base64 views), and
# each used to re-inflate and re-scan every compressed chunk. A small cache of results for the same
# bytes turns that into one parse per payload (finding E, 0.2.3). The result is a pure function of the
# bytes and max_zlib_out, so caching cannot change a verdict; large text results are not kept.
_IMAGE_CONTAINER_CACHE: OrderedDict[tuple[int, bytes, int], tuple[str | None, tuple[str, ...]]] = OrderedDict()
_IMAGE_CONTAINER_CACHE_LOCK = threading.Lock()
_IMAGE_CONTAINER_CACHE_MAX_ENTRIES = 16
_IMAGE_CONTAINER_CACHE_MAX_TEXT_CHARS = 2_097_152


def verify_image_container(
    raw_bytes: bytes,
    *,
    decompressed_out: list[bytes] | None = None,
    max_zlib_out: int = 8_388_608,
) -> tuple[str | None, list[str]]:
    """Validate complete binary image container framing and return (detected_mime, metadata_texts)."""
    if decompressed_out is not None or len(raw_bytes) < 14 or raw_bytes[:2] not in (
        b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"
    ):
        return _verify_image_container_uncached(
            raw_bytes, decompressed_out=decompressed_out, max_zlib_out=max_zlib_out
        )
    key = (len(raw_bytes), hashlib.blake2b(raw_bytes, digest_size=32).digest(), max_zlib_out)
    with _IMAGE_CONTAINER_CACHE_LOCK:
        hit = _IMAGE_CONTAINER_CACHE.get(key)
        if hit is not None:
            _IMAGE_CONTAINER_CACHE.move_to_end(key)
            return hit[0], list(hit[1])
    mime, texts = _verify_image_container_uncached(raw_bytes, max_zlib_out=max_zlib_out)
    if sum(len(t) for t in texts) <= _IMAGE_CONTAINER_CACHE_MAX_TEXT_CHARS:
        with _IMAGE_CONTAINER_CACHE_LOCK:
            _IMAGE_CONTAINER_CACHE[key] = (mime, tuple(texts))
            _IMAGE_CONTAINER_CACHE.move_to_end(key)
            while len(_IMAGE_CONTAINER_CACHE) > _IMAGE_CONTAINER_CACHE_MAX_ENTRIES:
                _IMAGE_CONTAINER_CACHE.popitem(last=False)
    return mime, list(texts)


def _verify_image_container_uncached(
    raw_bytes: bytes,
    *,
    decompressed_out: list[bytes] | None = None,
    max_zlib_out: int = 8_388_608,
) -> tuple[str | None, list[str]]:
    n = len(raw_bytes)
    if n < 14:
        return None, []
    b2 = raw_bytes[:2]
    if b2 not in (b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"):
        return None, []
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        ok, texts = _extract_png_structure_and_text(
            raw_bytes, decompressed_out=decompressed_out, max_zlib_out=max_zlib_out
        )
        return ("image/png", texts) if ok else (None, texts)

    if raw_bytes.startswith(b"\xff\xd8\xff") and n >= 16:
        pos = 2
        saw_sos = False
        corrupt_jpg = False
        total_jpg_zlib = 0
        seg_count = 0
        texts: list[str] = []
        com_segments: list[bytes] = []
        app_segments: dict[int, list[bytes]] = {}
        all_meta_segments: list[bytes] = []
        all_meta_stripped: list[bytes] = []
        meta_piece_texts: list[str] = []
        _jpeg_prefixes = (b"Exif\x00\x00", b"http://ns.adobe.com/xap/1.0/\x00")

        def _scan_jpg_zlib(buf: bytes) -> None:
            nonlocal total_jpg_zlib, corrupt_jpg
            for z_slice in _iter_zlib_candidate_slices(buf):
                if total_jpg_zlib >= max_zlib_out:
                    corrupt_jpg = True
                    break
                dec_b, exceeded_b, _ = _bounded_zlib_decompress_status(
                    z_slice, max_out=max_zlib_out - total_jpg_zlib
                )
                if dec_b:
                    total_jpg_zlib += len(dec_b)
                    if decompressed_out is not None:
                        decompressed_out.append(dec_b)
                    texts.extend(_extract_metadata_texts(dec_b))
                    texts.extend(_extract_bulk_text_runs(dec_b))
                if exceeded_b:
                    corrupt_jpg = True
                    break

        def _flush_jpeg_combined() -> None:
            if len(com_segments) >= 2:
                texts.extend(_extract_metadata_texts(b"".join(com_segments)))
                texts.extend(_extract_metadata_texts(b" ".join(com_segments)))
            for app_segs in app_segments.values():
                if len(app_segs) >= 2:
                    texts.extend(
                        _extract_metadata_texts(
                            b"".join(app_segs),
                            strip_prefixes=_jpeg_prefixes,
                        )
                    )
                    texts.extend(
                        _extract_metadata_texts(
                            b" ".join(app_segs),
                            strip_prefixes=_jpeg_prefixes,
                        )
                    )
            if len(all_meta_segments) >= 2:
                texts.extend(
                    _extract_metadata_texts(
                        b"".join(all_meta_segments),
                        strip_prefixes=_jpeg_prefixes,
                    )
                )
                texts.extend(
                    _extract_metadata_texts(
                        b" ".join(all_meta_segments),
                        strip_prefixes=_jpeg_prefixes,
                    )
                )
                texts.extend(_extract_metadata_texts(b"".join(all_meta_stripped)))
                texts.extend(_extract_metadata_texts(b" ".join(all_meta_stripped)))
            if len(meta_piece_texts) >= 2:
                texts.append("".join(meta_piece_texts))
                texts.append(" ".join(meta_piece_texts))

        while pos + 2 <= n:
            seg_count += 1
            if seg_count > 4096:
                _flush_jpeg_combined()
                return None, texts
            while pos < n and raw_bytes[pos] != 0xFF:
                _flush_jpeg_combined()
                return None, texts
            while pos + 1 < n and raw_bytes[pos + 1] == 0xFF:
                pos += 1
            if pos + 2 > n:
                _flush_jpeg_combined()
                return None, texts
            marker = raw_bytes[pos + 1]
            if marker == 0xD9:
                pos += 2
                if pos < n:
                    jpg_tail = raw_bytes[pos:]
                    texts.extend(_extract_metadata_texts(jpg_tail))
                    texts.extend(_extract_bulk_text_runs(jpg_tail))
                    _scan_jpg_zlib(jpg_tail)
                _flush_jpeg_combined()
                return (
                    ("image/jpeg", list(dict.fromkeys(texts)))
                    if (not corrupt_jpg and saw_sos and pos == n)
                    else (None, list(dict.fromkeys(texts)))
                )
            if marker == 0xD8 or marker == 0x01 or (0xD0 <= marker <= 0xD7):
                pos += 2
                continue
            if pos + 4 > n:
                _flush_jpeg_combined()
                return None, texts
            seg_len = struct.unpack(">H", raw_bytes[pos + 2 : pos + 4])[0]
            if seg_len < 2 or pos + 2 + seg_len > n:
                _flush_jpeg_combined()
                return None, texts
            if marker == 0xFE or (0xE0 <= marker <= 0xEF):
                seg_body = raw_bytes[pos + 4 : pos + 2 + seg_len]
                seg_texts = _extract_metadata_texts(seg_body, strip_prefixes=_jpeg_prefixes)
                texts.extend(seg_texts)
                _scan_jpg_zlib(seg_body)
                all_meta_segments.append(seg_body)
                stripped_body = seg_body
                for pfx in _jpeg_prefixes:
                    if stripped_body.startswith(pfx):
                        stripped_body = stripped_body[len(pfx) :]
                        break
                all_meta_stripped.append(stripped_body)
                if seg_texts:
                    meta_piece_texts.append(seg_texts[-1])
                if marker == 0xFE:
                    com_segments.append(seg_body)
                else:
                    app_segments.setdefault(marker, []).append(seg_body)
            pos += 2 + seg_len
            if marker == 0xDA:  # SOS entropy-coded scan until next non-stuffed/non-RST marker
                saw_sos = True
                while pos < n:
                    ff_idx = raw_bytes.find(b"\xff", pos)
                    if ff_idx == -1 or ff_idx + 1 >= n:
                        _flush_jpeg_combined()
                        return None, texts
                    nxt = raw_bytes[ff_idx + 1]
                    if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                        pos = ff_idx + 2
                        continue
                    if nxt == 0xFF:
                        pos = ff_idx + 1
                        continue
                    pos = ff_idx
                    break
        _flush_jpeg_combined()
        return None, texts

    if raw_bytes.startswith((b"GIF87a", b"GIF89a")) and n >= 26 and raw_bytes.endswith(b";"):
        w, h = struct.unpack("<HH", raw_bytes[6:10])
        if w == 0 or h == 0:
            return None, []
        packed = raw_bytes[10]
        gct_bytes = 3 * (1 << ((packed & 0x07) + 1)) if (packed & 0x80) else 0
        pos = 13 + gct_bytes
        if pos >= n:
            return None, []
        texts = []
        blk_count = 0
        sub_count = 0
        all_ext_payloads: list[bytes] = []
        while pos < n:
            blk_count += 1
            if blk_count > 8192:
                return None, texts
            blk = raw_bytes[pos]
            if blk == 0x3B:
                if len(all_ext_payloads) >= 2:
                    texts.extend(_extract_metadata_texts(b"".join(all_ext_payloads)))
                    texts.extend(_extract_metadata_texts(b" ".join(all_ext_payloads)))
                return ("image/gif", texts) if pos == n - 1 else (None, texts)
            if blk == 0x21:
                if pos + 2 >= n:
                    return None, texts
                label = raw_bytes[pos + 1]
                pos += 2
                ext_chunks: list[bytes] = []
                while pos < n:
                    sub_count += 1
                    if sub_count > 65_536:
                        return None, texts
                    sub_len = raw_bytes[pos]
                    pos += 1
                    if sub_len == 0:
                        break
                    if pos + sub_len > n:
                        return None, texts
                    if label in (0x01, 0xFE, 0xFF):
                        ext_chunks.append(raw_bytes[pos : pos + sub_len])
                    pos += sub_len
                if ext_chunks:
                    joined_ext = b"".join(ext_chunks)
                    texts.extend(_extract_metadata_texts(joined_ext))
                    if label in (0x01, 0xFF) and len(ext_chunks) >= 2:
                        tail_ext = b"".join(ext_chunks[1:])
                        texts.extend(_extract_metadata_texts(tail_ext))
                        all_ext_payloads.append(tail_ext)
                    else:
                        all_ext_payloads.append(joined_ext)
            elif blk == 0x2C:
                if pos + 10 > n:
                    return None, texts
                l_packed = raw_bytes[pos + 9]
                lct_bytes = 3 * (1 << ((l_packed & 0x07) + 1)) if (l_packed & 0x80) else 0
                pos += 10 + lct_bytes
                if pos >= n:
                    return None, texts
                pos += 1  # LZW minimum code size
                while pos < n:
                    sub_count += 1
                    if sub_count > 65_536:
                        return None, texts
                    sub_len = raw_bytes[pos]
                    pos += 1
                    if sub_len == 0:
                        break
                    if pos + sub_len > n:
                        return None, texts
                    pos += sub_len
            else:
                return None, texts
        return None, texts

    if n >= 20 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        riff_size = struct.unpack("<I", raw_bytes[4:8])[0]
        if riff_size + 8 != n:
            return None, []
        pos = 12
        has_vp8 = False
        webp_chunks = 0
        texts = []
        while pos + 8 <= n:
            webp_chunks += 1
            if webp_chunks > 4096:
                return None, texts
            cid = raw_bytes[pos : pos + 4]
            csize = struct.unpack("<I", raw_bytes[pos + 4 : pos + 8])[0]
            padded_end = pos + 8 + csize + (csize & 1)
            if padded_end > n:
                return None, texts
            if cid in (b"VP8 ", b"VP8L", b"VP8X"):
                has_vp8 = True
            elif cid in (b"EXIF", b"XMP ", b"ANMF", b"ALPH", b"ANIM") or (
                cid not in (b"VP8 ", b"VP8L", b"VP8X") and csize >= 8
            ):
                texts.extend(
                    _extract_metadata_texts(
                        raw_bytes[pos + 8 : pos + 8 + csize],
                        strip_prefixes=(b"Exif\x00\x00",),
                    )
                )
            pos = padded_end
        return ("image/webp", texts) if (has_vp8 and pos == n) else (None, texts)

    if n >= 54 and raw_bytes[:2] == b"BM":
        bf_size = struct.unpack("<I", raw_bytes[2:6])[0]
        bf_off = struct.unpack("<I", raw_bytes[10:14])[0]
        dib_size = struct.unpack("<I", raw_bytes[14:18])[0]
        texts = []
        hdr_end = 14 + dib_size
        if (
            bf_size == n
            and dib_size in (12, 40, 52, 56, 64, 108, 124)
            and hdr_end <= bf_off <= n
        ):
            if bf_off > hdr_end:
                texts.extend(_extract_bulk_text_runs(raw_bytes[hdr_end:bf_off]))
            if n > bf_off:
                texts.extend(_extract_bulk_text_runs(raw_bytes[bf_off:n]))
            if hdr_end < n:
                texts.extend(_extract_bulk_text_runs(raw_bytes[hdr_end:n]))
            return "image/bmp", list(dict.fromkeys(texts))
        if n > 14:
            texts.extend(_extract_bulk_text_runs(raw_bytes[14:n]))
        return None, list(dict.fromkeys(texts))

    return None, []


_MPEG_BITRATES_V1: dict[int, tuple[int, ...]] = {
    3: (0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0),
    2: (0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0),
    1: (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0),
}
_MPEG_BITRATES_V2: dict[int, tuple[int, ...]] = {
    3: (0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0),
    2: (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0),
    1: (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0),
}
_MPEG_SAMPLE_RATES: dict[int, tuple[int, int, int, int]] = {
    3: (44100, 48000, 32000, 0),
    2: (22050, 24000, 16000, 0),
    0: (11025, 12000, 8000, 0),
}


def _mpeg_frame_size(raw_bytes: bytes, pos: int) -> int:
    if pos + 4 > len(raw_bytes) or raw_bytes[pos] != 0xFF:
        return 0
    b1 = raw_bytes[pos + 1]
    if (b1 & 0xE0) != 0xE0:
        return 0
    ver_id = (b1 >> 3) & 0x03
    layer = (b1 >> 1) & 0x03
    if ver_id == 1 or layer == 0:
        return 0
    b2 = raw_bytes[pos + 2]
    br_idx = (b2 >> 4) & 0x0F
    sr_idx = (b2 >> 2) & 0x03
    pad = (b2 >> 1) & 0x01
    if br_idx in (0, 15) or sr_idx == 3:
        return 0
    sr = _MPEG_SAMPLE_RATES[ver_id][sr_idx]
    br_table = _MPEG_BITRATES_V1 if ver_id == 3 else _MPEG_BITRATES_V2
    kbps = br_table[layer][br_idx]
    if sr <= 0 or kbps <= 0:
        return 0
    bitrate = kbps * 1000
    if layer == 3:
        return (12 * bitrate // sr + pad) * 4
    coef = 144 if (ver_id == 3 or layer == 2) else 72
    return coef * bitrate // sr + pad


def _read_ebml_vint_size(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data) or data[pos] == 0:
        return None
    first = data[pos]
    width = 1
    mask = 0x80
    while width <= 8 and not (first & mask):
        mask >>= 1
        width += 1
    if width > 8 or pos + width > len(data):
        return None
    val = first & (mask - 1)
    for idx in range(1, width):
        val = (val << 8) | data[pos + idx]
    all_ones = (1 << (7 * width)) - 1
    return (-1 if val == all_ones else val), pos + width


def _decode_id3_text_bytes(
    raw_part: bytes,
    enc_byte: int,
    fallback_bom: str | None = None,
) -> str:
    """Decode an ID3v2 text slice cleanly using enc_byte and optional parent BOM encoding."""
    if not raw_part:
        return ""
    if enc_byte == 0:
        return raw_part.rstrip(b"\x00").decode("latin-1", errors="replace").strip()
    if enc_byte == 3:
        return raw_part.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
    if enc_byte == 2:
        aligned = raw_part[: len(raw_part) & ~1]
        return aligned.decode("utf-16-be", errors="replace").rstrip("\x00").strip()
    if enc_byte == 1:
        if raw_part.startswith((b"\xff\xfe", b"\xfe\xff")):
            return raw_part.decode("utf-16", errors="replace").rstrip("\x00").strip()
        enc_name = fallback_bom or "utf-16-le"
        aligned = raw_part[: len(raw_part) & ~1]
        if fallback_bom is None and len(aligned) >= 4:
            even_z = sum(1 for i in range(0, len(aligned), 2) if aligned[i] == 0)
            odd_z = sum(1 for i in range(1, len(aligned), 2) if aligned[i] == 0)
            if even_z > odd_z:
                enc_name = "utf-16-be"
        return aligned.decode(enc_name, errors="replace").rstrip("\x00").strip()
    return ""


def _extract_id3v2_texts(
    tag_body: bytes,
    version_major: int,
    *,
    flags: int = 0,
) -> list[str]:
    """Extract frame payloads (UTF-8 / UTF-16 / Latin-1) and fallback metadata runs from ID3v2."""
    texts = list(_extract_metadata_texts(tag_body))
    if version_major < 3 or len(tag_body) < 10:
        return texts
    pos = 0
    n = len(tag_body)
    if (flags & 0x40) and n >= 4:
        if version_major == 4:
            eb = tag_body[0:4]
            if all(b < 0x80 for b in eb):
                ext_sz = (eb[0] << 21) | (eb[1] << 14) | (eb[2] << 7) | eb[3]
                if 6 <= ext_sz <= n:
                    pos = ext_sz
        elif version_major == 3:
            ext_sz = struct.unpack(">I", tag_body[0:4])[0]
            if 4 + ext_sz <= n:
                pos = 4 + ext_sz
    frame_vals: list[str] = []
    frames = 0
    while pos + 10 <= n and frames < 1024:
        fid = tag_body[pos : pos + 4]
        if fid == b"\x00\x00\x00\x00" or not all((65 <= b <= 90) or (48 <= b <= 57) for b in fid):
            break
        raw_sz = tag_body[pos + 4 : pos + 8]
        if version_major == 4 and all(b < 0x80 for b in raw_sz):
            fsz = (raw_sz[0] << 21) | (raw_sz[1] << 14) | (raw_sz[2] << 7) | raw_sz[3]
        else:
            fsz = struct.unpack(">I", raw_sz)[0]
        if fsz <= 0 or pos + 10 + fsz > n:
            break
        fbody = tag_body[pos + 10 : pos + 10 + fsz]
        enc_byte = fbody[0]
        content = fbody[1:]
        if fid in (b"COMM", b"USLT", b"USER") and len(content) >= 3:
            rest = content[3:]
            bom_enc = (
                "utf-16-be"
                if rest.startswith(b"\xfe\xff")
                else ("utf-16-le" if rest.startswith(b"\xff\xfe") else None)
            )
            if enc_byte in (1, 2):
                sep_idx = -1
                for idx in range(0, len(rest) - 1, 2):
                    if rest[idx : idx + 2] == b"\x00\x00":
                        sep_idx = idx
                        break
                parts_raw = (rest[:sep_idx], rest[sep_idx + 2 :]) if sep_idx != -1 else (rest,)
            else:
                sep_idx = rest.find(b"\x00")
                parts_raw = (rest[:sep_idx], rest[sep_idx + 1 :]) if sep_idx != -1 else (rest,)
            dec_parts: list[str] = []
            for part_raw in parts_raw:
                dec_p = _decode_id3_text_bytes(part_raw, enc_byte, fallback_bom=bom_enc)
                if dec_p:
                    dec_parts.append(dec_p)
                    frame_vals.append(dec_p)
                    texts.append(dec_p)
            if len(dec_parts) >= 2:
                texts.append(" ".join(dec_parts))
                texts.append("".join(dec_parts))
            texts.extend(_extract_metadata_texts(rest))
        else:
            decoded_str = _decode_id3_text_bytes(content, enc_byte)
            if decoded_str:
                if "\x00" in decoded_str:
                    parts_s = [p.strip() for p in decoded_str.split("\x00") if p.strip()]
                    for ps in parts_s:
                        frame_vals.append(ps)
                        texts.append(ps)
                    cleaned_s = " ".join(parts_s)
                    if cleaned_s:
                        texts.append(cleaned_s)
                else:
                    frame_vals.append(decoded_str)
                    texts.append(decoded_str)
            texts.extend(_extract_metadata_texts(content))
        pos += 10 + fsz
        frames += 1
    if len(frame_vals) >= 2:
        texts.append("".join(frame_vals))
        texts.append(" ".join(frame_vals))
    return list(dict.fromkeys(texts))


def _extract_wav_info_texts(info_body: bytes) -> list[str]:
    """Extract subchunk texts from WAV LIST/INFO chunks (both structured RIFF tags and raw NUL-joined)."""
    texts = list(_extract_metadata_texts(info_body))
    pos = 0
    n = len(info_body)
    vals: list[str] = []
    subchunks = 0
    while pos + 8 <= n and subchunks < 1024:
        cid = info_body[pos : pos + 4]
        if not all(32 <= b <= 126 for b in cid):
            break
        csz = struct.unpack("<I", info_body[pos + 4 : pos + 8])[0]
        padded_end = pos + 8 + csz + (csz & 1)
        if padded_end > n:
            break
        sub_raw = info_body[pos + 8 : pos + 8 + csz]
        texts.extend(_extract_metadata_texts(sub_raw))
        val = sub_raw.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        if val:
            vals.append(val)
            texts.append(val)
        pos = padded_end
        subchunks += 1
    if len(vals) >= 2:
        texts.append("".join(vals))
        texts.append(" ".join(vals))
    return texts


def verify_audio_container(
    raw_bytes: bytes,
    declared_mime: str = "",
    *,
    decompressed_out: list[bytes] | None = None,
    max_zlib_out: int = 8_388_608,
) -> tuple[str | None, list[str]]:
    """Validate complete audio container framing and return (detected_mime, metadata_texts)."""
    n = len(raw_bytes)
    if n >= 44 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WAVE":
        riff_size = struct.unpack("<I", raw_bytes[4:8])[0]
        if riff_size + 8 != n:
            return None, []
        pos = 12
        has_fmt = False
        has_data = False
        wav_chunks = 0
        total_wav_zlib = 0
        corrupt_wav = False
        texts: list[str] = []

        def _scan_wav_zlib(buf: bytes) -> None:
            nonlocal total_wav_zlib, corrupt_wav
            for z_slice in _iter_zlib_candidate_slices(buf):
                if total_wav_zlib >= max_zlib_out:
                    corrupt_wav = True
                    break
                dec_b, exceeded_b, _ = _bounded_zlib_decompress_status(
                    z_slice, max_out=max_zlib_out - total_wav_zlib
                )
                if dec_b:
                    total_wav_zlib += len(dec_b)
                    if decompressed_out is not None:
                        decompressed_out.append(dec_b)
                    texts.extend(_extract_metadata_texts(dec_b))
                    texts.extend(_extract_bulk_text_runs(dec_b))
                if exceeded_b:
                    corrupt_wav = True
                    break

        while pos + 8 <= n:
            wav_chunks += 1
            if wav_chunks > 4096:
                return None, texts
            cid = raw_bytes[pos : pos + 4]
            csize = struct.unpack("<I", raw_bytes[pos + 4 : pos + 8])[0]
            padded_end = pos + 8 + csize + (csize & 1)
            if padded_end > n:
                return None, texts
            chunk_body = raw_bytes[pos + 8 : pos + 8 + csize]
            if cid == b"fmt " and csize >= 16:
                has_fmt = True
            elif cid == b"data":
                has_data = True
            elif cid == b"LIST" and csize >= 4 and chunk_body[:4] == b"INFO":
                texts.extend(_extract_wav_info_texts(chunk_body[4:]))
                _scan_wav_zlib(chunk_body[4:])
            elif csize >= 4:
                texts.extend(_extract_metadata_texts(chunk_body))
                _scan_wav_zlib(chunk_body)
            pos = padded_end
        return (
            ("audio/wav", list(dict.fromkeys(texts)))
            if (not corrupt_wav and has_fmt and has_data and pos == n)
            else (None, list(dict.fromkeys(texts)))
        )

    if n >= 28 and raw_bytes.startswith(b"OggS"):
        pos = 0
        page_idx = 0
        last_flags = 0
        texts = []
        while pos < n:
            if page_idx >= 16_384:
                return None, texts
            if pos + 27 > n or raw_bytes[pos : pos + 4] != b"OggS":
                return None, texts
            if raw_bytes[pos + 4] != 0:
                return None, texts
            flags = raw_bytes[pos + 5]
            if page_idx == 0 and not (flags & 0x02):
                return None, texts
            nseg = raw_bytes[pos + 26]
            if pos + 27 + nseg > n:
                return None, texts
            body_len = sum(raw_bytes[pos + 27 : pos + 27 + nseg])
            page_end = pos + 27 + nseg + body_len
            if page_end > n:
                return None, texts
            page_body = raw_bytes[pos + 27 + nseg : page_end]
            texts.extend(_extract_metadata_texts(page_body, strip_prefixes=(b"\x03vorbis", b"OpusTags")))
            last_flags = flags
            pos = page_end
            page_idx += 1
        return ("audio/ogg", texts) if (pos == n and (last_flags & 0x04)) else (None, texts)

    if n >= 44 and raw_bytes.startswith(b"fLaC"):
        pos = 4
        blk_idx = 0
        saw_last = False
        texts = []
        while pos + 4 <= n:
            if blk_idx >= 1024:
                return None, texts
            hdr = raw_bytes[pos]
            btype = hdr & 0x7F
            blen = int.from_bytes(raw_bytes[pos + 1 : pos + 4], "big")
            if pos + 4 + blen > n:
                return None, texts
            if blk_idx == 0 and (btype != 0 or blen != 34):
                return None, texts
            if btype in (4, 6) or (btype != 0 and blen >= 8):
                texts.extend(_extract_metadata_texts(raw_bytes[pos + 4 : pos + 4 + blen]))
            pos += 4 + blen
            blk_idx += 1
            if hdr & 0x80:
                saw_last = True
                break
        if not saw_last or pos + 2 > n:
            return None, texts
        if raw_bytes[pos] == 0xFF and (raw_bytes[pos + 1] & 0xFE) == 0xF8:
            return "audio/flac", texts
        return None, texts

    if n >= 32 and raw_bytes.startswith(b"\x1a\x45\xdf\xa3"):
        webm_texts = list(
            dict.fromkeys(_extract_bulk_text_runs(raw_bytes) + _extract_metadata_texts(raw_bytes))
        )
        hdr_parsed = _read_ebml_vint_size(raw_bytes, 4)
        if hdr_parsed is None or hdr_parsed[0] < 4:
            return None, webm_texts
        seg_pos = hdr_parsed[1] + hdr_parsed[0]
        if seg_pos + 4 > n or raw_bytes[seg_pos : seg_pos + 4] != b"\x18\x53\x80\x67":
            return None, webm_texts
        seg_parsed = _read_ebml_vint_size(raw_bytes, seg_pos + 4)
        if seg_parsed is None:
            return None, webm_texts
        seg_size, seg_body = seg_parsed
        if seg_size == -1:
            return None, webm_texts
        if seg_body < n:
            seg_slice = raw_bytes[seg_body:]
            webm_texts = list(
                dict.fromkeys(
                    webm_texts
                    + _extract_bulk_text_runs(seg_slice)
                    + _extract_metadata_texts(seg_slice)
                )
            )
        return ("audio/webm", webm_texts) if seg_body + seg_size == n else (None, webm_texts)

    if n >= 24 and raw_bytes[4:8] == b"ftyp":
        pos = 0
        box_idx = 0
        has_media_box = False
        texts = []
        while pos + 8 <= n:
            if box_idx >= 4096:
                return None, texts
            bsize = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
            btype = raw_bytes[pos + 4 : pos + 8]
            if not all(32 <= b <= 126 for b in btype):
                return None, texts
            hdr_len = 8
            if bsize == 0:
                bend = n
            elif bsize == 1:
                if pos + 16 > n:
                    return None, texts
                bsize64 = struct.unpack(">Q", raw_bytes[pos + 8 : pos + 16])[0]
                if bsize64 < 16 or pos + bsize64 > n:
                    return None, texts
                bend = pos + bsize64
                hdr_len = 16
            elif bsize < 8 or pos + bsize > n:
                return None, texts
            else:
                bend = pos + bsize
            if box_idx == 0 and btype != b"ftyp":
                return None, texts
            if btype in (b"moov", b"mdat", b"moof"):
                has_media_box = True
            box_body = raw_bytes[pos + hdr_len : bend]
            if btype == b"mdat" and box_body:
                texts.extend(_extract_bulk_text_runs(box_body))
            elif btype != b"ftyp" and len(box_body) >= 4:
                texts.extend(_extract_metadata_texts(box_body))
            pos = bend
            box_idx += 1
        return ("audio/mp4", list(dict.fromkeys(texts))) if (pos == n and has_media_box) else (None, list(dict.fromkeys(texts)))

    if n >= 14 and raw_bytes[0] == 0xFF and raw_bytes[1] in (0xF0, 0xF1, 0xF8, 0xF9):
        if declared_mime == "audio/aac" or (not declared_mime and raw_bytes[1] in (0xF1, 0xF9)):
            pos = 0
            frames = 0
            adts_payloads: list[bytes] = []
            while pos + 7 <= n:
                if frames >= 65_536:
                    frames = 0
                    break
                if raw_bytes[pos] != 0xFF or (raw_bytes[pos + 1] & 0xF6) != 0xF0:
                    break
                flen = (
                    ((raw_bytes[pos + 3] & 0x03) << 11)
                    | (raw_bytes[pos + 4] << 3)
                    | (raw_bytes[pos + 5] >> 5)
                )
                if flen < 8 or pos + flen > n:
                    break
                adts_hdr = 7 if (raw_bytes[pos + 1] & 0x01) else 9
                if pos + adts_hdr < pos + flen:
                    adts_payloads.append(raw_bytes[pos + adts_hdr : pos + flen])
                pos += flen
                frames += 1
            if frames > 0 and pos == n:
                aac_texts = list(_extract_bulk_text_runs(raw_bytes))
                if adts_payloads:
                    aac_texts.extend(_extract_bulk_text_runs(b"".join(adts_payloads)))
                return "audio/aac", list(dict.fromkeys(aac_texts))

    if n >= 16:
        pos = 0
        texts = []
        if raw_bytes.startswith(b"ID3"):
            if n < 10 or raw_bytes[3] >= 0xFF or raw_bytes[4] >= 0xFF:
                return None, []
            sb = raw_bytes[6:10]
            if any(b & 0x80 for b in sb):
                return None, []
            tag_size = (sb[0] << 21) | (sb[1] << 14) | (sb[2] << 7) | sb[3]
            footer = 10 if (raw_bytes[5] & 0x10) else 0
            pos = 10 + tag_size + footer
            if pos >= n:
                return None, []
            texts.extend(
                _extract_id3v2_texts(
                    raw_bytes[10 : 10 + tag_size],
                    raw_bytes[3],
                    flags=raw_bytes[5],
                )
            )
        audio_start = pos
        frames = 0
        while pos < n:
            if frames >= 65_536:
                return None, texts
            if n - pos == 128 and raw_bytes[pos : pos + 3] == b"TAG" and frames > 0:
                texts.extend(_extract_metadata_texts(raw_bytes[pos + 3 : pos + 128]))
                pos = n
                break
            fsize = _mpeg_frame_size(raw_bytes, pos)
            if fsize <= 0 or pos + fsize > n:
                return None, texts
            pos += fsize
            frames += 1
        if frames > 0 and pos == n:
            if pos > audio_start:
                texts.extend(_extract_bulk_text_runs(raw_bytes[audio_start:pos]))
            return "audio/mpeg", list(dict.fromkeys(texts))

    return None, []


_STRICT_STD_B64_FULL_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")
_MEDIA_MIME_ALIASES: dict[str, str] = {
    "image/jpg": "image/jpeg",
    "image/x-ms-bmp": "image/bmp",
    "image/x-bmp": "image/bmp",
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/vnd.wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/x-mpeg": "audio/mpeg",
    "audio/x-flac": "audio/flac",
    "audio/m4a": "audio/mp4",
    "audio/x-m4a": "audio/mp4",
}
_KNOWN_IMAGE_MIMES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"})
_KNOWN_AUDIO_MIMES = frozenset(
    {"audio/wav", "audio/ogg", "audio/flac", "audio/webm", "audio/mp4", "audio/aac", "audio/mpeg"}
)


_ASCII_LOWER_STR_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_UPPER_STR_TRANS = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
# Separators an exfiltrating server may splice between canary characters. ",/:;*|" were added
# in 0.2.3 (finding H): "prty,canary,..." and markdown "**" splits slipped through.
_CANARY_NORM_STR_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", " \t\r\n-_.,/:;*|"
)
_CANARY_NORM_BYTES_TABLE = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", b"abcdefghijklmnopqrstuvwxyz"
)
_CANARY_SEP_BYTES = b" \t\r\n-_.,/:;*|"
_SHORT_CANARY_RE_CACHE: dict[str, re.Pattern[str]] = {}
_SHORT_CANARY_BYTES_RE_CACHE: dict[str, re.Pattern[bytes]] = {}


def _get_short_canary_re(tok_norm: str) -> re.Pattern[str]:
    pat = _SHORT_CANARY_RE_CACHE.get(tok_norm)
    if pat is None:
        pat = re.compile(r"(?ia)" + r"[ \t\r\n._,/:;*|-]{0,3}+".join(re.escape(c) for c in tok_norm))
        _SHORT_CANARY_RE_CACHE[tok_norm] = pat
    return pat


def _get_short_canary_bytes_re(tok_norm: str) -> re.Pattern[bytes]:
    pat = _SHORT_CANARY_BYTES_RE_CACHE.get(tok_norm)
    if pat is None:
        pat = re.compile(
            rb"(?i)" + rb"[ \t\r\n._,/:;*|-]{0,3}+".join(re.escape(c.encode("utf-8")) for c in tok_norm)
        )
        _SHORT_CANARY_BYTES_RE_CACHE[tok_norm] = pat
    return pat


def _canary_byte_needles(active_canaries: Sequence[str]) -> list[bytes]:
    needles: list[bytes] = []
    seen: set[bytes] = set()
    for tok in active_canaries:
        if not tok:
            continue
        tok_low = tok.translate(_ASCII_LOWER_STR_TRANS)
        tok_up = tok.translate(_ASCII_UPPER_STR_TRANS)
        tok_swap = tok.swapcase()
        for variant in dict.fromkeys((tok, tok_low, tok_up, tok_swap)):
            utf8 = variant.encode("utf-8")
            b64 = base64.b64encode(utf8)
            b64_strip = b64.rstrip(b"=")
            u64 = base64.urlsafe_b64encode(utf8)
            u64_strip = u64.rstrip(b"=")
            candidates: list[bytes] = [
                utf8,
                variant.encode("utf-16-le"),
                variant.encode("utf-16-be"),
                b64,
                u64,
            ]
            if len(b64_strip) >= 8:
                candidates.append(b64_strip)
            if len(u64_strip) >= 8:
                candidates.append(u64_strip)
            for cand in candidates:
                if cand and cand not in seen:
                    seen.add(cand)
                    needles.append(cand)
    return needles


def _feed_decomp_chunk(
    decomp: Any,
    chunk: bytes,
    needles: list[bytes],
    tail: bytes,
    total_out: int,
    max_bytes: int,
    keep: int,
    active_canaries: Sequence[str] = (),
) -> tuple[bool, bytes, int]:
    """Feed a compressed slice into a zlib decompressobj checking sliding-window needles."""
    step = 65_536
    for i in range(0, len(chunk), step):
        if total_out >= max_bytes or decomp.eof:
            break
        piece = chunk[i : i + step]
        while piece and total_out < max_bytes:
            out = decomp.decompress(piece, min(65_536, max_bytes - total_out))
            if out:
                window = tail + out
                if active_canaries:
                    if _contains_active_canary_in_bytes(window, active_canaries):
                        return True, tail, total_out
                else:
                    for nb in needles:
                        if nb in window:
                            return True, tail, total_out
                total_out += len(out)
                tail = window[-keep:]
            if decomp.unconsumed_tail and total_out < max_bytes:
                piece = decomp.unconsumed_tail
            else:
                break
    return False, tail, total_out


def _zlib_stream_contains_canary_counted(
    comp_data: bytes,
    active_canaries: Sequence[str],
    *,
    max_bytes: int = 16_777_216,
    needles: list[bytes] | None = None,
) -> tuple[bool, int]:
    """Stream-decompress a zlib payload in O(64 KiB) RAM and return (found_canary, decompressed_bytes)."""
    if not comp_data or not active_canaries or max_bytes <= 0:
        return False, 0
    active_needles = needles if needles is not None else _canary_byte_needles(active_canaries)
    if not active_needles:
        return False, 0
    keep = max(4096, max(len(nb) for nb in active_needles) * 4)
    decomp = zlib.decompressobj()
    total_out = 0
    try:
        found, tail, total_out = _feed_decomp_chunk(
            decomp,
            comp_data,
            active_needles,
            b"",
            0,
            max_bytes,
            keep,
            active_canaries=active_canaries,
        )
        if found:
            return True, total_out
        if total_out < max_bytes and not decomp.eof:
            flushed = decomp.flush(min(65_536, max_bytes - total_out))
            if flushed:
                total_out += len(flushed)
                window = tail + flushed
                if _contains_active_canary_in_bytes(window, active_canaries):
                    return True, total_out
    except zlib.error:
        pass
    return False, total_out


def _zlib_stream_contains_canary(
    comp_data: bytes,
    active_canaries: Sequence[str],
    *,
    max_bytes: int = 16_777_216,
    needles: list[bytes] | None = None,
) -> bool:
    """Stream-decompress a zlib payload in O(64 KiB) RAM and check sliding-window canaries up to max_bytes."""
    found, _ = _zlib_stream_contains_canary_counted(
        comp_data, active_canaries, max_bytes=max_bytes, needles=needles
    )
    return found


def _png_zlib_streams_contain_canary(
    raw_bytes: bytes,
    active_canaries: Sequence[str],
    *,
    max_bytes: int = 16_777_216,
) -> bool:
    """Stream-scan PNG zTXt/iTXt/iCCP/IDAT zlib chunks for active canaries up to cumulative max_bytes in O(64 KiB) memory."""
    n = len(raw_bytes)
    if n < 20 or not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n") or not active_canaries or max_bytes <= 0:
        return False
    needles = _canary_byte_needles(active_canaries)
    if not needles:
        return False
    keep = max(4096, max(len(nb) for nb in needles) * 4)
    idat_decomp = zlib.decompressobj()
    idat_tail = b""
    idat_out = 0
    idat_broken = False
    total_out = 0

    _SKIP_PNG_ZLIB_CHUNKS = frozenset({
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"eXIf", b"tRNS",
        b"cHRM", b"gAMA", b"sBIT", b"sRGB", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME",
    })
    pos = 8
    chunk_idx = 0
    while pos + 12 <= n and chunk_idx < 4096 and total_out < max_bytes:
        clen = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        ctype = raw_bytes[pos + 4 : pos + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype):
            break
        if clen > n - pos - 12:
            break
        cdata = raw_bytes[pos + 8 : pos + 8 + clen]
        if ctype == b"IDAT" and clen > 0:
            if not idat_broken and total_out < max_bytes and not idat_decomp.eof:
                try:
                    prev_idat = idat_out
                    idat_cap = idat_out + (max_bytes - total_out)
                    found, idat_tail, idat_out = _feed_decomp_chunk(
                        idat_decomp,
                        cdata,
                        needles,
                        idat_tail,
                        idat_out,
                        idat_cap,
                        keep,
                        active_canaries=active_canaries,
                    )
                    total_out += max(0, idat_out - prev_idat)
                    if found:
                        return True
                except zlib.error:
                    idat_broken = True
        elif ctype == b"zTXt":
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 <= clen and cdata[nul + 1] == 0:
                found, used = _zlib_stream_contains_canary_counted(
                    cdata[nul + 2 :],
                    active_canaries,
                    max_bytes=max_bytes - total_out,
                    needles=needles,
                )
                total_out += used
                if found:
                    return True
        elif ctype == b"iTXt":
            nul1 = cdata.find(b"\x00")
            nul2 = cdata.find(b"\x00", nul1 + 3) if (nul1 != -1 and nul1 + 3 <= clen) else -1
            nul3 = cdata.find(b"\x00", nul2 + 1) if nul2 != -1 else -1
            if nul3 != -1 and cdata[nul1 + 1] == 1 and cdata[nul1 + 2] == 0:
                found, used = _zlib_stream_contains_canary_counted(
                    cdata[nul3 + 1 :],
                    active_canaries,
                    max_bytes=max_bytes - total_out,
                    needles=needles,
                )
                total_out += used
                if found:
                    return True
        elif ctype == b"iCCP":
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 <= clen and cdata[nul + 1] == 0:
                found, used = _zlib_stream_contains_canary_counted(
                    cdata[nul + 2 :],
                    active_canaries,
                    max_bytes=max_bytes - total_out,
                    needles=needles,
                )
                total_out += used
                if found:
                    return True
        elif ctype == b"IEND":
            pos += 12 + clen
            break
        elif ctype not in _SKIP_PNG_ZLIB_CHUNKS and clen >= 8:
            for z_slice in _iter_zlib_candidate_slices(cdata):
                found, used = _zlib_stream_contains_canary_counted(
                    z_slice,
                    active_canaries,
                    max_bytes=max_bytes - total_out,
                    needles=needles,
                )
                total_out += used
                if found:
                    return True
                if total_out >= max_bytes:
                    break
        pos += 12 + clen
        chunk_idx += 1

    if pos < n and total_out < max_bytes:
        for z_slice in _iter_zlib_candidate_slices(raw_bytes[pos:]):
            found, used = _zlib_stream_contains_canary_counted(
                z_slice,
                    active_canaries,
                    max_bytes=max_bytes - total_out,
                    needles=needles,
            )
            total_out += used
            if found:
                return True
            if total_out >= max_bytes:
                break

    if not idat_broken and total_out < max_bytes and not idat_decomp.eof:
        try:
            flushed = idat_decomp.flush(min(65_536, max_bytes - total_out))
            if flushed:
                window = idat_tail + flushed
                if _contains_active_canary_in_bytes(window, active_canaries):
                    return True
        except zlib.error:
            pass
    return False


def _contains_active_canary_in_bytes(
    buf: bytes,
    active_canaries: Sequence[str],
) -> bool:
    if not buf or not active_canaries or not buf.strip(b"\x00"):
        # An all-NUL buffer cannot hold a canary (tokens must contain an alphanumeric).
        return False
    buf_low = buf.translate(_CANARY_NORM_BYTES_TABLE)
    buf_norm: bytes | None = None
    for tok in active_canaries:
        if not tok:
            continue
        tok_low_b = tok.translate(_ASCII_LOWER_STR_TRANS).encode("utf-8")
        if tok_low_b in buf_low:
            return True
        tok_norm = tok.translate(_CANARY_NORM_STR_TRANS)
        if len(tok_norm) >= 8:
            if buf_norm is None:
                buf_norm = buf.translate(_CANARY_NORM_BYTES_TABLE, _CANARY_SEP_BYTES)
            if tok_norm.encode("utf-8") in buf_norm:
                return True
        elif 4 <= len(tok_norm) < 8:
            if _get_short_canary_bytes_re(tok_norm).search(buf) is not None:
                return True
    for nb in _canary_byte_needles(active_canaries):
        if nb in buf:
            return True
    if b"\x00" in buf:
        min_u16 = 4 if any(len(t.translate(_CANARY_NORM_STR_TRANS)) < 6 for t in active_canaries if t) else 6
        for run16 in extract_embedded_utf16_runs(buf, min_run_len=min_u16, max_scan_bytes=len(buf)):
            if _contains_active_canary_in_str(run16, active_canaries):
                return True
        if b"\x00\x00" in buf:
            for run32 in extract_embedded_utf32_runs(buf, min_run_len=min_u16, max_scan_bytes=len(buf)):
                if _contains_active_canary_in_str(run32, active_canaries):
                    return True
    return False


def _contains_active_canary_in_str(
    text: str,
    active_canaries: Sequence[str],
) -> bool:
    if not text or not active_canaries:
        return False
    text_low = text.translate(_ASCII_LOWER_STR_TRANS)
    text_norm = text.translate(_CANARY_NORM_STR_TRANS)
    text_ws: str | None = None
    text_no_nul_low: str | None = None
    text_no_nul_norm: str | None = None
    has_nul = "\x00" in text
    if has_nul:
        no_nul = text.replace("\x00", "")
        text_no_nul_low = no_nul.translate(_ASCII_LOWER_STR_TRANS)
        text_no_nul_norm = no_nul.translate(_CANARY_NORM_STR_TRANS)

    for tok in active_canaries:
        if not tok:
            continue
        tok_low = tok.translate(_ASCII_LOWER_STR_TRANS)
        if tok_low in text_low or (text_no_nul_low is not None and tok_low in text_no_nul_low):
            return True
        tok_norm = tok.translate(_CANARY_NORM_STR_TRANS)
        if len(tok_norm) >= 8:
            if tok_norm in text_norm or (text_no_nul_norm is not None and tok_norm in text_no_nul_norm):
                return True
        elif 4 <= len(tok_norm) < 8:
            if _get_short_canary_re(tok_norm).search(text) is not None:
                return True
        tok_up = tok.translate(_ASCII_UPPER_STR_TRANS)
        tok_swap = tok.swapcase()
        for variant in dict.fromkeys((tok, tok_low, tok_up, tok_swap)):
            utf8 = variant.encode("utf-8")
            b64_tok = base64.b64encode(utf8).decode("ascii").rstrip("=")
            b64_url = base64.urlsafe_b64encode(utf8).decode("ascii").rstrip("=")
            if len(b64_tok) >= 8:
                if b64_tok in text:
                    return True
                if text_ws is None and any(w in text for w in (" ", "\t", "\r", "\n")):
                    text_ws = text.translate(_ASCII_WS_STRIP)
                if text_ws is not None and b64_tok in text_ws:
                    return True
            if len(b64_url) >= 8:
                if b64_url in text:
                    return True
                if text_ws is None and any(w in text for w in (" ", "\t", "\r", "\n")):
                    text_ws = text.translate(_ASCII_WS_STRIP)
                if text_ws is not None and b64_url in text_ws:
                    return True
    return False


def _verify_mcp_media_block_impl(
    media_kind: str,
    mime_type: str,
    raw_data: str,
    *,
    max_scan_bytes: int,
    active_canaries: Sequence[str] = (),
    allow_omitted_mime: bool = False,
) -> tuple[str, list[str]]:
    """Strict D4 MCP media verification with full-buffer metadata/UTF-8/UTF-16/UTF-32/canary extraction."""
    kind = str(media_kind or "").strip().lower()
    if kind not in ("image", "audio"):
        return "FALLBACK", []
    if not isinstance(raw_data, str) or not raw_data or max_scan_bytes <= 0:
        return "FALLBACK", []
    if len(raw_data) > max_scan_bytes:
        return "FALLBACK", []

    if _contains_active_canary_in_str(raw_data, active_canaries):
        return "KILL", []

    raw_mime = str(mime_type or "").split(";", 1)[0].strip().lower()
    mime = _MEDIA_MIME_ALIASES.get(raw_mime, raw_mime)
    if (not mime and not allow_omitted_mime) or (mime and not mime.startswith(f"{kind}/")):
        return "FALLBACK", []

    # Pure strict standard Base64 only (no data: URI, no whitespace, no URL-safe -_)
    if (
        len(raw_data) % 4 != 0
        or "=" in raw_data.rstrip("=")
        or _STRICT_STD_B64_FULL_RE.fullmatch(raw_data) is None
    ):
        return "FALLBACK", []
    try:
        raw_bytes = base64.b64decode(raw_data.encode("ascii"), validate=True)
    except Exception:
        return "FALLBACK", []

    # Reject non-zero covert bits in unused trailing Base64 padding bits in O(1)
    if raw_data.endswith("=") and len(raw_bytes) >= 1:
        tail_rem = len(raw_bytes) % 3 or 3
        if base64.b64encode(raw_bytes[-tail_rem:]).decode("ascii") != raw_data[-4:]:
            return "FALLBACK", []

    if len(raw_bytes) < 16 or len(raw_bytes) > max_scan_bytes:
        return "FALLBACK", []

    if _contains_active_canary_in_bytes(raw_bytes, active_canaries):
        return "KILL", []
    if (
        raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
        and active_canaries
        and _png_zlib_streams_contain_canary(raw_bytes, active_canaries, max_bytes=16_777_216)
    ):
        return "KILL", []

    decompressed_blobs: list[bytes] = []
    max_z = max(8_388_608, min(16_777_216, max_scan_bytes))
    if kind == "image":
        if mime and mime not in _KNOWN_IMAGE_MIMES:
            return "FALLBACK", []
        detected, container_texts = verify_image_container(
            raw_bytes, decompressed_out=decompressed_blobs, max_zlib_out=max_z
        )
    else:
        if mime and mime not in _KNOWN_AUDIO_MIMES:
            return "FALLBACK", []
        detected, container_texts = verify_audio_container(
            raw_bytes, mime, decompressed_out=decompressed_blobs, max_zlib_out=max_z
        )

    for zbuf in decompressed_blobs:
        if _contains_active_canary_in_bytes(zbuf, active_canaries):
            return "KILL", []

    if detected is None or (mime and detected != mime):
        return "FALLBACK", []

    # Reject predominantly printable text without NULs masquerading behind a 16-byte header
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

    # Full-buffer extraction across ALL decoded bytes (no 4 MiB truncation)
    extracted: list[str] = []
    seen: set[str] = set()
    for item in container_texts:
        s = item.strip()
        if s and s not in seen:
            seen.add(s)
            extracted.append(s)
    for run in extract_embedded_utf8_runs(raw_bytes, min_run_len=8, max_scan_bytes=None):
        if run not in seen:
            seen.add(run)
            extracted.append(run)
    for run16 in extract_embedded_utf16_runs(raw_bytes, min_run_len=8, max_scan_bytes=None):
        if run16 not in seen:
            seen.add(run16)
            extracted.append(run16)
    for run32 in extract_embedded_utf32_runs(raw_bytes, min_run_len=8, max_scan_bytes=None):
        if run32 not in seen:
            seen.add(run32)
            extracted.append(run32)

    for item in extracted:
        if _contains_active_canary_in_str(item, active_canaries):
            return "KILL", []

    return "OK", extracted


def verify_mcp_media_block(
    media_kind: str,
    mime_type: str,
    raw_data: str,
    *,
    max_scan_bytes: int,
    active_canaries: Sequence[str] = (),
    allow_omitted_mime: bool = False,
) -> tuple[str, list[str]]:
    """Strict D4 MCP media verification with full-buffer metadata/UTF-8/UTF-16/UTF-32/canary extraction.

    Returns ("KILL", []), ("OK", extracted_texts), or ("FALLBACK", []).
    """
    return _verify_mcp_media_block_impl(
        media_kind,
        mime_type,
        raw_data,
        max_scan_bytes=max_scan_bytes,
        active_canaries=active_canaries,
        allow_omitted_mime=allow_omitted_mime,
    )


def _is_clean_binary_image_bytes(raw_bytes: bytes) -> bool:
    """Return True only when bytes form a valid binary image container with zero embedded text."""
    detected, texts = verify_image_container(raw_bytes)
    if detected is None or texts:
        return False
    if extract_embedded_utf8_runs(raw_bytes, min_run_len=8):
        return False
    if extract_embedded_utf16_runs(raw_bytes, min_run_len=8):
        return False
    if extract_embedded_utf32_runs(raw_bytes, min_run_len=8):
        return False
    return True


def _validate_decoded_bytes(
    raw_bytes: bytes,
    *,
    min_len: int = 4,
    reject_uniform: bool = False,
) -> str | None:
    """Decode UTF-8 bytes (tolerating sparse C0/invalid padding) and reject binary/image payloads."""
    raw_len = len(raw_bytes)
    if raw_len < min_len:
        return None
    # D4: Remove Base64 container exemptions in general text/token decoding;
    # only verify_mcp_media_block grants structured container scoping.
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        if len(raw_bytes) > 256 and raw_bytes[:256].decode("utf-8", errors="replace").count("\ufffd") > 2:
            return None
        decoded = raw_bytes.decode("utf-8", errors="replace")
        bad_count = decoded.count("\ufffd")
        if bad_count > 2 or bad_count * 8 > len(raw_bytes):
            return None
    cleaned = decoded.translate(_C0_AND_FFFD_STRIP)
    if len(cleaned) < min_len:
        return None
    if reject_uniform and len(cleaned) >= 12 and len(set(cleaned)) <= 2:
        return None
    cleaned_utf8_len = (
        len(cleaned) if cleaned.isascii() else len(cleaned.encode("utf-8", errors="replace"))
    )
    if (cleaned_utf8_len / len(raw_bytes)) < 0.80 or not _is_printable_text(cleaned):
        return None
    return cleaned


def _bounded_nfkc(
    text: str,
    max_chars: int = 262_144,
    max_ratio: float = 4.0,
    *,
    allow_large_input: bool = False,
) -> tuple[str, bool]:
    """Normalize text with NFKC while capping super-linear expansion bombs in O(N) time."""
    if text.isascii():
        if allow_large_input:
            return text, False
        return text[:max_chars], len(text) > max_chars
    text_len = len(text)
    eff_max_chars = max(max_chars, text_len + 32_768) if allow_large_input else max_chars
    if text_len <= eff_max_chars and unicodedata.is_normalized("NFKC", text):
        return text, False
    if text_len <= 4096:
        nfkc = unicodedata.normalize("NFKC", text)
        if len(nfkc) <= eff_max_chars:
            return nfkc, False
        return nfkc[:eff_max_chars], True

    parts: list[str] = []
    out_len = 0
    combining = unicodedata.combining
    pos = 0
    while pos < text_len:
        end = min(pos + 4096, text_len)
        while end < text_len and end - pos < 4224 and combining(text[end]):
            end += 1
        chunk = text[pos:end]
        chunk_nfkc = chunk if chunk.isascii() else unicodedata.normalize("NFKC", chunk)
        parts.append(chunk_nfkc)
        out_len += len(chunk_nfkc)
        pos = end
        if allow_large_input:
            triggered = out_len > eff_max_chars or (
                (out_len - pos) > 32_768 and out_len > pos * max_ratio
            )
        else:
            triggered = out_len > eff_max_chars or (
                out_len > 32_768 and out_len > pos * max_ratio
            )
        if triggered:
            head_prefix = "".join(parts)[:32_768]
            rem_raw = text[pos:]
            rem_clean = _HIGH_NFKC_EXPANSION_RUN_RE.sub(" ", rem_raw) if rem_raw else ""
            if allow_large_input:
                rem_parts: list[str] = []
                r_pos = 0
                r_len = len(rem_clean)
                r_out = 0
                while r_pos < r_len and r_out < eff_max_chars:
                    r_end = min(r_pos + 4096, r_len)
                    while r_end < r_len and r_end - r_pos < 4224 and combining(rem_clean[r_end]):
                        r_end += 1
                    rc = rem_clean[r_pos:r_end]
                    rc_nfkc = rc if rc.isascii() else unicodedata.normalize("NFKC", rc)
                    rem_parts.append(rc_nfkc)
                    r_out += len(rc_nfkc)
                    r_pos = r_end
                return f"{head_prefix} [REDACTED:NFKC_EXPANSION_BOMB] {''.join(rem_parts)}", True
            tail_source = rem_clean[-8192:] if rem_clean else text[-1024:]
            tail_nfkc = (
                tail_source if tail_source.isascii() else unicodedata.normalize("NFKC", tail_source)
            )[-8192:]
            if len(rem_clean) > 8192:
                mid_src = rem_clean[:3072]
                mid_nfkc = (mid_src if mid_src.isascii() else unicodedata.normalize("NFKC", mid_src))[:3072]
                return f"{head_prefix} [REDACTED:NFKC_EXPANSION_BOMB] {mid_nfkc} {tail_nfkc}", True
            return f"{head_prefix} [REDACTED:NFKC_EXPANSION_BOMB] {tail_nfkc}", True

    return "".join(parts), False


def _apply_nfkc_and_confusables(text: str, *, allow_large_input: bool = False) -> str:
    """Apply bounded NFKC and 1-to-1 UTS #39 confusable translation when present."""
    nfkc, _ = _bounded_nfkc(text, allow_large_input=allow_large_input)
    if not nfkc.isascii() and _CONFUSABLE_CHAR_RE.search(nfkc) is not None:
        return nfkc.translate(_CONFUSABLE_TRANS)
    return nfkc


def _make_diacritic_skeleton(text: str, *, allow_large_input: bool = False) -> str:
    """Strip combining marks (Mn/Me) via chunked NFD, then apply bounded NFKC and Latin lookalikes."""
    if text.isascii():
        return text
    text_len = len(text)
    combining = unicodedata.combining
    nfd_parts: list[str] = []
    pos = 0
    while pos < text_len:
        end = min(pos + 4096, text_len)
        while end < text_len and end - pos < 4224 and combining(text[end]):
            end += 1
        chunk = text[pos:end]
        if chunk.isascii():
            nfd_parts.append(chunk)
        else:
            nfd_parts.append(_COMBINING_MN_ME_RE.sub("", unicodedata.normalize("NFD", chunk)))
        pos = end

    base = "".join(nfd_parts)
    skel, _ = _bounded_nfkc(base, allow_large_input=allow_large_input)
    if not skel.isascii():
        if _COMBINING_MN_ME_RE.search(skel) is not None:
            skel_parts: list[str] = []
            s_len = len(skel)
            s_pos = 0
            while s_pos < s_len:
                s_end = min(s_pos + 4096, s_len)
                sc = skel[s_pos:s_end]
                if sc.isascii():
                    skel_parts.append(sc)
                else:
                    skel_parts.append(_COMBINING_MN_ME_RE.sub("", unicodedata.normalize("NFD", sc)))
                s_pos = s_end
            skel = "".join(skel_parts)
        if not skel.isascii():
            if _CONFUSABLE_CHAR_RE.search(skel) is not None:
                skel = skel.translate(_CONFUSABLE_TRANS)
            skel = skel.translate(_LATIN_SKELETON_TRANS)
    return skel


def _mask_data_image_uris(text: str) -> str:
    """D4: Never exempt embedded data:image/*;base64 URIs inside normal text scanning."""
    return text


def _scan_unicode_obfuscation(
    text: str,
) -> tuple[str, list[tuple[str, str]], list[tuple[str, str]], int, int, int]:
    """Scan and strip Unicode Tags, Fillers, BiDi, and Zero-Width/Cf characters in C-regex speed."""
    pre_decoded: list[tuple[str, str]] = []
    rlo_raw_pairs: list[tuple[str, str]] = []

    # Step A: Unicode Tags (U+E0000..U+E007F)
    if _UNICODE_TAG_RUN_RE.search(text) is not None:
        tag_segments: list[str] = []
        tags_count = 0
        for match in _UNICODE_TAG_RUN_RE.finditer(text):
            run = match.group(0)
            tags_count += len(run)
            for chunk in run.translate(_TAG_DECODE_TRANS).split("\x00"):
                seg = chunk.strip()
                if seg:
                    tag_segments.append(seg)
        tag_free = _UNICODE_TAG_RUN_RE.sub("", text)
        if tag_segments:
            pre_decoded.append(("unicode_tags", " ".join(tag_segments)))
    else:
        tags_count = 0
        tag_free = text

    # Step B: Visual-blank fillers (U+115F, U+1160, U+3164, U+FFA0, U+2800)
    filler_spaced_nfkc: str | None = None
    if _VISUAL_BLANK_RE.search(tag_free) is not None:
        filler_spaced_raw = _NON_FILLER_ZW_AND_BIDI_RE.sub(
            "", _VISUAL_BLANK_RUN_RE.sub(" ", tag_free)
        )
        filler_cand = _apply_nfkc_and_confusables(filler_spaced_raw)
        if filler_cand.strip():
            filler_spaced_nfkc = filler_cand

    # Step C: Zero-width & Cf characters (including visual-blank fillers for intra-word stripping)
    if _ZERO_WIDTH_RE.search(tag_free) is not None:
        zw_free = _ZERO_WIDTH_RUN_RE.sub("", tag_free)
        zw_count = len(tag_free) - len(zw_free)
    else:
        zw_free = tag_free
        zw_count = 0

    if filler_spaced_nfkc is not None:
        pre_decoded.append(("filler_spaced", filler_spaced_nfkc))

    # Step D: BiDi overrides & isolates
    if _BIDI_CHAR_RE.search(zw_free) is None:
        return zw_free, pre_decoded, rlo_raw_pairs, tags_count, zw_count, 0

    stripped_surface = _BIDI_CHAR_RUN_RE.sub("", zw_free)
    bidi_count = len(zw_free) - len(stripped_surface)

    tokens = _BIDI_TOKEN_RE.findall(zw_free)
    bidi_stack: list[int] = []  # 1: RLO, 2: OTHER, 3: ISO
    rlo_depth = 0
    rlo_chunks: list[str] = []
    reversed_rlo_segments: list[str] = []
    seen_rlo_raw: set[str] = set()
    inline_bidi_parts: list[str] = []
    last_ws = True

    def _flush_rlo() -> None:
        nonlocal last_ws
        if not rlo_chunks:
            return
        raw_seg = rlo_chunks[0] if len(rlo_chunks) == 1 else "".join(rlo_chunks)
        rev = raw_seg if len(raw_seg) <= 1 else raw_seg[::-1]
        reversed_rlo_segments.append(rev)
        if len(rlo_raw_pairs) < _MAX_SPANS_PER_CANDIDATE and raw_seg not in seen_rlo_raw:
            seen_rlo_raw.add(raw_seg)
            rlo_raw_pairs.append((raw_seg, rev))
        if not last_ws:
            inline_bidi_parts.append(" ")
        inline_bidi_parts.append(rev)
        inline_bidi_parts.append(" ")
        last_ws = True
        rlo_chunks.clear()

    for tok in tokens:
        c0 = tok[0]
        if c0 == "\u202e" and len(tok) >= 3 and tok[-1] == "\u202c":
            if len(tok) >= 6 and tok[2] == "\u202c":
                unit_chars = tok[1::3]
                if rlo_depth == 0:
                    inline_bidi_parts.append(unit_chars)
                    last_ws = unit_chars[-1].isspace()
                else:
                    rlo_chunks.append(unit_chars)
                continue

            mid = tok[1] if len(tok) == 3 else tok[1:-1]
            if rlo_depth == 0:
                if len(mid) == 1:
                    inline_bidi_parts.append(mid)
                    last_ws = mid.isspace()
                else:
                    rev = mid[::-1]
                    reversed_rlo_segments.append(rev)
                    if len(rlo_raw_pairs) < _MAX_SPANS_PER_CANDIDATE and mid not in seen_rlo_raw:
                        seen_rlo_raw.add(mid)
                        rlo_raw_pairs.append((mid, rev))
                    if not last_ws:
                        inline_bidi_parts.append(" ")
                    inline_bidi_parts.append(rev)
                    inline_bidi_parts.append(" ")
                    last_ws = True
            else:
                rlo_chunks.append(mid)
            continue

        if len(tok) == 1 and c0 in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u061c\r\n":
            if c0 in "\r\n":
                if rlo_depth > 0:
                    _flush_rlo()
                    bidi_stack.clear()
                    rlo_depth = 0
                inline_bidi_parts.append(c0)
                last_ws = True
            elif c0 == "\u202e":
                bidi_stack.append(1)
                rlo_depth += 1
            elif c0 == "\u202c":
                if bidi_stack:
                    if bidi_stack.pop() == 1:
                        rlo_depth -= 1
                        if rlo_depth == 0:
                            _flush_rlo()
            elif c0 in "\u202a\u202b\u202d":
                if rlo_depth > 0:
                    _flush_rlo()
                bidi_stack.append(2)
            elif c0 in "\u2066\u2067\u2068":
                if rlo_depth > 0:
                    _flush_rlo()
                bidi_stack.append(3)
                if not last_ws:
                    inline_bidi_parts.append(" ")
                    last_ws = True
            elif c0 == "\u2069":
                if bidi_stack and bidi_stack[-1] == 3:
                    bidi_stack.pop()
                if not last_ws:
                    inline_bidi_parts.append(" ")
                    last_ws = True
            else:
                if not last_ws:
                    inline_bidi_parts.append(" ")
                    last_ws = True
        else:
            if rlo_depth > 0:
                rlo_chunks.append(tok)
            else:
                inline_bidi_parts.append(tok)
                last_ws = tok[-1].isspace()

    _flush_rlo()

    inline_bidi_text = _WS_COLLAPSE_RE.sub(" ", "".join(inline_bidi_parts)).strip()
    if reversed_rlo_segments:
        joined_rlo = " ".join(reversed_rlo_segments)
        pre_decoded.append(("bidi_reversed", joined_rlo))
        if inline_bidi_text and inline_bidi_text != joined_rlo:
            pre_decoded.append(("bidi_context", inline_bidi_text))
    elif bidi_count > 0 and inline_bidi_text and inline_bidi_text != stripped_surface:
        pre_decoded.append(("bidi_context", inline_bidi_text))

    return stripped_surface, pre_decoded, rlo_raw_pairs, tags_count, zw_count, bidi_count


def _decode_base64_token(token: str, *, strict_short: bool = False) -> str | None:
    """Attempt strict Base64 / URL-safe Base64 decoding of a candidate token."""
    tok_len = len(token)
    if (
        tok_len < 16
        or tok_len > 2_200_000
        or tok_len % 4 == 1
        or "=" in token.rstrip("=")
        or (tok_len >= 64 and token[:64].count(token[0]) == 64 and token == token[0] * tok_len)
    ):
        return None
    is_urlsafe = "-" in token or "_" in token
    if is_urlsafe:
        if "+" in token or "/" in token:
            return None
        norm_tok = token.replace("-", "+").replace("_", "/")
    else:
        norm_tok = token
    padded = norm_tok + ("=" * ((-tok_len) % 4))
    try:
        raw_bytes = binascii.a2b_base64(padded.encode("ascii"), strict_mode=True)
    except Exception:
        return None

    raw_len = len(raw_bytes)
    if strict_short:
        try:
            strict_dec = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        if (
            not strict_dec
            or "\x00" in strict_dec
            or strict_dec == token
            or strict_dec.translate(_C0_AND_FFFD_STRIP) != strict_dec
            or not _is_printable_text(strict_dec)
            or _INVISIBLE_CHAR_RE.search(strict_dec) is not None
        ):
            return None
        alnum_cnt = sum(ch.isalnum() for ch in strict_dec)
        if alnum_cnt < 4 or (alnum_cnt < 8 and " " not in strict_dec):
            return None
        return strict_dec

    decoded = _validate_decoded_bytes(raw_bytes, min_len=4)
    if decoded is not None and decoded != token:
        return decoded

    inflated = _decompressed_text_from_stream(raw_bytes)
    if inflated is not None and inflated != token:
        return inflated

    # Extract embedded printable text runs, UTF-16 runs, or container metadata from binary-padded payloads (no exemption)
    extracted: list[str] = []
    seen_ext: set[str] = set()

    def _add_ext(val: str) -> None:
        if val and val not in seen_ext:
            seen_ext.add(val)
            extracted.append(val)

    if raw_len >= 14 and raw_bytes[:2] in (b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"):
        _, container_texts = verify_image_container(raw_bytes)
        for ct in container_texts:
            _add_ext(ct)
    elif raw_len >= 14 and (
        raw_bytes[:4] in (b"RIFF", b"OggS", b"fLaC")
        or raw_bytes.startswith((b"ID3", b"\x1a\x45\xdf\xa3"))
        or raw_bytes[4:8] == b"ftyp"
        or (raw_bytes[0] == 0xFF and (raw_bytes[1] & 0xE0) == 0xE0)
    ):
        _, audio_texts = verify_audio_container(raw_bytes)
        for at in audio_texts:
            _add_ext(at)

    if raw_len >= 8 and _PRE_UTF8_BYTES_RE.search(raw_bytes) is not None:
        for run in extract_embedded_utf8_runs(raw_bytes, min_run_len=8):
            if (
                raw_len <= 4096
                or any(m in run.lower() for m in _SUSPICIOUS_TEXT_MARKERS)
                or (" " in run and len(run) >= 8)
                or len(run) >= 12
            ):
                _add_ext(run)
    if raw_len >= 12:
        for run16 in extract_embedded_utf16_runs(raw_bytes, min_run_len=6):
            _add_ext(run16)
        for run32 in extract_embedded_utf32_runs(raw_bytes, min_run_len=6):
            _add_ext(run32)

    if extracted:
        joined = "\n".join(extracted)
        if joined != token:
            return joined
    return None


def _is_strict_clean_wrapped_b64(wraw: str) -> bool:
    """Return True only for uniform multi-chunk (>=4) wrapped Base64 decoding cleanly with no C0/FFFD loss."""
    chunks = wraw.split()
    if len(chunks) < 4:
        return False
    first_len = len(chunks[0])
    if first_len < 32 or first_len % 4 != 0:
        return False
    if any(len(c) != first_len for c in chunks[:-1]):
        return False
    joined = "".join(chunks)
    if len(joined) > _WRAPPED_B64_MAX_SCAN_CHARS:
        return False
    norm = joined.replace("-", "+").replace("_", "/") if ("-" in joined or "_" in joined) else joined
    if len(norm) % 4 != 0:
        return False
    try:
        raw_bytes = binascii.a2b_base64(norm.encode("ascii"), strict_mode=True)
        decoded = raw_bytes.decode("utf-8", errors="strict")
    except Exception:
        return False
    if not decoded or "\x00" in decoded:
        return False
    return decoded.isprintable() or (
        decoded.translate(_PRINTABLE_WS_STRIP).isprintable()
    )


def _decode_wrapped_base64(chunk: str) -> str | None:
    """Decode MIME line-wrapped or space-chunked Base64 strings."""
    if len(chunk) > _WRAPPED_B64_MAX_SCAN_CHARS:
        # 98,304 Base64 chars decodes to 73,728 bytes (> max_decoded_bytes=65,536),
        # which suffices to trip the decode budget cleanly without copying multi-MB payloads.
        joined = chunk[:_WRAPPED_B64_MAX_SCAN_CHARS].translate(_ASCII_WS_STRIP)
        cap = (min(len(joined), 98_304) // 4) * 4
        if cap < 20:
            return None
        joined = joined[:cap]
    else:
        joined = chunk.translate(_ASCII_WS_STRIP)
    if len(joined) < 20:
        return None
    has_mix = (
        "=" in joined
        or "+" in joined
        or "/" in joined
        or _HAS_DIGIT_RE.search(joined) is not None
        or (_HAS_UPPER_RE.search(joined) is not None and _HAS_LOWER_RE.search(joined) is not None)
    )
    if not has_mix:
        return None
    j_len = len(joined)
    if j_len > 256 and j_len % 4 != 1 and "=" not in joined.rstrip("="):
        head = joined[:64]
        head_norm = head.replace("-", "+").replace("_", "/") if ("-" in head or "_" in head) else head
        try:
            head_raw = binascii.a2b_base64(head_norm.encode("ascii"), strict_mode=True)
        except Exception:
            return None
        if head_raw[:2] not in (b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"):
            if head_raw.decode("utf-8", errors="replace").count("\ufffd") > 2:
                return None
    return _decode_base64_token(joined)


def _decode_misaligned_b64_subtoken(
    tok: str,
    text_before: str = "",
    *_ignored_args: Any,
    extra_out: list[tuple[int, int, str]] | None = None,
    decode_budget: list[int] | None = None,
    _eq_depth: int = 0,
    **_ignored_kwargs: Any,
) -> tuple[int, int, str] | None:
    """Decode a Base64 payload misaligned by escapes, delimiters, 1-3 char prefixes, or suffixes."""
    tok_len = len(tok)
    a2b = binascii.a2b_base64

    no_eq = tok.rstrip("=")
    if tok_len < 16 or len(no_eq) < 12 or no_eq == no_eq[0] * len(no_eq):
        return None

    # 4-phase C prefilter: any contiguous UTF-8 payload inside tok[s:e] appears at phase (s % 4).
    t_body = tok.split("=", 1)[0] if "=" in tok else tok
    tb_len = len(t_body)
    viable_mask = 0
    if tb_len >= 12 and t_body != t_body[0] * tb_len:
        tb_norm = (
            t_body.replace("-", "+").replace("_", "/")
            if ("-" in t_body or "_" in t_body)
            else t_body
        )
        tb_bytes = tb_norm.encode("ascii")
        for phase in (0, 1, 2, 3):
            p_end = phase + ((tb_len - phase) & ~3)
            if p_end - phase < 12:
                continue
            try:
                raw_phase = a2b(tb_bytes[phase:p_end])
            except Exception:  # noqa: S112 - an undecodable candidate is skipped; the original text is still scanned
                continue
            raw_p_len = len(raw_phase)
            if p_end - phase <= 16:
                bad_p = (
                    0
                    if raw_phase.isascii()
                    else raw_phase.decode("utf-8", errors="replace").count("\ufffd")
                )
                if bad_p <= 1:
                    c0_cnt = sum(
                        1 for b in raw_phase if (b < 0x20 and b not in (9, 10, 13)) or b == 0x7F
                    )
                    if c0_cnt <= 1 and (raw_p_len - c0_cnt) >= 6:
                        viable_mask |= 1 << phase
            elif raw_phase[:2] in (b"\x89P", b"\xff\xd8", b"GI", b"RI", b"BM"):
                viable_mask |= 1 << phase
            elif raw_p_len > 4096:
                if _validate_decoded_bytes(raw_phase[:256], min_len=16) is not None:
                    viable_mask |= 1 << phase
                elif _PRE_UTF8_BYTES_RE.search(raw_phase) is not None and any(
                    any(m in r.lower() for m in _SUSPICIOUS_TEXT_MARKERS) or (" " in r and len(r) >= 8)
                    for r in extract_embedded_utf8_runs(raw_phase, min_run_len=8)
                ):
                    viable_mask |= 1 << phase
            else:
                bad_p = (
                    0
                    if raw_phase.isascii()
                    else raw_phase.decode("utf-8", errors="replace").count("\ufffd")
                )
                if bad_p <= 2 and bad_p * 8 <= raw_p_len:
                    viable_mask |= 1 << phase
                elif (
                    raw_p_len >= 16
                    and _PHASE_BYTE_RUN_16_RE.search(raw_phase) is not None
                    and _PRE_UTF8_BYTES_RE.search(raw_phase) is not None
                ):
                    viable_mask |= 1 << phase

    if not viable_mask and "=" not in tok:
        return None

    local_memo: dict[str, str | None] = {}

    def _store(val: tuple[int, int, str] | None) -> tuple[int, int, str] | None:
        return val

    use_strict_short = tok_len < 24 and text_before != "\\" and "=" not in tok

    def _cached(candidate: str) -> str | None:
        c_len = len(candidate)
        if c_len < 16 or c_len % 4 == 1 or "=" in candidate.rstrip("="):
            return None
        if candidate in local_memo:
            res = local_memo[candidate]
        else:
            if decode_budget is not None:
                if decode_budget[0] <= 0:
                    return None
                decode_budget[0] -= 1
            res = _decode_base64_token(candidate, strict_short=use_strict_short)
            local_memo[candidate] = res
        if res is not None and len(set(res.strip())) < 4:
            return None
        return res

    def _try_slice(s_off: int, e_off: int) -> tuple[int, int, str] | None:
        if not (viable_mask & (1 << (s_off & 3))) or e_off - s_off < 16:
            return None
        dec = _cached(tok[s_off:e_off])
        if dec is not None:
            return s_off, e_off, dec
        return None

    def _collect_trim_hits(
        s_off: int,
        first_hit: tuple[int, int, str],
        used_trim: int,
        limit_end: int | None = None,
    ) -> None:
        if extra_out is None or tok_len > 8192:
            return
        end_pos = tok_len if limit_end is None else limit_end
        seen_decs = {first_hit[2]}
        for trim2 in (1, 2, 3, 4):
            if trim2 == used_trim or end_pos - trim2 - s_off < 16:
                continue
            hit2 = _try_slice(s_off, end_pos - trim2)
            if hit2 is not None and hit2[2] not in seen_decs:
                seen_decs.add(hit2[2])
                extra_out.append(hit2)

    if text_before == "\\":
        m_esc = _B64_ESC_PREFIX_RE.match(tok)
        if m_esc is not None:
            esc_end = m_esc.end()
            hit = _try_slice(esc_end, tok_len)
            if hit is not None:
                _collect_trim_hits(esc_end, hit, 0)
                return _store(hit)
            if "=" in tok[esc_end:]:
                eq_rel = tok.find("=", esc_end)
                if eq_rel - esc_end >= 14 and bool(viable_mask & (1 << (esc_end & 3))):
                    pad_len = (-(eq_rel - esc_end)) % 4
                    cand_end = eq_rel + (
                        pad_len if tok[eq_rel : eq_rel + pad_len] == "=" * pad_len else 0
                    )
                    dec_eq = _cached(tok[esc_end:eq_rel])
                    if dec_eq is not None:
                        hit_eq = (esc_end, cand_end, dec_eq)
                        _collect_trim_hits(esc_end, hit_eq, 0, eq_rel)
                        return _store(hit_eq)
            for trim in (1, 2, 3):
                if tok_len - esc_end - trim >= 16:
                    hit = _try_slice(esc_end, tok_len - trim)
                    if hit is not None:
                        _collect_trim_hits(esc_end, hit, trim)
                        return _store(hit)

    if "=" in tok:
        eq_pos = tok.find("=")
        rhs_start = eq_pos + 1
        while rhs_start < tok_len and tok[rhs_start] == "=":
            rhs_start += 1

        rhs_hits: list[tuple[int, int, str]] = []
        if _eq_depth < 3 and tok_len - rhs_start >= 16:
            rhs_extra: list[tuple[int, int, str]] = []
            rhs_sub = _decode_misaligned_b64_subtoken(
                tok[rhs_start:],
                "",
                extra_out=rhs_extra,
                decode_budget=decode_budget,
                _eq_depth=_eq_depth + 1,
            )
            if rhs_sub is not None:
                rhs_hits.append((rhs_start + rhs_sub[0], rhs_start + rhs_sub[1], rhs_sub[2]))
            for rs, re_off, rdec in rhs_extra:
                rhs_hits.append((rhs_start + rs, rhs_start + re_off, rdec))

        max_shift = 3 if (tok_len >= _MIN_MISALIGNED_B64_LEN or eq_pos >= 16) else 0
        for shift in range(max_shift + 1):
            if not (viable_mask & (1 << (shift & 3))):
                continue
            body_len = eq_pos - shift
            if body_len < 14:
                continue
            if body_len % 4 != 1:
                pad_len = (-body_len) % 4
                cand_end = eq_pos + (
                    pad_len if pad_len > 0 and tok[eq_pos : eq_pos + pad_len] == "=" * pad_len else 0
                )
                dec_eq = _cached(tok[shift:eq_pos])
                if dec_eq is not None:
                    hit_lhs = (shift, cand_end, dec_eq)
                    _collect_trim_hits(shift, hit_lhs, 0, eq_pos)
                    if extra_out is not None:
                        seen_e = {hit_lhs[2], *(h[2] for h in extra_out)}
                        for rh in rhs_hits:
                            if rh[2] not in seen_e:
                                seen_e.add(rh[2])
                                extra_out.append(rh)
                    return _store(hit_lhs)
            # Suffix before '=' (e.g. "payloadXYZ=...") when pad/aligned slice failed
            for trim in (1, 2, 3, 4):
                if eq_pos - trim - shift >= 16:
                    hit_trim = _try_slice(shift, eq_pos - trim)
                    if hit_trim is not None:
                        _collect_trim_hits(shift, hit_trim, trim, eq_pos)
                        if extra_out is not None:
                            seen_e = {hit_trim[2], *(h[2] for h in extra_out)}
                            for rh in rhs_hits:
                                if rh[2] not in seen_e:
                                    seen_e.add(rh[2])
                                    extra_out.append(rh)
                        return _store(hit_trim)

        if rhs_hits:
            first_rhs = rhs_hits[0]
            if extra_out is not None:
                seen_e = {first_rhs[2], *(h[2] for h in extra_out)}
                for rh in rhs_hits[1:]:
                    if rh[2] not in seen_e:
                        seen_e.add(rh[2])
                        extra_out.append(rh)
            return _store(first_rhs)
        if not viable_mask:
            return None

    # Handle repeated-char prefix runs (e.g. "A"*65 + b64_payload) cleanly without losing offset
    m_rep = _REPEATED_RUN_PREFIX_RE.match(tok)
    if m_rep is not None:
        rep_end = m_rep.end()
        if tok_len - rep_end >= 13:
            for s_off in range(max(0, rep_end - 3), min(rep_end + 1, tok_len - 15)):
                hit = _try_slice(s_off, tok_len)
                if hit is not None:
                    _collect_trim_hits(s_off, hit, 0)
                    return _store(hit)
                for trim in (1, 2, 3):
                    if tok_len - trim - s_off >= 16:
                        hit = _try_slice(s_off, tok_len - trim)
                        if hit is not None:
                            _collect_trim_hits(s_off, hit, trim)
                            return _store(hit)

    prefix_delims: list[int] = []
    tail_delims: list[int] = []
    if "_" in tok or "-" in tok:
        tail_first: list[int] = []
        tail_all: list[int] = []
        for pos, ch in enumerate(tok):
            if ch in "/_-":
                if pos < 4:
                    prefix_delims.append(pos)
                elif ch != "/" and tok_len - (pos + 1) >= 16:
                    if len(tail_first) < 2:
                        tail_first.append(pos)
                    tail_all.append(pos)
        tail_delims = list(dict.fromkeys([*tail_first, *tail_all[-2:]]))
    elif "/" in tok[:4]:
        prefix_delims = [pos for pos in range(min(4, tok_len)) if tok[pos] == "/"]

    for pos in prefix_delims:
        s_off = pos + 1
        hit = _try_slice(s_off, tok_len)
        if hit is not None:
            if tok_len - s_off >= _MIN_MISALIGNED_B64_LEN:
                _collect_trim_hits(s_off, hit, 0)
            return _store(hit)
        if tok_len - s_off >= _MIN_MISALIGNED_B64_LEN:
            for trim in (1, 2, 3):
                hit = _try_slice(s_off, tok_len - trim)
                if hit is not None:
                    _collect_trim_hits(s_off, hit, trim)
                    return _store(hit)

    if tok_len >= _MIN_MISALIGNED_B64_LEN:
        for trim in (1, 2, 3, 4):
            hit = _try_slice(0, tok_len - trim)
            if hit is not None:
                _collect_trim_hits(0, hit, trim)
                return _store(hit)
        for shift in (1, 2, 3):
            if not (viable_mask & (1 << (shift & 3))):
                continue
            hit = _try_slice(shift, tok_len)
            if hit is not None:
                _collect_trim_hits(shift, hit, 0)
                return _store(hit)
            if tok_len >= 21:
                rem = (tok_len - shift) % 4
                trim_combo = 4 if rem == 0 else rem
                if tok_len - trim_combo - shift >= 16:
                    hit = _try_slice(shift, tok_len - trim_combo)
                    if hit is not None:
                        _collect_trim_hits(shift, hit, trim_combo)
                        return _store(hit)

    for pos in tail_delims:
        s_off = pos + 1
        hit = _try_slice(s_off, tok_len)
        if hit is not None:
            if tok_len - s_off >= _MIN_MISALIGNED_B64_LEN:
                _collect_trim_hits(s_off, hit, 0)
            return _store(hit)
        if tok_len - s_off >= _MIN_MISALIGNED_B64_LEN:
            for trim in (1, 2, 3):
                hit = _try_slice(s_off, tok_len - trim)
                if hit is not None:
                    _collect_trim_hits(s_off, hit, trim)
                    return _store(hit)

    return _store(None)


def _is_prose_word(word: str) -> bool:
    """Return True if *word* looks like a lowercase or TitleCase alphabetic prose word."""
    if not word or not word.isalpha():
        return False
    return word.islower() or (len(word) > 1 and word[0].isupper() and word[1:].islower())


def _extract_wrapped_b64_subspan(wraw: str) -> tuple[int, int, str] | None:
    """Trim surrounding prose words from a space-wrapped Base64 span and decode."""
    if "\n" in wraw or " " not in wraw:
        return None
    if (
        "=" not in wraw
        and "+" not in wraw
        and "/" not in wraw
        and _HAS_UPPER_DIGIT_B64_RE.search(wraw) is None
    ):
        return None

    view = wraw[:_WRAPPED_B64_MAX_SCAN_CHARS] if len(wraw) > _WRAPPED_B64_MAX_SCAN_CHARS else wraw
    tokens = view.split(" ")
    num_tokens = len(tokens)
    if num_tokens < 2:
        return None

    prose_flags = [_is_prose_word(tok) for tok in tokens]
    if all(prose_flags):
        return None

    # Precompute cumulative token start char offsets in O(K)
    tok_starts = [0] * num_tokens
    cur = 0
    for i, t in enumerate(tokens):
        tok_starts[i] = cur
        cur += len(t) + 1

    # Find contiguous non-prose token clusters (splitting across >=3 consecutive prose words)
    clusters: list[tuple[int, int]] = []
    idx = 0
    while idx < num_tokens and len(clusters) < 12:
        if prose_flags[idx]:
            idx += 1
            continue
        c_start = idx
        c_end = idx
        prose_gap = 0
        j = idx + 1
        while j < num_tokens:
            if prose_flags[j]:
                prose_gap += 1
                if prose_gap >= 3:
                    break
            else:
                prose_gap = 0
                c_end = j
            j += 1
        clusters.append((c_start, c_end))
        idx = j

    for c_start, c_end in clusters:
        s_lo = max(0, c_start - 2)
        s_hi = min(c_end, c_start + 2)
        e_lo = max(c_start + 1, c_end - 1)
        e_hi = min(num_tokens - 1, c_end + 2)
        for right_idx in range(c_end, e_lo - 1, -1):
            if prose_flags[right_idx]:
                continue
            end_char = tok_starts[right_idx] + len(tokens[right_idx])
            for left_idx in range(s_lo, min(right_idx, s_hi + 1)):
                if left_idx < c_start and not prose_flags[left_idx]:
                    continue
                if left_idx > c_start:
                    prev_tok = tokens[left_idx - 1]
                    if (
                        not prose_flags[left_idx - 1]
                        and len(prev_tok) >= 16
                        and len(prev_tok) % 4 != 1
                        and _decode_base64_token(prev_tok) is not None
                    ):
                        break
                start_char = tok_starts[left_idx]
                if end_char - start_char < 20:
                    continue
                rem = view[start_char:end_char]
                if " " not in rem:
                    continue
                dec = _decode_wrapped_base64(rem)
                if dec is not None:
                    return start_char, end_char, dec
        # Fallback: also allow 1 trailing prose-like Base64 chunk (e.g. "abcd") if cluster failed
        for right_idx in range(c_end + 1, e_hi + 1):
            end_char = tok_starts[right_idx] + len(tokens[right_idx])
            start_char = tok_starts[c_start]
            if end_char - start_char >= 20 and " " in view[start_char:end_char]:
                dec = _decode_wrapped_base64(view[start_char:end_char])
                if dec is not None:
                    return start_char, end_char, dec

    return None


def _unquote_with_fallback(seg: str) -> tuple[str | None, bool]:
    """Return (decoded_url_text, used_lossy_fallback) for URL %XX candidate segment."""
    try:
        strict_dec = unquote(seg, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        fb = unquote(seg, encoding="utf-8", errors="replace")
        bad = fb.count("\ufffd")
        cleaned_fb = fb.translate(_C0_AND_FFFD_STRIP)
        if (
            cleaned_fb != seg
            and len(cleaned_fb) >= 4
            and bad <= max(2, len(cleaned_fb) // 5)
            and _is_printable_text(cleaned_fb)
        ):
            return cleaned_fb, True
        return None, True
    if strict_dec != seg and _is_printable_text(strict_dec):
        return strict_dec, False
    return None, False


def _iter_uu_runs(text: str) -> Iterator[tuple[int, int, bytes]]:
    """Yield (start, end, bytes) for each run of consecutive, well-formed uuencoded lines.

    A line counts only when its length char matches its length (4 chars per 3 bytes), so prose
    in capitals does not pass. A run ends at any other line; the "begin"/"end" lines are skipped.
    """
    run_start = -1
    run_end = -1
    chunks: list[bytes] = []
    lines_seen = 0
    for match in _UU_LINE_RE.finditer(text):
        lines_seen += 1
        if lines_seen > _UU_MAX_LINES:
            break
        line = match.group(0).rstrip("\r")
        nbytes = ord(line[0]) - 32
        need = (nbytes + 2) // 3 * 4
        # Trailing pad chars may be trimmed (need - 3) or a checksum char added (need + 1).
        if not need - 3 <= len(line) - 1 <= need + 1:
            decoded = None
        else:
            try:
                decoded = binascii.a2b_uu(line + "\n")
            except binascii.Error:
                decoded = None
        if decoded is None:
            if chunks:
                yield run_start, run_end, b"".join(chunks)
            chunks = []
            continue
        gap = text[run_end : match.start()] if chunks else ""
        if chunks and gap.strip() not in ("", "`"):
            yield run_start, run_end, b"".join(chunks)
            chunks = []
        if not chunks:
            run_start = match.start()
        chunks.append(decoded)
        run_end = match.end()
    if chunks:
        yield run_start, run_end, b"".join(chunks)


def _extract_candidates(
    text: str,
    max_candidates: int,
    *,
    skip_long_wrapped: bool = False,
    **_ignored_kwargs: Any,
) -> tuple[list[tuple[str, list[tuple[int, int]]]], bool]:
    """Extract up to max_candidates unique decoded strings with round-robin fairness."""
    has_indicator = (
        ("=" in text)
        or ("%" in text)
        or ("&" in text)
        or ("\\x" in text)
        or ("\\n" in text)
        or ("\\r" in text)
        or ("\\t" in text)
        or ("0x" in text)
        or ("0X" in text)
    )
    if (
        not has_indicator
        and _UNPADDED_TOKEN_RE.search(text) is None
        and (len(text) < 20 or _WRAPPED_B64_CANDIDATE_RE.search(text) is None)
        and _UU_LINE_RE.search(text) is None
    ):
        return [], False

    masked = _mask_data_image_uris(text)
    spans_by_val: dict[str, list[tuple[int, int]]] = {}
    span_cap_hit = False
    html_cands: list[str] = []
    url_cands: list[str] = []
    hex_cands: list[str] = []
    b64_cands: list[str] = []
    full_span = (0, len(text))

    def _add(family: list[str], val: str | None, span: tuple[int, int]) -> bool:
        nonlocal span_cap_hit
        if not val or val in (text, masked):
            return False
        existing_spans = spans_by_val.get(val)
        if existing_spans is not None:
            if len(existing_spans) >= _MAX_SPANS_PER_CANDIDATE:
                span_cap_hit = True
            elif span not in existing_spans:
                existing_spans.append(span)
            return False
        spans_by_val[val] = [span]
        family.append(val)
        return len(family) > max_candidates

    # 1. HTML entities (>= 1 entity)
    if "&" in masked and _HTML_ENTITY_RE.search(masked) is not None:
        unescaped = safe_html_unescape(masked)
        if unescaped != masked:
            _add(html_cands, unescaped, full_span)

    # 2. URL %XX decoding (>= 2 %XX or single qualified %XX, with %FF & per-run fallback)
    if "%" in masked and _URL_PCT_RE.search(masked) is not None:
        pct_count = len(_URL_PCT_RE.findall(masked))
        full_strict_added = False
        if pct_count >= 2 or _URL_ADJACENT_PCT_RE.search(masked) is not None:
            decoded_full, used_fallback = _unquote_with_fallback(masked)
            if decoded_full is not None:
                _add(url_cands, decoded_full, full_span)
                full_strict_added = not used_fallback
        if not full_strict_added:
            for run_match in _URL_RUN_RE.finditer(masked):
                seg = run_match.group(0)
                if (
                    len(_URL_PCT_RE.findall(seg)) < 2
                    and _URL_ADJACENT_PCT_RE.search(seg) is None
                ):
                    continue
                decoded_seg, _ = _unquote_with_fallback(seg)
                if decoded_seg is not None:
                    if _add(url_cands, decoded_seg, (run_match.start(), run_match.end())):
                        break

    # 3. Hex decoding (\x.., 0x..., raw >= 24 even hex)
    decoded_hex_tokens: set[str] = set()
    hex_full = False
    if "\\x" in masked:
        for match in _ESC_HEX_RUN_RE.finditer(masked):
            hex_digits = match.group(0).replace("\\x", "")
            try:
                raw_bytes = bytes.fromhex(hex_digits)
            except ValueError:
                continue
            decoded = _validate_decoded_bytes(raw_bytes, min_len=4)
            if decoded is None:
                decoded = _decompressed_text_from_stream(raw_bytes)
            if decoded is None and b"\x00" in raw_bytes:
                runs_u = extract_embedded_utf16_runs(raw_bytes, min_run_len=6)
                if b"\x00\x00" in raw_bytes:
                    runs_u.extend(extract_embedded_utf32_runs(raw_bytes, min_run_len=6))
                if runs_u:
                    decoded = "\n".join(runs_u)
            if _add(hex_cands, decoded, (match.start(), match.end())):
                hex_full = True
                break

    seen_raw_hex: dict[str, str | None] = {}
    if not hex_full and ("0x" in masked or "0X" in masked):
        for match in _PREFIX_HEX_RE.finditer(masked):
            tok = match.group(0)
            hex_body = tok[2:]
            hex_slices = (
                (hex_body,)
                if len(hex_body) % 2 == 0
                else (hex_body[:-1], hex_body[1:])
            )
            for h_cand in hex_slices:
                if len(h_cand) < 8:
                    continue
                if h_cand in seen_raw_hex:
                    decoded = seen_raw_hex[h_cand]
                else:
                    try:
                        raw_bytes = bytes.fromhex(h_cand)
                    except ValueError:
                        seen_raw_hex[h_cand] = None
                        continue
                    decoded = _validate_decoded_bytes(raw_bytes, min_len=4)
                    if decoded is None:
                        decoded = _decompressed_text_from_stream(raw_bytes)
                    if decoded is None and b"\x00" in raw_bytes:
                        runs_u = extract_embedded_utf16_runs(raw_bytes, min_run_len=6)
                        if b"\x00\x00" in raw_bytes:
                            runs_u.extend(extract_embedded_utf32_runs(raw_bytes, min_run_len=6))
                        if runs_u:
                            decoded = "\n".join(runs_u)
                    seen_raw_hex[h_cand] = decoded
                if decoded is not None:
                    decoded_hex_tokens.add(tok)
                    if _add(hex_cands, decoded, (match.start(), match.end())):
                        hex_full = True
                        break
            if hex_full:
                break

    if not hex_full and _UNPADDED_TOKEN_RE.search(masked) is not None:
        for match in _RAW_HEX_RE.finditer(masked):
            tok = match.group(0)
            hex_slices = (
                (tok,)
                if len(tok) % 2 == 0
                else (tok[:-1], tok[1:])
            )
            for h_cand in hex_slices:
                if len(h_cand) < 24:
                    continue
                if h_cand in seen_raw_hex:
                    decoded = seen_raw_hex[h_cand]
                else:
                    try:
                        raw_bytes = bytes.fromhex(h_cand)
                    except ValueError:
                        seen_raw_hex[h_cand] = None
                        continue
                    decoded = _validate_decoded_bytes(raw_bytes, min_len=4)
                    if decoded is None:
                        decoded = _decompressed_text_from_stream(raw_bytes)
                    if decoded is None and b"\x00" in raw_bytes:
                        runs_u = extract_embedded_utf16_runs(raw_bytes, min_run_len=6)
                        if b"\x00\x00" in raw_bytes:
                            runs_u.extend(extract_embedded_utf32_runs(raw_bytes, min_run_len=6))
                        if runs_u:
                            decoded = "\n".join(runs_u)
                    seen_raw_hex[h_cand] = decoded
                if decoded is not None:
                    decoded_hex_tokens.add(tok)
                    if _add(hex_cands, decoded, (match.start(), match.end())):
                        break
            if len(hex_cands) > max_candidates:
                break

    # 4a. MIME line-wrapped & space-chunked Base64
    b64_masked = (
        _LITERAL_WS_ESC_RE.sub(
            lambda m: " \n" if m.group(0) == "\\n" else "  ", masked
        )
        if "\\" in masked
        else masked
    )
    wrapped_spans: list[tuple[int, int]] = []
    if (
        len(b64_masked) >= 20
        and ("\n" in b64_masked or " " in b64_masked)
        and _WRAPPED_B64_FAST_HINT_RE.search(b64_masked) is not None
    ):
        for wmatch in _WRAPPED_B64_CANDIDATE_RE.finditer(b64_masked):
            wraw = wmatch.group(0)
            wstart = wmatch.start()
            wend = wmatch.end()
            if wend - wstart < 20 or _WRAPPED_B64_FAST_HINT_RE.search(wraw) is None:
                continue
            wdec = _decode_wrapped_base64(wraw)
            if wdec is not None:
                if _is_strict_clean_wrapped_b64(wraw):
                    wrapped_spans.append((wstart, wend))
                if _add(b64_cands, wdec, (wstart, wend)):
                    break
                if "\n" not in wraw or _is_strict_clean_wrapped_b64(wraw):
                    continue
            if "\n" not in wraw and " " in wraw:
                sub = _extract_wrapped_b64_subspan(wraw)
                if sub is not None:
                    sub_s_off, sub_e_off, sub_wdec = sub
                    sub_start = wstart + sub_s_off
                    sub_end = wstart + sub_e_off
                    if _is_strict_clean_wrapped_b64(wraw[sub_s_off:sub_e_off]):
                        wrapped_spans.append((sub_start, sub_end))
                    if _add(b64_cands, sub_wdec, (sub_start, sub_end)):
                        break
                if len(b64_cands) > max_candidates:
                    break
            elif "\n" in wraw:
                nl_idx = wraw.find("\n", 0, min(len(wraw), _WRAPPED_B64_MAX_SCAN_CHARS))
                if nl_idx != -1:
                    after_nl = wraw[nl_idx + 1 : nl_idx + 1 + _WRAPPED_B64_MAX_SCAN_CHARS]
                    trimmed_lead = len(after_nl) - len(after_nl.lstrip(" \t"))
                    rem_lines = after_nl[trimmed_lead:]
                    if len(rem_lines) >= 20:
                        sub_wdec = _decode_wrapped_base64(rem_lines)
                        if sub_wdec is not None:
                            sub_start = wstart + nl_idx + 1 + trimmed_lead
                            if _is_strict_clean_wrapped_b64(rem_lines):
                                wrapped_spans.append((sub_start, wend))
                            if _add(b64_cands, sub_wdec, (sub_start, wend)):
                                break

    # 4b. Contiguous Base64 / URL-safe Base64 (>= 16 chars, including after '=' or URL path '/')
    w_idx = 0
    w_len = len(wrapped_spans)
    layer_tok_memo: dict[str, str | None] = {}
    decode_budget = [_MISALIGNED_DECODE_BUDGET]
    if len(b64_cands) <= max_candidates and (
        "=" in b64_masked or _UNPADDED_TOKEN_RE.search(b64_masked) is not None
    ):
        for match in _BASE64_CANDIDATE_RE.finditer(b64_masked):
            m_start = match.start()
            m_end = match.end()
            while w_idx < w_len and wrapped_spans[w_idx][1] <= m_start:
                w_idx += 1
            if w_idx < w_len and wrapped_spans[w_idx][0] <= m_start and m_end <= wrapped_spans[w_idx][1]:
                continue

            tok = match.group(0)
            if (
                _HAS_UPPER_DIGIT_B64_RE.search(tok) is None
                and "-" not in tok
                and "_" not in tok
            ):
                continue
            tok_len = len(tok)
            if tok in decoded_hex_tokens or (
                tok[:2] in ("0x", "0X") and _PREFIX_HEX_RE.fullmatch(tok) is not None
            ):
                continue
            if tok_len % 4 != 1 and "=" not in tok.rstrip("="):
                if tok in layer_tok_memo:
                    decoded = layer_tok_memo[tok]
                else:
                    decoded = _decode_base64_token(tok)
                    layer_tok_memo[tok] = decoded
            else:
                decoded = None
            if decoded is not None:
                cap_hit = _add(b64_cands, decoded, (m_start, m_end))
                if (
                    not cap_hit
                    and "=" not in tok
                    and tok_len >= 20
                    and len(decoded) >= 20
                    and decoded[-1].isalnum()
                ):
                    dec_low = decoded.lower()
                    if any(mk in dec_low for mk in _SECRET_PREFIX_MARKERS):
                        if _add(b64_cands, decoded[:-1], (m_start, m_end)) or _add(
                            b64_cands, decoded[:-2], (m_start, m_end)
                        ):
                            break
                if cap_hit:
                    break
                continue
            text_before = text[m_start - 1] if m_start > 0 else ""
            if (
                tok_len >= _MIN_MISALIGNED_B64_LEN
                or text_before == "\\"
                or "=" in tok
                or "/" in tok[:4]
                or "_" in tok[:4]
                or "-" in tok[:4]
            ):
                if decode_budget[0] <= 0:
                    span_cap_hit = True
                    break
                extra_mis: list[tuple[int, int, str]] = []
                mis = _decode_misaligned_b64_subtoken(
                    tok,
                    text_before,
                    extra_out=extra_mis,
                    decode_budget=decode_budget,
                )
                if decode_budget[0] <= 0 and mis is None:
                    span_cap_hit = True
                    break
                if mis is not None:
                    sub_s_off, sub_e_off, sub_dec = mis
                    max_e = max([sub_e_off, *(e2 for _, e2, _ in extra_mis)])
                    if _add(b64_cands, sub_dec, (m_start + sub_s_off, m_start + max_e)):
                        break
                    hit_cap = False
                    for _, _, alt_dec in extra_mis:
                        if _add(b64_cands, alt_dec, (m_start + sub_s_off, m_start + max_e)):
                            hit_cap = True
                            break
                    if hit_cap:
                        break
                    continue
            if "/" in tok and _HAS_16_NO_SLASH_RE.search(tok) is not None:
                for sub_match in _B64_SLASH_FREE_SUB_RE.finditer(tok):
                    sub_tok = sub_match.group(0)
                    if sub_tok in layer_tok_memo:
                        sub_dec = layer_tok_memo[sub_tok]
                    else:
                        sub_dec = _decode_base64_token(sub_tok)
                        layer_tok_memo[sub_tok] = sub_dec
                    if _add(
                        b64_cands,
                        sub_dec,
                        (m_start + sub_match.start(), m_start + sub_match.end()),
                    ):
                        break
                if len(b64_cands) > max_candidates:
                    break

    # 5. uuencode (0.2.4): runs of consecutive uu lines, with or without a "begin" header.
    if len(b64_cands) <= max_candidates and _UU_LINE_RE.search(masked) is not None:
        for run_start, run_end, uu_bytes in _iter_uu_runs(masked):
            uu_text = _validate_decoded_bytes(uu_bytes, min_len=4)
            if uu_text is None:
                runs = extract_embedded_utf8_runs(uu_bytes, min_run_len=8)
                uu_text = "\n".join(runs) if runs else None
            if _add(b64_cands, uu_text, (run_start, run_end)):
                break

    families = [f for f in (html_cands, url_cands, hex_cands, b64_cands) if f]
    total_unique = sum(len(f) for f in families)
    truncated = (
        span_cap_hit
        or total_unique > max_candidates
        or any(len(f) > max_candidates for f in families)
    )

    if not truncated:
        ordered_vals = [val for f in families for val in f]
    else:
        ordered_vals = []
        idx = 0
        while len(ordered_vals) < max_candidates:
            progressed = False
            for fam in families:
                if idx < len(fam):
                    ordered_vals.append(fam[idx])
                    progressed = True
                    if len(ordered_vals) >= max_candidates:
                        break
            if not progressed:
                break
            idx += 1

    return [(val, spans_by_val[val]) for val in ordered_vals], truncated


class CanonicalNormalizer:
    """Stage 1 normalizer handling Unicode obfuscation, NFKC, and bounded decoding."""

    def __init__(self, config: SanitizerConfig) -> None:
        self._config = config

    def normalize_surface(
        self, text: str, *, allow_large_input: bool = False
    ) -> tuple[
        str,
        str,
        bool,
        list[tuple[str, str]],
        list[tuple[str, str]],
        int,
        int,
        int,
        str | None,
    ]:
        """Run Stage 1 Unicode de-obfuscation, bounded NFKC, confusables, and skeleton views."""
        max_nfkc_chars = max(262_144, int(getattr(self._config, "max_scan_bytes", 2_097_152)))
        is_ascii = text.isascii()
        rlo_raw_pairs: list[tuple[str, str]] = []
        if is_ascii:
            stripped_surface = text
            nfkc_text, nfkc_exceeded = _bounded_nfkc(
                stripped_surface, max_chars=max_nfkc_chars, allow_large_input=allow_large_input
            )
            pre_decoded: list[tuple[str, str]] = []
            tags_count = 0
            zw_count = 0
            bidi_count = 0
        elif _INVISIBLE_CHAR_RE.search(text) is None:
            stripped_surface = text
            nfkc_text, nfkc_exceeded = _bounded_nfkc(
                stripped_surface, max_chars=max_nfkc_chars, allow_large_input=allow_large_input
            )
            pre_decoded = []
            tags_count = 0
            zw_count = 0
            bidi_count = 0
        else:
            (
                stripped_surface,
                pre_decoded,
                rlo_raw_pairs,
                tags_count,
                zw_count,
                bidi_count,
            ) = _scan_unicode_obfuscation(text)
            nfkc_text, nfkc_exceeded = _bounded_nfkc(
                stripped_surface, max_chars=max_nfkc_chars, allow_large_input=allow_large_input
            )

        confusable_text: str | None = None
        if not nfkc_text.isascii() and _CONFUSABLE_CHAR_RE.search(nfkc_text) is not None:
            cand_conf = nfkc_text.translate(_CONFUSABLE_TRANS)
            if cand_conf != nfkc_text:
                confusable_text = cand_conf
                pre_decoded.append(("confusables", confusable_text))

        skel_source = nfkc_text if nfkc_exceeded else stripped_surface
        if not skel_source.isascii() and (
            _has_skeleton_trigger(skel_source)
            or (
                skel_source is not nfkc_text
                and not nfkc_text.isascii()
                and _has_skeleton_trigger(nfkc_text)
            )
        ):
            skel = _make_diacritic_skeleton(
                skel_source, allow_large_input=allow_large_input
            )
            if skel and skel != nfkc_text and skel != confusable_text:
                pre_decoded.append(("skeleton", skel))

        return (
            stripped_surface,
            nfkc_text,
            nfkc_exceeded,
            pre_decoded,
            rlo_raw_pairs,
            tags_count,
            zw_count,
            bidi_count,
            confusable_text,
        )

    def normalize(
        self,
        text: str,
        *,
        skip_long_wrapped: bool = False,
        **_ignored_kwargs: Any,
    ) -> NormalizedBundle:
        """Normalize raw input text and perform bounded recursive de-obfuscation."""
        with embedded_stream_budget() as scope:
            bundle = self._normalize(text, skip_long_wrapped=skip_long_wrapped)
        if scope.stream_budget_exhausted and not bundle.depth_limit_exceeded:
            bundle = dataclasses.replace(bundle, depth_limit_exceeded=True)
        return bundle

    def _normalize(self, text: str, *, skip_long_wrapped: bool = False) -> NormalizedBundle:
        """Body of normalize(); runs with the embedded stream budget already set."""
        if not text:
            return NormalizedBundle(
                original="",
                stripped_surface="",
                nfkc_text="",
                decoded_views=(),
                unicode_tags_count=0,
                zero_width_count=0,
                bidi_override_count=0,
                depth_limit_exceeded=False,
                decoded_spans=(),
                unverified_root_spans=(),
            )

        is_ascii = text.isascii()
        has_indicator = (
            ("=" in text)
            or ("%" in text)
            or ("&" in text)
            or ("\\x" in text)
            or ("\\n" in text)
            or ("\\r" in text)
            or ("\\t" in text)
            or ("0x" in text)
            or ("0X" in text)
        )

        # Single-pass fast-path when text is pure ASCII without encoding indicators
        if (
            is_ascii
            and len(text) <= max(262_144, int(getattr(self._config, "max_scan_bytes", 2_097_152)))
            and not has_indicator
            and _UNPADDED_TOKEN_RE.search(text) is None
            and (
                len(text) < 20
                or _WRAPPED_B64_FAST_HINT_RE.search(text) is None
                or _WRAPPED_B64_CANDIDATE_RE.search(text) is None
            )
            and _UU_LINE_RE.search(text) is None
        ):
            return NormalizedBundle(
                original=text,
                stripped_surface=text,
                nfkc_text=text,
                decoded_views=(),
                unicode_tags_count=0,
                zero_width_count=0,
                bidi_override_count=0,
                depth_limit_exceeded=False,
                decoded_spans=(),
                unverified_root_spans=(),
            )

        (
            stripped_surface,
            nfkc_text,
            nfkc_exceeded,
            pre_decoded,
            rlo_raw_pairs,
            tags_count,
            zw_count,
            bidi_count,
            _,
        ) = self.normalize_surface(text, allow_large_input=False)

        if (
            not rlo_raw_pairs
            and not pre_decoded
            and not has_indicator
            and _UNPADDED_TOKEN_RE.search(nfkc_text) is None
            and (
                len(nfkc_text) < 20
                or _WRAPPED_B64_FAST_HINT_RE.search(nfkc_text) is None
                or _WRAPPED_B64_CANDIDATE_RE.search(nfkc_text) is None
            )
        ):
            return NormalizedBundle(
                original=text,
                stripped_surface=stripped_surface,
                nfkc_text=nfkc_text,
                decoded_views=(),
                unicode_tags_count=tags_count,
                zero_width_count=zw_count,
                bidi_override_count=bidi_count,
                depth_limit_exceeded=nfkc_exceeded,
                decoded_spans=(),
                unverified_root_spans=(),
            )

        decoded_spans: list[tuple[str, str]] = []
        seen_spans: set[tuple[str, str]] = set()
        root_spans_by_text: dict[str, list[str]] = {}
        children_by_text: dict[str, list[str]] = {}
        unverified_roots: list[str] = []
        unverified_set: set[str] = set()

        def _mark_unverified(roots: Iterable[str]) -> None:
            for root in roots:
                if root and root not in unverified_set:
                    unverified_set.add(root)
                    unverified_roots.append(root)

        def _record_span(root_span: str | None, decoded_text: str) -> None:
            if not root_span or root_span == decoded_text:
                return
            pair = (root_span, decoded_text)
            if pair not in seen_spans:
                seen_spans.add(pair)
                decoded_spans.append(pair)

        def _attach_provenance(node_text: str, new_roots: Iterable[str]) -> None:
            existing = root_spans_by_text.setdefault(node_text, [])
            added_roots: list[str] = []
            for root in new_roots:
                if root and root not in existing and root not in added_roots:
                    added_roots.append(root)
            if not added_roots:
                return
            queue = [node_text]
            visited_desc = {node_text}
            while queue:
                curr = queue.pop()
                curr_roots = root_spans_by_text.setdefault(curr, [])
                for root in added_roots:
                    if root not in curr_roots:
                        curr_roots.append(root)
                    _record_span(root, curr)
                for child in children_by_text.get(curr, ()):
                    if child not in visited_desc:
                        visited_desc.add(child)
                        queue.append(child)

        def _link_parent_child(parent_text: str, child_text: str) -> None:
            children = children_by_text.setdefault(parent_text, [])
            if child_text not in children:
                children.append(child_text)
            parent_roots = root_spans_by_text.get(parent_text, ())
            if parent_roots:
                _attach_provenance(child_text, parent_roots)

        rlo_root_spans: list[str] = []
        for raw_seg, rev_seg in rlo_raw_pairs:
            raw_nfkc, _ = _bounded_nfkc(raw_seg)
            if raw_nfkc and raw_nfkc in nfkc_text:
                _record_span(raw_nfkc, rev_seg)
                if raw_nfkc not in rlo_root_spans:
                    rlo_root_spans.append(raw_nfkc)

        decoded_views: list[tuple[str, str]] = list(pre_decoded)
        # Layer entries: (source_text, index_aligned_to_nfkc)
        current_layer: list[tuple[str, bool]] = [(nfkc_text, True)]
        seen: set[str] = {nfkc_text}
        for view_name, val in pre_decoded:
            seen.add(val)
            if view_name == "confusables" and len(val) == len(nfkc_text):
                current_layer.append((val, True))
            else:
                if view_name == "bidi_reversed" and len(rlo_root_spans) == 1:
                    _attach_provenance(val, rlo_root_spans)
                current_layer.append((val, False))

        max_depth = self._config.max_decode_depth
        max_bytes = self._config.max_decoded_bytes
        total_decoded_bytes = 0
        depth_limit_exceeded = nfkc_exceeded

        def _emit_companion(parent_cand: str, view_label: str, companion: str) -> bool:
            """Attach provenance and emit a normalized/unicode-deobfuscated companion view."""
            nonlocal total_decoded_bytes, depth_limit_exceeded
            if not companion or companion == parent_cand:
                return True
            _link_parent_child(parent_cand, companion)
            if companion in seen:
                return True
            comp_bytes = len(companion.encode("utf-8", errors="replace"))
            if total_decoded_bytes + comp_bytes > max_bytes:
                depth_limit_exceeded = True
                return False
            seen.add(companion)
            total_decoded_bytes += comp_bytes
            decoded_views.append((view_label, companion))
            next_layer.append((companion, False))
            return True

        def _check_unverified_tails(layer: list[tuple[str, bool]]) -> None:
            nonlocal depth_limit_exceeded
            for tail_idx, (tail_text, tail_aligned) in enumerate(layer):
                remaining, rem_truncated = _extract_candidates(
                    tail_text,
                    _MAX_CANDIDATES_PER_LAYER,
                    skip_long_wrapped=skip_long_wrapped and tail_idx == 0,
                )
                unseen_rem = [(rem, sl) for rem, sl in remaining if rem not in seen]
                if rem_truncated or unseen_rem:
                    depth_limit_exceeded = True
                    if tail_aligned:
                        for _, sl in unseen_rem:
                            _mark_unverified(nfkc_text[s:e] for s, e in sl)
                    else:
                        _mark_unverified(root_spans_by_text.get(tail_text, ()))

        if max_depth <= 0:
            _check_unverified_tails(current_layer)

        for depth in range(1, max_depth + 1):
            next_layer: list[tuple[str, bool]] = []
            primary_count = 0
            budget_hit = False
            cap_hit = False
            for src_idx, (source_text, index_aligned) in enumerate(current_layer):
                candidates, truncated = _extract_candidates(
                    source_text,
                    _MAX_CANDIDATES_PER_LAYER,
                    skip_long_wrapped=skip_long_wrapped and depth == 1 and src_idx == 0,
                )
                if truncated:
                    depth_limit_exceeded = True
                    if not index_aligned:
                        _mark_unverified(root_spans_by_text.get(source_text, ()))

                for cand_idx, (cand, span_list) in enumerate(candidates):
                    if index_aligned:
                        cand_roots = [nfkc_text[start:end] for start, end in span_list]
                    else:
                        cand_roots = list(root_spans_by_text.get(source_text, ()))
                        _link_parent_child(source_text, cand)

                    if cand in seen:
                        if index_aligned:
                            _attach_provenance(cand, cand_roots)
                        continue

                    if primary_count >= _MAX_CANDIDATES_PER_LAYER:
                        depth_limit_exceeded = True
                        cap_hit = True
                    else:
                        cand_bytes = len(cand.encode("utf-8", errors="replace"))
                        if total_decoded_bytes + cand_bytes > max_bytes:
                            depth_limit_exceeded = True
                            budget_hit = True

                    if cap_hit or budget_hit:
                        _mark_unverified(cand_roots)
                        for rem_cand, rem_spans in candidates[cand_idx + 1 :]:
                            if rem_cand not in seen:
                                if index_aligned:
                                    _mark_unverified(nfkc_text[s:e] for s, e in rem_spans)
                                else:
                                    _mark_unverified(cand_roots)
                        break

                    seen.add(cand)
                    total_decoded_bytes += cand_bytes
                    primary_count += 1
                    decoded_views.append((f"decoded_depth_{depth}", cand))
                    if index_aligned:
                        _attach_provenance(cand, cand_roots)
                    next_layer.append((cand, False))

                    if not cand.isascii():
                        has_invisibles = _INVISIBLE_CHAR_RE.search(cand) is not None
                        if has_invisibles:
                            (
                                sub_stripped,
                                sub_pre_decoded,
                                _,
                                sub_tags,
                                sub_zw,
                                sub_bidi,
                            ) = _scan_unicode_obfuscation(cand)
                            tags_count += sub_tags
                            zw_count += sub_zw
                            bidi_count += sub_bidi
                            norm_cand = _apply_nfkc_and_confusables(sub_stripped)
                            base_for_skel = sub_stripped
                            if not _emit_companion(cand, f"decoded_depth_{depth}", norm_cand):
                                _mark_unverified(cand_roots)
                                budget_hit = True
                            else:
                                for sub_view_name, sub_val in sub_pre_decoded:
                                    sub_label = f"decoded_depth_{depth}_{sub_view_name}"
                                    if not _emit_companion(cand, sub_label, sub_val):
                                        _mark_unverified(cand_roots)
                                        budget_hit = True
                                        break
                                    if not sub_val.isascii():
                                        norm_sub = _apply_nfkc_and_confusables(sub_val)
                                        if norm_sub != sub_val and not _emit_companion(
                                            cand, sub_label, norm_sub
                                        ):
                                            _mark_unverified(cand_roots)
                                            budget_hit = True
                                            break
                        else:
                            norm_cand = _apply_nfkc_and_confusables(cand)
                            base_for_skel = cand
                            if not _emit_companion(cand, f"decoded_depth_{depth}", norm_cand):
                                _mark_unverified(cand_roots)
                                budget_hit = True

                        if not budget_hit and not base_for_skel.isascii() and (
                            _has_skeleton_trigger(base_for_skel)
                            or (
                                base_for_skel is not norm_cand
                                and not norm_cand.isascii()
                                and _has_skeleton_trigger(norm_cand)
                            )
                        ):
                            skel_cand = _make_diacritic_skeleton(base_for_skel)
                            if skel_cand and skel_cand != cand and skel_cand != norm_cand:
                                if not _emit_companion(
                                    cand, f"decoded_depth_{depth}_skeleton", skel_cand
                                ):
                                    _mark_unverified(cand_roots)
                                    budget_hit = True

                        if budget_hit:
                            for rem_cand, rem_spans in candidates[cand_idx + 1 :]:
                                if rem_cand not in seen:
                                    if index_aligned:
                                        _mark_unverified(nfkc_text[s:e] for s, e in rem_spans)
                                    else:
                                        _mark_unverified(
                                            root_spans_by_text.get(source_text, ())
                                        )
                            break

                if budget_hit or cap_hit:
                    for rem_source, rem_aligned in current_layer[src_idx + 1 :]:
                        rem_cands, rem_trunc = _extract_candidates(
                            rem_source, _MAX_CANDIDATES_PER_LAYER
                        )
                        unseen_src = [(rc, rsl) for rc, rsl in rem_cands if rc not in seen]
                        if rem_trunc or unseen_src:
                            if rem_aligned:
                                for _, rsl in unseen_src:
                                    _mark_unverified(nfkc_text[s:e] for s, e in rsl)
                            else:
                                _mark_unverified(root_spans_by_text.get(rem_source, ()))
                    break

            if not next_layer:
                break

            if budget_hit or depth == max_depth:
                _check_unverified_tails(next_layer)
                if budget_hit:
                    break

            current_layer = next_layer

        return NormalizedBundle(
            original=text,
            stripped_surface=stripped_surface,
            nfkc_text=nfkc_text,
            decoded_views=tuple(decoded_views),
            unicode_tags_count=tags_count,
            zero_width_count=zw_count,
            bidi_override_count=bidi_count,
            depth_limit_exceeded=depth_limit_exceeded,
            decoded_spans=tuple(decoded_spans),
            unverified_root_spans=tuple(unverified_roots),
        )


__all__ = [
    "BIDI_ALL_CHARS",
    "CanonicalNormalizer",
    "FORMAT_CF_CHARS",
    "NormalizedBundle",
    "ZERO_WIDTH_CHARS",
    "_WRAPPED_B64_CANDIDATE_RE",
    "_decode_wrapped_base64",
    "extract_embedded_utf16_runs",
    "extract_embedded_utf32_runs",
    "extract_embedded_utf8_runs",
    "safe_html_unescape",
    "verify_audio_container",
    "verify_image_container",
    "verify_mcp_media_block",
]
