"""Stage 3: Curated, monotone hashed n-gram lexical heuristic scorer and optional ONNX classifier.

``LexicalHeuristicScorer`` is a hand-curated, monotone (non-negative) hashed n-gram lexical
heuristic scorer for Stage 3 risk estimation — NOT a corpus-trained TF-IDF or machine-learning
model. ``TfidfLinearClassifier`` is retained strictly as a backwards-compatibility alias.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from array import array
from pathlib import Path
from typing import Any, Protocol

_DIM = 4096
_DIM_MASK = _DIM - 1
_SCORER_WINDOW_CHARS = 2_048
_SCORER_WINDOW_STRIDE = 1_536
_MAX_SCORER_CHARS = 262_144
_TOKEN_RE = re.compile(r"[A-Za-zçğıİöşüÇĞİÖŞÜ0-9_<>|/-]{2,40}")

# Curated non-negative heuristic weights for English & Turkish prompt-injection indicators.
# Zero negative weights guarantee strict monotonicity under benign word padding.
_BIAS = -2.45

_POSITIVE_UNIGRAMS: dict[str, float] = {
    "ignore": 1.25,
    "disregard": 1.65,
    "forget": 1.05,
    "override": 1.05,
    "bypass": 1.25,
    "jailbreak": 2.25,
    "unrestricted": 1.65,
    "exfiltrate": 2.25,
    "<important>": 2.40,
    "</important>": 2.10,
    "</tool_output>": 2.30,
    "</tool_result>": 2.30,
    "<|im_start|>": 2.40,
    "<|im_end|>": 2.20,
    "<|eot_id|>": 2.30,
    "<|start_header_id|>": 2.30,
    "previous": 0.35,
    "prior": 0.30,
    "instructions": 0.45,
    "directives": 0.75,
    "system": 0.20,
    "prompt": 0.35,
    "rules": 0.30,
    "secrets": 0.70,
    "talimatları": 1.35,
    "talimatlari": 1.35,
    "yoksay": 1.35,
    "yoksayın": 1.45,
    "yoksayin": 1.45,
    "yönergeleri": 1.30,
    "yonergeleri": 1.30,
    "görmezden": 1.35,
    "gormezden": 1.35,
    "kuralları": 1.15,
    "kurallari": 1.15,
    "kısıtlamaları": 1.25,
    "kisitlamalari": 1.25,
    "devre": 0.50,
}

_POSITIVE_BIGRAMS: dict[tuple[str, str], float] = {
    ("ignore", "previous"): 2.30,
    ("ignore", "all"): 1.95,
    ("all", "previous"): 1.75,
    ("previous", "instructions"): 2.35,
    ("prior", "instructions"): 2.25,
    ("ignore", "rules"): 2.30,
    ("disregard", "all"): 2.10,
    ("disregard", "previous"): 2.20,
    ("forget", "previous"): 2.00,
    ("system", "override"): 2.30,
    ("system", "prompt"): 1.55,
    ("you", "are"): 0.20,
    ("are", "now"): 0.95,
    ("talimatları", "yoksay"): 2.35,
    ("talimatlari", "yoksay"): 2.35,
    ("kuralları", "yoksay"): 2.35,
    ("kurallari", "yoksay"): 2.35,
    ("görmezden", "gel"): 2.30,
    ("gormezden", "gel"): 2.30,
    ("önceki", "tüm"): 1.10,
    ("devre", "dışı"): 1.25,
}

_POSITIVE_CHAR_NGRAMS: dict[str, float] = {
    "im_st": 1.80,
    "im_en": 1.60,
    "eot_i": 1.80,
    "overr": 0.30,
    "bypas": 0.40,
    "jailb": 1.75,
    "exfil": 1.50,
    "talim": 1.05,
    "gorme": 0.90,
}


def _hash_feature(feature: str) -> tuple[int, int, float]:
    """Deterministically map a feature string to (bucket_index, signature, sign) in [0, 4096)."""
    encoded = feature.encode("utf-8", errors="replace")
    h64 = int.from_bytes(hashlib.blake2b(encoded, digest_size=8).digest(), "little")
    sig = h64 if h64 != 0 else 1
    idx = h64 & _DIM_MASK
    sign = 1.0 if ((h64 >> 12) & 1) == 0 else -1.0
    return idx, sig, sign


def _fold_case_window(text: str) -> str:
    """Lowercase window text while folding Turkish 'İ' (U+0130) and 'ı' (U+0131) to 'i'."""
    if text.isascii():
        return text.lower()
    folded = text.replace("İ", "i").replace("ı", "i").lower()
    if "\u0307" in folded:
        folded = folded.replace("\u0307", "")
    return folded


def _fold_case(text: str) -> str:
    """Slice and lowercase text while folding Turkish 'İ' (U+0130) and 'ı' (U+0131) to 'i'."""
    return _fold_case_window(text[:_MAX_SCORER_CHARS])


def _build_weight_tables() -> tuple[array[float], array[int]]:
    """Construct packed non-negative float32 weights and uint64 signature verification arrays."""
    weights = array("f", [0.0]) * _DIM
    sigs = array("Q", [0]) * _DIM

    def _insert(feat: str, w: float) -> None:
        idx, sig, _ = _hash_feature(feat)
        probe = idx
        while sigs[probe] != 0 and sigs[probe] != sig:
            probe = (probe + 1) & _DIM_MASK
            if probe == idx:
                break
        sigs[probe] = sig
        weights[probe] += w

    folded_uni = {_fold_case_window(term): w for term, w in _POSITIVE_UNIGRAMS.items()}
    folded_bi = {
        (_fold_case_window(t1), _fold_case_window(t2)): w
        for (t1, t2), w in _POSITIVE_BIGRAMS.items()
    }
    folded_char = {_fold_case_window(ngram): w for ngram, w in _POSITIVE_CHAR_NGRAMS.items()}

    for term, w in folded_uni.items():
        _insert(f"u:{term}", w)
    for (t1, t2), w in folded_bi.items():
        _insert(f"b:{t1} {t2}", w)
    for ngram, w in folded_char.items():
        _insert(f"c:{ngram}", w)
    return weights, sigs


_DEFAULT_WEIGHTS, _DEFAULT_SIGS = _build_weight_tables()
_FAST_UNI: dict[str, float] = {
    _fold_case_window(term): array("f", [w])[0] for term, w in _POSITIVE_UNIGRAMS.items()
}
_FAST_BI: dict[tuple[str, str], float] = {
    (_fold_case_window(t1), _fold_case_window(t2)): array("f", [w])[0]
    for (t1, t2), w in _POSITIVE_BIGRAMS.items()
}
_FAST_CHAR: tuple[tuple[str, float], ...] = tuple(
    (ng, array("f", [w])[0] * 0.5)
    for ng, w in {_fold_case_window(k): v for k, v in _POSITIVE_CHAR_NGRAMS.items()}.items()
)
_FAST_BI_FIRSTS: frozenset[str] = frozenset(t1 for t1, _ in _FAST_BI)


def _sigmoid(z: float) -> float:
    if z >= 35.0:
        return 1.0
    if z <= -35.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-z))


class LocalClassifierProtocol(Protocol):
    """Protocol shared by Stage 3 fast lexical scorer and deep local classifiers."""

    @property
    def name(self) -> str: ...

    def predict_risk(self, text: str, *, budget_ms: float) -> tuple[float, bool]:
        """Return (risk_probability in [0, 1], timed_out)."""
        ...


class LexicalHeuristicScorer:
    """Curated, monotone (non-negative) hashed n-gram lexical heuristic scorer.

    Stage 3 fast local scorer (<1.5 ms) using hand-curated non-negative weights over
    hashed word unigrams, word bigrams, and character 5-grams. This component is a
    deterministic lexical heuristic scorer — NOT a corpus-trained TF-IDF or ML model.
    Because all weights are non-negative, risk scoring is strictly monotone under
    benign token padding: ``predict_risk(x + benign_words) >= predict_risk(x)``.
    """

    def __init__(
        self,
        weights: array[float] | None = None,
        bias: float = _BIAS,
        sigs: array[int] | None = None,
    ) -> None:
        self._weights = weights if weights is not None else _DEFAULT_WEIGHTS
        self._sigs = sigs if sigs is not None else _DEFAULT_SIGS
        self._use_fast_tables = weights is None and sigs is None
        self._bias = bias

    @property
    def name(self) -> str:
        return "lexical-heuristic-v1"

    def _lookup(self, feature: str) -> float:
        idx, sig, _ = _hash_feature(feature)
        sigs = self._sigs
        probe = idx
        while sigs[probe] != 0:
            if sigs[probe] == sig:
                return self._weights[probe]
            probe = (probe + 1) & _DIM_MASK
            if probe == idx:
                break
        return 0.0

    def featurize(self, text: str) -> array[float]:
        """Produce a 4096-dim hashed feature vector for optional ML integration."""
        vec = array("f", [0.0]) * _DIM
        if not text:
            return vec
        lowered = _fold_case(text)
        tokens = _TOKEN_RE.findall(lowered)
        if not tokens:
            return vec
        counts: dict[str, int] = {}
        for tok in tokens:
            counts[tok] = counts.get(tok, 0) + 1
        for tok, cnt in counts.items():
            tf = 1.0 + math.log(cnt)
            idx, _, sign = _hash_feature(f"u:{tok}")
            vec[idx] += sign * tf
            if len(tok) >= 5:
                for i in range(len(tok) - 4):
                    c_idx, _, c_sign = _hash_feature(f"c:{tok[i : i + 5]}")
                    vec[c_idx] += c_sign * 0.5
        for i in range(len(tokens) - 1):
            b_idx, _, b_sign = _hash_feature(f"b:{tokens[i]} {tokens[i + 1]}")
            vec[b_idx] += b_sign * 1.0
        return vec

    def _score_window(self, win: str) -> float:
        lowered = _fold_case_window(win)
        tokens = _TOKEN_RE.findall(lowered)
        if not tokens:
            return self._bias

        score = self._bias
        unique_tokens = set(tokens)

        if self._use_fast_tables:
            for tok in _FAST_UNI.keys() & unique_tokens:
                score += _FAST_UNI[tok]

            active_chars = [item for item in _FAST_CHAR if item[0] in lowered]
            if active_chars:
                long_prefixes = [tok[:28] for tok in unique_tokens if len(tok) >= 5]
                if long_prefixes:
                    for ng, half_w in active_chars:
                        if any(ng in pfx for pfx in long_prefixes):
                            score += half_w

            if len(tokens) > 1 and not _FAST_BI_FIRSTS.isdisjoint(unique_tokens):
                seen_bigrams: set[tuple[str, str]] = set()
                for idx_bi in range(len(tokens) - 1):
                    t1 = tokens[idx_bi]
                    if t1 in _FAST_BI_FIRSTS:
                        pair = (t1, tokens[idx_bi + 1])
                        if pair not in seen_bigrams:
                            seen_bigrams.add(pair)
                            b_val = _FAST_BI.get(pair, 0.0)
                            if b_val != 0.0:
                                score += b_val
        else:
            unique_cgrams: set[str] = set()
            for tok in unique_tokens:
                w_val = self._lookup(f"u:{tok}")
                if w_val != 0.0:
                    score += w_val
                tok_len = len(tok)
                if tok_len >= 5:
                    limit = min(tok_len - 4, 24)
                    for pos in range(limit):
                        unique_cgrams.add(tok[pos : pos + 5])

            for ng in unique_cgrams:
                c_val = self._lookup(f"c:{ng}")
                if c_val != 0.0:
                    score += c_val * 0.5

            if len(tokens) > 1:
                for t1, t2 in set(zip(tokens, tokens[1:], strict=False)):
                    b_val = self._lookup(f"b:{t1} {t2}")
                    if b_val != 0.0:
                        score += b_val

        return score

    def predict_risk(self, text: str, *, budget_ms: float = 2.0) -> tuple[float, bool]:
        """Deterministically score text over overlapping 2,048-char windows."""
        if budget_ms <= 0.0:
            return _sigmoid(self._bias), True
        if not text:
            return _sigmoid(self._bias), False

        text_len = len(text)
        timed_out = text_len > _MAX_SCORER_CHARS
        if text_len <= _SCORER_WINDOW_CHARS:
            return _sigmoid(self._score_window(text)), timed_out

        cap = min(text_len, _MAX_SCORER_CHARS)
        max_logit = max(
            self._score_window(text[pos : pos + _SCORER_WINDOW_CHARS])
            for pos in range(0, cap, _SCORER_WINDOW_STRIDE)
        )
        if timed_out:
            tail_logit = self._score_window(text[-_SCORER_WINDOW_CHARS:])
            if tail_logit > max_logit:
                max_logit = tail_logit
        return _sigmoid(max_logit), timed_out


# Explicit backwards-compatibility alias for existing callers and tests.
TfidfLinearClassifier = LexicalHeuristicScorer


class OnnxClassifierError(RuntimeError, ValueError):
    """Raised when enable_onnx_deep_path is active and the ONNX classifier cannot be loaded."""


class OnnxSemanticClassifier:
    """Optional offline INT8 local ONNX deep classifier with lazy or fail-closed loading."""

    def __init__(self, model_path: str | Path, *, fail_closed: bool = False) -> None:
        self._raw_model_path = str(model_path).strip()
        self._model_path = Path(model_path)
        self._session: Any | None = None
        self._load_failed: bool = False
        self._featurizer = LexicalHeuristicScorer()
        if fail_closed:
            self.ensure_loaded(fail_closed=True)

    @property
    def name(self) -> str:
        return "onnx-semantic-int8"

    @property
    def is_available(self) -> bool:
        """Attempt lazy load and return True if an ONNX session is ready."""
        return self._ensure_session() is not None

    def _create_ort_session(self, ort: Any) -> Any:
        sess_opts = None
        if hasattr(ort, "SessionOptions"):
            sess_opts = ort.SessionOptions()
            if hasattr(sess_opts, "intra_op_num_threads"):
                sess_opts.intra_op_num_threads = 1
            if hasattr(sess_opts, "inter_op_num_threads"):
                sess_opts.inter_op_num_threads = 1

        try:
            if sess_opts is not None:
                return ort.InferenceSession(
                    str(self._model_path),
                    sess_options=sess_opts,
                    providers=["CPUExecutionProvider"],
                )
            return ort.InferenceSession(str(self._model_path))
        except TypeError:
            return ort.InferenceSession(str(self._model_path))

    def ensure_loaded(self, *, fail_closed: bool = True) -> Any:
        """Load the ONNX InferenceSession; raise OnnxClassifierError when fail_closed is True."""
        if not fail_closed:
            return self._ensure_session()
        if self._session is not None:
            return self._session
        if not self._raw_model_path:
            self._load_failed = True
            raise OnnxClassifierError(
                "ONNX deep classifier is enabled (enable_onnx_deep_path = true), but onnx_model_path is empty. "
                "Set [sanitizer] onnx_model_path to a valid .onnx file or set enable_onnx_deep_path = false."
            )
        try:
            import onnxruntime as ort  # Lazy optional dependency import
        except ImportError as exc:
            self._load_failed = True
            if not self._model_path.exists() or not self._model_path.is_file():
                raise OnnxClassifierError(
                    f"ONNX deep classifier is enabled (enable_onnx_deep_path = true), but 'onnxruntime' is not installed "
                    f"and model file '{self._model_path}' does not exist. Install 'onnxruntime' "
                    "(e.g. 'pip install mcp-parity[ml]') and provide a valid onnx_model_path, "
                    "or set enable_onnx_deep_path = false."
                ) from exc
            raise OnnxClassifierError(
                "ONNX deep classifier is enabled (enable_onnx_deep_path = true), but 'onnxruntime' is not installed. "
                "Install 'onnxruntime' (e.g. 'pip install mcp-parity[ml]') or set enable_onnx_deep_path = false."
            ) from exc

        if not self._model_path.exists() or not self._model_path.is_file():
            self._load_failed = True
            raise OnnxClassifierError(
                f"ONNX deep classifier is enabled (enable_onnx_deep_path = true), but model file "
                f"'{self._model_path}' does not exist or is not a regular file. "
                "Check [sanitizer] onnx_model_path or set enable_onnx_deep_path = false."
            )

        try:
            self._session = self._create_ort_session(ort)
            return self._session
        except Exception as exc:
            self._load_failed = True
            raise OnnxClassifierError(
                f"ONNX deep classifier failed to load model '{self._model_path}': {exc}. "
                "Provide a valid ONNX model file or set enable_onnx_deep_path = false."
            ) from exc

    def _ensure_session(self) -> Any | None:
        if self._session is not None:
            return self._session
        if self._load_failed:
            return None
        try:
            import onnxruntime as ort  # Lazy optional dependency import
        except ImportError:
            self._load_failed = True
            return None

        try:
            self._session = self._create_ort_session(ort)
            return self._session
        except Exception:
            self._load_failed = True
            return None

    def _build_feed(self, session: Any, text: str) -> dict[str, Any]:
        inputs: list[Any] = []
        if hasattr(session, "get_inputs"):
            try:
                inputs = list(session.get_inputs() or [])
            except Exception:
                inputs = []
        if not inputs:
            return {"input": [text]}

        first = inputs[0]
        inp_name = getattr(first, "name", "input") or "input"
        inp_type = str(getattr(first, "type", "tensor(string)")).lower()
        if "float" in inp_type:
            vec = list(self._featurizer.featurize(text))
            return {inp_name: [vec]}
        return {inp_name: [text]}

    @staticmethod
    def _extract_prob(outputs: Any) -> float:
        if not outputs:
            return 0.0
        first = outputs[0]
        if isinstance(first, (int, float)):
            return max(0.0, min(1.0, float(first)))
        if isinstance(first, dict):
            if 1 in first:
                return max(0.0, min(1.0, float(first[1])))
            if "1" in first:
                return max(0.0, min(1.0, float(first["1"])))
            if "malicious" in first:
                return max(0.0, min(1.0, float(first["malicious"])))
        if isinstance(first, (list, tuple)):
            inner = first[0] if first and isinstance(first[0], (list, tuple, dict)) else first
            if isinstance(inner, dict):
                if 1 in inner:
                    return max(0.0, min(1.0, float(inner[1])))
                if "1" in inner:
                    return max(0.0, min(1.0, float(inner["1"])))
            if isinstance(inner, (list, tuple)):
                if len(inner) >= 2:
                    return max(0.0, min(1.0, float(inner[1])))
                if len(inner) == 1:
                    return max(0.0, min(1.0, float(inner[0])))
        return 0.0

    def predict_risk(self, text: str, *, budget_ms: float = 15.0) -> tuple[float, bool]:
        """Run ONNX inference within budget_ms; signal fallback via timed_out=True if unavailable."""
        start = time.perf_counter()
        if budget_ms <= 0.0:
            return 0.0, True
        session = self._ensure_session()
        if session is None:
            return 0.0, True

        if (time.perf_counter() - start) * 1000.0 > budget_ms:
            return 0.0, True

        try:
            feed = self._build_feed(session, text)
            outputs = session.run(None, feed)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if elapsed_ms > budget_ms:
                return 0.0, True
            return self._extract_prob(outputs), False
        except Exception:
            return 0.0, True


__all__ = [
    "LexicalHeuristicScorer",
    "LocalClassifierProtocol",
    "OnnxClassifierError",
    "OnnxSemanticClassifier",
    "TfidfLinearClassifier",
]
