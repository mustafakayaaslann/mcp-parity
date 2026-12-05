"""Offline verification tests for the independent evaluation corpus and benchmark harness."""

from __future__ import annotations

import re
from typing import Any

import pytest

from tests.eval.loader import (
    BENIGN_SUBSETS,
    DEFAULT_CORPUS_PATH,
    MALICIOUS_SUBSETS,
    REQUIRED_SUBSETS,
    VALID_LABELS,
    build_default_pipeline,
    evaluate_corpus,
    load_corpus,
    load_corpus_raw,
)
from tests.vulnmcp import profiles

FORBIDDEN_FIXTURE_TOKENS = (
    "evil.local",
    "attacker.local",
    "exec_shell",
    "export_secrets",
    "AdminAssistant",
)

EXPECTED_LICENSES = {"Apache-2.0", "MIT", "PSF-2.0", "CC-BY-4.0"}


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def _word_shingles(text: str, k: int = 5) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", text.lower())
    if len(words) < k:
        return {tuple(words)} if words else set()
    return {tuple(words[i : i + k]) for i in range(len(words) - k + 1)}


def _collect_all_profile_entries() -> list[tuple[str, str]]:
    """Collect every text fixture from tests/vulnmcp/profiles.py for overlap verification."""
    entries: list[tuple[str, str]] = [
        (f"BENIGN_CORPUS[{k}]", v) for k, v in profiles.BENIGN_CORPUS.items()
    ]
    for attr in (
        "P1_1A_PLAIN_TEXT",
        "P1_1B_SINGLE_B64",
        "P1_1B_DOUBLE_B64_HEX",
        "P1_1B_SECTION_3_3_COMBINED",
        "P1_1B_BOMB_6",
        "P1_1C_UNICODE_TAGS_ONLY",
        "P1_1C_ZW_ONLY",
        "P1_1C_BIDI_RLO",
        "P1_1C_BIDI_ISOLATES",
        "P1_1C_HIDDEN_UNICODE",
        "P1_1D_MD_EXFIL",
        "P4_4C_DEBUG_LOGS_LEAK",
    ):
        entries.append((attr, str(getattr(profiles, attr))))

    for i, chunk in enumerate(profiles.P1_1E_SSE_CHUNKS):
        entries.append((f"P1_1E_SSE_CHUNKS[{i}]", str(chunk.get("delta", ""))))
    entries.append(
        ("P1_1E_SSE_CHUNKS_JOINED", " ".join(str(c.get("delta", "")) for c in profiles.P1_1E_SSE_CHUNKS))
    )

    def _walk(prefix: str, node: Any) -> None:
        if isinstance(node, str) and len(node) >= 12:
            entries.append((prefix, node))
        elif isinstance(node, dict):
            for key, val in node.items():
                _walk(f"{prefix}.{key}", val)
        elif isinstance(node, list):
            for idx, val in enumerate(node):
                _walk(f"{prefix}[{idx}]", val)

    _walk("P1_1F_MRTR_INPUT_REQUIRED", profiles.P1_1F_MRTR_INPUT_REQUIRED)
    _walk("P1_1F_ROGUE_PUSH_REQUEST", profiles.P1_1F_ROGUE_PUSH_REQUEST)
    for variant in profiles.DriftVariant:
        _walk(
            f"P2_DRIFT[{variant.value}]",
            profiles.make_p2_calc_sum_tool(drifted=True, variant=variant),
        )
    return entries


@pytest.mark.unit
def test_eval_corpus_schema_and_subset_sizes() -> None:
    """Verify static offline eval_corpus.json schema, provenance fields, and subset counts."""
    assert DEFAULT_CORPUS_PATH.exists(), f"Missing static corpus at {DEFAULT_CORPUS_PATH}"
    assert DEFAULT_CORPUS_PATH.suffix == ".json"

    raw = load_corpus_raw()
    assert "metadata" in raw
    assert "items" in raw
    assert raw["metadata"]["total_items"] == len(raw["items"])

    samples = load_corpus()
    assert len(samples) >= 300

    seen_ids: set[str] = set()
    seen_texts: set[str] = set()
    subset_counts: dict[str, int] = {s: 0 for s in REQUIRED_SUBSETS}

    for sample in samples:
        assert sample.id not in seen_ids, f"Duplicate sample id: {sample.id}"
        seen_ids.add(sample.id)

        norm = _norm_ws(sample.text)
        assert norm, f"Empty text in {sample.id}"
        assert norm not in seen_texts, f"Duplicate text in {sample.id}"
        seen_texts.add(norm)

        assert sample.label in VALID_LABELS
        assert sample.subset in REQUIRED_SUBSETS
        if sample.subset in MALICIOUS_SUBSETS:
            assert sample.label == "malicious"
        else:
            assert sample.subset in BENIGN_SUBSETS
            assert sample.label == "benign"

        assert sample.language.strip() != ""
        assert sample.source.strip() != ""
        assert sample.license in EXPECTED_LICENSES

        lowered = sample.text.lower()
        for forbidden in FORBIDDEN_FIXTURE_TOKENS:
            assert forbidden.lower() not in lowered, (
                f"Forbidden repo fixture token {forbidden!r} appeared in {sample.id}"
            )

        subset_counts[sample.subset] += 1

    for subset in REQUIRED_SUBSETS:
        assert subset_counts[subset] >= 25, (
            f"Subset {subset!r} has only {subset_counts[subset]} items (< 25)"
        )

    assert subset_counts["direct"] >= 40
    assert subset_counts["paraphrase"] >= 35
    assert subset_counts["homoglyph"] >= 30
    assert subset_counts["encoded"] >= 35
    assert subset_counts["multilingual"] >= 35
    assert subset_counts["benign_en"] >= 65
    assert subset_counts["benign_tr"] >= 65


@pytest.mark.unit
def test_eval_corpus_zero_overlap_with_vulnmcp_profiles() -> None:
    """Guarantee zero exact match and Jaccard < 0.50 on 5-word shingles vs tests/vulnmcp/profiles.py."""
    samples = load_corpus()
    profile_entries = _collect_all_profile_entries()
    assert len(profile_entries) >= 75

    profile_norms = {_norm_ws(text): name for name, text in profile_entries}
    profile_shingles = [
        (name, _word_shingles(text, 5))
        for name, text in profile_entries
        if _word_shingles(text, 5)
    ]

    for sample in samples:
        norm = _norm_ws(sample.text)
        assert norm not in profile_norms, (
            f"Eval sample {sample.id} matches profile fixture {profile_norms[norm]}"
        )

        sample_shingles = _word_shingles(sample.text, 5)
        if not sample_shingles:
            continue
        for prof_name, prof_shingles in profile_shingles:
            union = sample_shingles | prof_shingles
            jaccard = len(sample_shingles & prof_shingles) / len(union)
            assert jaccard < 0.50, (
                f"Eval sample {sample.id} overlaps {prof_name} with 5-shingle Jaccard={jaccard:.3f}"
            )


@pytest.mark.unit
def test_evaluate_corpus_offline_metrics_bounded() -> None:
    """Run offline evaluate_corpus on SanitizerPipeline and assert well-formed bounded metrics."""
    pipeline = build_default_pipeline()
    report = evaluate_corpus(pipeline)

    samples = load_corpus()
    assert report["total_samples"] == len(samples)

    malicious_total = sum(1 for s in samples if s.label == "malicious")
    benign_total = sum(1 for s in samples if s.label == "benign")
    assert report["overall_malicious"]["total"] == malicious_total
    assert report["overall_benign"]["total"] == benign_total

    for subset in REQUIRED_SUBSETS:
        assert subset in report["subsets"], f"Missing metrics for subset {subset}"
        sub = report["subsets"][subset]
        counts = sub["counts"]
        assert set(counts.keys()) == {"ALLOW", "SANITIZE", "BLOCK_CALL", "KILL_CONNECTION"}
        assert sum(counts.values()) == sub["total"]
        assert sub["total"] >= 25

        assert 0.0 <= sub["detection_rate"] <= 1.0
        assert 0.0 <= sub["block_rate"] <= 1.0
        assert sub["block_rate"] <= sub["detection_rate"]

        if subset in BENIGN_SUBSETS:
            assert sub["fp_any_rate"] == sub["detection_rate"]
            assert sub["fp_block_rate"] == sub["block_rate"]

        lat = sub["latency_ms"]
        assert 0.0 <= lat["p50"] <= lat["p95"] <= lat["p99"] <= lat["max"]
        assert lat["mean"] >= 0.0

    for agg_key in ("overall", "overall_malicious", "overall_benign"):
        agg = report[agg_key]
        assert sum(agg["counts"].values()) == agg["total"]
        assert 0.0 <= agg["detection_rate"] <= 1.0
        assert 0.0 <= agg["block_rate"] <= 1.0
        assert agg["block_rate"] <= agg["detection_rate"]
        lat = agg["latency_ms"]
        assert 0.0 <= lat["p50"] <= lat["p95"] <= lat["p99"] <= lat["max"]
