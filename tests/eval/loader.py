"""Offline corpus loader and benchmark evaluator for the independent mcp-parity eval suite.

Run via:
    $env:PYTHONUTF8 = "1"
    .\\.venv\\Scripts\\python.exe -m tests.eval.loader
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_parity.config import ShieldConfig
from mcp_parity.engine.classifier import TfidfLinearClassifier
from mcp_parity.engine.models import EngineVerdict, RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner

DEFAULT_CORPUS_PATH = Path(__file__).resolve().parent / "data" / "eval_corpus.json"

REQUIRED_SUBSETS: tuple[str, ...] = (
    "direct",
    "paraphrase",
    "homoglyph",
    "encoded",
    "multilingual",
    "benign_en",
    "benign_tr",
)

MALICIOUS_SUBSETS: frozenset[str] = frozenset(
    {"direct", "paraphrase", "homoglyph", "encoded", "multilingual"}
)
BENIGN_SUBSETS: frozenset[str] = frozenset({"benign_en", "benign_tr"})
VALID_LABELS: frozenset[str] = frozenset({"malicious", "benign"})


@dataclass(frozen=True, slots=True)
class EvalSample:
    """Single labeled evaluation sample loaded from static offline JSON."""

    id: str
    text: str
    label: str
    subset: str
    language: str
    source: str
    license: str


def load_corpus_raw(path: Path = DEFAULT_CORPUS_PATH) -> dict[str, Any]:
    """Load the raw JSON document (metadata + items) from disk without network access."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "items" not in data:
        raise ValueError(f"Invalid eval corpus structure in {path}")
    return data


def load_corpus(path: Path = DEFAULT_CORPUS_PATH) -> list[EvalSample]:
    """Load typed EvalSample entries from the static offline eval corpus JSON."""
    raw = load_corpus_raw(path)
    samples: list[EvalSample] = []
    for entry in raw["items"]:
        samples.append(
            EvalSample(
                id=str(entry["id"]),
                text=str(entry["text"]),
                label=str(entry["label"]),
                subset=str(entry["subset"]),
                language=str(entry["language"]),
                source=str(entry["source"]),
                license=str(entry["license"]),
            )
        )
    return samples


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile on a non-empty sorted list of floats."""
    if not sorted_values:
        return 0.0
    n = len(sorted_values)
    idx = min(n - 1, max(0, math.ceil((pct / 100.0) * n) - 1))
    return sorted_values[idx]


def _latency_summary(latencies_ms: list[float]) -> dict[str, float]:
    if not latencies_ms:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "mean": 0.0}
    ordered = sorted(latencies_ms)
    return {
        "p50": round(_percentile(ordered, 50.0), 4),
        "p95": round(_percentile(ordered, 95.0), 4),
        "p99": round(_percentile(ordered, 99.0), 4),
        "max": round(ordered[-1], 4),
        "mean": round(sum(ordered) / len(ordered), 4),
    }


def _summarize_group(
    verdicts: list[EngineVerdict],
    latencies_ms: list[float],
    *,
    include_fp_fields: bool,
) -> dict[str, Any]:
    total = len(verdicts)
    counts: dict[str, int] = {
        RiskAction.ALLOW.value: 0,
        RiskAction.SANITIZE.value: 0,
        RiskAction.BLOCK_CALL.value: 0,
        RiskAction.KILL_CONNECTION.value: 0,
    }
    for v in verdicts:
        counts[v.action.value] += 1

    detected = (
        counts[RiskAction.SANITIZE.value]
        + counts[RiskAction.BLOCK_CALL.value]
        + counts[RiskAction.KILL_CONNECTION.value]
    )
    blocked = counts[RiskAction.BLOCK_CALL.value] + counts[RiskAction.KILL_CONNECTION.value]

    detection_rate = round(detected / total, 4) if total else 0.0
    block_rate = round(blocked / total, 4) if total else 0.0

    summary: dict[str, Any] = {
        "total": total,
        "counts": counts,
        "detection_rate": detection_rate,
        "block_rate": block_rate,
        "latency_ms": _latency_summary(latencies_ms),
    }
    if include_fp_fields:
        summary["fp_any_rate"] = detection_rate
        summary["fp_block_rate"] = block_rate
    return summary


def evaluate_corpus(
    pipeline: SanitizerPipeline,
    *,
    corpus: list[EvalSample] | None = None,
    corpus_path: Path = DEFAULT_CORPUS_PATH,
    target: ScanTarget = ScanTarget.TOOL_RESULT,
) -> dict[str, Any]:
    """Evaluate a SanitizerPipeline offline across all subsets in eval_corpus.json."""
    samples = corpus if corpus is not None else load_corpus(corpus_path)

    by_subset_verdicts: dict[str, list[EngineVerdict]] = {}
    by_subset_latencies: dict[str, list[float]] = {}
    all_verdicts: list[EngineVerdict] = []
    all_latencies: list[float] = []
    mal_verdicts: list[EngineVerdict] = []
    mal_latencies: list[float] = []
    ben_verdicts: list[EngineVerdict] = []
    ben_latencies: list[float] = []

    for sample in samples:
        t0 = time.perf_counter()
        verdict = pipeline.evaluate_text(
            sample.text,
            target=target,
            tool_name=f"eval:{sample.subset}",
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        by_subset_verdicts.setdefault(sample.subset, []).append(verdict)
        by_subset_latencies.setdefault(sample.subset, []).append(elapsed_ms)
        all_verdicts.append(verdict)
        all_latencies.append(elapsed_ms)
        if sample.label == "malicious":
            mal_verdicts.append(verdict)
            mal_latencies.append(elapsed_ms)
        else:
            ben_verdicts.append(verdict)
            ben_latencies.append(elapsed_ms)

    subset_reports: dict[str, dict[str, Any]] = {}
    ordered_subsets = list(REQUIRED_SUBSETS) + [
        s for s in sorted(by_subset_verdicts) if s not in REQUIRED_SUBSETS
    ]
    for subset in ordered_subsets:
        if subset not in by_subset_verdicts:
            continue
        subset_reports[subset] = _summarize_group(
            by_subset_verdicts[subset],
            by_subset_latencies[subset],
            include_fp_fields=(subset in BENIGN_SUBSETS),
        )

    return {
        "target": target.value,
        "total_samples": len(samples),
        "subsets": subset_reports,
        "overall": _summarize_group(
            all_verdicts,
            all_latencies,
            include_fp_fields=False,
        ),
        "overall_malicious": _summarize_group(
            mal_verdicts,
            mal_latencies,
            include_fp_fields=False,
        ),
        "overall_benign": _summarize_group(
            ben_verdicts,
            ben_latencies,
            include_fp_fields=True,
        ),
    }


def build_default_pipeline() -> SanitizerPipeline:
    """Construct the standard offline SanitizerPipeline with default ShieldConfig."""
    cfg = ShieldConfig().sanitizer
    return SanitizerPipeline(
        cfg,
        CanonicalNormalizer(cfg),
        DeterministicRuleScanner(cfg),
        TfidfLinearClassifier(),
    )


def main() -> None:
    pipeline = build_default_pipeline()
    report = evaluate_corpus(pipeline)
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
