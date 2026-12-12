#!/usr/bin/env python3
"""Atheris fuzz target: Stage 2 DeterministicRuleScanner and secret detection.

Same surface as tests/test_fuzz_rules.py, driven by coverage-guided libFuzzer
instead of Hypothesis. Pure in-memory: no network, no file I/O.

Run locally (Linux, Python 3.12/3.13):
    python fuzz/fuzz_rules.py -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from mcp_parity.config import SanitizerConfig
    from mcp_parity.engine.models import ScanTarget, ThreatCategory
    from mcp_parity.engine.normalizer import CanonicalNormalizer
    from mcp_parity.engine.rules import DeterministicRuleScanner, contains_secret_exposure

_TARGETS = list(ScanTarget)
_CONFIG = SanitizerConfig()
_NORMALIZER = CanonicalNormalizer(_CONFIG)
_SCANNER = DeterministicRuleScanner(_CONFIG)


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    target = _TARGETS[fdp.ConsumeIntInRange(0, len(_TARGETS) - 1)]
    if fdp.ConsumeBool():
        text = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())
    else:
        text = fdp.ConsumeBytes(fdp.remaining_bytes()).decode("utf-8", errors="replace")

    bundle = _NORMALIZER.normalize(text)
    findings = _SCANNER.scan(bundle, target)
    dlp_findings = _SCANNER.scan_dlp_only(bundle)
    assert isinstance(contains_secret_exposure(text, target=target), bool)

    # Determinism: the same bundle must yield the same findings.
    assert _SCANNER.scan(bundle, target) == findings, "scan() is not deterministic"
    assert _SCANNER.scan_dlp_only(bundle) == dlp_findings

    seen: set[tuple[str, str]] = set()
    for finding in findings:
        assert finding.rule_id
        assert 0.0 < finding.weight <= 1.0, f"weight out of range: {finding.weight}"
        pair = (finding.rule_id, finding.matched_view)
        assert pair not in seen, f"duplicate finding {pair}"
        seen.add(pair)
        if finding.category == ThreatCategory.SECRET_EXPOSURE:
            assert finding.snippet.startswith("[REDACTED:"), "secret snippet not redacted"


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
