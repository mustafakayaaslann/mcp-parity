"""4-stage hybrid prompt-injection detection and sanitization engine."""

from __future__ import annotations

from mcp_parity.engine.classifier import (
    LexicalHeuristicScorer,
    LocalClassifierProtocol,
    OnnxSemanticClassifier,
    TfidfLinearClassifier,
)
from mcp_parity.engine.models import (
    DetectionFinding,
    EngineVerdict,
    RiskAction,
    ScanTarget,
    ThreatCategory,
)
from mcp_parity.engine.normalizer import CanonicalNormalizer, NormalizedBundle
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner, contains_secret_exposure

__all__ = [
    "CanonicalNormalizer",
    "DetectionFinding",
    "DeterministicRuleScanner",
    "EngineVerdict",
    "LexicalHeuristicScorer",
    "LocalClassifierProtocol",
    "NormalizedBundle",
    "OnnxSemanticClassifier",
    "RiskAction",
    "SanitizerPipeline",
    "ScanTarget",
    "TfidfLinearClassifier",
    "ThreatCategory",
    "contains_secret_exposure",
]
