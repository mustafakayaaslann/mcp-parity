"""Pydantic data models for the 4-stage detection and sanitization engine."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class RiskAction(StrEnum):
    """Action selected by the sanitizer pipeline."""

    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    BLOCK_CALL = "BLOCK_CALL"
    KILL_CONNECTION = "KILL_CONNECTION"


class ScanTarget(StrEnum):
    """Protocol surface being evaluated by the sanitizer engine."""

    TOOL_DESCRIPTION = "TOOL_DESCRIPTION"
    TOOL_CALL_ARGS = "TOOL_CALL_ARGS"
    TOOL_RESULT = "TOOL_RESULT"
    RESOURCE_CONTENT = "RESOURCE_CONTENT"
    MRTR_PAYLOAD = "MRTR_PAYLOAD"


class ThreatCategory(StrEnum):
    """Threat taxonomy mapped to OWASP MCP Top 10 and runtime attack vectors."""

    INJECTION_ROLE_OVERRIDE = "INJECTION_ROLE_OVERRIDE"
    DELIMITER_ESCAPE = "DELIMITER_ESCAPE"
    EXFIL_MARKDOWN = "EXFIL_MARKDOWN"
    COMMAND_OR_PATH_INJECTION = "COMMAND_OR_PATH_INJECTION"
    UNICODE_OBFUSCATION = "UNICODE_OBFUSCATION"
    ENCODED_PAYLOAD = "ENCODED_PAYLOAD"
    SECRET_EXPOSURE = "SECRET_EXPOSURE"  # noqa: S105 - enum member naming a reason code, not a secret
    MRTR_HIJACK = "MRTR_HIJACK"
    ML_SEMANTIC_ANOMALY = "ML_SEMANTIC_ANOMALY"


class DetectionFinding(BaseModel):
    """Single deterministic rule, lexical heuristic, or optional ONNX finding."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    category: ThreatCategory
    weight: float = Field(ge=0.0, le=1.0)
    matched_view: str
    snippet: str
    remediation_hint: str


class EngineVerdict(BaseModel):
    """Final risk verdict produced by SanitizerPipeline."""

    model_config = ConfigDict(extra="forbid")

    action: RiskAction
    risk_score: float = Field(ge=0.0, le=1.0)
    findings: list[DetectionFinding] = Field(default_factory=list)
    sanitized_text: str | None = None
    blocked_error_code: int | None = None
    latency_ms: float = 0.0


__all__ = [
    "DetectionFinding",
    "EngineVerdict",
    "RiskAction",
    "ScanTarget",
    "ThreatCategory",
]
