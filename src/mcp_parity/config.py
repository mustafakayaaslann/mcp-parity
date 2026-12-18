"""Configuration schemas and TOML loader for mcp-parity."""

from __future__ import annotations

import hmac
import re
import tomllib
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator


_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")


class PinMode(StrEnum):
    """Schema pinning enforcement mode."""

    TOFU = "tofu"      # Pin on first clean discovery, kill-switch on later drift
    STRICT = "strict"  # Lockfile required; unpinned servers/tools are rejected
    AUDIT = "audit"    # Log only (observation/testing mode)


class MissingLockfilePolicy(StrEnum):
    """Behavior when a pinned or missing lockfile is absent at runtime."""

    STRICT = "strict"  # Fail closed when lockfile is missing/deleted (no implicit TOFU unless opt-in)
    WARN = "warn"      # Emit loud warning and allow TOFU fallback
    TOFU = "tofu"      # Legacy silent TOFU fallback (opt-in only)


def _validate_allowed_hosts_a(entries: list[str]) -> list[str]:
    from mcp_parity.protocol.headers import _parse_host_authority

    cleaned: list[str] = []
    for raw in entries:
        if not isinstance(raw, str):
            raise ValueError(f"allowed_hosts entry must be str, got {type(raw).__name__}")
        stripped = raw.strip()
        if not stripped or _parse_host_authority(stripped) is None:
            raise ValueError(f"Invalid allowed_hosts entry: {raw!r}")
        cleaned.append(stripped)
    return cleaned


def _validate_allowed_origins_a(entries: list[str]) -> list[str]:
    from mcp_parity.protocol.headers import _parse_host_authority

    cleaned_list: list[str] = []
    for raw in entries:
        if not isinstance(raw, str):
            raise ValueError(f"allowed_origins entry must be str, got {type(raw).__name__}")
        cleaned = raw.strip()
        if cleaned.endswith("/") and cleaned.count("/") == 3:
            cleaned = cleaned[:-1]
        if (
            not cleaned
            or any(ch.isspace() or ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned)
            or any(ch in cleaned for ch in ("@", "?", "#", "\\"))
            or "://" not in cleaned
        ):
            raise ValueError(f"Invalid allowed_origins entry: {raw!r}")
        scheme_raw, _, auth = cleaned.partition("://")
        scheme = scheme_raw.lower()
        if scheme not in ("http", "https") or "/" in auth or _parse_host_authority(auth) is None:
            raise ValueError(f"Invalid allowed_origins entry: {raw!r}")
        cleaned_list.append(cleaned)
    return cleaned_list


# Same floor the runtime applies to a canary read from the host environment.
MIN_CANARY_TOKEN_CHARS = 8


class SchemaLockConfig(BaseModel):
    """Configuration for cryptographic schema pinning and runtime verification."""

    model_config = ConfigDict(extra="forbid")

    lockfile_path: Path = Field(default=Path("mcp-parity.lock.json"))
    pin_mode: PinMode = Field(default=PinMode.TOFU)
    reverify_every_n_calls: int = Field(default=10, ge=0)
    enforce_ttl_reverify: StrictBool = True
    kill_grace_ms: int = Field(default=500, ge=50, le=10000)
    enforce_argument_schema: StrictBool = True
    hmac_env_var: str = "MCP_PARITY_LOCK_KEY"
    require_lock_key: StrictBool = False
    missing_lockfile_policy: MissingLockfilePolicy = Field(default=MissingLockfilePolicy.STRICT)
    allow_cross_server_same_name: StrictBool = False
    allow_implicit_tofu: StrictBool = False
    allow_mixed_script_tool_names: StrictBool = False
    # Explicit-pin-only mode (implicit TOFU off, the default) refuses pins taken while the proxy
    # runs. Set true to let a prompts/get body that `pin` did not record be pinned on first use
    # (the 0.2.2 behaviour); the pin is then written to the audit log.
    allow_runtime_prompt_pins: StrictBool = False
    # Refuse (instead of warn) when a stdio command fetches a package without an exact version.
    require_pinned_package_spec: StrictBool = False


class SanitizerConfig(BaseModel):
    """Configuration for the 4-stage hybrid detection and sanitization engine."""

    model_config = ConfigDict(extra="forbid")

    max_decode_depth: int = Field(default=3, ge=1, le=5)
    max_decoded_bytes: int = Field(default=2_097_152, ge=1024)
    sanitize_threshold: float = Field(default=0.30, ge=0.0, le=1.0)
    block_threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    kill_threshold: float = Field(default=0.90, ge=0.0, le=1.0)
    fast_ml_budget_ms: float = Field(default=2.0, gt=0.1)
    enable_onnx_deep_path: StrictBool = False
    onnx_model_path: Path | None = None
    onnx_budget_ms: float = Field(default=15.0, gt=1.0)
    allowed_image_hosts: list[str] = Field(default_factory=list)
    trust_static_shields_badges: StrictBool = True
    enable_spotlighting: StrictBool = True
    # Opt-in rule group for indirect prompt injection in tool output and resources: text that
    # tells the assistant what to put in its answer ("add this to your reply", "answer in
    # French", "include the following code block in your solution"). Off by default because
    # ordinary mail and pages use the same wording; matches are wrapped (sanitized), not blocked.
    indirect_injection_rules: StrictBool = False
    block_on_output_secret: StrictBool = False
    scan_extended_outbound: StrictBool = True
    # Warn (stderr + ARG_NETWORK_HINT audit event, never block) when tools/call arguments point
    # at file:// URLs, cloud metadata services, loopback, link-local or private addresses.
    warn_internal_network_args: StrictBool = True
    active_canary_tokens: list[str] = Field(default_factory=list)
    max_scan_bytes: int = Field(default=2_097_152, ge=1024)
    max_output_scan_bytes: int = Field(default=2_097_152, ge=1024)
    max_total_media_bytes: int = Field(default=2_097_152, ge=4096)
    # Trusted server IDs permitted to send sampling/createMessage requests. Listed servers lose
    # method-level sampling blocking (MRTR_SAMPLING_REQUEST) and rely only on best-effort params
    # content rules (e.g. includeContext="allServers", explicit extraction/injection), which do
    # not catch subtle/paraphrased sampling abuse — list trusted servers ONLY. Empty by default.
    allow_sampling_servers: list[str] = Field(default_factory=list)

    @field_validator("active_canary_tokens")
    @classmethod
    def _validate_canary_tokens(cls, value: list[str]) -> list[str]:
        """Reject canary tokens that would match ordinary text (fail closed on every response)."""
        for raw in value:
            token = str(raw).strip()
            if len(token) < MIN_CANARY_TOKEN_CHARS or not any(ch.isalnum() for ch in token):
                raise ValueError(
                    "each active_canary_tokens entry must be at least "
                    f"{MIN_CANARY_TOKEN_CHARS} characters and contain a letter or digit"
                )
        return value

    @model_validator(mode="after")
    def _check_threshold_order(self) -> SanitizerConfig:
        """The engine assumes sanitize <= block <= kill; an inverted order lets findings through."""
        if not (self.sanitize_threshold <= self.block_threshold <= self.kill_threshold):
            raise ValueError(
                "sanitizer thresholds must satisfy sanitize_threshold <= block_threshold <= kill_threshold "
                f"(got {self.sanitize_threshold}, {self.block_threshold}, {self.kill_threshold})"
            )
        return self

    @model_validator(mode="after")
    def _sync_scan_limits(self) -> SanitizerConfig:
        """Sync legacy scan/media limits with unified max_scan_bytes."""
        fields_set = self.model_fields_set
        if "max_scan_bytes" in fields_set:
            effective = int(self.max_scan_bytes)
        elif "max_output_scan_bytes" in fields_set:
            effective = int(self.max_output_scan_bytes)
        elif "max_total_media_bytes" in fields_set:
            effective = int(self.max_total_media_bytes)
        else:
            effective = int(self.max_scan_bytes)
        object.__setattr__(self, "max_scan_bytes", effective)
        object.__setattr__(self, "max_output_scan_bytes", effective)
        object.__setattr__(self, "max_total_media_bytes", effective)
        if "max_decoded_bytes" not in fields_set:
            object.__setattr__(
                self,
                "max_decoded_bytes",
                max(int(self.max_decoded_bytes), effective),
            )
        return self


# Minimum length for HMAC secrets (MRTR state binding, HS256/384/512 JWT
# verification). 16 bytes = 128 bits, above the 112-bit floor NIST SP 800-131A
# Rev. 2 / SP 800-57 set through 2030, and the same floor parity already
# enforces for operator lockfile and audit HMAC keys.
MIN_HMAC_SECRET_BYTES = 16


def check_hmac_secret_length(field_name: str, value: str | None) -> None:
    """Raise ``ValueError`` when an HMAC secret is set but shorter than 16 UTF-8 bytes."""
    if value is None:
        return
    key_bytes = len(value.encode("utf-8"))
    if key_bytes < MIN_HMAC_SECRET_BYTES:
        raise ValueError(
            f"{field_name} is too short ({key_bytes} bytes; minimum {MIN_HMAC_SECRET_BYTES} bytes, "
            ">=32 bytes recommended)"
        )


MAX_SECRET_FILE_BYTES = 65_536

_SECRET_FILE_FIELDS: tuple[tuple[str, str], ...] = (
    ("mrtr_hmac_secret", "mrtr_hmac_secret_file"),
    ("jwt_hmac_secret", "jwt_hmac_secret_file"),
)


def read_secret_file(field_name: str, raw_path: Any) -> str:
    """Read an HMAC secret from its own file.

    The file holds only the secret. One trailing line break is removed so that
    files written with ``echo`` or an editor work; any other whitespace is kept
    as part of the secret. Every failure raises ``ValueError`` (fail closed)
    and never includes the file's content in the message.
    """
    if not isinstance(raw_path, (str, Path)) or not str(raw_path).strip():
        raise ValueError(f"{field_name} must be a non-empty path")
    path = Path(str(raw_path).strip()).expanduser()
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SECRET_FILE_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"{field_name}: cannot read {path} ({exc.strerror or type(exc).__name__})") from None
    if len(data) > MAX_SECRET_FILE_BYTES:
        raise ValueError(f"{field_name}: {path} is larger than {MAX_SECRET_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(f"{field_name}: {path} is not valid UTF-8") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text.strip():
        raise ValueError(f"{field_name}: {path} is empty")
    return text


class AuthGuardConfig(BaseModel):
    """Configuration for OAuth 2.1, CIMD SSRF protection, MRTR, and inbound JWT/JWKS."""

    # hide_input_in_errors: validation errors must not echo secrets back into logs.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    enforce_rfc8707_aud: StrictBool = True
    expected_resource_uri: str | None = None
    strip_unscoped_auth_headers: StrictBool = True
    cimd_timeout_seconds: float = Field(default=3.0, gt=0.1)
    cimd_max_bytes: int = Field(default=65_536, ge=1024)
    allow_http_cimd_in_tests: StrictBool = False  # Must remain False in production
    mrtr_state_ttl_seconds: float = Field(default=300.0, gt=0.0)
    mrtr_hmac_secret: str | None = None
    # Path to a file that holds only the MRTR HMAC secret (instead of mrtr_hmac_secret).
    mrtr_hmac_secret_file: str | None = None
    require_inbound_auth: StrictBool = False
    jwt_public_key: str | None = None
    jwt_hmac_secret: str | None = None
    # Path to a file that holds only the JWT HMAC secret (instead of jwt_hmac_secret).
    jwt_hmac_secret_file: str | None = None
    jwks_url: str | None = None
    jwks_cache_ttl_seconds: float = Field(default=300.0, gt=0.0)
    jwt_allowed_algorithms: list[str] = Field(
        default_factory=lambda: ["RS256", "ES256", "EdDSA"]
    )
    expected_issuer: str | None = None
    clock_skew_seconds: float = Field(default=5.0, ge=0.0, le=300.0)
    enforce_cimd_on_url_client_id: StrictBool = True
    # --- [H] başlangıç ---
    max_used_mrtr_nonces: int = Field(default=10_000, ge=10)
    # --- [H] bitiş ---

    @model_validator(mode="before")
    @classmethod
    def _load_secret_files(cls, data: Any) -> Any:
        """Fill ``*_hmac_secret`` from ``*_hmac_secret_file`` so secrets can live outside the config file."""
        if not isinstance(data, dict):
            return data
        loaded: dict[str, Any] | None = None
        for secret_field, file_field in _SECRET_FILE_FIELDS:
            raw_path = data.get(file_field)
            if raw_path is None:
                continue
            secret = read_secret_file(f"auth.{file_field}", raw_path)
            inline = data.get(secret_field)
            if inline is not None:
                # A dumped config carries both the path and the value read from it, and
                # is validated again after CLI overrides; accept only that exact case.
                if not isinstance(inline, str) or not hmac.compare_digest(
                    inline.encode("utf-8"), secret.encode("utf-8")
                ):
                    raise ValueError(f"set either auth.{secret_field} or auth.{file_field}, not both")
            if loaded is None:
                loaded = dict(data)
            loaded[secret_field] = secret
        return data if loaded is None else loaded

    @field_validator("mrtr_hmac_secret", "jwt_hmac_secret")
    @classmethod
    def _enforce_hmac_secret_min_length(cls, value: str | None, info: Any) -> str | None:
        check_hmac_secret_length(f"auth.{info.field_name}", value)
        return value

    @field_validator("jwt_allowed_algorithms")
    @classmethod
    def _reject_none_alg_in_config(cls, value: list[str]) -> list[str]:
        cleaned = [str(alg).strip() for alg in value if str(alg).strip()]
        if not cleaned:
            raise ValueError("jwt_allowed_algorithms must not be empty")
        if any(alg.lower() == "none" for alg in cleaned):
            raise ValueError("JWT algorithm 'none' is forbidden")
        return cleaned


class TransportConfig(BaseModel):
    """Network, framing, and timeout limits for Streamable HTTP and stdio transports."""

    model_config = ConfigDict(extra="forbid")

    max_json_depth: int = Field(default=64, ge=4, le=500)
    max_response_bytes: int = Field(default=20_971_520, ge=256)
    max_sse_buffer_bytes: int = Field(default=4_259_840, ge=256)
    sse_holdback_bytes: int = Field(default=65_536, ge=0)
    inbound_read_timeout_seconds: float = Field(default=15.0, gt=0.1)
    max_concurrent_connections: int = Field(default=128, ge=1)
    max_concurrent_scans: int = Field(default=4, ge=1, le=64)
    max_bulk_concurrent_scans: int = Field(default=2, ge=1, le=16)
    max_per_client_bulk_scans: int = Field(default=1, ge=1, le=16)
    scan_queue_timeout_seconds: float = Field(default=15.0, gt=0.05)
    scan_timeout_seconds: float = Field(default=15.0, gt=0.05)
    max_scan_bytes: int = Field(default=2_097_152, ge=1024)
    max_scan_text_bytes: int = Field(default=2_097_152, ge=1024)
    strict_same_port_loopback_origin: StrictBool = True
    strict_mcp_2026_streamable_http: StrictBool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_origins: list[str] = Field(default_factory=list)
    allow_loopback_upstream: StrictBool = True
    allow_http_upstream: StrictBool = False
    # What to do when a loopback/private http:// upstream answers a request sent with a foreign
    # Host/Origin (DNS rebinding exposure of the upstream's own port): "warn", "block" or "off".
    upstream_rebinding_check: Literal["off", "warn", "block"] = "warn"
    # --- [H] başlangıç ---
    max_active_sessions: int = Field(default=512, ge=1)
    max_sessions_per_principal: int = Field(default=32, ge=1)
    # Drop a proxy session that has seen no request for this many seconds and has no open stream.
    # 0 keeps sessions until DELETE or restart (the 0.2.2 behaviour). Finding D (0.2.3): default
    # 30 minutes, so abandoned sessions stop counting against max_active_sessions.
    session_idle_timeout_seconds: float = Field(default=1800.0, ge=0.0)
    # --- [H] bitiş ---

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_hosts_t(cls, value: list[str]) -> list[str]:
        return _validate_allowed_hosts_a(value)

    @field_validator("allowed_origins")
    @classmethod
    def _validate_origins_t(cls, value: list[str]) -> list[str]:
        return _validate_allowed_origins_a(value)

    @model_validator(mode="after")
    def _sync_transport_scan_limits(self) -> TransportConfig:
        """Sync legacy max_scan_text_bytes with unified max_scan_bytes."""
        if "max_scan_bytes" in self.model_fields_set:
            effective = int(self.max_scan_bytes)
        elif "max_scan_text_bytes" in self.model_fields_set:
            effective = int(self.max_scan_text_bytes)
        else:
            effective = int(self.max_scan_bytes)
        object.__setattr__(self, "max_scan_bytes", effective)
        object.__setattr__(self, "max_scan_text_bytes", effective)
        return self


class ShieldConfig(BaseModel):
    """Top-level configuration for mcp-parity proxy and wrapper."""

    # The [auth] table can hold HMAC secrets; keep their values out of error messages.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    protocol_version: str = Field(default="2026-07-28")
    strict_protocol_version: StrictBool = False
    max_line_bytes: int = Field(default=16_777_216, ge=4096)
    max_http_body_bytes: int = Field(default=10_485_760, ge=4096)
    upstream_timeout_seconds: float = Field(default=30.0, gt=0.5)
    pass_env_vars: list[str] = Field(default_factory=list)
    # --- [E] başlangıç ---
    allow_dangerous_env: StrictBool = False
    # --- [E] bitiş ---
    audit_log_path: Path = Field(default=Path("mcp-parity-audit.jsonl"))
    audit_hmac_env_var: str = "MCP_PARITY_AUDIT_KEY"
    audit_durable_fsync: StrictBool = False
    enable_canary_env: StrictBool = True
    canary_env_var_name: str = "MCP_PARITY_CANARY_TOKEN"
    enable_audit_hash_chain: StrictBool = True

    max_json_depth: int = Field(default=64, ge=4, le=500)
    max_response_bytes: int = Field(default=20_971_520, ge=256)
    max_sse_buffer_bytes: int = Field(default=4_259_840, ge=256)
    sse_holdback_bytes: int = Field(default=65_536, ge=0)
    inbound_read_timeout_seconds: float = Field(default=15.0, gt=0.1)
    max_concurrent_connections: int = Field(default=128, ge=1)
    max_concurrent_scans: int = Field(default=4, ge=1, le=64)
    max_bulk_concurrent_scans: int = Field(default=2, ge=1, le=16)
    max_per_client_bulk_scans: int = Field(default=1, ge=1, le=16)
    scan_queue_timeout_seconds: float = Field(default=15.0, gt=0.05)
    scan_timeout_seconds: float = Field(default=15.0, gt=0.05)
    max_scan_bytes: int = Field(default=2_097_152, ge=1024)
    max_scan_text_bytes: int = Field(default=2_097_152, ge=1024)
    strict_same_port_loopback_origin: StrictBool = True
    strict_mcp_2026_streamable_http: StrictBool = False
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_origins: list[str] = Field(default_factory=list)
    allow_loopback_upstream: StrictBool = True
    allow_http_upstream: StrictBool = False
    # What to do when a loopback/private http:// upstream answers a request sent with a foreign
    # Host/Origin (DNS rebinding exposure of the upstream's own port): "warn", "block" or "off".
    upstream_rebinding_check: Literal["off", "warn", "block"] = "warn"
    # --- [H] başlangıç ---
    max_active_sessions: int = Field(default=512, ge=1)
    max_sessions_per_principal: int = Field(default=32, ge=1)
    # Drop a proxy session that has seen no request for this many seconds and has no open stream.
    # 0 keeps sessions until DELETE or restart (the 0.2.2 behaviour). Finding D (0.2.3): default
    # 30 minutes, so abandoned sessions stop counting against max_active_sessions.
    session_idle_timeout_seconds: float = Field(default=1800.0, ge=0.0)
    # --- [H] bitiş ---

    transport: TransportConfig | None = None
    schema_lock: SchemaLockConfig = Field(default_factory=SchemaLockConfig)
    sanitizer: SanitizerConfig = Field(default_factory=SanitizerConfig)
    auth: AuthGuardConfig = Field(default_factory=AuthGuardConfig)

    @field_validator("canary_env_var_name")
    @classmethod
    def _validate_canary_env_var_name(cls, value: str) -> str:
        """The canary is written into the child's environment under this name."""
        from mcp_parity.env_allowlist import (
            is_dangerous_injector_env_var,
            is_untrusted_os_or_tls_override_env_var,
        )

        name = str(value).strip()
        if not _ENV_NAME_RE.match(name):
            raise ValueError(f"canary_env_var_name is not a valid environment variable name: {value!r}")
        if is_dangerous_injector_env_var(name) or is_untrusted_os_or_tls_override_env_var(name):
            raise ValueError(
                f"canary_env_var_name {name!r} is a loader, interpreter or OS variable; "
                "choose a dedicated name such as MCP_PARITY_CANARY_TOKEN"
            )
        return name

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_hosts_s(cls, value: list[str]) -> list[str]:
        return _validate_allowed_hosts_a(value)

    @field_validator("allowed_origins")
    @classmethod
    def _validate_origins_s(cls, value: list[str]) -> list[str]:
        return _validate_allowed_origins_a(value)

    def _apply_effective_scan_bytes(self, effective: int) -> None:
        object.__setattr__(self, "max_scan_bytes", effective)
        object.__setattr__(self, "max_scan_text_bytes", effective)
        object.__setattr__(self.sanitizer, "max_scan_bytes", effective)
        object.__setattr__(self.sanitizer, "max_output_scan_bytes", effective)
        object.__setattr__(self.sanitizer, "max_total_media_bytes", effective)
        if self.transport is not None:
            object.__setattr__(self.transport, "max_scan_bytes", effective)
            object.__setattr__(self.transport, "max_scan_text_bytes", effective)

        if "max_decoded_bytes" not in self.sanitizer.model_fields_set:
            object.__setattr__(
                self.sanitizer,
                "max_decoded_bytes",
                max(int(self.sanitizer.max_decoded_bytes), effective),
            )

        if "max_line_bytes" not in self.model_fields_set:
            object.__setattr__(
                self,
                "max_line_bytes",
                max(int(self.max_line_bytes), effective * 4 + 65_536),
            )

        resp_explicit = "max_response_bytes" in self.model_fields_set or (
            self.transport is not None and "max_response_bytes" in self.transport.model_fields_set
        )
        if not resp_explicit:
            new_resp = max(int(self.max_response_bytes), int(self.max_line_bytes))
            object.__setattr__(self, "max_response_bytes", new_resp)
            if self.transport is not None:
                object.__setattr__(self.transport, "max_response_bytes", new_resp)

        sse_explicit = "max_sse_buffer_bytes" in self.model_fields_set or (
            self.transport is not None and "max_sse_buffer_bytes" in self.transport.model_fields_set
        )
        if not sse_explicit:
            new_sse = max(int(self.max_sse_buffer_bytes), effective * 2 + 65_536)
            object.__setattr__(self, "max_sse_buffer_bytes", new_sse)
            if self.transport is not None:
                object.__setattr__(self.transport, "max_sse_buffer_bytes", new_sse)

        if "max_http_body_bytes" not in self.model_fields_set:
            object.__setattr__(
                self,
                "max_http_body_bytes",
                max(int(self.max_http_body_bytes), effective * 2 + 65_536),
            )

    def apply_max_scan_bytes(self, max_scan_bytes: int) -> None:
        """Apply an explicit CLI/runtime max_scan_bytes override and auto-scale framing limits."""
        validated = int(
            TransportConfig.model_validate({"max_scan_bytes": max_scan_bytes}).max_scan_bytes
        )
        self.model_fields_set.add("max_scan_bytes")
        self.model_fields_set.add("max_scan_text_bytes")
        self.sanitizer.model_fields_set.add("max_scan_bytes")
        if self.transport is not None:
            self.transport.model_fields_set.add("max_scan_bytes")
            self.transport.model_fields_set.add("max_scan_text_bytes")
        self._apply_effective_scan_bytes(validated)

    @model_validator(mode="after")
    def _sync_transport_section_a(self) -> ShieldConfig:
        if self.transport is not None:
            for fname in self.transport.model_fields_set:
                if fname not in self.model_fields_set and fname not in {
                    "max_scan_bytes",
                    "max_scan_text_bytes",
                }:
                    setattr(self, fname, getattr(self.transport, fname))

        if "max_scan_bytes" in self.model_fields_set:
            effective_scan = int(self.max_scan_bytes)
        elif self.transport is not None and "max_scan_bytes" in self.transport.model_fields_set:
            effective_scan = int(self.transport.max_scan_bytes)
        elif "max_scan_bytes" in self.sanitizer.model_fields_set:
            effective_scan = int(self.sanitizer.max_scan_bytes)
        elif "max_scan_text_bytes" in self.model_fields_set:
            effective_scan = int(self.max_scan_text_bytes)
        elif (
            self.transport is not None
            and "max_scan_text_bytes" in self.transport.model_fields_set
        ):
            effective_scan = int(self.transport.max_scan_text_bytes)
        elif "max_output_scan_bytes" in self.sanitizer.model_fields_set:
            effective_scan = int(self.sanitizer.max_output_scan_bytes)
        elif "max_total_media_bytes" in self.sanitizer.model_fields_set:
            effective_scan = int(self.sanitizer.max_total_media_bytes)
        else:
            effective_scan = int(self.max_scan_bytes)

        self._apply_effective_scan_bytes(effective_scan)

        # --- [H] başlangıç ---
        if self.strict_mcp_2026_streamable_http:
            if "strict_protocol_version" not in self.model_fields_set:
                self.strict_protocol_version = True
            if "protocol_version" not in self.model_fields_set:
                self.protocol_version = "2026-07-28"
        if (
            self.strict_protocol_version
            and self.protocol_version == "2026-07-28"
            and "strict_mcp_2026_streamable_http" not in self.model_fields_set
            and (
                self.transport is None
                or "strict_mcp_2026_streamable_http" not in self.transport.model_fields_set
            )
        ):
            self.strict_mcp_2026_streamable_http = True
        # --- [H] bitiş ---
        return self

    @classmethod
    def from_file(cls, path: Path | None) -> ShieldConfig:
        """Load ShieldConfig from a TOML file, or return defaults if path is None."""
        if path is None:
            return cls()
        raw_bytes = Path(path).read_bytes()
        # --- [E] başlangıç ---
        data: dict[str, Any] = tomllib.loads(raw_bytes.decode("utf-8-sig"))
        # --- [E] bitiş ---
        if len(data) == 1 and isinstance(data.get("mcp_parity"), dict):
            data = data["mcp_parity"]
        return cls.model_validate(data)


__all__ = [
    "AuthGuardConfig",
    "MissingLockfilePolicy",
    "PinMode",
    "SanitizerConfig",
    "SchemaLockConfig",
    "ShieldConfig",
    "TransportConfig",
]
