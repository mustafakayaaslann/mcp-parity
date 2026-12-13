"""Atomic lockfile storage, Pydantic models, and fail-closed integrity verification.

Threat model note (R4):
When ``MCP_PARITY_LOCK_KEY`` is unset, local integrity anchors rely on ``~/.mcp-parity/integrity.key``
(or ``MCP_PARITY_STATE_DIR``). Any process executing as the **same OS user** can read that key and
re-sign local anchors. Use an external operator key (``--require-lock-key``) or CI ``mcp-parity verify``
against version-controlled lockfiles when defending against same-OS-user tampering.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import json
import os
import threading
import warnings
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    SerializerFunctionWrapHandler,
    ValidationError,
    model_serializer,
)

from mcp_parity.config import MissingLockfilePolicy, PinMode
from mcp_parity.errors import SchemaDriftError
from mcp_parity.schema_lock._filelock import (
    atomic_write_bytes,
    canonicalize_filesystem_path,
    derive_domain_key,
    exclusive_file_lock,
    get_or_create_local_anchor_key,
    get_state_dir,
    has_integrity_subsystem_init,
    normalize_anchor_path,
    record_integrity_subsystem_init,
    safe_compare_digest,
    validate_safe_filesystem_path,
)
from mcp_parity.schema_lock.canonical import canonicalize_jcs, sha256_jcs

_LOCK_ANCHOR_DOMAIN = b"mcp-parity-lock-anchor-v1"
_OP_LOCK_HMAC_DOMAIN = b"mcp-parity-operator-lock-hmac-v1"
_LOCK_SENTINEL_MSG = b"lock-registry-initialized-v1"
_TOOL_INDEX_DOMAIN = b"mcp-parity-tool-index-v1"


class _ReadOnlyDict(dict[Any, Any]):
    """Immutable dict view stored in cached LockfileDocument for load_readonly()."""

    def _blocked(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("Cached lockfile document is read-only; call load() for a mutable copy")

    __setitem__ = _blocked
    __delitem__ = _blocked
    clear = _blocked
    pop = _blocked
    popitem = _blocked
    setdefault = _blocked
    update = _blocked
    __ior__ = _blocked


class _ReadOnlyList(list[Any]):
    """Immutable list view stored inside cached LockfileDocument snapshots."""

    def _blocked(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("Cached lockfile document is read-only; call load() for a mutable copy")

    __setitem__ = _blocked
    __delitem__ = _blocked
    append = _blocked
    clear = _blocked
    extend = _blocked
    insert = _blocked
    pop = _blocked
    remove = _blocked
    reverse = _blocked
    sort = _blocked
    __iadd__ = _blocked
    __imul__ = _blocked


def _freeze_value(val: Any) -> Any:
    if isinstance(val, dict):
        return _ReadOnlyDict({k: _freeze_value(v) for k, v in val.items()})
    if isinstance(val, list):
        return _ReadOnlyList(_freeze_value(v) for v in val)
    if isinstance(val, tuple):
        return tuple(_freeze_value(v) for v in val)
    return val


def _thaw_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {k: _thaw_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_thaw_value(v) for v in val]
    if isinstance(val, tuple):
        return tuple(_thaw_value(v) for v in val)
    return val


class _FreezableLockModel(BaseModel):
    """Pydantic base model supporting one-way read-only freezing for cached lockfile views."""

    _read_only_frozen: bool = PrivateAttr(default=False)

    def __setattr__(self, name: str, value: Any) -> Any:
        if getattr(self, "_read_only_frozen", False):
            raise TypeError(
                "Cached lockfile document is read-only; call load() for a mutable copy"
            )
        return super().__setattr__(name, value)

    def __delattr__(self, name: str) -> Any:
        if getattr(self, "_read_only_frozen", False):
            raise TypeError(
                "Cached lockfile document is read-only; call load() for a mutable copy"
            )
        return super().__delattr__(name)


_OPTIONAL_LATE_PIN_KEYS = ("initialize_sha256", "resource_templates")


def _drop_unset_initialize_pin(data: Any) -> Any:
    # Lockfiles written before initialize (or resource template) pinning existed carry no such
    # key. Omitting it while it is unset keeps their canonical JSON, HMAC and aggregate digests
    # byte-for-byte unchanged, and keeps them readable by older releases.
    if isinstance(data, dict):
        for key in _OPTIONAL_LATE_PIN_KEYS:
            if data.get(key) is None:
                data.pop(key, None)
    return data


def _copy_template_pins(value: Mapping[str, str] | None) -> dict[str, str] | None:
    return None if value is None else {str(k): str(v) for k, v in value.items()}


def _freeze_template_pins(value: Mapping[str, str] | None) -> _ReadOnlyDict | None:
    return None if value is None else _ReadOnlyDict({str(k): str(v) for k, v in value.items()})


def _mark_model_frozen(model: _FreezableLockModel) -> Any:
    object.__setattr__(model, "_read_only_frozen", True)
    return model


def _freeze_tool_digest(digest: PinnedToolDigest) -> PinnedToolDigest:
    frozen = PinnedToolDigest.model_construct(
        _fields_set=set(digest.model_fields_set),
        sha256=digest.sha256,
        description_sha256=digest.description_sha256,
        input_schema_sha256=digest.input_schema_sha256,
        annotations_sha256=digest.annotations_sha256,
        canonical_snapshot=_freeze_value(digest.canonical_snapshot),
    )
    return _mark_model_frozen(frozen)


def _freeze_era_pin(var_pin: ProtocolEraPin) -> ProtocolEraPin:
    frozen = ProtocolEraPin.model_construct(
        _fields_set=set(var_pin.model_fields_set),
        discover_sha256=var_pin.discover_sha256,
        initialize_sha256=var_pin.initialize_sha256,
        aggregate_sha256=var_pin.aggregate_sha256,
        ttl_ms=var_pin.ttl_ms,
        tools_pinned=var_pin.tools_pinned,
        resources_pinned=var_pin.resources_pinned,
        prompts_pinned=var_pin.prompts_pinned,
        tools=_ReadOnlyDict({tn: _freeze_tool_digest(td) for tn, td in var_pin.tools.items()}),
        optional_tools=_ReadOnlyDict(
            {tn: _freeze_tool_digest(td) for tn, td in getattr(var_pin, "optional_tools", {}).items()}
        ),
        resources=_ReadOnlyDict({str(k): str(v) for k, v in var_pin.resources.items()}),
        prompts=_ReadOnlyDict({str(k): str(v) for k, v in var_pin.prompts.items()}),
        resource_templates=_freeze_template_pins(getattr(var_pin, "resource_templates", None)),
    )
    return _mark_model_frozen(frozen)


def _freeze_server_entry(entry: PinnedServerEntry) -> PinnedServerEntry:
    frozen = PinnedServerEntry.model_construct(
        _fields_set=set(entry.model_fields_set),
        endpoint_or_cmd=entry.endpoint_or_cmd,
        discover_sha256=entry.discover_sha256,
        initialize_sha256=entry.initialize_sha256,
        aggregate_sha256=entry.aggregate_sha256,
        ttl_ms=entry.ttl_ms,
        tools_pinned=entry.tools_pinned,
        resources_pinned=entry.resources_pinned,
        prompts_pinned=entry.prompts_pinned,
        tools=_ReadOnlyDict({tn: _freeze_tool_digest(td) for tn, td in entry.tools.items()}),
        resources=_ReadOnlyDict({str(k): str(v) for k, v in entry.resources.items()}),
        prompts=_ReadOnlyDict({str(k): str(v) for k, v in entry.prompts.items()}),
        resource_templates=_freeze_template_pins(getattr(entry, "resource_templates", None)),
        protocol_variants=_ReadOnlyDict(
            {vk: _freeze_era_pin(vp) for vk, vp in entry.protocol_variants.items()}
        ),
    )
    return _mark_model_frozen(frozen)


def _freeze_doc_for_cache(doc: LockfileDocument) -> LockfileDocument:
    frozen = LockfileDocument.model_construct(
        _fields_set=set(doc.model_fields_set),
        lock_version=doc.lock_version,
        protocol_version=doc.protocol_version,
        generated_at=doc.generated_at,
        generation=doc.generation,
        pin_mode=doc.pin_mode,
        servers=_ReadOnlyDict(
            {sid: _freeze_server_entry(entry) for sid, entry in doc.servers.items()}
        ),
        hmac_sha256=doc.hmac_sha256,
    )
    return _mark_model_frozen(frozen)


def _thaw_tool_digest(digest: PinnedToolDigest) -> PinnedToolDigest:
    return PinnedToolDigest.model_construct(
        _fields_set=set(digest.model_fields_set),
        sha256=digest.sha256,
        description_sha256=digest.description_sha256,
        input_schema_sha256=digest.input_schema_sha256,
        annotations_sha256=digest.annotations_sha256,
        canonical_snapshot=_thaw_value(digest.canonical_snapshot),
    )


def _thaw_era_pin(var_pin: ProtocolEraPin) -> ProtocolEraPin:
    return ProtocolEraPin.model_construct(
        _fields_set=set(var_pin.model_fields_set),
        discover_sha256=var_pin.discover_sha256,
        initialize_sha256=var_pin.initialize_sha256,
        aggregate_sha256=var_pin.aggregate_sha256,
        ttl_ms=var_pin.ttl_ms,
        tools_pinned=var_pin.tools_pinned,
        resources_pinned=var_pin.resources_pinned,
        prompts_pinned=var_pin.prompts_pinned,
        tools={tn: _thaw_tool_digest(td) for tn, td in var_pin.tools.items()},
        optional_tools={
            tn: _thaw_tool_digest(td) for tn, td in getattr(var_pin, "optional_tools", {}).items()
        },
        resources={str(k): str(v) for k, v in var_pin.resources.items()},
        prompts={str(k): str(v) for k, v in var_pin.prompts.items()},
        resource_templates=_copy_template_pins(getattr(var_pin, "resource_templates", None)),
    )


def _thaw_server_entry(entry: PinnedServerEntry) -> PinnedServerEntry:
    return PinnedServerEntry.model_construct(
        _fields_set=set(entry.model_fields_set),
        endpoint_or_cmd=entry.endpoint_or_cmd,
        discover_sha256=entry.discover_sha256,
        initialize_sha256=entry.initialize_sha256,
        aggregate_sha256=entry.aggregate_sha256,
        ttl_ms=entry.ttl_ms,
        tools_pinned=entry.tools_pinned,
        resources_pinned=entry.resources_pinned,
        prompts_pinned=entry.prompts_pinned,
        tools={tn: _thaw_tool_digest(td) for tn, td in entry.tools.items()},
        resources={str(k): str(v) for k, v in entry.resources.items()},
        prompts={str(k): str(v) for k, v in entry.prompts.items()},
        resource_templates=_copy_template_pins(getattr(entry, "resource_templates", None)),
        protocol_variants={vk: _thaw_era_pin(vp) for vk, vp in entry.protocol_variants.items()},
    )


def _thaw_doc_mutable(doc: LockfileDocument) -> LockfileDocument:
    return LockfileDocument.model_construct(
        _fields_set=set(doc.model_fields_set),
        lock_version=doc.lock_version,
        protocol_version=doc.protocol_version,
        generated_at=doc.generated_at,
        generation=doc.generation,
        pin_mode=doc.pin_mode,
        servers={sid: _thaw_server_entry(entry) for sid, entry in doc.servers.items()},
        hmac_sha256=doc.hmac_sha256,
    )


class PinnedToolDigest(_FreezableLockModel):
    """Cryptographic digests and canonical snapshot for a single pinned MCP tool."""

    model_config = ConfigDict(extra="forbid")

    sha256: str
    description_sha256: str
    input_schema_sha256: str
    annotations_sha256: str
    canonical_snapshot: dict[str, Any]


class ProtocolEraPin(_FreezableLockModel):
    """Era-specific pinned schema snapshot for dual-protocol servers."""

    model_config = ConfigDict(extra="forbid")

    discover_sha256: str | None = None
    initialize_sha256: str | None = None
    aggregate_sha256: str
    ttl_ms: int | None = None
    tools_pinned: bool = False
    resources_pinned: bool = False
    prompts_pinned: bool = False
    tools: dict[str, PinnedToolDigest] = Field(default_factory=dict)
    optional_tools: dict[str, PinnedToolDigest] = Field(default_factory=dict)
    resources: dict[str, str] = Field(default_factory=dict)
    prompts: dict[str, str] = Field(default_factory=dict)
    # Digests of resource templates keyed by uriTemplate (0.2.3). None = never pinned; the key is
    # then left out of the JSON so the lockfile stays readable by older releases.
    resource_templates: dict[str, str] | None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _drop_unset_initialize_pin(handler(self))


class PinnedServerEntry(_FreezableLockModel):
    """Pinned cryptographic state for a single MCP server."""

    model_config = ConfigDict(extra="forbid")

    endpoint_or_cmd: str
    discover_sha256: str | None = None
    initialize_sha256: str | None = None
    aggregate_sha256: str
    ttl_ms: int | None = None
    tools_pinned: bool = False
    resources_pinned: bool = False
    prompts_pinned: bool = False
    tools: dict[str, PinnedToolDigest] = Field(default_factory=dict)
    resources: dict[str, str] = Field(default_factory=dict)
    prompts: dict[str, str] = Field(default_factory=dict)
    # Digests of resource templates keyed by uriTemplate (0.2.3). None = never pinned; the key is
    # then left out of the JSON so the lockfile stays readable by older releases.
    resource_templates: dict[str, str] | None = None
    protocol_variants: dict[str, ProtocolEraPin] = Field(default_factory=dict)

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _drop_unset_initialize_pin(handler(self))


class LockfileDocument(_FreezableLockModel):
    """Top-level schema lockfile persisted as mcp-parity.lock.json."""

    model_config = ConfigDict(extra="forbid")

    lock_version: str = "1.0"
    protocol_version: str = "2026-07-28"
    generated_at: str
    generation: int = Field(default=1, ge=1)
    pin_mode: PinMode = PinMode.TOFU
    servers: dict[str, PinnedServerEntry] = Field(default_factory=dict)
    hmac_sha256: str | None = None


def build_tool_snapshot(tool: Mapping[str, Any]) -> dict[str, Any]:
    """Build a canonical snapshot dictionary from a raw MCP ToolDefinition mapping."""
    snapshot = copy.deepcopy(dict(tool))
    if "inputSchema" not in snapshot or snapshot["inputSchema"] is None:
        snapshot["inputSchema"] = {}
    return snapshot


def compute_tool_digest(tool: Mapping[str, Any]) -> PinnedToolDigest:
    """Compute canonical snapshot and all SHA-256 sub-digests for a tool definition."""
    snapshot = build_tool_snapshot(tool)
    return PinnedToolDigest(
        sha256=sha256_jcs(snapshot),
        description_sha256=sha256_jcs(snapshot.get("description")),
        input_schema_sha256=sha256_jcs(snapshot.get("inputSchema", {})),
        annotations_sha256=sha256_jcs(snapshot.get("annotations")),
        canonical_snapshot=snapshot,
    )


def compute_server_aggregate_sha256(
    *,
    discover_sha256: str | None,
    tools: Mapping[str, PinnedToolDigest],
    resources: Mapping[str, str],
    prompts: Mapping[str, str],
    tools_pinned: bool | None = None,
    resources_pinned: bool | None = None,
    prompts_pinned: bool | None = None,
    protocol_variants: Mapping[str, ProtocolEraPin] | None = None,
    optional_tools: Mapping[str, PinnedToolDigest] | None = None,
    initialize_sha256: str | None = None,
    resource_templates: Mapping[str, str] | None = None,
) -> str:
    """Compute a deterministic aggregate SHA-256 across all pinned primitives of a server."""
    eff_tools = bool(tools) if tools_pinned is None else bool(tools_pinned)
    eff_resources = bool(resources) if resources_pinned is None else bool(resources_pinned)
    eff_prompts = bool(prompts) if prompts_pinned is None else bool(prompts_pinned)
    payload: dict[str, Any] = {
        "discover_sha256": discover_sha256,
        "tools_pinned": eff_tools,
        "resources_pinned": eff_resources,
        "prompts_pinned": eff_prompts,
        "tools": {name: digest.sha256 for name, digest in tools.items()},
        "resources": dict(resources),
        "prompts": dict(prompts),
    }
    if optional_tools:
        payload["optional_tools"] = {
            name: digest.sha256 for name, digest in optional_tools.items()
        }
    if protocol_variants:
        payload["protocol_variants"] = {
            str(ver): pv.aggregate_sha256 for ver, pv in sorted(protocol_variants.items())
        }
    if initialize_sha256 is not None:
        payload["initialize_sha256"] = initialize_sha256
    if resource_templates is not None:
        payload["resource_templates"] = dict(resource_templates)
    return sha256_jcs(payload)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key in lockfile: {key!r}")
        obj[key] = val
    return obj


def _compute_canonical_doc_sha256(doc: LockfileDocument) -> str:
    payload = doc.model_dump(mode="json")
    payload["hmac_sha256"] = None
    return sha256_jcs(payload)


def _compute_document_hmac(doc: LockfileDocument, secret_key: str) -> str:
    payload = doc.model_dump(mode="json")
    payload["hmac_sha256"] = None
    subkey = derive_domain_key(secret_key.encode("utf-8"), _OP_LOCK_HMAC_DOMAIN)
    return hmac.new(
        subkey,
        canonicalize_jcs(payload),
        hashlib.sha256,
    ).hexdigest()


def _get_anchor_hmac_key(*, fail_closed: bool = True) -> bytes:
    return derive_domain_key(
        get_or_create_local_anchor_key(fail_closed=fail_closed),
        _LOCK_ANCHOR_DOMAIN,
    )


def _get_tool_index_hmac_key(*, fail_closed: bool = True) -> bytes:
    return derive_domain_key(
        get_or_create_local_anchor_key(fail_closed=fail_closed),
        _TOOL_INDEX_DOMAIN,
    )


def _compute_anchor_mac(
    *,
    canonical_doc_sha256: str,
    has_operator_hmac: bool,
    lock_path: str,
    anchor_key: bytes,
    max_generation: int = 1,
    servers: list[str] | None = None,
) -> str:
    norm_servers = sorted({str(s) for s in (servers or []) if isinstance(s, str)})
    payload = {
        "canonical_doc_sha256": canonical_doc_sha256,
        "has_operator_hmac": bool(has_operator_hmac),
        "lock_path": lock_path,
        "max_generation": int(max_generation),
        "servers": norm_servers,
    }
    return hmac.new(anchor_key, canonicalize_jcs(payload), hashlib.sha256).hexdigest()


def _build_anchor_record(
    *,
    canonical_doc_sha256: str,
    has_operator_hmac: bool,
    lock_path: str,
    anchor_key: bytes,
    max_generation: int = 1,
    servers: list[str] | None = None,
) -> dict[str, Any]:
    norm_servers = sorted({str(s) for s in (servers or []) if isinstance(s, str)})
    gen_int = int(max_generation)
    return {
        "canonical_doc_sha256": canonical_doc_sha256,
        "has_operator_hmac": bool(has_operator_hmac),
        "lock_path": lock_path,
        "max_generation": gen_int,
        "servers": norm_servers,
        "mac_sha256": _compute_anchor_mac(
            canonical_doc_sha256=canonical_doc_sha256,
            has_operator_hmac=has_operator_hmac,
            lock_path=lock_path,
            anchor_key=anchor_key,
            max_generation=gen_int,
            servers=norm_servers,
        ),
    }


def _anchor_env_hint(
    state_dir: Path,
    hmac_env_var: str = "MCP_PARITY_LOCK_KEY",
) -> str:
    return (
        f" (active state_dir='{state_dir}'; if pinned with a custom MCP_PARITY_STATE_DIR "
        f"or {hmac_env_var}, your MCP client/host such as mcp-inspector may have stripped "
        f"or filtered environment variables — pass -e MCP_PARITY_STATE_DIR=... or configure client 'env')"
    )


_ALLOWED_ANCHOR_RECORD_KEYS = frozenset(
    {
        "canonical_doc_sha256",
        "has_operator_hmac",
        "lock_path",
        "max_generation",
        "servers",
        "mac_sha256",
    }
)


def _verify_anchor_record(
    raw_record: Any,
    *,
    expected_lock_path: str,
    anchor_key: bytes,
    display_path: Path,
) -> dict[str, Any]:
    if not isinstance(raw_record, Mapping):
        raise SchemaDriftError(
            f"Corrupt integrity anchor for lockfile '{display_path}'",
            data={"path": str(display_path), "reason": "corrupt_lockfile_anchor"},
        )
    if set(raw_record.keys()) - _ALLOWED_ANCHOR_RECORD_KEYS:
        raise SchemaDriftError(
            f"Unexpected fields in integrity anchor for lockfile '{display_path}'",
            data={"path": str(display_path), "reason": "corrupt_lockfile_anchor"},
        )
    doc_sha = raw_record.get("canonical_doc_sha256")
    has_hmac = raw_record.get("has_operator_hmac")
    rec_path = raw_record.get("lock_path")
    stored_mac = raw_record.get("mac_sha256")
    max_gen = raw_record.get("max_generation")
    raw_servers = raw_record.get("servers", [])
    if (
        not isinstance(doc_sha, str)
        or not doc_sha
        or not isinstance(has_hmac, bool)
        or not isinstance(rec_path, str)
        or os.path.normcase(rec_path) != os.path.normcase(expected_lock_path)
        or not isinstance(stored_mac, str)
        or not stored_mac
        or isinstance(max_gen, bool)
        or not isinstance(max_gen, int)
        or max_gen < 1
        or not isinstance(raw_servers, list)
        or not all(isinstance(s, str) for s in raw_servers)
    ):
        raise SchemaDriftError(
            f"Invalid integrity anchor metadata for lockfile '{display_path}'",
            data={"path": str(display_path), "reason": "corrupt_lockfile_anchor"},
        )
    expected_mac = _compute_anchor_mac(
        canonical_doc_sha256=doc_sha,
        has_operator_hmac=has_hmac,
        lock_path=rec_path,
        anchor_key=anchor_key,
        max_generation=max_gen,
        servers=raw_servers,
    )
    if not safe_compare_digest(stored_mac, expected_mac):
        cur_state_dir = get_state_dir()
        raise SchemaDriftError(
            f"Lockfile integrity anchor MAC verification failed for '{display_path}'"
            + _anchor_env_hint(cur_state_dir),
            data={
                "path": str(display_path),
                "reason": "anchor_mac_mismatch",
                "state_dir": str(cur_state_dir),
            },
        )
    return {
        "canonical_doc_sha256": doc_sha,
        "has_operator_hmac": has_hmac,
        "lock_path": rec_path,
        "max_generation": max_gen,
        "servers": sorted(set(raw_servers)),
        "mac_sha256": stored_mac,
    }


class SchemaLockStore:
    """Fail-closed atomic reader/writer for mcp-parity.lock.json.

    Note: Without ``MCP_PARITY_LOCK_KEY``, local anchor state under ``~/.mcp-parity`` is
    accessible to any process running under the same OS user; use ``--require-lock-key``
    with a >=32-byte secret or CI verification for same-user tamper resistance.
    """

    def __init__(
        self,
        path: Path,
        *,
        hmac_env_var: str = "MCP_PARITY_LOCK_KEY",
        require_lock_key: bool = False,
        missing_lockfile_policy: str | MissingLockfilePolicy = MissingLockfilePolicy.STRICT,
        allow_initial_pin: bool = False,
        allow_implicit_tofu: bool = False,
        allow_ci_stateless: bool = False,
    ) -> None:
        self.path = canonicalize_filesystem_path(path)
        self._initial_path = validate_safe_filesystem_path(path)
        self._resolved_path_str = normalize_anchor_path(self.path)
        self._meta_path = self.path.parent / f".{self.path.name}.meta"
        self._hmac_env_var = hmac_env_var
        self._require_lock_key = bool(require_lock_key)
        self._missing_lockfile_policy = MissingLockfilePolicy(missing_lockfile_policy)
        self._allow_initial_pin = bool(allow_initial_pin)
        self._allow_implicit_tofu = bool(allow_implicit_tofu)
        self._allow_ci_stateless = bool(allow_ci_stateless)
        self._warned_missing_key = False
        self._warned_weak_key = False
        self._had_lockfile = self.path.exists()

        self._cache_lock = threading.RLock()
        self._cache_entry: (
            tuple[bytes, bytes | None, bytes | None, Path, str | None, LockfileDocument] | None
        ) = None

        self._check_lock_key_policy(stacklevel=3)

    def _get_operator_hmac_key(self) -> str | None:
        return os.environ.get(self._hmac_env_var, "").strip() or None

    def has_operator_hmac_key(self) -> bool:
        """Return True if a non-empty operator HMAC lock key is configured in the environment."""
        return self._get_operator_hmac_key() is not None

    def _check_lock_key_policy(self, *, stacklevel: int = 2) -> str | None:
        key_val = self._get_operator_hmac_key()
        if key_val is None:
            if self._require_lock_key:
                raise SchemaDriftError(
                    f"Required lock key environment variable '{self._hmac_env_var}' is not set",
                    data={
                        "path": str(self.path),
                        "reason": "missing_lock_key",
                        "env_var": self._hmac_env_var,
                    },
                )
            if not self._warned_missing_key:
                self._warned_missing_key = True
                anchor_key_path = get_state_dir() / "integrity.key"
                warnings.warn(
                    f"SECURITY WARNING: {self._hmac_env_var} is not set; lockfile lacks operator HMAC key protection. "
                    f"Local anchor key ({anchor_key_path}) is readable/forgeable by any process running "
                    "under the same OS user; set an operator key (--require-lock-key) or verify lockfiles in CI.",
                    UserWarning,
                    stacklevel=stacklevel,
                )
            return None

        key_bytes_len = len(key_val.encode("utf-8"))
        if key_bytes_len < 16:
            raise SchemaDriftError(
                f"Operator lock key in '{self._hmac_env_var}' is too weak ({key_bytes_len} bytes; minimum 16 bytes, >=32 bytes recommended)",
                data={
                    "path": str(self.path),
                    "reason": "weak_lock_key",
                    "env_var": self._hmac_env_var,
                    "key_bytes": key_bytes_len,
                },
            )
        if key_bytes_len < 32:
            if self._require_lock_key:
                raise SchemaDriftError(
                    f"Operator lock key in '{self._hmac_env_var}' is shorter than 32 bytes ({key_bytes_len} bytes) with require_lock_key=True",
                    data={
                        "path": str(self.path),
                        "reason": "weak_lock_key",
                        "env_var": self._hmac_env_var,
                        "key_bytes": key_bytes_len,
                    },
                )
            if not self._warned_weak_key:
                self._warned_weak_key = True
                warnings.warn(
                    f"SECURITY WARNING: {self._hmac_env_var} is {key_bytes_len} bytes; at least 32 bytes (256 bits) is recommended.",
                    UserWarning,
                    stacklevel=stacklevel,
                )
        return key_val

    def configure_policy(
        self,
        *,
        require_lock_key: bool | None = None,
        missing_lockfile_policy: str | MissingLockfilePolicy | None = None,
        allow_initial_pin: bool | None = None,
        allow_implicit_tofu: bool | None = None,
    ) -> None:
        """Synchronize key requirement and missing-lockfile/TOFU policies from SchemaLockConfig."""
        if require_lock_key is not None:
            self._require_lock_key = bool(require_lock_key)
        if missing_lockfile_policy is not None:
            self._missing_lockfile_policy = MissingLockfilePolicy(missing_lockfile_policy)
        if allow_initial_pin is not None:
            self._allow_initial_pin = bool(allow_initial_pin)
        if allow_implicit_tofu is not None:
            self._allow_implicit_tofu = bool(allow_implicit_tofu)
        self._check_lock_key_policy(stacklevel=3)

    @contextlib.contextmanager
    def _lock_or_drift(self, target_path: Path) -> Iterator[None]:
        try:
            with exclusive_file_lock(target_path):
                yield
        except TimeoutError as exc:
            raise SchemaDriftError(
                f"Timed out acquiring lock for '{self.path}': {exc}",
                data={"path": str(self.path), "reason": "lockfile_lock_timeout"},
            ) from exc

    @contextlib.contextmanager
    def transaction(self) -> Iterator[None]:
        """Acquire exclusive cross-process/per-thread lock across a lockfile read-modify-write cycle."""
        with self._lock_or_drift(self.path):
            yield

    def _resolve_path_str(self) -> str:
        return normalize_anchor_path(self.path)

    def _clear_cache(self) -> None:
        with self._cache_lock:
            self._cache_entry = None

    def _match_cached_entry(
        self,
        *,
        raw_bytes: bytes,
        hmac_key: str | None,
        cur_state_dir: Path,
        meta_bytes: bytes | None,
        cur_anchors_bytes: bytes | None,
    ) -> LockfileDocument | None:
        with self._cache_lock:
            entry = self._cache_entry
        if entry is None:
            return None
        cached_bytes, cached_meta, cached_anchors, cached_dir, cached_key, cached_doc = entry
        if (
            cached_bytes != raw_bytes
            or cached_key != hmac_key
            or normalize_anchor_path(cached_dir) != normalize_anchor_path(cur_state_dir)
        ):
            return None
        if meta_bytes != cached_meta or cur_anchors_bytes != cached_anchors:
            return None
        if not (self._allow_ci_stateless and hmac_key is not None) and (
            meta_bytes is None or cur_anchors_bytes is None
        ):
            return None
        return cached_doc

    def _try_fast_cache_hit(self) -> LockfileDocument | None:
        with self._cache_lock:
            entry = self._cache_entry
        if entry is None:
            return None
        hmac_key = self._get_operator_hmac_key()
        if hmac_key is None and self._require_lock_key:
            return None
        if hmac_key is not None:
            key_len = len(hmac_key.encode("utf-8"))
            if key_len < (32 if self._require_lock_key else 16):
                return None
        if entry[4] != hmac_key:
            return None
        cur_state_dir = get_state_dir()
        if normalize_anchor_path(entry[3]) != normalize_anchor_path(cur_state_dir):
            return None
        try:
            raw_bytes = self.path.read_bytes()
        except OSError:
            return None
        if raw_bytes != entry[0]:
            return None

        ci_stateless_keyed = self._allow_ci_stateless and hmac_key is not None
        meta_bytes: bytes | None = None
        try:
            meta_bytes = self._meta_path.read_bytes()
        except FileNotFoundError:
            if entry[1] is not None or not ci_stateless_keyed:
                return None
        except OSError:
            return None

        anchors_path = cur_state_dir / "lock_anchors.json"
        cur_anchors_bytes: bytes | None = None
        try:
            cur_anchors_bytes = anchors_path.read_bytes()
        except FileNotFoundError:
            if entry[2] is not None or not ci_stateless_keyed:
                return None
            if (cur_state_dir / ".lock_registry.init").exists() or has_integrity_subsystem_init(
                "lock"
            ):
                return None
        except OSError:
            return None

        return self._match_cached_entry(
            raw_bytes=raw_bytes,
            hmac_key=hmac_key,
            cur_state_dir=cur_state_dir,
            meta_bytes=meta_bytes,
            cur_anchors_bytes=cur_anchors_bytes,
        )

    @staticmethod
    def _anchors_registry_path() -> Path:
        return get_state_dir() / "lock_anchors.json"

    @staticmethod
    def _registry_sentinel_path() -> Path:
        return get_state_dir() / ".lock_registry.init"

    @staticmethod
    def _tool_index_path() -> Path:
        return get_state_dir() / "tool_index.json"

    def _verify_registry_sentinel_if_exists(self, anchor_key: bytes) -> bool:
        sentinel_path = self._registry_sentinel_path()
        if not sentinel_path.exists():
            return has_integrity_subsystem_init("lock")
        try:
            raw = sentinel_path.read_bytes().decode("utf-8")
            parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise SchemaDriftError(
                f"Corrupt lockfile registry sentinel '{sentinel_path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            ) from exc
        if not isinstance(parsed, dict):
            raise SchemaDriftError(
                f"Invalid lockfile registry sentinel '{sentinel_path}'",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            )
        stored_mac = parsed.get("mac_sha256")
        expected_mac = hmac.new(anchor_key, _LOCK_SENTINEL_MSG, hashlib.sha256).hexdigest()
        if not isinstance(stored_mac, str) or not safe_compare_digest(stored_mac, expected_mac):
            raise SchemaDriftError(
                f"Lockfile registry sentinel MAC verification failed for '{sentinel_path}'",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            )
        return True

    def _read_anchors_registry_locked(self, anchors_path: Path, anchor_key: bytes) -> dict[str, Any]:
        if not anchors_path.exists():
            if self._verify_registry_sentinel_if_exists(anchor_key):
                cur_state_dir = anchors_path.parent
                raise SchemaDriftError(
                    f"Lockfile anchor registry '{anchors_path}' is missing/deleted after initialization"
                    + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                    data={
                        "path": str(self.path),
                        "reason": "anchor_registry_missing",
                        "state_dir": str(cur_state_dir),
                    },
                )
            return {}
        try:
            raw = anchors_path.read_bytes().decode("utf-8")
            parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise SchemaDriftError(
                f"Corrupt lockfile anchor registry '{anchors_path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            ) from exc
        if not isinstance(parsed, dict):
            raise SchemaDriftError(
                f"Invalid lockfile anchor registry '{anchors_path}'",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            )
        anchors = parsed.get("anchors", {})
        if not isinstance(anchors, dict):
            raise SchemaDriftError(
                f"Invalid anchors map in '{anchors_path}'",
                data={"path": str(self.path), "reason": "corrupt_anchor_registry"},
            )
        reg_mac = parsed.get("mac_sha256")
        expected_reg_mac = hmac.new(
            anchor_key,
            canonicalize_jcs({"anchors": anchors, "version": parsed.get("version", "1.0")}),
            hashlib.sha256,
        ).hexdigest()
        if not isinstance(reg_mac, str) or not safe_compare_digest(reg_mac, expected_reg_mac):
            cur_state_dir = anchors_path.parent
            raise SchemaDriftError(
                f"Lockfile anchor registry MAC verification failed for '{anchors_path}'"
                + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                data={
                    "path": str(self.path),
                    "reason": "anchor_registry_mac_mismatch",
                    "state_dir": str(cur_state_dir),
                },
            )
        return dict(anchors)

    def _write_anchors_registry_locked(
        self, anchors_path: Path, anchors: dict[str, Any], anchor_key: bytes
    ) -> bytes:
        reg_mac = hmac.new(
            anchor_key,
            canonicalize_jcs({"anchors": anchors, "version": "1.0"}),
            hashlib.sha256,
        ).hexdigest()
        payload_obj = {
            "version": "1.0",
            "anchors": anchors,
            "mac_sha256": reg_mac,
        }
        data_bytes = (json.dumps(payload_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        atomic_write_bytes(anchors_path, data_bytes)
        with contextlib.suppress(OSError):
            os.chmod(anchors_path, 0o600)

        sentinel_path = anchors_path.parent / ".lock_registry.init"
        sentinel_mac = hmac.new(anchor_key, _LOCK_SENTINEL_MSG, hashlib.sha256).hexdigest()
        sentinel_bytes = (
            json.dumps({"version": "1.0", "mac_sha256": sentinel_mac}, indent=2) + "\n"
        ).encode("utf-8")
        if not sentinel_path.exists():
            atomic_write_bytes(sentinel_path, sentinel_bytes)
            with contextlib.suppress(OSError):
                os.chmod(sentinel_path, 0o600)
        record_integrity_subsystem_init("lock", fail_closed=True)
        return data_bytes

    @staticmethod
    def _lookup_anchor_key(anchors: Mapping[str, Any], resolved_lock_path: str) -> str | None:
        if resolved_lock_path in anchors:
            return resolved_lock_path
        norm_target = os.path.normcase(resolved_lock_path)
        for key in anchors:
            if os.path.normcase(key) == norm_target:
                return key
        return None

    def _has_anchor_entry(self, resolved_lock_path: str) -> bool:
        anchors_path = self._anchors_registry_path()
        anchor_key = _get_anchor_hmac_key(fail_closed=True)
        if not anchors_path.exists():
            if self._verify_registry_sentinel_if_exists(anchor_key):
                cur_state_dir = anchors_path.parent
                raise SchemaDriftError(
                    f"Lockfile anchor registry '{anchors_path}' is missing/deleted after initialization"
                    + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                    data={
                        "path": str(self.path),
                        "reason": "anchor_registry_missing",
                        "state_dir": str(cur_state_dir),
                    },
                )
            return False
        with self._lock_or_drift(anchors_path):
            anchors = self._read_anchors_registry_locked(anchors_path, anchor_key)
            matched_key = self._lookup_anchor_key(anchors, resolved_lock_path)
            if matched_key is None:
                return False
            _verify_anchor_record(
                anchors[matched_key],
                expected_lock_path=matched_key,
                anchor_key=anchor_key,
                display_path=self.path,
            )
            return True

    def _get_verified_anchor_entry(
        self, resolved_lock_path: str, anchor_key: bytes
    ) -> tuple[dict[str, Any] | None, bytes | None]:
        anchors_path = self._anchors_registry_path()
        if not anchors_path.exists():
            if self._verify_registry_sentinel_if_exists(anchor_key):
                cur_state_dir = anchors_path.parent
                raise SchemaDriftError(
                    f"Lockfile anchor registry '{anchors_path}' is missing/deleted after initialization"
                    + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                    data={
                        "path": str(self.path),
                        "reason": "anchor_registry_missing",
                        "state_dir": str(cur_state_dir),
                    },
                )
            return None, None
        with self._lock_or_drift(anchors_path):
            if not anchors_path.exists():
                if self._verify_registry_sentinel_if_exists(anchor_key):
                    cur_state_dir = anchors_path.parent
                    raise SchemaDriftError(
                        f"Lockfile anchor registry '{anchors_path}' is missing/deleted after initialization"
                        + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                        data={
                            "path": str(self.path),
                            "reason": "anchor_registry_missing",
                            "state_dir": str(cur_state_dir),
                        },
                    )
                return None, None
            raw_reg_bytes = anchors_path.read_bytes()
            anchors = self._read_anchors_registry_locked(anchors_path, anchor_key)
            matched_key = self._lookup_anchor_key(anchors, resolved_lock_path)
            if matched_key is None:
                return None, raw_reg_bytes
            verified = _verify_anchor_record(
                anchors[matched_key],
                expected_lock_path=matched_key,
                anchor_key=anchor_key,
                display_path=self.path,
            )
            return verified, raw_reg_bytes

    def _upsert_anchor_entry(
        self, resolved_lock_path: str, record: dict[str, Any], anchor_key: bytes
    ) -> bytes:
        anchors_path = self._anchors_registry_path()
        with self._lock_or_drift(anchors_path):
            anchors = self._read_anchors_registry_locked(anchors_path, anchor_key)
            existing_key = self._lookup_anchor_key(anchors, resolved_lock_path)
            if existing_key is not None and existing_key != resolved_lock_path:
                del anchors[existing_key]
            anchors[resolved_lock_path] = record
            return self._write_anchors_registry_locked(anchors_path, anchors, anchor_key)

    def find_server_other_lockfile(self, server_id: str) -> str | None:
        """Return another existing lockfile path that has already pinned ``server_id``, if any (B12)."""
        if self._initial_path.is_absolute():
            return None
        anchors_path = self._anchors_registry_path()
        anchor_key = _get_anchor_hmac_key(fail_closed=True)
        if not anchors_path.exists():
            if self._verify_registry_sentinel_if_exists(anchor_key):
                raise SchemaDriftError(
                    f"Lockfile anchor registry '{anchors_path}' is missing/deleted after initialization",
                    data={"path": str(self.path), "reason": "anchor_registry_missing"},
                )
            return None
        norm_self = os.path.normcase(self._resolve_path_str())
        with self._lock_or_drift(anchors_path):
            anchors = self._read_anchors_registry_locked(anchors_path, anchor_key)
            for lock_key, raw_rec in anchors.items():
                if os.path.normcase(lock_key) == norm_self:
                    continue
                verified = _verify_anchor_record(
                    raw_rec,
                    expected_lock_path=lock_key,
                    anchor_key=anchor_key,
                    display_path=Path(lock_key),
                )
                if server_id in verified.get("servers", []) and Path(lock_key).exists():
                    return lock_key
        return None

    @staticmethod
    def _per_server_sibling_group_key(lock_path: Path) -> tuple[str, str, str] | None:
        """Return (dir, base_stem, suffix) for per-server lockfiles like `cg.lock.srv_a.json`."""
        stem = lock_path.stem
        if "." not in stem:
            return None
        prefix, _, server_tok = stem.rpartition(".")
        if not prefix or not server_tok or server_tok.lower() == "lock":
            return None
        return (
            os.path.normcase(str(lock_path.parent)),
            prefix.lower(),
            lock_path.suffix.lower(),
        )

    def _read_tool_index_full_locked(
        self, index_path: Path, index_key: bytes
    ) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, str]], dict[str, str]]:
        if not index_path.exists():
            return {}, {}, {}
        try:
            raw = index_path.read_bytes().decode("utf-8")
            parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise SchemaDriftError(
                f"Corrupt cross-lockfile tool index '{index_path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_tool_index"},
            ) from exc
        if not isinstance(parsed, dict):
            raise SchemaDriftError(
                f"Invalid cross-lockfile tool index '{index_path}'",
                data={"path": str(self.path), "reason": "corrupt_tool_index"},
            )
        raw_index = parsed.get("index", {})
        raw_endpoints = parsed.get("endpoints", {})
        raw_groups = parsed.get("groups", {})
        if (
            not isinstance(raw_index, dict)
            or not isinstance(raw_endpoints, dict)
            or not isinstance(raw_groups, dict)
        ):
            raise SchemaDriftError(
                f"Invalid cross-lockfile tool index structure in '{index_path}'",
                data={"path": str(self.path), "reason": "corrupt_tool_index"},
            )
        mac_payload: dict[str, Any] = {
            "index": raw_index,
            "version": parsed.get("version", "1.0"),
        }
        if "endpoints" in parsed:
            mac_payload["endpoints"] = raw_endpoints
        if "groups" in parsed:
            mac_payload["groups"] = raw_groups
        stored_mac = parsed.get("mac_sha256")
        expected_mac = hmac.new(
            index_key, canonicalize_jcs(mac_payload), hashlib.sha256
        ).hexdigest()
        if not isinstance(stored_mac, str) or not safe_compare_digest(stored_mac, expected_mac):
            raise SchemaDriftError(
                f"Cross-lockfile tool index MAC verification failed for '{index_path}'",
                data={"path": str(self.path), "reason": "tool_index_mac_mismatch"},
            )

        clean_index: dict[str, dict[str, list[str]]] = {}
        for lp, srv_map in raw_index.items():
            if not isinstance(lp, str) or not isinstance(srv_map, dict):
                raise SchemaDriftError(
                    f"Malformed tool index entry in '{index_path}'",
                    data={"path": str(self.path), "reason": "corrupt_tool_index"},
                )
            clean_srv: dict[str, list[str]] = {}
            for sid, tools_list in srv_map.items():
                if (
                    not isinstance(sid, str)
                    or not isinstance(tools_list, list)
                    or not all(isinstance(t, str) for t in tools_list)
                ):
                    raise SchemaDriftError(
                        f"Malformed tool list in '{index_path}'",
                        data={"path": str(self.path), "reason": "corrupt_tool_index"},
                    )
                clean_srv[sid] = list(tools_list)
            clean_index[lp] = clean_srv

        clean_endpoints: dict[str, dict[str, str]] = {}
        for lp, ep_map in raw_endpoints.items():
            if isinstance(lp, str) and isinstance(ep_map, dict):
                clean_endpoints[lp] = {
                    str(sid): str(ep)
                    for sid, ep in ep_map.items()
                    if isinstance(sid, str) and isinstance(ep, str)
                }

        clean_groups: dict[str, str] = {
            str(lp): str(grp)
            for lp, grp in raw_groups.items()
            if isinstance(lp, str) and isinstance(grp, str)
        }
        return clean_index, clean_endpoints, clean_groups

    def _read_tool_index_locked(
        self, index_path: Path, index_key: bytes
    ) -> tuple[dict[str, dict[str, list[str]]], dict[str, dict[str, str]]]:
        index, endpoints, _groups = self._read_tool_index_full_locked(index_path, index_key)
        return index, endpoints

    def _write_tool_index_locked(
        self,
        index_path: Path,
        index: dict[str, dict[str, list[str]]],
        endpoints: dict[str, dict[str, str]],
        index_key: bytes,
        groups: dict[str, str] | None = None,
    ) -> None:
        mac_payload: dict[str, Any] = {
            "endpoints": endpoints,
            "index": index,
            "version": "1.0",
        }
        if groups:
            mac_payload["groups"] = groups
        mac = hmac.new(index_key, canonicalize_jcs(mac_payload), hashlib.sha256).hexdigest()
        payload_obj: dict[str, Any] = {
            "version": "1.0",
            "index": index,
            "endpoints": endpoints,
            "mac_sha256": mac,
        }
        if groups:
            payload_obj["groups"] = groups
        data_bytes = (json.dumps(payload_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        atomic_write_bytes(index_path, data_bytes)
        with contextlib.suppress(OSError):
            os.chmod(index_path, 0o600)

    @staticmethod
    def _collect_entry_tool_names(entry: PinnedServerEntry) -> list[str]:
        names: set[str] = set(entry.tools.keys())
        names.update((getattr(entry, "optional_tools", None) or {}).keys())
        for era in entry.protocol_variants.values():
            names.update(era.tools.keys())
            names.update((getattr(era, "optional_tools", None) or {}).keys())
        return sorted(names)

    def _upsert_tool_index_for_doc(self, resolved_lock_path: str, doc: LockfileDocument) -> None:
        index_path = self._tool_index_path()
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        srv_tools = {
            sid: self._collect_entry_tool_names(entry)
            for sid, entry in sorted(doc.servers.items())
        }
        srv_endpoints = {
            sid: entry.endpoint_or_cmd for sid, entry in sorted(doc.servers.items())
        }
        with self._lock_or_drift(index_path):
            index, endpoints, groups = self._read_tool_index_full_locked(index_path, index_key)
            existing_key = self._lookup_anchor_key(index, resolved_lock_path)
            if existing_key is not None and existing_key != resolved_lock_path:
                index.pop(existing_key, None)
                endpoints.pop(existing_key, None)
            existing_ep_key = self._lookup_anchor_key(endpoints, resolved_lock_path)
            if existing_ep_key is not None and existing_ep_key != resolved_lock_path:
                endpoints.pop(existing_ep_key, None)
            index[resolved_lock_path] = srv_tools
            endpoints[resolved_lock_path] = srv_endpoints
            self._write_tool_index_locked(index_path, index, endpoints, index_key, groups=groups)

    def _remove_tool_index_entry(self, resolved_lock_path: str) -> None:
        index_path = self._tool_index_path()
        if not index_path.exists():
            return
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        with self._lock_or_drift(index_path):
            try:
                index, endpoints, groups = self._read_tool_index_full_locked(index_path, index_key)
            except SchemaDriftError:
                index, endpoints, groups = {}, {}, {}
            matched_key = self._lookup_anchor_key(index, resolved_lock_path)
            matched_ep = self._lookup_anchor_key(endpoints, resolved_lock_path)
            if matched_key is not None or matched_ep is not None:
                if matched_key is not None:
                    index.pop(matched_key, None)
                if matched_ep is not None:
                    endpoints.pop(matched_ep, None)
                self._write_tool_index_locked(index_path, index, endpoints, index_key, groups=groups)

    def register_lockfile_group(
        self,
        lock_paths: Sequence[Path],
        group_id: str,
    ) -> None:
        """Associate lockfile paths belonging to the same client config for scoped shadowing checks."""
        if not lock_paths or not group_id:
            return
        index_path = self._tool_index_path()
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        with self._lock_or_drift(index_path):
            index, endpoints, groups = self._read_tool_index_full_locked(index_path, index_key)
            changed = False
            for lp in lock_paths:
                resolved = normalize_anchor_path(lp)
                existing_key = self._lookup_anchor_key(groups, resolved)
                if existing_key is not None and existing_key != resolved:
                    groups.pop(existing_key, None)
                    changed = True
                if groups.get(resolved) != group_id:
                    groups[resolved] = group_id
                    changed = True
            if changed:
                self._write_tool_index_locked(index_path, index, endpoints, index_key, groups=groups)

    def read_scoped_cross_lockfile_tools(self) -> list[tuple[str, str, str]]:
        """Return ``(lock_path, server_id, tool_name)`` across lockfiles sharing the same config/per-server scope."""
        index_path = self._tool_index_path()
        if not index_path.exists():
            return []
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        self_resolved = self._resolve_path_str()
        norm_self = os.path.normcase(self_resolved)
        self_sibling = self._per_server_sibling_group_key(Path(self_resolved))
        with self._lock_or_drift(index_path):
            index, _endpoints, groups = self._read_tool_index_full_locked(index_path, index_key)
        self_grp_key = self._lookup_anchor_key(groups, self_resolved)
        self_group = groups.get(self_grp_key) if self_grp_key is not None else None
        out: list[tuple[str, str, str]] = []
        for lp, srv_map in index.items():
            if os.path.normcase(lp) == norm_self or not Path(lp).exists():
                continue
            lp_grp_key = self._lookup_anchor_key(groups, lp)
            lp_group = groups.get(lp_grp_key) if lp_grp_key is not None else None
            same_group = self_group is not None and lp_group == self_group
            same_sibling = (
                self_sibling is not None
                and self._per_server_sibling_group_key(Path(lp)) == self_sibling
            )
            if not (same_group or same_sibling):
                continue
            for sid, tool_names in srv_map.items():
                for tname in tool_names:
                    out.append((lp, sid, tname))
        return out

    def read_cross_lockfile_tools(self) -> list[tuple[str, str, str]]:
        """Return ``(lock_path, server_id, tool_name)`` across other existing lockfiles in state dir (B11)."""
        index_path = self._tool_index_path()
        if not index_path.exists():
            return []
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        norm_self = os.path.normcase(self._resolve_path_str())
        with self._lock_or_drift(index_path):
            index, _endpoints = self._read_tool_index_locked(index_path, index_key)
        out: list[tuple[str, str, str]] = []
        for lp, srv_map in index.items():
            if os.path.normcase(lp) == norm_self or not Path(lp).exists():
                continue
            for sid, tool_names in srv_map.items():
                for tname in tool_names:
                    out.append((lp, sid, tname))
        return out

    def read_cross_lockfile_endpoints(self) -> dict[tuple[str, str], str]:
        """Return ``{(lock_path, server_id): endpoint_or_cmd}`` for other existing lockfiles."""
        index_path = self._tool_index_path()
        if not index_path.exists():
            return {}
        index_key = _get_tool_index_hmac_key(fail_closed=True)
        norm_self = os.path.normcase(self._resolve_path_str())
        with self._lock_or_drift(index_path):
            _index, endpoints = self._read_tool_index_locked(index_path, index_key)
        out: dict[tuple[str, str], str] = {}
        for lp, ep_map in endpoints.items():
            if os.path.normcase(lp) == norm_self or not Path(lp).exists():
                continue
            for sid, ep in ep_map.items():
                out[(lp, sid)] = ep
        return out

    def _clear_stale_anchors(self, resolved_lock_path: str) -> None:
        self._had_lockfile = False
        with contextlib.suppress(OSError):
            self._meta_path.unlink(missing_ok=True)
        anchors_path = self._anchors_registry_path()
        if anchors_path.exists():
            anchor_key = _get_anchor_hmac_key(fail_closed=True)
            with self._lock_or_drift(anchors_path):
                try:
                    anchors = self._read_anchors_registry_locked(anchors_path, anchor_key)
                except SchemaDriftError:
                    anchors = {}
                matched_key = self._lookup_anchor_key(anchors, resolved_lock_path)
                if matched_key is not None:
                    del anchors[matched_key]
                    self._write_anchors_registry_locked(anchors_path, anchors, anchor_key)
        self._remove_tool_index_entry(resolved_lock_path)

    def _read_and_verify_meta(
        self, meta_bytes: bytes | None, resolved_path_str: str, anchor_key: bytes
    ) -> tuple[dict[str, Any], bytes]:
        try:
            raw_meta_bytes = (
                meta_bytes if meta_bytes is not None else self._meta_path.read_bytes()
            )
            meta_raw = json.loads(
                raw_meta_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys
            )
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise SchemaDriftError(
                f"Corrupt integrity sidecar for lockfile '{self.path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_lockfile_anchor"},
            ) from exc
        verified_meta = _verify_anchor_record(
            meta_raw,
            expected_lock_path=resolved_path_str,
            anchor_key=anchor_key,
            display_path=self.path,
        )
        return verified_meta, raw_meta_bytes

    def _load_verified(self) -> LockfileDocument | None:
        try:
            hmac_key = self._check_lock_key_policy(stacklevel=3)
        except SchemaDriftError:
            self._clear_cache()
            raise

        resolved_path_str = self._resolve_path_str()

        if not self.path.exists():
            self._clear_cache()
            has_anchor = self._has_anchor_entry(resolved_path_str)
            previously_existed = (
                self._had_lockfile or self._meta_path.exists() or has_anchor
            )
            if previously_existed:
                if self._missing_lockfile_policy == MissingLockfilePolicy.STRICT:
                    raise SchemaDriftError(
                        f"Lockfile '{self.path}' was deleted after pinning; refusing silent TOFU fallback",
                        data={"path": str(self.path), "reason": "lockfile_deleted"},
                    )
                if self._missing_lockfile_policy == MissingLockfilePolicy.WARN:
                    warnings.warn(
                        f"SECURITY WARNING: Lockfile '{self.path}' was deleted after pinning; "
                        "re-entering TOFU per missing_lockfile_policy='warn'.",
                        UserWarning,
                        stacklevel=3,
                    )
                self._clear_stale_anchors(resolved_path_str)
            return None

        self._had_lockfile = True

        try:
            raw_bytes = self.path.read_bytes()
        except OSError as exc:
            self._clear_cache()
            raise SchemaDriftError(
                f"Corrupt or invalid lockfile '{self.path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_lockfile"},
            ) from exc

        meta_bytes: bytes | None = None
        cur_state_dir = get_state_dir()
        anchors_path = cur_state_dir / "lock_anchors.json"
        cur_anchors_bytes: bytes | None = None

        if self._meta_path.exists():
            with contextlib.suppress(OSError):
                meta_bytes = self._meta_path.read_bytes()
        if anchors_path.exists():
            with contextlib.suppress(OSError):
                cur_anchors_bytes = anchors_path.read_bytes()
        if cur_anchors_bytes is not None or (
            not (cur_state_dir / ".lock_registry.init").exists()
            and not has_integrity_subsystem_init("lock")
        ):
            cached_hit = self._match_cached_entry(
                raw_bytes=raw_bytes,
                hmac_key=hmac_key,
                cur_state_dir=cur_state_dir,
                meta_bytes=meta_bytes,
                cur_anchors_bytes=cur_anchors_bytes,
            )
            if cached_hit is not None:
                return cached_hit

        self._clear_cache()

        try:
            raw_text = raw_bytes.decode("utf-8")
            raw_data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
            doc = LockfileDocument.model_validate(raw_data)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, ValidationError) as exc:
            raise SchemaDriftError(
                f"Corrupt or invalid lockfile '{self.path}': {exc}",
                data={"path": str(self.path), "reason": "corrupt_lockfile"},
            ) from exc

        self._verify_internal_digests(doc)

        if doc.hmac_sha256 and not hmac_key:
            raise SchemaDriftError(
                f"Signed lockfile '{self.path}' requires '{self._hmac_env_var}' to be set"
                + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                data={
                    "path": str(self.path),
                    "reason": "missing_lock_key_for_signed_lockfile",
                    "env_var": self._hmac_env_var,
                    "state_dir": str(cur_state_dir),
                },
            )

        if hmac_key:
            if not doc.hmac_sha256:
                raise SchemaDriftError(
                    "Lockfile missing required HMAC signature",
                    data={"path": str(self.path), "reason": "missing_hmac"},
                )
            expected_hmac = _compute_document_hmac(doc, hmac_key)
            if not safe_compare_digest(doc.hmac_sha256, expected_hmac):
                raise SchemaDriftError(
                    "Lockfile HMAC signature verification failed",
                    data={"path": str(self.path), "reason": "hmac_mismatch"},
                )
            actual_canonical_sha = _compute_canonical_doc_sha256(doc)
            state_key_path = cur_state_dir / "integrity.key"
            ci_stateless_keyed = (
                self._allow_ci_stateless
                and not self._meta_path.exists()
                and not self._anchors_registry_path().exists()
                and not self._registry_sentinel_path().exists()
                and not state_key_path.exists()
            )
            if ci_stateless_keyed:
                verified_anchor, cur_anchors_bytes = None, None
            else:
                anchor_key = _get_anchor_hmac_key(fail_closed=True)
                verified_anchor, cur_anchors_bytes = self._get_verified_anchor_entry(
                    resolved_path_str, anchor_key
                )
                if verified_anchor is not None:
                    if not self._meta_path.exists():
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' is missing local rollback sidecar (.meta)",
                            data={"path": str(self.path), "reason": "missing_lockfile_anchor"},
                        )
                    verified_meta, meta_bytes = self._read_and_verify_meta(
                        meta_bytes, resolved_path_str, anchor_key
                    )
                    min_expected_gen = max(
                        verified_anchor["max_generation"], verified_meta["max_generation"]
                    )
                    if doc.generation < min_expected_gen:
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' failed local rollback check (generation {doc.generation} < {min_expected_gen})",
                            data={
                                "path": str(self.path),
                                "reason": "lockfile_rollback",
                                "generation": doc.generation,
                                "expected_min_generation": min_expected_gen,
                            },
                        )
                    if not safe_compare_digest(
                        verified_anchor["canonical_doc_sha256"], actual_canonical_sha
                    ) or not safe_compare_digest(
                        verified_meta["canonical_doc_sha256"], actual_canonical_sha
                    ):
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' failed local rollback anchor check",
                            data={"path": str(self.path), "reason": "anchor_digest_mismatch"},
                        )
                elif not self._allow_ci_stateless or self._meta_path.exists():
                    if not self._meta_path.exists():
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' is missing local integrity anchor (.meta)",
                            data={"path": str(self.path), "reason": "missing_lockfile_anchor"},
                        )
                    verified_meta, meta_bytes = self._read_and_verify_meta(
                        meta_bytes, resolved_path_str, anchor_key
                    )
                    if doc.generation < verified_meta["max_generation"]:
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' failed local sidecar rollback check (generation {doc.generation} < {verified_meta['max_generation']})",
                            data={
                                "path": str(self.path),
                                "reason": "lockfile_rollback",
                                "generation": doc.generation,
                                "expected_min_generation": verified_meta["max_generation"],
                            },
                        )
                    if not safe_compare_digest(
                        verified_meta["canonical_doc_sha256"], actual_canonical_sha
                    ):
                        raise SchemaDriftError(
                            f"Signed lockfile '{self.path}' failed local sidecar rollback check",
                            data={"path": str(self.path), "reason": "anchor_digest_mismatch"},
                        )
                    raise SchemaDriftError(
                        f"Signed lockfile '{self.path}' is not registered in user integrity anchors"
                        + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                        data={
                            "path": str(self.path),
                            "reason": "missing_user_anchor",
                            "state_dir": str(cur_state_dir),
                        },
                    )
        else:
            anchor_key = _get_anchor_hmac_key(fail_closed=True)
            if not self._meta_path.exists():
                raise SchemaDriftError(
                    f"Unkeyed lockfile '{self.path}' is missing local integrity anchor (.meta)",
                    data={"path": str(self.path), "reason": "missing_lockfile_anchor"},
                )
            verified_meta, meta_bytes = self._read_and_verify_meta(
                meta_bytes, resolved_path_str, anchor_key
            )
            verified_anchor, cur_anchors_bytes = self._get_verified_anchor_entry(
                resolved_path_str, anchor_key
            )
            if verified_anchor is None:
                raise SchemaDriftError(
                    f"Unkeyed lockfile '{self.path}' is not registered in user integrity anchors"
                    + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                    data={
                        "path": str(self.path),
                        "reason": "missing_user_anchor",
                        "state_dir": str(cur_state_dir),
                    },
                )

            if verified_meta["has_operator_hmac"] or verified_anchor["has_operator_hmac"]:
                raise SchemaDriftError(
                    f"Signed lockfile '{self.path}' cannot be downgraded when '{self._hmac_env_var}' is unset"
                    + _anchor_env_hint(cur_state_dir, self._hmac_env_var),
                    data={
                        "path": str(self.path),
                        "reason": "missing_lock_key_for_signed_lockfile",
                        "env_var": self._hmac_env_var,
                        "state_dir": str(cur_state_dir),
                    },
                )

            min_expected_gen = max(
                verified_meta["max_generation"], verified_anchor["max_generation"]
            )
            if doc.generation < min_expected_gen:
                raise SchemaDriftError(
                    f"Lockfile '{self.path}' failed local rollback check (generation {doc.generation} < {min_expected_gen})",
                    data={
                        "path": str(self.path),
                        "reason": "lockfile_rollback",
                        "generation": doc.generation,
                        "expected_min_generation": min_expected_gen,
                    },
                )

            actual_canonical_sha = _compute_canonical_doc_sha256(doc)
            if not safe_compare_digest(
                verified_meta["canonical_doc_sha256"], actual_canonical_sha
            ) or not safe_compare_digest(
                verified_anchor["canonical_doc_sha256"], actual_canonical_sha
            ):
                raise SchemaDriftError(
                    f"Lockfile '{self.path}' failed local integrity anchor check (unauthorized modification)",
                    data={"path": str(self.path), "reason": "anchor_digest_mismatch"},
                )

        frozen_doc = _freeze_doc_for_cache(doc)
        with self._cache_lock:
            self._cache_entry = (
                raw_bytes,
                meta_bytes,
                cur_anchors_bytes,
                cur_state_dir,
                hmac_key,
                frozen_doc,
            )
        return frozen_doc

    def load_readonly(self) -> LockfileDocument | None:
        """Load and verify lockfile, returning cached verified model when bytes & HMAC/anchor match."""
        cached = self._try_fast_cache_hit()
        if cached is not None:
            return cached
        if self.path.parent.exists():
            with self._lock_or_drift(self.path):
                return self._load_verified()
        return self._load_verified()

    def load(self) -> LockfileDocument | None:
        """Load and strictly verify lockfile integrity; return None if file does not exist."""
        if self.path.parent.exists():
            with self._lock_or_drift(self.path):
                doc = self._load_verified()
        else:
            doc = self._load_verified()
        return _thaw_doc_mutable(doc) if doc is not None else None

    def _verify_tool_map_digests(
        self,
        server_id: str,
        tools_map: Mapping[str, PinnedToolDigest],
        *,
        scope_label: str = "",
    ) -> None:
        for tool_name, digest in tools_map.items():
            snap = digest.canonical_snapshot
            if snap.get("name") != tool_name:
                raise SchemaDriftError(
                    f"Lockfile tool snapshot name mismatch for '{tool_name}' on '{server_id}'{scope_label}",
                    data={
                        "server_id": server_id,
                        "tool": tool_name,
                        "reason": "snapshot_name_mismatch",
                    },
                )
            checks = (
                ("sha256", sha256_jcs(snap), digest.sha256),
                (
                    "description_sha256",
                    sha256_jcs(snap.get("description")),
                    digest.description_sha256,
                ),
                (
                    "input_schema_sha256",
                    sha256_jcs(snap.get("inputSchema", {})),
                    digest.input_schema_sha256,
                ),
                (
                    "annotations_sha256",
                    sha256_jcs(snap.get("annotations")),
                    digest.annotations_sha256,
                ),
            )
            for field_name, computed, stored in checks:
                if not safe_compare_digest(computed, stored):
                    raise SchemaDriftError(
                        f"Lockfile integrity check failed on '{server_id}.{tool_name}.{field_name}'{scope_label}",
                        data={
                            "server_id": server_id,
                            "tool": tool_name,
                            "field": field_name,
                            "expected": computed,
                            "actual": stored,
                            "reason": "digest_self_check_failed",
                        },
                    )

    def _verify_internal_digests(self, doc: LockfileDocument) -> None:
        """Fail closed if any snapshot, sub-digest, or aggregate digest has been tampered with."""
        for server_id, entry in doc.servers.items():
            self._verify_tool_map_digests(server_id, entry.tools)
            for ver_key, var_pin in entry.protocol_variants.items():
                self._verify_tool_map_digests(
                    server_id, var_pin.tools, scope_label=f" ({ver_key})"
                )
                opt_map = getattr(var_pin, "optional_tools", None) or {}
                if opt_map:
                    self._verify_tool_map_digests(
                        server_id, opt_map, scope_label=f" ({ver_key}:optional)"
                    )
                expected_var_agg = compute_server_aggregate_sha256(
                    discover_sha256=var_pin.discover_sha256,
                    tools=var_pin.tools,
                    resources=var_pin.resources,
                    prompts=var_pin.prompts,
                    tools_pinned=var_pin.tools_pinned,
                    resources_pinned=var_pin.resources_pinned,
                    prompts_pinned=var_pin.prompts_pinned,
                    optional_tools=opt_map,
                    initialize_sha256=var_pin.initialize_sha256,
                    resource_templates=var_pin.resource_templates,
                )
                if not safe_compare_digest(expected_var_agg, var_pin.aggregate_sha256):
                    raise SchemaDriftError(
                        f"Lockfile aggregate digest mismatch for server '{server_id}' ({ver_key})",
                        data={
                            "server_id": server_id,
                            "protocol_version": ver_key,
                            "expected": expected_var_agg,
                            "actual": var_pin.aggregate_sha256,
                            "reason": "aggregate_digest_mismatch",
                        },
                    )

            expected_agg = compute_server_aggregate_sha256(
                discover_sha256=entry.discover_sha256,
                tools=entry.tools,
                resources=entry.resources,
                prompts=entry.prompts,
                tools_pinned=entry.tools_pinned,
                resources_pinned=entry.resources_pinned,
                prompts_pinned=entry.prompts_pinned,
                protocol_variants=entry.protocol_variants,
                initialize_sha256=entry.initialize_sha256,
                resource_templates=entry.resource_templates,
            )
            if not safe_compare_digest(expected_agg, entry.aggregate_sha256):
                raise SchemaDriftError(
                    f"Lockfile aggregate digest mismatch for server '{server_id}'",
                    data={
                        "server_id": server_id,
                        "expected": expected_agg,
                        "actual": entry.aggregate_sha256,
                        "reason": "aggregate_digest_mismatch",
                    },
                )

    def save_atomic(self, doc: LockfileDocument) -> None:
        """Sign with operator HMAC (if set) + local integrity anchors and atomically write lockfile."""
        self._clear_cache()
        hmac_key = self._check_lock_key_policy(stacklevel=3)
        resolved_path_str = self._resolve_path_str()

        with self._lock_or_drift(self.path):
            anchor_key = _get_anchor_hmac_key(fail_closed=True)
            prev_max_gen = 0
            verified_anchor, _ = self._get_verified_anchor_entry(resolved_path_str, anchor_key)
            if verified_anchor is not None:
                prev_max_gen = max(prev_max_gen, int(verified_anchor["max_generation"]))
            if self._meta_path.exists():
                with contextlib.suppress(SchemaDriftError):
                    verified_meta, _ = self._read_and_verify_meta(
                        None, resolved_path_str, anchor_key
                    )
                    prev_max_gen = max(prev_max_gen, int(verified_meta["max_generation"]))

            next_gen = (
                max(doc.generation, prev_max_gen + 1)
                if prev_max_gen >= 1
                else max(1, doc.generation)
            )
            doc.generation = next_gen

            if hmac_key:
                doc.hmac_sha256 = _compute_document_hmac(doc, hmac_key)
            else:
                doc.hmac_sha256 = None

            serialized = (
                json.dumps(doc.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
            )
            payload_bytes = serialized.encode("utf-8")
            canonical_doc_sha = _compute_canonical_doc_sha256(doc)
            server_list = sorted(doc.servers.keys())

            had_existing_lockfile = self.path.exists()
            atomic_write_bytes(self.path, payload_bytes)
            try:
                anchor_record = _build_anchor_record(
                    canonical_doc_sha256=canonical_doc_sha,
                    has_operator_hmac=bool(hmac_key),
                    lock_path=resolved_path_str,
                    anchor_key=anchor_key,
                    max_generation=next_gen,
                    servers=server_list,
                )
                meta_bytes = (
                    json.dumps(anchor_record, indent=2, ensure_ascii=False) + "\n"
                ).encode("utf-8")
                atomic_write_bytes(self._meta_path, meta_bytes)
                anchors_bytes = self._upsert_anchor_entry(
                    resolved_path_str, anchor_record, anchor_key
                )
                self._upsert_tool_index_for_doc(resolved_path_str, doc)
            except Exception:
                if not had_existing_lockfile and not hmac_key:
                    with contextlib.suppress(OSError):
                        self.path.unlink(missing_ok=True)
                    with contextlib.suppress(OSError):
                        self._meta_path.unlink(missing_ok=True)
                    with contextlib.suppress(Exception):
                        self._clear_stale_anchors(resolved_path_str)
                    self._had_lockfile = False
                raise
            self._had_lockfile = True
            frozen_doc = _freeze_doc_for_cache(doc)
            with self._cache_lock:
                self._cache_entry = (
                    payload_bytes,
                    meta_bytes,
                    anchors_bytes,
                    get_state_dir(),
                    hmac_key,
                    frozen_doc,
                )


__all__ = [
    "LockfileDocument",
    "PinnedServerEntry",
    "PinnedToolDigest",
    "ProtocolEraPin",
    "SchemaLockStore",
    "build_tool_snapshot",
    "compute_server_aggregate_sha256",
    "compute_tool_digest",
]
