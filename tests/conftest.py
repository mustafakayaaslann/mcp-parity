"""Shared pytest fixtures, loopback network guard, and HTTP/stdio test harnesses."""

from __future__ import annotations

import asyncio
import contextlib
import os as _os_a
import socket
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from tests.vulnmcp.mock_server import VulnMCPServer
from tests.vulnmcp.profiles import AttackProfile, DriftVariant, ProfileConfig


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register Manager B runner option for opt-in legacy TOFU test execution."""
    parser.addoption(
        "--b-implicit-tofu",
        action="store_true",
        default=False,
        help="Run legacy non-test_b_ tests with explicit opt-in implicit TOFU enabled.",
    )


@pytest.fixture(autouse=True)
def _b_implicit_tofu_optin_mode(request: pytest.FixtureRequest) -> Any:
    """Enable allow_implicit_tofu ONLY for non-test_b_ tests when --b-implicit-tofu is passed."""
    if not request.config.getoption("--b-implicit-tofu"):
        yield
        return
    if Path(str(request.node.fspath)).name.startswith("test_b_"):
        yield
        return
    from mcp_parity.config import SchemaLockConfig, ShieldConfig

    field_info = SchemaLockConfig.model_fields["allow_implicit_tofu"]
    orig_default = field_info.default
    field_info.default = True
    SchemaLockConfig.model_rebuild(force=True)
    ShieldConfig.model_rebuild(force=True)
    try:
        yield
    finally:
        field_info.default = orig_default
        SchemaLockConfig.model_rebuild(force=True)
        ShieldConfig.model_rebuild(force=True)


@pytest.fixture(autouse=True)
def _upstream_rebinding_probe_opt_in(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Skip the upstream DNS rebinding probe outside tests that opt in.

    The probe sends one extra POST (and maybe a DELETE) to the upstream on the
    first request. Older tests count upstream requests or replay canned
    responses, so they run with the probe switched off. Tests in
    test_dns_rebinding.py keep the real check.
    """
    if Path(str(request.node.fspath)).name == "test_dns_rebinding.py":
        return
    from mcp_parity.transport.http_proxy import StreamableHttpProxy

    async def _no_probe(self: StreamableHttpProxy) -> None:
        return None

    monkeypatch.setattr(StreamableHttpProxy, "_check_upstream_rebinding", _no_probe)


@pytest.fixture(autouse=True)
def _b_isolate_state_dir(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Isolate MCP_PARITY_STATE_DIR and repo-root relative lock/audit defaults per test (F10/K9)."""
    from mcp_parity.schema_lock.lockfile import SchemaLockStore
    from mcp_parity.telemetry.audit_log import AuditLogger

    state_dir = tmp_path_factory.mktemp("mcp-parity-state")
    monkeypatch.setenv("MCP_PARITY_STATE_DIR", str(state_dir))

    repo_root = Path(__file__).resolve().parent.parent.resolve()
    iso_cwd_files = tmp_path_factory.mktemp("mcp-parity-root-defaults")
    orig_store_init = SchemaLockStore.__init__
    orig_audit_init = AuditLogger.__init__

    def _redirect_repo_default(path_val: Path | str, default_name: str) -> Path:
        p = Path(path_val)
        if (
            not p.is_absolute()
            and Path.cwd().resolve() == repo_root
            and p == Path(default_name)
        ):
            return iso_cwd_files / default_name
        return p

    def _isolated_store_init(self: Any, path: Path | str = Path("mcp-parity.lock.json"), *args: Any, **kwargs: Any) -> None:
        orig_store_init(self, _redirect_repo_default(path, "mcp-parity.lock.json"), *args, **kwargs)

    def _isolated_audit_init(self: Any, log_path: Path | str = Path("mcp-parity-audit.jsonl"), *args: Any, **kwargs: Any) -> None:
        orig_audit_init(self, _redirect_repo_default(log_path, "mcp-parity-audit.jsonl"), *args, **kwargs)

    monkeypatch.setattr(SchemaLockStore, "__init__", _isolated_store_init)
    monkeypatch.setattr(AuditLogger, "__init__", _isolated_audit_init)


class FakeClock:
    """Deterministic millisecond clock for ttlMs expiration tests without sleeping."""

    def __init__(self, initial_ms: int = 1_000_000) -> None:
        self._now_ms = initial_ms

    def monotonic_ms(self) -> int:
        return self._now_ms

    def advance_ms(self, delta: int) -> int:
        self._now_ms += delta
        return self._now_ms


@pytest.fixture(scope="session", autouse=True)
def block_external_network() -> Any:
    """Fail-closed network isolation: disallow real sockets outside 127.0.0.1 / ::1."""
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex

    def _check_address(address: Any) -> None:
        if isinstance(address, tuple) and len(address) >= 1:
            host = str(address[0])
            if host not in {"127.0.0.1", "::1", "localhost", ""}:
                raise AssertionError(f"External network connection forbidden in tests: {address!r}")

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        _check_address(address)
        return orig_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> int:
        _check_address(address)
        return orig_connect_ex(self, address)

    socket.socket.connect = guarded_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = guarded_connect_ex  # type: ignore[method-assign]
    yield
    socket.socket.connect = orig_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = orig_connect_ex  # type: ignore[method-assign]


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def temp_lockfile(tmp_path: Path) -> Path:
    return tmp_path / "mcp-parity.lock.json"


@pytest.fixture
def cli_runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
async def make_vulnmcp_http(fake_clock: FakeClock) -> AsyncIterator[Callable[..., Any]]:
    """Factory that starts isolated ephemeral 127.0.0.1:0 VulnMCPServer instances."""
    servers: list[VulnMCPServer] = []

    async def _factory(
        profile: AttackProfile = AttackProfile.P5_BENIGN_CORPUS,
        ttl_ms: int = 300_000,
        rug_pull_after_n: int = 3,
        drift_variant: DriftVariant = DriftVariant.DESCRIPTION,
        force_sse: bool = False,
        clock: Any | None = None,
        simulate_401_resource_metadata: str | None = None,
    ) -> VulnMCPServer:
        cfg = ProfileConfig(
            profile=profile,
            ttl_ms=ttl_ms,
            rug_pull_after_n=rug_pull_after_n,
            drift_variant=drift_variant,
            force_sse=force_sse,
            simulate_401_resource_metadata=simulate_401_resource_metadata,
        )
        srv = VulnMCPServer(config=cfg, clock=clock or fake_clock)
        await srv.start_http("127.0.0.1", 0)
        servers.append(srv)
        return srv

    yield _factory
    for srv in servers:
        await srv.stop()


@pytest.fixture
async def shield_http_proxy(
    temp_lockfile: Path,
    tmp_path: Path,
    fake_clock: FakeClock,
) -> AsyncIterator[Callable[..., Any]]:
    """Factory starting a live 127.0.0.1:0 StreamableHttpProxy with injectable config & clock."""
    started: list[tuple[Any, httpx.AsyncClient]] = []

    async def _factory(
        upstream_url: str,
        server_id: str = "vulnmcp-http",
        *,
        config: Any | None = None,
        clock: Any | None = None,
        lockfile_path: Path | None = None,
        audit_path: Path | None = None,
    ) -> tuple[Any, httpx.AsyncClient]:
        from mcp_parity.auth.token_guard import TokenAndAuthGuard
        from mcp_parity.config import ShieldConfig
        from mcp_parity.engine.classifier import LexicalHeuristicScorer
        from mcp_parity.engine.normalizer import CanonicalNormalizer
        from mcp_parity.engine.pipeline import SanitizerPipeline
        from mcp_parity.engine.rules import DeterministicRuleScanner
        from mcp_parity.schema_lock.lockfile import SchemaLockStore
        from mcp_parity.schema_lock.manager import SchemaLockManager
        from mcp_parity.telemetry.audit_log import AuditLogger
        from mcp_parity.telemetry.console import RichTelemetrySink
        from mcp_parity.transport.http_proxy import StreamableHttpProxy

        cfg = config if config is not None else ShieldConfig()
        effective_lockfile = lockfile_path or (
            cfg.schema_lock.lockfile_path
            if cfg.schema_lock.lockfile_path != Path("mcp-parity.lock.json")
            else temp_lockfile
        )
        effective_audit = audit_path or (
            cfg.audit_log_path
            if cfg.audit_log_path != Path("mcp-parity-audit.jsonl")
            else (tmp_path / "audit.jsonl")
        )
        effective_clock = clock if clock is not None else fake_clock

        pipeline = SanitizerPipeline(
            cfg.sanitizer,
            CanonicalNormalizer(cfg.sanitizer),
            DeterministicRuleScanner(cfg.sanitizer),
            LexicalHeuristicScorer(),
        )
        store = SchemaLockStore(effective_lockfile, hmac_env_var=cfg.schema_lock.hmac_env_var)
        schema_lock = SchemaLockManager(cfg.schema_lock, store, clock=effective_clock)
        audit = AuditLogger(effective_audit, enable_hash_chain=cfg.enable_audit_hash_chain)

        proxy = StreamableHttpProxy(
            upstream_url=upstream_url,
            server_id=server_id,
            listen_host="127.0.0.1",
            listen_port=0,
            config=cfg,
            schema_lock=schema_lock,
            pipeline=pipeline,
            auth_guard=TokenAndAuthGuard(cfg.auth),
            telemetry=RichTelemetrySink(quiet=True),
            audit=audit,
        )
        await proxy.start()
        client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.bound_port}", timeout=5.0)
        started.append((proxy, client))
        return proxy, client

    yield _factory
    for proxy, client in started:
        with contextlib.suppress(Exception):
            await client.aclose()
        with contextlib.suppress(Exception):
            await proxy.stop()


def _config_has_audit_path_a(extra_args: list[str]) -> bool:
    for idx, arg in enumerate(extra_args):
        if arg in {"--config", "-c"} and idx + 1 < len(extra_args):
            cfg_file = Path(extra_args[idx + 1])
            if cfg_file.exists():
                try:
                    return "audit_log_path" in cfg_file.read_text(encoding="utf-8")
                except OSError:
                    return False
    return False


async def pin_vulnmcp_http_server(
    srv: VulnMCPServer,
    lockfile_path: Path,
    server_id: str = "vulnmcp-http",
    *,
    include_discover: bool = True,
    include_tools: bool = True,
    include_resources: bool = False,
    include_prompts: bool = False,
    clock: Any | None = None,
    allow_cross_server_same_name: bool = False,
) -> None:
    """Explicitly pre-pin a clean VulnMCPServer HTTP endpoint using SchemaLockManager."""
    from mcp_parity.config import PinMode, SchemaLockConfig
    from mcp_parity.schema_lock.lockfile import SchemaLockStore
    from mcp_parity.schema_lock.manager import SchemaLockManager

    sl_cfg = SchemaLockConfig(
        lockfile_path=lockfile_path,
        pin_mode=PinMode.TOFU,
        allow_cross_server_same_name=allow_cross_server_same_name,
    )
    store = SchemaLockStore(lockfile_path, allow_initial_pin=True)
    mgr = SchemaLockManager(sl_cfg, store, clock=clock, allow_initial_pin=True)

    async with httpx.AsyncClient(timeout=5.0) as client:
        async def _rpc(
            method: str, req_id: int, params: dict[str, Any] | None = None
        ) -> dict[str, Any]:
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": method,
            }
            if params and isinstance(params.get("name"), str):
                headers["Mcp-Name"] = params["name"]
            r = await client.post(
                srv.base_url,
                headers=headers,
                json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
            )
            r.raise_for_status()
            return r.json().get("result") or {}

        if include_discover:
            mgr.verify_or_pin_discover(server_id, srv.base_url, await _rpc("server/discover", 9001))
        if include_tools:
            mgr.verify_or_pin_tools_list(server_id, srv.base_url, await _rpc("tools/list", 9002))
        if include_resources:
            mgr.verify_or_pin_resources_list(server_id, srv.base_url, await _rpc("resources/list", 9003))
        if include_prompts:
            prompts_res = await _rpc("prompts/list", 9004)
            mgr.verify_or_pin_prompts_list(server_id, srv.base_url, prompts_res)
            # Like `mcp-parity pin` (0.2.3), record each prompt body so explicit-pin-only mode
            # does not refuse prompts/get at runtime.
            bodies: dict[str, Any] = {}
            for i, prompt in enumerate(prompts_res.get("prompts") or []):
                name = prompt.get("name") if isinstance(prompt, dict) else None
                if isinstance(name, str):
                    body = await _rpc("prompts/get", 9100 + i, {"name": name})
                    bodies[f"get:{name}"] = (body, {})
            if bodies:
                mgr.record_pin_extras(server_id, srv.base_url, {None: {"prompt_bodies": bodies}})


@pytest.fixture
async def stdio_harness(
    request: pytest.FixtureRequest, temp_lockfile: Path, tmp_path: Path
) -> AsyncIterator[Callable[..., Any]]:
    """Spawn `mcp-parity wrap` around a live VulnMCPServer stdio subprocess with isolation and coverage."""
    procs: list[asyncio.subprocess.Process] = []
    cov_sources = getattr(request.config.option, "cov_source", None)
    cov_cfg_path = str((Path(__file__).resolve().parent.parent / "pyproject.toml").resolve())
    use_optin_tofu = bool(request.config.getoption("--b-implicit-tofu")) and not Path(
        str(request.node.fspath)
    ).name.startswith("test_b_")

    async def _spawn(
        profile: AttackProfile,
        extra_args: list[str] | None = None,
        *,
        env: dict[str, str] | None = None,
        lockfile_path: Path | None = None,
        audit_log_path: Path | None = None,
        rug_pull_after_n: int = 3,
        drift_variant: DriftVariant = DriftVariant.DESCRIPTION,
        ttl_ms: int = 300_000,
    ) -> dict[str, Any]:
        effective_lock = lockfile_path or temp_lockfile
        effective_audit = audit_log_path or (tmp_path / f"stdio-audit-{len(procs)}.jsonl")
        extra_list = list(extra_args or [])

        proc_env: dict[str, str]
        if env is not None:
            proc_env = dict(env)
            if "MCP_PARITY_STATE_DIR" not in proc_env:
                state_override = _os_a.environ.get("MCP_PARITY_STATE_DIR")
                if state_override:
                    proc_env["MCP_PARITY_STATE_DIR"] = state_override
        else:
            proc_env = dict(_os_a.environ)

        if cov_sources:
            proc_env["COVERAGE_PROCESS_START"] = cov_cfg_path

        has_audit_flag = any(a == "--audit-log" or a.startswith("--audit-log=") for a in extra_list)
        audit_args = (
            []
            if (has_audit_flag or _config_has_audit_path_a(extra_list))
            else ["--audit-log", str(effective_audit)]
        )
        tofu_args: list[str] = []
        if (
            use_optin_tofu
            and "--allow-implicit-tofu" not in extra_list
            and not ("--pin-mode" in extra_list and "strict" in extra_list)
        ):
            tofu_args.append("--allow-implicit-tofu")

        cmd = [
            sys.executable,
            "-m",
            "mcp_parity",
            "wrap",
            "--lockfile",
            str(effective_lock),
            *audit_args,
            *tofu_args,
            *extra_list,
            "--",
            sys.executable,
            "-m",
            "tests.vulnmcp",
            "--transport",
            "stdio",
            "--profile",
            str(int(profile)),
            "--rug-pull-n",
            str(rug_pull_after_n),
            "--drift-variant",
            str(drift_variant.value),
            "--ttl-ms",
            str(ttl_ms),
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=proc_env,
        )
        procs.append(proc)
        return {"proc": proc, "lockfile": effective_lock, "audit_log": effective_audit}

    yield _spawn
    for proc in procs:
        if proc.stdin is not None:
            with contextlib.suppress(Exception):
                proc.stdin.close()
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()
        proc_transport = getattr(proc, "_transport", None)
        if proc_transport is not None:
            with contextlib.suppress(Exception):
                proc_transport.close()


def pin_vulnmcp_stdio_server(
    lockfile_path: Path,
    cmd: list[str] | str,
    server_id: str = "default",
    *,
    profile: AttackProfile = AttackProfile.P5_BENIGN_CORPUS,
    rug_pull_after_n: int = 3,
    drift_variant: DriftVariant = DriftVariant.DESCRIPTION,
    ttl_ms: int = 300_000,
    allow_cross_server_same_name: bool = False,
) -> None:
    """Explicitly pre-pin a clean VulnMCP stdio tool catalog using SchemaLockManager."""
    from mcp_parity.config import PinMode, SchemaLockConfig
    from mcp_parity.schema_lock.lockfile import SchemaLockStore
    from mcp_parity.schema_lock.manager import SchemaLockManager
    from tests.vulnmcp.profiles import get_profile_tools

    tools = get_profile_tools(
        profile,
        drifted=False,
        drift_variant=drift_variant,
    )
    endpoint = cmd if isinstance(cmd, str) else " ".join(cmd)
    sl_cfg = SchemaLockConfig(
        lockfile_path=lockfile_path,
        pin_mode=PinMode.TOFU,
        allow_cross_server_same_name=allow_cross_server_same_name,
    )
    store = SchemaLockStore(lockfile_path, allow_initial_pin=True)
    mgr = SchemaLockManager(sl_cfg, store, allow_initial_pin=True)
    mgr.verify_or_pin_tools_list(server_id, endpoint, {"tools": tools, "ttlMs": ttl_ms})
