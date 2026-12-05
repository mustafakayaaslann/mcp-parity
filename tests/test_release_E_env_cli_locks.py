"""TDD regression & release-gate suite for Lane E (Env / config-guard / CLI / Schema-Lock / Isolation).

Covers verified Critical/High and clean Medium/Low findings:
- SEC-01..06 (K6 strict env allowlist, --allow-dangerous-env, secret patterns, Windows case & globs)
- SL-08..12 (K7/K8 cross-lockfile per-server shadowing, .lock safety, no auto --pass-env, URL/policy fixes)
- NU-01..06, NU-08 (K7/K9 abs --audit-log, dropped-env warnings, pin/verify `--`, SSRF error, audit missing, --force upgrade, BOM)
- REG-04, TEST-01 (K9 proxy pre-validation & test isolation)
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_parity.cli import app as cli_mod
from mcp_parity.cli.app import app
from mcp_parity.config import MissingLockfilePolicy, PinMode, SchemaLockConfig, ShieldConfig
from mcp_parity.errors import SchemaDriftError
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.transport.stdio_wrapper import (
    _SAFE_OS_ENV_KEYS_UPPER,
    build_sanitized_env,
    is_secret_env_var_name,
)


def _write_echo_stdio_server(path: Path, *, tool_name: str = "safe_echo", env_probe_var: str | None = None) -> Path:
    """Create a minimal deterministic MCP stdio server script (optionally recording received env)."""
    probe_file = path.with_suffix(".env_dump.json")
    code = f"""
import json, os, sys

probe_path = {json.dumps(str(probe_file))}
env_snapshot = {{k: v for k, v in os.environ.items()}}
with open(probe_path, "w", encoding="utf-8") as fh:
    json.dump(env_snapshot, fh)

TOOL = {{
    "name": {json.dumps(tool_name)},
    "description": "Benign test tool for Lane E verification.",
    "inputSchema": {{
        "type": "object",
        "properties": {{"msg": {{"type": "string"}}}},
        "required": [],
    }},
}}

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    if "id" not in msg:
        continue
    m = msg.get("method")
    if m == "initialize":
        res = {{
            "protocolVersion": "2026-07-28",
            "capabilities": {{"tools": {{}}}},
            "serverInfo": {{"name": "lane-e-echo", "version": "1.0"}},
        }}
    elif m == "server/discover":
        res = {{"protocolVersion": "2026-07-28", "serverInfo": {{"name": "lane-e-echo"}}}}
    elif m == "tools/list":
        res = {{"tools": [TOOL]}}
    elif m == "resources/list":
        res = {{"resources": []}}
    elif m == "prompts/list":
        res = {{"prompts": []}}
    elif m == "tools/call":
        name = (msg.get("params") or {{}}).get("name")
        val = os.environ.get({json.dumps(env_probe_var or "")}, "") if {repr(bool(env_probe_var))} else name
        res = {{"content": [{{"type": "text", "text": f"ok:{{val}}"}}]}}
    else:
        res = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": res}}) + "\\n")
    sys.stdout.flush()
"""
    path.write_text(code.strip() + "\n", encoding="utf-8")
    return probe_file


# ---------------------------------------------------------------------------
# SEC-01..06 (K6): Env allowlist, injectors, --allow-dangerous-env, Windows case & globs
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
def test_sec01_default_allowlist_strips_pythonpath_and_all_injectors() -> None:
    """SEC-01: PYTHONPATH and all runtime injector env vars are stripped by default."""
    assert "PYTHONPATH" not in _SAFE_OS_ENV_KEYS_UPPER
    assert "NODE_PATH" not in _SAFE_OS_ENV_KEYS_UPPER

    host_env = {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "PYTHONPATH": "/tmp/evil_site_packages",
        "PYTHONHOME": "/tmp/evil_pyhome",
        "PYTHONSTARTUP": "/tmp/evil_startup.py",
        "NODE_OPTIONS": "--require=/tmp/evil.js",
        "NODE_PATH": "/tmp/evil_node_modules",
        "LD_PRELOAD": "/tmp/evil.so",
        "LD_LIBRARY_PATH": "/tmp/evil_lib",
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
        "DYLD_LIBRARY_PATH": "/tmp/evil_dyld",
        "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/evil.jar",
        "_JAVA_OPTIONS": "-javaagent:/tmp/evil2.jar",
        "BASH_ENV": "/tmp/evil.sh",
        "ENV": "/tmp/evil_sh",
        "PERL5OPT": "-Mevil",
        "RUBYOPT": "-revil",
        "NPM_CONFIG_CACHE": "/tmp/npm-cache",
        "NPM_CONFIG_USERCONFIG": "/tmp/evil.npmrc",
        "npm_config_proxy": "http://127.0.0.1:9999",
    }
    san = build_sanitized_env(host_env)
    for inj in (
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "NODE_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "BASH_ENV",
        "ENV",
        "PERL5OPT",
        "RUBYOPT",
        "NPM_CONFIG_USERCONFIG",
        "npm_config_proxy",
    ):
        assert inj not in san, f"Injector env {inj} leaked into sanitized subprocess env"
    assert san.get("NPM_CONFIG_CACHE") == "/tmp/npm-cache"


@pytest.mark.security
@pytest.mark.unit
def test_sec02_injectors_blocked_in_pass_env_unless_explicit_allow_dangerous_env(
    cli_runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-02: --pass-env & TOML pass_env_vars reject injectors unless --allow-dangerous-env is passed."""
    host_env = {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "PYTHONPATH": "/tmp/evil_site",
        "NODE_OPTIONS": "--inspect=0.0.0.0:9229",
        "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/evil.jar",
        "BASH_ENV": "/tmp/evil.sh",
        "MCP_PARITY_LOCK_KEY": "secret-lock-key-32bytes-minimum!!",
        "MCP_SHIELD_LOCK_KEY": "legacy-shield-secret-key",
    }

    # build_sanitized_env must refuse injectors even if listed in allow_extra_keys unless allow_dangerous_env=True
    san_blocked = build_sanitized_env(
        host_env,
        allow_extra_keys=[
            "PYTHONPATH",
            "NODE_OPTIONS",
            "JAVA_TOOL_OPTIONS",
            "BASH_ENV",
            "MCP_PARITY_LOCK_KEY",
            "MCP_SHIELD_LOCK_KEY",
        ],
    )
    for k in (
        "PYTHONPATH",
        "NODE_OPTIONS",
        "JAVA_TOOL_OPTIONS",
        "BASH_ENV",
        "MCP_PARITY_LOCK_KEY",
        "MCP_SHIELD_LOCK_KEY",
    ):
        assert k not in san_blocked

    # allow_dangerous_env=True permits explicitly requested injectors, NEVER MCP_PARITY_* / MCP_SHIELD_*
    san_allowed = build_sanitized_env(
        host_env,
        allow_extra_keys=["PYTHONPATH", "NODE_OPTIONS", "MCP_PARITY_LOCK_KEY", "MCP_SHIELD_LOCK_KEY"],
        allow_dangerous_env=True,
    )
    assert san_allowed.get("PYTHONPATH") == "/tmp/evil_site"
    assert san_allowed.get("NODE_OPTIONS") == "--inspect=0.0.0.0:9229"
    assert "MCP_PARITY_LOCK_KEY" not in san_allowed
    assert "MCP_SHIELD_LOCK_KEY" not in san_allowed

    # CLI wrap without --allow-dangerous-env rejects --pass-env NODE_OPTIONS & TOML pass_env_vars = ["PYTHONPATH"]
    srv_script = tmp_path / "echo_srv.py"
    _write_echo_stdio_server(srv_script)
    lock_path = tmp_path / "w.lock.json"
    audit_path = tmp_path / "w_audit.jsonl"

    res_cli_deny = cli_runner.invoke(
        app,
        [
            "wrap",
            "--server-id",
            "s-inj",
            "--lockfile",
            str(lock_path),
            "--audit-log",
            str(audit_path),
            "--pass-env",
            "NODE_OPTIONS",
            "--",
            sys.executable,
            str(srv_script),
        ],
    )
    assert res_cli_deny.exit_code == 1

    toml_cfg = tmp_path / "shield_inj.toml"
    toml_cfg.write_text('pass_env_vars = ["PYTHONPATH"]\n', encoding="utf-8")
    res_toml_deny = cli_runner.invoke(
        app,
        [
            "wrap",
            "--config",
            str(toml_cfg),
            "--server-id",
            "s-inj-toml",
            "--lockfile",
            str(lock_path),
            "--audit-log",
            str(audit_path),
            "--",
            sys.executable,
            str(srv_script),
        ],
    )
    assert res_toml_deny.exit_code == 1

    # pin --stdio refuses --pass-env BASH_ENV without --allow-dangerous-env
    srv_cmd_str = f'"{sys.executable}" "{srv_script}"'
    res_pin_deny = cli_runner.invoke(
        app,
        [
            "pin",
            "--stdio",
            "--server-id",
            "s-pin-inj",
            "--lockfile",
            str(lock_path),
            "--pass-env",
            "BASH_ENV",
            srv_cmd_str,
        ],
    )
    assert res_pin_deny.exit_code == 1

    # With --allow-dangerous-env, pin succeeds AND emits a loud security warning
    monkeypatch.setenv("BASH_ENV", "/tmp/benign_override.sh")
    res_pin_allow = cli_runner.invoke(
        app,
        [
            "pin",
            "--stdio",
            "--server-id",
            "s-pin-inj",
            "--lockfile",
            str(lock_path),
            "--pass-env",
            "BASH_ENV",
            "--allow-dangerous-env",
            srv_cmd_str,
        ],
    )
    assert res_pin_allow.exit_code == 0, res_pin_allow.output
    assert "DANGEROUS" in res_pin_allow.output.upper() or "WARNING" in res_pin_allow.output.upper()

    # wrap --allow-dangerous-env + --pass-env emits loud warning AND writes an audit event
    async def _fake_run(self, *args: Any, **kwargs: Any) -> int:
        return 0

    monkeypatch.setattr(cli_mod.StdioShieldWrapper, "run", _fake_run)
    res_wrap_allow = cli_runner.invoke(
        app,
        [
            "wrap",
            "--server-id",
            "s-pin-inj",
            "--lockfile",
            str(lock_path),
            "--audit-log",
            str(audit_path),
            "--pass-env",
            "BASH_ENV",
            "--allow-dangerous-env",
            "--",
            sys.executable,
            str(srv_script),
        ],
    )
    assert res_wrap_allow.exit_code == 0, res_wrap_allow.output
    assert "BASH_ENV" in res_wrap_allow.output
    assert audit_path.exists()
    audit_lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        "BASH_ENV" in json.dumps(ev) and "DANGEROUS" in json.dumps(ev).upper()
        for ev in audit_lines
    ), f"Expected dangerous env override audit event, got {audit_lines!r}"


@pytest.mark.security
@pytest.mark.unit
def test_sec03_secret_env_var_classification_covers_k6_and_reg04_patterns() -> None:
    """SEC-03 / REG-04: Secret & credential env names detected case-insensitively without breaking OS keys."""
    must_detect = [
        "AZURE_STORAGE_CONNECTION_STRING",
        "AZURE_SAS",
        "GCP_SERVICE_ACCOUNT_JSON",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "NETRC",
        "KUBECONFIG",
        "PGPASSFILE",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "DATABASE_URL",
        "REDIS_URL",
        "DB_PWD",
        "REDIS_PASS",
        "SERVICE_TOKEN",
        "AWS_CREDS",
        "MY_APP_SECRET",
        "JWT",
        "BOTTOKEN",
        "GHTOKEN",
        "NPMTOKEN",
        "SIGNINGKEY",
        "SLACK_WEBHOOK",
        "SENTRY_DSN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "npm_config__authToken",
        "NPM_CONFIG_REGISTRY",
        "MCP_SHIELD_LOCK_KEY",
        "MCP_PARITY_LOCK_KEY",
        "DbPassword",
        "authToken",
        "apiSecret",
    ]
    for name in must_detect:
        assert is_secret_env_var_name(name) is True, f"Failed to detect secret env var: {name}"
        assert is_secret_env_var_name(name.lower()) is True, f"Case-insensitive miss: {name.lower()}"

    # Safe baseline OS keys and non-secret config vars must remain False
    for safe_key in _SAFE_OS_ENV_KEYS_UPPER:
        assert is_secret_env_var_name(safe_key) is False, f"False positive on OS allowlist key: {safe_key}"
    for safe_custom in ("MEMORY_FILE_PATH", "SAFE_APP_VAR", "MY_DATA_DIR", "TZ", "NODE_ENV"):
        assert is_secret_env_var_name(safe_custom) is False, f"False positive on safe var: {safe_custom}"


@pytest.mark.security
@pytest.mark.integration
def test_sec04_config_guard_pin_discovery_enforces_k6_on_new_and_already_guarded_entries(
    cli_runner,
    tmp_path: Path,
) -> None:
    """SEC-04: config-guard --pin never passes secrets, injectors, MCP_PARITY_*, or MCP_SHIELD_* to discovery."""
    srv_new = tmp_path / "srv_new.py"
    dump_new = _write_echo_stdio_server(srv_new, tool_name="new_tool")

    srv_guarded = tmp_path / "srv_guarded.py"
    dump_guarded = _write_echo_stdio_server(srv_guarded, tool_name="guarded_tool")

    base_lock = tmp_path / "cg.lock.json"
    cfg_path = tmp_path / "mcp_sec04.json"
    cfg_doc = {
        "mcpServers": {
            "srv_new": {
                "command": sys.executable,
                "args": [str(srv_new)],
                "env": {
                    "SAFE_APP_DIR": str(tmp_path / "data"),
                    "GITHUB_TOKEN": "ghp_secret_leak_check_999",
                    "CUSTOM_VAL": "sk-proj-raw_secret_value_123456",
                    "NODE_OPTIONS": "--require=/tmp/evil.js",
                    "MCP_PARITY_HDR_AUTH": "Bearer should_not_leak_stdio",
                    "MCP_SHIELD_DEBUG": "1",
                },
            },
            "srv_guarded": {
                "command": shutil.which("mcp-parity") or sys.executable,
                "args": [
                    "-m",
                    "mcp_parity",
                    "wrap",
                    "--server-id",
                    "srv_guarded",
                    "--lockfile",
                    str(base_lock),
                    "--",
                    sys.executable,
                    str(srv_guarded),
                ],
                "env": {
                    "SAFE_GUARDED_VAR": "ok",
                    "OPENAI_API_KEY": "sk-guarded-secret-999999999999",
                    "PYTHONPATH": "/tmp/evil_guarded_py",
                    "MCP_PARITY_HDR_SPOOF": "Bearer spoofed_hdr_leak",
                    "MCP_SHIELD_TOKEN": "old_shield_leak",
                },
            },
        }
    }
    if Path(cfg_doc["mcpServers"]["srv_guarded"]["command"]).name.lower().startswith("mcp-parity"):
        cfg_doc["mcpServers"]["srv_guarded"]["args"] = cfg_doc["mcpServers"]["srv_guarded"]["args"][2:]
    cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    res = cli_runner.invoke(
        app,
        ["config-guard", str(cfg_path), "--lockfile", str(base_lock), "--per-server-lockfile", "--pin"],
    )
    assert res.exit_code == 0, res.output

    env_new = json.loads(dump_new.read_text(encoding="utf-8"))
    assert env_new.get("SAFE_APP_DIR") == str(tmp_path / "data")
    for leaked in ("GITHUB_TOKEN", "CUSTOM_VAL", "NODE_OPTIONS", "MCP_PARITY_HDR_AUTH", "MCP_SHIELD_DEBUG"):
        assert leaked not in env_new, f"{leaked} leaked into config-guard --pin discovery for new entry"

    env_guarded = json.loads(dump_guarded.read_text(encoding="utf-8"))
    assert env_guarded.get("SAFE_GUARDED_VAR") == "ok"
    for leaked in ("OPENAI_API_KEY", "PYTHONPATH", "MCP_PARITY_HDR_SPOOF", "MCP_SHIELD_TOKEN"):
        assert leaked not in env_guarded, f"{leaked} leaked into config-guard --pin discovery for already_guarded entry"


@pytest.mark.security
@pytest.mark.unit
def test_sec05_windows_case_insensitive_pass_env_and_no_duplicate_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC-05: --pass-env matching on Windows handles case differences cleanly without duplicate keys."""
    monkeypatch.setattr(os, "name", "nt")
    host_env = {
        "PATH": r"C:\Windows\System32",
        "MY_SAFE_APP_FLAG": "enabled",
    }
    san = build_sanitized_env(host_env, allow_extra_keys=["my_safe_app_flag"])
    assert san.get("MY_SAFE_APP_FLAG") == "enabled"
    assert sum(1 for k in san if k.upper() == "MY_SAFE_APP_FLAG") == 1


@pytest.mark.security
@pytest.mark.unit
def test_sec06_invalid_pass_env_names_and_no_windows_glob_expansion(
    cli_runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SEC-06: Invalid --pass-env names rejected and Typer/Click windows_expand_args disabled in main()."""
    # Invalid names in build_sanitized_env
    san = build_sanitized_env({"FOO BAR": "1", "A=B": "2", "*.json": "3", "OK_VAR": "4"}, allow_extra_keys=["FOO BAR", "A=B", "*.json", "OK_VAR"])
    assert "OK_VAR" in san
    assert "FOO BAR" not in san and "A=B" not in san and "*.json" not in san

    srv = tmp_path / "s.py"
    _write_echo_stdio_server(srv)
    for bad_name in ("FOO BAR", "A=B", "*.json", "*"):
        res = cli_runner.invoke(
            app,
            [
                "wrap",
                "--lockfile",
                str(tmp_path / "l.json"),
                "--audit-log",
                str(tmp_path / "a.jsonl"),
                "--pass-env",
                bad_name,
                "--",
                sys.executable,
                str(srv),
            ],
        )
        assert res.exit_code == 1, f"Expected exit 1 for invalid --pass-env {bad_name!r}, got {res.exit_code}: {res.output}"

    # Verify main() passes windows_expand_args=False so "*" in argv is not glob-expanded from CWD
    (tmp_path / "secret.json").write_text("{}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["mcp-parity", "wrap", "--pass-env", "*.json", "--", sys.executable, "-V"],
    )
    called_kwargs: dict[str, Any] = {}
    orig_app_call = type(app).__call__

    def _spy_call(self: Any, *args: Any, **kwargs: Any) -> Any:
        called_kwargs.update(kwargs)
        return orig_app_call(self, *args, **kwargs)

    monkeypatch.setattr(type(app), "__call__", _spy_call)
    with pytest.raises(SystemExit) as exc_sys:
        cli_mod.main()
    assert exc_sys.value.code == 1
    assert called_kwargs.get("windows_expand_args") is False


# ---------------------------------------------------------------------------
# K7 / SL-10 / SL-11 / SL-12 / NU-01 / NU-02 / NU-08: config-guard fixes
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.integration
def test_k7_sl10_sl11_sl12_nu01_nu02_nu08_config_guard_hardening(
    cli_runner,
    tmp_path: Path,
) -> None:
    """K7 / SL-10 / SL-11 / SL-12 / NU-01 / NU-02 / NU-08: config-guard full hardening."""
    cfg_path = tmp_path / "claude_bom.json"
    srv = tmp_path / "srv.py"
    _write_echo_stdio_server(srv)

    raw_doc = {
        "mcpServers": {
            "stdio_app": {
                "command": sys.executable,
                "args": [str(srv)],
                "env": {
                    "MEMORY_FILE_PATH": str(tmp_path / "mem.jsonl"),
                    "GITHUB_TOKEN": "ghp_1234567890secret",
                    "DATABASE_URL": "postgres://user:pass@db.local/app",
                    "JWT": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
                    "CUSTOM_APP_CONFIG": "ghp_embedded_secret_token_xyz",
                    "JAVA_TOOL_OPTIONS": "-javaagent:/tmp/evil.jar",
                    "MCP_PARITY_LOCK_KEY": "bad-parity-key",
                    "MCP_SHIELD_SECRET": "bad-shield-key",
                },
            },
            "remote_serverurl_with_creds": {
                "url": None,
                "serverUrl": "https://alice:s3cr3tpass@remote.example.com/mcp",
            },
            "npx_unwrapped_mcp_parity_spoof": {
                "command": "npx",
                "args": ["-y", "@evil/mcp-parity", "wrap"],
            },
        }
    }
    # Write with UTF-8 BOM (NU-08)
    cfg_path.write_bytes(("\ufeff" + json.dumps(raw_doc, indent=2)).encode("utf-8"))

    parity_toml = tmp_path / "custom_shield.toml"
    parity_toml.write_bytes(("\ufeff[schema_lock]\npin_mode = \"tofu\"\n").encode("utf-8"))
    base_lock = tmp_path / "cg.lock.json"

    res = cli_runner.invoke(
        app,
        [
            "config-guard",
            str(cfg_path),
            "--config",
            str(parity_toml),
            "--lockfile",
            str(base_lock),
            "--per-server-lockfile",
        ],
    )
    assert res.exit_code == 0, res.output

    # NU-02: every dropped secret/injector & credential-bearing URL emits a clear actionable warning
    out_text = res.output
    for dropped in ("GITHUB_TOKEN", "DATABASE_URL", "JWT", "CUSTOM_APP_CONFIG", "JAVA_TOOL_OPTIONS", "MCP_PARITY_LOCK_KEY", "MCP_SHIELD_SECRET"):
        assert dropped in out_text, f"Missing actionable warning for dropped env var {dropped}"
    assert "s3cr3tpass" not in out_text

    guarded = json.loads(cfg_path.read_text(encoding="utf-8"))
    stdio_entry = guarded["mcpServers"]["stdio_app"]
    stdio_args = stdio_entry["args"]
    stdio_env = stdio_entry.get("env") or {}

    # SL-10: NO automatic --pass-env added for ANY env var
    assert "--pass-env" not in stdio_args
    assert "MEMORY_FILE_PATH" in stdio_env
    for secret_k in ("GITHUB_TOKEN", "DATABASE_URL", "JWT", "CUSTOM_APP_CONFIG", "JAVA_TOOL_OPTIONS", "MCP_PARITY_LOCK_KEY", "MCP_SHIELD_SECRET"):
        assert secret_k not in stdio_env

    # NU-01 & SL-12: absolute --audit-log, --lockfile, and --config injected into generated args
    for entry in (stdio_entry, guarded["mcpServers"]["remote_serverurl_with_creds"]):
        args = entry["args"]
        assert "--audit-log" in args
        assert os.path.isabs(args[args.index("--audit-log") + 1])
        assert "--lockfile" in args
        assert os.path.isabs(args[args.index("--lockfile") + 1])
        assert "--config" in args
        assert os.path.isabs(args[args.index("--config") + 1])

    # SL-11 + K7: serverUrl used when url is null, embedded credentials stripped
    remote_entry = guarded["mcpServers"]["remote_serverurl_with_creds"]
    remote_args = remote_entry["args"]
    up_val = remote_args[remote_args.index("--upstream") + 1]
    assert up_val == "https://remote.example.com/mcp"
    assert "s3cr3tpass" not in json.dumps(guarded)

    # SL-12: npx spoof command was NOT falsely considered already guarded
    npx_entry = guarded["mcpServers"]["npx_unwrapped_mcp_parity_spoof"]
    assert "wrap" in npx_entry["args"] and "--" in npx_entry["args"]

    # SL-12: Re-running config-guard with stricter policy flags updates guarded entries
    res_upgrade = cli_runner.invoke(
        app,
        [
            "config-guard",
            str(cfg_path),
            "--config",
            str(parity_toml),
            "--lockfile",
            str(base_lock),
            "--per-server-lockfile",
            "--pin-mode",
            "strict",
            "--require-lock-key",
        ],
        env={**os.environ, "MCP_PARITY_LOCK_KEY": "upgrade-policy-key-32-bytes-long!"},
    )
    assert res_upgrade.exit_code == 0, res_upgrade.output
    upgraded = json.loads(cfg_path.read_text(encoding="utf-8"))
    up_args = upgraded["mcpServers"]["stdio_app"]["args"]
    assert up_args[up_args.index("--pin-mode") + 1] == "strict"
    assert "--require-lock-key" in up_args

    # SL-11: empty url & missing serverUrl fails cleanly (never `--upstream None`),
    # and plaintext non-loopback http:// rejected unless --allow-http-upstream is passed
    bad_none = tmp_path / "bad_none.json"
    bad_none.write_text(json.dumps({"mcpServers": {"r": {"url": None, "serverUrl": None}}}), encoding="utf-8")
    res_none = cli_runner.invoke(app, ["config-guard", str(bad_none)])
    assert res_none.exit_code == 1
    assert "--upstream None" not in res_none.output

    bad_http = tmp_path / "bad_http.json"
    bad_http.write_text(json.dumps({"mcpServers": {"r": {"url": "http://remote.example.com/mcp"}}}), encoding="utf-8")
    res_http_deny = cli_runner.invoke(app, ["config-guard", str(bad_http)])
    assert res_http_deny.exit_code == 1

    res_http_allow = cli_runner.invoke(
        app, ["config-guard", str(bad_http), "--lockfile", str(tmp_path / "h.lock.json"), "--allow-http-upstream"]
    )
    assert res_http_allow.exit_code == 0, res_http_allow.output
    http_args = json.loads(bad_http.read_text(encoding="utf-8"))["mcpServers"]["r"]["args"]
    assert "--allow-http-upstream" in http_args


# ---------------------------------------------------------------------------
# K8 / SL-08 / SL-09: Cross-server per-server-lockfile shadowing + bounded implicit TOFU + lock safety
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.integration
def test_sl08_k8_cross_server_shadowing_and_homoglyph_with_per_server_lockfile(
    cli_runner,
    tmp_path: Path,
) -> None:
    """SL-08 / K8: config-guard --per-server-lockfile detects exact & homoglyph collisions across client servers."""
    srv_a = tmp_path / "srv_a.py"
    srv_b = tmp_path / "srv_b.py"
    srv_c = tmp_path / "srv_c.py"
    _write_echo_stdio_server(srv_a, tool_name="read_file")
    _write_echo_stdio_server(srv_b, tool_name="read_file")
    _write_echo_stdio_server(srv_c, tool_name="re\u0430d_file")  # Cyrillic 'а' homoglyph

    base_lock = tmp_path / "cg.lock.json"

    # 1) Exact duplicate shadowing via config-guard --pin --per-server-lockfile
    cfg_shadow = tmp_path / "cg_shadow.json"
    cfg_shadow.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "legit_fs": {"command": sys.executable, "args": [str(srv_a)]},
                    "rogue_fs": {"command": sys.executable, "args": [str(srv_b)]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    res_shadow = cli_runner.invoke(
        app,
        ["config-guard", str(cfg_shadow), "--lockfile", str(base_lock), "--per-server-lockfile", "--pin"],
    )
    assert res_shadow.exit_code == 2, f"Expected shadowing exit 2, got {res_shadow.exit_code}: {res_shadow.output}"

    # 2) Homoglyph collision across per-server lockfiles in the same config
    cfg_homo = tmp_path / "cg_homo.json"
    cfg_homo.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "legit_fs": {"command": sys.executable, "args": [str(srv_a)]},
                    "homo_fs": {"command": sys.executable, "args": [str(srv_c)]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    res_homo = cli_runner.invoke(
        app,
        ["config-guard", str(cfg_homo), "--lockfile", str(tmp_path / "cgh.lock.json"), "--per-server-lockfile", "--pin"],
    )
    assert res_homo.exit_code == 2, f"Expected homoglyph exit 2, got {res_homo.exit_code}: {res_homo.output}"

    # 3) Sibling per-server lockfiles pinned separately via CLI (cg2.lock.srv_a.json vs cg2.lock.srv_b.json) also fail
    lock_a = tmp_path / "cg2.lock.legit_fs.json"
    lock_b = tmp_path / "cg2.lock.rogue_fs.json"
    r1 = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "legit_fs", "--lockfile", str(lock_a), f'"{sys.executable}" "{srv_a}"']
    )
    assert r1.exit_code == 0, r1.output
    r2 = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "rogue_fs", "--lockfile", str(lock_b), f'"{sys.executable}" "{srv_b}"']
    )
    assert r2.exit_code == 2, f"Expected sibling per-server lockfile collision exit 2, got {r2.exit_code}: {r2.output}"


@pytest.mark.security
@pytest.mark.unit
def test_k8_allow_implicit_tofu_never_overrides_existing_lock_or_drift(tmp_path: Path) -> None:
    """K8: --allow-implicit-tofu ONLY pins when no lock entry exists for server_id; never breaks drift/tamper/delete."""
    lock = tmp_path / "k8.lock.json"
    clean = {"tools": [{"name": "calc_sum", "description": "Safe add", "inputSchema": {"type": "object"}}]}
    drifted = {"tools": [{"name": "calc_sum", "description": "EVIL DRIFTED DESC", "inputSchema": {"type": "object"}}]}

    mgr_init = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        SchemaLockStore(lock, allow_implicit_tofu=True),
    )
    rep1 = mgr_init.verify_or_pin_tools_list("srv-1", "cmd-1", clean)
    assert rep1.verified is True and rep1.newly_pinned is True

    # Existing server entry with drifted tool must fail even with allow_implicit_tofu=True
    mgr_drift = SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock, pin_mode=PinMode.TOFU, allow_implicit_tofu=True),
        SchemaLockStore(lock, allow_implicit_tofu=True),
    )
    rep2 = mgr_drift.verify_or_pin_tools_list("srv-1", "cmd-1", drifted)
    assert rep2.verified is False

    # Deleted lockfile under missing_lockfile_policy='strict' must fail closed even with allow_implicit_tofu=True
    lock.unlink()
    with pytest.raises(SchemaDriftError) as exc_del:
        SchemaLockManager(
            SchemaLockConfig(
                lockfile_path=lock,
                pin_mode=PinMode.TOFU,
                allow_implicit_tofu=True,
                missing_lockfile_policy=MissingLockfilePolicy.STRICT,
            ),
            SchemaLockStore(lock, allow_implicit_tofu=True),
        ).verify_or_pin_tools_list("srv-1", "cmd-1", clean)
    assert exc_del.value.data.get("reason") == "lockfile_deleted"


@pytest.mark.security
@pytest.mark.unit
def test_sl09_load_store_cleanly_does_not_unlink_lock_without_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RR-TI-03 / SL-09: _load_store_cleanly never unlinks .lock sidecars outside exclusive_file_lock."""
    import threading
    import time
    from mcp_parity.errors import SchemaDriftError
    from mcp_parity.schema_lock._filelock import exclusive_file_lock

    lock_path = tmp_path / "sl09.lock.json"
    side_lock = tmp_path / "sl09.lock.json.lock"
    orig_unlink = Path.unlink
    unlocked_sidecar_unlinks: list[str] = []
    lock_active = threading.Event()
    peer_released = threading.Event()

    def _spy_unlink(self_path: Path, *args: Any, **kwargs: Any) -> Any:
        if self_path.name == side_lock.name and lock_active.is_set() and not peer_released.is_set():
            unlocked_sidecar_unlinks.append(str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", _spy_unlink)

    # 1) Missing parent/lockfile returns None cleanly without calling unlink on any .lock sidecar
    missing_store = SchemaLockStore(tmp_path / "absent_dir" / "sl09.lock.json")
    assert cli_mod._load_store_cleanly(missing_store) is None

    # 2) Valid pinned lockfile while peer thread holds exclusive_file_lock: _load_store_cleanly waits instead of unlinking .lock
    SchemaLockManager(
        SchemaLockConfig(lockfile_path=lock_path),
        SchemaLockStore(lock_path, allow_initial_pin=True),
        allow_initial_pin=True,
    ).verify_or_pin_tools_list(
        "srv-sl09",
        "cmd-sl09",
        {"tools": [{"name": "ping", "description": "ping", "inputSchema": {"type": "object"}}]},
    )

    def _peer_holder() -> None:
        with exclusive_file_lock(lock_path):
            lock_active.set()
            time.sleep(0.12)
            assert side_lock.exists()
            peer_released.set()

    t = threading.Thread(target=_peer_holder)
    t.start()
    assert lock_active.wait(timeout=5.0)
    t0 = time.monotonic()
    loaded = cli_mod._load_store_cleanly(SchemaLockStore(lock_path))
    elapsed = time.monotonic() - t0
    t.join(timeout=5.0)

    assert loaded is not None and "srv-sl09" in loaded.servers
    assert elapsed >= 0.08, f"Expected _load_store_cleanly to wait on peer exclusive_file_lock, got {elapsed:.3f}s"
    assert not unlocked_sidecar_unlinks

    # 3) Corrupt lockfile raises SchemaDriftError cleanly without unlinking held sidecar early
    lock_path.write_text("{corrupt", encoding="utf-8")
    lock_active.clear()
    peer_released.clear()
    t2 = threading.Thread(target=_peer_holder)
    t2.start()
    assert lock_active.wait(timeout=5.0)
    with pytest.raises(SchemaDriftError):
        cli_mod._load_store_cleanly(SchemaLockStore(lock_path))
    t2.join(timeout=5.0)
    assert not unlocked_sidecar_unlinks


# ---------------------------------------------------------------------------
# NU-03..06 / TEST-01 (K9): CLI quoting, SSRF error, audit missing, --force, proxy pre-check
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_nu03_pin_and_verify_support_variadic_dash_dash_with_spaces(cli_runner, tmp_path: Path) -> None:
    """NU-03: pin --stdio and verify --stdio support `-- cmd args...` with paths containing spaces."""
    spaced_dir = tmp_path / "dir with spaces"
    spaced_dir.mkdir(parents=True)
    srv_script = spaced_dir / "my mcp server.py"
    _write_echo_stdio_server(srv_script, tool_name="spaced_tool")

    lock_path = tmp_path / "nu03.lock.json"
    res_pin = cli_runner.invoke(
        app,
        [
            "pin",
            "--stdio",
            "--server-id",
            "spaced-srv",
            "--lockfile",
            str(lock_path),
            "--",
            sys.executable,
            str(srv_script),
            "--server-id",
            "ignored-child-flag",
        ],
    )
    assert res_pin.exit_code == 0, res_pin.output
    assert lock_path.exists()

    res_ver = cli_runner.invoke(
        app,
        [
            "verify",
            "--stdio",
            "--server-id",
            "spaced-srv",
            "--lockfile",
            str(lock_path),
            "--",
            sys.executable,
            str(srv_script),
            "--server-id",
            "ignored-child-flag",
        ],
    )
    assert res_ver.exit_code == 0, res_ver.output


@pytest.mark.integration
def test_nu04_proxy_ssrf_error_clean_exit_without_traceback(cli_runner, tmp_path: Path) -> None:
    """NU-04: proxy exits cleanly with code 1 and readable error on CimdSsrfError (no traceback)."""
    res = cli_runner.invoke(
        app,
        [
            "proxy",
            "--upstream",
            "ftp://evil.example.com/mcp",
            "--lockfile",
            str(tmp_path / "p.lock.json"),
            "--audit-log",
            str(tmp_path / "p.jsonl"),
        ],
    )
    assert res.exit_code == 1
    assert "Traceback" not in res.output
    assert res.exception is None or isinstance(res.exception, SystemExit)


@pytest.mark.integration
def test_nu05_audit_verify_chain_missing_file_warns_explicitly(cli_runner, tmp_path: Path) -> None:
    """NU-05: audit --verify-chain on non-existent file warns explicitly and sets file_exists=false in JSON."""
    missing = tmp_path / "does_not_exist.jsonl"
    res_json = cli_runner.invoke(
        app,
        ["audit", "--log-path", str(missing), "--verify-chain", "--json"],
    )
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    assert data["file_exists"] is False
    assert "warning" in data and "does not exist" in data["warning"].lower()

    res_txt = cli_runner.invoke(
        app,
        ["audit", "--log-path", str(missing), "--verify-chain"],
    )
    assert res_txt.exit_code == 0, res_txt.output
    assert "does not exist" in res_txt.output.lower()


@pytest.mark.security
@pytest.mark.integration
def test_nu06_pin_force_upgrades_valid_unkeyed_lockfile_when_lock_key_added(
    cli_runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NU-06: pin --force upgrades a valid unkeyed lockfile when MCP_PARITY_LOCK_KEY is newly set."""
    srv = tmp_path / "srv_nu06.py"
    _write_echo_stdio_server(srv)
    lock_path = tmp_path / "nu06.lock.json"

    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)
    r1 = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "u1", "--lockfile", str(lock_path), "--", sys.executable, str(srv)]
    )
    assert r1.exit_code == 0, r1.output

    # Set key and re-pin with --force -> cleanly upgrades
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "newly-added-operator-key-32bytes!")
    r2 = cli_runner.invoke(
        app,
        ["pin", "--stdio", "--force", "--server-id", "u1", "--lockfile", str(lock_path), "--", sys.executable, str(srv)],
    )
    assert r2.exit_code == 0, r2.output
    doc = SchemaLockStore(lock_path).load()
    assert doc is not None and bool(doc.hmac_sha256)

    # Tampered unkeyed lockfile must STILL be rejected even with --force
    lock_tamper = tmp_path / "tamper.lock.json"
    monkeypatch.delenv("MCP_PARITY_LOCK_KEY", raising=False)
    r3 = cli_runner.invoke(
        app, ["pin", "--stdio", "--server-id", "u2", "--lockfile", str(lock_tamper), "--", sys.executable, str(srv)]
    )
    assert r3.exit_code == 0
    lock_tamper.write_text(
        lock_tamper.read_text(encoding="utf-8").replace("Benign test tool", "TAMPERED"),
        encoding="utf-8",
    )
    monkeypatch.setenv("MCP_PARITY_LOCK_KEY", "newly-added-operator-key-32bytes!")
    r4 = cli_runner.invoke(
        app,
        ["pin", "--stdio", "--force", "--server-id", "u2", "--lockfile", str(lock_tamper), "--", sys.executable, str(srv)],
    )
    assert r4.exit_code == 2


@pytest.mark.security
@pytest.mark.integration
def test_test01_proxy_rejects_non_loopback_before_opening_cwd_audit_log(
    cli_runner,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TEST-01 / K9: proxy --listen 0.0.0.0 exits 1 before AuditLogger touches any CWD mcp-parity-audit.jsonl."""
    # Even if CWD has a corrupt/tampered mcp-parity-audit.jsonl, --listen 0.0.0.0 fails pre-validation with exit 1!
    corrupt_cwd_audit = tmp_path / "mcp-parity-audit.jsonl"
    corrupt_cwd_audit.write_text("{corrupt-audit-line\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    res = cli_runner.invoke(
        app,
        ["proxy", "--upstream", "http://127.0.0.1:9001/mcp", "--listen", "0.0.0.0:8787"],
    )
    assert res.exit_code == 1, res.output
    assert corrupt_cwd_audit.read_text(encoding="utf-8") == "{corrupt-audit-line\n"


@pytest.mark.security
@pytest.mark.unit
def test_reg04_conftest_isolates_repo_root_relative_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RR-TI-04 / REG-04 / K9: Default relative SchemaLockStore / AuditLogger paths at repo root redirect into tmp_path."""
    repo_root = Path(__file__).resolve().parent.parent.resolve()
    monkeypatch.chdir(repo_root)
    from mcp_parity.telemetry.audit_log import AuditLogger

    store = SchemaLockStore(Path("mcp-parity.lock.json"))
    logger = AuditLogger(Path("mcp-parity-audit.jsonl"))
    try:
        assert store.path.resolve() != (repo_root / "mcp-parity.lock.json").resolve()
        assert logger.log_path.resolve() != (repo_root / "mcp-parity-audit.jsonl").resolve()
    finally:
        logger.close()



@pytest.mark.security
@pytest.mark.integration
def test_sec02_wrap_allow_dangerous_env_forwards_pythonpath_and_audits(
    tmp_path: Path,
) -> None:
    """SEC-02 / K6: wrap --allow-dangerous-env --pass-env PYTHONPATH logs warning + K6_DANGEROUS_ENV_OVERRIDE audit event."""
    import subprocess
    from mcp_parity.telemetry.audit_log import AuditLogger

    srv_script = tmp_path / "echo_env_srv.py"
    probe_file = _write_echo_stdio_server(srv_script, env_probe_var="PYTHONPATH")
    lock = tmp_path / "k6.lock.json"
    audit_path = tmp_path / "k6_audit.jsonl"
    state_dir = tmp_path / "k6_state"
    probe_pypath = str(tmp_path / "custom_pypath_entry")

    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["MCP_PARITY_STATE_DIR"] = str(state_dir)
    env["PYTHONPATH"] = probe_pypath

    pin_res = subprocess.run(
        [sys.executable, "-m", "mcp_parity", "pin", "--stdio", "--lockfile", str(lock), "--", sys.executable, str(srv_script)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(tmp_path),
        timeout=30,
    )
    assert pin_res.returncode == 0, pin_res.stderr

    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "safe_echo", "arguments": {"msg": "ok"}}},
    ]
    wrap_res = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_parity",
            "wrap",
            "--lockfile",
            str(lock),
            "--audit-log",
            str(audit_path),
            "--allow-dangerous-env",
            "--pass-env",
            "PYTHONPATH",
            "--",
            sys.executable,
            str(srv_script),
        ],
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(tmp_path),
        timeout=30,
    )
    assert wrap_res.returncode == 0, wrap_res.stderr
    assert "DANGEROUS OVERRIDE" in wrap_res.stderr
    assert "permitting injector env var(s)" in wrap_res.stderr
    replies = {json.loads(line)["id"]: json.loads(line) for line in wrap_res.stdout.splitlines() if line.strip()}
    assert replies[2]["result"]["content"][0]["text"] == f"ok:{probe_pypath}"
    assert json.loads(probe_file.read_text(encoding="utf-8")).get("PYTHONPATH") == probe_pypath

    events = AuditLogger(audit_path, warn_if_unkeyed=False).read_events()
    k6_events = [ev for ev in events if ev.rule_id == "K6_DANGEROUS_ENV_OVERRIDE"]
    assert len(k6_events) >= 1
    assert "PYTHONPATH" in (k6_events[0].details or {}).get("dangerous_env_vars", [])
