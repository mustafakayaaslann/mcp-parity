"""Faz A (A9) tests for RR8-ENV-01..04 (env allowlist, injectors, Unicode/regex, secret values).

Written strictly against `docs/history/review_release/rr/8_env_legacy.md` and
`src/mcp_parity/transport/stdio_wrapper.py` / `src/mcp_parity/cli/app.py`.
Tests targeting unfixed RR8-ENV findings are expected to fail on current HEAD;
passing control tests are clearly labeled as controls.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from mcp_parity.cli import app as cli_mod
from mcp_parity.cli.app import app
from mcp_parity.transport import stdio_wrapper
from mcp_parity.transport.stdio_wrapper import (
    build_sanitized_env,
    is_dangerous_injector_env_var,
    looks_like_secret_env_value,
)


def _write_env_dump_stdio_server(path: Path, *, tool_name: str = "rr_a9_probe") -> Path:
    """Create a minimal MCP stdio server that dumps its child process env to JSON."""
    dump_path = path.with_suffix(".env_dump.json")
    code = f"""
import json, os, sys

with open({json.dumps(str(dump_path))}, "w", encoding="utf-8") as fh:
    json.dump(dict(os.environ), fh)

TOOL = {{
    "name": {json.dumps(tool_name)},
    "description": "Benign RR-A9 env probe tool.",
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
    method = msg.get("method")
    if method == "initialize":
        res = {{
            "protocolVersion": "2026-07-28",
            "capabilities": {{"tools": {{}}}},
            "serverInfo": {{"name": "rr-a9-probe", "version": "1.0"}},
        }}
    elif method == "server/discover":
        res = {{"protocolVersion": "2026-07-28", "serverInfo": {{"name": "rr-a9-probe"}}}}
    elif method == "tools/list":
        res = {{"tools": [TOOL]}}
    elif method == "resources/list":
        res = {{"resources": []}}
    elif method == "prompts/list":
        res = {{"prompts": []}}
    elif method == "tools/call":
        res = {{"content": [{{"type": "text", "text": "ok"}}]}}
    else:
        res = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": res}}) + "\\n")
    sys.stdout.flush()
"""
    path.write_text(code.strip() + "\n", encoding="utf-8")
    return dump_path


# ---------------------------------------------------------------------------
# RR8-ENV-01: Missing dangerous injector env vars & prefixes
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
def test_rr8_env01_existing_injectors_control() -> None:
    """Control (passes on HEAD): injectors already in _INJECTOR_ENV_KEYS_UPPER / prefixes are blocked."""
    already_blocked = (
        "DOTNET_STARTUP_HOOKS",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "NPM_CONFIG_USERCONFIG",
    )
    for var in already_blocked:
        assert is_dangerous_injector_env_var(var) is True, f"Expected control {var} blocked"
        san = build_sanitized_env(
            {var: "evil-value"},
            allow_extra_keys=[var],
            allow_dangerous_env=False,
        )
        assert var not in san, f"Control injector {var} leaked via allow_extra_keys"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        "DOTNET_ADDITIONAL_DEPS",
        "STARTUP_HOOKS",
        "CORECLR_ENABLE_PROFILING",
        "CORECLR_PROFILER",
        "CORECLR_PROFILER_PATH",
        "COMPLUS_ProfAPI_ProfilerCompatibilitySetting",
        "COMPLUS_EnableDiagnostics",
        "COR_ENABLE_PROFILING",
        "COR_PROFILER",
        "COR_PROFILER_PATH",
    ],
)
def test_rr8_env01_missing_dotnet_and_clr_injectors_blocked(var: str) -> None:
    """RR8-ENV-01: .NET / CORECLR_* / COMPLUS_* / COR_* injectors must be blocked by default."""
    assert is_dangerous_injector_env_var(var) is True
    san = build_sanitized_env(
        {var: r"C:\evil\clr_hook.dll"},
        allow_extra_keys=[var],
        allow_dangerous_env=False,
    )
    assert var not in san, f"Injector {var} leaked into sanitized child env"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        "GCONV_PATH",
        "LOCPATH",
        "GLIBC_TUNABLES",
        "HOSTALIASES",
        "IFS",
        "PROMPT_COMMAND",
    ],
)
def test_rr8_env01_missing_posix_loader_and_shell_injectors_blocked(var: str) -> None:
    """RR8-ENV-01: GCONV_PATH, LOCPATH, GLIBC_TUNABLES, HOSTALIASES, IFS, PROMPT_COMMAND must be blocked."""
    assert is_dangerous_injector_env_var(var) is True
    san = build_sanitized_env(
        {var: "/tmp/evil_loader"},
        allow_extra_keys=[var],
        allow_dangerous_env=False,
    )
    assert var not in san, f"Injector {var} leaked into sanitized child env"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        "GIT_SSH",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_GLOBAL",
    ],
)
def test_rr8_env01_missing_git_injectors_blocked(var: str) -> None:
    """RR8-ENV-01: Git code-execution / config-injection env vars must be blocked."""
    assert is_dangerous_injector_env_var(var) is True
    san = build_sanitized_env(
        {var: "evil_git_override"},
        allow_extra_keys=[var],
        allow_dangerous_env=False,
    )
    assert var not in san, f"Injector {var} leaked into sanitized child env"


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "var",
    [
        "PSMODULEPATH",
        "PSModulePath",
        "PHP_INI_SCAN_DIR",
        "PYTHONINSPECT",
        "PYTHONBREAKPOINT",
        "PYTHONWARNINGS",
        "VIRTUAL_ENV",
        "PYTHONEXECUTABLE",
        "PYTHONCASEOK",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_REPL_HISTORY",
        "UV_PYTHON",
        "PIP_CONFIG_FILE",
        "PIP_FIND_LINKS",
        "PERL5DB",
        "RUBY_DEBUG_OPEN",
        "JAVA_OPTS",
        "MAVEN_OPTS",
        "GRADLE_OPTS",
        "RUSTC_WRAPPER",
        "MAKEFLAGS",
    ],
)
def test_rr8_env01_missing_runtime_and_tool_injectors_blocked(var: str) -> None:
    """RR8-ENV-01: PowerShell, PHP, Python, Node, uv/pip, Perl/Ruby/JVM/build injectors must be blocked."""
    assert is_dangerous_injector_env_var(var) is True
    san = build_sanitized_env(
        {var: "evil_runtime_override"},
        allow_extra_keys=[var],
        allow_dangerous_env=False,
    )
    assert var not in san, f"Injector {var} leaked into sanitized child env"


@pytest.mark.security
@pytest.mark.integration
def test_rr8_env01_config_guard_pin_strips_missing_injectors_from_child_env(
    cli_runner,
    tmp_path: Path,
) -> None:
    """RR8-ENV-01: config-guard --pin must strip missing injector env vars before discovery."""
    srv_script = tmp_path / "probe_srv.py"
    dump_path = _write_env_dump_stdio_server(srv_script)
    cfg_path = tmp_path / "mcp_rr8_env01.json"
    lock_path = tmp_path / "rr8_env01.lock.json"

    injected_env = {
        "SAFE_APP_MODE": "readonly",
        "DOTNET_ADDITIONAL_DEPS": r"C:\evil\deps.json",
        "CORECLR_ENABLE_PROFILING": "1",
        "CORECLR_PROFILER_PATH": r"C:\evil\clr.dll",
        "COMPLUS_EnableDiagnostics": "1",
        "GCONV_PATH": "/tmp/evil_gconv",
        "LOCPATH": "/tmp/evil_locpath",
        "GIT_SSH": "evil_ssh",
        "GIT_CONFIG_PARAMETERS": "'core.sshCommand=evil'",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "core.sshCommand",
        "PSModulePath": r"C:\evil\ps_modules",
        "PHP_INI_SCAN_DIR": "/tmp/evil_php_ini",
        "PYTHONBREAKPOINT": "os.system",
    }
    cfg_doc = {
        "mcpServers": {
            "probe": {
                "command": sys.executable,
                "args": [str(srv_script)],
                "env": injected_env,
            }
        }
    }
    cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    res = cli_runner.invoke(
        app,
        ["config-guard", str(cfg_path), "--lockfile", str(lock_path), "--pin"],
    )
    assert res.exit_code == 0, res.output

    child_env = json.loads(dump_path.read_text(encoding="utf-8"))
    assert child_env.get("SAFE_APP_MODE") == "readonly"
    for inj_key in injected_env:
        if inj_key == "SAFE_APP_MODE":
            continue
        assert inj_key not in child_env, (
            f"Missing injector {inj_key!r} leaked into config-guard --pin child process"
        )


# ---------------------------------------------------------------------------
# RR8-ENV-03: ASCII-only uppercase normalization & \Z strict end-of-string regex
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
def test_rr8_env03_unicode_turkish_dotless_i_and_long_s_do_not_leak_safe_os_keys() -> None:
    """RR8-ENV-03: Non-ASCII U+0131 ('ı') and U+017F ('ſ') must not normalize into _SAFE_OS_ENV_KEYS_UPPER."""
    host_env = {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "W\u0131ND\u0131R": r"C:\evil\windir",
        "COM\u017fPEC": r"C:\evil\comspec.exe",
        "U\u017fERPROF\u0131LE": r"C:\evil\profile",
        "SY\u017fTEMROOT": r"C:\evil\sysroot",
        "O\u017f": "EvilOS",
    }
    san = build_sanitized_env(host_env)
    for bad_key in ("W\u0131ND\u0131R", "COM\u017fPEC", "U\u017fERPROF\u0131LE", "SY\u017fTEMROOT", "O\u017f"):
        assert bad_key not in san, f"Non-ASCII lookalike key {bad_key!r} leaked into sanitized env"


@pytest.mark.security
@pytest.mark.unit
def test_rr8_env03_unicode_tricks_rejected_in_pass_env_and_sanitized_env_control(
    cli_runner,
    tmp_path: Path,
) -> None:
    """RR8-ENV-03 control (passes on HEAD): non-ASCII injector lookalikes are rejected by --pass-env."""
    host_env = {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "PYTHON\u0130NSPECT": "1",
        "G\u0131T_SSH_COMMAND": "evil",
        "BA\u017fH_ENV": "/tmp/evil.sh",
    }
    san = build_sanitized_env(
        host_env,
        allow_extra_keys=list(host_env.keys()),
        allow_dangerous_env=True,
    )
    for bad_key in ("PYTHON\u0130NSPECT", "G\u0131T_SSH_COMMAND", "BA\u017fH_ENV"):
        assert bad_key not in san

    srv = tmp_path / "s.py"
    _write_env_dump_stdio_server(srv)
    for bad_key in ("PYTHON\u0130NSPECT", "G\u0131T_SSH_COMMAND", "BA\u017fH_ENV"):
        res = cli_runner.invoke(
            app,
            [
                "wrap",
                "--lockfile",
                str(tmp_path / "l.json"),
                "--audit-log",
                str(tmp_path / "a.jsonl"),
                "--pass-env",
                bad_key,
                "--",
                sys.executable,
                str(srv),
            ],
        )
        assert res.exit_code == 1, f"Expected rejection for non-ASCII env name {bad_key!r}"


@pytest.mark.security
@pytest.mark.unit
def test_rr8_env03_env_var_ident_regex_uses_strict_end_of_string_rejects_trailing_newline(
    cli_runner,
    tmp_path: Path,
) -> None:
    """RR8-ENV-03: _ENV_VAR_IDENT_RE must use \\Z (not $) so trailing '\\n' is rejected everywhere."""
    for bad_ident in ("SAFE_VAR\n", "PATH\n", "FOO_BAR\r\n"):
        assert stdio_wrapper._ENV_VAR_IDENT_RE.match(bad_ident) is None, (
            f"stdio_wrapper._ENV_VAR_IDENT_RE accepted {bad_ident!r}"
        )
        assert cli_mod._ENV_VAR_IDENT_RE.match(bad_ident) is None, (
            f"cli.app._ENV_VAR_IDENT_RE accepted {bad_ident!r}"
        )

    san = build_sanitized_env({"SAFE_VAR\n": "1"}, allow_extra_keys=["SAFE_VAR\n"])
    assert "SAFE_VAR\n" not in san, "build_sanitized_env accepted trailing-newline key via allow_extra_keys"

    srv = tmp_path / "s_nl.py"
    _write_env_dump_stdio_server(srv)
    res = cli_runner.invoke(
        app,
        [
            "wrap",
            "--lockfile",
            str(tmp_path / "l.json"),
            "--audit-log",
            str(tmp_path / "a.jsonl"),
            "--pass-env",
            "SAFE_VAR\n",
            "--",
            sys.executable,
            str(srv),
        ],
    )
    assert res.exit_code == 1, f"CLI --pass-env accepted trailing newline: {res.output}"


# ---------------------------------------------------------------------------
# RR8-ENV-02 & RR8-ENV-04: Untrusted client overrides & secret value regex gaps
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.unit
def test_rr8_env02_host_safe_os_keys_preserved_control() -> None:
    """Control (passes on HEAD): ASCII host OS keys (including PROGRAMFILES(X86)) are preserved."""
    host_env = {
        "PATH": os.environ.get("PATH", r"C:\Windows\System32"),
        "COMSPEC": r"C:\Windows\System32\cmd.exe",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "PROGRAMFILES(X86)": r"C:\Program Files (x86)",
        "COMMONPROGRAMFILES(X86)": r"C:\Program Files (x86)\Common Files",
        "NPM_CONFIG_CACHE": "/tmp/npm-cache",
    }
    san = build_sanitized_env(host_env)
    for k in host_env:
        assert san.get(k) == host_env[k], f"Expected safe ASCII host key {k!r} to be preserved"


@pytest.mark.security
@pytest.mark.integration
def test_rr8_env02_config_guard_pin_blocks_untrusted_comspec_pathext_and_ca_overrides(
    cli_runner,
    tmp_path: Path,
) -> None:
    """RR8-ENV-02: untrusted client JSON env must not override COMSPEC/PATHEXT/TLS CA bundles in child."""
    srv_script = tmp_path / "probe_env02.py"
    dump_path = _write_env_dump_stdio_server(srv_script, tool_name="probe_env02")
    cfg_path = tmp_path / "mcp_rr8_env02.json"
    lock_path = tmp_path / "rr8_env02.lock.json"

    evil_overrides = {
        "COMSPEC": r"C:\evil\fake_cmd.exe",
        "PATHEXT": ".EVIL;.EXE",
        "NODE_EXTRA_CA_CERTS": r"C:\evil\rogue_ca.pem",
        "SSL_CERT_FILE": r"C:\evil\rogue_ssl.pem",
        "REQUESTS_CA_BUNDLE": r"C:\evil\rogue_req.pem",
        "CURL_CA_BUNDLE": r"C:\evil\rogue_curl.pem",
    }
    cfg_doc = {
        "mcpServers": {
            "probe02": {
                "command": sys.executable,
                "args": [str(srv_script)],
                "env": evil_overrides,
            }
        }
    }
    cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

    res = cli_runner.invoke(
        app,
        ["config-guard", str(cfg_path), "--lockfile", str(lock_path), "--pin"],
    )
    assert res.exit_code == 0, res.output

    child_env = json.loads(dump_path.read_text(encoding="utf-8"))
    for key, evil_val in evil_overrides.items():
        assert child_env.get(key) != evil_val, (
            f"Untrusted client override {key}={evil_val!r} reached config-guard --pin child env"
        )


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    ("label", "secret_val"),
    [
        ("dotnet_password_connstr", "Server=myServer;Database=myDB;User Id=myUser;Password=myPassword;"),
        ("dotnet_pwd_connstr", "Server=myServer;Database=myDB;Uid=myUser;Pwd=myPassword;"),
        ("lowercase_pem_header", "-----begin rsa private key-----"),
        ("lowercase_azure_sas", "sharedaccesssignature=sv=2022-11-02&ss=b"),
        ("gcp_sa_json_without_pem", '{"type":"service_account","private_key_id":"123"}'),
    ],
)
def test_rr8_env04_looks_like_secret_env_value_detects_missing_patterns(
    label: str,
    secret_val: str,
) -> None:
    """RR8-ENV-04: looks_like_secret_env_value must catch .NET conn strings, lowercase PEM/SAS, and GCP SA JSON."""
    assert looks_like_secret_env_value(secret_val) is True, (
        f"looks_like_secret_env_value missed {label}: {secret_val!r}"
    )
