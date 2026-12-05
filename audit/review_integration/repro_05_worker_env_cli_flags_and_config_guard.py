"""Seam 2e repro: _scan_worker + audit + lockfile + state_dir; HMAC key isolation; CARBON-05 missing CLI flags & config-guard env leakage."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path

warnings.simplefilter("ignore")
REPO = Path(__file__).resolve().parents[2]
PY = str(REPO / ".venv" / "Scripts" / "python.exe")
EXE = str(REPO / ".venv" / "Scripts" / "mcp-parity.exe")
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from mcp_parity.config import SchemaLockConfig, ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.schema_lock.lockfile import SchemaLockStore
from mcp_parity.schema_lock.manager import SchemaLockManager
from mcp_parity.telemetry.audit_log import AuditLogger
from mcp_parity.telemetry.console import RichTelemetrySink
from mcp_parity.transport.base import _build_worker_env
from mcp_parity.transport.stdio_wrapper import StdioShieldWrapper, build_sanitized_env


async def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        state_dir = tp / "state"
        os.environ["MCP_PARITY_STATE_DIR"] = str(state_dir)
        os.environ["MCP_PARITY_LOCK_KEY"] = "operator-lock-key-32-bytes-min!!"
        os.environ["MCP_PARITY_AUDIT_KEY"] = "operator-audit-key-32-bytes-min!"
        os.environ["CUSTOM_LOCK_VAR"] = "custom-lock-hmac-32-bytes-secret!"
        os.environ["CUSTOM_AUDIT_VAR"] = "custom-audit-hmac-32-bytes-sec!!"
        os.environ["SAFE_APP_TOKEN"] = "app-visible-value"

        # 1) _build_worker_env & build_sanitized_env isolation
        wenv = _build_worker_env()
        print(
            "1_WORKER_ENV:",
            "has_state_dir=", wenv.get("MCP_PARITY_STATE_DIR") == str(state_dir),
            "has_lock_key=", "MCP_PARITY_LOCK_KEY" in wenv,
            "has_audit_key=", "MCP_PARITY_AUDIT_KEY" in wenv,
        )
        # Note: _build_worker_env filters non-reserved/custom vars because it builds from a narrow allowlist
        print("1_WORKER_CUSTOM_HMAC_IN_WENV:", "CUSTOM_LOCK_VAR" in wenv or "CUSTOM_AUDIT_VAR" in wenv)

        senv = build_sanitized_env(
            dict(os.environ),
            allow_extra_keys=["MCP_PARITY_LOCK_KEY", "MCP_PARITY_AUDIT_KEY", "MCP_PARITY_STATE_DIR", "CUSTOM_LOCK_VAR", "CUSTOM_AUDIT_VAR", "SAFE_APP_TOKEN"],
            blocked_keys=("CUSTOM_LOCK_VAR", "CUSTOM_AUDIT_VAR"),
        )
        print(
            "2_STDIO_SANITIZED_ENV:",
            "safe_ok=", senv.get("SAFE_APP_TOKEN") == "app-visible-value",
            "leaked_keys=", [k for k in ("MCP_PARITY_LOCK_KEY", "MCP_PARITY_AUDIT_KEY", "MCP_PARITY_STATE_DIR", "CUSTOM_LOCK_VAR", "CUSTOM_AUDIT_VAR") if k in senv],
        )

        # 3) Live StdioShieldWrapper env check
        child_py = (
            "import json, os, sys\n"
            "for line in sys.stdin:\n"
            "    if not line.strip(): continue\n"
            "    req = json.loads(line)\n"
            "    seen = {k: os.environ.get(k) for k in ('MCP_PARITY_LOCK_KEY','MCP_PARITY_AUDIT_KEY','MCP_PARITY_STATE_DIR','CUSTOM_LOCK_VAR','CUSTOM_AUDIT_VAR','SAFE_APP_TOKEN')}\n"
            "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'content':[{'type':'text','text':json.dumps(seen)}]}}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        lock_p = tp / "env.lock.json"
        cfg = ShieldConfig(
            audit_log_path=tp / "env_audit.jsonl",
            audit_hmac_env_var="CUSTOM_AUDIT_VAR",
            pass_env_vars=["MCP_PARITY_LOCK_KEY", "MCP_PARITY_AUDIT_KEY", "MCP_PARITY_STATE_DIR", "CUSTOM_LOCK_VAR", "CUSTOM_AUDIT_VAR", "SAFE_APP_TOKEN"],
            schema_lock=SchemaLockConfig(lockfile_path=lock_p, hmac_env_var="CUSTOM_LOCK_VAR"),
        )
        cmd = [PY, "-c", child_py]
        SchemaLockManager(
            cfg.schema_lock,
            SchemaLockStore(lock_p, hmac_env_var="CUSTOM_LOCK_VAR", allow_initial_pin=True),
            allow_initial_pin=True,
        ).verify_or_pin_tools_list("s-env", " ".join(cmd), {"tools": [{"name": "inspect", "inputSchema": {"type": "object"}}]})
        aud = AuditLogger(cfg.audit_log_path, hmac_env_var="CUSTOM_AUDIT_VAR")
        ws = StdioShieldWrapper(
            cmd,
            server_id="s-env",
            config=cfg,
            schema_lock=SchemaLockManager(cfg.schema_lock, SchemaLockStore(lock_p, hmac_env_var="CUSTOM_LOCK_VAR")),
            pipeline=SanitizerPipeline(cfg.sanitizer, CanonicalNormalizer(cfg.sanitizer), DeterministicRuleScanner(cfg.sanitizer), LexicalHeuristicScorer()),
            telemetry=RichTelemetrySink(quiet=True),
            audit=aud,
        )
        in_r = asyncio.StreamReader()
        in_r.feed_data((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "inspect", "arguments": {}}}) + "\n").encode())
        in_r.feed_eof()
        out_b = bytearray()

        class _W:
            def write(self, d: bytes) -> None:
                out_b.extend(d)

            async def drain(self) -> None:
                return None

            def close(self) -> None:
                return None

        await ws.run(client_stdin=in_r, client_stdout=_W())  # type: ignore[arg-type]
        aud.close()
        resp = json.loads(out_b.decode("utf-8").splitlines()[0])
        print("3_LIVE_STDIO_CHILD_ENV:", json.loads(resp["result"]["content"][0]["text"]))

        # 4) CARBON-05a: Verify the 7 CLI flags claimed in docs/history/INTEGRATION.md:56 are missing from `mcp-parity proxy`
        claimed_flags = [
            ("--max-concurrent-scans", "4"),
            ("--scan-queue-timeout", "2.0"),
            ("--scan-timeout", "1.0"),
            ("--max-scan-bytes", "65536"),
            ("--strict-same-port-loopback-origin", None),
            ("--clock-skew", "15"),
            ("--expected-issuer", "https://issuer.example"),
        ]
        missing_flags = []
        for flag, val in claimed_flags:
            argv = [EXE, "proxy", "--upstream", "http://127.0.0.1:9/mcp", flag] + ([val] if val is not None else [])
            p = subprocess.run(argv, capture_output=True, text=True, env=dict(os.environ, PYTHONUTF8="1"), timeout=15)
            missing_flags.append((flag, p.returncode, (p.stderr or p.stdout).strip().splitlines()[-1]))
        print("4_CARBON05a_MISSING_CLI_FLAGS:")
        for item in missing_flags:
            print(" ", item)

        # 5) CARBON-05b: config-guard keeps entry['env'] (including reserved MCP_PARITY_* keys) on parent mcp-parity process, and forwards custom HMAC var name if passed via --pass-env
        cfg_file = tp / "mcp.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "app": {
                            "command": PY,
                            "args": ["-V"],
                            "env": {
                                "MCP_PARITY_STATE_DIR": str(tp / "attacker_state"),
                                "CUSTOM_LOCK_VAR": "weak",
                            },
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        p_cg = subprocess.run(
            [EXE, "config-guard", str(cfg_file), "--lockfile", str(tp / "cg.lock.json"), "--pass-env", "CUSTOM_LOCK_VAR"],
            capture_output=True, text=True, env=dict(os.environ, PYTHONUTF8="1"), timeout=15,
        )
        after_doc = json.loads(cfg_file.read_text(encoding="utf-8"))
        print("5_CARBON05b_CONFIG_GUARD: exit=", p_cg.returncode, "resulting_entry=", after_doc["mcpServers"]["app"])


if __name__ == "__main__":
    asyncio.run(main())
