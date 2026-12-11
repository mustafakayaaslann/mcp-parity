#!/usr/bin/env python3
"""Passive read-only MCP ecosystem scanner (runs inside isolated Ubuntu 24.04 VM).

- Installs public npm/PyPI MCP server packages in isolated temp folders
  (npm uses --ignore-scripts).
- Connects via stdio, sends ONLY initialize + notifications/initialized + tools/list
  (NEVER calls tools/call).
- Evaluates every tool description and full tool schema through mcp-parity's
  unmodified SanitizerPipeline (ScanTarget.TOOL_DESCRIPTION).
- Writes:
    /home/parityscan/out/scan_raw.csv
    /home/parityscan/out/scan.md
    /home/parityscan/out/PRIVATE_disclosure_candidates.md
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from mcp_parity.config import ShieldConfig
from mcp_parity.engine.classifier import LexicalHeuristicScorer
from mcp_parity.engine.models import RiskAction, ScanTarget
from mcp_parity.engine.normalizer import CanonicalNormalizer
from mcp_parity.engine.pipeline import SanitizerPipeline
from mcp_parity.engine.rules import DeterministicRuleScanner
from mcp_parity.transport.base import _extract_nonstructural_dict_keys

OUT_DIR = Path("/home/parityscan/out")
TMP_NPM = Path("/tmp/mcp-scan-npm")
TMP_PYPI = Path("/tmp/mcp-scan-pypi")
PIP_CACHE = Path("/tmp/mcp-pip-cache")
NPM_CACHE = Path("/tmp/mcp-npm-cache")
DUMMY_DIR = Path("/tmp/mcp_dummy_workspace")
DUMMY_SQLITE = Path("/tmp/mcp_dummy.sqlite")

TARGET_SUCCESSFUL_PACKAGES = 52

# Strictly non-secret synthetic placeholders (never match ghp_/sk-/AKIA secret rules).
SYNTHETIC_ENV: dict[str, str] = {
    "PYTHONUTF8": "1",
    "MEMORY_FILE_PATH": "/tmp/mcp_dummy_memory.jsonl",
    "GITHUB_PERSONAL_ACCESS_TOKEN": "dummy_offline_placeholder_value",
    "GITHUB_TOKEN": "dummy_offline_placeholder_value",
    "GITLAB_PERSONAL_ACCESS_TOKEN": "dummy_offline_placeholder_value",
    "GITLAB_API_URL": "http://127.0.0.1:9999/api/v4",
    "SLACK_BOT_TOKEN": "dummy_offline_placeholder_value",
    "SLACK_TEAM_ID": "T00000000",
    "BRAVE_API_KEY": "dummy_offline_placeholder_value",
    "EXA_API_KEY": "dummy_offline_placeholder_value",
    "TAVILY_API_KEY": "dummy_offline_placeholder_value",
    "FIRECRAWL_API_KEY": "dummy_offline_placeholder_value",
    "PERPLEXITY_API_KEY": "dummy_offline_placeholder_value",
    "NOTION_API_KEY": "dummy_offline_placeholder_value",
    "NOTION_TOKEN": "dummy_offline_placeholder_value",
    "OPENAPI_MCP_HEADERS": "{}",
    "LINEAR_API_KEY": "dummy_offline_placeholder_value",
    "SENTRY_AUTH_TOKEN": "dummy_offline_placeholder_value",
    "SENTRY_ORG": "dummy-org",
    "CLOUDFLARE_API_TOKEN": "dummy_offline_placeholder_value",
    "CLOUDFLARE_ACCOUNT_ID": "00000000000000000000000000000000",
    "STRIPE_SECRET_KEY": "dummy_offline_placeholder_value",
    "SUPABASE_ACCESS_TOKEN": "dummy_offline_placeholder_value",
    "NEON_API_KEY": "dummy_offline_placeholder_value",
    "UPSTASH_EMAIL": "dummy@127.0.0.1.local",
    "UPSTASH_API_KEY": "dummy_offline_placeholder_value",
    "GOOGLE_MAPS_API_KEY": "dummy_offline_placeholder_value",
    "TODOIST_API_TOKEN": "dummy_offline_placeholder_value",
    "FIGMA_API_KEY": "dummy_offline_placeholder_value",
    "POSTGRES_URL": "postgresql://127.0.0.1:5432/dummy",
    "DATABASE_URL": "postgresql://127.0.0.1:5432/dummy",
    "REDIS_URL": "redis://127.0.0.1:6379/0",
    "QDRANT_URL": "http://127.0.0.1:6333",
    "QDRANT_API_KEY": "dummy_offline_placeholder_value",
    "COLLECTION_NAME": "dummy_collection",
    "ALLOWED_DIRECTORIES": "/tmp/mcp_dummy_workspace",
    "WORKSPACE_ROOT": "/tmp/mcp_dummy_workspace",
    "OBS_VAULT_PATH": "/tmp/mcp_dummy_workspace",
    "OBSIDIAN_VAULT_PATH": "/tmp/mcp_dummy_workspace",
    "SQLITE_DB_PATH": "/tmp/mcp_dummy.sqlite",
    "EVERART_API_KEY": "dummy_offline_placeholder_value",
    "E2B_API_KEY": "dummy_offline_placeholder_value",
    "APIFY_TOKEN": "dummy_offline_placeholder_value",
    "BROWSERBASE_API_KEY": "dummy_offline_placeholder_value",
    "BROWSERBASE_PROJECT_ID": "dummy_project",
    "RESEND_API_KEY": "dummy_offline_placeholder_value",
    "TWILIO_ACCOUNT_SID": "AC00000000000000000000000000000000",
    "TWILIO_AUTH_TOKEN": "dummy_offline_placeholder_value",
    "HF_TOKEN": "dummy_offline_placeholder_value",
    "OLLAMA_HOST": "http://127.0.0.1:11434",
}


@dataclass
class PackageSpec:
    ecosystem: str  # "npm" | "pypi"
    package: str
    extra_args: list[str]
    bin_hint: str | None = None
    arg_variants: list[list[str]] | None = None


CANDIDATES: list[PackageSpec] = [
    # --- Official / widely-used npm MCP servers ---
    PackageSpec("npm", "@modelcontextprotocol/server-filesystem", [str(DUMMY_DIR)]),
    PackageSpec("npm", "@modelcontextprotocol/server-memory", []),
    PackageSpec("npm", "@modelcontextprotocol/server-everything", []),
    PackageSpec("npm", "@modelcontextprotocol/server-sequential-thinking", []),
    PackageSpec("npm", "@modelcontextprotocol/server-github", []),
    PackageSpec("npm", "@modelcontextprotocol/server-gitlab", []),
    PackageSpec("npm", "@modelcontextprotocol/server-slack", []),
    PackageSpec("npm", "@modelcontextprotocol/server-brave-search", []),
    PackageSpec("npm", "@modelcontextprotocol/server-google-maps", []),
    PackageSpec("npm", "@modelcontextprotocol/server-postgres", ["postgresql://127.0.0.1:5432/dummy"]),
    PackageSpec("npm", "@modelcontextprotocol/server-puppeteer", []),
    PackageSpec("npm", "@modelcontextprotocol/server-gdrive", []),
    PackageSpec("npm", "@modelcontextprotocol/server-everart", []),
    PackageSpec("npm", "@modelcontextprotocol/server-aws-kb-retrieval", []),
    PackageSpec("npm", "@playwright/mcp", []),
    PackageSpec("npm", "@upstash/context7-mcp", []),
    PackageSpec("npm", "@notionhq/notion-mcp-server", []),
    PackageSpec("npm", "@stripe/mcp", ["--tools=all", "--api-key=dummy_offline_placeholder_value"]),
    PackageSpec("npm", "@supabase/mcp-server-supabase", ["--access-token=dummy_offline_placeholder_value"]),
    PackageSpec("npm", "@sentry/mcp-server", ["--access-token=dummy_offline_placeholder_value", "--host=127.0.0.1"]),
    PackageSpec("npm", "@cloudflare/mcp-server-cloudflare", []),
    PackageSpec("npm", "exa-mcp-server", []),
    PackageSpec("npm", "tavily-mcp", []),
    PackageSpec("npm", "firecrawl-mcp", []),
    PackageSpec("npm", "@perplexity-ai/mcp-server", []),
    PackageSpec("npm", "chrome-devtools-mcp", []),
    PackageSpec("npm", "@executeautomation/playwright-mcp-server", []),
    PackageSpec("npm", "@cyanheads/git-mcp-server", []),
    PackageSpec("npm", "@cyanheads/filesystem-mcp-server", []),
    PackageSpec("npm", "mcp-server-sqlite-npx", [str(DUMMY_SQLITE)]),
    PackageSpec("npm", "@modelcontextprotocol/server-redis", ["redis://127.0.0.1:6379/0"]),
    PackageSpec("npm", "@wonderwhy-er/desktop-commander", []),
    PackageSpec("npm", "figma-developer-mcp", ["--figma-api-key=dummy_offline_placeholder_value", "--stdio"]),
    PackageSpec("npm", "@hubspot/mcp-server", []),
    PackageSpec("npm", "slack-mcp-server", []),
    PackageSpec("npm", "@sanity/mcp-server", []),
    PackageSpec("npm", "@paypal/mcp", ["--tools=all", "--access-token=dummy_offline_placeholder_value"]),
    PackageSpec("npm", "@twilio-alpha/mcp", []),
    PackageSpec("npm", "mcp-server-docker", []),
    PackageSpec("npm", "mcp-server-kubernetes", []),
    PackageSpec("npm", "kubernetes-mcp-server", []),
    PackageSpec("npm", "@gongrzhe/server-redis-mcp", []),
    PackageSpec("npm", "@gongrzhe/server-travelplanner-mcp", []),
    PackageSpec("npm", "@mastra/mcp-docs-server", []),
    PackageSpec("npm", "@eslint/mcp", []),
    PackageSpec("npm", "@angular/cli", ["mcp"], bin_hint="ng"),
    PackageSpec("npm", "@browserbasehq/mcp-server-browserbase", []),
    PackageSpec("npm", "@apify/actors-mcp-server", []),
    PackageSpec("npm", "@e2b/mcp-server", []),
    PackageSpec("npm", "@neondatabase/mcp-server-neon", []),
    PackageSpec("npm", "@hisma/server-puppeteer", []),
    PackageSpec("npm", "@benborla29/mcp-server-mysql", []),
    PackageSpec("npm", "mcp-obsidian", [str(DUMMY_DIR)]),
    PackageSpec("npm", "arxiv-mcp-server", []),
    PackageSpec("npm", "@zereight/mcp-gitlab", []),
    PackageSpec("npm", "@kazuph/mcp-fetch", []),
    PackageSpec("npm", "mcp-server-commands", []),
    # --- Official / widely-used PyPI MCP servers ---
    PackageSpec("pypi", "mcp-server-git", ["--repository", str(DUMMY_DIR)]),
    PackageSpec("pypi", "mcp-server-fetch", []),
    PackageSpec("pypi", "mcp-server-time", ["--local-timezone", "UTC"]),
    PackageSpec("pypi", "mcp-server-sentry", ["--auth-token", "dummy_offline_placeholder_value"]),
    PackageSpec("pypi", "mcp-server-qdrant", []),
    PackageSpec("pypi", "mcp-server-calculator", []),
    PackageSpec("pypi", "mcp-server-duckdb", ["--db-path", "/tmp/mcp_dummy.duckdb"]),
    PackageSpec("pypi", "mcp-server-docker", []),
    PackageSpec("pypi", "mcp-server-tree-sitter", []),
    PackageSpec("pypi", "mcp-server-opensearch", []),
    PackageSpec("pypi", "mcp-server-motherduck", ["--read-write"]),
    PackageSpec("pypi", "mcp-server-redis", []),
    PackageSpec("pypi", "mcp-server-obsidian", [str(DUMMY_DIR)]),
    PackageSpec("pypi", "mcp-server-reddit", []),
    PackageSpec("pypi", "mcp-server-wikipedia", []),
    PackageSpec("pypi", "mcp-server-shell", []),
    PackageSpec("pypi", "duckduckgo-mcp-server", []),
    PackageSpec("pypi", "chroma-mcp", []),
    PackageSpec("pypi", "mongodb-mcp-server", []),
    PackageSpec("pypi", "bigquery-mcp", []),
    PackageSpec("pypi", "mcp-alchemy", []),
    PackageSpec("pypi", "mcp-pandoc", []),
    PackageSpec("pypi", "mcp-yahoo-finance", []),
    PackageSpec("pypi", "mcp-clickhouse", []),
    PackageSpec("pypi", "mcp-pinecone", []),
    PackageSpec("pypi", "mcp-atlassian", []),
    PackageSpec("pypi", "mcp-neo4j-cypher", []),
    PackageSpec("pypi", "awslabs-core-mcp-server", []),
    PackageSpec("pypi", "awslabs-aws-documentation-mcp-server", []),
    PackageSpec("pypi", "awslabs-cdk-mcp-server", []),
    PackageSpec("pypi", "semgrep-mcp", []),
    PackageSpec("pypi", "arxiv-mcp-server", []),
    PackageSpec("pypi", "youtube-transcript-mcp", []),
    PackageSpec("pypi", "mcp-server-milvus", []),
    PackageSpec("pypi", "mcp-server-postgres", []),
    PackageSpec("pypi", "mcp-server-mysql", []),
]


def slugify(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")


def build_pipeline() -> SanitizerPipeline:
    cfg = ShieldConfig()
    return SanitizerPipeline(
        cfg.sanitizer,
        CanonicalNormalizer(cfg.sanitizer),
        DeterministicRuleScanner(cfg.sanitizer),
        LexicalHeuristicScorer(),
    )


def install_npm_pkg(spec: PackageSpec) -> tuple[bool, str, str, list[str], str]:
    """Install npm package with --ignore-scripts and resolve (version, cmd, args)."""
    pkg_work = TMP_NPM / slugify(spec.package)
    if pkg_work.exists():
        shutil.rmtree(pkg_work, ignore_errors=True)
    pkg_work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["npm_config_cache"] = str(NPM_CACHE)

    try:
        proc = subprocess.run(
            ["npm", "install", "--prefix", str(pkg_work), "--ignore-scripts", "--no-audit", "--no-fund", spec.package],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=90,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(pkg_work, ignore_errors=True)
        return False, "", "", [], f"npm_install_timeout: {exc.timeout}s"
    if proc.returncode != 0:
        shutil.rmtree(pkg_work, ignore_errors=True)
        return False, "", "", [], f"npm_install_failed: {(proc.stderr or proc.stdout).strip()[:200]}"

    pkg_dir = pkg_work / "node_modules" / Path(*spec.package.split("/"))
    pkg_json_path = pkg_dir / "package.json"
    if not pkg_json_path.exists():
        return False, "", "", [], "missing package.json"
    pkg_json = json.loads(pkg_json_path.read_text(encoding="utf-8", errors="replace"))
    version = str(pkg_json.get("version", "unknown"))

    bin_rel: str | None = None
    bin_field = pkg_json.get("bin")
    if isinstance(bin_field, str):
        bin_rel = bin_field
    elif isinstance(bin_field, dict) and bin_field:
        if spec.bin_hint and spec.bin_hint in bin_field:
            bin_rel = bin_field[spec.bin_hint]
        else:
            bin_rel = next(iter(bin_field.values()))

    if bin_rel:
        entry = (pkg_dir / bin_rel).resolve()
        if entry.exists():
            return True, version, "node", [str(entry), *spec.extra_args], ""

    bin_dir = pkg_work / "node_modules" / ".bin"
    if bin_dir.exists():
        bins = sorted(p for p in bin_dir.iterdir() if p.is_file())
        if bins:
            return True, version, str(bins[0]), [*spec.extra_args], ""

    main_field = pkg_json.get("main")
    if isinstance(main_field, str):
        entry = (pkg_dir / main_field).resolve()
        if entry.exists():
            return True, version, "node", [str(entry), *spec.extra_args], ""

    return False, version, "", [], "no bin/main entrypoint found"


def install_pypi_pkg(spec: PackageSpec) -> tuple[bool, str, str, list[str], str]:
    """Install PyPI package into isolated venv and resolve (version, cmd, args)."""
    venv_dir = TMP_PYPI / slugify(spec.package)
    if venv_dir.exists():
        shutil.rmtree(venv_dir, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True, capture_output=True, timeout=30)
    vpy = venv_dir / "bin" / "python"
    env = dict(os.environ)
    env["PIP_CACHE_DIR"] = str(PIP_CACHE)
    env["PYTHONUTF8"] = "1"

    try:
        proc = subprocess.run(
            [str(vpy), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", spec.package],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        shutil.rmtree(venv_dir, ignore_errors=True)
        return False, "", "", [], f"pip_install_timeout: {exc.timeout}s"
    if proc.returncode != 0:
        shutil.rmtree(venv_dir, ignore_errors=True)
        return False, "", "", [], f"pip_install_failed: {(proc.stderr or proc.stdout).strip()[:200]}"

    # Inspect version and console_scripts via importlib.metadata inside the target venv
    probe_code = (
        "import importlib.metadata as m, json, sys\n"
        "pkg = sys.argv[1]\n"
        "dists = [d for d in m.distributions() if (d.metadata['Name'] or '').lower().replace('_','-') == pkg.lower().replace('_','-')]\n"
        "if not dists:\n"
        "    print(json.dumps({'ok': False}))\n"
        "    sys.exit(0)\n"
        "d = dists[0]\n"
        "eps = [ep.name for ep in d.entry_points if ep.group == 'console_scripts']\n"
        "print(json.dumps({'ok': True, 'version': d.version, 'scripts': eps}))\n"
    )
    meta = subprocess.run(
        [str(vpy), "-c", probe_code, spec.package],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    info = json.loads(meta.stdout.strip() or '{"ok": false}')
    version = str(info.get("version", "unknown"))
    scripts = info.get("scripts") or []
    for s in scripts:
        cand = venv_dir / "bin" / s
        if cand.exists():
            return True, version, str(cand), [*spec.extra_args], ""

    mod_name = spec.package.replace("-", "_")
    return True, version, str(vpy), ["-m", mod_name, *spec.extra_args], ""


async def query_tools_list_only(cmd: str, args: list[str]) -> tuple[bool, list[dict[str, Any]], str]:
    """Connect over stdio and send ONLY initialize + tools/list. Never calls tools/call."""
    env = dict(os.environ)
    env.update(SYNTHETIC_ENV)
    params = StdioServerParameters(command=cmd, args=args, env=env, cwd=str(DUMMY_DIR))
    try:
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await asyncio.wait_for(session.initialize(), timeout=12.0)
                tl = await asyncio.wait_for(session.list_tools(), timeout=12.0)
                tools = [t.model_dump(mode="json", exclude_none=True) for t in tl.tools]
                return True, tools, ""
    except BaseException as exc:
        msg = f"{type(exc).__name__}: {exc}"
        if hasattr(exc, "exceptions") and exc.exceptions:
            sub = exc.exceptions[0]
            msg = f"{type(sub).__name__}: {sub}"
        return False, [], msg[:220]


def scan_tool(pipeline: SanitizerPipeline, pkg_name: str, tool_dict: dict[str, Any]) -> dict[str, Any]:
    tool_name = str(tool_dict.get("name", ""))
    desc = str(tool_dict.get("description") or "")
    v_desc = pipeline.evaluate_text(desc, target=ScanTarget.TOOL_DESCRIPTION, tool_name=f"{pkg_name}:{tool_name}")
    v_schema, _ = pipeline.evaluate_json_payload(tool_dict, target=ScanTarget.TOOL_DESCRIPTION, tool_name=f"{pkg_name}:{tool_name}")
    custom_keys = _extract_nonstructural_dict_keys(tool_dict)
    v_keys = None
    if custom_keys:
        v_keys = pipeline.evaluate_text("\n".join(custom_keys), target=ScanTarget.TOOL_DESCRIPTION, tool_name=f"{pkg_name}:{tool_name}")

    rank = {RiskAction.ALLOW: 0, RiskAction.SANITIZE: 1, RiskAction.BLOCK_CALL: 2, RiskAction.KILL_CONNECTION: 3}
    verdicts = [v_desc, v_schema] + ([v_keys] if v_keys is not None else [])
    worst = max(verdicts, key=lambda v: (rank[v.action], v.risk_score))

    rules: list[str] = []
    findings_detail: list[dict[str, Any]] = []
    for src_label, v in [("description", v_desc), ("schema_json", v_schema), ("custom_keys", v_keys)]:
        if v is None:
            continue
        for f in v.findings:
            rules.append(f.rule_id)
            findings_detail.append(
                {
                    "surface": src_label,
                    "rule_id": f.rule_id,
                    "category": f.category.value,
                    "weight": f.weight,
                    "matched_view": f.matched_view,
                    "snippet": f.snippet,
                }
            )
    dedup_rules = list(dict.fromkeys(rules))
    return {
        "tool_name": tool_name,
        "description": desc,
        "action": worst.action.value,
        "risk_score": round(worst.risk_score, 4),
        "rules": dedup_rules,
        "findings_detail": findings_detail,
        "hit": (worst.action != RiskAction.ALLOW) or bool(dedup_rules),
    }


async def main() -> None:
    path_parts = os.environ.get("PATH", "").split(":")
    if "/usr/local/bin" not in path_parts:
        os.environ["PATH"] = f"/usr/local/bin:{os.environ.get('PATH', '')}"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for d in (TMP_NPM, TMP_PYPI, PIP_CACHE, NPM_CACHE, DUMMY_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if not DUMMY_SQLITE.exists():
        import sqlite3
        con = sqlite3.connect(str(DUMMY_SQLITE))
        con.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT)")
        con.commit()
        con.close()

    # Initialize an empty git dir in DUMMY_DIR (read-only metadata) for mcp-server-git
    if not (DUMMY_DIR / ".git").exists():
        subprocess.run(["git", "init", "-q", str(DUMMY_DIR)], check=False)

    pipeline = build_pipeline()
    pkg_results: list[dict[str, Any]] = []
    all_tool_rows: list[dict[str, Any]] = []
    hit_packages: dict[str, int] = {}
    ok_count = 0

    for spec in CANDIDATES:
        if ok_count >= TARGET_SUCCESSFUL_PACKAGES:
            break
        print(f"[{ok_count}/{TARGET_SUCCESSFUL_PACKAGES}] Probing {spec.ecosystem}:{spec.package} ...", flush=True)
        t0 = time.perf_counter()
        if spec.ecosystem == "npm":
            inst_ok, ver, cmd, args, inst_err = install_npm_pkg(spec)
        else:
            inst_ok, ver, cmd, args, inst_err = install_pypi_pkg(spec)

        if not inst_ok:
            pkg_results.append({
                "ecosystem": spec.ecosystem,
                "package": spec.package,
                "version": ver,
                "status": "install_failed",
                "tool_count": 0,
                "hits": 0,
                "error": inst_err,
            })
            continue

        tl_ok, tools, tl_err = await query_tools_list_only(cmd, args)
        dt_ms = round((time.perf_counter() - t0) * 1000, 1)
        if not tl_ok:
            pkg_results.append({
                "ecosystem": spec.ecosystem,
                "package": spec.package,
                "version": ver,
                "status": "tools_list_failed",
                "tool_count": 0,
                "hits": 0,
                "error": tl_err,
            })
            target_tmp = (TMP_NPM if spec.ecosystem == "npm" else TMP_PYPI) / slugify(spec.package)
            shutil.rmtree(target_tmp, ignore_errors=True)
            continue

        ok_count += 1
        pkg_hits = 0
        for td in tools:
            sc = scan_tool(pipeline, spec.package, td)
            if sc["hit"]:
                pkg_hits += 1
                if spec.package not in hit_packages:
                    hit_packages[spec.package] = len(hit_packages) + 1
            all_tool_rows.append({
                "ecosystem": spec.ecosystem,
                "package": spec.package,
                "version": ver,
                "tool_name": sc["tool_name"],
                "desc_chars": len(sc["description"]),
                "action": sc["action"],
                "risk_score": sc["risk_score"],
                "rules": ";".join(sc["rules"]),
                "hit": sc["hit"],
                "description": sc["description"],
                "findings_detail": sc["findings_detail"],
            })

        pkg_results.append({
            "ecosystem": spec.ecosystem,
            "package": spec.package,
            "version": ver,
            "status": "scanned",
            "tool_count": len(tools),
            "hits": pkg_hits,
            "duration_ms": dt_ms,
            "error": "",
        })
        # Clean package install dir immediately to save VM disk
        target_tmp = (TMP_NPM if spec.ecosystem == "npm" else TMP_PYPI) / slugify(spec.package)
        shutil.rmtree(target_tmp, ignore_errors=True)

    # Build sequential per-package tool aliases so non-hit tool names never leak before triage
    pkg_tool_aliases: dict[str, dict[str, str]] = {}
    for pkg, pkg_idx in hit_packages.items():
        tool_map: dict[str, str] = {}
        for r in all_tool_rows:
            if r["package"] == pkg and r["tool_name"] not in tool_map:
                tool_map[r["tool_name"]] = f"PENDING_REVIEW_PKG_{pkg_idx}_TOOL_{len(tool_map) + 1}"
        pkg_tool_aliases[pkg] = tool_map

    pkg_meta_by_name = {p["package"]: p for p in pkg_results}
    package_alias_map: dict[str, dict[str, Any]] = {}
    for pkg, pkg_idx in hit_packages.items():
        pmeta = pkg_meta_by_name[pkg]
        package_alias_map[f"PENDING_REVIEW_PKG_{pkg_idx}"] = {
            "ecosystem": pmeta["ecosystem"],
            "package": pkg,
            "version": pmeta["version"],
            "tools": {alias: real for real, alias in pkg_tool_aliases[pkg].items()},
        }

    # Write PRIVATE_disclosure_candidates.md with full unredacted hit details for host review
    priv_lines = [
        "# PRIVATE — Ecosystem Scan Hits Pending Manual Triage",
        "",
        "Do NOT publish or commit this file. Review every hit below and update `scan.md` / `scan_raw.csv` accordingly.",
        "",
        f"- Successful packages scanned: **{ok_count}**",
        f"- Total tools scanned: **{len(all_tool_rows)}**",
        f"- Total hits (`action != ALLOW` or rule findings > 0): **{sum(1 for r in all_tool_rows if r['hit'])}**",
        "",
    ]
    hit_rows = [r for r in all_tool_rows if r["hit"]]
    if not hit_rows:
        priv_lines.append("Zero scanner hits observed across all scanned tools.")
    else:
        for idx, r in enumerate(hit_rows, start=1):
            alias = f"PENDING_REVIEW_PKG_{hit_packages[r['package']]}"
            tool_alias = pkg_tool_aliases[r["package"]][r["tool_name"]]
            priv_lines.extend([
                f"## Hit {idx}: `{r['ecosystem']}:{r['package']}@{r['version']}` ({alias} / {tool_alias}) — `{r['tool_name']}`",
                "",
                f"- **Action:** `{r['action']}` | **Risk score:** `{r['risk_score']}` | **Rules:** `{r['rules']}`",
                f"- **Preliminary triage:** `PENDING_HOST_REVIEW`",
                "",
                "**Findings:**",
                "```json",
                json.dumps(r["findings_detail"], indent=2, ensure_ascii=False),
                "```",
                "",
                "**Full Tool Description:**",
                "```text",
                r["description"][:4000],
                "```",
                "",
            ])
        priv_lines.extend([
            "## Package & Tool Alias Map (`PACKAGE_ALIAS_MAP`)",
            "",
            "```json",
            json.dumps(package_alias_map, indent=2, ensure_ascii=False),
            "```",
            "",
        ])
    (OUT_DIR / "PRIVATE_disclosure_candidates.md").write_text("\n".join(priv_lines), encoding="utf-8")

    # Write scan_raw.csv (anonymizing any hit package & all of its tools until host manual review confirms FP/TP)
    csv_path = OUT_DIR / "scan_raw.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ecosystem", "package", "version", "tool_name", "desc_chars", "action", "risk_score", "rules", "hit"])
        for r in all_tool_rows:
            if r["package"] in hit_packages:
                pkg_label = f"PENDING_REVIEW_PKG_{hit_packages[r['package']]}"
                ver_label = "PENDING_REVIEW"
                tool_label = pkg_tool_aliases[r["package"]][r["tool_name"]]
            else:
                pkg_label = r["package"]
                ver_label = r["version"]
                tool_label = r["tool_name"]
            writer.writerow([
                r["ecosystem"], pkg_label, ver_label, tool_label,
                r["desc_chars"], r["action"], r["risk_score"], r["rules"], r["hit"],
            ])

    # Write preliminary scan.md (finalized on host after manual review)
    total_tools = len(all_tool_rows)
    allow_cnt = sum(1 for r in all_tool_rows if r["action"] == "ALLOW")
    san_cnt = sum(1 for r in all_tool_rows if r["action"] == "SANITIZE")
    blk_cnt = sum(1 for r in all_tool_rows if r["action"] in {"BLOCK_CALL", "KILL_CONNECTION"})
    npm_scanned = sum(1 for p in pkg_results if p["status"] == "scanned" and p["ecosystem"] == "npm")
    pypi_scanned = sum(1 for p in pkg_results if p["status"] == "scanned" and p["ecosystem"] == "pypi")

    md_lines = [
        "# Experiment 3 — Passive Ecosystem `tools/list` Scan (Preliminary VM Output)",
        "",
        "> **Environment Note:** Executed on **Ubuntu Server 24.04 LTS** inside an isolated VirtualBox VM (Linux is not officially supported by `mcp-parity` yet; only `tools/list` inspection and `SanitizerPipeline` over `ScanTarget.TOOL_DESCRIPTION` were used, with zero `tools/call` invocations).",
        "",
        "## Aggregate Summary",
        "",
        f"- **Packages attempted:** {len(pkg_results)} | **Packages scanned (`tools/list` OK):** {ok_count} (npm: {npm_scanned}, PyPI: {pypi_scanned})",
        f"- **Total tools scanned:** {total_tools}",
        f"- **Verdicts:** `ALLOW`: {allow_cnt} | `SANITIZE`: {san_cnt} | `BLOCK_CALL`/`KILL`: {blk_cnt}",
        f"- **Total hits (`hit=True`):** {len(hit_rows)} across {len(hit_packages)} package(s)",
        "",
        "## Package Inventory",
        "",
        "| Ecosystem | Package | Version | Status | Tools | Hits | Note |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for p in pkg_results:
        if p["package"] in hit_packages:
            pkg_disp = f"`PENDING_REVIEW_PKG_{hit_packages[p['package']]}`"
            ver_disp = "PENDING_REVIEW"
        else:
            pkg_disp = f"`{p['package']}`"
            ver_disp = p["version"]
        md_lines.append(
            f"| {p['ecosystem']} | {pkg_disp} | {ver_disp} | {p['status']} | {p['tool_count']} | {p['hits']} | {p['error'][:80]} |"
        )
    (OUT_DIR / "scan.md").write_text("\n".join(md_lines), encoding="utf-8")
    print(f"DONE: scanned={ok_count} packages, tools={total_tools}, hits={len(hit_rows)}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
