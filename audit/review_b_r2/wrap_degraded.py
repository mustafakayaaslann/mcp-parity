# docs/history/REVIEW_B_claude_r2.md kapsamı:
#   R2 (Bölüm 3) - `wrap` (StdioShieldWrapper) bozuk audit .head ile: BLOCK hâlâ uygulanıyor mu,
#        ALLOW trafiği loglanmadan akmaya devam ediyor mu, çıkış kodu ne? (HANDOFF §1.1 madde 2)
#   N3 - degrade audit sonrası davranış (oturum sonunda exit 2)
# Beklenen çıktı (fix/integrity @ 42da02f):
#   == clean: EXIT 0 | responses: ['result', 'result', -32092]
#      audit lines: 1 | AUDIT ERROR in stderr: False
#   == corrupt .head: EXIT 2 | responses: ['result', 'result', -32092]     (BLOCK uygulandı, ALLOW aktı)
#      audit lines: 2 | AUDIT ERROR in stderr: True
# Çalıştırma: $env:TEMP gibi bir çalışma dizininden, repo .venv python'u ile:
#   python <repo>/audit/review_b_r2/wrap_degraded.py
# Geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır (REVB_WORKDIR ile değiştirilebilir) ve sonunda silinir.
"""wrap (StdioShieldWrapper) with a corrupted audit .head: does ALLOW traffic keep flowing unlogged?"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PY = sys.executable


def mcp_parity_exe() -> str:
    for name in ("mcp-parity.exe", "mcp-parity"):
        cand = Path(sys.executable).parent / name
        if cand.exists():
            return str(cand)
    found = shutil.which("mcp-parity")
    if not found:
        raise SystemExit("mcp-parity executable not found (run with the repo .venv python)")
    return found


EXE = mcp_parity_exe()
WORK = Path(os.environ.get("REVB_WORKDIR", "revb_work"))
WORK.mkdir(parents=True, exist_ok=True)
d = Path(tempfile.mkdtemp(prefix="revb2_wdeg_", dir=WORK)).resolve()
env = dict(os.environ, MCP_PARITY_STATE_DIR=str(d / "state"), PYTHONUTF8="1", COLUMNS="140")
env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
env.pop("MCP_PARITY_ALLOW_IMPLICIT_TOFU", None)
srv = [PY, "-m", "tests.vulnmcp", "--profile", "1"]
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch_ticket_plain", "arguments": {}}},
]
inp = "".join(json.dumps(m) + "\n" for m in msgs)
log = d / "a.jsonl"


def run(tag):
    w = subprocess.run([EXE, "wrap", "--server-id", "s", "--audit-log", str(log), "--", *srv], input=inp,
                       capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(d), timeout=60)
    print(f"== {tag}: EXIT", w.returncode, "| responses:", [("result" if "result" in json.loads(l) else json.loads(l)["error"]["code"]) for l in w.stdout.splitlines() if l.strip()])
    print("   audit lines:", len(log.read_text(encoding="utf-8").splitlines()) if log.exists() else None, "| AUDIT ERROR in stderr:", "AUDIT ERROR" in w.stderr)


try:
    pin = subprocess.run([EXE, "pin", "--stdio", "--server-id", "s", " ".join(f'"{x}"' for x in srv)], capture_output=True, env=env, cwd=str(d), timeout=60)
    if pin.returncode != 0:
        raise SystemExit(f"pin failed: exit {pin.returncode}")
    run("clean")
    head = Path(f"{log}.head")
    if head.exists():
        h = json.loads(head.read_text(encoding="utf-8")); h["hmac_sha256"] = "0" * 64; head.write_text(json.dumps(h), encoding="utf-8")
        run("corrupt .head")
    else:
        print("no .head written (no audit events in clean run)")
finally:
    shutil.rmtree(d, ignore_errors=True)
