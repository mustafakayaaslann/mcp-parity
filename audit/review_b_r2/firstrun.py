# docs/history/REVIEW_B_claude_r2.md kapsamı:
#   Bölüm 4 / N2 - örtük TOFU kapalıyken ilk kurulum: lockfile yokken `mcp-parity wrap` ile
#   initialize -> tools/list -> tools/call. İstemcinin (stdout) ve kullanıcının (stderr) ne gördüğünü basar.
#   Ek CLI argümanları komut satırından wrap'e geçirilir (ör. --allow-implicit-tofu).
# Beklenen çıktı (fix/integrity @ 42da02f, varsayılan strict):
#   EXIT 1
#   stdout: id 1 initialize "result"; id 2 tools/list -32091 "... does not exist and implicit TOFU is disabled
#           under policy='strict'. Run 'mcp-parity pin' ..."; id 3 tools/call için YANIT YOK (Kill-Switch)
#   stderr: SECURITY WARNING satırları, banner'da "Pin Mode: tofu", "WARNING: Lockfile ... does not exist"
#   lockfile exists: False
# Çalıştırma: $env:TEMP gibi bir çalışma dizininden, repo .venv python'u ile (mcp-parity aynı .venv'den bulunur):
#   python <repo>/audit/review_b_r2/firstrun.py [ek wrap argümanları]
# Geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır (REVB_WORKDIR ile değiştirilebilir) ve sonunda silinir.
"""First-run UX probe: drive `mcp-parity wrap` with no lockfile; print what the client and user see."""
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
extra = sys.argv[1:]
WORK = Path(os.environ.get("REVB_WORKDIR", "revb_work"))
WORK.mkdir(parents=True, exist_ok=True)
d = Path(tempfile.mkdtemp(prefix="revb2_first_", dir=WORK)).resolve()
env = dict(os.environ, MCP_PARITY_STATE_DIR=str(d / "state"), PYTHONUTF8="1", COLUMNS="140")
env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
env.pop("MCP_PARITY_ALLOW_IMPLICIT_TOFU", None)
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 1, "b": 2}}},
]
inp = "".join(json.dumps(m) + "\n" for m in msgs)
cmd = [EXE, "wrap", "--lockfile", str(d / "mcp-parity.lock.json"), "--audit-log", str(d / "a.jsonl"), *extra, "--", PY, "-m", "tests.vulnmcp", "--profile", "1"]
try:
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(d), timeout=60)
    print("EXIT", p.returncode)
    print("--- STDOUT (client sees)")
    for line in p.stdout.splitlines():
        print("  ", line[:400])
    print("--- STDERR (user/log sees)")
    print(p.stderr[-3000:])
    print("lockfile exists:", (d / "mcp-parity.lock.json").exists())
finally:
    shutil.rmtree(d, ignore_errors=True)
