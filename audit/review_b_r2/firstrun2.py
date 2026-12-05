# docs/history/REVIEW_B_claude_r2.md kapsamı:
#   N2 - hata mesajındaki ipucunu birebir izlemek: `mcp-parity pin --stdio "<cmd>"` (varsayılan server-id "default"),
#        ardından `mcp-parity wrap -- <cmd>` (varsayılan server-id "default-stdio") -> R11 shadowing yüzünden sahte
#        "SchemaDriftDetected" uyarısı ve Kill-Switch. Kontrol olarak --server-id default ile tekrar çalıştırır.
# Beklenen çıktı (fix/integrity @ 42da02f):
#   PIN EXIT 0, "Pinned 'default' (11 tools)", pinned servers: ['default']
#   WRAP default server-id EXIT 1: id 2 -> -32091 "SchemaDriftDetected: Cryptographic schema mismatch in
#        tools/list for 'default-stdio'"; stderr'de "-default:... / +default-stdio:..." diff'i
#   WRAP ['--server-id', 'default'] EXIT 0: id 2 tools/list "result", id 3 -> -32090 (calc_sum profil 1'de yok)
#   servers after wrap: ['default']
# Çalıştırma: $env:TEMP gibi bir çalışma dizininden, repo .venv python'u ile:
#   python <repo>/audit/review_b_r2/firstrun2.py
# Geçici dosyalar CWD'ye göreli ./revb_work/ altına yazılır (REVB_WORKDIR ile değiştirilebilir) ve sonunda silinir.
"""Follow the error hint literally: `mcp-parity pin --stdio "<cmd>"` with defaults, then `wrap` with defaults."""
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
d = Path(tempfile.mkdtemp(prefix="revb2_first2_", dir=WORK)).resolve()
env = dict(os.environ, MCP_PARITY_STATE_DIR=str(d / "state"), PYTHONUTF8="1", COLUMNS="140")
env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO), env.get("PYTHONPATH", "")) if p)
env.pop("MCP_PARITY_ALLOW_IMPLICIT_TOFU", None)
target = f'"{PY}" -m tests.vulnmcp --profile 1'
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc_sum", "arguments": {"a": 1, "b": 2}}},
]
inp = "".join(json.dumps(m) + "\n" for m in msgs)
try:
    p = subprocess.run([EXE, "pin", "--stdio", target], capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(d), timeout=60)
    print("PIN EXIT", p.returncode); print(p.stdout[-1200:]); print(p.stderr[-800:])
    lf = d / "mcp-parity.lock.json"
    if lf.exists():
        print("pinned servers:", list(json.loads(lf.read_text(encoding="utf-8"))["servers"]))
    for sid in ([], ["--server-id", "default"]):
        w = subprocess.run([EXE, "wrap", "--audit-log", str(d / "a.jsonl"), *sid, "--", PY, "-m", "tests.vulnmcp", "--profile", "1"],
                           input=inp, capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(d), timeout=60)
        print(f"WRAP {sid or 'default server-id'} EXIT", w.returncode)
        for line in w.stdout.splitlines():
            print("  ", line[:260])
        print("  stderr tail:", w.stderr[-500:].replace("\n", " | "))
    if lf.exists():
        print("servers after wrap:", list(json.loads(lf.read_text(encoding="utf-8"))["servers"]))
finally:
    shutil.rmtree(d, ignore_errors=True)
