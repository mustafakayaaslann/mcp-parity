# One command on Windows (PowerShell): venv + install from PyPI + measure 10 runs + show the demo.
#   powershell -ExecutionPolicy Bypass -File .\run.ps1            # demo only
#   powershell -ExecutionPolicy Bypass -File .\run.ps1 -Record    # also render demo.gif / demo.mp4
param([switch]$Record)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { py -3.12 -m venv .venv }
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install -q --require-hashes -r requirements.txt
& $py demo.py --runs 10 --json results\runs-10-local.json
& $py demo.py
if ($Record) {
  $ver = & $py -c "import importlib.metadata as m;print(m.version('mcp-parity'))"
  & $py record.py --results results\runs-10-local.json --label "mcp-parity $ver from PyPI"
}
