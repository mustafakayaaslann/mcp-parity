$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

$RwRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvPy = Join-Path $RwRoot ".venv\Scripts\python.exe"
$env:MCP_PARITY_STATE_DIR = Join-Path $RwRoot ".state\exp1"

if (-not (Test-Path $VenvPy)) {
    throw "Missing venv at $VenvPy. Run scripts\setup_env.ps1 first."
}

& $VenvPy (Join-Path $PSScriptRoot "run_exp1_compat.py")
if ($LASTEXITCODE -ne 0) { throw "Experiment 1 failed with exit code $LASTEXITCODE" }
Write-Host "Experiment 1 complete -> $(Join-Path $RwRoot 'compat.md') and compat_raw.csv"
