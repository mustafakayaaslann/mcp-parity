$ErrorActionPreference = "Stop"
$RW = Join-Path $env:TEMP "realworld"
$env:PYTHONUTF8 = "1"
$env:MCP_PARITY_STATE_DIR = "$RW\state"
$env:npm_config_cache = "$RW\npm-cache"
$env:PATH = "$RW\venv\Scripts;$RW\npm\node_modules\.bin;$env:PATH"

# Idempotent cleanup of per-run isolated test directories (including dotfiles like .*.meta)
foreach ($sub in @("state", "audit", "locks", "config_guard_test", "agy_test")) {
    $dir = Join-Path $RW $sub
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

& "$RW\mcp-venv\Scripts\python.exe" "audit/realworld/run_realworld_tests.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
