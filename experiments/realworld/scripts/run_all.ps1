param(
    [switch]$IncludeVmScan
)

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

$scripts = @(
    "setup_env.ps1",
    "run_exp1.ps1",
    "run_exp2.ps1"
)
if ($IncludeVmScan) {
    $scripts += "run_exp3.ps1"
}

foreach ($s in $scripts) {
    $path = Join-Path $PSScriptRoot $s
    Write-Host "=== Running $s ==="
    & powershell -ExecutionPolicy Bypass -File $path
    if ($LASTEXITCODE -ne 0) {
        throw "Script $s failed with exit code $LASTEXITCODE"
    }
}

if (-not $IncludeVmScan) {
    Write-Host ""
    Write-Host "Note: Experiment 3 (isolated VirtualBox Ubuntu 24.04.5 VM scan) was skipped by default."
    Write-Host "To run it separately:"
    Write-Host "  powershell -ExecutionPolicy Bypass -File experiments/realworld/scripts/run_exp3.ps1"
}

Write-Host "Completed requested realworld experiments."
