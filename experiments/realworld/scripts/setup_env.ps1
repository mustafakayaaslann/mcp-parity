$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$RwRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvDir = Join-Path $RwRoot ".venv"
$NpmDir = Join-Path $RwRoot ".npm"
$StateDir = Join-Path $RwRoot ".state"
$SandboxDir = Join-Path $RwRoot ".sandbox"
$NpmCache = Join-Path $SandboxDir "npm-cache"

New-Item -ItemType Directory -Force -Path $StateDir, $SandboxDir, $NpmCache, $NpmDir | Out-Null
$env:MCP_PARITY_STATE_DIR = $StateDir
$env:npm_config_cache = $NpmCache

if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    Write-Host "Creating Python 3.12+ virtual environment at $VenvDir ..."
    $pyLauncher = Get-Command "py" -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        & py -3.12 -m venv $VenvDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create Python 3.12 venv via py -3.12" }
    } else {
        $pythonCmd = Get-Command "python" -ErrorAction SilentlyContinue
        if (-not $pythonCmd) { throw "Neither 'py' launcher nor 'python' found in PATH. Install Python 3.12+." }
        & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
        if ($LASTEXITCODE -ne 0) { throw "Python 3.12+ is required." }
        & python -m venv $VenvDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create Python venv via python" }
    }
}

$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
$ParityExe = Join-Path $VenvDir "Scripts\mcp-parity.exe"

Write-Host "Upgrading pip and installing mcp-parity (non-editable) + Python MCP servers ..."
& $VenvPy -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }

& $VenvPy -m pip install $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "mcp-parity install failed" }

& $VenvPy -m pip install "mcp" "httpx" "mcp-server-git" "mcp-server-fetch" "mcp-server-time" "mcp-server-sqlite"
if ($LASTEXITCODE -ne 0) { throw "Python MCP server install failed" }

Write-Host "Installing npm MCP reference servers (--ignore-scripts) into $NpmDir ..."
& npm install --prefix $NpmDir --ignore-scripts `
    "@modelcontextprotocol/server-filesystem" `
    "@modelcontextprotocol/server-memory" `
    "@modelcontextprotocol/server-everything" `
    "@modelcontextprotocol/server-sequential-thinking" `
    "@playwright/mcp"
if ($LASTEXITCODE -ne 0) { throw "npm install failed" }

Write-Host "Verifying mcp-parity CLI ..."
& $ParityExe --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "mcp-parity --help failed" }

Write-Host "Verifying repo src/, tests/, .gitignore untouched ..."
$dirty = & git -C $RepoRoot status --porcelain src/ tests/ .gitignore
if ($dirty) { throw "Unexpected git changes in protected paths:`n$dirty" }

Write-Host "Setup completed successfully."
