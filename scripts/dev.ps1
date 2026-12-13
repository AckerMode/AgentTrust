$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Resolve-GoExe {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $portable = Join-Path $env:LOCALAPPDATA "Programs\GoRoot\go\bin\go.exe"
    if (Test-Path $portable) {
        $env:Path = (Split-Path -Parent $portable) + ";" + $env:Path
        return $portable
    }
    Write-Error "Go toolchain not found. Install Go 1.26+ (https://go.dev/dl/) or ensure go.exe is on PATH."
    exit 1
}

function Require-Cmd($Name, $Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Write-Error "$Name not found. $Hint"
        exit 1
    }
}

$null = Resolve-GoExe
Require-Cmd "node" "Install Node.js 22+ from https://nodejs.org/"
Require-Cmd "npm.cmd" "Install Node.js/npm from https://nodejs.org/"

if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "Installing frontend dependencies..."
    Push-Location frontend
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
    Pop-Location
}

if (-not $env:AGENTTRUST_ENV) { $env:AGENTTRUST_ENV = "development" }
if (-not $env:AGENTTRUST_SCAN_ALLOW_LOOPBACK) { $env:AGENTTRUST_SCAN_ALLOW_LOOPBACK = "true" }
if (-not $env:AGENTTRUST_OPEN_BROWSER) { $env:AGENTTRUST_OPEN_BROWSER = "true" }

Write-Host "Starting AgentTrust backend (127.0.0.1:8787) and Vite dev server (127.0.0.1:5173)..."
$frontendProc = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev" -WorkingDirectory (Join-Path $RepoRoot "frontend") -PassThru
try {
    go run ./cmd/agenttrust
    exit $LASTEXITCODE
} finally {
    if ($frontendProc -and -not $frontendProc.HasExited) {
        Stop-Process -Id $frontendProc.Id -Force -ErrorAction SilentlyContinue
    }
}
