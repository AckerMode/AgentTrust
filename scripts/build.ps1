$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$cmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $cmd) {
    $portable = Join-Path $env:LOCALAPPDATA "Programs\GoRoot\go\bin"
    if (Test-Path (Join-Path $portable "go.exe")) { $env:Path = "$portable;$env:Path" }
    else { Write-Error "Go toolchain not found."; exit 1 }
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Write-Error "Node.js not found."; exit 1 }
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) { Write-Error "npm not found."; exit 1 }

$procs = 4
if ($env:NUMBER_OF_PROCESSORS -match '^\d+$') {
    $n = [int]$env:NUMBER_OF_PROCESSORS
    $procs = [Math]::Min(8, [Math]::Max(1, $n))
}

Write-Host "Building Open Agentic Web network artifacts..."
node tools\upstream-agentic-web\skills\agentify-website\scripts\build_network.mjs open-agentic\agenttrust.hocon --manifest open-agentic\agent-manifest.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Building React frontend..."
Push-Location frontend
if (-not (Test-Path "node_modules")) {
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
}
npm.cmd run build
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
Pop-Location

Write-Host "Building Go backend binary (parallelism -p $procs)..."
New-Item -ItemType Directory -Force -Path "bin" | Out-Null
go build -p $procs -trimpath -ldflags="-s -w" -o "bin\agenttrust.exe" ./cmd/agenttrust
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Build completed: bin\agenttrust.exe and frontend\dist\"
