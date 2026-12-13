param(
    [string]$BackendUrl = $env:AGENTTRUST_BACKEND_URL
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js 22+ is required."
    exit 1
}
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
    Write-Error "npm is required."
    exit 1
}

Write-Host "1. Verifying Open Agentic Web artifacts..."
node tools\upstream-agentic-web\skills\agentify-website\scripts\build_network.mjs open-agentic\agenttrust.hocon --manifest open-agentic\agent-manifest.json --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "2. Staging Open Agentic Web static artifacts & building Vercel frontend bundle..."
if ($BackendUrl) {
    $env:AGENTTRUST_BACKEND_URL = $BackendUrl.TrimEnd("/")
}
Push-Location frontend
if (-not (Test-Path "node_modules")) {
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
}
npm.cmd run vercel-build
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
Pop-Location

Write-Host "Vercel frontend bundle ready in frontend\dist\"
