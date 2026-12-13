param(
    [switch]$IncludeE2E
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$cmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $cmd) {
    $portable = Join-Path $env:LOCALAPPDATA "Programs\GoRoot\go\bin"
    if (Test-Path (Join-Path $portable "go.exe")) { $env:Path = "$portable;$env:Path" }
    else { Write-Error "Go toolchain not found."; exit 1 }
}
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) { Write-Error "npm not found."; exit 1 }

Write-Host "Running Go backend unit, security, and integration tests..."
if (Get-Command gcc -ErrorAction SilentlyContinue) {
    go test -race -count=1 ./...
} else {
    go test -count=1 ./...
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Running frontend unit tests..."
Push-Location frontend
npm.cmd run test
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
Pop-Location

if ($IncludeE2E) {
    Write-Host "Running Playwright E2E suite..."
    npx.cmd playwright test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
