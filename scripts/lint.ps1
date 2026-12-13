$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$cmd = Get-Command go -ErrorAction SilentlyContinue
if (-not $cmd) {
    $portable = Join-Path $env:LOCALAPPDATA "Programs\GoRoot\go\bin"
    if (Test-Path (Join-Path $portable "go.exe")) { $env:Path = "$portable;$env:Path" }
    else { Write-Error "Go toolchain not found."; exit 1 }
}

Write-Host "Running go vet..."
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Checking Go formatting..."
$unformatted = gofmt -l cmd internal migrations
if ($unformatted) {
    Write-Error "Unformatted Go files:`n$unformatted"
    exit 1
}

Write-Host "Checking frontend TypeScript types..."
Push-Location frontend
npx.cmd tsc --noEmit
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
Pop-Location

Write-Host "Lint checks passed."
