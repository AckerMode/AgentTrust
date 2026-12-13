$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

& (Join-Path $PSScriptRoot "build.ps1")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$stageDir = Join-Path $RepoRoot "dist\agenttrust-win-x64"
if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

Copy-Item "bin\agenttrust.exe" -Destination $stageDir
Copy-Item "frontend\dist" -Destination (Join-Path $stageDir "frontend\dist") -Recurse
Copy-Item "open-agentic" -Destination (Join-Path $stageDir "open-agentic") -Recurse
Copy-Item ".env.example" -Destination $stageDir
Copy-Item "README.md" -Destination $stageDir

Write-Host "Packaged Windows release bundle at $stageDir"
