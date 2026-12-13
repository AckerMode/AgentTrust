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

$publicDir = Join-Path $RepoRoot "frontend\public"
New-Item -ItemType Directory -Force -Path $publicDir | Out-Null

Write-Host "2. Staging Open Agentic Web static artifacts into frontend\public..."
$files = @("agent-manifest.json", "agenttrust.network.json", "links.json", "agent-mcp.json", "site-actions.js", "site.js")
foreach ($f in $files) {
    Copy-Item (Join-Path "open-agentic" $f) -Destination (Join-Path $publicDir $f) -Force
}
foreach ($d in @(".well-known", "bridge", "runtime")) {
    $dst = Join-Path $publicDir $d
    if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
    Copy-Item (Join-Path "open-agentic" $d) -Destination $dst -Recurse -Force
}
$oaCopy = Join-Path $publicDir "open-agentic"
if (Test-Path $oaCopy) { Remove-Item -Recurse -Force $oaCopy }
Copy-Item "open-agentic" -Destination $oaCopy -Recurse -Force

if ($BackendUrl) {
    $cleanBackend = $BackendUrl.TrimEnd("/")
    Write-Host "3. Configuring agent-mcp.json endpoint -> $cleanBackend/mcp"
    $mcpPath = Join-Path $publicDir "agent-mcp.json"
    $mcpDoc = Get-Content $mcpPath -Raw | ConvertFrom-Json
    $mcpDoc.endpoint = "$cleanBackend/mcp"
    $mcpDoc | ConvertTo-Json -Depth 5 | Set-Content $mcpPath -Encoding UTF8
    Copy-Item $mcpPath -Destination (Join-Path $oaCopy "agent-mcp.json") -Force
}

Write-Host "4. Building Vercel frontend bundle..."
Push-Location frontend
if (-not (Test-Path "node_modules")) {
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
}
npm.cmd run build
if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
Pop-Location

Write-Host "Vercel frontend bundle ready in frontend\dist\"
