$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Error "Node.js 22+ is required for Open Agentic Web tooling."
    exit 1
}

$buildScript = "tools\upstream-agentic-web\skills\agentify-website\scripts\build_network.mjs"
$serveScript = "tools\upstream-agentic-web\skills\agentify-website\scripts\serve_site.mjs"
$checkPartner = "tools\upstream-agentic-web\skills\agentify-website\scripts\check_partner.mjs"

Write-Host "1. Verifying AgentTrust generated Open Agentic Web files match source..."
node $buildScript open-agentic\agenttrust.hocon --manifest open-agentic\agent-manifest.json --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "2. Serving open-agentic on 127.0.0.1:8799 with CORS and running check_partner.mjs from caller origin..."
$proc = Start-Process -FilePath "node" -ArgumentList $serveScript, "open-agentic", "--port", "8799" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2
try {
    node $checkPartner "http://127.0.0.1:8799/agenttrust" --origin "https://caller.example"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Open Agentic Web build & cross-origin partner check passed."
