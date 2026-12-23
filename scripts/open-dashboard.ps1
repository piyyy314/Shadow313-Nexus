[CmdletBinding()]
param(
    [ValidateSet("shiatoali", "threat-board", "aegis", "vsat", "sentinelos", "nexus", "home")]
    [string]$Dashboard = "shiatoali",
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI not found. Install/start Docker Desktop, then rerun this script."
}
try {
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { throw "Docker daemon is unavailable." }
} catch {
    throw "Docker Desktop is not running or the Docker daemon is unavailable. Start Docker Desktop, wait for it to become ready, then rerun."
}

$envPath = Join-Path $RepoRoot ".env"
if (-not (Test-Path -LiteralPath $envPath)) {
    Copy-Item -LiteralPath (Join-Path $RepoRoot ".env.example") -Destination $envPath
}

function New-LocalSecret {
    $bytes = New-Object byte[] 48
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

$envLines = @(Get-Content -LiteralPath $envPath)
foreach ($name in @("SHADOW313_API_KEY", "WEBUI_SECRET_KEY")) {
    $index = -1
    for ($i = 0; $i -lt $envLines.Count; $i++) {
        if ($envLines[$i] -match "^$([regex]::Escape($name))=") { $index = $i; break }
    }
    if ($index -ge 0) {
        $current = $envLines[$index].Substring($name.Length + 1).Trim()
        if ([string]::IsNullOrWhiteSpace($current) -or $current -match "^(change-me|replace-with-a-random-api-key|your-api-key)$") {
            $envLines[$index] = "$name=$(New-LocalSecret)"
        }
    } else {
        $envLines += "$name=$(New-LocalSecret)"
    }
}
Set-Content -LiteralPath $envPath -Value $envLines -Encoding UTF8

Write-Host "Validating Docker Compose configuration..." -ForegroundColor Cyan
docker compose config --quiet
if ($LASTEXITCODE -ne 0) { throw "docker compose config failed. Review .env and docker-compose.yml." }

Write-Host "Starting the local NEXUS stack (persistent volumes are preserved)..." -ForegroundColor Cyan
docker compose up -d --build
if ($LASTEXITCODE -ne 0) {
    docker compose ps
    docker compose logs --tail=100 shadow313-api ollama nginx
    throw "Docker Compose startup failed. The output above contains the current service state and logs."
}

$paths = @{
    "shiatoali" = "/docs/shiatoali-console.html"
    "threat-board" = "/docs/s313-threat-board.html"
    "aegis" = "/docs/aegis_nexus.html"
    "vsat" = "/docs/vsat-tactical-suite.html"
    "sentinelos" = "/sentinelos/"
    "nexus" = "/docs/shadow313-nexus-dashboard.html"
    "home" = "/index.html"
}
$deadline = (Get-Date).AddMinutes(10)
$healthy = $false
while ((Get-Date) -lt $deadline) {
    try {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:8080/site-health" -TimeoutSec 4 -UseBasicParsing
        if ($response.StatusCode -eq 200) { $healthy = $true; break }
    } catch {
        Start-Sleep -Seconds 3
    }
}
if (-not $healthy) {
    Write-Host "Local dashboard site-health check did not pass. Current Docker state:" -ForegroundColor Red
    docker compose ps
    docker compose logs --tail=100 shadow313-api ollama nginx
    throw "The local dashboard server is not ready yet. Fix the reported site-build or Nginx issue before opening the dashboard."
}

$url = "http://127.0.0.1:8080$($paths[$Dashboard])"
Write-Host "NEXUS local dashboard server is ready. Dashboard URL: $url" -ForegroundColor Green
try {
    $runtime = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/status" -TimeoutSec 4
    $aiState = $runtime.components.ai_backend.status
    Write-Host "API: $($runtime.api_status) | AI backend: $aiState" -ForegroundColor Cyan
} catch {
    Write-Host "The dashboard site is online; the API is currently unavailable. The page status badge will show this." -ForegroundColor Yellow
}
Write-Host "The ShiatoAli console requires SHADOW313_API_KEY from your local .env; the key is never printed by this script." -ForegroundColor Yellow
if (-not $NoOpen) { Start-Process $url }
