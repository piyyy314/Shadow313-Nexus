<#
.SYNOPSIS
    Shadow313 NEXUS — Cloudflare Pages Route Auditor
    Checks every Cloudflare route destination against the reviewed public allowlist.
    Read-only: this script never creates placeholder pages or modifies route files.
#>
param(
    [string]$RepoRoot = (Split-Path $PSScriptRoot -Parent)
)

$routesPath = Join-Path $RepoRoot "site/routes.json"
$allowlistPath = Join-Path $RepoRoot "site/public-files.json"
if (-not (Test-Path $routesPath) -or -not (Test-Path $allowlistPath)) {
    Write-Host "Cloudflare route manifest or public allowlist is missing." -ForegroundColor Red
    exit 1
}

$routes = Get-Content $routesPath -Raw | ConvertFrom-Json
$allowlist = @(Get-Content $allowlistPath -Raw | ConvertFrom-Json)
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Shadow313 Cloudflare Pages Route Auditor" -ForegroundColor Cyan
Write-Host "  Provider: $($routes.provider)" -ForegroundColor Cyan
Write-Host "  Routes: $($routes.rewrites.Count)" -ForegroundColor Cyan
Write-Host "  Mode: READ-ONLY" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$missing = @()
foreach ($route in $routes.rewrites) {
    $destination = $route.destination.TrimStart('/')
    $fullPath = Join-Path $RepoRoot $destination
    if (($allowlist -notcontains $destination) -or (-not (Test-Path -PathType Leaf $fullPath))) {
        $missing += [PSCustomObject]@{ Route=$route.source; File=$destination }
    }
}

Write-Host ""
Write-Host "Missing or non-public destinations: $($missing.Count)" -ForegroundColor $(if($missing.Count -eq 0){"Green"}else{"Red"})
foreach ($item in $missing) {
    Write-Host "  $($item.Route) -> $($item.File)" -ForegroundColor Red
}
if ($routes.provider -ne "cloudflare-pages") {
    Write-Host "Unexpected static-site provider: $($routes.provider)" -ForegroundColor Red
    exit 1
}
if ($missing.Count -gt 0) { exit 1 }
Write-Host "All Cloudflare routes resolve to reviewed public files." -ForegroundColor Green
