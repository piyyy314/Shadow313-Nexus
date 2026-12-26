<#
.SYNOPSIS
    Shadow313 NEXUS — Cloudflare Pages Route Auditor
    Checks the Cloudflare route manifest and public-file allowlist.
    Read-only: it never creates placeholder pages or modifies routes.
#>
param(
    [string]$RepoRoot = (Split-Path $PSScriptRoot -Parent)
)

Set-Location $RepoRoot
$manifestPath = Join-Path $RepoRoot "site/routes.json"
$allowlistPath = Join-Path $RepoRoot "site/public-files.json"
if (-not (Test-Path $manifestPath) -or -not (Test-Path $allowlistPath)) {
    Write-Host "Cloudflare route manifest or public allowlist is missing." -ForegroundColor Red
    exit 1
}

$manifest = Get-Content -Raw $manifestPath | ConvertFrom-Json
$allowlist = @(Get-Content -Raw $allowlistPath | ConvertFrom-Json)
$allowed = @{}
foreach ($item in $allowlist) { $allowed[[string]$item] = $true }

$errors = [System.Collections.Generic.List[string]]::new()
$routes = @($manifest.rewrites)
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Shadow313 NEXUS — Cloudflare Pages Route Audit" -ForegroundColor Cyan
Write-Host "  Routes: $($routes.Count)" -ForegroundColor Cyan
Write-Host "  Public files: $($allowlist.Count)" -ForegroundColor Cyan
Write-Host "  Mode: READ-ONLY" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

foreach ($route in $routes) {
    $relative = ([string]$route.destination).TrimStart("/")
    $target = Join-Path $RepoRoot ($relative -replace "/", [IO.Path]::DirectorySeparatorChar)
    if (-not $allowed.ContainsKey($relative)) {
        $errors.Add("NOT ALLOWLISTED: $($route.source) -> $relative")
        continue
    }
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        $errors.Add("MISSING DESTINATION: $($route.source) -> $relative")
    }
}

if ($errors.Count -gt 0) {
    foreach ($errorItem in $errors) { Write-Host "ERROR: $errorItem" -ForegroundColor Red }
    Write-Host "Findings: $($errors.Count)" -ForegroundColor Red
    exit 1
}
Write-Host "All $($routes.Count) route destinations exist in the public allowlist." -ForegroundColor Green
exit 0
