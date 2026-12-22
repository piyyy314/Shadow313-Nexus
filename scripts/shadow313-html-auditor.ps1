<#
.SYNOPSIS
    Shadow313 NEXUS — Cloudflare Pages route auditor.
    Checks _redirects destinations against the public-site allowlist.
    Read-only: it never creates placeholder pages or edits deployment files.

.EXAMPLE
    .\scripts\shadow313-html-auditor.ps1
#>
param(
    [string]$RepoRoot = (Split-Path $PSScriptRoot -Parent)
)

Set-Location $RepoRoot
$redirectPath = Join-Path $RepoRoot "_redirects"
$allowlistPath = Join-Path $RepoRoot "site/public-files.json"
$functionPath = Join-Path $RepoRoot "functions/api/[[path]].js"

if (-not (Test-Path $redirectPath) -or -not (Test-Path $allowlistPath)) {
    Write-Host "Cloudflare Pages routing files are missing." -ForegroundColor Red
    exit 1
}

$allowlist = @(Get-Content $allowlistPath -Raw | ConvertFrom-Json)
$allowed = @{}
foreach ($item in $allowlist) { $allowed[$item] = $true }

$missing = @()
$present = @()
$lines = Get-Content $redirectPath

foreach ($line in $lines) {
    $trimmed = $line.Trim()
    if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
    $parts = $trimmed -split "\s+"
    if ($parts.Count -lt 3) {
        $missing += [PSCustomObject]@{ Route=$trimmed; File="invalid _redirects entry" }
        continue
    }

    $route = $parts[0]
    $destination = $parts[1].TrimStart("/")
    if (-not $destination) { $destination = "index.html" }
    if ($destination.EndsWith("/")) { $destination += "index.html" }

    $fullPath = Join-Path $RepoRoot $destination
    if ($allowed.ContainsKey($destination) -and (Test-Path $fullPath -PathType Leaf)) {
        $present += [PSCustomObject]@{ Route=$route; File=$destination }
    } else {
        $missing += [PSCustomObject]@{ Route=$route; File=$destination }
    }
}

$apiFunctionOk = Test-Path $functionPath -PathType Leaf
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Shadow313 NEXUS — Cloudflare Pages Route Auditor" -ForegroundColor Cyan
Write-Host "  Static routes: $($present.Count + $missing.Count)" -ForegroundColor Cyan
Write-Host "  API edge function present: $apiFunctionOk" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Present: $($present.Count)" -ForegroundColor Green
Write-Host "Missing or not allowlisted: $($missing.Count)" -ForegroundColor $(if ($missing.Count -eq 0) { "Green" } else { "Red" })

foreach ($item in $missing) {
    Write-Host "  MISSING: $($item.Route) -> $($item.File)" -ForegroundColor Red
}

if (-not $apiFunctionOk) {
    Write-Host "  MISSING: functions/api/[[path]].js" -ForegroundColor Red
}

if ($missing.Count -gt 0 -or -not $apiFunctionOk) { exit 1 }
Write-Host "Cloudflare Pages routes and API function are present." -ForegroundColor Green
