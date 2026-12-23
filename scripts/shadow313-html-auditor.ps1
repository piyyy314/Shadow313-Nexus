<#
.SYNOPSIS
    Shadow313 NEXUS — Cloudflare Pages HTML Route Auditor.
    Audits the root _redirects manifest against local files and the public allowlist.

.DESCRIPTION
    Read-only by default. The legacy -Fix switch is retained for compatibility,
    but automatic placeholder-page creation has been removed because it can
    conceal broken routes and publish misleading pages.

.EXAMPLE
    .\scripts\shadow313-html-auditor.ps1
    .\scripts\shadow313-html-auditor.ps1 -Fix
#>
param(
    [switch]$Fix,
    [string]$RepoRoot = (Split-Path $PSScriptRoot -Parent)
)

Set-Location -LiteralPath $RepoRoot

$redirectsPath = Join-Path $RepoRoot "_redirects"
$allowPath = Join-Path $RepoRoot "site\public-files.json"
if (-not (Test-Path -LiteralPath $redirectsPath) -or -not (Test-Path -LiteralPath $allowPath)) {
    Write-Host "Cloudflare Pages _redirects or site/public-files.json is missing." -ForegroundColor Red
    exit 1
}

$allow = @(Get-Content -LiteralPath $allowPath -Raw | ConvertFrom-Json)
$allowSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($item in $allow) { [void]$allowSet.Add([string]$item) }

$rules = @()
foreach ($line in Get-Content -LiteralPath $redirectsPath) {
    $trimmed = $line.Trim()
    if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
    $parts = $trimmed -split "\s+"
    if ($parts.Count -lt 3) {
        Write-Host "Invalid _redirects line: $trimmed" -ForegroundColor Red
        exit 1
    }
    $rules += [PSCustomObject]@{
        Source = $parts[0]
        Destination = $parts[1]
        Status = $parts[2]
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Shadow313 NEXUS — Cloudflare Pages Route Auditor" -ForegroundColor Cyan
Write-Host "  Static routes: $($rules.Count)" -ForegroundColor Cyan
Write-Host "  Mode: READ-ONLY" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$missing = @()
$present = @()
foreach ($rule in $rules) {
    if ($rule.Destination -match "://" -or $rule.Destination.Contains("*") -or $rule.Destination.Contains(":")) {
        continue
    }
    $dest = if ($rule.Destination -eq "/") { "index.html" } else { $rule.Destination.TrimStart("/") }
    $fullPath = Join-Path $RepoRoot $dest
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        $missing += [PSCustomObject]@{ Route=$rule.Source; File=$dest; Reason="Missing destination" }
    } elseif ($rule.Status -eq "200" -and -not $allowSet.Contains($dest)) {
        $missing += [PSCustomObject]@{ Route=$rule.Source; File=$dest; Reason="Not in public allowlist" }
    } else {
        $present += [PSCustomObject]@{ Route=$rule.Source; File=$dest }
    }
}

Write-Host ""
Write-Host "Present: $($present.Count) routes" -ForegroundColor Green
Write-Host "Findings: $($missing.Count)" -ForegroundColor $(if($missing.Count -eq 0){"Green"}else{"Red"})
foreach ($item in $missing) {
    Write-Host "  $($item.Reason): $($item.Route) -> $($item.File)" -ForegroundColor Red
}
if ($Fix -and $missing.Count -gt 0) {
    Write-Host ""
    Write-Host "No placeholder pages were created. Correct the source route or restore the intended page, then rerun this audit." -ForegroundColor Yellow
}
Write-Host ""
Write-Host "Audit complete. No files, DNS records, services, or deployments were changed." -ForegroundColor Cyan
if ($missing.Count -gt 0) { exit 1 }
