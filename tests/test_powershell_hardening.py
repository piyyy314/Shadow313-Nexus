"""Focused regression probes for the repository maintenance scripts."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SCAN = ROOT / "LaptopScan_Full.ps1"
FIX = ROOT / "shadow313-fix-all-now.ps1"

# The fix-all script is a local maintenance helper that is not tracked in git.
# Tests that inspect it are skipped when it is absent (e.g. in CI).
requires_fix_script = pytest.mark.skipif(
    not FIX.exists(), reason="shadow313-fix-all-now.ps1 is not tracked in this checkout"
)


def _pwsh_probe(script: str) -> subprocess.CompletedProcess[str]:
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("PowerShell is unavailable")
    return subprocess.run(
        [pwsh, "-NoProfile", "-Command", script],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )


def test_remote_redaction_and_large_file_probe() -> None:
    probe = r"""
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path 'LaptopScan_Full.ps1'),[ref]$tokens,[ref]$errors)
foreach($name in @('Redact-GitRemote','Get-FileContentSafe')) {
  $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
  . ([scriptblock]::Create($fn.Extent.Text))
}
$safe=Redact-GitRemote 'origin https://alice:secret@example.invalid/repo.git (fetch)'
if($safe -match 'secret' -or $safe -notmatch '\(fetch\)'){throw $safe}
$p=[IO.Path]::GetTempFileName()
try {
  [IO.File]::WriteAllText($p,('x'*60000)+'AKIA12345678901234')
  if((Get-FileContentSafe $p).Length -le 60000){throw 'truncated'}
} finally {Remove-Item $p -Force}
"""
    result = _pwsh_probe(probe)
    assert result.returncode == 0, result.stderr or result.stdout


@requires_fix_script
def test_mutation_guards_are_atomic_and_failure_checked() -> None:
    fix = FIX.read_text(encoding="utf-8")
    assert "Write-TextAtomic" in fix
    assert "Get-ChildItem -LiteralPath $dupOneDrive -Force -Recurse -ErrorAction Stop" in fix
    assert "$children.Count -eq 0" in fix
    assert "git $($Arguments -join ' ') failed" in fix
    assert "if ($SkipTests)" in fix
    assert "gitleaks/gitleaks-action@v2" in fix


@requires_fix_script
def test_atomic_yaml_helpers_are_executable_and_validate_before_write() -> None:
    probe = r"""
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile(
  (Resolve-Path 'shadow313-fix-all-now.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'PowerShell parse failed' }
foreach($name in @('Assert-YamlText','Write-TextAtomic')) {
  $fn=$ast.Find({
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
      $n.Name -eq $name
  },$true)
  if ($null -eq $fn) { throw "Missing top-level helper: $name" }
  . ([scriptblock]::Create($fn.Extent.Text))
}
if ((Get-Command Assert-YamlText -CommandType Function).CommandType -ne 'Function') {
  throw 'Assert-YamlText is not executable'
}
if ((Get-Command Write-TextAtomic -CommandType Function).CommandType -ne 'Function') {
  throw 'Write-TextAtomic is not executable'
}
$dir=Join-Path ([IO.Path]::GetTempPath()) "shadow313-yaml-$([IO.Path]::GetRandomFileName())"
$path=Join-Path $dir 'config.yml'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
  $valid="name: nexus`nitems:`n  - one`n"
  Assert-YamlText $valid $path
  Write-TextAtomic $path $valid
  if ((Get-Content -LiteralPath $path -Raw) -ne $valid) { throw 'valid atomic write failed' }
  $before=Get-Content -LiteralPath $path -Raw
  $invalid="name: [unterminated`n"
  try {
    Assert-YamlText $invalid $path
    throw 'invalid YAML was accepted'
  } catch {
    if ($_.Exception.Message -eq 'invalid YAML was accepted') { throw }
  }
  if ((Get-Content -LiteralPath $path -Raw) -ne $before) {
    throw 'invalid YAML changed the destination'
  }
} finally {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
"""
    result = _pwsh_probe(probe)
    assert result.returncode == 0, result.stderr or result.stdout
