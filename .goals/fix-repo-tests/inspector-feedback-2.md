# Inspector Feedback — Iteration 2

## Verdict: FAIL

## Acceptance Criteria Check

- [x] Criterion 1 — verified: `python -m pytest tests/ -q --tb=short` completed with **5120 passed, 70 skipped, 0 failed**. The CI-equivalent unit run completed with **5063 passed, 68 skipped**, all three invoked Node suites completed with **26 passed, 0 failed**, and the public-site navigation/check suites passed (21/21 plus a clean `render-site-nav` check). A temporary PostgreSQL 16 instance passed the Alembic migration and `tests/integration/test_shiatoali_postgres.py`.
- [ ] Criterion 2 — FAILED: the mandated repository-wide `python -m ruff check .` gate still exits nonzero with **6436 errors**. The exact changed Python files pass Ruff and Black, compileall passes, and both PowerShell files parse, but the builder diff fails `git diff --check` on trailing whitespace in `shadow313-fix-all-now.ps1`. CI-style mypy also fails with 49 errors, including 14 in the changed `simulation_harness.py`.
- [x] Criterion 3 — verified: the builder commit is limited to the Python stabilization files and the two explicitly selected PowerShell scripts. The unrelated `shadow313/modules/vuln/__init__.py.bak`, untracked `goal.md`, and pre-existing status work were not included in the builder commit.

## Selected PowerShell Feedback Checks

- [ ] Visible failures/output writes — FAILED: both scripts retain non-stopping/error-tolerant behavior. `LaptopScan_Full.ps1` explicitly uses `Continue`, and many discovery calls are outside `Safe-Run`; `shadow313-fix-all-now.ps1` can print `OK` after `Add-Content`, `Set-Content`, or replacement commands whose non-terminating errors were not trapped. The `-SkipTests` parameter is also unused, despite the script claiming a complete fix/test workflow.
- [ ] Remote credential redaction — FAILED: a direct probe with `origin https://alice:supersecret@example.invalid/org/repo.git (fetch)` returned the same string, including `alice:supersecret`. `Redact-GitRemote` only accepts exactly two whitespace tokens, while the real `git remote -v` output includes the trailing `(fetch)`/`(push)` marker, so its fallback leaks userinfo.
- [ ] Secret scan completeness — FAILED: `Get-FileContentSafe` truncates every file to 50,000 bytes, so a token after byte 50,000 is never scanned. A direct probe confirmed a 60 KB file is read as exactly 50,000 bytes. The secret scan cannot claim complete source coverage.
- [x] Finding HTML encoding — verified: every dynamic finding field (`Sev`, `Cat`, `Title`, `Detail`, `Path`, `Fix`) is passed through HTML encoding before insertion into the finding cards. Section body content is also encoded. (The page header still interpolates environment values and section names directly, although those values are not sourced from finding records.)
- [x] Output-dir write handling — verified: report directory creation and file output are under `-ErrorAction Stop`, failures emit an error and exit 1, and the script verifies the final path is a leaf file before declaring completion.
- [ ] Verified destructive deletion — FAILED: post-delete existence verification exists, but the pre-delete safety decision is not verified. Recursive enumeration silently suppresses inaccessible-item errors (`-ErrorAction SilentlyContinue`), can undercount a directory to zero bytes, and the script then recursively deletes anything reported as less than 1 MB while claiming it was “empty.” This is not a verified-empty destructive operation.
- [ ] Robust verified YAML replacement — FAILED: the Trivy edit writes the workflow before verifying the resulting text, so a verification failure leaves a partial edit. Absence of the Trivy action merely warns, the implementation does not parse/validate the resulting YAML, and the gitleaks rewrite has no post-write verification at all.
- [ ] Explicit/stopping Git operations — FAILED: only the commit/push helper checks `$LASTEXITCODE`. `git branch --show-current`, `git remote get-url origin`, and `git status` still run directly without checked exit handling, allowing a scan/failure condition to be misreported or execution to continue on a nonzero result.
- [x] No persisted token origin — verified: the script rejects credential-bearing `origin` URLs before Git operations, uses `gh auth`/the configured helper instead of synthesizing a URL containing a token, and never writes a token into the remote.

## Quality Gate

- Command: `python -m pytest tests/ -q --tb=short`
- Result: PASS
- Details: 5120 passed, 70 skipped, 0 failed.

- Command: `python -m ruff check .`
- Result: FAIL
- Details: 6436 errors (including pre-existing `ghost-watch-terminal` and other repository-wide findings).

- Command: `python -m compileall -q shadow313 shadow313_sdk shadow313_platform nexus_toolkit`
- Result: PASS
- Details: Completed without diagnostics.

- Command: PowerShell parser checks
- Result: PASS
- Details: Both changed `.ps1` files parsed without syntax errors; PSScriptAnalyzer was unavailable in the environment.

- Command: changed-file Ruff / Black / mypy / diff checks
- Result: FAIL
- Details: Ruff and Black pass for the changed Python files; mypy reports 49 errors and `git diff --check` reports trailing whitespace in `shadow313-fix-all-now.ps1`.

- Command: CI Node suites and PostgreSQL suite
- Result: PASS
- Details: 26 Node tests passed. Alembic migration and PostgreSQL integration completed successfully against PostgreSQL 16.

## Issues Found

1. The goal's mandatory repository-wide Ruff gate is still red.
2. CI-style mypy checking of changed modules still reports errors, including errors in the changed simulation harness.
3. The committed PowerShell repair scripts contain trailing whitespace and violate several explicitly selected security/robustness requirements.
4. Most critically, normal `git remote -v` output leaks embedded credentials, and the source scanner silently skips secret candidates after 50 KB.
5. The deletion and YAML mutation flows report or persist incomplete/unsafe operations because enumeration and verification are not failure-complete.

## What Must Be Fixed (FAIL only)

- Make the documented repository-wide Ruff gate pass (or narrowly and explicitly resolve the documented gate contract; it cannot be left failing).
- Resolve changed-file mypy errors relevant to CI and remove PowerShell trailing whitespace.
- Redact credentials from real `git remote -v` lines by parsing the tab/space-separated URL plus optional fetch/push marker; add a regression test/probe.
- Scan complete files (or stream/chunk them with overlap) so patterns beyond the first 50 KB are never omitted.
- Treat scan and mutation failures consistently as stopping errors, and verify/propagate `Add-Content`, `Set-Content`, and copy/replace failures.
- Only delete a directory after a complete, error-free enumeration proves it is empty; never delete based on a sub-1-MB size heuristic, and stop if enumeration is incomplete.
- Build and verify YAML replacements in memory, validate parseability and exact intended scope, then write atomically; verify every mutating rewrite.
- Route every Git invocation through checked wrappers (or explicitly test each `$LASTEXITCODE`) and add focused PowerShell tests for these cases.
