# Independent Testing Guide & Sanitized Reporting Template

**Current Baseline:** `main` @ `bc742abb68967a6c36aa839cfb99177db8781ecf`

**External Audit Status:** Phase 15 — **Deferred — Residual Risk Accepted** (no independent third-party audit or certification completed).

> **Independence Rule:** Testers must run in their own isolated environments with **synthetic credentials only**, without relying on maintainer WSL2 results. Report real failures, false positives, and unexpected behavior directly.

---

## Status Overview

| Track | Environment | Status |
| :--- | :--- | :---: |
| **External Tester 1** | Native macOS (Apple Silicon / Intel) + separate Homebrew `v1.0.3` | **PENDING** |
| **External Tester 2** | Independent Linux (`x86_64`) or Windows 11 (`x86_64`) | **PENDING** |
| **External Tester 3** | Additional independent environment | **PENDING** |

*Published Homebrew `v1.0.3` is a different code baseline from a source build of `bc742ab`. Always test them in separate shells and record `command -v secretguard` / `(Get-Command secretguard).Source` independently.*

---

## Required Isolation Setup

- **Linux / macOS:**
  ```bash
  export SG_TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sg-indep-XXXXXX")"
  export SECRETGUARD_DIR="$SG_TEST_DIR/sg-home"
  unset SECRETGUARD_VAULT_PATH SECRETGUARD_MASTER_KEY_PATH
  ```
- **Windows PowerShell:**
  ```powershell
  $env:SG_TEST_DIR = Join-Path $env:TEMP ("sg-indep-" + [guid]::NewGuid().ToString("N").Substring(0,8))
  New-Item -ItemType Directory -Path $env:SG_TEST_DIR | Out-Null
  $env:SECRETGUARD_DIR = Join-Path $env:SG_TEST_DIR "sg-home"
  Remove-Item Env:SECRETGUARD_VAULT_PATH -ErrorAction SilentlyContinue
  Remove-Item Env:SECRETGUARD_MASTER_KEY_PATH -ErrorAction SilentlyContinue
  ```

---

## Scenarios to Verify

1. **Install & Diagnostics:** Verify `command -v secretguard`, `secretguard --version`, `secretguard doctor`. Record missing prerequisites and friction.
2. **Synthetic Detection & Redaction:** Scan a disposable folder containing synthetic credentials only; confirm `[REDACTED]` masking.
3. **Artifact Scan (`.zip`):** Clean ZIP (`exit 0`), leaky ZIP (`exit 1`), malformed ZIP (`exit 2`, filename included).
4. **Docker/OCI Image Scan:** Verify synthetic deleted-layer detection and exact rule identifiers.
5. **Package Scan (track independently):**
   - `4a.` npm `.tgz` (`--format sarif --sarif-no-snippet`)
   - `4b.` Python wheel `.whl` (`--format json`)
   - `4c.` Java JAR `.jar` (`--format sarif`)
6. **Filesystem & Symlink Checks:** Output to bare filename, relative path, absolute path, and symlink target rejection (record `N/A` if OS privilege unavailable). On **native macOS**, explicitly test both `/tmp/...` and `/private/tmp/...`.
7. **Vault Default-Deny:** Confirm `vault run` denies unapproved `Tier1Restricted` callers by default and never leaks raw values.
8. **Separate Homebrew `v1.0.3` Check (macOS only):** Confirm Homebrew binary path, version, and `doctor` in a clean shell.

---

## Sanitized Reporting Template (No Real Secrets or PII)

```markdown
- Tester Label: Tester <1|2|3>
- OS / Architecture: <e.g., macOS 15.x arm64>
- Install Method & Binary Path: <source build / release archive / Homebrew>
- Exact Commit or Release Tested: <SHA or v1.0.3>
- Rust Toolchain (if source build): <rustc --version>
- Scenario Results: 1=<PASS|FAIL|N/A> 2=... 3=... 4a=... 4b=... 4c=... 5=... 6=... 7=... 8=...
- Exact Command, Exit Code & Sanitized Error (for any FAIL):
- False Positives / Missed Detections / UX Friction:
- Performance Observations:
```
