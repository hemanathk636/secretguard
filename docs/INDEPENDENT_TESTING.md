# Independent Testing Guide & Sanitized Reporting Template

**Current Baseline:** `main` @ `0b7f7a759be324eaa538e57206e06bf5bbac1bda` (includes PRs #71–#77; **immutable `v1.0.3` predates these changes**)

**External Audit Status:** Phase 15 — **Deferred — Residual Risk Accepted** (no independent third-party audit or certification completed).

**Delegated-Use Evidence Note:** Automated test `tests/delegated_use_evidence_test.rs` verifies authorized broker-mediated credential use without disclosing the key (`EV-01`–`EV-05`), while explicitly preserving `EV-06` (`secret_exposed: true` for native filesystem access outside cooperative mediation). SecretGuard does **not** claim arbitrary same-UID AI-agent isolation. See [`docs/SECURITY_CLAIMS.md`](SECURITY_CLAIMS.md) and [`docs/NETWORK_TRANSPARENCY.md`](NETWORK_TRANSPARENCY.md).

> **Independence Rule:** Testers must run in their own isolated environments with **synthetic credentials only**, without relying on maintainer WSL2 results. Report real failures, false positives, and unexpected behavior directly.

---

## Status Overview

| Track | Environment | Status |
| :--- | :--- | :---: |
| **External Tester 1** | Native macOS (Apple Silicon / Intel) + separate Homebrew `v1.0.3` | **PENDING (0/3)** |
| **External Tester 2** | Independent Linux (`x86_64`) | **PENDING (0/3)** |
| **External Tester 3** | Independent Windows 11 (`x86_64`) | **PENDING (0/3)** |

*Published Homebrew `v1.0.3` is a different code baseline from a source build of `main` (`0b7f7a7`). Always test them in separate shells and record `command -v secretguard` / `(Get-Command secretguard).Source` independently.*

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

## 5-Developer Unfamiliar Onboarding Evaluation (PENDING)

Have 5 developers unfamiliar with SecretGuard follow only `README.md` and `docs/FIRST_RUN_GUIDE.md` without maintainer assistance. Record:
- Did they pick the right installer (verified `v1.0.3` vs. older `crates.io v1.0.0`)?
- Time to complete `Install → doctor → first synthetic scan`.
- Where they hesitated or misunderstood security boundaries (e.g., cooperative MCP vs. OS sandbox, interactive-only hooks, `vault run` env injection).
- Current status: **0 / 5 completed — PENDING**.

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
