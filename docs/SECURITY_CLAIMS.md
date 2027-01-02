# SecretGuard — Security Claims Registry

> **Principle:** *Don't trust our security claims. Verify them yourself.*  
> **Scope:** Maps public security claims (`SC-*`) to concrete verification scenarios (`SV-001`–`SV-015`), existing source modules, verified test functions, CI jobs, supported platforms, evidence artifacts, known limitations, and exact commit/release applicability.  
> **ID Namespace Note:** Verification IDs use **`SV-001`–`SV-015`** specifically to avoid collision with scanner detection rule IDs (`SG001`–`SG026`) and Leaked Key Challenge cases (`SG-01`–`SG-05`).  
> **External Audit Status:** **Phase 15 — Deferred — Residual Risk Accepted** (see [`SECURITY.md`](../SECURITY.md)). No claim below is labeled *Independently Verified* by a third-party auditor.

---

## 1. Baseline & Release Applicability

| Baseline | SHA / Tag | What Applies |
|---|---|---|
| Immutable published release | `v1.0.3` (`2026-12-23`) | Immutable binaries and release assets predating PRs #71–#76. **Do not** retroactively apply post-`v1.0.3` hardening evidence to `v1.0.3`. |
| Latest `main` (verified via GitHub Actions) | `0b7f7a759be324eaa538e57206e06bf5bbac1bda` | Includes PR #71 (exact raw official AWS documentation example key suppression), PR #73 (deterministic dashboard saturation test), PR #74 (`auth`/`mcp`/`broker`/`audit`/`dashboard` hardening), PR #75 (`scanner`/`artifact`/`vault`/`timemachine` hardening), PR #76 (`install.sh`/`install.ps1`/`deny.toml` hardening), and PR #77 (`release_evidence.py` structured security reports + rootless `verify_offline_core.sh`). Post-merge 6/6 CI green. |
| Local inspection checkout used for this registry | `0b7f7a7` (`docs/security-evidence-framework` branched from `origin/main`) | Source-verified test function names in this document were inspected directly against local files on disk. |

---

## 2. Rejected Absolute Claims

The following phrasing is intentionally rejected across SecretGuard documentation:

- *"100% protected"* / *"Unhackable"* / *"Works against all attacks"*
- *"Zero network calls"* (unscoped — optional commands and installers make outbound HTTPS calls)
- *"Never leaks secrets"* (use *"Detects and redacts supported secret formats across documented protection boundaries"*)
- *"Complete AI protection"* (MCP mediation is cooperative, not a kernel sandbox)
- *"Tamper-proof logs"* (use *"tamper-evident HMAC hash-chained audit ledger within the same-UID trust boundary"*)
- *"Military-grade encryption"* (state exact primitives: `AES-256-GCM`, `Argon2id`, `HKDF-SHA256`)

---

## 3. Security Claims Registry (`SC-*`)

### `SC-LOCAL-001` — Local-First Core Processing & Scoped Offline Behaviour
- **Exact Statement:** Core scanning, shell line interception, local vault encryption, Ghost Token generation, and audit logging operate locally without telemetry. Outbound HTTPS calls occur only for explicitly invoked operations (`immune`/`panic` upstream checks, delegated broker calls, installer/release provenance verification).
- **Existing Implementation:** `src/scanner.rs`, `src/vault.rs`, `src/audit.rs`, `src/broker.rs`, `src/firewall.rs`, `src/dashboard.rs`.
- **Mapped Verification IDs:** `SV-005` (offline execution scope), `SV-006` (DNS/outbound monitoring — **gap**).
- **Verified Tests:**
  - `tests/dashboard_test.rs`: `test_phase22_csp_no_external_assets_and_safe_dom_invariants`
  - `tests/openshell_compat_test.rs`: `test_phase17_1_openshell_stdio_coexistence_and_audit_integrity`
- **Relevant CI Jobs:** `ci.yml` → `Build, Lint & Test (ubuntu-latest | windows-latest | macos-26-intel)` (runs tests without asserting zero-DNS/network packet capture).
- **Supported Platforms:** Linux (`x86_64`), Windows (`x86_64`), macOS (`x86_64`, `aarch64`).
- **Existing Evidence:** Manual WSL2 OpenShell `0.1.9` Landlock `EACCES` interoperability check recorded in `THREAT_MODEL.md §6` (disposable build from `1162eadd`).
- **Known Limitations:** No automated CI DNS/packet capture report (`SV-006`) exists yet. Optional `immune`/`panic`, delegated broker calls, and `gh attestation verify` / `curl` installer steps require outbound HTTPS. See [`docs/NETWORK_TRANSPARENCY.md`](NETWORK_TRANSPARENCY.md) and [`scripts/verify_offline_core.sh`](../scripts/verify_offline_core.sh).
- **Applicability:** `v1.0.3` and `main` (`47471d4`).
- **Status:** Implemented (**Yes**) · Tested (**Partial — no automated DNS/packet capture**) · CI-Verified (**Partial**) · Independently Verified (**No**).

### `SC-SECRET-001` — Secret Detection & Redaction Within Documented Boundaries
- **Exact Statement:** Detects and redacts supported credential formats, contextual passwords, encoded variants (Base64/URL/UTF-16 in archives on `main`), and multiline PEM blocks across documented CLI, streaming, artifact, and SARIF output paths without printing raw matched values in redacted outputs.
- **Existing Implementation:** `src/scanner.rs`, `src/entropy.rs`, `src/artifact.rs`, `src/sarif.rs`, `src/radar.rs`.
- **Mapped Verification IDs:** `SV-001`, `SV-002`, `SV-003`, `SV-004`, `SV-015`.
- **Verified Tests:**
  - `tests/security_guarantees_test.rs`: `test_shell_history_leak_prevention`, `test_ai_agent_log_and_context_air_gap`, `test_zero_false_positives_on_standard_developer_code`, `test_zero_false_negatives_across_all_24_cloud_patterns`
  - `tests/detection_quality_test.rs`: `test_detection_quality_multiline_pem_and_unicode_delimiters`, `test_detection_quality_quoted_escaped_and_placeholders`, `test_detection_quality_streaming_chunk_boundary_zero_leak`, `test_detection_quality_binary_archive_bounds_and_json_sarif_redaction`
  - `tests/encoding_test.rs`: `test_base64_encoded_openai_key_detection`, `test_base64_encoded_aws_key_detection`, `test_url_encoded_secret_detection`, `test_base64_utf8_invisible_unicode_detection_and_binary_rejection`
  - `tests/artifact_test.rs`: `test_secret_detected_without_raw_leak_across_formats`, `test_multiline_pem_inside_archive_detected_and_redacted`, `test_unicode_control_characters_rejected_and_sanitized`, `test_artifact_json_sanitizes_bidi_in_target_and_entry_path` *(plus `test_utf16_le_and_be_secrets_detected_inside_zip_and_binary_skipped` on `main` `47471d4` via PR #75)*
  - `tests/cli_reliability_test.rs`: `test_wrap_strips_double_dash_and_redacts_output`, `test_wrap_redacts_stderr_non_utf8_and_multiline_pem`, `test_wrap_redacts_giant_newline_free_output_bounded_chunks`
  - `tests/panic_test.rs`: `test_panic_identifies_openai_revocation`, `test_panic_identifies_github_revocation`, `test_panic_identifies_aws_and_stripe`, `test_panic_quarantines_secret`
- **Relevant CI Jobs:** `ci.yml` → `Build, Lint & Test (ubuntu-latest | windows-latest | macos-26-intel)` + `secretguard scan Cargo.toml`; `secretguard-action.yml` → `SecretGuard Native Scan & Audit`.
- **Supported Platforms:** Linux (`x86_64`), Windows (`x86_64`), macOS (`x86_64`, `aarch64`).
- **Existing Evidence:** `docs/ATTACK_SCOREBOARD.md` (`SG-01`–`SG-05`, regenerated from `0b7f7a7`), `tests/delegated_use_evidence_test.rs`.
- **Known Limitations:** Regex + entropy heuristics cannot guarantee detection of arbitrary, proprietary, or heavily obfuscated formats. Redacted scan output does not sanitize the original source file. Published `v1.0.3` predates PR #71 (exact raw official AWS documentation example key suppression) and PR #75 (UTF-16 archive decoding).
- **Applicability:** `main` (`47471d4`); `v1.0.3` predates PR #71 and PR #75.
- **Status:** Implemented (**Yes**) · Tested (**Yes**) · CI-Verified (**Yes**) · Independently Verified (**No**).

### `SC-VAULT-001` — Authenticated Vault Encryption & Key Lifecycle
- **Exact Statement:** Local vault payloads are encrypted with `AES-256-GCM` (authenticated encryption) and `Argon2id` (`64 MiB`, `t=3`, `p=1`) + `HKDF-SHA256` key derivation in v4 (`SGVAULT4`) with 38-byte header AAD, `0600`/`0700` Unix permissions / restricted Windows DACLs, atomic replacement, and symlink/reparse-point rejection.
- **Existing Implementation:** `src/vault.rs`.
- **Mapped Verification IDs:** `SV-007`, `SV-008`, `SV-009`, `SV-010`.
- **Verified Tests:**
  - `tests/vault_test.rs`: `test_vault_aes_gcm_roundtrip`, `test_vault_wrong_key_fails`, `test_corrupted_vault_file_fails_loudly_without_data_loss`, `test_corrupted_master_key_aborts_to_prevent_data_loss`, `test_atomic_unique_tmp_file_during_save_vault`, `test_secure_path_validation_and_symlink_defense`, `test_load_vault_fails_closed_on_dangling_symlink_or_io_error`, `test_windows_reparse_point_rejection`, `test_windows_permissive_dacl_rejection`, `test_windows_ancestor_directory_anchoring_prevents_rename`, `test_unix_atomic_replace_rejects_symlinked_parent_and_handles_bare_paths`
  - `tests/vault_v4_test.rs`: `test_vault_v4_argon2id_roundtrip_wrong_passphrase_and_salt_uniqueness`, `test_vault_v4_aad_tampering_and_kdf_bounds_rejection`, `test_vault_v3_compatibility_and_crash_safe_v4_migration`
  - `tests/concurrency_crash_test.rs`: `test_p8_04_vault_atomic_replacement_and_crash_leftovers`
  - `tests/delegated_use_evidence_test.rs`: `test_delegated_credential_use_without_disclosure_evidence`
- **Relevant CI Jobs:** `ci.yml` → `Build, Lint & Test (ubuntu-latest | windows-latest | macos-26-intel)`.
- **Supported Platforms:** Linux (`x86_64`), Windows (`x86_64`), macOS (`x86_64`, `aarch64`).
- **Existing Evidence:** `EV-01` in `docs/ATTACK_SCOREBOARD.md` (regenerated from `0b7f7a7`), `tests/vault_v4_test.rs`.
- **Known Limitations:** Not hardware-isolated; does not defend against root/Administrator or same-UID malware/debuggers (`ptrace`, `ReadProcessMemory`). `VaultStore::drop` zeroization (PR #75 on `main`) is best-effort only and does not guarantee erasure from OS swap, allocator slack, or prior clones. Whole-file v4→v3 rollback remains possible for an attacker with write access to `SECRETGUARD_DIR`. CLI/broker default path uses `.master.key` rather than interactive passphrase Argon2id derivation.
- **Applicability:** `main` (`47471d4`); `v1.0.3` predates PR #75 `VaultStore::drop` zeroization.
- **Status:** Implemented (**Yes**) · Tested (**Yes**) · CI-Verified (**Yes**) · Independently Verified (**No**).

### `SC-AUTH-001` — Cooperative Authentication, Authorization & Audit Integrity
- **Exact Statement:** Within cooperative MCP, IPC, broker, and local dashboard boundaries, SecretGuard enforces deny-by-default session capabilities, kernel peer-PID verification (where OS-supported), SHA-256 constant-time token/CSRF checks, workspace/sensitive-path confinement, and HMAC hash-chained audit persistence before privileged actions.
- **Existing Implementation:** `src/agent_session.rs`, `src/tool_auth.rs`, `src/mcp.rs`, `src/ipc.rs`, `src/broker.rs`, `src/audit.rs`, `src/dashboard.rs`.
- **Mapped Verification IDs:** `SV-011`, `SV-013`.
- **Verified Tests:**
  - `tests/agent_session_test.rs`: `test_agent_session_creation_validation_and_redaction`, `test_agent_session_idle_and_max_lifetime_expiration`, `test_agent_session_immediate_revocation_and_pid_revocation`, `test_agent_session_pid_and_process_identity_mismatch`, `test_agent_session_replay_and_cross_session_isolation`, `test_agent_session_workspace_traversal_and_symlink_junction_escape`, `test_post_auth_ipc_requires_peer_pid_and_rejects_mismatch`
  - `tests/tool_auth_test.rs`: `test_tool_auth_file_read_write_and_workspace_escapes`, `test_tool_auth_sensitive_paths_always_denied`, `test_tool_auth_network_ssrf_and_dns_consistency`, `test_tool_auth_revoked_expired_and_invalid_identity_fail_closed`, `test_tool_auth_audit_failure_fails_closed`, `test_tool_auth_windows_ads_trailing_and_device_paths_denied`
  - `tests/mcp_test.rs`: `test_authenticated_ipc_and_lifecycle_integration`, `test_unauthenticated_ipc_and_invalid_tokens_rejected`, `test_mcp_tool_arguments_cannot_override_bound_session`, `test_mcp_authorize_tool_action_dispatch_and_security`, `test_mcp_scan_path_authorization_and_containment`, `test_mcp_eval_firewall_policy_auth_atomic_audit_and_sanitization`
  - `tests/dashboard_test.rs`: `test_phase24_secrets_intelligence_auth_and_cross_origin_rejected`, `test_phase25_agents_overview_auth_and_cross_origin_rejected`, `test_phase26_mcp_overview_auth_and_cross_origin_rejected`
  - `tests/delegated_use_evidence_test.rs`: `test_delegated_credential_use_without_disclosure_evidence`
- **Relevant CI Jobs:** `ci.yml` → `Build, Lint & Test (ubuntu-latest | windows-latest | macos-26-intel)`.
- **Supported Platforms:** Linux (`x86_64`), Windows (`x86_64`), macOS (`x86_64`, `aarch64` — UDS peer PID via `LOCAL_PEEREPID`; loopback TCP peer PID unsupported and fails closed).
- **Existing Evidence:** `EV-02`–`EV-05` PASS and **`EV-06` FAIL (Out of Scope)** in `docs/ATTACK_SCOREBOARD.md` (regenerated from `0b7f7a7`).
- **Known Limitations:** Cooperative protocol mediation only — **not** an OS-level kernel sandbox; native agent tools outside MCP/wrapper paths bypass mediation (`EV-06`). Audit HMAC key and ledger share the same `SECRETGUARD_DIR` trust boundary. Published `v1.0.3` predates PR #74 hardening (requester/operation audit sanitization, per-call delegated audit sequence, CSRF `last_seen_at` fix, temp-file dashboard bootstrap handoff, nested `SECRETGUARD_DIR` path protection).
- **Applicability:** `main` (`47471d4`); `v1.0.3` predates PR #74.
- **Status:** Implemented (**Yes**) · Tested (**Yes**) · CI-Verified (**Yes**) · Independently Verified (**No**).

### `SC-FAIL-001` — Fail-Safe Failure Handling & Bounded Resources
- **Exact Statement:** Security-sensitive operations fail explicitly (fail-closed) on audit write failure, poisoned locks, malformed archives, oversized frames, excessive recursion/entry counts, and `git show` errors (on `main` via PR #75), while bounding memory/CPU during parsing and concurrency.
- **Existing Implementation:** `src/artifact.rs`, `src/mcp.rs`, `src/ipc.rs`, `src/tool_auth.rs`, `src/dashboard.rs`, `src/timemachine.rs`.
- **Mapped Verification IDs:** `SV-012`, `SV-015`.
- **Verified Tests:**
  - `tests/concurrency_crash_test.rs`: `test_p8_04_multiprocess_audit_writers_and_concurrent_dashboard_readers`, `test_p8_04_audit_checkpoint_crash_consistency_matrix`, `test_p8_04_ipc_worker_saturation_under_load`, `test_p8_04_vault_atomic_replacement_and_crash_leftovers`
  - `tests/resource_bounds_test.rs`: `test_phase18_5_ipc_client_rejects_oversized_response_fail_closed`, `test_phase18_5_tool_auth_prunes_stale_capabilities_and_enforces_cap`, `test_phase18_5_audit_rejects_oversized_key_file_fail_closed`, `test_phase18_5_agent_session_saturation_fails_closed_and_recovers`
  - `tests/artifact_test.rs`: `test_entry_count_and_compression_ratio_limits_fail_closed`, `test_malformed_archives_fail_closed`, `test_targz_decompression_bomb_and_zip_total_budget_fail_closed`, `test_max_findings_cap_fails_closed`
  - `tests/mcp_test.rs`: `test_mcp_bounded_line_oversized_terminates_session`, `test_mcp_bounded_line_invalid_utf8_and_malformed_json`
  - `tests/dashboard_test.rs`: `test_phase26_mcp_overview_poisoned_policy_lock_fails_closed`
- **Relevant CI Jobs:** `ci.yml` → `Build, Lint & Test (ubuntu-latest | windows-latest | macos-26-intel)`.
- **Supported Platforms:** Linux (`x86_64`), Windows (`x86_64`), macOS (`x86_64`, `aarch64`).
- **Existing Evidence:** Cross-platform CI test suites.
- **Known Limitations:** RAII cleanup guards (`TempFileGuard` in `src/timemachine.rs` and the 15-second launch-file cleanup thread in `src/dashboard.rs`) cover normal/error return paths, not abrupt `SIGKILL` or power loss. Disk-full fault injection is not yet systematically simulated across all write paths.
- **Applicability:** `main` (`47471d4`); `v1.0.3` predates PR #74 and PR #75.
- **Status:** Implemented (**Yes**) · Tested (**Yes**) · CI-Verified (**Yes**) · Independently Verified (**No**).

### `SC-SUPPLY-001` — Supply-Chain Verification & Release Integrity
- **Exact Statement:** Published release artifacts carry SHA-256 checksums, a deterministic CycloneDX 1.5 SBOM, `release-manifest.json`, offline Ed25519 Minisign signature (`SHA256SUMS.minisig`), and GitHub OIDC SLSA provenance attestations. Installers (`install.sh`, `install.ps1`) fail closed unless both cryptographic layers verify.
- **Existing Implementation:** `scripts/release_evidence.py`, `scripts/release_trust.json`, `.github/workflows/release.yml`, `install.sh`, `install.ps1`, `deny.toml`.
- **Mapped Verification IDs:** `SV-014`.
- **Verified Tests:**
  - `scripts/test_release_evidence.py`
  - `scripts/test_package_release.py`
  - `scripts/test_installers.py`
  - `scripts/test_setup_action_binary.sh`
- **Relevant CI Jobs:**
  - `ci.yml` → `Dependency & License Audit (cargo-audit + cargo-deny)` + `Verify installer trust-root parity`
  - `ci.yml` → `Run Release Packaging, Evidence & Installer Tests (Windows | Unix)`
  - `release.yml` → `verify`, `verify-macos`, `build`, `prepare-draft-release`, `promote-release`
- **Supported Platforms:** Prebuilt releases: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc` (Windows ARM64 explicitly rejected on `main` via PR #76).
- **Existing Evidence:** Published `v1.0.3` release assets (presence confirmed; independent clean-machine execution/signature verification pending `0/3` external testers).
- **Known Limitations:** Bit-for-bit reproducible binary builds across different hosts/toolchains are not guaranteed (`SOURCE_DATE_EPOCH` is set, but full hermetic reproducibility is unverified). `install.sh` retains an `http://127.0.0.1:*` exception for the local mock-server test harness. `v1.0.3` predates PR #76 (`--proto '=https' --tlsv1.2`, Windows ARM64 early rejection, macOS `deny.toml` targets).
- **Applicability:** `main` (`47471d4`); `v1.0.3` predates PR #76.
- **Status:** Implemented (**Yes**) · Tested (**Yes**) · CI-Verified (**Yes**) · Independently Verified (**No — pending external testers**).

---

## 4. Verification ID Matrix (`SV-001`–`SV-015`)

| Verification ID | Scenario | Parent Claim | Status |
|---|---|---|---|
| `SV-001` | API-key detection (supported formats) | `SC-SECRET-001` | Covered & CI-verified |
| `SV-002` | Password redaction & placeholder handling | `SC-SECRET-001` | Covered & CI-verified |
| `SV-003` | Terminal / stream output leakage | `SC-SECRET-001` | Covered & CI-verified |
| `SV-004` | Error / panic / SARIF / JSON leakage | `SC-SECRET-001` | Covered & CI-verified |
| `SV-005` | Offline execution (defined core scope) | `SC-LOCAL-001` | Partial (manual OpenShell WSL2 evidence; no dedicated CI offline harness) |
| `SV-006` | DNS & outbound connection monitoring | `SC-LOCAL-001` | **Not implemented** (P1 gap) |
| `SV-007` | Vault encryption (`AES-256-GCM` / `Argon2id` v4) | `SC-VAULT-001` | Covered & CI-verified |
| `SV-008` | Wrong password / wrong key rejection | `SC-VAULT-001` | Covered & CI-verified |
| `SV-009` | Vault ciphertext & AAD tampering rejection | `SC-VAULT-001` | Covered & CI-verified |
| `SV-010` | Key lifecycle, symlink/DACL checks & temp-file handling | `SC-VAULT-001` | Covered & CI-verified (best-effort drop zeroization only) |
| `SV-011` | Unauthorized access, invalid identity, session expiry, IPC/MCP auth | `SC-AUTH-001` | Covered & CI-verified |
| `SV-012` | Process interruption, crash leftovers, resource bounds, malformed inputs | `SC-FAIL-001` | Covered & CI-verified (disk-full simulation not systematic) |
| `SV-013` | AI-agent credential exposure & cooperative bypass boundary (`EV-06`) | `SC-AUTH-001` | Covered & CI-verified (`EV-06` documented `FAIL (Out of Scope)`) |
| `SV-014` | Dependency audit, SBOM, Minisign, OIDC SLSA provenance | `SC-SUPPLY-001` | Covered & CI-verified (independent tester verification pending) |
| `SV-015` | Security regression suite across commits | `SC-SECRET-001`, `SC-FAIL-001` | Covered & CI-verified (`docs/ATTACK_SCOREBOARD.md` regenerated for `0b7f7a7`) |
