# Security Policy

SecretGuard is designed as mission-critical developer security infrastructure. We take the security, integrity, and privacy of SecretGuard, its dependencies, and the credentials it protects with the highest priority.

---

## Supported Versions

We actively maintain and provide security patches for the following versions:

| Version | Supported          | Security Status |
| ------- | ------------------ | --------------- |
| 1.0.3   | :white_check_mark: | Active (Latest Published Stable Release — 2026-12-23; immutable artifacts) |
| 1.0.2   | :white_check_mark: | Previous Stable Release — 2026-12-20 (immutable artifacts) |
| `main`  | :white_check_mark: | Development baseline |
| 0.3.x   | :white_check_mark: | Critical Security Fixes Only |
| < 0.3.0 | :x:                | Unsupported (Please upgrade) |

---

## Core Security Tenets

1. **Local-First Core & Zero Telemetry:** Core scanning, shell line interception, local vault encryption, Ghost Token generation, and audit logging operate locally without telemetry. Outbound HTTPS calls occur only when explicitly invoked (for example: `immune`/`panic` upstream checks, broker-mediated delegated calls, or installer/release provenance verification). See [docs/SECURITY_CLAIMS.md](docs/SECURITY_CLAIMS.md) for scoped claims and verification status.
2. **In-Memory Execution:** Regex evaluation, entropy computation, and redaction occur in process memory without writing plaintext secrets to intermediate logs.
3. **Ghost Token Air-Gap:** AI coding agents are fed format-preserving decoy tokens; raw credentials are kept out of LLM prompt contexts and mediated through the local Security Broker.
4. **Authenticated Encryption:** Keystores are encrypted using AES-256-GCM authenticated encryption paired with Argon2id / HKDF-SHA256 key derivation.

---

## Threat Model & Trust Boundaries

### What SecretGuard Defends Against
- **Accidental Terminal & Shell History Leaks:** Intercepts credentials in shell buffers (`zsh`, `bash`, `powershell`) and `vault run` output streams before they hit history files or terminal logs.
- **Git & Codebase Leaks:** Pre-commit and repository scanning (`scan`, `audit git`) catch secrets before commits reach remotes.
- **AI Agent & MCP Context Exposure:** Isolates raw secrets behind Ghost Tokens, policy-enforced broker operations, repository allowlists, and kernel-verified IPC peer identity (`SO_PEERCRED` on Linux, `LOCAL_PEEREPID` on macOS UDS, `GetExtendedTcpTable` on Windows).
- **SSRF & URL Userinfo Spoofing:** Parses URLs once, rejects `@` userinfo, blocks private/loopback/metadata IPs, and pins resolved DNS destinations.
- **Filesystem Symlink / TOCTOU Races:** Uses descriptor-relative `openat(..., O_NOFOLLOW)` traversal on Unix and ancestor directory handle anchoring (`FILE_SHARE_DELETE` omitted) on Windows.

### What SecretGuard Does NOT Defend Against
- **Root / Administrator Compromise:** A privileged `root` or `Administrator` attacker can read process memory, replace binaries, or bypass OS file permissions.
- **Same-UID Kernel Debugging / Process Injection:** Processes running under the same OS user without separate OS-user isolation can attach debuggers (`ptrace`, `ReadProcessMemory`) unless restricted by OS-level policies.
- **Zero-Day / Unknown Custom Formats:** SecretGuard is a **defense-in-depth** tool; regex + entropy heuristics cannot guarantee 100% detection of arbitrary or custom-encoded secrets.

---

## Known Limitations

- **Installer Dual-Layer Verification (`install.sh` & `install.ps1`):** Both installers **fail closed** unless **both** cryptographic verification layers succeed before extraction: (1) offline Minisign verification over `SHA256SUMS` (`minisign` CLI + hardcoded pinned production public key + exact `SHA256SUMS` digest binding; `SECRETGUARD_MINISIGN_PUBKEY` env-var overrides are rejected fail-closed) **and** (2) GitHub OIDC SLSA build provenance (`gh attestation verify`). Missing `gh`, missing `minisign`, or pin drift never triggers a single-layer downgrade, stale tag fallback, or `cargo install` fallback. SHA-256 checksums verify download integrity only, not release authenticity.
- **Production Minisign Trust Status (`CONFIGURED`):** `scripts/release_trust.json`, `install.sh`, and `install.ps1` pin the maintainer's air-gapped Ed25519 Minisign public key `RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z` (`key_id`: `FA561319B9969C7D`). The private signing key remains strictly offline; release promotion (`promote-release`) and installers require both OIDC SLSA provenance and a valid offline Minisign signature.
- **Audit Key & Ledger Same Trust Boundary:** The tamper-evident audit HMAC key and audit ledger reside in the same `SECRETGUARD_DIR` / OS-user state directory. The local audit ledger detects accidental corruption or unauthenticated tampering, but does **not** independently protect audit evidence against a same-UID or privileged local attacker with write access to that directory; external anchoring (e.g., remote append-only log or offline checkpoint export) is required for that threat model.
- **`SECRETGUARD_DIR` Configuration Override:** `SECRETGUARD_DIR` is a same-UID configuration override used to relocate SecretGuard's vault, audit, and approval-nonce state directory; processes running under the same OS user already share OS-level access to that state.
- **Continuous Agent Containment (Cooperative MCP Boundary):** SecretGuard's MCP gateway, IPC broker, and `firewall` provide **protocol-level mediation**, not an OS-level kernel sandbox. Native agent tools or direct child syscalls outside SecretGuard's MCP/wrapper path can bypass mediation unless separately restricted by the host OS or provider sandbox (see [THREAT_MODEL.md](THREAT_MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md)).
- **Complementary OS Sandbox Boundary (OpenShell):** Experimental WSL2 interoperability with NVIDIA OpenShell `0.1.9` (Snap rev `2609`, Landlock ABI v7) was verified on a disposable build from post-release `main` (`1162eadd`). Immutable `v1.0.2` binaries predate the `O_PATH` directory-anchoring fix and fail closed on `open("/")` under restrictive Landlock policies. OpenShell `v0.1.13`, native Linux production deployments, and Cline integration remain unverified.
- **macOS Peer-PID Limitation (TCP vs UDS):** On macOS, Unix-domain socket (UDS) IPC verifies kernel peer PIDs via `LOCAL_PEEREPID`, whereas loopback TCP peer-PID verification remains unsupported (`None`) and post-auth IPC calls requiring verified peer identity over TCP fail closed.
- **Constant-Time Comparison Scope:** `constant_time_eq` avoids data-dependent early exit for equal-length byte slices, but does not provide length-independent timing for variable-length inputs; IPC bearer tokens, dashboard bootstrap tokens, and CSRF tokens are hashed to fixed 32-byte SHA-256 digests before comparison.
- **Workspace Safe-Open Residual Risks:** Same-filesystem/volume hardlinks and pre-existing Unix mount points inside a workspace are not blocked by `O_NOFOLLOW` or `FILE_ATTRIBUTE_REPARSE_POINT`. Windows `list_child_names_bounded` uses `fs::read_dir` while ancestor handles are locked without `FILE_SHARE_DELETE`.
- **Upstream Revocation (`immune` / `panic`):** Local vault/lifecycle quarantine is immediate and offline, whereas upstream provider revocation/status checks require outbound HTTPS connectivity and provider API support.
- **Independent External Security Audit (Phase 15 Deferred — Residual Risk Accepted):** SecretGuard has undergone internal code/security reviews, static analysis, and automated CI testing, but has **not** yet completed an independent external third-party security audit. Phase 15 is formally **Deferred** (Option B; not `Completed`) against `main` baseline `fc9d4087c41f2f08e448ec060160669f538159dd` (audit package target `41961d56bc78aca431bd54359b3619d2bb5fe086`):
  - **Unaudited Surfaces & Residual Risks:** Tier-1 `unsafe` OS/FFI paths (`src/vault.rs`, `src/workspace_fs.rs`, `src/ipc.rs`, `src/identity.rs`, `src/audit.rs`, `src/broker.rs`, `src/tool_auth.rs`), cryptographic integration/key management (`SGVAULT4`, Argon2id v4, AES-256-GCM, `audit.rs` HMAC chaining, `mesh.rs`), IPC/session concurrency, and installer/release trust-root parity.
  - **Compensating Controls:** Cross-platform CI (`windows-latest`, `ubuntu-latest`, `macos-26-intel`), `cargo-audit` / `cargo-deny`, dual-layer Minisign + GitHub OIDC SLSA release provenance, Phase 14 threat-model documentation ([THREAT_MODEL.md](THREAT_MODEL.md), [ARCHITECTURE.md](ARCHITECTURE.md)), and internal security/adversarial test suites.
  - **Maintainer Risk Acceptance & Review Deadline:** Lead Maintainer (`@hemanathk636`) explicitly accepts these documented residual risks as of `2026-12-22`, with a mandatory deferral review/expiry deadline of **`2027-03-31`** (or 90 days, whichever is earlier).
  - **Mandatory External-Audit Triggers:** An independent external audit is required before (1) enterprise, commercial-hosted, or regulated-environment adoption; (2) promoting OpenShell or native Linux container sandboxing from experimental to production-qualified support; (3) introducing breaking cryptographic/vault formats or network-exposed IPC transports; or (4) releasing after a Critical/High TCB vulnerability without independent reassessment of the affected security boundary.

---

## Release Verification Guide

> **Release Environment & Dual-Layer Trust Model:** Official releases use a two-stage fail-closed pipeline in `.github/workflows/release.yml` gated by a protected GitHub `release` deployment environment (requiring 2 reviewers with `prevent_self_review` enabled and administrator bypass disabled, `refs/heads/main`, and `v*` tag policy matching `main` ancestry and `Cargo.toml` version). Tag pushes (`prepare-draft-release`) stage an 11-file **draft** release with CycloneDX 1.5 SBOM, `release-manifest.json`, `SHA256SUMS`, and OIDC SLSA provenance. Promotion (`promote-release`) requires `scripts/release_trust.json` to be `CONFIGURED`, a valid offline `SHA256SUMS.minisig` signature, all 7 OIDC attestations, and the exact 12-file asset set.

> **Current Trust State:** `scripts/release_trust.json` is **`CONFIGURED`** with Ed25519 public key `RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z` (`key_id`: `FA561319B9969C7D`), matching `install.sh` and `install.ps1`.

Verify **all three layers** — (1) Minisign signature over `SHA256SUMS`, (2) SHA-256 digest integrity, and (3) GitHub OIDC SLSA provenance — before running any downloaded release binary:

### Linux / macOS
```bash
# 1. Offline Minisign signature over SHA256SUMS (requires pinned public key)
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"

# 2. Integrity check against authenticated SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing   # or: shasum -a 256 -c SHA256SUMS --ignore-missing

# 3. Online GitHub OIDC / SLSA provenance check
gh attestation verify secretguard-<TARGET>.tar.gz \
  --repo hemanathk636/secretguard \
  --signer-workflow hemanathk636/secretguard/.github/workflows/release.yml \
  --source-ref refs/tags/<TAG> \
  --deny-self-hosted-runners
```

### Windows (PowerShell)
```powershell
# 1. Offline Minisign signature over SHA256SUMS (requires pinned public key)
minisign -Vm .\SHA256SUMS -x .\SHA256SUMS.minisig -P "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"

# 2. Integrity check against authenticated SHA256SUMS
Get-FileHash .\secretguard-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Select-String -Path .\SHA256SUMS -Pattern "secretguard-x86_64-pc-windows-msvc\.zip"

# 3. Online GitHub OIDC / SLSA provenance check
gh attestation verify .\secretguard-x86_64-pc-windows-msvc.zip `
  --repo hemanathk636/secretguard `
  --signer-workflow hemanathk636/secretguard/.github/workflows/release.yml `
  --source-ref refs/tags/<TAG> `
  --deny-self-hosted-runners
```

---

## Reporting a Vulnerability

If you discover a security vulnerability, bypass, or potential credential leak mechanism within SecretGuard:

**Please DO NOT open a public issue.** Public disclosure exposes active users before a patch can be verified and deployed.

### Method 1: GitHub Private Vulnerability Reporting (Recommended)
1. Navigate to the [SecretGuard Security Advisories tab](https://github.com/hemanathk636/secretguard/security/advisories).
2. Click **"Report a vulnerability"**.
3. Provide details of the finding, reproduction steps, affected operating systems/shells, and any proposed fixes.

### Method 2: Direct Contact
Send an encrypted report to the project maintainers with the subject `[SECURITY] SecretGuard Vulnerability Report`:
- Email: **hemanathk636@gmail.com**

Please include:
- A detailed description of the vulnerability.
- A proof-of-concept command, shell snippet, or git repository demonstrating the issue.
- Impact assessment (e.g., shell interceptor bypass, vault memory disclosure, false-negative in regex pattern).

---

## Response Expectations & Disclosure Policy

SecretGuard is an open-source, maintainer-run project. Coordinated disclosure follows [docs/DISCLOSURE_POLICY.md](docs/DISCLOSURE_POLICY.md):

- **No guaranteed SLA or bounty:** This policy does not promise a fixed response-time SLA (such as 24h/48h/7d) or monetary bug bounty unless separately announced in writing.
- **Best-effort triage:** Reports submitted via GitHub Private Vulnerability Reporting or the contact email above are reviewed on a best-effort basis to reproduce, validate, and coordinate a fix before public disclosure.
- **Attribution:** Valid, reproducible findings may be acknowledged in release notes or [`docs/ATTACK_SCOREBOARD.md`](docs/ATTACK_SCOREBOARD.md) when appropriate (with reporter credit only if desired).
