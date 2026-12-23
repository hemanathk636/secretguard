<div align="center">

# 🛡️ SecretGuard

**Local-First Terminal Secret Interceptor, Encrypted Vault, and AI Agent Guard in Rust**

[![Crates.io](https://img.shields.io/crates/v/secretguard.svg?style=flat-square&color=e37602)](https://crates.io/crates/secretguard)
[![Release](https://img.shields.io/github/v/release/hemanathk636/secretguard?color=blue&style=flat-square)](https://github.com/hemanathk636/secretguard/releases)
[![Website](https://img.shields.io/badge/Website-Interactive%20Sandbox-blue?style=flat-square)](https://hemanathk636.github.io/secretguard/)
[![CI](https://img.shields.io/github/actions/workflow/status/hemanathk636/secretguard/ci.yml?style=flat-square)](https://github.com/hemanathk636/secretguard/actions)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-orange?style=flat-square)](LICENSE-MIT)

*Intercepts command buffers and child output streams in real time, preventing API keys, tokens, and database credentials from leaking into shell history, screen shares, or AI coding agent logs.*

<br/>
<img src=".github/assets/social-preview.png" alt="SecretGuard Banner" width="850"/>
<br/>

<br/>
<img src="assets/demo.svg" alt="SecretGuard Terminal Demo" width="750"/>
<br/>

</div>

---

## Overview

Most secret scanners run at `git commit` or in CI—**after** a credential has already been written to `~/.zsh_history` / `~/.bash_history`, displayed during a screen share, or read by a terminal AI coding agent.

SecretGuard adds a local, defense-in-depth layer across three pillars:

1. **Runtime Shield (`shield`)** — Shell pre-exec hooks (`zsh`, `bash`, `fish`, `nushell`, `powershell`), real-time output masking (`wrap`), clipboard auto-clear, and Ghost Token virtualization (`ghost`) to keep raw secrets out of LLM prompt context.
2. **Encrypted Vault & Broker (`vault`)** — AES-256-GCM + Argon2id local keystore (`~/.secretguard/`), in-memory secret injection (`vault run`), serverless P2P team sharing (`mesh`), and an authenticated local Security Broker with policy enforcement and tamper-evident HMAC audit logs.
3. **Auditing & Containment (`audit`)** — Repository/Git-history scanning (`scan`, `audit git`), Trojan Source / BiDi detection (`radar`), and incident containment (`immune`, `panic`) that quarantines keys locally first and optionally checks/revokes supported upstream provider APIs.

```text
                              ┌───────────────────────────────────────┐
                              │          secretguard CLI              │
                              │   (init / doctor / --version / help)  │
                              └───────────────────┬───────────────────┘
                                                  │
            ┌─────────────────────────────────────┼─────────────────────────────────────┐
            ▼                                     ▼                                     ▼
┌───────────────────────┐             ┌───────────────────────┐             ┌───────────────────────┐
│   PILLAR 1: SHIELD    │             │   PILLAR 2: VAULT     │             │   PILLAR 3: AUDIT     │
│   (Runtime Defense)   │             │  (Storage & Broker)   │             │  (Scan & Containment) │
└───────────┬───────────┘             └───────────┬───────────┘             └───────────┬───────────┘
            │                                     │                                     │
  ├─ hook (zsh/bash/fish/             ├─ init / set / run                       ├─ scan (files & repos)
  │  nushell/powershell)              │  (AES-256-GCM + HKDF +                  │  (patterns.rs + entropy.rs)
  │  └─ pre-exec redaction            │   O_NOFOLLOW / Win32 lock)              │
  │                                   │                                         ├─ audit git (timemachine.rs)
  ├─ wrap (stdout masking)            ├─ mesh (mesh.rs)                         │  └─ git log --all scan
  │  └─ StreamSanitizer               │  └─ Argon2id P2P vault                  │
  │                                   │                                         ├─ radar (radar.rs)
  ├─ ghost (ghost.rs)                 ├─ ipc / mcp / broker                     │  └─ Trojan Source / BiDi
  │  └─ decoy tokens in .env          │  (ipc.rs, mcp.rs, broker.rs,            │
  │                                   │   policy.rs, identity.rs)               ├─ immune / panic
  ├─ tun (swapper.rs)                 │  └─ kernel PID + bounded pool           │  (immune.rs, panic.rs,
  │  └─ local swapper testbed         │     + SSRF/userinfo defense             │   lifecycle.rs)
  │                                   │                                         │  └─ local quarantine +
  ├─ firewall (firewall.rs)           └─ canary (canary.rs)                     │     optional upstream API
  │  └─ agent command gate               └─ honeytoken tripwires                │
  │                                                                             └─ audit-ledger (audit.rs)
  └─ clipboard (clipboard.rs)                                                      └─ HMAC-SHA256 hash chain
     └─ auto-clear timer
```

> **Privacy & Network Boundary:** Core scanning, shell line interception, local vault encryption, Ghost Token generation, and audit logging run **100% offline with zero telemetry**. Outbound HTTPS requests occur **only** when explicitly invoked for upstream provider revocation/status verification (`immune` / `panic`), delegated broker HTTP calls, or installer provenance verification.

---

## Quick Install

### Precompiled Binaries (Recommended)
Download the archive and `.sha256` checksum for your platform from [**GitHub Releases**](https://github.com/hemanathk636/secretguard/releases/latest):
- **macOS (Apple Silicon):** `secretguard-aarch64-apple-darwin.tar.gz`
- **macOS (Intel):** `secretguard-x86_64-apple-darwin.tar.gz`
- **Linux (`x86_64`):** `secretguard-x86_64-unknown-linux-gnu.tar.gz`
- **Windows (`x86_64`):** `secretguard-x86_64-pc-windows-msvc.zip`

### One-Line Installers (macOS / Linux & Windows PowerShell)
Both `install.sh` and `install.ps1` enforce **mandatory dual-layer verification** before extraction — **both** `gh` (GitHub CLI) **and** `minisign` are required, and the installers verify `SHA256SUMS.minisig` against the **hardcoded pinned production public key** inside the script. Missing tools, API failures, verification errors, or setting a `SECRETGUARD_MINISIGN_PUBKEY` environment-variable override **fail closed** with no single-layer downgrade, no stale version fallback, and no automatic `cargo install` fallback.

> **Pinned Production Trust Root (`scripts/release_trust.json`):** `CONFIGURED` with Ed25519 Minisign public key `RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z` (`key_id`: `FA561319B9969C7D`).

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.ps1 | iex
```

### Cargo (Rust)
Source-build alternative: `cargo install secretguard --locked` builds SecretGuard from its crates.io source distribution. This is separate from authenticated release-binary installation and is not covered by SecretGuard's offline Minisign signature or GitHub OIDC SLSA provenance verification.
```bash
cargo install secretguard --locked
```

### Verify Release Integrity & Authenticity
Verify **all three layers**: (1) the offline Minisign signature over `SHA256SUMS`, (2) the SHA-256 checksum against `SHA256SUMS`, and (3) the GitHub OIDC SLSA provenance attestation:
```bash
# 1. Offline Minisign signature over SHA256SUMS
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"

# 2. Integrity
sha256sum -c SHA256SUMS --ignore-missing   # or: shasum -a 256 -c SHA256SUMS --ignore-missing

# 3. Authenticity & SLSA provenance
gh attestation verify secretguard-<TARGET>.tar.gz \
  --repo hemanathk636/secretguard \
  --signer-workflow hemanathk636/secretguard/.github/workflows/release.yml \
  --source-ref refs/tags/<TAG> \
  --deny-self-hosted-runners
```
See [SECURITY.md](SECURITY.md) for Windows PowerShell verification commands and current trust status.

### Uninstall
- **Windows (PowerShell):** Remove the installed binary (`secretguard.exe` in `$HOME\.secretguard\bin` by default, or `$env:SECRETGUARD_INSTALL_DIR`) and strip that directory from your User `PATH`:
  ```powershell
  $InstallDir = if ($env:SECRETGUARD_INSTALL_DIR) { $env:SECRETGUARD_INSTALL_DIR } else { Join-Path $HOME ".secretguard\bin" }
  Remove-Item (Join-Path $InstallDir "secretguard.exe") -Force -ErrorAction SilentlyContinue
  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
  $Filtered = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $InstallDir }) -join ';'
  [Environment]::SetEnvironmentVariable("Path", $Filtered, "User")
  ```
- **macOS / Linux:** Remove the installed binary (`/usr/local/bin/secretguard` by default, or `"$INSTALL_DIR/secretguard"`):
  ```bash
  rm -f "${INSTALL_DIR:-/usr/local/bin}/secretguard"
  ```

---

## Quickstart

### 1. Initialize Workstation Hooks & Vault
```bash
secretguard init
secretguard doctor
```

### 2. Scan a Repository or Git History
```bash
secretguard scan .
secretguard audit git scan
```

### 3. Store & Inject Secrets in Memory (`vault`)
```bash
# Prompts securely with terminal echo disabled
secretguard vault init
secretguard vault set OPENAI_API_KEY
secretguard vault run -- python app.py
```

### 4. Mask Live Output (`wrap`)
```bash
secretguard wrap npm run dev
secretguard wrap docker compose logs
```

### 5. Air-Gap AI Agent Context (`ghost`) & Containment (`immune`)
```bash
# Replace credentials in .env with format-preserving decoy tokens for AI tools
secretguard ghost virtualize .env
secretguard ghost inspect
secretguard ghost purge

# Quarantine a leaked key locally and optionally verify/revoke upstream
secretguard immune contain "sk-proj-<COMPROMISED_KEY>"
```

---

## Shell Integration

| Shell | Configuration |
| :--- | :--- |
| **Zsh** (`~/.zshrc`) | `eval "$(secretguard hook zsh)"` |
| **Bash** (`~/.bashrc`) | `eval "$(secretguard hook bash)"` |
| **Fish** (`~/.config/fish/config.fish`) | `secretguard hook fish \| source` |
| **NuShell** (`~/.config/nushell/config.nu`) | `secretguard hook nushell` |
| **PowerShell** (`$PROFILE`) | `secretguard hook powershell \| Out-String \| Invoke-Expression` |

---

## Supported Secret Signatures

- **AI Providers:** OpenAI (`sk-proj-*`, legacy `sk-*`), Anthropic (`sk-ant-api03-*`), HuggingFace (`hf_*`), Google Gemini (`AIza*`).
- **Cloud & Messaging:** AWS (`AKIA*`, `ABIA*`, `ACCA*`, `ASIA*`), GCP, Slack tokens (`xoxb-*`, `xoxp-*`) and webhooks.
- **Auth & Payments:** GitHub (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`), Stripe (`sk_live_*`, `rk_live_*`), Postman (`PMAK-*`), SendGrid (`SG.*`).
- **Databases & Unstructured Secrets:** Connection URIs (`postgres://`, `mongodb://`, `mysql://`, `redis://`) with embedded credentials, PEM private key blocks, and high-entropy strings via contextual Shannon entropy ($H \ge 3.6$).

---

## Security Model & Known Limitations

- **Threat Model & Trust Boundaries:** See [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [ARCHITECTURE.md](ARCHITECTURE.md) for what SecretGuard defends against (accidental shell/git/LLM leaks, SSRF, URL `@` userinfo spoofing, symlink/TOCTOU races, untrusted IPC callers) and what is out of scope (root/administrator compromise, same-UID kernel debugging, or native agent tools bypassing MCP).
- **Defense-in-Depth:** SecretGuard reduces accidental exposure; it does not guarantee detection or prevention of every credential format or attack vector.

---

## Synthetic Benchmark Results

Measured across a **synthetic test suite of 1,000 commands** (500 synthetic credential samples + 500 clean commands) on optimized release builds:

| Metric | Synthetic Result | Target |
| :--- | :--- | :--- |
| **Synthetic Recall** | **100.0%** (500/500) | > 99.0% |
| **Synthetic False Positive Rate** | **0.0%** (0/500) | < 0.1% |
| **Average Scan Latency** | **15.68 µs** (0.016 ms) | < 1,000 µs (1.0 ms) |
| **Memory Footprint** | **~1.5 MB** | < 20 MB |

*> **Disclaimer:** Synthetic benchmark results do **not** guarantee 100% recall or 0% false positives on arbitrary real-world repositories, custom secret formats, or obfuscated inputs.*

---

## AI Agent & MCP Security Gateway

SecretGuard provides a **cooperative, provider-independent security control plane** for AI coding agents and MCP clients (see [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md)):

- **Protocol-Level Mediation (Not an OS Sandbox):** SecretGuard enforces deny-first tool authorization (`ToolAuthorizationEngine`), workspace-bound filesystem traversal (`workspace_fs`), session lifecycle/sequence replay protection (`AgentSessionManager`), and mandatory audit-before-exec in firewall wrapper mode. It **complements** native AI provider sandboxing rather than replacing OS-level containment; native agent tools outside the MCP/wrapper path can bypass mediation unless separately restricted.
- **Detection & Shell Hook Limits:** Secret detection is pattern- and entropy-based and is **not exhaustive** across all possible password or token formats. Interactive shell hooks protect your interactive terminal only and do not intercept non-interactive `bash -c` or agent-spawned subprocesses.
- **Dashboard Status:** The authenticated local dashboard backend (Phase 7) and Stage 4 Command Center UI through Phase 26 (Overview, Secret Intelligence, AI Agents, and MCP & Tools) are implemented. Phases 27–32 are upcoming.

---

## Release Notes

### `v1.0.3` (Latest Published Stable Release — 2026-12-23)
- **Trust & CLI Polish:** Masks secrets by default in `audit history` and `clean-history` (`Original:`/`Before:` removed), creates `clean-history` backups with `0600` permissions on Unix and an explicit raw-secret warning, makes `secretguard doctor` honest about configured-vs-loaded hooks and measured latency, and trims top-level/--help `audit` menus.
- **Expanded Password & Header Rules (`SG025`–`SG030`):** Detects inline MySQL CLI (`-p`/`--password=`), `DB_PASSWORD`/`PGPASSWORD`/`MYSQL_PWD` (including `$`, escaped spaces, and POSIX `'\''` quotes), cURL `-u` Basic Auth, `sshpass -p`, `docker login -p`, and `Authorization: Bearer` tokens while ignoring `$VAR`/`${VAR}`, `--password-stdin`, and placeholders.
- **Stage 4 Security Command Center (Phases 22–26):** Adds the authenticated local web UI for Overview, Secret Intelligence, AI Agents, and MCP & Tool Monitoring (`GET /api/secrets/intelligence`, `/api/agents/overview`, `/api/mcp/overview`), plus Linux `O_PATH` Landlock directory anchoring and read-only audit probing.

### `v1.0.2` (Previous Stable Release — 2026-12-20)
- Replaces 6 stale hardcoded `v1.0.0` user-visible string occurrences across 5 source files (`src/main.rs` `--version`/`-V`/`version` and `--help`, `src/firewall.rs`, `src/init.rs`, `src/vault.rs`, and `src/dashboard.rs` HTML footer) with compile-time `env!("CARGO_PKG_VERSION")`.
- Preserves `rust-version = "1.78"` MSRV compatibility across all targets by pinning `base64ct` to `1.6.0` in `Cargo.lock` and replacing `std::iter::repeat_n` in `tests/mcp_test.rs` with `std::iter::repeat(b'x').take(...)`.
- Adds `tests/version_consistency_test.rs` (5 integration tests covering `--version`/`-V`/`version`, `--help`, `agent-firewall` & `init` banners, `DashboardStatusDTO.version` + HTTP `GET /` HTML footer, and MCP `serverInfo.version`) plus RAII `Drop` environment/temp-directory isolation across `tests/firewall_test.rs` and `tests/mcp_test.rs`.
- Published release artifacts (`v1.0.2`, 12 assets) are immutable and verified across Windows 11 (`x86_64` MSVC), WSL2 Ubuntu (`x86_64` Linux), macOS Apple Silicon (`aarch64`), and macOS Intel (`x86_64`).

### `v1.0.1` (Previous Stable Release — 2026-12-18)
- Configures the production air-gapped Ed25519 Minisign trust root (`RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z`, `key_id`: `FA561319B9969C7D`) with fail-closed dual-layer verification (`minisign` + GitHub OIDC SLSA provenance) across `install.sh`, `install.ps1`, `scripts/release_trust.json`, and `.github/workflows/release.yml`.
- Adds Argon2id v4 vault KDF + scratchpad zeroization, firewall/dashboard/MCP/scanner hardening, CycloneDX 1.5 SBOM attestation, Linux reproducibility parity, and automatic prerelease detection.
- Adds `SECURITY.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/MCP_INTEGRATION.md` (verified `v1.0.0-rc.1` Cursor/Claude Desktop/Devin Desktop notes), and cross-platform uninstall instructions.

### `v1.0.0` (2026-11-25)
- Cross-platform CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) with automated binary builds and Sigstore/SLSA provenance.
- Descriptor-relative `openat(..., O_NOFOLLOW)` traversal on Unix (including variadic C ABI fix for Apple Silicon `aarch64-apple-darwin`) and Windows ancestor directory handle anchoring.
- Authenticated local Security Broker & IPC with bounded worker pools, 64 KiB request limits, 5s I/O timeouts, and kernel peer PID verification.
- Immutable Git-object release packaging with full-block PEM and SHA-256 fixture verification.

For earlier `v0.3.x` release history, see [GitHub Releases](https://github.com/hemanathk636/secretguard/releases).

---

## License

Dual-licensed under either of:
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
