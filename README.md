<div align="center">

# SecretGuard

**The local-first credential protection layer for developers and AI coding agents.**

[![Crates.io](https://img.shields.io/crates/v/secretguard.svg?style=flat-square&color=e37602)](https://crates.io/crates/secretguard)
[![Release](https://img.shields.io/github/v/release/hemanathk636/secretguard?color=blue&style=flat-square)](https://github.com/hemanathk636/secretguard/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/hemanathk636/secretguard/ci.yml?style=flat-square)](https://github.com/hemanathk636/secretguard/actions)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-orange?style=flat-square)](LICENSE-MIT)

[Real Output](#see-it-working) • [Why SecretGuard](#how-is-secretguard-different) • [Security Model](#security-boundaries--known-limitations) • [Quickstart](#quickstart) • [FAQ](#faq)

<br/>
<img src="assets/hero-banner.jpg" alt="SecretGuard — Terminal, AI Agent, and Encrypted Vault connected through a Local Security Layer" width="820"/>
<br/>

</div>

---

Most secret scanners run at `git commit` or in CI—**after** an API key has already entered shell history, appeared in a screen share, or been read by an AI coding agent.

**SecretGuard** is a single Rust CLI that adds a local, offline-first protection layer across three pillars:

| Pillar | What It Protects | Key Commands |
| :--- | :--- | :--- |
| **1. Terminal Secret Shield** | Reduces accidental leaks in interactive shells, live stdout/stderr, clipboards, and screen shares. | `hook`, `wrap`, `clipboard`, `screen`, `radar`, `audit history` |
| **2. AI Coding Agent Guard** | Helps reduce raw secret exposure in participating AI-agent/MCP workflows with deny-first policy and decoy tokens. Unsupported native tools can bypass mediation. | `ghost`, `firewall`, `mcp-server`, `protect-agent`, `broker`, `policy` |
| **3. Local Credential Vault** | Encrypts credentials locally (AES-256-GCM + Argon2id) and quarantines leaked keys locally. | `vault`, `canary`, `immune`, `panic`, `audit-ledger` |

> **Local-first core.** Core scanning, shell hooks, vault encryption, Ghost Tokens, and audit logging operate locally without telemetry. Outbound HTTPS calls happen only when you explicitly invoke upstream key checks/revocation (`immune`/`panic`), delegated broker calls, or verified release downloads. See [SECURITY_CLAIMS.md](docs/SECURITY_CLAIMS.md) and [NETWORK_TRANSPARENCY.md](docs/NETWORK_TRANSPARENCY.md).

---

## See It Working

Real output captured from running `secretguard scan` on a disposable directory containing a synthetic AWS-style example key (omitted here so `secretguard scan README.md` stays clean):

```console
$ secretguard scan /tmp/sg-readme-demo
🔍 SecretGuard Advanced Scanner: Inspecting '/tmp/sg-readme-demo'...

⚠️  [SG001 | Critical Severity | High Confidence] /tmp/sg-readme-demo/.env:1 (AWS Access Key) [1x]
   Reason:   Matched provider pattern: Amazon Web Services Access Key ID
   Redacted: AWS_ACCESS_KEY_ID=[REDACTED]

────────────────────────────────────────────
Files Scanned:       1
Lines Scanned:       1
Scan Status:         🚨 Findings (Exposed credentials detected)
Execution Time:      17 ms
🚨 Found 1 exposed credential(s) across 1 group(s)!
```

*Note: `17 ms` is one captured example run on a single-line synthetic file, not a performance guarantee across arbitrary repositories.*

When a secret is detected, SecretGuard masks the raw value by default, reports the rule ID, severity, confidence, and file location, and blocks operations on fail-closed paths (such as `artifact scan`, `docker image`, `package scan`, and the Git pre-commit hook).

---

## How Is SecretGuard Different?

Tools like **Gitleaks** and **Trivy** excel at finding secrets and vulnerabilities in Git repositories, commits, and CI pipelines. **SecretGuard complements them** by focusing on what happens *on the developer workstation before a secret ever reaches Git or CI*:

| Capability | Typical Commit / CI Scanner (e.g., Gitleaks, Trivy) | SecretGuard |
| :--- | :--- | :--- |
| **Repo & Git history scanning** | Core strength | Included (`scan`, `audit git`) |
| **Interactive shell command & history guard** | Out of scope | Included (`hook`, `audit history`, `clean-history`) |
| **Live stdout/stderr redaction** | Out of scope | Included (`wrap`) |
| **AI-agent / MCP policy mediation & decoy tokens** | Out of scope | Included (`ghost`, `firewall`, `mcp-server`, `broker`) |
| **Encrypted local vault & env injection** | Out of scope | Included (`vault`) |
| **Offline archive, Docker/OCI & package scanning** | Supported in scanners like Trivy | Included (`artifact scan`, `docker image`, `package scan`, SARIF 2.1.0) |

---

## Security Boundaries & Known Limitations

SecretGuard reduces accidental credential exposure—it does **not** replace OS security boundaries:

- **Local software encryption:** The vault uses AES-256-GCM + Argon2id with restrictive OS file permissions (not hardware-isolated HSM/TPM storage).
- **Cooperative AI-agent mediation (not a kernel sandbox):** MCP/broker mediation enforces deny-first policy on participating tools. Native agent tools outside the MCP or `firewall` wrapper path can bypass mediation unless restricted separately.
- **Interactive-only shell hooks:** Shell hooks protect your interactive terminal; they do not intercept non-interactive `bash -c` or agent-spawned subprocesses.
- **Detection is not exhaustive:** Pattern- and entropy-based detection cannot guarantee detection of every secret format or obfuscation technique.
- **Out-of-scope threats:** Root/administrator compromise, same-UID kernel debugging, and malicious local binaries are out of scope. See [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).
- **No external security audit claimed:** No independent third-party security audit or certification has been completed. Reviews to date are internal/automated.

---

## Quickstart

### Supported Platforms
- **macOS:** Apple Silicon (`aarch64-apple-darwin`) and Intel (`x86_64-apple-darwin`)
- **Linux:** `x86_64-unknown-linux-gnu`
- **Windows:** `x86_64-pc-windows-msvc`

### Prerequisites

**Verified one-line installers** require **both** `gh` (GitHub CLI) and `minisign` for fail-closed verification:
- **macOS (Homebrew):** `brew install gh minisign`
- **Ubuntu / Debian:** `sudo apt-get install -y gh minisign`
- **Windows (winget):** `winget install --id GitHub.cli && winget install --id jedisct1.minisign`

**Source builds (`Rust >= 1.88`)** require a native C/C++ linker:
- **Windows (`x86_64`):** Visual Studio 2022 Build Tools with C++ workload (provides `link.exe`):
  ```powershell
  winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
  ```
- **Linux (Ubuntu / Debian):** `sudo apt-get install -y build-essential pkg-config`
- **macOS:** `xcode-select --install`

### Install

**macOS / Linux (verified release installer):**
```bash
curl -fsSL https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.sh | bash
```

**Windows PowerShell (verified release installer):**
```powershell
irm https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.ps1 | iex
```

**Prebuilt archives:** Download the archive and `.sha256` checksum from [GitHub Releases](https://github.com/hemanathk636/secretguard/releases/latest).

**Cargo source build (older crates.io release — currently `v1.0.0`):**
```bash
cargo install secretguard --locked
```
*Warning: The published crates.io package is currently **`v1.0.0`**, not `v1.0.3` or `main`. Use the verified release installers or prebuilt `v1.0.3` archives above for the current release. `cargo install` is also not covered by offline Minisign signatures or GitHub OIDC SLSA provenance verification.*

### First 5 Minutes (After Prerequisites)

#### 1. Verify Installation & Diagnostics
```bash
secretguard --version
secretguard doctor
```

#### 2. Scan a Repository or Git History
```bash
secretguard scan .
secretguard audit git scan
```

#### 3. Scan a Release Archive, Docker Image, or Package
```bash
secretguard artifact scan dist/release.zip
secretguard docker image app-image.tar
secretguard package scan my-pkg-1.0.0.tgz --format sarif --sarif-no-snippet --output pkg.sarif
```
*Artifact, Docker, and package subcommands follow a strict exit-code contract: `0` = clean / below `--fail-on` threshold, `1` = findings at or above threshold, `2` = operational / usage / malformed-input error.*

#### 4. Optional: Initialize Workstation Hooks & Local Vault
```bash
secretguard init
```

#### 5. Store & Inject Secrets in Memory (`vault`)
```bash
# Prompts securely with terminal echo disabled
secretguard vault init
secretguard vault set OPENAI_API_KEY
secretguard vault run -- python app.py
```

#### 6. Mask Live Output (`wrap`), Protect AI Context (`ghost`) & Quarantine Keys (`immune`)
```bash
secretguard wrap npm run dev
secretguard ghost virtualize .env
secretguard immune contain "sk-proj-<COMPROMISED_KEY>"
```

---

## Advanced Features & Integrations

### Artifact, Docker/OCI & Package Scanning (CI/CD)
Offline pre-release scanning with **text, JSON, and SARIF 2.1.0** output:
- **Archives & directories:** `secretguard artifact scan <PATH>` (`.zip`, `.tar`, `.tar.gz`, recursive directories)
- **Container images:** `secretguard docker image <TAR>` (offline Docker/OCI layer & history inspection, including deleted layers)
- **Packages:** `secretguard package scan <FILE>` (npm `.tgz`, Python `.whl`, Java `.jar`)
- **GitHub Actions:** Use `action.yml` and see [docs/CI_CD_INTEGRATION.md](docs/CI_CD_INTEGRATION.md).

### Experimental & Advanced Features
- **P2P Team Vault Mesh (`secretguard mesh`):** Experimental encrypted team-secret sharing stored in `.secretguard/mesh.vault` (separate from the primary local vault).
- **Local TLS Secret Swapper (`secretguard tun`):** Experimental loopback token-replacement workflow.

### AI Coding Agents & MCP
Verified integration documentation covers **Cursor**, **Claude Desktop**, and **Devin Desktop** via stdio MCP (`secretguard mcp-server`). See [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md) for exact setup and policy boundaries.

### Shell Integration

| Shell | Configuration |
| :--- | :--- |
| **Zsh** (`~/.zshrc`) | `eval "$(secretguard hook zsh)"` |
| **Bash** (`~/.bashrc`) | `eval "$(secretguard hook bash)"` |
| **Fish** (`~/.config/fish/config.fish`) | `secretguard hook fish \| source` |
| **NuShell** (`~/.config/nushell/config.nu`) | `secretguard hook nushell` |
| **PowerShell** (`$PROFILE`) | `secretguard hook powershell \| Out-String \| Invoke-Expression` |

### Supported Secret Signatures
- **AI Providers:** OpenAI (`sk-proj-*`, legacy `sk-*`), Anthropic (`sk-ant-api03-*`), HuggingFace (`hf_*`), Google Gemini (`AIza*`)
- **Cloud & Messaging:** AWS (`AKIA*`, `ABIA*`, `ACCA*`, `ASIA*`), GCP, Slack tokens (`xoxb-*`, `xoxp-*`) and webhooks
- **Auth & Payments:** GitHub (`ghp_*`, `gho_*`, `ghu_*`, `ghs_*`, `ghr_*`), Stripe (`sk_live_*`, `rk_live_*`), Postman (`PMAK-*`), SendGrid (`SG.*`)
- **Databases, Headers & Private Keys:** Connection URIs (`postgres://`, `mongodb://`, `mysql://`, `redis://`), inline password flags, `Authorization: Bearer` headers, PEM private key blocks, and high-entropy strings (`H >= 3.6`)

### Release Integrity & Uninstall
Verified installers (`install.sh` / `install.ps1`) enforce **fail-closed dual-layer verification** against the pinned Ed25519 Minisign public key (`RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z`, `key_id`: `FA561319B9969C7D`) and GitHub OIDC SLSA provenance. Missing tools, API errors, or `SECRETGUARD_MINISIGN_PUBKEY` overrides fail closed with no downgrade fallback.

```bash
# 1. Offline Minisign signature
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"

# 2. SHA-256 checksum
sha256sum -c SHA256SUMS --ignore-missing   # or: shasum -a 256 -c SHA256SUMS --ignore-missing

# 3. GitHub OIDC SLSA provenance
gh attestation verify secretguard-<TARGET>.tar.gz \
  --repo hemanathk636/secretguard \
  --signer-workflow hemanathk636/secretguard/.github/workflows/release.yml \
  --source-ref refs/tags/<TAG> \
  --deny-self-hosted-runners
```

- **Uninstall (macOS / Linux):** `rm -f "${INSTALL_DIR:-/usr/local/bin}/secretguard"`
- **Uninstall (Windows PowerShell):** Remove `$env:SECRETGUARD_INSTALL_DIR\secretguard.exe` (default `$HOME\.secretguard\bin\secretguard.exe`) and remove that directory from User `PATH`.

---

## FAQ

**Does SecretGuard send my credentials or source code to external servers?**

No for core features. Scanning, shell hooks, vault encryption, Ghost Tokens, and audit logging run 100% offline with zero telemetry.

**How does the local encrypted vault work?**

Secrets are encrypted locally with AES-256-GCM and Argon2id key derivation (`~/.secretguard/vault.enc`, or `$SECRETGUARD_DIR/vault.enc`) with restrictive OS file permissions. `vault run` authorizes the calling parent process and injects secrets into child environment variables—it is environment injection, not process isolation.

**Can I keep using Gitleaks or Trivy alongside SecretGuard?**

Yes. SecretGuard complements commit and CI scanners by protecting interactive terminals, shell history, live output, and participating AI-agent/MCP workflows before secrets reach Git or CI.

**Is SecretGuard independently security-audited?**

No. No independent third-party audit or certification has been completed. All reviews so far are internal/automated.

**Are any features experimental?**

Yes—the local TLS secret swapper (`secretguard tun`) is experimental. Core scanning, vault encryption, and MCP mediation are implemented, though platform compatibility testing is ongoing.

**How can I contribute or report a security issue?**

SecretGuard is open source under MIT / Apache-2.0. See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks and PR guidelines, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design, pillars, broker, and audit ledger |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Trust boundaries, defended threats, and out-of-scope risks |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, release trust, and Windows verification |
| [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md) | AI coding agent & MCP server setup |
| [docs/FIRST_RUN_GUIDE.md](docs/FIRST_RUN_GUIDE.md) | Install, synthetic test, agent setup, recovery & uninstall |
| [docs/INDEPENDENT_TESTING.md](docs/INDEPENDENT_TESTING.md) | Independent tester protocol & sanitized reporting template |
| [docs/CI_CD_INTEGRATION.md](docs/CI_CD_INTEGRATION.md) | GitHub Actions, SARIF, and release-gate workflows |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute and run checks locally |
| [CHANGELOG.md](CHANGELOG.md) | Release history (`v1.0.3` latest stable) |

---

## License

Dual-licensed under either of:
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))
