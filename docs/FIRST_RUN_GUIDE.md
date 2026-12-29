# SecretGuard First-Run Guide

A focused 5-minute journey: **Install → Synthetic Test → Connect One Agent → Review Security Events.**

> **Honest Scope:** SecretGuard reduces accidental credential exposure across supported interactive shell, output-masking, and participating AI-agent/MCP workflows. It is **not** an OS kernel sandbox, **not** hardware-isolated storage, and **not** independently third-party audited.

---

## 1. Install (Verified Release Default)

**Prerequisites (both mandatory for fail-closed signature + provenance checks):**
- **macOS (Homebrew):** `brew install gh minisign`
- **Ubuntu / Debian (`x86_64`):** `sudo apt-get install -y gh minisign`
- **Windows (`x86_64`):** `winget install --id GitHub.cli && winget install --id jedisct1.minisign`

Run the verified installer for your platform:
- **macOS / Linux (`x86_64`):** `curl -fsSL https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.sh | bash`
- **Windows PowerShell (`x86_64`):** `irm https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.ps1 | iex`

Confirm version and diagnostics:
```bash
secretguard --version
secretguard doctor
```

> **Note on `cargo install`:** crates.io currently publishes **`v1.0.0`**, not `v1.0.3` or `main`. Use the verified release installers or prebuilt `v1.0.3` archives from [GitHub Releases](https://github.com/hemanathk636/secretguard/releases/latest) for the current release. Linux `aarch64`/`arm64` does not have a published binary yet and must be built from source (`cargo build --release --locked` with Rust `>= 1.88`).

### Manual Verification (Without `install.sh` / `install.ps1`)
Download the archive, `.sha256`, `SHA256SUMS`, and `SHA256SUMS.minisig` from the release page, then verify all three layers:
1. `minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z"` (authenticity of checksum manifest)
2. `sha256sum -c SHA256SUMS --ignore-missing` (download integrity)
3. `gh attestation verify secretguard-<TARGET>.tar.gz --repo hemanathk636/secretguard --signer-workflow hemanathk636/secretguard/.github/workflows/release.yml --source-ref refs/tags/<TAG> --deny-self-hosted-runners` (SLSA build provenance)

---

## 2. Run a Safe Synthetic Credential Test

Never test with real credentials. Create a disposable folder containing a synthetic test string:

```bash
TEST_DIR="$(mktemp -d)"
printf "DEMO_KEY=SG_TEST_%s\n" "0123456789abcdef0123456789abcdef" > "$TEST_DIR/.env"
secretguard scan "$TEST_DIR"
rm -rf "$TEST_DIR"
```

Verify that:
- SecretGuard reports the finding with `[REDACTED]` instead of printing the raw value.
- `secretguard doctor` distinguishes **active detection** from **configured vs. loaded** shell hooks.

---

## 3. Connect One Supported Agent (MCP)

Start with the read-only deny-by-default profile and see exact per-client compatibility statuses in [MCP_INTEGRATION.md](MCP_INTEGRATION.md):

```bash
secretguard mcp --workspace <WORKSPACE_PATH> --allow-read
```

- **Protected:** Calls routed through SecretGuard MCP (`scan_path`, `authorize_tool_action`, `eval_firewall_policy`), including sensitive-path denials (`.env`, `.ssh`, `.secretguard`).
- **NOT automatically protected:** Native agent filesystem/shell tools and alternate MCP servers. Disable native tools where the agent supports it (e.g., Claude Code `--tools=`).

---

## 4. Review Security Events

```bash
secretguard audit-ledger verify
secretguard audit-ledger tail
```

Expected: `Audit Ledger Integrity Verified: <N> records intact` with zero raw secrets stored.

---

## 5. Vault Backup, Recovery & Limitations

- **Location:** `~/.secretguard/vault.enc` (or `$SECRETGUARD_DIR/vault.enc`).
- **Backup:** Copy `vault.enc` while SecretGuard is idle and keep the backup under restrictive permissions (`0600` on Unix / owner-only ACL on Windows).
- **Lost passphrase / master key:** There is **no cloud recovery or backdoor**. If the passphrase or master key is lost, stored ciphertext cannot be decrypted.
- **Experimental features:** `secretguard mesh` (P2P team vault) and `secretguard tun` (local TLS secret swapper) are experimental and separate from the core local vault workflow.

---

## 6. Safe Uninstall & Shell-Hook Cleanup

1. Remove the `secretguard hook ...` line from your shell profile (`~/.zshrc`, `~/.bashrc`, `~/.config/fish/config.fish`, or PowerShell `$PROFILE`).
2. Remove the binary:
   - **macOS / Linux:** `rm -f "${INSTALL_DIR:-/usr/local/bin}/secretguard"`
   - **Windows PowerShell:** Remove `$env:SECRETGUARD_INSTALL_DIR\secretguard.exe` (default `$HOME\.secretguard\bin\secretguard.exe`) and drop that folder from User `PATH`.
3. Optionally remove `~/.secretguard/` only after confirming you no longer need your encrypted vault or audit ledger.
