# Changelog

All notable changes to SecretGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_Pending `v1.0.2` release (`Cargo.toml` / `Cargo.lock` bumped to `1.0.2`; tag `v1.0.2` not yet created)._

### Fixed
- Replaced 6 stale hardcoded `v1.0.0` user-visible string occurrences across 5 source files (`src/main.rs` `--version`/`-V`/`version` and `--help`, `src/firewall.rs`, `src/init.rs`, `src/vault.rs`, and `src/dashboard.rs` HTML footer) with compile-time `env!("CARGO_PKG_VERSION")`.
- Preserved `rust-version = "1.78"` MSRV compatibility across all targets by pinning `base64ct` to `1.6.0` in `Cargo.lock` and replacing `std::iter::repeat_n` in `tests/mcp_test.rs` with `std::iter::repeat(b'x').take(...)`.
- Fixed parallel `SECRETGUARD_DIR` contention and added RAII `Drop` environment/temp-directory cleanup across `tests/firewall_test.rs` (`FirewallAuditEnvGuard`, `TempDirGuard`) and `tests/mcp_test.rs` (`IsolatedSecretGuardDir`, `WorkspaceEnvGuard`, and local `Drop` guards).

### Added
- `tests/version_consistency_test.rs` (5 integration tests verifying `--version`/`-V`/`version`, `--help`, `agent-firewall` & `init` banners, `DashboardStatusDTO.version` + HTTP `GET /` HTML footer, and MCP `serverInfo.version` against `env!("CARGO_PKG_VERSION")`).

## [1.0.1] - 2026-12-18

### Added
- `SECURITY.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/MCP_INTEGRATION.md`, `.github/ISSUE_TEMPLATE/false_positive.yml`, and `.github/dependabot.yml`.
- Configured production air-gapped Ed25519 Minisign trust root (`RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z`, `key_id`: `FA561319B9969C7D`), CycloneDX 1.5 SBOM attestation, Linux reproducibility parity, and automatic prerelease detection in `.github/workflows/release.yml`.
- Cross-platform uninstall instructions and verified `v1.0.0-rc.1` MCP integration notes (`Cursor`, `Claude Desktop`, `Devin Desktop`) in `docs/MCP_INTEGRATION.md`.

### Changed
- Bumped package version to `1.0.1` (`Cargo.toml`, `Cargo.lock`) and documented the configured production trust root in `SECURITY.md`.
- Moved the required macOS CI gate to `macos-26-intel` and added dedicated Apple Silicon (`macos-latest`) acceptance workflow coverage.

### Security
- Added Argon2id v4 vault KDF with RAII scratchpad zeroization (`src/vault.rs`) and hardened firewall command-chain, argv, and egress enforcement (`src/firewall.rs`).
- Hardened local dashboard session/CSRF/bounded-pool handling (`src/dashboard.rs`), MCP workspace containment and Unix-domain socket (UDS) kernel peer-PID verification (`src/mcp.rs`, `src/ipc.rs`), and multiline PEM/`%5c` scanner checks (`src/scanner.rs`).
- Enforced fail-closed dual-layer verification (`minisign` + `gh attestation verify`, rejecting `SECRETGUARD_MINISIGN_PUBKEY` env overrides) in `install.sh` and `install.ps1`.

## [1.0.0] - 2026-11-25

### Added
- Cross-platform CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) with `cargo fmt`, `cargo clippy -- -D warnings`, and `cargo audit`.
- Automated GitHub Releases with Sigstore/SLSA build provenance (`actions/attest-build-provenance`) and SHA-256 checksums.
- Immutable Git-object release packager and artifact security scanner (`scripts/package_release.py`) with full-block PEM and exact SHA-256 fixture allowlisting.
- Local Security Broker, authenticated IPC with bounded worker pools (`16` workers, `64 KiB` request limit, `5s` I/O timeouts), and tamper-evident HMAC audit ledger.

### Security & Fixes
- Fixed Apple Silicon (`aarch64-apple-darwin`) variadic C ABI declarations for `open` and `openat` in `src/vault.rs`.
- Enforced descriptor-relative `openat(..., O_NOFOLLOW)` traversal on Unix and ancestor directory handle anchoring on Windows.
- Made `install.sh` authenticity verification mandatory (fail-closed via `gh attestation verify` or explicitly pinned `SECRETGUARD_MINISIGN_PUBKEY`).
- Rejected URL userinfo (`@`) and enforced strict repository allowlists in policy evaluation.
- Removed runtime `.secretguard/` state from release packaging and enforced NFKC + case-insensitive forbidden-path checks.

[Unreleased]: https://github.com/hemanathk636/secretguard/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/hemanathk636/secretguard/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/hemanathk636/secretguard/releases/tag/v1.0.0
