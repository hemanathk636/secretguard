# SecretGuard — Network Transparency & Offline Verification

> **Core Distinction:** SecretGuard does **not** claim *"the entire application makes zero network calls."*  
> Three different statements are often confused and must remain separate:
> 1. **No network required for a defined local operation** — the workflow completes offline without outbound connectivity.
> 2. **No outbound connection observed during a defined test** — a bounded test run under a documented restriction/monitor recorded no outbound traffic.
> 3. **Entire application makes zero network calls** — **NOT claimed.** Several optional commands and installer paths intentionally perform outbound HTTPS requests.

---

## 1. Core Local Operations (No Network Required)

The following operations are designed to run locally without telemetry or outbound network connectivity:

- `secretguard scan <path>` — local filesystem scanning and redaction.
- `secretguard artifact scan <file>` — local ZIP/TAR/TAR.GZ inspection.
- `secretguard docker image <tar>` — local exported image tarball inspection.
- `secretguard package scan <file>` — local npm/wheel/JAR archive inspection.
- `secretguard audit git scan` — local Git commit-history inspection.
- `secretguard doctor` — local diagnostics and configuration inspection.
- `secretguard wrap <cmd>` — local stdout/stderr streaming redaction (the wrapped child `<cmd>` itself may use the network if invoked).
- `secretguard ghost` — local decoy token generation.
- `secretguard vault` (`set`, `list`, `run`, `delete`) — local encrypted keystore operations (a command run via `vault run` may make its own network calls).
- `secretguard mcp-server` / local IPC / local `dashboard` — loopback (`127.0.0.1`) or local Unix-domain socket only; dashboard CSP forbids external assets.
- `audit_ledger.json` — local HMAC hash-chained audit logging.

---

## 2. Optional Network-Dependent Operations

These operations perform outbound HTTPS requests **only when explicitly invoked** by the user or policy:

- **`secretguard immune` / `secretguard panic`:** Local quarantine is offline; optional upstream provider revocation/status checks require outbound HTTPS connectivity and provider API support.
- **Broker-mediated delegated calls (`SecurityBroker::execute_delegated_call`):** Sends authorized HTTP/HTTPS requests to explicitly allowlisted destination endpoints on behalf of cooperative AI agents while scrubbing raw credential values from responses.
- **Update / package-manager installs:** `cargo install`, Homebrew, `winget`, `apt` perform network fetches managed by the respective package manager.

---

## 3. Installer & Release-Verification Network Activity

- **`install.sh` / `install.ps1`:** Contact GitHub API and GitHub Releases over HTTPS (`install.sh` enforces `--proto '=https' --tlsv1.2` for all non-loopback URLs on `main` via PR #76) to download release archives, `.sha256`, `SHA256SUMS`, and `SHA256SUMS.minisig`.
  - *Test-harness note:* `install.sh` retains a documented `http://127.0.0.1:*` loopback exception for `scripts/test_installers.py`.
- **`gh attestation verify`:** Requires outbound HTTPS to verify GitHub OIDC SLSA provenance attestations against GitHub/Sigstore trust roots.
- **Offline verification layer:** `minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P <pinned-pubkey>` and `sha256sum -c` run completely offline.

---

## 4. DNS & Outbound Connection Boundaries

- **SSRF / URL validation:** `src/tool_auth.rs` and `src/broker.rs` parse URLs once, reject `@` userinfo, block private/loopback/metadata IPs on delegated destinations, and pin resolved DNS addresses to mitigate DNS rebinding.
- **Loopback dashboard:** Binds to loopback only; CSP invariants tested in `tests/dashboard_test.rs::test_phase22_csp_no_external_assets_and_safe_dom_invariants`.
- **Observation gap (`SV-006`):** Packet/DNS capture (`tcpdump`/`strace`/eBPF) is **not** currently executed in automated CI. See [`scripts/verify_offline_core.sh`](../scripts/verify_offline_core.sh) for the Linux `unshare -n` offline execution check.

---

## 5. Third-Party Dependency Considerations

- Core Rust dependencies are locked in `Cargo.lock` and audited via `cargo-audit` and `cargo-deny` (Linux, Windows, and macOS targets in `deny.toml` on `main` via PR #76).
- Static auditing flags known CVEs and disallowed licenses/sources; it does not dynamically trace every code path for outbound sockets at runtime.

---

## 6. Reproducible Restricted-Network Check (Linux)

[`scripts/verify_offline_core.sh`](../scripts/verify_offline_core.sh) executes selected core CLI workflows (`doctor`, `scan` clean + synthetic secret redaction, and `vault list`) inside an isolated Linux network namespace (`unshare -rn`) using synthetic credentials and a disposable `SECRETGUARD_DIR`:

```bash
bash scripts/verify_offline_core.sh /path/to/secretguard
```

- **Exit `0`:** Core workflows succeeded inside the isolated network namespace with zero raw synthetic secret leakage in stdout/stderr.
- **Exit `1`:** A SecretGuard workflow failed or leaked a synthetic secret.
- **Exit `3`:** Test-environment restriction unavailable (`unshare -rn` not permitted/available) — **never** silently skipped as a pass.

*Limitation:* Succeeding inside `unshare -n` demonstrates that the exercised commands complete without external network access. It does **not** prove the absence of network code in unexercised paths or other commands.

---

## 7. Known Limitations & Unsupported Claims

- Automated DNS/packet capture in CI (`SV-006`) is **not yet implemented**.
- GitHub-hosted `ubuntu-latest` runners restrict unprivileged user namespaces (`unshare -rn` exits `3`), so `scripts/verify_offline_core.sh` is currently a **local Linux/WSL2 verification check** rather than an active CI job (pending a future rootless container `--network=none` CI job).
- Windows and macOS restricted-network CI isolation is not yet automated (manual firewall-blocked testing remains part of independent platform testing).
- Published `v1.0.3` predates PR #76's `install.sh` `--proto '=https' --tlsv1.2` hardening.
- Cross-reference: [`docs/SECURITY_CLAIMS.md`](SECURITY_CLAIMS.md) (`SC-LOCAL-001`, `SV-005`, `SV-006`), [`SECURITY.md`](../SECURITY.md), and [`THREAT_MODEL.md`](../THREAT_MODEL.md).
