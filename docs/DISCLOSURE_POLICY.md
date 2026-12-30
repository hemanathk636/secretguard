# SecretGuard — Responsible Disclosure Policy (Draft)

> **Status:** Lightweight pre-bounty policy aligned with [`SECURITY.md`](../SECURITY.md).  
> **Note:** No monetary bug bounty, swag program, or guaranteed SLA response window is offered by this policy.

Thank you for helping evaluate SecretGuard honestly and safely.

---

## 1. Safe Testing Rules

- **Synthetic credentials only:** Use fabricated, non-functional placeholder keys constructed for testing. Never submit or test real leaked credentials.
- **Your own systems only:** Perform all testing inside local, disposable directories and test accounts that you own or explicitly control. Never test against other people's machines, repositories, or cloud accounts.
- **No destructive testing:** Do not attempt denial-of-service against shared infrastructure (e.g., GitHub Actions, GitHub Pages, crates.io).

---

## 2. How to Report Privately

Please report suspected vulnerabilities or security boundary bypasses **privately before public disclosure**:

- Use **GitHub Private Vulnerability Reporting** (Security Advisories) on `hemanathk636/secretguard`, or follow the contact details listed in [`SECURITY.md`](../SECURITY.md).
- Include:
  1. Affected commit SHA or release version (e.g., `v1.0.3`).
  2. OS, architecture, and shell/agent environment.
  3. Minimal **synthetic** reproduction steps and expected vs. actual behavior.
  4. Whether the issue is inside SecretGuard's documented cooperative enforcement boundary or represents a known same-UID / OS limitation (see [`THREAT_MODEL.md`](../THREAT_MODEL.md)).

---

## 3. Scope & Out-of-Scope Expectations

**In scope:**
- Secret leakage in redacted scanner, SARIF, MCP, broker, or audit outputs.
- Bypass of cooperative MCP authorization, `workspace_fs` path confinement, or installer signature/provenance verification (`install.sh`, `install.ps1`).
- Vault cryptographic/atomic-replacement defects or unexpected plaintext persistence.
- Memory/resource-bound bypasses (zip bomb, oversized frame DoS) inside local CLI/MCP parsing.

**Explicitly documented boundaries (see `THREAT_MODEL.md`):**
- Same-UID OS attackers or native agent tools reading unencrypted files outside cooperative MCP mediation (e.g., `EV-06`).
- Non-interactive subprocesses (`bash -c`, agent-spawned processes) outside interactive shell hooks.
- Inherent non-exhaustiveness of regex + entropy secret detection.
- Absence of an independent third-party external security audit (**Phase 15: Deferred — Residual Risk Accepted**).

---

## 4. Disclosure Expectations

- Please allow the maintainer reasonable time to reproduce, validate, and coordinate a fix before publishing details.
- This is an open-source, maintainer-run project: **no formal response-time SLA or monetary reward is promised** unless separately announced in writing.
- Valid, reproducible findings will be acknowledged transparently in release notes or the Public Attack Scoreboard (`docs/ATTACK_SCOREBOARD.md`) when appropriate (with reporter credit only if desired).
