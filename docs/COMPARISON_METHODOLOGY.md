# SecretGuard — Reproducible Comparison Methodology

> **Status:** Methodology draft — **ALL head-to-head results are `NOT TESTED` until executed with pinned versions and published logs.**  
> **Rule:** Never fabricate benchmark scores or claim SecretGuard is universally superior.

This document defines a fair, reproducible framework for comparing **SecretGuard**, **Gitleaks**, **Trivy**, and (for agent-broker scope context) **Infisical Agent Vault**.

---

## 1. Environment & Version Pinning Template

Fill in exact values at execution time before publishing any comparison table:

| Tool | Pinned Version | Install Source | Config Used |
|---|---|---|---|
| **SecretGuard** | `TBD` (e.g., `v1.0.3` / commit SHA) | GitHub Release / source build | Default ruleset (no custom allowlist) |
| **Gitleaks** | `TBD` | Official release binary | Default ruleset (`--no-banner --redact`) |
| **Trivy** | `TBD` | Official release binary | `trivy fs --scanners secret --quiet` |

OS / CPU / RAM: `TBD`  
Corpus commit / SHA-256: `TBD`

---

## 2. Equivalent Scope Matrix (Qualitative — Authoritative Capabilities)

| Dimension | Gitleaks | Trivy | Infisical Agent Vault | SecretGuard |
|---|---|---|---|---|
| **Primary focus** | Git history & pre-commit secret scanning | Multi-vector FS, container, IaC & secret scanning | Hosted/proxy AI-agent credential brokering | Local-first CLI combining terminal hooks, cooperative MCP mediation, vault & artifact scan |
| **Interactive terminal guard** | Out of scope | Out of scope | Out of scope | Supported (interactive shells only) |
| **AI-agent credential mediation** | Out of scope | Out of scope | Core strength (isolated proxy / time-bound sessions / OBO) | Cooperative stdio MCP & broker (*not* OS/kernel isolation) |
| **Encrypted local vault** | Out of scope | Out of scope | Server / cloud vault | Local `AES-256-GCM` + `Argon2id` file |
| **Archive / container / package scan** | Git/files only | Core strength | Out of scope | Supported (`.zip`, `.tar`, Docker/OCI, `.tgz`/`.whl`/`.jar`, SARIF) |
| **Key limitation** | No runtime terminal/agent mediation | Not a local runtime vault or terminal guard | Requires orchestrator/proxy & sandbox infra | Same-UID / native agent bypasses outside MCP; Phase 15 external audit deferred |

---

## 3. Shared Synthetic Corpus Execution Results (`NOT TESTED`)

Use the exact five synthetic cases from [`docs/LEAKED_KEY_CHALLENGE.md`](LEAKED_KEY_CHALLENGE.md) plus a clean negative-control directory (placeholders & benign code).

| Case | Scenario | SecretGuard | Gitleaks | Trivy | Notes |
|---|---|---|---|---|---|
| **SG-01** | Fake key in source file | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | — |
| **SG-02** | Fake credential in `.env` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | — |
| **SG-03** | Fake credential in Git history | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | Record exact Git-history flags |
| **SG-04** | Fake credential inside ZIP | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | Note tools that skip nested archives by default |
| **SG-05** | Fake credential in `mcp.json` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | — |
| **FP-01** | Clean placeholders (`changeme`, `replace-me`, `your-secret-here`) | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | Record false positives accurately |

---

## 4. Reporting Rules

1. Report **true positives**, **false negatives (misses)**, and **false positives** separately.
2. Explain scope differences clearly (e.g., if a tool intentionally does not scan a format or does not claim runtime protection).
3. Publish exact CLI invocations and redacted JSON/SARIF summaries so third parties can reproduce every number.
4. Keep `NOT TESTED` until actual pinned runs exist.
