# SecretGuard MCP Integration Guide (Provider-Independent)

SecretGuard's Model Context Protocol (MCP) gateway runs **100% locally** over `stdio` and enforces workspace boundaries, sensitive-path denial, session/sequence validation, and tamper-evident audit logging **without requiring FreeLLMAPI, Claude, OpenAI, or any paid AI provider**.

```
AI Coding Agent  ──(MCP stdio)──▶  SecretGuard MCP Gateway  ──▶  ToolAuthorizationEngine  ──▶  AuditLedger
       │                                                                (local)               (local HMAC/SHA-256)
       └──(independently configured by user)──▶  Optional AI Provider / Local LLM / Router
```

---

## 1. Standard CLI & Capability Contract

SecretGuard is **deny-by-default**: file reads, file writes, shell execution, and network egress are all disabled unless explicitly enabled.

### Startup Profiles

- **Default (Deny-All):**
  ```sh
  secretguard mcp --workspace <WORKSPACE_PATH>
  ```
- **Read-Only Workspace Scanning & Authorization (Recommended Starting Profile):**
  ```sh
  secretguard mcp --workspace <WORKSPACE_PATH> --allow-read
  ```
- **Read/Write Workspace Authorization:**
  ```sh
  secretguard mcp --workspace <WORKSPACE_PATH> --allow-read --allow-write
  ```

`--workspace=<WORKSPACE_PATH>` is also supported. Unknown flags, empty `--workspace` values, or duplicate `--workspace` flags fail closed on startup.

### Environment Variables

| Variable | Purpose | Default / Fail-Closed Behavior |
| --- | --- | --- |
| `SECRETGUARD_WORKSPACE` | Fallback workspace root if `--workspace` is omitted | Must be a valid non-broad directory; empty or broad roots (`/`, `C:\`, home dir) fail closed |
| `SECRETGUARD_MCP_ALLOW_READ` | `"1"` or `"true"` enables `allow_file_read` | `"false"` (deny-by-default); invalid boolean values fail closed |
| `SECRETGUARD_MCP_ALLOW_WRITE` | `"1"` or `"true"` enables `allow_file_write` | `"false"` (deny-by-default); invalid boolean values fail closed |
| `SECRETGUARD_DIR` | Directory for `audit_ledger.json`, `audit_checkpoint.json`, `audit.hmac.key`, and `ipc.token` | Defaults to `~/.secretguard` (`%USERPROFILE%\.secretguard` on Windows) |

> **Note:** Shell execution and network egress remain disabled by default in MCP capability profiles (`--allow-read` / `--allow-write` do not enable shell or network access).

---

## 2. Security Controls & Lifecycle

- **Workspace Containment & Safe Open (`src/workspace_fs.rs`):**
  - Overly broad roots (`/`, drive roots, home directories) are rejected fail-closed.
  - On **Linux/Unix**, `scan_path` pins the workspace root FD and traverses/opens targets with `openat` + `O_NOFOLLOW` + `O_CLOEXEC` + `O_NONBLOCK` + `fstat` without mutating file permissions (`chmod` is never called).
  - On **Windows**, `scan_path` anchors workspace directory handles without `FILE_SHARE_DELETE`, opens targets with `FILE_FLAG_OPEN_REPARSE_POINT`, and rejects `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks/junctions) via `GetFileInformationByHandle` without enforcing vault-only ACLs.
- **Sensitive-Path Denial (`src/tool_auth.rs`):** Always denies `.env`, `.env.*`, `.ssh`, `id_rsa`, `id_ed25519`, `.secretguard`, `vault.enc`, `ipc.token`, `audit.jsonl`, `audit.key`, `.git/hooks`, `.git/config`, `.gitconfig`, `.npmrc`, `.pypirc`, and `.netrc` — even when `--allow-read` or `--allow-write` is enabled.
- **Session Lifecycle (`src/mcp.rs`, `src/ipc.rs`, `src/agent_session.rs`):**
  - On startup, the MCP gateway starts its local IPC broker and authenticates via OS kernel socket peer-PID verification (`GetExtendedTcpTable` on Windows, `/proc/net/tcp` on Linux).
  - Raw bearer session IDs and broker tokens are never exposed to the AI agent; only the non-secret session fingerprint is visible.
  - Requests use server-side monotonic sequence numbers (`next_sequence()`) and reject revoked/expired sessions.
- **Tamper-Evident Audit Ledger (`src/audit.rs`):**
  - Decisions from `authorize_tool_action`, `scan_path`, and `eval_firewall_policy` are persisted atomically (`AuditLedger::append_decision_atomic`).
  - Audit persistence failures **fail closed** (no scan output or policy allow is returned if audit recording fails).

---

## 3. Security Boundary (Read Before Deploying)

**SecretGuard's MCP gateway is a cooperative authorization layer — it is NOT an OS sandbox.**

| Enforced by SecretGuard MCP | NOT Automatically Enforced (Bypassable) |
| --- | --- |
| Calls routed through SecretGuard MCP tools (`authorize_tool_action`, `authorize_operation`, `execute_delegated_call`, `scan_path`, `eval_firewall_policy`) | Agent's **native** filesystem tools (`Read`, `Edit`, `Write`, `Glob`, `Grep`) |
| Workspace-scoped read/write capability checks | Agent's **native** shell execution (`Bash`, terminal runners) |
| Sensitive-path denial (`.env`, `.ssh`, etc.) | Direct outbound network requests made by the agent or subprocesses |
| Session, sequence, and fail-closed audit logging | Other MCP servers configured alongside SecretGuard |

**Mitigation:** Whenever your AI coding agent supports tool restriction (such as Claude Code's `--tools=` or `--disallowedTools`), disable native filesystem/shell tools so the agent must use SecretGuard MCP tools.

---

## 4. Portable Agent Integration Examples

Replace `<PATH_TO_SECRETGUARD>`, `<WORKSPACE_PATH>`, and `<AUDIT_DIR>` with your local paths. Never store API keys or tokens in MCP configs.

### Generic Stdio MCP Client (`DOCUMENTED`)

Standard MCP `2024-11-05` stdio configuration (works regardless of which LLM provider your client uses):

```json
{
  "mcpServers": {
    "secretguard": {
      "command": "<PATH_TO_SECRETGUARD>",
      "args": [
        "mcp",
        "--workspace",
        "<WORKSPACE_PATH>",
        "--allow-read"
      ],
      "env": {
        "SECRETGUARD_DIR": "<AUDIT_DIR>"
      }
    }
  }
}
```

### Claude Code (`VERIFIED`)

Verified end-to-end with Claude Code (`2.1.332`) using strict, isolated project-level MCP flags without modifying global user settings:

1. Save the JSON above as `secretguard-mcp.json`.
2. Run Claude Code with native built-in tools disabled (`--tools=`) and strict MCP isolation (`--strict-mcp-config`):
   - **Linux / macOS:**
     ```sh
     claude -p \
       --strict-mcp-config \
       --mcp-config ./secretguard-mcp.json \
       --tools="" \
       --allowedTools "mcp__secretguard__*" \
       "Use get_security_posture, then scan_path on <WORKSPACE_PATH>/app.rs and <WORKSPACE_PATH>/.env."
     ```
   - **Windows (PowerShell):**
     ```powershell
     "Use get_security_posture, then scan_path on <WORKSPACE_PATH>\app.rs and <WORKSPACE_PATH>\.env." | `
       claude -p --strict-mcp-config --mcp-config .\secretguard-mcp.json --tools= --allowedTools "mcp__secretguard__*"
     ```
   *(In PowerShell, `--tools=` avoids empty-argument stripping that occurs with `--tools ""`.)*

### Cline (`DOCUMENTED — NOT VERIFIED`)

Cline supports stdio `mcpServers` in its VS Code MCP settings (`cline_mcp_settings.json`) using the same JSON structure shown in the Generic Stdio example above.
- **Caveat:** Cline was not installed on the verification host (`NOT VERIFIED` live). If Cline's built-in file/command tools remain enabled, Cline can still bypass SecretGuard unless native tool approvals are disabled or restricted.

### Cursor (`VERIFIED` — Tested on Windows against `v1.0.0-rc.1`)

Verified live in Cursor (`~/.cursor/mcp.json`) using the Generic Stdio JSON template above against `v1.0.0-rc.1`:
- Verified stdio `initialize` / `tools/list`, disconnect & reconnect lifecycle, fail-closed rejection when `SECRETGUARD_DIR` has overly permissive Windows ACLs, `get_security_posture`, allowed workspace scans with `[REDACTED]` masking, `deny-sensitive-path` (`.env`), `deny-path-traversal` (`..\..\..\Windows\win.ini`), and `audit-ledger verify` with zero raw secret leakage.
- **Limitation:** Cursor's built-in file/terminal tools remain outside SecretGuard unless separately restricted in Cursor settings.

### Claude Desktop (`VERIFIED` — Tested on Windows against `v1.0.0-rc.1`)

Verified live in Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json` on Windows) using the Generic Stdio JSON template above against `v1.0.0-rc.1`:
- After modifying `claude_desktop_config.json`, fully quit Claude Desktop from the system tray and reopen it so the updated stdio configuration is loaded.
- Verified `get_security_posture`, allowed workspace scans with `[REDACTED]` masking, `deny-sensitive-path` (`.env`), `deny-path-traversal`, and `audit-ledger verify` with zero raw secret leakage.

### Devin Desktop (formerly Windsurf) (`VERIFIED` — Tested executable `Devin.exe` on Windows against `v1.0.0-rc.1`)

Verified live in **Devin Desktop** (`Devin.exe`, `%APPDATA%\devin\mcp_config.json` on Windows) using the Generic Stdio JSON template above against `v1.0.0-rc.1`:
- Verified `McpGatewayService` startup, `get_security_posture`, allowed workspace scans with `[REDACTED]` masking, `deny-sensitive-path` (`.env`), `deny-path-traversal`, and `audit-ledger verify` with zero raw secret leakage.
- **Scope Note:** This verifies compatibility with the tested `Devin.exe` desktop distribution; it does not establish compatibility with every Windsurf/Devin release or platform, and live IDE integration acceptance is **not** an independent external security audit.

### Published `v1.0.2` CLI, Stdio MCP & Broker IPC Verification (`VERIFIED` — Windows 11 & WSL2 Ubuntu)

Verified using the published `v1.0.2` release binaries (`secretguard-x86_64-pc-windows-msvc.zip` on Windows 11 outside restricted AppContainer sandboxes and `secretguard-x86_64-unknown-linux-gnu.tar.gz` on WSL2 Ubuntu):
- Verified `initialize` (`serverInfo.version: "1.0.2"`), OS kernel peer-PID broker IPC authentication, `get_security_posture`, `scan_path` (`clean.rs` and `[REDACTED]` AWS key masking on `synthetic_leak.txt`), `deny-sensitive-path` (`.env`), `deny-path-traversal`, and `audit-ledger verify` (`5` records intact).
- **Distinction:** This verifies the `v1.0.2` MCP stdio gateway and broker IPC protocol directly; live desktop IDE UI integration for Cursor, Claude Desktop, and Devin Desktop remains at the `v1.0.0-rc.1` baseline noted above.

### NVIDIA OpenShell (`DOCUMENTED — NOT VERIFIED`)

SecretGuard is intended to operate as a complementary layer alongside **NVIDIA OpenShell**, without duplicating OpenShell's runtime isolation:
- **OpenShell:** Provides agent runtime isolation, filesystem/process restrictions, network policy enforcement, credential mediation, and policy verification.
- **SecretGuard:** Provides MCP tool authorization, deterministic secret detection and redaction, local security policy controls, and tamper-evident SHA-256 audit records over `stdio`.
- **Combined Use:** Potentially complementary layers, subject to explicit configuration and end-to-end compatibility testing.
- **Proposed Integration Pattern (Unverified):** Launch `secretguard mcp --workspace <WORKSPACE_PATH> --allow-read` inside or alongside the OpenShell-managed agent environment using the Generic Stdio MCP configuration above. The workspace and `SECRETGUARD_DIR` must be accessible under OpenShell's filesystem policy, and the required local IPC must be permitted.
- **Caveat (`NOT VERIFIED`):** End-to-end compatibility and runtime placement against an actual NVIDIA OpenShell environment have not yet been tested; kernel-level sandboxing and OpenShell policy enforcement remain OpenShell's responsibility.

---

## 5. Step-by-Step Setup & Verification

1. **Build or install SecretGuard:**
   ```sh
   cargo build --release
   ```
   Binary path: `./target/release/secretguard` (Linux/macOS) or `.\target\release\secretguard.exe` (Windows).
2. **Choose a workspace and capability profile:** Start with `--workspace <WORKSPACE_PATH> --allow-read` (add `--allow-write` only when write authorization is needed).
3. **Configure your MCP client** using the JSON template above (optionally set `SECRETGUARD_DIR` to isolate audit logs per project/test).
4. **Verify MCP connectivity:** Have your agent call `get_security_posture` (or `authenticate_client`).
5. **Verify authorization:** Test `scan_path` on a harmless source file (expected: `AllowDelegated`) and on `.env` (expected: `Deny:[deny-sensitive-path]`).
6. **Verify tamper-evident audit integrity:**
   - **Linux / macOS:**
     ```sh
     SECRETGUARD_DIR="<AUDIT_DIR>" secretguard audit-ledger verify
     ```
   - **Windows (PowerShell):**
     ```powershell
     $env:SECRETGUARD_DIR = "<AUDIT_DIR>"
     secretguard.exe audit-ledger verify
     ```
   Expected output: `Audit Ledger Integrity Verified: <N> records intact`.

---

## 6. Operational Limits & Security Guarantees

- **Sequential JSON-RPC Processing:** `run_mcp_server_with_state` processes stdio JSON-RPC requests sequentially in arrival order so `McpGatewayState::next_sequence()` maintains monotonic sequence ordering for `AgentSessionManager` replay protection.
- **Session-Validated `get_security_posture`:** `get_security_posture` validates the active session against `AgentSessionManager` (including revocation, expiration, peer PID, and sequence) and fails closed on poisoned locks.
- **`scan_path` Resource Bounds & Truncation Reporting:** Directory scans enforce `MAX_SCAN_DEPTH` (`32`), `MAX_SCAN_FILES` (`5,000`), `MAX_SCAN_DIRS` (`1,000`), and `MAX_DIR_ENTRIES` (`10,000`). Responses always include a top-level `"truncated"` boolean, keep `"warnings"` separate from `"findings"`, and count `"leaks_found"` strictly over secret findings. Multiline private-key PEM blocks are detected while preserving same-line non-PEM secrets.
