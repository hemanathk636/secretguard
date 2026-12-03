# SecretGuard System Architecture

> **Positioning:** SecretGuard is an independent, local-first, provider-neutral security control plane for developer terminals, encrypted secret storage, and AI coding agents. It complements native AI provider sandboxing rather than replacing OS-level containment.

---

## 1. High-Level Control Plane

SecretGuard operates across three core pillars plus an authenticated local dashboard backend:

1. **Runtime Shield (`shield`, `firewall`, `ghost`, `clipboard`):** Shell pre-exec hooks (`zsh`, `bash`, `fish`, `nushell`, `powershell`), streaming child-output sanitization (`StreamSanitizer`), Ghost Token virtualization, clipboard auto-clear, and command firewall evaluation.
2. **Encrypted Vault & Keystore (`vault`, `mesh`, `canary`):** AES-256-GCM + Argon2id (`64 MiB`, `t=3`, `p=1`, 16-byte `OsRng` salt, 38-byte AAD-authenticated v4 header) / HKDF-SHA256 local keystore (`$HOME/.secretguard` or `%USERPROFILE%\.secretguard`, overrideable via `SECRETGUARD_DIR`, with read-only legacy v3 HKDF compatibility upgraded to v4 on save), atomic file replacement, and P2P team key sharing.
3. **AI Agent & MCP Security Gateway (`identity`, `agent_session`, `mcp`, `ipc`, `tool_auth`, `workspace_fs`, `broker`, `policy`, `audit`):** Cooperative protocol-level mediation for AI coding agents and MCP clients:

```text
  AI Agent / MCP Client (stdio JSON-RPC)
                 │
                 ▼
       [ mcp.rs (McpGatewayState) ]
       • 64 KiB bounded line reader (MAX_MCP_LINE_BYTES)
       • Sequential JSON-RPC processing & monotonic next_sequence()
       • Workspace-bounded scan_path (MAX_SCAN_DEPTH/FILES/DIRS/DIR_ENTRIES)
                 │
                 ▼
       [ ipc.rs (IpcServer / Local Loopback) ]
       • 64 KiB bounded request frames
       • Fixed-digest SHA-256 + constant_time_eq bearer token auth
       • Kernel peer PID binding (Linux SO_PEERCRED, macOS UDS LOCAL_PEEREPID, Windows GetExtendedTcpTable; TCP peer PID fail-closed on macOS)
                 │
                 ▼
       [ agent_session.rs (AgentSessionManager) ]
       • CSPRNG sess_ IDs, observational process identity (PID/exe/hash/start_time)
       • Idle & max-lifetime TTLs, revocation tombstones, replay/sequence checks
       • Fail-closed LockPoisoned handling
                 │
                 ▼
       [ tool_auth.rs (ToolAuthorizationEngine) & workspace_fs.rs ]
       • Deny-first policy evaluation (file read/write, shell, network SSRF/DNS)
       • Explicit deny paths & sensitive paths (.ssh, .aws, .git/hooks, .secretguard)
       • TOCTOU-resistant safe-open: Unix openat(O_NOFOLLOW|O_CLOEXEC) / Windows handle anchoring
                 │
                 ▼
       [ broker.rs, firewall.rs & audit.rs ]
       • Mandatory audit-before-exec in firewall wrapper mode
       • Sanitized command metadata (prog=<cmd>)
       • Tamper-evident HMAC-SHA256 hash-chained AuditLedger
```

---

## 2. Cooperative Gateway Boundary vs. OS-Level Sandboxing

- **Protocol-Level Mediation Only:** SecretGuard's MCP gateway (`mcp.rs`), IPC server (`ipc.rs`), and `ToolAuthorizationEngine` (`tool_auth.rs`) enforce **cooperative** authorization at the MCP/IPC boundary. They are **not** an OS-level kernel sandbox.
- **Native Tool Bypass:** If an AI agent has direct OS-level tools (e.g., native bash, file read/write, or direct syscalls) enabled outside SecretGuard's MCP/wrapper path, those tools can bypass SecretGuard unless separately restricted by the host environment or OS sandbox.
- **Complementary Design:** SecretGuard is designed to run alongside native provider sandboxes (e.g., Claude Code, OpenAI Codex, IDE sandboxes) to provide provider-independent policy enforcement, secret detection/redaction, encrypted vault mediation, and unified tamper-evident audit logging.

---

## 3. Key Architectural Guarantees & Assumptions

- **Sequential MCP Processing (`src/mcp.rs`):** `run_mcp_server_with_state` processes stdio JSON-RPC requests sequentially in arrival order so `McpGatewayState::next_sequence()` allocates monotonic sequence numbers without out-of-order `ReplayDetected` rejections. Concurrent request handling on a shared `McpGatewayState` would require synchronized sequence allocation and validation.
- **Fail-Closed Poisoned Locks:** Security-critical locks in `agent_session.rs` (`AgentSessionError::LockPoisoned`), `tool_auth.rs` (`ToolAuthError::LockPoisoned`), `broker.rs` (`AuthorizationDecision::Deny`), `mcp.rs` (`isError: true`), and `dashboard.rs` (`HTTP 503 Service Unavailable`) fail closed rather than recovering potentially torn state.
- **Authenticated Local Dashboard Backend (`src/dashboard.rs`):** Phase 7 backend APIs (`/api/auth/bootstrap`, `/api/auth/session`, `/api/auth/logout`, `/api/status`, `/api/scan`) are implemented with single-use bootstrap token redemption (fixed-digest SHA-256 + `constant_time_eq`), `HttpOnly; SameSite=Strict` session cookies, and fixed-digest CSRF validation. *(The full Futuristic Security Command Center UI is planned for Stage 4, Phases 22–32.)*
- **Workspace Safe-Open (`src/workspace_fs.rs`):**
  - **Unix:** Descriptor-relative `openat` with `O_NOFOLLOW | O_CLOEXEC` (and `O_NONBLOCK` on child opens), `fdopendir` enumeration, and `fstat` verification.
  - **Windows:** Ancestor directory handle anchoring without `FILE_SHARE_DELETE`, `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFileType == FILE_TYPE_DISK`, `FILE_ATTRIBUTE_REPARSE_POINT` / `FILE_ATTRIBUTE_DEVICE` rejection, and component validation rejecting NTFS ADS (`:`), trailing dots/spaces, NUL bytes, and DOS reserved device names.
  - **Residual Limitations:** Same-filesystem/volume hardlinks are not blocked by `O_NOFOLLOW` or `FILE_ATTRIBUTE_REPARSE_POINT`; Unix `openat` does not enforce `st_dev` / `RESOLVE_NO_XDEV` across pre-existing mount points; Windows `list_child_names_bounded` uses `fs::read_dir` while ancestor handles are locked.
