//! Authenticated Local IPC Protocol & Service for SecretGuard
//!
//! Provides a secure, zero-trust inter-process communication protocol connecting:
//! - IDE extensions (VS Code, Cursor, Windsurf)
//! - Autonomous AI agents (Claude Code, Aider, Copilot, Cline)
//! - MCP servers and gateway daemons
//! - Local Security Broker (`src/broker.rs`)
//!
//! Security Properties:
//! - Authenticated sessions via ephemeral CSPRNG bearer tokens saved at 0o600
//! - Automatic caller identity verification (`IdentityContext`)
//! - Strict session registry with TTL expiry and peer validation
//! - Real loopback socket IPC transport
//! - All operations logged to tamper-evident audit ledger

use crate::agent_session::{
    AgentIdentity, AgentSessionError, AgentSessionManager, SessionLimits, SessionValidationContext,
};
use crate::broker::SecurityBroker;
use crate::identity::{IdentityContext, RequesterType};
use crate::policy::{AuthorizationDecision, OperationRequest, OperationType};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum allowed IPC JSON request line size (64 KiB) to prevent memory exhaustion DoS
const MAX_IPC_REQUEST_BYTES: usize = 64 * 1024;
/// Per-connection IPC read/write timeout in seconds to prevent slow-client blocking DoS
const IPC_IO_TIMEOUT_SECS: u64 = 5;
pub const IPC_AUTH_HANDSHAKE_TIMEOUT_SECS: u64 = 15;
/// Fixed worker pool thread count shared across every IPC listener
const IPC_WORKER_POOL_SIZE: usize = 16;
/// Fixed bounded queue capacity for pending accepted IPC connections
const IPC_QUEUE_CAPACITY: usize = 16;
/// Short absolute deadline for busy-rejection responses written on the accept loop
const IPC_REJECT_WRITE_TIMEOUT_MS: u64 = 100;
/// Fallback valid JSON error frame emitted if serde_json serialization ever fails
const IPC_SERIALIZATION_ERROR_FRAME: &str =
    "{\"Error\":{\"code\":-32603,\"message\":\"Internal IPC response serialization failed.\"}}\n";

fn serialize_ipc_frame(msg: &IpcMessage) -> String {
    match serde_json::to_string(msg) {
        Ok(mut json) => {
            json.push('\n');
            json
        }
        Err(_) => IPC_SERIALIZATION_ERROR_FRAME.to_string(),
    }
}

/// IPC Message payload exchange
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcMessage {
    /// Initial client handshake authenticating against the broker
    Authenticate {
        token: String,
        client_name: String,
        pid: u32,
    },
    /// Response to handshake
    AuthenticateResponse {
        authenticated: bool,
        session_id: String,
        message: String,
    },
    /// Request authorization evaluation for an operation
    AuthorizeRequest {
        session_id: String,
        credential_name: String,
        operation: String,
        target_resource: String,
        #[serde(default)]
        sequence: Option<u64>,
    },
    /// Authorization decision returned by the broker
    AuthorizeResponse {
        decision: String,
        allowed: bool,
        audit_sequence: u64,
        details: Option<String>,
    },
    /// Request delegated execution (broker executes call, scrubs secrets, returns result)
    DelegatedCallRequest {
        session_id: String,
        credential_name: String,
        operation: String,
        target_resource: String,
        #[serde(default)]
        sequence: Option<u64>,
    },
    /// Delegated execution response with masked/scrubbed secrets
    DelegatedCallResponse {
        status_code: u16,
        body: Vec<u8>,
        scrubbed_count: usize,
        audit_sequence: u64,
    },
    /// Request structured tool-call authorization bound to an agent session
    ToolAuthorizeRequest {
        session_id: String,
        sequence: u64,
        action: crate::tool_auth::ToolAction,
    },
    /// Structured tool-call authorization decision returned by the broker
    ToolAuthorizeResponse {
        allowed: bool,
        decision: String,
        action_category: String,
        rule_id: String,
        audit_sequence: u64,
        details: Option<String>,
    },
    /// Error message
    Error { code: i32, message: String },
}

/// Active authenticated session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedSession {
    pub session_id: String,
    pub client_name: String,
    pub pid: u32,
    pub requester_type: RequesterType,
    pub executable_path: Option<std::path::PathBuf>,
    pub binary_hash: Option<String>,
    pub established_at: u64,
    pub last_active_at: u64,
}

/// IPC Server managing authenticated sessions and IPC transport
pub struct IpcServer {
    pub broker: SecurityBroker,
    pub expected_token: String,
    pub agent_sessions: Arc<AgentSessionManager>,
    pub tool_auth: Arc<crate::tool_auth::ToolAuthorizationEngine>,
    configured_workspace: Option<std::path::PathBuf>,
}

impl Default for IpcServer {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcServer {
    pub fn try_new() -> Result<Self, String> {
        Self::try_new_with_limits(SessionLimits::default())
    }

    pub fn try_new_with_limits(limits: SessionLimits) -> Result<Self, String> {
        Self::try_new_with_workspace(limits, None)
    }

    /// Creates an IPC server bound to an optional explicit trusted workspace root.
    ///
    /// Precedence:
    /// 1. Explicit `workspace` argument (`Some(...)`)
    /// 2. `SECRETGUARD_WORKSPACE` environment variable (if set)
    /// 3. Startup/peer `working_dir` at session creation
    ///
    /// All configured roots are canonicalized and validated against broad-root rules
    /// fail-closed before the server accepts sessions.
    pub fn try_new_with_workspace(
        limits: SessionLimits,
        workspace: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        Self::try_new_with_config(limits, workspace, None)
    }

    /// Creates an IPC server bound to an optional explicit trusted workspace root
    /// and an optional explicit default `SessionCapability` for tool authorization.
    ///
    /// When `default_capability` is `None`, `ToolAuthPolicy::default()` (deny-all) is
    /// used unless `SECRETGUARD_MCP_ALLOW_READ` / `SECRETGUARD_MCP_ALLOW_WRITE` are
    /// explicitly set to `"1"` or `"true"`. Any invalid boolean value fails closed.
    /// Shell execution and network egress always remain disabled by default.
    pub fn try_new_with_config(
        limits: SessionLimits,
        workspace: Option<std::path::PathBuf>,
        default_capability: Option<crate::tool_auth::SessionCapability>,
    ) -> Result<Self, String> {
        let configured_workspace = match workspace {
            Some(ws) => Some(
                crate::agent_session::validate_trusted_workspace_root(&ws).map_err(|e| {
                    format!(
                        "Security Fail-Closed: Invalid configured workspace root ({})",
                        e
                    )
                })?,
            ),
            None => match std::env::var_os("SECRETGUARD_WORKSPACE") {
                Some(env_ws) => {
                    if env_ws.is_empty() {
                        return Err(
                            "Security Fail-Closed: SECRETGUARD_WORKSPACE is set but empty."
                                .to_string(),
                        );
                    }
                    Some(
                        crate::agent_session::validate_trusted_workspace_root(
                            std::path::Path::new(&env_ws),
                        )
                        .map_err(|e| {
                            format!(
                                "Security Fail-Closed: Invalid SECRETGUARD_WORKSPACE ({})",
                                e
                            )
                        })?,
                    )
                }
                None => None,
            },
        };

        let expected_token = Self::get_or_create_token()
            .map_err(|e| format!("Security Fail-Closed: Cannot derive IPC token: {}", e))?;

        let broker = SecurityBroker::try_new()
            .map_err(|e| format!("Security Fail-Closed: Cannot initialize broker: {}", e))?;

        let agent_sessions = Arc::new(AgentSessionManager::new(limits));
        let tool_auth_policy = crate::tool_auth::ToolAuthPolicy {
            default_capability: match default_capability {
                Some(cap) => cap,
                None => parse_mcp_env_capabilities()?,
            },
            ..Default::default()
        };
        let audit_path = Some(crate::audit::AuditLedger::get_default_path());
        let tool_auth = Arc::new(crate::tool_auth::ToolAuthorizationEngine::new(
            Arc::clone(&agent_sessions),
            tool_auth_policy,
            audit_path,
        ));

        Ok(Self {
            broker,
            expected_token,
            agent_sessions,
            tool_auth,
            configured_workspace,
        })
    }

    /// Returns the server's explicitly configured canonical workspace root, if any.
    pub fn configured_workspace(&self) -> Option<&std::path::Path> {
        self.configured_workspace.as_deref()
    }

    /// Sets or replaces the `ToolAuthorizationEngine` and synchronizes the shared `AgentSessionManager`.
    pub fn with_tool_auth(
        mut self,
        tool_auth: Arc<crate::tool_auth::ToolAuthorizationEngine>,
    ) -> Self {
        self.agent_sessions = Arc::clone(tool_auth.sessions());
        self.tool_auth = tool_auth;
        self
    }

    pub fn new() -> Self {
        Self::try_new().unwrap_or_else(|e| {
            eprintln!("CRITICAL IPC FAILURE: {}", e);
            panic!("{}", e);
        })
    }

    /// Derives or creates local IPC authentication token stored securely in .secretguard/ipc.token (0o600).
    /// Uses an in-process mutex plus atomic staging (`create_secure_file_exclusive` + `sync_all` + `hard_link`)
    /// so concurrent threads/processes never observe an empty or partially written token and never overwrite
    /// an existing token.
    pub fn get_or_create_token() -> Result<String, std::io::Error> {
        static TOKEN_INIT_LOCK: Mutex<()> = Mutex::new(());
        static TOKEN_STAGE_SEQ: AtomicUsize = AtomicUsize::new(1);

        let _init_guard = TOKEN_INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let dir = crate::vault::get_vault_dir().map_err(std::io::Error::other)?;
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        crate::vault::validate_secure_path(&dir, false)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;

        let token_path = dir.join("ipc.token");

        if let Some(existing) = Self::read_verified_token(&token_path)? {
            return Ok(existing);
        }

        // Generate 32-byte secure CSPRNG token
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let hex_str: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        let token = format!("sg_ipc_{}", hex_str);

        #[cfg(unix)]
        {
            // Stage into a unique private file (0o600, O_CREAT | O_EXCL | O_NOFOLLOW) and sync
            // before atomically linking to `ipc.token` so peers never see a partial/empty file.
            let seq = TOKEN_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let staging_path = dir.join(format!("ipc.token.tmp.{}.{}", std::process::id(), seq));
            struct StagingCleanup<'a>(&'a Path);
            impl Drop for StagingCleanup<'_> {
                fn drop(&mut self) {
                    let _ = fs::remove_file(self.0);
                }
            }
            let _staging_cleanup = StagingCleanup(&staging_path);

            {
                let mut file = crate::vault::create_secure_file_exclusive(&staging_path, 0o600)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
                file.write_all(token.as_bytes())?;
                file.sync_all()?;
            }

            match fs::hard_link(&staging_path, &token_path) {
                Ok(()) => Ok(token),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    Self::retry_read_competing_token(&token_path)
                }
                Err(e) => Err(e),
            }
        }

        #[cfg(windows)]
        {
            let _ = &TOKEN_STAGE_SEQ;
            match crate::vault::create_secure_file_exclusive(&token_path, 0o600) {
                Ok(mut file) => {
                    file.write_all(token.as_bytes())?;
                    file.sync_all()?;
                    Ok(token)
                }
                Err(err_msg) => {
                    if Self::is_windows_already_exists_error(&err_msg) {
                        Self::retry_read_competing_token(&token_path)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            err_msg,
                        ))
                    }
                }
            }
        }
    }

    #[cfg(any(windows, test))]
    fn is_windows_already_exists_error(err_msg: &str) -> bool {
        let lower = err_msg.to_ascii_lowercase();
        lower.contains("win32 error: 80")
            || lower.contains("win32 error: 183")
            || lower.contains("already exists")
            || lower.contains("os error 80")
            || lower.contains("os error 183")
    }

    fn retry_read_competing_token(token_path: &Path) -> Result<String, std::io::Error> {
        // Another process created/published `ipc.token` first; retry briefly in case it is
        // flushing contents, and strictly validate (never overwrite an invalid/insecure token).
        for attempt in 0..5 {
            match Self::read_verified_token(token_path) {
                Ok(Some(existing)) => return Ok(existing),
                Ok(None) | Err(_) if attempt < 4 => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
                Ok(None) => break,
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Security Error: Competing IPC token could not be verified after AlreadyExists.",
        ))
    }

    fn read_verified_token(token_path: &Path) -> Result<Option<String>, std::io::Error> {
        // On Unix, reject an existing token file if its permissions were ever overly permissive,
        // because another local user could already have read the token before tightening.
        #[cfg(unix)]
        if let Ok(meta) = fs::symlink_metadata(token_path) {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Security Error: IPC token path is an untrusted symlink!",
                ));
            }
            if !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Security Error: IPC token path is not a regular file!",
                ));
            }
            let active_uid = unsafe { libc::getuid() };
            if meta.uid() != active_uid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Security Error: IPC token file is not owned by the active user!",
                ));
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "Security Error: Existing IPC token '{}' has insecure permissions ({:o}); refusing potentially exposed token.",
                        token_path.display(),
                        meta.permissions().mode() & 0o777
                    ),
                ));
            }
        }

        if let Some(file) = crate::vault::open_secure_file_for_read(token_path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?
        {
            let mut content = String::new();
            file.take(256).read_to_string(&mut content)?;
            let trimmed = content.trim();
            if trimmed.len() >= 32
                && !trimmed.chars().any(char::is_whitespace)
                && trimmed.is_ascii()
            {
                return Ok(Some(trimmed.to_string()));
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Security Error: Existing IPC token is malformed or too short.",
            ));
        }

        Ok(None)
    }

    /// Validates an active session ID against the bounded `AgentSessionManager`.
    pub fn validate_session(&self, session_id: &str) -> Result<AuthenticatedSession, String> {
        self.validate_session_with_peer(session_id, None)
    }

    /// Validates an active session ID with optional kernel-verified peer PID binding.
    pub fn validate_session_with_peer(
        &self,
        session_id: &str,
        peer_pid: Option<u32>,
    ) -> Result<AuthenticatedSession, String> {
        self.validate_session_with_peer_and_sequence(session_id, peer_pid, None)
    }

    /// Validates an active session ID with optional peer PID binding and monotonic sequence validation.
    pub fn validate_session_with_peer_and_sequence(
        &self,
        session_id: &str,
        peer_pid: Option<u32>,
        sequence: Option<u64>,
    ) -> Result<AuthenticatedSession, String> {
        let ctx = SessionValidationContext {
            observed_peer_pid: peer_pid,
            verify_live_process: true,
            sequence,
            ..Default::default()
        };

        match self.agent_sessions.validate_session(session_id, &ctx) {
            Ok(agent_sess) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Ok(AuthenticatedSession {
                    session_id: agent_sess.session_id().to_string(),
                    client_name: agent_sess.identity.executable_name.clone(),
                    pid: agent_sess.identity.pid,
                    requester_type: agent_sess.identity.requester_type,
                    executable_path: agent_sess.identity.executable_path.clone(),
                    binary_hash: agent_sess.identity.binary_hash.clone(),
                    established_at: agent_sess.created_at_epoch,
                    last_active_at: now,
                })
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Immediately revokes an active session by ID.
    pub fn revoke_session(&self, session_id: &str, reason: &str) -> Result<(), AgentSessionError> {
        self.agent_sessions.revoke_session(session_id, reason)
    }

    /// Processes an incoming IPC message and returns the response
    pub fn handle_message(&self, msg: &IpcMessage) -> IpcMessage {
        self.handle_message_with_peer(msg, None)
    }

    /// Processes an incoming IPC message with kernel-verified peer PID validation
    pub fn handle_message_with_peer(&self, msg: &IpcMessage, peer_pid: Option<u32>) -> IpcMessage {
        match msg {
            IpcMessage::Authenticate {
                token,
                client_name: _client_name,
                pid,
            } => {
                let cand_digest = sha2::Sha256::digest(token.as_bytes());
                let exp_digest = sha2::Sha256::digest(self.expected_token.as_bytes());
                if !crate::constant_time_eq(&cand_digest, &exp_digest) {
                    return IpcMessage::AuthenticateResponse {
                        authenticated: false,
                        session_id: String::new(),
                        message: "Invalid IPC authentication token.".to_string(),
                    };
                }

                // Verify that client-claimed PID matches OS kernel peer PID to block spoofing
                let effective_pid = match peer_pid {
                    Some(os_pid) => {
                        if *pid != 0 && *pid != os_pid {
                            return IpcMessage::AuthenticateResponse {
                                authenticated: false,
                                session_id: String::new(),
                                message: format!(
                                    "Security Violation: PID spoofing detected! Claimed PID {} does not match kernel peer PID {}.",
                                    pid, os_pid
                                ),
                            };
                        }
                        os_pid
                    }
                    None => {
                        // Fail closed: Reject authentication when OS peer identity cannot be verified by kernel
                        return IpcMessage::AuthenticateResponse {
                            authenticated: false,
                            session_id: String::new(),
                            message: "Security Violation: Peer process identity unverified by OS kernel. Authentication rejected (Fail-Closed).".to_string(),
                        };
                    }
                };

                // Verify client PID through the OS kernel to prevent identity spoofing
                let verified_ident = match IdentityContext::from_pid(effective_pid) {
                    Ok(ident) => ident,
                    Err(e) => {
                        return IpcMessage::AuthenticateResponse {
                            authenticated: false,
                            session_id: String::new(),
                            message: format!(
                                "Security Violation: Kernel process verification failed for PID {} ({}).",
                                effective_pid, e
                            ),
                        };
                    }
                };

                let agent_ident = AgentIdentity::from_identity_context(&verified_ident);
                let raw_workspace = self
                    .configured_workspace
                    .clone()
                    .unwrap_or_else(|| verified_ident.working_dir.clone());
                let agent_session = match self
                    .agent_sessions
                    .create_session(agent_ident, raw_workspace)
                {
                    Ok(s) => s,
                    Err(e) => {
                        return IpcMessage::AuthenticateResponse {
                            authenticated: false,
                            session_id: String::new(),
                            message: format!("Security Violation: {}", e),
                        };
                    }
                };

                let session_id = agent_session.session_id().to_string();

                IpcMessage::AuthenticateResponse {
                    authenticated: true,
                    session_id,
                    message: format!(
                        "Authenticated as '{}' (PID {}, Trust Tier: {:?})",
                        verified_ident.executable_name, effective_pid, verified_ident.trust_tier
                    ),
                }
            }
            IpcMessage::AuthorizeRequest {
                session_id,
                credential_name,
                operation,
                target_resource,
                sequence,
            } => {
                if credential_name.trim().is_empty() {
                    return IpcMessage::Error {
                        code: -32602,
                        message: "Invalid Request: credential_name must not be empty for credential authorization.".to_string(),
                    };
                }

                let Some(verified_peer_pid) = peer_pid else {
                    return IpcMessage::Error {
                        code: -32001,
                        message: "Security Violation: Peer process identity unverified by OS kernel. Post-authentication request rejected (Fail-Closed).".to_string(),
                    };
                };

                let active_session = match self.validate_session_with_peer_and_sequence(
                    session_id,
                    Some(verified_peer_pid),
                    *sequence,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return IpcMessage::Error {
                            code: -32001,
                            message: e,
                        }
                    }
                };

                let op_type = parse_op_type(operation);
                let ident = session_to_identity(&active_session);
                let req = OperationRequest::new(ident, credential_name, op_type, target_resource);

                let decision = self.broker.authorize(&req);
                let allowed = matches!(
                    decision,
                    AuthorizationDecision::AllowDelegated | AuthorizationDecision::AllowRaw
                );
                let seq = self
                    .broker
                    .audit_ledger
                    .lock()
                    .ok()
                    .and_then(|l| l.records.last().map(|r| r.sequence_number))
                    .unwrap_or(0);

                let (dec_str, details) = match decision {
                    AuthorizationDecision::AllowDelegated => (
                        "AllowDelegated".to_string(),
                        Some("Delegated execution permitted via broker.".to_string()),
                    ),
                    AuthorizationDecision::AllowRaw => (
                        "AllowRaw".to_string(),
                        Some("Raw credential access permitted.".to_string()),
                    ),
                    AuthorizationDecision::RequireHumanApproval { prompt, .. } => {
                        ("RequireHumanApproval".to_string(), Some(prompt))
                    }
                    AuthorizationDecision::Deny { reason } => ("Deny".to_string(), Some(reason)),
                };

                IpcMessage::AuthorizeResponse {
                    decision: dec_str,
                    allowed,
                    audit_sequence: seq,
                    details,
                }
            }
            IpcMessage::DelegatedCallRequest {
                session_id,
                credential_name,
                operation,
                target_resource,
                sequence,
            } => {
                if credential_name.trim().is_empty() {
                    return IpcMessage::Error {
                        code: -32602,
                        message: "Invalid Request: credential_name must not be empty for delegated execution.".to_string(),
                    };
                }

                let Some(verified_peer_pid) = peer_pid else {
                    return IpcMessage::Error {
                        code: -32001,
                        message: "Security Violation: Peer process identity unverified by OS kernel. Post-authentication request rejected (Fail-Closed).".to_string(),
                    };
                };

                let active_session = match self.validate_session_with_peer_and_sequence(
                    session_id,
                    Some(verified_peer_pid),
                    *sequence,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return IpcMessage::Error {
                            code: -32001,
                            message: e,
                        }
                    }
                };

                let op_type = parse_op_type(operation);
                let ident = session_to_identity(&active_session);
                let req = OperationRequest::new(ident, credential_name, op_type, target_resource);

                match self.broker.execute_delegated_call(&req, None) {
                    Ok(resp) => IpcMessage::DelegatedCallResponse {
                        status_code: resp.status_code,
                        body: resp.body,
                        scrubbed_count: resp.scrubbed_tokens_count,
                        audit_sequence: resp.audit_sequence,
                    },
                    Err(e) => IpcMessage::Error {
                        code: -32003,
                        message: format!("Delegated execution failed: {}", e),
                    },
                }
            }
            IpcMessage::ToolAuthorizeRequest {
                session_id,
                sequence,
                action,
            } => {
                let Some(verified_peer_pid) = peer_pid else {
                    return IpcMessage::Error {
                        code: -32001,
                        message: "Security Violation: Peer process identity unverified by OS kernel. Post-authentication request rejected (Fail-Closed).".to_string(),
                    };
                };

                let req = crate::tool_auth::ToolAuthRequest {
                    session_id: session_id.clone(),
                    sequence: *sequence,
                    peer_pid: Some(verified_peer_pid),
                    expected_workspace: None,
                    action: action.clone(),
                };

                match self.tool_auth.authorize(&req) {
                    Ok(res) => {
                        let (decision_str, details) = match &res.decision {
                            crate::tool_auth::ToolAuthDecision::Allow => {
                                ("Allow".to_string(), None)
                            }
                            crate::tool_auth::ToolAuthDecision::Deny { reason } => {
                                ("Deny".to_string(), Some(reason.clone()))
                            }
                            crate::tool_auth::ToolAuthDecision::ApprovalRequired {
                                reason,
                                risk_level,
                            } => (
                                "ApprovalRequired".to_string(),
                                Some(format!("Risk: {}, Reason: {}", risk_level, reason)),
                            ),
                        };

                        IpcMessage::ToolAuthorizeResponse {
                            allowed: res.decision.is_allowed(),
                            decision: decision_str,
                            action_category: res.action_category,
                            rule_id: res.rule_id,
                            audit_sequence: res.audit_sequence,
                            details,
                        }
                    }
                    Err(e) => IpcMessage::Error {
                        code: -32002,
                        message: e.to_string(),
                    },
                }
            }
            _ => IpcMessage::Error {
                code: -32601,
                message: "Unsupported IPC message type.".to_string(),
            },
        }
    }

    /// Starts the authenticated IPC listener on a local loopback port in the background
    /// using a fixed-size bounded worker pool and bounded queue.
    pub fn start_background(self: Arc<Self>) -> Result<u16, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let server = Arc::clone(&self);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);

        std::thread::Builder::new()
            .name("secretguard-ipc-listener".to_string())
            .spawn(move || {
                run_bounded_ipc_pool_with_ready(
                    &server,
                    listener.incoming().flatten(),
                    process_tcp_stream,
                    Some(ready_tx),
                );
            })?;

        let _ = ready_rx.recv();
        Ok(port)
    }

    /// Runs local loopback TCP IPC transport listener with genuine OS peer verification
    /// and a fixed-size bounded worker pool.
    pub fn run_listener(&self, port: u16) -> Result<(), std::io::Error> {
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port))?;
        println!(
            "🛡️  SecretGuard Authenticated IPC Service listening on 127.0.0.1:{}",
            port
        );

        run_bounded_ipc_pool(self, listener.incoming().flatten(), process_tcp_stream);
        Ok(())
    }
}

/// Transport endpoint used by local MCP/broker clients to reach `IpcServer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcTransport {
    /// Loopback TCP port (used on Windows with OS-verified peer PID).
    Tcp(u16),
    /// Unix domain socket path (used on Linux with `SO_PEERCRED` and macOS with `LOCAL_PEEREPID`).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Uds(PathBuf),
    /// Explicitly unconfigured/disabled transport (always fails closed).
    Disabled,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
static UDS_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII guard for a per-gateway Unix domain socket inside an isolated `0700` directory.
/// Signals listener shutdown, joins the listener & scoped worker pool, and cleans up only
/// its own non-symlink socket and directory on drop.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub struct UdsGatewaySocket {
    dir: PathBuf,
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    listener_handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl UdsGatewaySocket {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for UdsGatewaySocket {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        use std::os::unix::net::UnixStream;

        self.shutdown.store(true, Ordering::Release);

        let current_uid = unsafe { libc::geteuid() };
        let valid_dir = fs::symlink_metadata(&self.dir)
            .map(|m| m.is_dir() && !m.file_type().is_symlink() && m.uid() == current_uid)
            .unwrap_or(false);

        if valid_dir {
            let valid_sock = fs::symlink_metadata(&self.socket_path)
                .map(|m| {
                    !m.file_type().is_symlink()
                        && m.file_type().is_socket()
                        && m.uid() == current_uid
                })
                .unwrap_or(false);

            if valid_sock {
                // Wake blocked accept() without polling by connecting once to our own verified socket.
                let _ = UnixStream::connect(&self.socket_path);
            }
        }

        if let Some(handle) = self.listener_handle.take() {
            let _ = handle.join();
        }

        if valid_dir {
            if let Ok(sock_meta) = fs::symlink_metadata(&self.socket_path) {
                if !sock_meta.file_type().is_symlink()
                    && sock_meta.file_type().is_socket()
                    && sock_meta.uid() == current_uid
                {
                    let _ = fs::remove_file(&self.socket_path);
                }
            }
            let _ = fs::remove_dir(&self.dir);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn create_secure_uds_dir() -> Result<PathBuf, std::io::Error> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let seq = UDS_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = format!("sg-mcp-{}-{}", std::process::id(), seq);
    let mut base = std::env::temp_dir();
    // macOS sun_path is limited to 104 bytes; fall back to /tmp if TMPDIR is unusually long
    if base.join(&leaf).join("s.sock").as_os_str().len() >= 100 {
        base = PathBuf::from("/tmp");
    }
    let dir = base.join(&leaf);
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let meta = fs::symlink_metadata(&dir)?;
    let current_uid = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != current_uid {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "Refusing insecure or non-owned UDS socket directory",
        ));
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

impl IpcServer {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    /// Starts an authenticated Unix domain socket IPC listener in a private `0700` directory
    /// with `0600` socket permissions and kernel-verified peer credentials (`SO_PEERCRED` / `LOCAL_PEEREPID`).
    pub fn start_uds_background(self: Arc<Self>) -> Result<UdsGatewaySocket, std::io::Error> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = create_secure_uds_dir()?;
        let socket_path = dir.join("s.sock");
        match fs::symlink_metadata(&socket_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                let _ = fs::remove_dir(&dir);
                return Err(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    "Unexpected pre-existing file at UDS socket path",
                ));
            }
            Err(e) => {
                let _ = fs::remove_dir(&dir);
                return Err(e);
            }
        }

        let listener = match UnixListener::bind(&socket_path) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir(&dir);
                return Err(e);
            }
        };
        if let Err(e) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&socket_path);
            let _ = fs::remove_dir(&dir);
            return Err(e);
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_iter = Arc::clone(&shutdown);
        let server = Arc::clone(&self);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);

        let listener_handle = match std::thread::Builder::new()
            .name("secretguard-uds-listener".to_string())
            .spawn(move || {
                let incoming = std::iter::from_fn(move || loop {
                    if shutdown_iter.load(Ordering::Acquire) {
                        return None;
                    }
                    match listener.accept() {
                        Ok((stream, _addr)) => {
                            if shutdown_iter.load(Ordering::Acquire) {
                                return None;
                            }
                            return Some(stream);
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => return None,
                    }
                });
                run_bounded_ipc_pool_with_ready(
                    &server,
                    incoming,
                    process_unix_stream,
                    Some(ready_tx),
                );
            }) {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&socket_path);
                let _ = fs::remove_dir(&dir);
                return Err(e);
            }
        };

        let _ = ready_rx.recv();
        Ok(UdsGatewaySocket {
            dir,
            socket_path,
            shutdown,
            listener_handle: Some(listener_handle),
        })
    }

    #[cfg(unix)]
    /// Runs local Unix domain socket IPC transport listener with kernel-verified peer credentials
    /// and a fixed-size bounded worker pool.
    pub fn run_unix_socket_listener(&self, socket_path: &Path) -> Result<(), std::io::Error> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        use std::os::unix::net::UnixListener;
        let current_uid = unsafe { libc::geteuid() };
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || !meta.file_type().is_socket()
                    || meta.uid() != current_uid
                {
                    return Err(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        "Refusing to remove symlink, non-socket, or foreign-owned UDS path",
                    ));
                }
                fs::remove_file(socket_path)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        println!(
            "🛡️  SecretGuard Authenticated Unix Socket listening on {}",
            socket_path.display()
        );

        run_bounded_ipc_pool(self, listener.incoming().flatten(), process_unix_stream);
        Ok(())
    }
}

#[cfg(unix)]
/// Processes an accepted Unix domain socket stream with read/write timeouts and kernel peer PID verification.
fn process_unix_stream(server: &IpcServer, stream: std::os::unix::net::UnixStream) {
    let timeout = Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let peer_pid = get_unix_domain_peer_pid(&stream);
    handle_ipc_stream(server, stream, peer_pid);
}

/// Processes an accepted loopback TCP stream with read/write timeouts and OS peer PID verification.
fn process_tcp_stream(server: &IpcServer, stream: TcpStream) {
    let timeout = Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    let peer_pid = match (stream.local_addr(), stream.peer_addr()) {
        (Ok(local), Ok(peer)) => {
            #[cfg(windows)]
            {
                get_tcp_peer_pid_tuple(local.port(), peer.port())
            }
            #[cfg(unix)]
            {
                get_unix_tcp_peer_pid(local.port(), peer.port())
            }
        }
        _ => None,
    };

    handle_ipc_stream(server, stream, peer_pid);
}

/// Shared bounded worker-pool dispatcher for all IPC listener transports.
/// Guarantees fixed worker thread count, bounded queue capacity, leak-free RAII connection
/// accounting, and safe non-blocking rejection when capacity is exceeded.
fn run_bounded_ipc_pool<S, I, F>(server: &IpcServer, incoming: I, handler: F)
where
    S: Read + DeadlineWrite + Send,
    I: Iterator<Item = S>,
    F: Fn(&IpcServer, S) + Sync,
{
    run_bounded_ipc_pool_with_ready(server, incoming, handler, None);
}

fn run_bounded_ipc_pool_with_ready<S, I, F>(
    server: &IpcServer,
    incoming: I,
    handler: F,
    ready: Option<mpsc::SyncSender<()>>,
) where
    S: Read + DeadlineWrite + Send,
    I: Iterator<Item = S>,
    F: Fn(&IpcServer, S) + Sync,
{
    let (tx, rx) = mpsc::sync_channel::<S>(IPC_QUEUE_CAPACITY);
    let rx = Arc::new(Mutex::new(rx));
    let active_connections = Arc::new(AtomicUsize::new(0));
    let handler_ref = &handler;

    std::thread::scope(|scope| {
        let (worker_ready_tx, worker_ready_rx) = mpsc::sync_channel::<()>(IPC_WORKER_POOL_SIZE);
        let mut spawned_workers = 0usize;
        for worker_id in 0..IPC_WORKER_POOL_SIZE {
            let rx_clone = Arc::clone(&rx);
            let active_clone = Arc::clone(&active_connections);
            let worker_tx = worker_ready_tx.clone();
            if std::thread::Builder::new()
                .name(format!("secretguard-ipc-worker-{}", worker_id))
                .spawn_scoped(scope, move || {
                    struct ConnGuard(Arc<AtomicUsize>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }

                    let _ = worker_tx.send(());

                    loop {
                        let stream = {
                            let guard = match rx_clone.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            match guard.recv() {
                                Ok(s) => s,
                                Err(_) => break,
                            }
                        };

                        active_clone.fetch_add(1, Ordering::AcqRel);
                        let _conn_guard = ConnGuard(Arc::clone(&active_clone));
                        handler_ref(server, stream);
                    }
                })
                .is_ok()
            {
                spawned_workers += 1;
            }
        }
        drop(worker_ready_tx);
        for _ in 0..spawned_workers {
            let _ = worker_ready_rx.recv();
        }

        if let Some(tx_ready) = ready {
            let _ = tx_ready.send(());
        }

        for stream in incoming {
            if let Err(
                mpsc::TrySendError::Full(mut rejected)
                | mpsc::TrySendError::Disconnected(mut rejected),
            ) = tx.try_send(stream)
            {
                let err_msg = IpcMessage::Error {
                    code: -32000,
                    message: "Server busy: IPC worker pool capacity exceeded.".to_string(),
                };
                let frame = serialize_ipc_frame(&err_msg);
                let reject_deadline =
                    Instant::now() + Duration::from_millis(IPC_REJECT_WRITE_TIMEOUT_MS);
                let _ = write_all_with_deadline(&mut rejected, frame.as_bytes(), reject_deadline);
            }
        }
        drop(tx);
    });
}

trait DeadlineRead: Read {
    fn wait_and_read(&mut self, buf: &mut [u8], remaining: Duration) -> std::io::Result<usize>;
}

impl DeadlineRead for TcpStream {
    fn wait_and_read(&mut self, buf: &mut [u8], remaining: Duration) -> std::io::Result<usize> {
        self.set_read_timeout(Some(remaining))?;
        self.read(buf)
    }
}

#[cfg(unix)]
impl DeadlineRead for std::os::unix::net::UnixStream {
    fn wait_and_read(&mut self, buf: &mut [u8], remaining: Duration) -> std::io::Result<usize> {
        use std::os::unix::io::AsRawFd;

        // Socket-state contract: UnixStream is intentionally kept in non-blocking mode for the
        // entire lifetime of the connection after entering DeadlineRead/DeadlineWrite. macOS XNU
        // can reject SO_RCVTIMEO/SO_SNDTIMEO via setsockopt with EINVAL (os error 22) on Unix domain
        // sockets; poll(2) + non-blocking read/write enforces deterministic absolute deadlines.
        self.set_nonblocking(true)?;
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };

        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC request deadline exceeded",
            ));
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "IPC socket descriptor invalid",
            ));
        }
        match self.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "Spurious poll wakeup",
            )),
            Err(e) => Err(e),
        }
    }
}

trait DeadlineWrite: Write {
    fn wait_and_write(&mut self, buf: &[u8], remaining: Duration) -> std::io::Result<usize>;
}

impl DeadlineWrite for TcpStream {
    fn wait_and_write(&mut self, buf: &[u8], remaining: Duration) -> std::io::Result<usize> {
        self.set_write_timeout(Some(remaining))?;
        self.write(buf)
    }
}

#[cfg(unix)]
impl DeadlineWrite for std::os::unix::net::UnixStream {
    fn wait_and_write(&mut self, buf: &[u8], remaining: Duration) -> std::io::Result<usize> {
        use std::os::unix::io::AsRawFd;

        // Socket-state contract: keep UnixStream non-blocking and drive writes via poll(POLLOUT)
        // so partial writes, backpressure, and disconnects respect the absolute deadline on both
        // Linux and macOS (avoiding XNU SO_SNDTIMEO EINVAL and silent WouldBlock truncation).
        self.set_nonblocking(true)?;
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };

        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if rc == 0 {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC write deadline exceeded",
            ));
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "IPC socket descriptor invalid",
            ));
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP)) != 0
            && (pfd.revents & libc::POLLOUT) == 0
        {
            return Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "IPC peer disconnected",
            ));
        }
        match self.write(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "Spurious poll wakeup",
            )),
            Err(e) => Err(e),
        }
    }
}

/// Writes an entire IPC frame while enforcing a single absolute `deadline` that is never reset
/// on partial writes, spurious `WouldBlock`, or `EINTR` wakeups.
fn write_all_with_deadline<W: DeadlineWrite>(
    writer: &mut W,
    data: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC write deadline exceeded",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC write deadline exceeded",
            ));
        }

        match writer.wait_and_write(&data[written..], remaining) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "Failed to write complete IPC frame",
                ));
            }
            Ok(n) => {
                written += n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "IPC write deadline exceeded",
                ));
            }
            Err(e) => return Err(e),
        }
    }
    writer.flush()
}

#[cfg(test)]
impl DeadlineRead for &[u8] {
    fn wait_and_read(&mut self, buf: &mut [u8], _remaining: Duration) -> std::io::Result<usize> {
        self.read(buf)
    }
}

#[cfg(test)]
fn read_bounded_ipc_line<R: DeadlineRead>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    read_bounded_ipc_line_with_deadline(
        &mut reader,
        max_bytes,
        Instant::now() + Duration::from_secs(IPC_IO_TIMEOUT_SECS),
    )
}

/// Reads a single newline-delimited IPC JSON request bounded to `max_bytes`
/// and an absolute `deadline` that is never reset when trickle bytes arrive.
fn read_bounded_ipc_line_with_deadline<R: DeadlineRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 1024];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC request deadline exceeded",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "IPC request deadline exceeded",
            ));
        }

        match reader.wait_and_read(&mut chunk, remaining) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "Incomplete IPC request before newline",
                ));
            }
            Ok(n) => {
                let slice = &chunk[..n];
                if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                    let total_len = buf.len() + nl_pos + 1;
                    if total_len > max_bytes {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidData,
                            format!(
                                "IPC request exceeds maximum allowed size of {} bytes",
                                max_bytes
                            ),
                        ));
                    }
                    buf.extend_from_slice(&slice[..=nl_pos]);
                    let line = String::from_utf8(buf).map_err(|_| {
                        std::io::Error::new(
                            ErrorKind::InvalidData,
                            "IPC request must be valid UTF-8",
                        )
                    })?;
                    return Ok(Some(line));
                }

                if buf.len() + n > max_bytes {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "IPC request exceeds maximum allowed size of {} bytes",
                            max_bytes
                        ),
                    ));
                }
                buf.extend_from_slice(slice);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "IPC request deadline exceeded",
                ));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Handles a single IPC client stream with bounded request size, absolute deadline, and explicit error responses.
fn handle_ipc_stream<S: DeadlineRead + DeadlineWrite>(
    server: &IpcServer,
    mut stream: S,
    peer_pid: Option<u32>,
) {
    let deadline = Instant::now() + Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    match read_bounded_ipc_line_with_deadline(&mut stream, MAX_IPC_REQUEST_BYTES, deadline) {
        Ok(Some(line)) => {
            let resp_msg = match serde_json::from_str::<IpcMessage>(line.trim()) {
                Ok(req_msg) => server.handle_message_with_peer(&req_msg, peer_pid),
                Err(_) => IpcMessage::Error {
                    code: -32700,
                    message: "Invalid IPC JSON request.".to_string(),
                },
            };
            let frame = serialize_ipc_frame(&resp_msg);
            let _ = write_all_with_deadline(&mut stream, frame.as_bytes(), deadline);
        }
        Ok(None) => {}
        Err(e) => {
            let resp_msg = IpcMessage::Error {
                code: -32600,
                message: format!("IPC request rejected: {}", e),
            };
            let frame = serialize_ipc_frame(&resp_msg);
            // If reading failed because the request deadline expired, allow a short strictly bounded
            // window (IPC_REJECT_WRITE_TIMEOUT_MS) to deliver the -32600 error frame instead of
            // silently dropping it.
            let now = Instant::now();
            let err_deadline = if now >= deadline {
                now + Duration::from_millis(IPC_REJECT_WRITE_TIMEOUT_MS)
            } else {
                deadline
            };
            let _ = write_all_with_deadline(&mut stream, frame.as_bytes(), err_deadline);
        }
    }
}

#[cfg(any(windows, test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[cfg(any(windows, test))]
fn parse_tcp_table_owner_pid(buf: &[u8], server_port: u16, client_port: u16) -> Option<u32> {
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    let header_len = std::mem::size_of::<u32>();
    if buf.len() < header_len {
        return None;
    }
    let num_entries = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let max_rows = (buf.len() - header_len) / row_size;
    if num_entries > max_rows {
        return None;
    }

    for i in 0..num_entries {
        let offset = header_len + i * row_size;
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const MibTcpRowOwnerPid)
        };
        if row.state == MIB_TCP_STATE_ESTAB {
            let row_local_port = u16::from_be(row.local_port as u16);
            let row_remote_port = u16::from_be(row.remote_port as u16);
            let is_loopback = std::net::Ipv4Addr::from(row.local_addr.to_ne_bytes())
                == std::net::Ipv4Addr::LOCALHOST
                && std::net::Ipv4Addr::from(row.remote_addr.to_ne_bytes())
                    == std::net::Ipv4Addr::LOCALHOST;
            if is_loopback && row_local_port == client_port && row_remote_port == server_port {
                return Some(row.owning_pid);
            }
        }
    }
    None
}

#[cfg(windows)]
fn get_tcp_peer_pid_tuple(server_port: u16, client_port: u16) -> Option<u32> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            pTcpTable: *mut std::ffi::c_void,
            pdwSize: *mut u32,
            bOrder: i32,
            ulAf: u32,
            tableClass: u32,
            reserved: u32,
        ) -> u32;
    }

    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MAX_TCP_TABLE_BYTES: u32 = 16 * 1024 * 1024;

    let mut size: u32 = 0;
    let init_ret = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if init_ret != ERROR_INSUFFICIENT_BUFFER && init_ret != 0 {
        return None;
    }

    for _ in 0..3 {
        if size < std::mem::size_of::<u32>() as u32 || size > MAX_TCP_TABLE_BYTES {
            return None;
        }
        let mut buf: Vec<u8> = vec![0; size as usize];
        let mut actual_size = size;
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut actual_size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == 0 {
            let valid_len = (actual_size as usize).min(buf.len());
            return parse_tcp_table_owner_pid(&buf[..valid_len], server_port, client_port);
        }
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = actual_size;
            continue;
        }
        return None;
    }
    None
}

#[cfg(unix)]
fn get_unix_tcp_peer_pid(server_port: u16, client_port: u16) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        find_linux_tcp_peer_pid(server_port, client_port)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (server_port, client_port);
        None
    }
}

#[cfg(all(unix, target_os = "linux"))]
fn find_linux_tcp_peer_pid(server_port: u16, client_port: u16) -> Option<u32> {
    let tcp_file = std::fs::read_to_string("/proc/net/tcp").ok()?;
    let client_hex = format!("{:04X}", client_port);
    let server_hex = format!("{:04X}", server_port);
    // Verify complete 4-tuple on Linux loopback
    let expected_client_endpoint = format!("0100007F:{}", client_hex);
    let expected_server_endpoint = format!("0100007F:{}", server_hex);

    let mut target_inode = None;
    for line in tcp_file.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 10 {
            let local_part = parts[1];
            let rem_part = parts[2];
            let state = parts[3];
            // State 01 is TCP_ESTABLISHED
            if state == "01"
                && local_part.eq_ignore_ascii_case(&expected_client_endpoint)
                && rem_part.eq_ignore_ascii_case(&expected_server_endpoint)
            {
                target_inode = parts[9].parse::<u64>().ok();
                break;
            }
        }
    }

    let inode = target_inode?;
    let inode_str = format!("socket:[{}]", inode);

    // Fast path: check current process's own /proc/<self>/fd/* before scanning all PIDs
    let self_pid = std::process::id();
    let self_fd_dir = format!("/proc/{}/fd", self_pid);
    if let Ok(fds) = std::fs::read_dir(self_fd_dir) {
        for fd_entry in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd_entry.path()) {
                if target.to_string_lossy() == inode_str {
                    return Some(self_pid);
                }
            }
        }
    }

    // Fallback: search /proc/*/fd/* for matching socket inode
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        if let Ok(file_name) = entry.file_name().into_string() {
            if let Ok(pid) = file_name.parse::<u32>() {
                if pid == self_pid {
                    continue;
                }
                let fd_dir = entry.path().join("fd");
                if let Ok(fds) = std::fs::read_dir(fd_dir) {
                    for fd_entry in fds.flatten() {
                        if let Ok(target) = std::fs::read_link(fd_entry.path()) {
                            if target.to_string_lossy() == inode_str {
                                return Some(pid);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn get_unix_domain_peer_pid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "linux")]
    unsafe {
        let mut ucred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let res = libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if res == 0 && ucred.pid > 0 {
            Some(ucred.pid as u32)
        } else {
            None
        }
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe {
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let res = libc::getsockopt(
            fd,
            0,
            libc::LOCAL_PEEREPID,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if res == 0 && pid > 0 {
            return Some(pid as u32);
        }
        None
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    None
}

fn exchange_ipc_message<S: Read + DeadlineRead + DeadlineWrite>(
    stream: &mut S,
    msg: &IpcMessage,
    timeout: Duration,
) -> Result<IpcMessage, String> {
    let deadline = Instant::now() + timeout;
    let mut frame = serde_json::to_string(msg).map_err(|e| e.to_string())?;
    frame.push('\n');
    write_all_with_deadline(stream, frame.as_bytes(), deadline)
        .map_err(|e| format!("Failed to write IPC request: {}", e))?;

    let line = read_bounded_ipc_line_with_deadline(stream, MAX_IPC_REQUEST_BYTES, deadline)
        .map_err(|e| format!("Failed to read IPC response: {}", e))?
        .ok_or_else(|| "Empty IPC response".to_string())?;

    serde_json::from_str::<IpcMessage>(line.trim())
        .map_err(|e| format!("Invalid IPC response: {}", e))
}

fn send_ipc_request_with_timeout(
    port: u16,
    msg: &IpcMessage,
    timeout: Duration,
) -> Result<IpcMessage, String> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed to connect to SecretGuard IPC service: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    exchange_ipc_message(&mut stream, msg, timeout)
}

/// Client helper: sends an authenticated IPC message across loopback TCP socket
/// with bounded connect/write/read timeouts and bounded response framing.
pub fn send_ipc_request(port: u16, msg: &IpcMessage) -> Result<IpcMessage, String> {
    send_ipc_request_with_timeout(port, msg, Duration::from_secs(IPC_IO_TIMEOUT_SECS))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn send_ipc_request_uds_with_timeout(
    socket_path: &Path,
    msg: &IpcMessage,
    timeout: Duration,
) -> Result<IpcMessage, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;

    let meta = fs::symlink_metadata(socket_path)
        .map_err(|e| format!("Failed to stat SecretGuard UDS socket: {}", e))?;
    let current_uid = unsafe { libc::geteuid() };
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() || meta.uid() != current_uid {
        return Err(
            "Refusing to connect to symlink, non-socket, or foreign-owned UDS path".to_string(),
        );
    }

    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("Failed to connect to SecretGuard UDS IPC service: {}", e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    exchange_ipc_message(&mut stream, msg, timeout)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Client helper: sends an authenticated IPC message across a Unix domain socket
/// after verifying the target is a real socket owned by the current user and not a symlink.
pub fn send_ipc_request_uds(socket_path: &Path, msg: &IpcMessage) -> Result<IpcMessage, String> {
    send_ipc_request_uds_with_timeout(socket_path, msg, Duration::from_secs(IPC_IO_TIMEOUT_SECS))
}

fn send_ipc_request_transport_with_timeout(
    transport: &IpcTransport,
    msg: &IpcMessage,
    timeout: Duration,
) -> Result<IpcMessage, String> {
    match transport {
        IpcTransport::Tcp(port) => send_ipc_request_with_timeout(*port, msg, timeout),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        IpcTransport::Uds(path) => send_ipc_request_uds_with_timeout(path, msg, timeout),
        IpcTransport::Disabled => Err("SecretGuard IPC transport is not configured".to_string()),
    }
}

/// Sends an authenticated IPC message over the configured `IpcTransport`, failing closed if disabled.
pub fn send_ipc_request_transport(
    transport: &IpcTransport,
    msg: &IpcMessage,
) -> Result<IpcMessage, String> {
    send_ipc_request_transport_with_timeout(
        transport,
        msg,
        Duration::from_secs(IPC_IO_TIMEOUT_SECS),
    )
}

/// Sends an initial `IpcMessage::Authenticate` handshake using the dedicated
/// `IPC_AUTH_HANDSHAKE_TIMEOUT_SECS` (15s) without altering `IPC_IO_TIMEOUT_SECS` (5s)
/// for normal IPC/authorization requests. Fails closed for any non-`Authenticate` message.
pub fn send_ipc_auth_handshake(
    transport: &IpcTransport,
    msg: &IpcMessage,
) -> Result<IpcMessage, String> {
    if !matches!(msg, IpcMessage::Authenticate { .. }) {
        return Err(
            "Security Fail-Closed: send_ipc_auth_handshake only accepts Authenticate messages."
                .to_string(),
        );
    }
    send_ipc_request_transport_with_timeout(
        transport,
        msg,
        Duration::from_secs(IPC_AUTH_HANDSHAKE_TIMEOUT_SECS),
    )
}

fn session_to_identity(session: &AuthenticatedSession) -> IdentityContext {
    IdentityContext {
        pid: session.pid,
        ppid: None,
        executable_name: session.client_name.clone(),
        executable_path: session.executable_path.clone(),
        binary_hash: session.binary_hash.clone(),
        lineage: vec![session.client_name.clone()],
        requester_type: session.requester_type,
        trust_tier: match session.requester_type {
            RequesterType::HumanInteractive => crate::identity::TrustTier::Tier3Privileged,
            RequesterType::ApprovedIde => crate::identity::TrustTier::Tier2StandardAgent,
            RequesterType::AutonomousAgent => crate::identity::TrustTier::Tier2StandardAgent,
            RequesterType::McpServer => crate::identity::TrustTier::Tier1Restricted,
            RequesterType::BuildOrScript => crate::identity::TrustTier::Tier1Restricted,
            RequesterType::UnknownProcess => crate::identity::TrustTier::Tier0Blocked,
        },
        trust_score: match session.requester_type {
            RequesterType::HumanInteractive => 90,
            RequesterType::ApprovedIde => 75,
            RequesterType::AutonomousAgent => 65,
            RequesterType::McpServer => 45,
            RequesterType::BuildOrScript => 35,
            RequesterType::UnknownProcess => 10,
        },
        is_interactive_tty: session.requester_type == RequesterType::HumanInteractive,
        working_dir: std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
        git_repo: crate::identity::detect_current_git_repo(
            &std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")),
        ),
    }
}

fn parse_env_bool_flag(var_name: &str) -> Result<bool, String> {
    match std::env::var_os(var_name) {
        None => Ok(false),
        Some(raw) => {
            let s = raw.to_string_lossy();
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("1") || trimmed.eq_ignore_ascii_case("true") {
                Ok(true)
            } else if trimmed.eq_ignore_ascii_case("0") || trimmed.eq_ignore_ascii_case("false") {
                Ok(false)
            } else {
                Err(format!(
                    "Security Fail-Closed: Invalid boolean value for {} (expected 1/true or 0/false).",
                    var_name
                ))
            }
        }
    }
}

pub fn parse_mcp_env_capabilities() -> Result<crate::tool_auth::SessionCapability, String> {
    let allow_file_read = parse_env_bool_flag("SECRETGUARD_MCP_ALLOW_READ")?;
    let allow_file_write = parse_env_bool_flag("SECRETGUARD_MCP_ALLOW_WRITE")?;
    Ok(crate::tool_auth::SessionCapability {
        allow_file_read,
        allow_file_write,
        ..Default::default()
    })
}

fn parse_op_type(op: &str) -> OperationType {
    match op.to_uppercase().as_str() {
        "GET" | "HTTPGET" => OperationType::HttpGet,
        "POST" | "HTTPPOST" => OperationType::HttpPost,
        "PUT" | "HTTPPUT" => OperationType::HttpPut,
        "DELETE" | "HTTPDELETE" => OperationType::HttpDelete,
        "FETCH" | "GIT:FETCH" => OperationType::GitFetch,
        "PUSH" | "GIT:PUSH" => OperationType::GitPush,
        "RAW" | "RAW:READ" => OperationType::RawCredentialAccess,
        other => OperationType::McpToolCall(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_authentication_handshake_and_session_registration() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir().join(format!("sg_ipc_unit_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let server = IpcServer::new();
        let correct_token = server.expected_token.clone();
        let current_pid = std::process::id();

        // 1. Wrong token fails
        let fail_msg = IpcMessage::Authenticate {
            token: "invalid_token".to_string(),
            client_name: "test_agent".to_string(),
            pid: current_pid,
        };
        let res = server.handle_message(&fail_msg);
        match res {
            IpcMessage::AuthenticateResponse { authenticated, .. } => assert!(!authenticated),
            _ => panic!("Expected AuthenticateResponse"),
        }

        // 2. Spoofed non-existent PID fails closed
        let spoof_msg = IpcMessage::Authenticate {
            token: correct_token.clone(),
            client_name: "spoofed_agent".to_string(),
            pid: 9999999,
        };
        let spoof_res = server.handle_message_with_peer(&spoof_msg, Some(9999999));
        match spoof_res {
            IpcMessage::AuthenticateResponse {
                authenticated,
                message,
                ..
            } => {
                assert!(!authenticated);
                assert!(message.contains("Kernel process verification failed"));
            }
            _ => panic!("Expected AuthenticateResponse"),
        }

        // 2b. Missing OS peer verification (None) fails closed
        let unverified_res = server.handle_message(&spoof_msg);
        match unverified_res {
            IpcMessage::AuthenticateResponse {
                authenticated,
                message,
                ..
            } => {
                assert!(!authenticated);
                assert!(message.contains("Peer process identity unverified"));
            }
            _ => panic!("Expected AuthenticateResponse"),
        }

        // 3. Correct token and valid verified PID succeeds and registers session
        let ok_msg = IpcMessage::Authenticate {
            token: correct_token,
            client_name: "claude-code".to_string(),
            pid: current_pid,
        };
        let res = server.handle_message_with_peer(&ok_msg, Some(current_pid));
        let session_id = match res {
            IpcMessage::AuthenticateResponse {
                authenticated,
                session_id,
                ..
            } => {
                assert!(authenticated);
                assert!(session_id.starts_with("sess_"));
                session_id
            }
            _ => panic!("Expected AuthenticateResponse"),
        };

        // 4. Authenticated session permits authorize call on caller's repository
        let caller_repo = crate::identity::IdentityContext::from_pid(current_pid)
            .ok()
            .and_then(|id| id.git_repo)
            .unwrap_or_else(|| "org/repo".to_string());
        let target_url = format!("https://api.github.com/repos/{}/pulls", caller_repo);
        let auth_op = IpcMessage::AuthorizeRequest {
            session_id: session_id.clone(),
            credential_name: "GITHUB_TOKEN".to_string(),
            operation: "GET".to_string(),
            target_resource: target_url,
            sequence: None,
        };
        let op_res = server.handle_message_with_peer(&auth_op, Some(current_pid));
        match op_res {
            IpcMessage::AuthorizeResponse { allowed, .. } => assert!(allowed),
            _ => panic!("Expected AuthorizeResponse"),
        }

        // 5. Fake session ID fails closed
        let fake_op = IpcMessage::AuthorizeRequest {
            session_id: "sess_fake_unregistered_id".to_string(),
            credential_name: "GITHUB_TOKEN".to_string(),
            operation: "GET".to_string(),
            target_resource: "https://api.github.com".to_string(),
            sequence: None,
        };
        let fake_res = server.handle_message(&fake_op);
        match fake_res {
            IpcMessage::Error { code, .. } => assert_eq!(code, -32001),
            _ => panic!("Expected Error code -32001 for fake session"),
        }

        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_ipc_bounded_request_line_rejects_oversized_payload() {
        let valid = b"{\"hello\":1}\n";
        let ok = read_bounded_ipc_line(&valid[..], 64).expect("Valid line should succeed");
        assert_eq!(ok.as_deref(), Some("{\"hello\":1}\n"));

        let oversized = [b'A'; 128];
        let err = read_bounded_ipc_line(&oversized[..], 64)
            .expect_err("Oversized line without newline must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_ipc_listener_pool_concurrent_slow_client_and_oversized_rejection() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir().join(format!("sg_ipc_pool_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let server = Arc::new(IpcServer::new());
        let port = Arc::clone(&server)
            .start_background()
            .expect("Background IPC pool should bind");

        // 1. Open slow clients that never send a newline (would stall a synchronous listener)
        let mut slow_clients = Vec::new();
        for _ in 0..3 {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = s.write_all(b"{\"partial\":");
            slow_clients.push(s);
        }

        // 2. A fast client sending an oversized payload must still be served concurrently and rejected
        let mut fast_client = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        let _ = fast_client.set_read_timeout(Some(Duration::from_secs(3)));
        let big = vec![b'X'; MAX_IPC_REQUEST_BYTES + 1];
        let _ = fast_client.write_all(&big);
        let _ = fast_client.flush();

        let mut resp_line = String::new();
        let mut reader = std::io::BufReader::new(fast_client);
        let _ = std::io::BufRead::read_line(&mut reader, &mut resp_line);
        assert!(
            resp_line.contains("-32600") && resp_line.contains("exceeds maximum allowed size"),
            "Expected oversized rejection error, got: {}",
            resp_line
        );

        drop(slow_clients);
        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_ipc_trickle_slowloris_enforces_absolute_deadline() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir().join(format!("sg_ipc_trickle_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let server = Arc::new(IpcServer::new());
        let port = Arc::clone(&server)
            .start_background()
            .expect("Background IPC pool should bind");

        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));

        let start = Instant::now();
        // Trickle 1 byte every 400ms for 4.8s without sending '\n'.
        // Without an absolute deadline, a 5s per-read timeout would reset at 4.8s to ~9.8s.
        let partial = b"{\"Authenticate\":{\"token\":\"abc\"";
        for &b in partial.iter().take(12) {
            if stream.write_all(&[b]).is_err() || stream.flush().is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(400));
        }

        let mut resp_line = String::new();
        let mut reader = std::io::BufReader::new(stream);
        let _ = std::io::BufRead::read_line(&mut reader, &mut resp_line);
        let elapsed = start.elapsed();

        assert!(
            resp_line.contains("-32600") && resp_line.contains("deadline"),
            "Expected -32600 deadline error on trickle Slowloris, got: {}",
            resp_line
        );
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(8),
            "Expected bounded deadline near 5s, elapsed: {:?}",
            elapsed
        );

        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_ipc_framing_valid_invalid_json_eof_and_incomplete_timeout() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir().join(format!("sg_ipc_frame_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&temp_dir, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let server = Arc::new(IpcServer::new());
        let token = IpcServer::get_or_create_token().expect("load IPC token");
        let port = Arc::clone(&server)
            .start_background()
            .expect("Background IPC pool should bind");

        // 1. Multiple valid requests across connections within deadline
        for _ in 0..2 {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS + 3)));
            let msg = IpcMessage::Authenticate {
                token: token.clone(),
                client_name: "test-ide".to_string(),
                pid: std::process::id(),
            };
            let line = format!("{}\n", serde_json::to_string(&msg).unwrap());
            s.write_all(line.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            let mut r = std::io::BufReader::new(s);
            std::io::BufRead::read_line(&mut r, &mut resp).unwrap();
            assert!(
                resp.contains("AuthenticateResponse"),
                "Expected AuthenticateResponse for valid framed JSON, got: {}",
                resp
            );
        }

        // 2. Invalid JSON with newline -> -32700
        {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS + 3)));
            s.write_all(b"{invalid-json\n").unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            let mut r = std::io::BufReader::new(s);
            std::io::BufRead::read_line(&mut r, &mut resp).unwrap();
            assert!(resp.contains("-32700"), "Expected -32700, got: {}", resp);
        }

        // 3. EOF before newline -> -32600
        {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(IPC_IO_TIMEOUT_SECS + 3)));
            s.write_all(b"{\"partial\":1").unwrap();
            s.flush().unwrap();
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut resp = String::new();
            let mut r = std::io::BufReader::new(s);
            std::io::BufRead::read_line(&mut r, &mut resp).unwrap();
            assert!(
                resp.contains("-32600") && resp.contains("Incomplete"),
                "Expected -32600 incomplete request error, got: {}",
                resp
            );
        }

        // 4. Incomplete request with no EOF until deadline expires -> -32600
        {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
            s.write_all(b"{\"partial\":1").unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            let mut r = std::io::BufReader::new(s);
            std::io::BufRead::read_line(&mut r, &mut resp).unwrap();
            assert!(
                resp.contains("-32600") && resp.contains("deadline"),
                "Expected -32600 deadline error, got: {}",
                resp
            );
        }

        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_ipc_direct_agent_session_revocation_rejected_immediately() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir =
            std::env::temp_dir().join(format!("sg_ipc_direct_rev_{}", std::process::id()));
        let ws_dir = temp_dir.join("workspace");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&ws_dir).expect("create workspace");
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let server = IpcServer::try_new_with_workspace(SessionLimits::default(), Some(ws_dir))
            .expect("create server");
        let current_pid = std::process::id();

        let auth_msg = IpcMessage::Authenticate {
            token: server.expected_token.clone(),
            client_name: "direct-revoke-agent".to_string(),
            pid: current_pid,
        };
        let session_id = match server.handle_message_with_peer(&auth_msg, Some(current_pid)) {
            IpcMessage::AuthenticateResponse {
                authenticated,
                session_id,
                ..
            } => {
                assert!(authenticated, "authentication must succeed");
                session_id
            }
            other => panic!("Expected AuthenticateResponse, got {:?}", other),
        };

        // Pre-revocation: validate_session succeeds
        let active = server
            .validate_session(&session_id)
            .expect("session must validate before revocation");
        assert_eq!(active.session_id, session_id);
        assert_eq!(active.pid, current_pid);

        // Revoke directly on authoritative AgentSessionManager (bypassing IpcServer::revoke_session)
        server
            .agent_sessions
            .revoke_session(&session_id, "direct revocation test")
            .expect("direct revocation must succeed");

        // Post-revocation: IpcServer::validate_session must fail closed immediately
        let err = server
            .validate_session(&session_id)
            .expect_err("revoked session must fail closed immediately");
        assert!(
            err.to_lowercase().contains("revoked"),
            "Expected revoked error, got: {}",
            err
        );

        // AuthorizeRequest must also reject the directly revoked session
        let authz_res = server.handle_message_with_peer(
            &IpcMessage::AuthorizeRequest {
                session_id,
                credential_name: "GITHUB_TOKEN".to_string(),
                operation: "GET".to_string(),
                target_resource: "https://api.github.com/repos/org/repo/pulls".to_string(),
                sequence: None,
            },
            Some(current_pid),
        );
        match authz_res {
            IpcMessage::Error { code, message } => {
                assert_eq!(code, -32001);
                assert!(message.to_lowercase().contains("revoked"));
            }
            other => panic!("Expected IpcMessage::Error, got {:?}", other),
        }

        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_tcp_table_owner_pid_bounds_and_unaligned() {
        // 1. Truncated buffer must fail closed without panic
        assert_eq!(parse_tcp_table_owner_pid(&[1, 0, 0], 8080, 12345), None);

        // 2. Oversized num_entries must fail closed without OOB read
        let mut bad_count = vec![0u8; 4 + std::mem::size_of::<MibTcpRowOwnerPid>()];
        bad_count[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(parse_tcp_table_owner_pid(&bad_count, 8080, 12345), None);

        // 3. Valid unaligned buffer (offset by 1 byte) must still parse safely
        let row = MibTcpRowOwnerPid {
            state: 5, // MIB_TCP_STATE_ESTAB
            local_addr: 0x0100007f,
            local_port: (12345u16).to_be() as u32,
            remote_addr: 0x0100007f,
            remote_port: (8080u16).to_be() as u32,
            owning_pid: 4242,
        };
        let row_bytes = unsafe {
            std::slice::from_raw_parts(
                (&row as *const MibTcpRowOwnerPid) as *const u8,
                std::mem::size_of::<MibTcpRowOwnerPid>(),
            )
        };
        let mut unaligned = vec![0xAAu8]; // 1-byte shift to force unaligned slice
        unaligned.extend_from_slice(&1u32.to_ne_bytes());
        unaligned.extend_from_slice(row_bytes);
        assert_eq!(
            parse_tcp_table_owner_pid(&unaligned[1..], 8080, 12345),
            Some(4242)
        );
    }

    #[test]
    fn test_constant_time_eq_semantics() {
        assert!(crate::constant_time_eq(b"sg_ipc_abc", b"sg_ipc_abc"));
        assert!(!crate::constant_time_eq(b"sg_ipc_abc", b"sg_ipc_abd"));
        assert!(!crate::constant_time_eq(b"sg_ipc_abc", b"sg_ipc_abcd"));
    }

    #[test]
    fn test_parse_tcp_table_owner_pid_rejects_swapped_endian_1_0_0_127() {
        let row = MibTcpRowOwnerPid {
            state: 5,
            local_addr: 0x7f000001u32.to_le(), // 1.0.0.127 in network byte order on LE
            local_port: (12345u16).to_be() as u32,
            remote_addr: 0x7f000001u32.to_le(),
            remote_port: (8080u16).to_be() as u32,
            owning_pid: 4242,
        };
        let row_bytes = unsafe {
            std::slice::from_raw_parts(
                (&row as *const MibTcpRowOwnerPid) as *const u8,
                std::mem::size_of::<MibTcpRowOwnerPid>(),
            )
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_ne_bytes());
        buf.extend_from_slice(row_bytes);
        if cfg!(target_endian = "little") {
            assert_eq!(parse_tcp_table_owner_pid(&buf, 8080, 12345), None);
        }
    }

    /// RAII guard that isolates `SECRETGUARD_DIR` in a unique temporary directory and
    /// restores the previous environment value and cleans up the directory on drop (including panics).
    struct ScopedSecretGuardDir {
        prev_val: Option<std::ffi::OsString>,
        temp_dir: std::path::PathBuf,
    }

    impl ScopedSecretGuardDir {
        fn new(label: &str) -> Self {
            static ENV_SEQ: AtomicUsize = AtomicUsize::new(1);
            let seq = ENV_SEQ.fetch_add(1, Ordering::Relaxed);
            let prev_val = std::env::var_os("SECRETGUARD_DIR");
            let temp_dir = std::env::temp_dir().join(format!(
                "sg_ipc_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_dir_all(&temp_dir);
            std::fs::create_dir_all(&temp_dir).expect("create isolated SECRETGUARD_DIR");
            std::env::set_var("SECRETGUARD_DIR", &temp_dir);
            Self { prev_val, temp_dir }
        }
    }

    impl Drop for ScopedSecretGuardDir {
        fn drop(&mut self) {
            match &self.prev_val {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            let _ = std::fs::remove_dir_all(&self.temp_dir);
        }
    }

    #[test]
    fn test_scoped_secretguard_dir_restores_env_on_normal_and_panic() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let original = std::env::var_os("SECRETGUARD_DIR");
        let sentinel = std::ffi::OsString::from("sg_test_sentinel_dir_value");
        std::env::set_var("SECRETGUARD_DIR", &sentinel);

        let normal_dir;
        {
            let guard = ScopedSecretGuardDir::new("normal_restore");
            normal_dir = guard.temp_dir.clone();
            assert!(normal_dir.exists());
            assert_eq!(
                std::env::var_os("SECRETGUARD_DIR").as_deref(),
                Some(normal_dir.as_os_str())
            );
        }
        assert!(!normal_dir.exists(), "temp_dir must be cleaned up on drop");
        assert_eq!(std::env::var_os("SECRETGUARD_DIR"), Some(sentinel.clone()));

        let panic_dir = std::sync::Arc::new(std::sync::Mutex::new(None));
        let panic_dir_clone = Arc::clone(&panic_dir);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let guard = ScopedSecretGuardDir::new("panic_restore");
            *panic_dir_clone.lock().unwrap() = Some(guard.temp_dir.clone());
            panic!("intentional unwind test");
        }));
        assert!(res.is_err());
        let captured = panic_dir.lock().unwrap().take().expect("captured dir");
        assert!(
            !captured.exists(),
            "temp_dir must be cleaned up during panic unwind"
        );
        assert_eq!(
            std::env::var_os("SECRETGUARD_DIR"),
            Some(sentinel),
            "SECRETGUARD_DIR must be restored during panic unwind"
        );

        match original {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
    }

    #[test]
    fn test_disabled_transport_fails_closed() {
        let msg = IpcMessage::Authenticate {
            token: "tok".to_string(),
            client_name: "mcp-server".to_string(),
            pid: std::process::id(),
        };
        let err = send_ipc_request_transport(&IpcTransport::Disabled, &msg)
            .expect_err("Disabled IPC transport must fail closed");
        assert!(err.contains("not configured"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_uds_gateway_permissions_auth_spoofed_pid_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env_guard = ScopedSecretGuardDir::new("uds_perm");

        let server = Arc::new(IpcServer::new());
        let expected_token = server.expected_token.clone();
        let guard = Arc::clone(&server)
            .start_uds_background()
            .expect("start_uds_background");
        let sock_path = guard.socket_path().to_path_buf();
        let dir_path = sock_path.parent().expect("socket parent").to_path_buf();

        let dir_mode = fs::symlink_metadata(&dir_path)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "UDS directory must be 0700");

        let sock_mode = fs::symlink_metadata(&sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "UDS socket must be 0600");

        // Valid peer PID succeeds via OS kernel credentials (SO_PEERCRED / LOCAL_PEEREPID)
        let ok_auth = IpcMessage::Authenticate {
            token: expected_token.clone(),
            client_name: "mcp-server".to_string(),
            pid: std::process::id(),
        };
        match send_ipc_request_uds(&sock_path, &ok_auth).expect("uds auth") {
            IpcMessage::AuthenticateResponse { authenticated, .. } => {
                assert!(authenticated, "valid peer PID must authenticate");
            }
            other => panic!("unexpected response: {:?}", other),
        }

        // Spoofed PID fails closed
        let spoof_auth = IpcMessage::Authenticate {
            token: expected_token,
            client_name: "mcp-server".to_string(),
            pid: std::process::id().saturating_add(99_999),
        };
        match send_ipc_request_uds(&sock_path, &spoof_auth).expect("spoof uds auth") {
            IpcMessage::AuthenticateResponse { authenticated, .. } => {
                assert!(!authenticated, "spoofed PID must be rejected fail-closed");
            }
            other => panic!("unexpected response: {:?}", other),
        }

        // Symlink and non-socket regular file must be rejected by client helper
        let symlink_path = dir_path.join("link.sock");
        std::os::unix::fs::symlink(&sock_path, &symlink_path).expect("create symlink");
        let sym_err = send_ipc_request_uds(&symlink_path, &ok_auth)
            .expect_err("symlink UDS path must be rejected");
        assert!(sym_err.contains("symlink"));
        let _ = fs::remove_file(&symlink_path);

        let reg_path = dir_path.join("not_a_socket");
        fs::write(&reg_path, b"x").expect("write regular file");
        let reg_err = send_ipc_request_uds(&reg_path, &ok_auth)
            .expect_err("non-socket UDS path must be rejected");
        assert!(reg_err.contains("non-socket"));
        let _ = fs::remove_file(&reg_path);

        drop(guard);
        assert!(
            !sock_path.exists(),
            "UDS socket must be cleaned up on guard drop"
        );
        assert!(
            !dir_path.exists(),
            "UDS private directory must be cleaned up on guard drop"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_uds_concurrent_gateway_startup_and_shutdown() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env_guard = ScopedSecretGuardDir::new("uds_conc");

        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(std::thread::spawn(|| {
                let server = Arc::new(IpcServer::new());
                let token = server.expected_token.clone();
                let guard = Arc::clone(&server)
                    .start_uds_background()
                    .expect("concurrent start_uds_background");
                let sock_path = guard.socket_path().to_path_buf();
                let auth = IpcMessage::Authenticate {
                    token,
                    client_name: "mcp-server".to_string(),
                    pid: std::process::id(),
                };
                match send_ipc_request_uds(&sock_path, &auth).expect("concurrent uds auth") {
                    IpcMessage::AuthenticateResponse { authenticated, .. } => {
                        assert!(authenticated);
                    }
                    other => panic!("unexpected response: {:?}", other),
                }
                drop(guard);
                assert!(!sock_path.exists());
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_uds_listener_shuts_down_on_guard_drop_and_repeated_restarts() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env_guard = ScopedSecretGuardDir::new("uds_restart");

        for _ in 0..5 {
            let server = Arc::new(IpcServer::new());
            let token = server.expected_token.clone();
            let guard = Arc::clone(&server)
                .start_uds_background()
                .expect("start_uds_background");
            let sock_path = guard.socket_path().to_path_buf();
            let auth = IpcMessage::Authenticate {
                token,
                client_name: "mcp-server".to_string(),
                pid: std::process::id(),
            };
            match send_ipc_request_uds(&sock_path, &auth).expect("uds auth") {
                IpcMessage::AuthenticateResponse { authenticated, .. } => {
                    assert!(authenticated);
                }
                other => panic!("unexpected response: {:?}", other),
            }
            assert!(guard.listener_handle.is_some());
            drop(guard);
            assert!(!sock_path.exists());
            let post_drop_err = send_ipc_request_uds(&sock_path, &auth)
                .expect_err("UDS socket must be unreachable after guard drop");
            assert!(post_drop_err.contains("Failed to stat SecretGuard UDS socket"));
        }
    }

    #[test]
    fn test_concurrent_token_initialization_and_consistency() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let env_guard = ScopedSecretGuardDir::new("tok_conc");

        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(std::thread::spawn(|| {
                IpcServer::get_or_create_token().expect("concurrent token init must succeed")
            }));
        }

        let mut tokens = Vec::new();
        for h in handles {
            tokens.push(h.join().expect("thread join"));
        }

        let first = &tokens[0];
        assert!(first.starts_with("sg_ipc_"));
        assert_eq!(first.len(), 71);
        for tok in &tokens {
            assert_eq!(
                tok, first,
                "all concurrent callers must observe the same token"
            );
        }

        // Subsequent call must return the exact same existing token without regenerating
        let again = IpcServer::get_or_create_token().expect("re-read token");
        assert_eq!(&again, first);

        // No leftover staging files in vault dir
        let leftovers: Vec<_> = fs::read_dir(&env_guard.temp_dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging temp files must be cleaned up"
        );

        // Verify Windows Win32 error 80 / 183 strings are recognized as AlreadyExists
        assert!(IpcServer::is_windows_already_exists_error(
            "Security Error: Failed to create target file exclusively at 'C:\\tmp\\ipc.token' (Win32 error: 80). Aborting."
        ));
        assert!(IpcServer::is_windows_already_exists_error(
            "Security Error: Failed to create target file exclusively at 'C:\\tmp\\ipc.token' (Win32 error: 183). Aborting."
        ));
        assert!(!IpcServer::is_windows_already_exists_error(
            "Security Error: Failed to create target file exclusively at 'C:\\tmp\\ipc.token' (Win32 error: 5). Aborting."
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn test_uds_concurrent_requests_and_poll_deadline() {
        use std::os::unix::net::UnixStream;

        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _env_guard = ScopedSecretGuardDir::new("uds_poll");

        let server = Arc::new(IpcServer::new());
        let token = server.expected_token.clone();
        let guard = Arc::clone(&server)
            .start_uds_background()
            .expect("start_uds_background");
        let sock_path = guard.socket_path().to_path_buf();

        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = sock_path.clone();
            let tok = token.clone();
            handles.push(std::thread::spawn(move || {
                let auth_msg = IpcMessage::Authenticate {
                    token: tok,
                    client_name: "mcp-server".to_string(),
                    pid: std::process::id(),
                };
                let session_id =
                    match send_ipc_request_uds(&p, &auth_msg).expect("concurrent UDS auth") {
                        IpcMessage::AuthenticateResponse {
                            authenticated,
                            session_id,
                            ..
                        } => {
                            assert!(authenticated);
                            session_id
                        }
                        other => panic!("unexpected auth response: {:?}", other),
                    };

                for seq in 1..=2 {
                    let req = IpcMessage::AuthorizeRequest {
                        session_id: session_id.clone(),
                        credential_name: "GITHUB_TOKEN".to_string(),
                        operation: "git:fetch".to_string(),
                        target_resource: "https://api.github.com".to_string(),
                        sequence: Some(seq),
                    };
                    match send_ipc_request_uds(&p, &req).expect("concurrent UDS authorize") {
                        IpcMessage::AuthorizeResponse { .. } => {}
                        other => panic!("unexpected authorize response: {:?}", other),
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        // Verify poll(2)-backed DeadlineRead times out cleanly on partial UDS request without EINVAL
        let (mut tx_sock, mut rx_sock) = UnixStream::pair().expect("UnixStream::pair");
        tx_sock.write_all(b"{\"partial\":").expect("write partial");
        let err = read_bounded_ipc_line_with_deadline(
            &mut rx_sock,
            MAX_IPC_REQUEST_BYTES,
            Instant::now() + Duration::from_millis(80),
        )
        .expect_err("partial UDS stream must time out");
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn test_token_initialization_rejects_empty_malformed_and_insecure_existing_token() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let env_guard = ScopedSecretGuardDir::new("tok_bad");
        let token_path = env_guard.temp_dir.join("ipc.token");

        // 1. Empty 0-byte token fails closed and is not overwritten
        fs::write(&token_path, b"").expect("write empty");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(IpcServer::get_or_create_token().is_err());
        assert_eq!(fs::read(&token_path).unwrap(), b"");

        // 2. Too-short malformed token fails closed and is not overwritten
        fs::write(&token_path, b"short_bad").expect("write short");
        assert!(IpcServer::get_or_create_token().is_err());
        assert_eq!(fs::read(&token_path).unwrap(), b"short_bad");

        // 3. Whitespace-containing token fails closed and is not overwritten
        let ws_tok = b"sg_ipc_abc def 123456789012345678901234567890";
        fs::write(&token_path, ws_tok).expect("write ws");
        assert!(IpcServer::get_or_create_token().is_err());
        assert_eq!(fs::read(&token_path).unwrap(), ws_tok);

        // 4. Overly permissive or symlinked token on Unix fails closed
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let valid_bytes = format!("sg_ipc_{}", "a".repeat(64));
            fs::write(&token_path, valid_bytes.as_bytes()).expect("write valid");
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(IpcServer::get_or_create_token().is_err());
            let _ = fs::remove_file(&token_path);

            let target = env_guard.temp_dir.join("other.token");
            fs::write(&target, valid_bytes.as_bytes()).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            std::os::unix::fs::symlink(&target, &token_path).unwrap();
            assert!(IpcServer::get_or_create_token().is_err());
        }
    }

    #[test]
    fn test_auth_handshake_timeout_does_not_alter_normal_ipc_timeout() {
        assert_eq!(IPC_IO_TIMEOUT_SECS, 5);
        assert_eq!(IPC_AUTH_HANDSHAKE_TIMEOUT_SECS, 15);

        // Non-Authenticate messages must fail closed in send_ipc_auth_handshake
        let non_auth = IpcMessage::AuthorizeRequest {
            session_id: "sess_1".to_string(),
            credential_name: "GITHUB_TOKEN".to_string(),
            operation: "git:fetch".to_string(),
            target_resource: "https://api.github.com".to_string(),
            sequence: Some(1),
        };
        let err = send_ipc_auth_handshake(&IpcTransport::Disabled, &non_auth).unwrap_err();
        assert!(err.contains("only accepts Authenticate"));

        // Normal send_ipc_request_transport must still enforce IPC_IO_TIMEOUT_SECS (5s)
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stalled listener");
        let port = listener.local_addr().unwrap().port();
        let server_handle = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_secs(7));
        });

        let started = Instant::now();
        let res = send_ipc_request_transport(&IpcTransport::Tcp(port), &non_auth);
        let elapsed = started.elapsed();
        assert!(res.is_err());
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(10),
            "normal IPC timeout should remain ~5s (not 15s), elapsed: {:?}",
            elapsed
        );
        let _ = server_handle.join();
    }

    struct MockDeadlineWriter {
        script: std::collections::VecDeque<std::io::Result<usize>>,
        written: Vec<u8>,
        flushed: bool,
        delay: Duration,
    }

    impl Write for MockDeadlineWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            match self.script.pop_front() {
                Some(Ok(n)) => {
                    let take = n.min(buf.len());
                    self.written.extend_from_slice(&buf[..take]);
                    Ok(take)
                }
                Some(Err(e)) => Err(e),
                None => {
                    self.written.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    impl DeadlineWrite for MockDeadlineWriter {
        fn wait_and_write(&mut self, buf: &[u8], _remaining: Duration) -> std::io::Result<usize> {
            self.write(buf)
        }
    }

    #[test]
    fn test_serialize_ipc_frame_fallback_is_valid_json_error() {
        let parsed: IpcMessage =
            serde_json::from_str(IPC_SERIALIZATION_ERROR_FRAME.trim()).expect("valid error frame");
        match parsed {
            IpcMessage::Error { code, message } => {
                assert_eq!(code, -32603);
                assert!(!message.is_empty());
            }
            other => panic!("expected Error variant, got {:?}", other),
        }
        assert!(IPC_SERIALIZATION_ERROR_FRAME.ends_with('\n'));
    }

    #[test]
    fn test_write_all_with_deadline_partial_interrupted_and_errors() {
        use std::collections::VecDeque;

        // Partial writes + Interrupted + WouldBlock recovery
        let mut mock = MockDeadlineWriter {
            script: VecDeque::from([
                Ok(2),
                Err(std::io::Error::new(ErrorKind::Interrupted, "eintr")),
                Ok(3),
                Err(std::io::Error::new(ErrorKind::Interrupted, "spurious")),
                Ok(100),
            ]),
            written: Vec::new(),
            flushed: false,
            delay: Duration::ZERO,
        };
        let payload = b"{\"ok\":true}\n";
        write_all_with_deadline(&mut mock, payload, Instant::now() + Duration::from_secs(2))
            .expect("partial + interrupted writes must assemble full frame");
        assert_eq!(mock.written, payload);
        assert!(mock.flushed);

        // Zero-byte write must return WriteZero
        let mut zero = MockDeadlineWriter {
            script: VecDeque::from([Ok(0)]),
            written: Vec::new(),
            flushed: false,
            delay: Duration::ZERO,
        };
        let err =
            write_all_with_deadline(&mut zero, b"abc\n", Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);

        // BrokenPipe must propagate immediately
        let mut pipe = MockDeadlineWriter {
            script: VecDeque::from([Err(std::io::Error::new(ErrorKind::BrokenPipe, "gone"))]),
            written: Vec::new(),
            flushed: false,
            delay: Duration::ZERO,
        };
        let err =
            write_all_with_deadline(&mut pipe, b"abc\n", Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);

        // Trickle writes must still expire at the single absolute deadline
        let mut trickle = MockDeadlineWriter {
            script: (0..20).map(|_| Ok(1)).collect(),
            written: Vec::new(),
            flushed: false,
            delay: Duration::from_millis(40),
        };
        let err = write_all_with_deadline(
            &mut trickle,
            b"0123456789abcdefghij\n",
            Instant::now() + Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(trickle.written.len() < 21);

        // WouldBlock from underlying writer maps to TimedOut
        let mut wb = MockDeadlineWriter {
            script: VecDeque::from([Err(std::io::Error::new(ErrorKind::WouldBlock, "full"))]),
            written: Vec::new(),
            flushed: false,
            delay: Duration::ZERO,
        };
        let err =
            write_all_with_deadline(&mut wb, b"abc\n", Instant::now() + Duration::from_secs(1))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn test_uds_large_response_with_delayed_reader_and_stalled_peer_isolation() {
        use std::os::unix::net::UnixStream;

        // 1. Large 512 KiB response over non-blocking UDS with delayed reader
        let (mut writer, mut reader) = UnixStream::pair().expect("UnixStream::pair");
        writer.set_nonblocking(true).expect("set_nonblocking");
        let payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| b'a' + (i % 26) as u8)
            .chain(std::iter::once(b'\n'))
            .collect();
        let payload_len = payload.len();

        let writer_handle = std::thread::spawn(move || {
            write_all_with_deadline(
                &mut writer,
                &payload,
                Instant::now() + Duration::from_secs(5),
            )
        });

        std::thread::sleep(Duration::from_millis(150));
        let mut received = Vec::with_capacity(payload_len);
        reader
            .read_to_end(&mut received)
            .expect("read complete payload");
        writer_handle
            .join()
            .expect("join writer")
            .expect("write_all_with_deadline succeeded");
        assert_eq!(received.len(), payload_len);
        assert_eq!(received.last(), Some(&b'\n'));

        // 2. Stalled non-reading peer times out cleanly while a sibling peer completes immediately
        let (mut stalled_w, _stalled_r) = UnixStream::pair().expect("stalled pair");
        stalled_w.set_nonblocking(true).expect("set_nonblocking");
        let big = vec![b'x'; 2 * 1024 * 1024];
        let stalled_thread = std::thread::spawn(move || {
            let start = Instant::now();
            let res = write_all_with_deadline(
                &mut stalled_w,
                &big,
                start + Duration::from_millis(IPC_REJECT_WRITE_TIMEOUT_MS),
            );
            (res, start.elapsed())
        });

        let (mut fast_w, mut fast_r) = UnixStream::pair().expect("fast pair");
        fast_w.set_nonblocking(true).expect("set_nonblocking");
        write_all_with_deadline(
            &mut fast_w,
            b"fast\n",
            Instant::now() + Duration::from_secs(2),
        )
        .expect("fast sibling must succeed");
        drop(fast_w);
        let mut fast_buf = String::new();
        fast_r.read_to_string(&mut fast_buf).expect("read fast");
        assert_eq!(fast_buf, "fast\n");

        let (stalled_res, elapsed) = stalled_thread.join().expect("join stalled");
        assert_eq!(stalled_res.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled write took {:?}",
            elapsed
        );
    }

    #[test]
    fn test_tcp_exchange_shares_single_total_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            std::thread::sleep(Duration::from_millis(600));
        });

        let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let req = IpcMessage::Error {
            code: -1,
            message: "ping".to_string(),
        };
        let start = Instant::now();
        let res = exchange_ipc_message(&mut client, &req, Duration::from_millis(250));
        let elapsed = start.elapsed();
        assert!(res.is_err());
        assert!(
            elapsed < Duration::from_millis(1200),
            "shared deadline should expire near 250ms, elapsed: {:?}",
            elapsed
        );
        let _ = server.join();
    }
}
