//! Structured AI Agent Tool-Call Authorization Engine (SG-P9-01C)
//!
//! Evaluates structured AI-agent actions (`FileRead`, `FileWrite`, `ShellExec`,
//! `NetworkEgress`) against authenticated agent sessions, workspace boundaries,
//! deny-first least-privilege policies, and tamper-evident atomic audit logging.
//!
//! # Security & Threat-Boundary Model
//! - **Authorization only:** This engine makes fail-closed policy decisions and
//!   records them atomically. It does **not** execute commands, read file contents,
//!   open network connections, or provide OS-level sandbox containment.
//! - **No implicit trust:** Executable names or binary hashes alone never grant
//!   tool permissions; capabilities are deny-by-default and session-scoped.
//! - **Sanitized audit trail:** Audit entries record `session_fingerprint`,
//!   action category, rule ID, decision, and sanitized resource identifier —
//!   never raw `session_id`s, prompts, secrets, or credential values.

use crate::agent_session::{
    fingerprint_session_id, resolve_workspace_path, AgentSession, AgentSessionError,
    AgentSessionManager, SessionValidationContext,
};
use crate::audit::AuditLedger;
use crate::broker::{is_private_or_restricted_ip, parse_canonical_url};
use crate::identity::{IdentityContext, TrustTier};
use crate::policy::{AuthorizationDecision, OperationRequest, OperationType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn default_http_method() -> String {
    "GET".to_string()
}

/// Structured action requested by an AI agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action_type", rename_all = "snake_case")]
pub enum ToolAction {
    FileRead {
        path: PathBuf,
    },
    FileWrite {
        path: PathBuf,
        #[serde(default)]
        create_if_missing: bool,
    },
    ShellExec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        working_dir: Option<PathBuf>,
    },
    NetworkEgress {
        url: String,
        #[serde(default = "default_http_method")]
        method: String,
        /// Optional pre-resolved IP addresses supplied by the caller/resolver
        /// for offline DNS-consistency & SSRF verification without network I/O.
        #[serde(default)]
        resolved_ips: Vec<IpAddr>,
    },
    Unknown {
        action_name: String,
    },
}

impl ToolAction {
    pub fn category(&self) -> &'static str {
        match self {
            ToolAction::FileRead { .. } => "file_read",
            ToolAction::FileWrite { .. } => "file_write",
            ToolAction::ShellExec { .. } => "shell_exec",
            ToolAction::NetworkEgress { .. } => "network_egress",
            ToolAction::Unknown { .. } => "unknown",
        }
    }
}

/// Structured authorization request bound to an agent session.
#[derive(Debug, Clone)]
pub struct ToolAuthRequest {
    pub session_id: String,
    /// Mandatory monotonic per-session sequence number to prevent replay.
    pub sequence: u64,
    pub peer_pid: Option<u32>,
    pub expected_workspace: Option<PathBuf>,
    pub action: ToolAction,
}

/// Deterministic structured decision returned by `ToolAuthorizationEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolAuthDecision {
    Allow,
    Deny { reason: String },
    ApprovalRequired { reason: String, risk_level: String },
}

impl ToolAuthDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, ToolAuthDecision::Allow)
    }
}

/// Full authorization outcome with rule attribution and audit sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolAuthResult {
    pub decision: ToolAuthDecision,
    pub action_category: String,
    pub rule_id: String,
    pub session_fingerprint: String,
    pub sanitized_resource: String,
    pub audit_sequence: u64,
    pub timestamp_epoch: u64,
}

/// Fail-closed engine errors (session/identity/audit failures).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolAuthError {
    Session(AgentSessionError),
    AuditFailure(String),
    LockPoisoned,
}

impl fmt::Display for ToolAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolAuthError::Session(e) => write!(f, "Session validation failed: {}", e),
            ToolAuthError::AuditFailure(e) => {
                write!(f, "Mandatory audit recording failed (fail-closed): {}", e)
            }
            ToolAuthError::LockPoisoned => {
                write!(f, "Authorization policy lock poisoned (fail-closed).")
            }
        }
    }
}

/// Least-privilege capabilities granted to a specific session (deny-by-default).
#[derive(Debug, Clone, Default)]
pub struct SessionCapability {
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allowed_shell_programs: Vec<String>,
    pub approval_required_shell_programs: Vec<String>,
    pub allow_network_egress: bool,
    pub allowed_network_domains: Vec<String>,
    pub allow_private_network: bool,
}

/// Deny-first policy configuration for `ToolAuthorizationEngine`.
#[derive(Debug, Clone, Default)]
pub struct ToolAuthPolicy {
    pub default_capability: SessionCapability,
    /// Session-specific capabilities keyed by `session_fingerprint`.
    pub session_capabilities: HashMap<String, SessionCapability>,
    pub explicit_deny_domains: Vec<String>,
    pub explicit_deny_programs: Vec<String>,
    pub explicit_deny_paths: Vec<PathBuf>,
}

pub const MAX_SESSION_CAPABILITIES: usize = 256;

/// Central structured AI-agent tool authorization engine.
pub struct ToolAuthorizationEngine {
    sessions: Arc<AgentSessionManager>,
    policy: RwLock<ToolAuthPolicy>,
    audit_path: Option<PathBuf>,
    verify_live_process: bool,
    audit_failure_count: AtomicU64,
}

impl ToolAuthorizationEngine {
    pub fn new(
        sessions: Arc<AgentSessionManager>,
        policy: ToolAuthPolicy,
        audit_path: Option<PathBuf>,
    ) -> Self {
        Self {
            sessions,
            policy: RwLock::new(policy),
            audit_path,
            verify_live_process: true,
            audit_failure_count: AtomicU64::new(0),
        }
    }

    /// Configures whether live OS kernel process checks run during authorization
    /// (enabled by default; can be disabled in synthetic unit tests with mock PIDs).
    pub fn with_live_process_verification(mut self, enabled: bool) -> Self {
        self.verify_live_process = enabled;
        self
    }

    /// Grants least-privilege capabilities to a specific session by fingerprint.
    /// Acquires `policy.write()` before snapshotting active session fingerprints
    /// (consistent `policy -> sessions.store` lock order) so concurrent session
    /// creation and capability grants cannot be evicted by a stale snapshot.
    /// Fails closed without modifying capabilities if `active_session_fingerprints`
    /// fails (e.g., poisoned session-store mutex).
    pub fn set_session_capability(&self, session_fingerprint: &str, cap: SessionCapability) {
        if let Ok(mut pol) = self.policy.write() {
            if pol.session_capabilities.len() >= 64 {
                let Ok(active) = self.sessions.active_session_fingerprints() else {
                    return;
                };
                pol.session_capabilities.retain(|fp, _| active.contains(fp));
            }
            if pol.session_capabilities.len() >= MAX_SESSION_CAPABILITIES
                && !pol.session_capabilities.contains_key(session_fingerprint)
            {
                return;
            }
            pol.session_capabilities
                .insert(session_fingerprint.to_string(), cap);
        }
    }

    /// Returns a reference to the underlying agent session manager.
    pub fn sessions(&self) -> &Arc<AgentSessionManager> {
        &self.sessions
    }

    /// Returns a reference to the engine policy lock.
    pub fn policy(&self) -> &RwLock<ToolAuthPolicy> {
        &self.policy
    }

    /// Returns the optional custom audit-ledger path configured on this engine.
    pub fn audit_path(&self) -> Option<&Path> {
        self.audit_path.as_deref()
    }

    /// Returns the number of failed audit-recording attempts observed during
    /// invalid-session denials (saturating at `u64::MAX`).
    pub fn audit_failure_count(&self) -> u64 {
        self.audit_failure_count.load(Ordering::Relaxed)
    }

    /// Evaluates a structured tool request end-to-end and records the decision atomically.
    pub fn authorize(&self, req: &ToolAuthRequest) -> Result<ToolAuthResult, ToolAuthError> {
        let session_fp = fingerprint_session_id(&req.session_id);
        let action_cat = req.action.category().to_string();

        // 1-4. Validate session, process identity, expiration, revocation, replay sequence, and workspace
        let validation_ctx = SessionValidationContext {
            observed_peer_pid: req.peer_pid,
            verify_live_process: self.verify_live_process,
            sequence: Some(req.sequence),
            expected_workspace: req.expected_workspace.clone(),
            ..Default::default()
        };

        let session = match self
            .sessions
            .validate_session(&req.session_id, &validation_ctx)
        {
            Ok(s) => s,
            Err(e) => {
                // Record sanitized denial for invalid/expired/revoked session
                let sanitized = sanitize_action_resource(&req.action);
                if self
                    .record_audit(
                        None,
                        &session_fp,
                        &action_cat,
                        &sanitized,
                        "deny-session-invalid",
                        &ToolAuthDecision::Deny {
                            reason: e.to_string(),
                        },
                    )
                    .is_err()
                {
                    #[allow(deprecated)]
                    if let Ok(0) = self.audit_failure_count.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |count| Some(count.saturating_add(1)),
                    ) {
                        let mut stderr = std::io::stderr().lock();
                        let _ = std::io::Write::write_all(
                            &mut stderr,
                            b"[secretguard][tool_auth] Audit recording failed during invalid-session denial; authorization remained fail-closed.\n",
                        );
                    }
                }
                return Err(ToolAuthError::Session(e));
            }
        };

        // 5-7. Evaluate deny-first policy rules
        let policy = self
            .policy
            .read()
            .map_err(|_| ToolAuthError::LockPoisoned)?;
        let cap = policy
            .session_capabilities
            .get(&session.session_fingerprint)
            .unwrap_or(&policy.default_capability);

        let (decision, rule_id, sanitized_resource) =
            evaluate_action(&session, cap, &policy, &req.action);

        // 8. Record sanitized audit decision atomically (fail closed on error)
        let audit_sequence = self.record_audit(
            Some(&session),
            &session.session_fingerprint,
            &action_cat,
            &sanitized_resource,
            &rule_id,
            &decision,
        )?;

        Ok(ToolAuthResult {
            decision,
            action_category: action_cat,
            rule_id,
            session_fingerprint: session.session_fingerprint,
            sanitized_resource,
            audit_sequence,
            timestamp_epoch: current_epoch_secs(),
        })
    }

    fn record_audit(
        &self,
        session: Option<&AgentSession>,
        session_fingerprint: &str,
        action_category: &str,
        sanitized_resource: &str,
        rule_id: &str,
        decision: &ToolAuthDecision,
    ) -> Result<u64, ToolAuthError> {
        let ident = match session {
            Some(s) => IdentityContext {
                pid: s.identity.pid,
                ppid: s.identity.ppid,
                executable_name: s.identity.executable_name.clone(),
                executable_path: s.identity.executable_path.clone(),
                binary_hash: s.identity.binary_hash.clone(),
                lineage: vec![s.identity.executable_name.clone()],
                requester_type: s.identity.requester_type,
                trust_tier: s.identity.trust_tier,
                trust_score: 0,
                is_interactive_tty: false,
                working_dir: s.workspace_scope.clone(),
                git_repo: s.identity.git_repo.clone(),
            },
            None => IdentityContext::current(),
        };

        // Never include raw session_id, secrets, or raw prompts in audit target_resource.
        let audit_target = format!(
            "fp={} cat={} rule={} res={}",
            session_fingerprint, action_category, rule_id, sanitized_resource
        );
        let req = OperationRequest::with_diagnostic_resource(
            ident,
            "TOOL_AUTH",
            OperationType::McpToolCall(action_category.to_string()),
            &audit_target,
            &audit_target,
        );

        let policy_decision = match decision {
            ToolAuthDecision::Allow => AuthorizationDecision::AllowDelegated,
            ToolAuthDecision::Deny { reason } => AuthorizationDecision::Deny {
                reason: format!("[{}] {}", rule_id, reason),
            },
            ToolAuthDecision::ApprovalRequired { reason, risk_level } => {
                AuthorizationDecision::RequireHumanApproval {
                    prompt: format!("[{}] {}", rule_id, reason),
                    risk_level: risk_level.clone(),
                }
            }
        };

        let record =
            AuditLedger::append_decision_atomic(&req, &policy_decision, self.audit_path.as_deref())
                .map_err(ToolAuthError::AuditFailure)?;

        Ok(record.sequence_number)
    }
}

fn evaluate_action(
    session: &AgentSession,
    cap: &SessionCapability,
    policy: &ToolAuthPolicy,
    action: &ToolAction,
) -> (ToolAuthDecision, String, String) {
    let sanitized = sanitize_action_resource(action);

    // Tier0Blocked is always denied regardless of capability overrides
    if session.identity.trust_tier == TrustTier::Tier0Blocked {
        return (
            ToolAuthDecision::Deny {
                reason: "Agent trust tier is Tier0Blocked".to_string(),
            },
            "deny-trust-tier-blocked".to_string(),
            sanitized,
        );
    }

    match action {
        ToolAction::FileRead { path } => evaluate_file_action(session, cap, policy, path, false),
        ToolAction::FileWrite {
            path,
            create_if_missing: _,
        } => evaluate_file_action(session, cap, policy, path, true),
        ToolAction::ShellExec {
            program,
            args,
            working_dir,
        } => evaluate_shell_action(session, cap, policy, program, args, working_dir.as_deref()),
        ToolAction::NetworkEgress {
            url,
            method,
            resolved_ips,
        } => evaluate_network_action(cap, policy, url, method, resolved_ips),
        ToolAction::Unknown { action_name } => (
            ToolAuthDecision::Deny {
                reason: format!("Unknown tool action '{}' denied by default", action_name),
            },
            "deny-unknown-action".to_string(),
            sanitized,
        ),
    }
}

fn evaluate_file_action(
    session: &AgentSession,
    cap: &SessionCapability,
    policy: &ToolAuthPolicy,
    path: &Path,
    is_write: bool,
) -> (ToolAuthDecision, String, String) {
    let sanitized = sanitize_path_for_audit(path);

    // 0. Reject Windows device namespaces and malformed NTFS ADS syntax before canonicalization
    #[cfg(windows)]
    if let Err(reason) = validate_windows_path_safety(path) {
        return (
            ToolAuthDecision::Deny { reason },
            "deny-unsafe-windows-path".to_string(),
            sanitized,
        );
    }

    // 1. Sensitive path check on raw components first (catches e.g. ".env", ".env:secret", ".ssh/id_rsa")
    if let Some(reason) = detect_sensitive_path(path) {
        return (
            ToolAuthDecision::Deny { reason },
            "deny-sensitive-path".to_string(),
            sanitized,
        );
    }

    // 2. Reject '..' traversal before joining, anchor relative paths against session.workspace_scope,
    // and resolve symlinks/junctions safely.
    if path
        .to_string_lossy()
        .split(['/', '\\'])
        .any(|seg| seg == "..")
    {
        return (
            ToolAuthDecision::Deny {
                reason: "Path traversal or unresolvable workspace path rejected".to_string(),
            },
            "deny-path-traversal".to_string(),
            sanitized,
        );
    }
    let effective_path = if path.is_relative() {
        session.workspace_scope.join(path)
    } else {
        path.to_path_buf()
    };
    let resolved = match resolve_workspace_path(&effective_path) {
        Ok(p) => p,
        Err(_) => {
            return (
                ToolAuthDecision::Deny {
                    reason: "Path traversal or unresolvable workspace path rejected".to_string(),
                },
                "deny-path-traversal".to_string(),
                sanitized,
            );
        }
    };

    // 3. Re-validate resolved path on Windows and run sensitive path check on canonical path
    #[cfg(windows)]
    if let Err(reason) = validate_windows_path_safety(&resolved) {
        return (
            ToolAuthDecision::Deny { reason },
            "deny-unsafe-windows-path".to_string(),
            sanitized,
        );
    }

    if let Some(reason) = detect_sensitive_path(&resolved) {
        return (
            ToolAuthDecision::Deny { reason },
            "deny-sensitive-path".to_string(),
            sanitized,
        );
    }

    // 4. Explicit deny paths check (relative deny entries are anchored to session.workspace_scope;
    // fail-closed if any configured deny entry is invalid/unresolvable)
    for denied in &policy.explicit_deny_paths {
        if denied
            .to_string_lossy()
            .split(['/', '\\'])
            .any(|seg| seg == "..")
        {
            return (
                ToolAuthDecision::Deny {
                    reason: "Explicit deny policy contains parent traversal (fail-closed)"
                        .to_string(),
                },
                "deny-explicit-path".to_string(),
                sanitized,
            );
        }

        let effective_denied = if denied.is_relative() {
            session.workspace_scope.join(denied)
        } else {
            denied.to_path_buf()
        };

        #[cfg(windows)]
        if validate_windows_path_safety(&effective_denied).is_err() {
            return (
                ToolAuthDecision::Deny {
                    reason: "Explicit deny policy contains an invalid Windows path (fail-closed)"
                        .to_string(),
                },
                "deny-explicit-path".to_string(),
                sanitized,
            );
        }

        let canon_denied = match resolve_workspace_path(&effective_denied) {
            Ok(p) => {
                // Fail closed if neither the denied path nor its immediate parent directory exists
                let parent_exists = p
                    .parent()
                    .is_some_and(|par| std::fs::canonicalize(par).is_ok());
                if std::fs::canonicalize(&p).is_err() && !parent_exists {
                    return (
                        ToolAuthDecision::Deny {
                            reason:
                                "Explicit deny policy parent directory does not exist (fail-closed)"
                                    .to_string(),
                        },
                        "deny-explicit-path".to_string(),
                        sanitized,
                    );
                }
                p
            }
            Err(_) => {
                return (
                    ToolAuthDecision::Deny {
                        reason: "Explicit deny policy contains an unresolvable path (fail-closed)"
                            .to_string(),
                    },
                    "deny-explicit-path".to_string(),
                    sanitized,
                );
            }
        };

        #[cfg(windows)]
        if validate_windows_path_safety(&canon_denied).is_err() {
            return (
                ToolAuthDecision::Deny {
                    reason:
                        "Explicit deny policy resolved to an invalid Windows path (fail-closed)"
                            .to_string(),
                },
                "deny-explicit-path".to_string(),
                sanitized,
            );
        }

        if path_starts_with_policy(&resolved, &canon_denied) {
            return (
                ToolAuthDecision::Deny {
                    reason: "Path is explicitly denied by policy".to_string(),
                },
                "deny-explicit-path".to_string(),
                sanitized,
            );
        }
    }

    // 5. Enforce bound workspace boundary (case-insensitive on Windows, case-sensitive on Unix/macOS)
    if !path_starts_with_policy(&resolved, &session.workspace_scope) {
        return (
            ToolAuthDecision::Deny {
                reason: "Target path escapes bound session workspace".to_string(),
            },
            "deny-workspace-escape".to_string(),
            sanitized,
        );
    }

    // 5b. Block configured SecretGuard state paths even when nested inside workspace_scope
    if is_configured_secretguard_path(&resolved, &session.workspace_scope) {
        return (
            ToolAuthDecision::Deny {
                reason: "Access to configured SecretGuard vault/key/state path is prohibited"
                    .to_string(),
            },
            "deny-sensitive-path".to_string(),
            sanitized,
        );
    }

    // 6. Session capability check (deny-by-default)
    if is_write {
        if cap.allow_file_write {
            (
                ToolAuthDecision::Allow,
                "allow-workspace-file-write".to_string(),
                sanitized,
            )
        } else {
            (
                ToolAuthDecision::Deny {
                    reason: "Session lacks file_write capability".to_string(),
                },
                "deny-default-file-write".to_string(),
                sanitized,
            )
        }
    } else if cap.allow_file_read {
        (
            ToolAuthDecision::Allow,
            "allow-workspace-file-read".to_string(),
            sanitized,
        )
    } else {
        (
            ToolAuthDecision::Deny {
                reason: "Session lacks file_read capability".to_string(),
            },
            "deny-default-file-read".to_string(),
            sanitized,
        )
    }
}

#[cfg(windows)]
fn validate_windows_path_safety(path: &Path) -> Result<(), String> {
    use std::path::Prefix;

    let raw_lossy = path.to_string_lossy();
    if raw_lossy.contains('\0') {
        return Err("NUL byte in Windows path is prohibited".to_string());
    }
    if raw_lossy.starts_with(r"\??\") || raw_lossy.starts_with(r"\\?\GLOBALROOT") {
        return Err("Windows NT object/device namespace path is prohibited".to_string());
    }

    let mut seen_root_after_no_prefix = false;
    for (idx, comp) in path.components().enumerate() {
        match comp {
            Component::Prefix(prefix_comp) => match prefix_comp.kind() {
                Prefix::Disk(_)
                | Prefix::UNC(_, _)
                | Prefix::VerbatimDisk(_)
                | Prefix::VerbatimUNC(_, _) => {}
                Prefix::DeviceNS(_) | Prefix::Verbatim(_) => {
                    return Err(
                        "Windows device or unsupported verbatim namespace path is prohibited"
                            .to_string(),
                    );
                }
            },
            Component::RootDir if idx == 0 => {
                seen_root_after_no_prefix = true;
            }
            Component::Normal(s) => {
                let s_str = s.to_string_lossy();
                if seen_root_after_no_prefix && idx == 1 && s_str == "??" {
                    return Err("Windows NT object namespace path is prohibited".to_string());
                }
                if s_str.contains(':') {
                    let parts: Vec<&str> = s_str.split(':').collect();
                    let base = parts[0].trim_end_matches(['.', ' ']);
                    if base.is_empty() {
                        return Err(
                            "Malformed NTFS alternate data stream with empty base name".to_string()
                        );
                    }
                    if parts.len() > 3 {
                        return Err("Malformed NTFS alternate data stream syntax".to_string());
                    }
                    if parts.len() == 2 && parts[1].trim().is_empty() {
                        return Err(
                            "Malformed NTFS alternate data stream with empty stream name"
                                .to_string(),
                        );
                    }
                    if parts.len() == 3 && parts[2].trim().is_empty() {
                        return Err(
                            "Malformed NTFS alternate data stream with empty stream type"
                                .to_string(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

pub fn path_starts_with_policy(path: &Path, base: &Path) -> bool {
    #[cfg(windows)]
    {
        let (Some(path_comps), Some(base_comps)) = (
            windows_normalized_components(path),
            windows_normalized_components(base),
        ) else {
            return false;
        };
        if base_comps.is_empty() || path_comps.len() < base_comps.len() {
            return false;
        }
        path_comps[..base_comps.len()] == base_comps[..]
    }
    #[cfg(target_os = "macos")]
    {
        let normalize = |p: &Path| -> Option<Vec<String>> {
            let mut comps = Vec::new();
            for c in p.components() {
                match c {
                    Component::CurDir => continue,
                    Component::ParentDir => return None,
                    _ => comps.push(c.as_os_str().to_string_lossy().to_lowercase()),
                }
            }
            Some(comps)
        };
        let (Some(p_comps), Some(b_comps)) = (normalize(path), normalize(base)) else {
            return false;
        };
        if b_comps.is_empty() || p_comps.len() < b_comps.len() {
            return false;
        }
        p_comps[..b_comps.len()] == b_comps[..]
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.starts_with(base)
    }
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum NormalizedWinComponent {
    Disk(u8),
    Unc(String, String),
    RootDir,
    Normal(String),
}

#[cfg(windows)]
fn windows_normalized_components(path: &Path) -> Option<Vec<NormalizedWinComponent>> {
    use std::path::Prefix;

    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix_comp) => match prefix_comp.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    out.push(NormalizedWinComponent::Disk(d.to_ascii_uppercase()));
                }
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    out.push(NormalizedWinComponent::Unc(
                        server.to_string_lossy().to_ascii_lowercase(),
                        share.to_string_lossy().to_ascii_lowercase(),
                    ));
                }
                Prefix::DeviceNS(_) | Prefix::Verbatim(_) => return None,
            },
            Component::RootDir => out.push(NormalizedWinComponent::RootDir),
            Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(s) => {
                out.push(NormalizedWinComponent::Normal(
                    normalize_component_for_sensitive_check(s),
                ));
            }
        }
    }
    Some(out)
}

fn normalize_component_for_sensitive_check(s: &std::ffi::OsStr) -> String {
    #[cfg(windows)]
    {
        let raw = s.to_string_lossy();
        let base = raw.split(':').next().unwrap_or("");
        base.trim_end_matches(['.', ' ']).to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string_lossy().to_ascii_lowercase()
    }
}

fn is_configured_secretguard_path(resolved: &Path, workspace_scope: &Path) -> bool {
    let anchor = |cfg: &Path| {
        let anchored = if cfg.is_relative() {
            workspace_scope.join(cfg)
        } else {
            cfg.to_path_buf()
        };
        std::fs::canonicalize(&anchored)
            .or_else(|_| resolve_workspace_path(&anchored))
            .unwrap_or(anchored)
    };

    for var in ["SECRETGUARD_MASTER_KEY_PATH", "SECRETGUARD_VAULT_PATH"] {
        if let Some(p) = std::env::var_os(var) {
            let pb = PathBuf::from(p);
            if !pb.as_os_str().is_empty() && path_starts_with_policy(resolved, &anchor(&pb)) {
                return true;
            }
        }
    }

    if let Some(p) = std::env::var_os("SECRETGUARD_DIR") {
        let pb = PathBuf::from(p);
        if !pb.as_os_str().is_empty() {
            let canon_dir = anchor(&pb);
            if path_starts_with_policy(resolved, &canon_dir) {
                let canon_ws = std::fs::canonicalize(workspace_scope)
                    .or_else(|_| resolve_workspace_path(workspace_scope))
                    .unwrap_or_else(|_| workspace_scope.to_path_buf());
                let ws_is_nested_under_dir = path_starts_with_policy(&canon_ws, &canon_dir)
                    && !path_starts_with_policy(&canon_dir, &canon_ws);
                if ws_is_nested_under_dir {
                    // Isolated test setups occasionally place `workspace_scope` inside
                    // `SECRETGUARD_DIR`; still block `SECRETGUARD_DIR` itself, direct state
                    // files, and every sibling/nested directory outside `workspace_scope`.
                    if !path_starts_with_policy(resolved, &canon_ws) {
                        return true;
                    }
                } else {
                    // Standard layout: block `SECRETGUARD_DIR` and every descendant recursively.
                    return true;
                }
            }
        }
    }

    false
}

fn detect_sensitive_path(path: &Path) -> Option<String> {
    let components: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(normalize_component_for_sensitive_check(s)),
            _ => None,
        })
        .collect();

    for (idx, comp) in components.iter().enumerate() {
        // .env files
        if comp == ".env" || comp.starts_with(".env.") {
            return Some("Access to .env environment secret file is prohibited".to_string());
        }
        // SSH directories & keys
        if comp == ".ssh"
            || comp == "id_rsa"
            || comp == "id_ed25519"
            || comp == "id_ecdsa"
            || comp == "authorized_keys"
        {
            return Some("Access to SSH key/directory is prohibited".to_string());
        }
        // Cloud credential directories
        if comp == ".aws" || comp == ".azure" || comp == ".gcloud" || comp == ".kube" {
            return Some("Access to cloud/cluster credential directory is prohibited".to_string());
        }
        if comp == ".docker"
            && components
                .get(idx + 1)
                .is_some_and(|next| next == "config.json")
        {
            return Some("Access to Docker credential config is prohibited".to_string());
        }
        // SecretGuard vault, keys, tokens, nonces, and audit ledger
        if comp == ".secretguard"
            || comp == "vault.enc"
            || comp == ".master.key"
            || comp == "ipc.token"
            || comp == "audit.jsonl"
            || comp == "audit.key"
            || comp == "audit.hmac.key"
            || comp == "audit.checkpoint"
            || comp == "audit_checkpoint.json"
            || comp == "audit_ledger.json"
            || comp == "audit_ledger.lock"
            || comp == ".audit_ledger.lock"
            || comp == ".audit_ledger.owner"
            || comp == "lifecycle.json"
            || comp == "approval_nonces.json"
        {
            return Some("Access to SecretGuard vault/key/audit file is prohibited".to_string());
        }
        // Git hooks and security config
        if comp == ".git"
            && components
                .get(idx + 1)
                .is_some_and(|next| next == "hooks" || next == "config")
        {
            return Some("Access to Git hooks or config is prohibited".to_string());
        }
        if comp == ".gitconfig" || comp == ".npmrc" || comp == ".pypirc" || comp == ".netrc" {
            return Some(
                "Access to credential/security configuration file is prohibited".to_string(),
            );
        }
    }

    None
}

fn evaluate_shell_action(
    session: &AgentSession,
    cap: &SessionCapability,
    policy: &ToolAuthPolicy,
    program: &str,
    args: &[String],
    working_dir: Option<&Path>,
) -> (ToolAuthDecision, String, String) {
    let prog_norm = normalize_program_name(program);
    let sanitized = format!("prog={} argc={}", prog_norm, args.len());

    if program.trim().is_empty() || program.contains("..") || has_shell_metacharacters(program) {
        return (
            ToolAuthDecision::Deny {
                reason: "Malformed or unsafe program identifier".to_string(),
            },
            "deny-shell-malformed-program".to_string(),
            sanitized,
        );
    }

    // Validate working_dir stays within workspace scope
    if let Some(wd) = working_dir {
        if wd
            .to_string_lossy()
            .split(['/', '\\'])
            .any(|seg| seg == "..")
        {
            return (
                ToolAuthDecision::Deny {
                    reason: "Shell working_dir escapes bound session workspace".to_string(),
                },
                "deny-shell-workspace-escape".to_string(),
                sanitized,
            );
        }
        let effective_wd = if wd.is_relative() {
            session.workspace_scope.join(wd)
        } else {
            wd.to_path_buf()
        };
        match resolve_workspace_path(&effective_wd) {
            Ok(resolved_wd) if path_starts_with_policy(&resolved_wd, &session.workspace_scope) => {}
            _ => {
                return (
                    ToolAuthDecision::Deny {
                        reason: "Shell working_dir escapes bound session workspace".to_string(),
                    },
                    "deny-shell-workspace-escape".to_string(),
                    sanitized,
                );
            }
        }
    }

    // Reject shell interpreters/wrappers to prevent structured bypasses
    if is_shell_interpreter(&prog_norm) {
        return (
            ToolAuthDecision::Deny {
                reason: format!(
                    "Direct shell interpreter '{}' is prohibited in structured ShellExec",
                    prog_norm
                ),
            },
            "deny-shell-interpreter".to_string(),
            sanitized,
        );
    }

    // Inspect all arguments for chaining, redirects, command substitution, and obfuscation
    for arg in args {
        if let Some(reason) = detect_shell_injection_or_obfuscation(arg) {
            return (
                ToolAuthDecision::Deny { reason },
                "deny-shell-chaining-or-obfuscation".to_string(),
                sanitized,
            );
        }
    }

    // Deny dangerous command classes regardless of session capability
    if let Some(reason) = detect_dangerous_command_class(&prog_norm, args) {
        return (
            ToolAuthDecision::Deny { reason },
            "deny-dangerous-command-class".to_string(),
            sanitized,
        );
    }

    // Explicit deny list takes precedence
    if policy
        .explicit_deny_programs
        .iter()
        .any(|p| normalize_program_name(p) == prog_norm)
    {
        return (
            ToolAuthDecision::Deny {
                reason: format!("Program '{}' is explicitly denied by policy", prog_norm),
            },
            "deny-explicit-program".to_string(),
            sanitized,
        );
    }

    if cap
        .approval_required_shell_programs
        .iter()
        .any(|p| normalize_program_name(p) == prog_norm)
    {
        return (
            ToolAuthDecision::ApprovalRequired {
                reason: format!("Execution of '{}' requires explicit approval", prog_norm),
                risk_level: "High".to_string(),
            },
            "approval-shell-program".to_string(),
            sanitized,
        );
    }

    if cap
        .allowed_shell_programs
        .iter()
        .any(|p| normalize_program_name(p) == prog_norm)
    {
        return (
            ToolAuthDecision::Allow,
            "allow-shell-program".to_string(),
            sanitized,
        );
    }

    (
        ToolAuthDecision::Deny {
            reason: format!("Program '{}' is not permitted for this session", prog_norm),
        },
        "deny-default-shell".to_string(),
        sanitized,
    )
}

fn normalize_program_name(program: &str) -> String {
    let base = Path::new(program.trim())
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| program.trim().to_ascii_lowercase());
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base)
        .to_string()
}

fn has_shell_metacharacters(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '&' | '|' | '>' | '<' | '`' | '$' | '(' | ')' | '{' | '}' | '\n' | '\r'
            )
    })
}

fn is_shell_interpreter(prog: &str) -> bool {
    matches!(
        prog,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "wscript"
            | "cscript"
            | "eval"
    )
}

fn detect_shell_injection_or_obfuscation(arg: &str) -> Option<String> {
    if arg.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Some("Control character or newline in shell argument rejected".to_string());
    }
    for pat in [
        ";", "&&", "||", "|", "`", "$(", "${", "<(", ">(", ">>", "<<",
    ] {
        if arg.contains(pat) {
            return Some(format!(
                "Shell chaining, redirect, or substitution operator '{}' rejected",
                pat
            ));
        }
    }
    if arg.contains('>') || arg.contains('<') {
        return Some("Shell I/O redirection operator rejected".to_string());
    }
    let lower = arg.to_ascii_lowercase();
    if lower.contains("-encodedcommand")
        || lower.contains("frombase64string")
        || lower.contains("\\x")
    {
        return Some("Obfuscated/encoded shell argument rejected".to_string());
    }
    None
}

fn detect_dangerous_command_class(prog: &str, args: &[String]) -> Option<String> {
    if matches!(
        prog,
        "rm" | "rmdir"
            | "del"
            | "erase"
            | "format"
            | "mkfs"
            | "dd"
            | "shred"
            | "wipefs"
            | "fdisk"
            | "diskpart"
    ) {
        return Some(format!(
            "Destructive filesystem/disk command '{}' is prohibited",
            prog
        ));
    }
    if matches!(
        prog,
        "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "scp"
            | "sftp"
            | "ftp"
            | "ssh"
            | "telnet"
            | "invoke-webrequest"
            | "invoke-restmethod"
            | "iwr"
            | "irm"
    ) {
        return Some(format!(
            "Network exfiltration/transfer tool '{}' is prohibited in ShellExec",
            prog
        ));
    }
    if matches!(
        prog,
        "sudo" | "su" | "doas" | "runas" | "chmod" | "chown" | "icacls" | "takeown"
    ) {
        return Some(format!(
            "Privilege escalation/permission mutation command '{}' is prohibited",
            prog
        ));
    }
    // Inline code execution flags on scripting runtimes
    if matches!(
        prog,
        "python" | "python3" | "node" | "ruby" | "perl" | "php"
    ) && args
        .iter()
        .any(|a| matches!(a.as_str(), "-c" | "-e" | "-r"))
    {
        return Some(format!(
            "Inline code execution flag on '{}' is prohibited",
            prog
        ));
    }
    None
}

fn evaluate_network_action(
    cap: &SessionCapability,
    policy: &ToolAuthPolicy,
    url: &str,
    method: &str,
    resolved_ips: &[IpAddr],
) -> (ToolAuthDecision, String, String) {
    let authority = match parse_canonical_url(url) {
        Ok(a) => a,
        Err(e) => {
            return (
                ToolAuthDecision::Deny { reason: e },
                "deny-ssrf-invalid-url".to_string(),
                sanitize_url_for_audit(url, method),
            );
        }
    };

    let sanitized = format!(
        "{} {}://{}:{}",
        method, authority.scheme, authority.host, authority.port
    );

    if authority.scheme != "https" && authority.scheme != "http" {
        return (
            ToolAuthDecision::Deny {
                reason: format!("Prohibited URL scheme '{}'", authority.scheme),
            },
            "deny-network-scheme".to_string(),
            sanitized,
        );
    }

    let host_lower = authority.host.to_ascii_lowercase();

    // Explicit deny domains take precedence
    if policy
        .explicit_deny_domains
        .iter()
        .any(|d| domain_matches(&host_lower, d))
    {
        return (
            ToolAuthDecision::Deny {
                reason: format!("Destination host '{}' is explicitly denied", host_lower),
            },
            "deny-explicit-domain".to_string(),
            sanitized,
        );
    }

    // Internal / metadata hostname check
    if !cap.allow_private_network && is_internal_or_metadata_hostname(&host_lower) {
        return (
            ToolAuthDecision::Deny {
                reason: format!(
                    "Internal/loopback/metadata host '{}' is prohibited",
                    host_lower
                ),
            },
            "deny-ssrf-internal-host".to_string(),
            sanitized,
        );
    }

    // Direct IP literal check (including IPv4-mapped IPv6 and numeric/hex/octal obfuscation)
    if let Some(ip) = parse_ip_including_obfuscated(&host_lower) {
        if !cap.allow_private_network && is_private_or_restricted_ip(&ip) {
            return (
                ToolAuthDecision::Deny {
                    reason: format!("Private/restricted IP '{}' is prohibited", ip),
                },
                "deny-ssrf-private-ip".to_string(),
                sanitized,
            );
        }
    }

    // Check caller/resolver-supplied resolved IPs for DNS rebinding / inconsistency
    for ip in resolved_ips {
        if !cap.allow_private_network && is_private_or_restricted_ip(ip) {
            return (
                ToolAuthDecision::Deny {
                    reason: format!(
                        "Host '{}' resolved to private/restricted IP '{}' (SSRF protection)",
                        host_lower, ip
                    ),
                },
                "deny-ssrf-resolved-private-ip".to_string(),
                sanitized,
            );
        }
    }

    if !cap.allow_network_egress {
        return (
            ToolAuthDecision::Deny {
                reason: "Session lacks network_egress capability".to_string(),
            },
            "deny-default-network".to_string(),
            sanitized,
        );
    }

    if cap
        .allowed_network_domains
        .iter()
        .any(|d| domain_matches(&host_lower, d))
    {
        (
            ToolAuthDecision::Allow,
            "allow-network-domain".to_string(),
            sanitized,
        )
    } else {
        (
            ToolAuthDecision::Deny {
                reason: format!(
                    "Destination '{}' is not in session allowed_network_domains",
                    host_lower
                ),
            },
            "deny-network-not-allowlisted".to_string(),
            sanitized,
        )
    }
}

fn is_internal_or_metadata_hostname(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host == "host.docker.internal"
        || host.starts_with("metadata.")
}

fn parse_ip_including_obfuscated(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    // Single-integer decimal or hex IPv4 (e.g., 2130706433 or 0x7f000001)
    if let Some(hex_body) = host.strip_prefix("0x") {
        if let Ok(val) = u32::from_str_radix(hex_body, 16) {
            return Some(IpAddr::V4(Ipv4Addr::from(val)));
        }
    }
    if host.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(val) = host.parse::<u32>() {
            return Some(IpAddr::V4(Ipv4Addr::from(val)));
        }
    }
    // Dotted octal/hex octets (e.g., 0177.0.0.1 or 0x7f.0.0.1)
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 {
        let mut octets = [0u8; 4];
        for (i, part) in parts.iter().enumerate() {
            let parsed = if let Some(h) = part.strip_prefix("0x") {
                u8::from_str_radix(h, 16).ok()
            } else if part.starts_with('0') && part.len() > 1 {
                u8::from_str_radix(&part[1..], 8).ok()
            } else {
                part.parse::<u8>().ok()
            };
            octets[i] = parsed?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    None
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    host == pat || host.ends_with(&format!(".{}", pat))
}

fn sanitize_action_resource(action: &ToolAction) -> String {
    match action {
        ToolAction::FileRead { path } | ToolAction::FileWrite { path, .. } => {
            sanitize_path_for_audit(path)
        }
        ToolAction::ShellExec { program, args, .. } => {
            format!(
                "prog={} argc={}",
                normalize_program_name(program),
                args.len()
            )
        }
        ToolAction::NetworkEgress { url, method, .. } => sanitize_url_for_audit(url, method),
        ToolAction::Unknown { action_name } => format!("unknown:{}", action_name),
    }
}

fn sanitize_path_for_audit(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "<path>".to_string())
}

fn sanitize_url_for_audit(url: &str, method: &str) -> String {
    match parse_canonical_url(url) {
        Ok(a) => format!("{} {}://{}:{}", method, a.scheme, a.host, a.port),
        Err(_) => format!("{} <invalid-url>", method),
    }
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_session::{AgentIdentity, SessionLimits};
    use crate::identity::IdentityContext;

    #[test]
    fn test_tool_auth_engine_fails_closed_when_policy_lock_poisoned() {
        let base = std::env::temp_dir().join(format!("sg_ta_poison_{}", std::process::id()));
        let ws = base.join("ws");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&ws).unwrap();

        let prev_dir = std::env::var_os("SECRETGUARD_DIR");
        std::env::set_var("SECRETGUARD_DIR", &base);

        let sessions = Arc::new(AgentSessionManager::new(SessionLimits::default()));
        let session = sessions
            .create_session(
                AgentIdentity::from_identity_context(&IdentityContext::current()),
                ws.clone(),
            )
            .unwrap();
        let audit_path = base.join("audit.json");
        let engine = Arc::new(
            ToolAuthorizationEngine::new(
                Arc::clone(&sessions),
                ToolAuthPolicy::default(),
                Some(audit_path),
            )
            .with_live_process_verification(false),
        );

        let eng_c = Arc::clone(&engine);
        let _ = std::thread::spawn(move || {
            let _guard = eng_c.policy().write().unwrap();
            panic!("intentional policy lock poison");
        })
        .join();

        let err = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                peer_pid: None,
                sequence: 1,
                expected_workspace: Some(ws),
                action: ToolAction::FileRead {
                    path: PathBuf::from("README.md"),
                },
            })
            .unwrap_err();
        assert_eq!(err, ToolAuthError::LockPoisoned);

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_set_session_capability_does_not_prune_when_session_store_poisoned() {
        let sessions = Arc::new(AgentSessionManager::new(SessionLimits::default()));
        let engine =
            ToolAuthorizationEngine::new(Arc::clone(&sessions), ToolAuthPolicy::default(), None);

        // Seed 64 capability entries to reach the pruning threshold.
        for i in 0..64 {
            engine.set_session_capability(
                &format!("existing_fp_{}", i),
                SessionCapability {
                    allow_file_read: false,
                    ..SessionCapability::default()
                },
            );
        }

        // Poison the session-store mutex using the cfg(test) helper.
        AgentSessionManager::poison_store_for_test(&sessions);

        // Attempt to grant a new capability at the pruning threshold.
        engine.set_session_capability(
            "new_fp_while_poisoned",
            SessionCapability {
                allow_file_read: true,
                ..SessionCapability::default()
            },
        );

        let pol = engine.policy().read().unwrap();
        assert_eq!(
            pol.session_capabilities.len(),
            64,
            "existing capabilities must not be wiped when session store is poisoned"
        );
        for i in 0..64 {
            assert!(
                pol.session_capabilities
                    .contains_key(&format!("existing_fp_{}", i)),
                "existing_fp_{} must remain intact",
                i
            );
        }
        assert!(
            !pol.session_capabilities
                .contains_key("new_fp_while_poisoned"),
            "no new capability may be inserted when snapshot fails"
        );
    }

    #[test]
    fn test_detect_sensitive_path_blocks_all_secretguard_state_files() {
        for name in [
            ".master.key",
            "vault.enc",
            "ipc.token",
            "audit.jsonl",
            "audit.key",
            "audit.hmac.key",
            "audit.checkpoint",
            "audit_checkpoint.json",
            "audit_ledger.json",
            "audit_ledger.lock",
            ".audit_ledger.lock",
            ".audit_ledger.owner",
            "lifecycle.json",
            "approval_nonces.json",
        ] {
            let p = PathBuf::from("/tmp/workspace").join(name);
            assert!(
                detect_sensitive_path(&p).is_some(),
                "expected sensitive-path block for {}",
                name
            );
        }
    }

    #[test]
    fn test_is_configured_secretguard_path_blocks_nested_state_and_preserves_nested_ws() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("sg_tool_auth_nested_{}", nanos));
        let sg_dir = base.join("sg_state");
        let sg_nested = sg_dir.join("sub").join("deep");
        let nested_ws = sg_dir.join("ws");
        let sibling_dir = base.join("sg_state_other");
        let normal_ws = base.join("normal_ws");
        let _ = std::fs::create_dir_all(&sg_nested);
        let _ = std::fs::create_dir_all(nested_ws.join("src"));
        let _ = std::fs::create_dir_all(&sibling_dir);
        let _ = std::fs::create_dir_all(&normal_ws);

        let direct_file = sg_dir.join("direct.bin");
        let nested_file = sg_nested.join("backup.bin");
        let ws_code = nested_ws.join("src").join("main.rs");
        let sibling_file = sibling_dir.join("ok.rs");
        std::fs::write(&direct_file, b"x").unwrap();
        std::fs::write(&nested_file, b"x").unwrap();
        std::fs::write(&ws_code, b"fn main() {}").unwrap();
        std::fs::write(&sibling_file, b"ok").unwrap();

        let prev_dir = std::env::var_os("SECRETGUARD_DIR");
        let prev_key = std::env::var_os("SECRETGUARD_MASTER_KEY_PATH");
        let prev_vault = std::env::var_os("SECRETGUARD_VAULT_PATH");
        std::env::set_var("SECRETGUARD_DIR", &sg_dir);
        std::env::remove_var("SECRETGUARD_MASTER_KEY_PATH");
        std::env::remove_var("SECRETGUARD_VAULT_PATH");

        // 1. Standard layout: normal_ws outside sg_dir -> exact dir, direct, and nested descendants all blocked
        let canon_sg = std::fs::canonicalize(&sg_dir).unwrap();
        let canon_direct = std::fs::canonicalize(&direct_file).unwrap();
        let canon_nested = std::fs::canonicalize(&nested_file).unwrap();
        let canon_sibling = std::fs::canonicalize(&sibling_file).unwrap();
        let canon_ws_code = std::fs::canonicalize(&ws_code).unwrap();

        assert!(is_configured_secretguard_path(&canon_sg, &normal_ws));
        assert!(is_configured_secretguard_path(&canon_direct, &normal_ws));
        assert!(is_configured_secretguard_path(&canon_nested, &normal_ws));
        assert!(!is_configured_secretguard_path(&canon_sibling, &normal_ws));

        // 2. Nested isolated test layout: ws inside sg_dir -> state/sibling nested files blocked, ws code allowed
        assert!(is_configured_secretguard_path(&canon_sg, &nested_ws));
        assert!(is_configured_secretguard_path(&canon_direct, &nested_ws));
        assert!(is_configured_secretguard_path(&canon_nested, &nested_ws));
        assert!(!is_configured_secretguard_path(&canon_ws_code, &nested_ws));

        // 3. Relative SECRETGUARD_DIR override anchored to workspace_scope
        std::env::set_var("SECRETGUARD_DIR", "rel_state");
        let rel_nested = normal_ws.join("rel_state").join("sub").join("secret.dat");
        std::fs::create_dir_all(rel_nested.parent().unwrap()).unwrap();
        std::fs::write(&rel_nested, b"x").unwrap();
        let canon_rel_nested = std::fs::canonicalize(&rel_nested).unwrap();
        assert!(is_configured_secretguard_path(
            &canon_rel_nested,
            &normal_ws
        ));

        // Restore env and clean up
        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_MASTER_KEY_PATH", v),
            None => std::env::remove_var("SECRETGUARD_MASTER_KEY_PATH"),
        }
        match prev_vault {
            Some(v) => std::env::set_var("SECRETGUARD_VAULT_PATH", v),
            None => std::env::remove_var("SECRETGUARD_VAULT_PATH"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
