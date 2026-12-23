//! AI Agent Identity & Bounded Session Lifecycle for SecretGuard
//!
//! Provides a thread-safe, bounded, revocable session model for AI coding agents
//! and MCP/IPC clients connecting to SecretGuard.
//!
//! # Security & Threat-Boundary Model
//! - **Cooperative MCP/IPC boundary:** MCP and local IPC hooks are cooperative
//!   mediation controls, not OS-level sandbox containment. A same-UID process
//!   can bypass cooperative hooks if it invokes OS syscalls directly.
//! - **Observational process identity:** PID, executable path, binary hash, and
//!   process start time are used to bind a session to its originating process
//!   and detect PID reuse or binary substitution. They are **never** treated as
//!   proof that an agent is trustworthy or uncompromised (e.g., an approved IDE
//!   or agent binary may still be prompt-injected).
//! - **No secret/prompt storage:** Session records and summaries never store
//!   raw prompts, credentials, or secrets, and raw `session_id` bearer tokens
//!   are redacted from `Debug` output and summary DTOs.

use crate::identity::{
    query_live_process_snapshot, query_process_start_time, IdentityContext, RequesterType,
    TrustTier,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default maximum number of concurrently active agent sessions.
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 64;
/// Default sliding idle timeout for an active agent session (1 hour).
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_secs(3600);
/// Default absolute maximum lifetime for an agent session (4 hours).
pub const DEFAULT_SESSION_MAX_LIFETIME: Duration = Duration::from_secs(14400);
/// Prefix for CSPRNG agent session identifiers.
pub const AGENT_SESSION_ID_PREFIX: &str = "sess_";

/// Strict operational bounds for `AgentSessionManager`.
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    pub max_active_sessions: usize,
    pub idle_ttl: Duration,
    pub max_lifetime: Duration,
    /// When true, every validation request must supply a strictly increasing `sequence`.
    /// Even when false, once a session records a `last_sequence`, subsequent unsequenced
    /// (`sequence: None`) requests are rejected to prevent mixed-mode replay bypasses.
    pub require_sequence: bool,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            idle_ttl: DEFAULT_SESSION_IDLE_TTL,
            max_lifetime: DEFAULT_SESSION_MAX_LIFETIME,
            require_sequence: false,
        }
    }
}

/// Process identity evidence bound to an agent session.
///
/// Note: PID and executable metadata are observational binding evidence,
/// never proof of agent trustworthiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub executable_name: String,
    pub executable_path: Option<PathBuf>,
    pub binary_hash: Option<String>,
    pub requester_type: RequesterType,
    pub trust_tier: TrustTier,
    pub working_dir: PathBuf,
    pub git_repo: Option<String>,
    pub process_start_time: Option<u64>,
}

impl AgentIdentity {
    /// Derives `AgentIdentity` from a kernel-verified `IdentityContext` and
    /// best-effort OS process creation timestamp.
    pub fn from_identity_context(ident: &IdentityContext) -> Self {
        Self {
            pid: ident.pid,
            ppid: ident.ppid,
            executable_name: ident.executable_name.clone(),
            executable_path: ident.executable_path.clone(),
            binary_hash: ident.binary_hash.clone(),
            requester_type: ident.requester_type,
            trust_tier: ident.trust_tier,
            working_dir: ident.working_dir.clone(),
            git_repo: ident.git_repo.clone(),
            process_start_time: query_process_start_time(ident.pid),
        }
    }

    /// Queries the OS kernel for `pid` and builds a bound `AgentIdentity`.
    pub fn from_pid(pid: u32) -> Result<Self, String> {
        let ident = IdentityContext::from_pid(pid)?;
        Ok(Self::from_identity_context(&ident))
    }
}

/// Lifecycle state of an `AgentSession`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSessionState {
    Active,
    Revoked {
        revoked_at_epoch: u64,
        reason: String,
    },
}

/// Bounded, revocable AI agent session.
#[derive(Clone)]
pub struct AgentSession {
    session_id: String,
    pub session_fingerprint: String,
    pub identity: AgentIdentity,
    pub workspace_scope: PathBuf,
    pub created_at: Instant,
    pub created_at_epoch: u64,
    pub last_active_at: Instant,
    pub expires_at: Instant,
    pub idle_timeout: Duration,
    pub state: AgentSessionState,
    pub last_sequence: Option<u64>,
}

impl fmt::Debug for AgentSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSession")
            .field("session_id", &"[REDACTED]")
            .field("session_fingerprint", &self.session_fingerprint)
            .field("identity", &self.identity)
            .field("workspace_scope", &self.workspace_scope)
            .field("created_at_epoch", &self.created_at_epoch)
            .field("state", &self.state)
            .field("last_sequence", &self.last_sequence)
            .finish()
    }
}

impl AgentSession {
    /// Returns the bearer session identifier. Callers must never log or
    /// expose this value in dashboard DTOs or error messages.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns a non-secret diagnostic summary safe for logs/status views.
    pub fn summary(&self) -> AgentSessionSummary {
        AgentSessionSummary {
            session_fingerprint: self.session_fingerprint.clone(),
            pid: self.identity.pid,
            executable_name: self.identity.executable_name.clone(),
            requester_type: self.identity.requester_type,
            trust_tier: self.identity.trust_tier,
            workspace_scope: self.workspace_scope.clone(),
            created_at_epoch: self.created_at_epoch,
            is_active: matches!(self.state, AgentSessionState::Active),
        }
    }
}

/// Non-secret summary of an active agent session (never contains `session_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSessionSummary {
    pub session_fingerprint: String,
    pub pid: u32,
    pub executable_name: String,
    pub requester_type: RequesterType,
    pub trust_tier: TrustTier,
    pub workspace_scope: PathBuf,
    pub created_at_epoch: u64,
    pub is_active: bool,
}

/// Context supplied when validating an existing session.
#[derive(Debug, Clone, Default)]
pub struct SessionValidationContext {
    /// Kernel-verified peer PID for the current request, if available.
    pub observed_peer_pid: Option<u32>,
    /// Observed executable SHA-256 hash, if available.
    pub observed_binary_hash: Option<String>,
    /// Observed OS process start time, if available.
    pub observed_process_start_time: Option<u64>,
    /// When true, re-queries the OS kernel for `session.identity.pid` at
    /// validation time to detect process termination, PID reuse, or binary swap.
    pub verify_live_process: bool,
    /// Optional monotonic per-session sequence number for replay protection.
    pub sequence: Option<u64>,
    /// Optional workspace path to verify against `session.workspace_scope`.
    pub expected_workspace: Option<PathBuf>,
}

/// Fail-closed errors returned by `AgentSessionManager`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSessionError {
    InvalidSessionId,
    UnknownSession,
    SessionExpired,
    SessionRevoked,
    CapacityExceeded { max_active: usize },
    IdentityMismatch(String),
    WorkspaceMismatch,
    ReplayDetected,
    SequenceExhausted,
    LockPoisoned,
}

impl fmt::Display for AgentSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentSessionError::InvalidSessionId => write!(f, "Malformed or empty session ID."),
            AgentSessionError::UnknownSession => {
                write!(f, "Session expired or invalid (not found in registry).")
            }
            AgentSessionError::SessionExpired => {
                write!(f, "Authentication session expired. Re-authenticate.")
            }
            AgentSessionError::SessionRevoked => {
                write!(f, "Authentication session has been revoked.")
            }
            AgentSessionError::CapacityExceeded { max_active } => write!(
                f,
                "Active agent session capacity ({}) exceeded; rejecting new session.",
                max_active
            ),
            AgentSessionError::IdentityMismatch(reason) => {
                write!(f, "Agent process identity mismatch: {}", reason)
            }
            AgentSessionError::WorkspaceMismatch => {
                write!(f, "Request workspace is outside the bound session scope.")
            }
            AgentSessionError::ReplayDetected => {
                write!(f, "Session request sequence replay detected.")
            }
            AgentSessionError::SequenceExhausted => {
                write!(f, "Session sequence capacity exhausted (fail-closed).")
            }
            AgentSessionError::LockPoisoned => {
                write!(f, "Session registry lock poisoned (fail-closed).")
            }
        }
    }
}

struct AgentSessionStore {
    sessions: HashMap<String, AgentSession>,
    /// Tracks revoked session IDs until their original `expires_at` so a
    /// revoked session fails with `SessionRevoked` and cannot be confused
    /// with an unknown session.
    revoked_until: HashMap<String, Instant>,
}

/// Thread-safe, bounded lifecycle manager for AI agent sessions.
pub struct AgentSessionManager {
    limits: SessionLimits,
    store: Mutex<AgentSessionStore>,
}

impl Default for AgentSessionManager {
    fn default() -> Self {
        Self::new(SessionLimits::default())
    }
}

impl AgentSessionManager {
    pub fn new(limits: SessionLimits) -> Self {
        Self {
            limits,
            store: Mutex::new(AgentSessionStore {
                sessions: HashMap::new(),
                revoked_until: HashMap::new(),
            }),
        }
    }

    pub fn limits(&self) -> SessionLimits {
        self.limits
    }

    /// Creates a new bounded agent session with a 256-bit CSPRNG session ID.
    pub fn create_session(
        &self,
        identity: AgentIdentity,
        workspace_scope: PathBuf,
    ) -> Result<AgentSession, AgentSessionError> {
        self.create_session_at(identity, workspace_scope, Instant::now())
    }

    /// Internal creation helper accepting an explicit `Instant` for deterministic testing.
    pub fn create_session_at(
        &self,
        identity: AgentIdentity,
        workspace_scope: PathBuf,
        now: Instant,
    ) -> Result<AgentSession, AgentSessionError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| AgentSessionError::LockPoisoned)?;
        Self::cleanup_expired_locked(&mut store, now, self.limits.max_active_sessions);

        if store.sessions.len() >= self.limits.max_active_sessions {
            return Err(AgentSessionError::CapacityExceeded {
                max_active: self.limits.max_active_sessions,
            });
        }

        let session_id = generate_csprng_session_id();
        let session_fingerprint = fingerprint_session_id(&session_id);
        let canonical_workspace = validate_trusted_workspace_root(&workspace_scope)?;

        let session = AgentSession {
            session_id: session_id.clone(),
            session_fingerprint,
            identity,
            workspace_scope: canonical_workspace,
            created_at: now,
            created_at_epoch: current_epoch_secs(),
            last_active_at: now,
            expires_at: now + self.limits.max_lifetime,
            idle_timeout: self.limits.idle_ttl,
            state: AgentSessionState::Active,
            last_sequence: None,
        };

        store.sessions.insert(session_id, session.clone());
        Ok(session)
    }

    /// Validates an agent session against expiration, revocation, process
    /// identity binding, workspace scope, and optional monotonic sequence.
    pub fn validate_session(
        &self,
        session_id: &str,
        ctx: &SessionValidationContext,
    ) -> Result<AgentSession, AgentSessionError> {
        self.validate_session_at(session_id, ctx, Instant::now())
    }

    /// Internal validation helper accepting an explicit `Instant` for deterministic testing.
    pub fn validate_session_at(
        &self,
        session_id: &str,
        ctx: &SessionValidationContext,
        now: Instant,
    ) -> Result<AgentSession, AgentSessionError> {
        if session_id.is_empty() || session_id.len() > 128 {
            return Err(AgentSessionError::InvalidSessionId);
        }

        // First check store state (revocation, existence, expiry, observed bindings)
        let snapshot = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| AgentSessionError::LockPoisoned)?;
            if let Some(&until) = store.revoked_until.get(session_id) {
                if now < until {
                    return Err(AgentSessionError::SessionRevoked);
                }
                store.revoked_until.remove(session_id);
            }

            let session = store
                .sessions
                .get(session_id)
                .ok_or(AgentSessionError::UnknownSession)?;

            if matches!(session.state, AgentSessionState::Revoked { .. }) {
                return Err(AgentSessionError::SessionRevoked);
            }

            if now >= session.expires_at
                || now.saturating_duration_since(session.last_active_at) > session.idle_timeout
            {
                store.sessions.remove(session_id);
                return Err(AgentSessionError::SessionExpired);
            }

            if let Some(peer_pid) = ctx.observed_peer_pid {
                if peer_pid != session.identity.pid {
                    return Err(AgentSessionError::IdentityMismatch(format!(
                        "peer PID {} does not match session PID {}",
                        peer_pid, session.identity.pid
                    )));
                }
            }

            if let (Some(expected_hash), Some(observed_hash)) = (
                session.identity.binary_hash.as_deref(),
                ctx.observed_binary_hash.as_deref(),
            ) {
                if expected_hash != observed_hash {
                    return Err(AgentSessionError::IdentityMismatch(
                        "executable binary hash mismatch".to_string(),
                    ));
                }
            }

            if let (Some(expected_start), Some(observed_start)) = (
                session.identity.process_start_time,
                ctx.observed_process_start_time,
            ) {
                if expected_start != observed_start {
                    return Err(AgentSessionError::IdentityMismatch(
                        "process start timestamp mismatch (possible PID reuse)".to_string(),
                    ));
                }
            }

            if let Some(ref ws) = ctx.expected_workspace {
                let canon_ws = resolve_workspace_path(ws)?;
                if !crate::tool_auth::path_starts_with_policy(&canon_ws, &session.workspace_scope) {
                    return Err(AgentSessionError::WorkspaceMismatch);
                }
            }

            match (ctx.sequence, session.last_sequence) {
                (Some(seq), _) if seq == u64::MAX => {
                    return Err(AgentSessionError::SequenceExhausted);
                }
                (Some(seq), Some(prev)) if seq <= prev => {
                    return Err(AgentSessionError::ReplayDetected);
                }
                (None, Some(_)) => {
                    return Err(AgentSessionError::ReplayDetected);
                }
                (None, None) if self.limits.require_sequence => {
                    return Err(AgentSessionError::ReplayDetected);
                }
                _ => {}
            }

            session.identity.clone()
        };

        // Perform live OS kernel check outside the store lock to avoid blocking
        // concurrent revocations/validations during OS process inspection.
        if ctx.verify_live_process {
            verify_live_process_identity(&snapshot)?;
        }

        // Re-acquire store lock to re-verify session wasn't revoked or expired
        // during the live OS check (TOCTOU mitigation) and update state.
        let mut store = self
            .store
            .lock()
            .map_err(|_| AgentSessionError::LockPoisoned)?;
        if store
            .revoked_until
            .get(session_id)
            .is_some_and(|&until| now < until)
        {
            return Err(AgentSessionError::SessionRevoked);
        }

        let session = store
            .sessions
            .get_mut(session_id)
            .ok_or(AgentSessionError::UnknownSession)?;

        if matches!(session.state, AgentSessionState::Revoked { .. }) {
            return Err(AgentSessionError::SessionRevoked);
        }
        if now >= session.expires_at
            || now.saturating_duration_since(session.last_active_at) > session.idle_timeout
        {
            store.sessions.remove(session_id);
            return Err(AgentSessionError::SessionExpired);
        }
        match (ctx.sequence, session.last_sequence) {
            (Some(seq), _) if seq == u64::MAX => {
                return Err(AgentSessionError::SequenceExhausted);
            }
            (Some(seq), Some(prev)) if seq <= prev => {
                return Err(AgentSessionError::ReplayDetected);
            }
            (Some(seq), _) => {
                session.last_sequence = Some(seq);
            }
            (None, Some(_)) => {
                return Err(AgentSessionError::ReplayDetected);
            }
            (None, None) if self.limits.require_sequence => {
                return Err(AgentSessionError::ReplayDetected);
            }
            (None, None) => {}
        }

        session.last_active_at = now;
        Ok(session.clone())
    }

    /// Immediately revokes a session by ID.
    pub fn revoke_session(&self, session_id: &str, _reason: &str) -> Result<(), AgentSessionError> {
        self.revoke_session_at(session_id, Instant::now())
    }

    pub fn revoke_session_at(
        &self,
        session_id: &str,
        now: Instant,
    ) -> Result<(), AgentSessionError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| AgentSessionError::LockPoisoned)?;
        if store
            .revoked_until
            .get(session_id)
            .is_some_and(|&until| now < until)
        {
            return Ok(());
        }

        if let Some(session) = store.sessions.remove(session_id) {
            let until = if session.expires_at > now {
                session.expires_at
            } else {
                now + Duration::from_secs(60)
            };
            store.revoked_until.insert(session_id.to_string(), until);
            Self::trim_revoked_cache(&mut store, now, self.limits.max_active_sessions);
            Ok(())
        } else {
            Err(AgentSessionError::UnknownSession)
        }
    }

    /// Immediately revokes all active sessions bound to `pid`.
    pub fn revoke_all_for_pid(&self, pid: u32) -> usize {
        let now = Instant::now();
        let Ok(mut store) = self.store.lock() else {
            return 0;
        };
        let matching: Vec<String> = store
            .sessions
            .iter()
            .filter(|(_, s)| s.identity.pid == pid)
            .map(|(id, _)| id.clone())
            .collect();

        let count = matching.len();
        for id in matching {
            if let Some(session) = store.sessions.remove(&id) {
                let until = if session.expires_at > now {
                    session.expires_at
                } else {
                    now + Duration::from_secs(60)
                };
                store.revoked_until.insert(id, until);
            }
        }
        Self::trim_revoked_cache(&mut store, now, self.limits.max_active_sessions);
        count
    }

    /// Reclaims all expired sessions and expired revocation tombstones.
    pub fn cleanup_expired(&self) -> usize {
        self.cleanup_expired_at(Instant::now())
    }

    pub fn cleanup_expired_at(&self, now: Instant) -> usize {
        let Ok(mut store) = self.store.lock() else {
            return 0;
        };
        Self::cleanup_expired_locked(&mut store, now, self.limits.max_active_sessions)
    }

    pub fn active_session_count(&self) -> usize {
        let Ok(store) = self.store.lock() else {
            return 0;
        };
        store.sessions.len()
    }

    /// Returns non-secret summaries of all currently active (non-expired, non-idle-timed-out)
    /// sessions without mutating session state (never exposes `session_id`).
    pub fn active_session_summaries(&self) -> Vec<AgentSessionSummary> {
        let Ok(store) = self.store.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        store
            .sessions
            .values()
            .filter(|s| {
                matches!(s.state, AgentSessionState::Active)
                    && now < s.expires_at
                    && now.saturating_duration_since(s.last_active_at) <= s.idle_timeout
            })
            .map(AgentSession::summary)
            .collect()
    }

    /// Returns the set of fingerprints for currently active (non-expired, non-idle-timed-out) sessions.
    /// Fails closed with `AgentSessionError::LockPoisoned` if the session-store mutex is poisoned.
    pub fn active_session_fingerprints(
        &self,
    ) -> Result<std::collections::HashSet<String>, AgentSessionError> {
        let store = self
            .store
            .lock()
            .map_err(|_| AgentSessionError::LockPoisoned)?;
        let now = Instant::now();
        Ok(store
            .sessions
            .values()
            .filter(|s| {
                matches!(s.state, AgentSessionState::Active)
                    && now < s.expires_at
                    && now.saturating_duration_since(s.last_active_at) <= s.idle_timeout
            })
            .map(|s| s.session_fingerprint.clone())
            .collect())
    }

    #[cfg(test)]
    pub(crate) fn poison_store_for_test(mgr: &std::sync::Arc<Self>) {
        let mgr_c = std::sync::Arc::clone(mgr);
        let _ = std::thread::spawn(move || {
            let _guard = mgr_c.store.lock().unwrap();
            panic!("intentional test store lock poison");
        })
        .join();
    }

    fn cleanup_expired_locked(
        store: &mut AgentSessionStore,
        now: Instant,
        max_active: usize,
    ) -> usize {
        let before = store.sessions.len();
        store.sessions.retain(|_, s| {
            matches!(s.state, AgentSessionState::Active)
                && now < s.expires_at
                && now.saturating_duration_since(s.last_active_at) <= s.idle_timeout
        });
        Self::trim_revoked_cache(store, now, max_active);
        before.saturating_sub(store.sessions.len())
    }

    /// Bounds revocation tombstone memory to `(max_active * 4).max(16)`.
    /// Note: if more than that many revocations occur before `expires_at`, the
    /// oldest tombstones are evicted; subsequent validations of those evicted IDs
    /// still fail closed with `UnknownSession` rather than `SessionRevoked`.
    fn trim_revoked_cache(store: &mut AgentSessionStore, now: Instant, max_active: usize) {
        store.revoked_until.retain(|_, &mut until| now < until);
        let cap = max_active.saturating_mul(4).max(16);
        while store.revoked_until.len() > cap {
            if let Some(oldest_key) = store
                .revoked_until
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(k, _)| k.clone())
            {
                store.revoked_until.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

fn verify_live_process_identity(expected: &AgentIdentity) -> Result<(), AgentSessionError> {
    // On Windows, `query_live_process_snapshot` reads image path and creation time
    // from the same `OpenProcess` kernel handle; on Linux, `/proc/<pid>/exe` and
    // `/proc/<pid>/stat` remain separate procfs reads (documented TOCTOU limitation).
    let (live_path, live_hash, live_start) =
        query_live_process_snapshot(expected.pid).map_err(|e| {
            AgentSessionError::IdentityMismatch(format!(
                "live process lookup failed for PID {}: {}",
                expected.pid, e
            ))
        })?;

    if let (Some(exp_start), Some(obs_start)) = (expected.process_start_time, live_start) {
        if exp_start != obs_start {
            return Err(AgentSessionError::IdentityMismatch(
                "live process start timestamp changed (PID reuse detected)".to_string(),
            ));
        }
    }

    if let Some(exp_path) = expected.executable_path.as_ref() {
        if exp_path != &live_path {
            return Err(AgentSessionError::IdentityMismatch(
                "live executable path does not match bound session".to_string(),
            ));
        }
    }

    if let (Some(exp_hash), Some(obs_hash)) =
        (expected.binary_hash.as_deref(), live_hash.as_deref())
    {
        if exp_hash != obs_hash {
            return Err(AgentSessionError::IdentityMismatch(
                "live binary hash does not match bound session".to_string(),
            ));
        }
    }

    Ok(())
}

fn generate_csprng_session_id() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let hex_str: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}{}", AGENT_SESSION_ID_PREFIX, hex_str)
}

pub fn fingerprint_session_id(session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Resolves a workspace path safely and fail-closed:
/// 1. Rejects empty paths and any `..` (`Component::ParentDir`) traversal components.
/// 2. Canonicalizes existing paths directly via `std::fs::canonicalize` (resolving
///    symlinks on Unix and symlinks/junctions on Windows).
/// 3. For nonexistent leaf paths, canonicalizes the deepest existing ancestor and
///    joins only validated normal components. Fails closed if no ancestor resolves.
pub fn resolve_workspace_path(path: &Path) -> Result<PathBuf, AgentSessionError> {
    if path.as_os_str().is_empty() {
        return Err(AgentSessionError::WorkspaceMismatch);
    }

    if path
        .to_string_lossy()
        .split(['/', '\\'])
        .any(|seg| seg == "..")
    {
        return Err(AgentSessionError::WorkspaceMismatch);
    }

    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(AgentSessionError::WorkspaceMismatch);
        }
    }

    if let Ok(canon) = std::fs::canonicalize(path) {
        return Ok(canon);
    }

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        tail.push(name.to_os_string());
        match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                    let mut resolved = canon_parent;
                    for seg in tail.into_iter().rev() {
                        resolved.push(seg);
                    }
                    return Ok(resolved);
                }
                cursor = parent;
            }
            _ => break,
        }
    }

    Err(AgentSessionError::WorkspaceMismatch)
}

/// Canonicalizes a workspace root and rejects overly broad roots by default:
/// - POSIX root `/`, Windows drive roots (`C:\`, `\\?\C:\`), and UNC share roots
///   (`\\server\share`, `\\?\UNC\server\share`).
/// - The user's home directory (resolved from platform home environment variables
///   and compared canonically, case-insensitively on Windows).
///
/// If home-directory environment variables are missing or unresolvable, falls back
/// fail-closed on standard OS home-directory shapes (`/home`, `/home/<user>`,
/// `/Users`, `/Users/<user>`, `C:\Users`, `C:\Users\<user>`) without breaking
/// legitimate non-home workspaces (e.g., `/workspace/project-a`, `C:\work\proj`).
pub fn validate_trusted_workspace_root(path: &Path) -> Result<PathBuf, AgentSessionError> {
    let canon = resolve_workspace_path(path)?;

    if is_filesystem_or_share_root(&canon) {
        return Err(AgentSessionError::WorkspaceMismatch);
    }

    if is_home_directory_root(&canon) {
        return Err(AgentSessionError::WorkspaceMismatch);
    }

    Ok(canon)
}

fn is_filesystem_or_share_root(canon: &Path) -> bool {
    !canon
        .components()
        .any(|c| matches!(c, Component::Normal(_)))
}

fn is_home_directory_root(canon: &Path) -> bool {
    let candidates = collect_home_dir_candidates();

    for raw_home in candidates {
        if let Ok(canon_home) = resolve_workspace_path(&raw_home) {
            if paths_equivalent_canonical(canon, &canon_home) {
                return true;
            }
        }
    }

    is_standard_home_shape(canon)
}

fn collect_home_dir_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if let Some(up) = std::env::var_os("USERPROFILE") {
            if !up.is_empty() {
                out.push(PathBuf::from(up));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                out.push(PathBuf::from(home));
            }
        }
        if let (Some(drive), Some(path)) =
            (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
        {
            if !drive.is_empty() && !path.is_empty() {
                let mut combined = drive;
                combined.push(path);
                out.push(PathBuf::from(combined));
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                out.push(PathBuf::from(home));
            }
        }
    }
    out
}

fn paths_equivalent_canonical(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        normalize_canonical_win_components(a) == normalize_canonical_win_components(b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum CanonWinComp {
    Disk(u8),
    Unc(String, String),
    DeviceOrVerbatim(String),
    RootDir,
    Normal(String),
}

#[cfg(windows)]
fn normalize_canonical_win_components(path: &Path) -> Vec<CanonWinComp> {
    use std::path::Prefix;

    path.components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    CanonWinComp::Disk(d.to_ascii_uppercase())
                }
                Prefix::UNC(s, sh) | Prefix::VerbatimUNC(s, sh) => CanonWinComp::Unc(
                    s.to_string_lossy().to_ascii_lowercase(),
                    sh.to_string_lossy().to_ascii_lowercase(),
                ),
                _ => CanonWinComp::DeviceOrVerbatim(
                    p.as_os_str().to_string_lossy().to_ascii_lowercase(),
                ),
            }),
            Component::RootDir => Some(CanonWinComp::RootDir),
            Component::CurDir => None,
            Component::ParentDir => Some(CanonWinComp::Normal("..".to_string())),
            Component::Normal(s) => Some(CanonWinComp::Normal(
                s.to_string_lossy().to_ascii_lowercase(),
            )),
        })
        .collect()
}

fn is_standard_home_shape(canon: &Path) -> bool {
    #[cfg(windows)]
    {
        let comps = normalize_canonical_win_components(canon);
        match comps.as_slice() {
            [CanonWinComp::Disk(_), CanonWinComp::RootDir, CanonWinComp::Normal(dir)] => {
                dir == "users"
            }
            [CanonWinComp::Disk(_), CanonWinComp::RootDir, CanonWinComp::Normal(dir), CanonWinComp::Normal(_)] => {
                dir == "users"
            }
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        let comps: Vec<String> = canon
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        // On macOS APFS, /home and /Users firmlinks canonicalize under /System/Volumes/Data/.
        let effective = match comps.as_slice() {
            [sys, vol, data, rest @ ..]
                if sys == "System" && vol == "Volumes" && data == "Data" =>
            {
                rest
            }
            other => other,
        };
        match effective {
            [dir] => dir == "home" || dir == "Users",
            [dir, _user] => dir == "home" || dir == "Users",
            _ => false,
        }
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

    #[test]
    fn test_agent_session_manager_fails_closed_when_lock_poisoned() {
        let mgr = std::sync::Arc::new(AgentSessionManager::new(SessionLimits::default()));
        let mgr_c = std::sync::Arc::clone(&mgr);
        let _ = std::thread::spawn(move || {
            let _guard = mgr_c.store.lock().unwrap();
            panic!("intentional lock poison");
        })
        .join();

        let id = AgentIdentity::from_identity_context(&IdentityContext::current());
        let ws = std::env::temp_dir();
        assert_eq!(
            mgr.create_session_at(id, ws, Instant::now()).unwrap_err(),
            AgentSessionError::LockPoisoned
        );
        assert_eq!(
            mgr.validate_session_at(
                "sess_any",
                &SessionValidationContext::default(),
                Instant::now()
            )
            .unwrap_err(),
            AgentSessionError::LockPoisoned
        );
        assert_eq!(mgr.active_session_count(), 0);
        assert!(mgr.active_session_summaries().is_empty());
        assert_eq!(
            mgr.active_session_fingerprints().unwrap_err(),
            AgentSessionError::LockPoisoned
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn test_is_standard_home_shape_handles_macos_firmlink_prefix() {
        assert!(is_standard_home_shape(Path::new("/home")));
        assert!(is_standard_home_shape(Path::new("/home/alice")));
        assert!(is_standard_home_shape(Path::new("/Users")));
        assert!(is_standard_home_shape(Path::new("/Users/alice")));
        assert!(is_standard_home_shape(Path::new(
            "/System/Volumes/Data/home"
        )));
        assert!(is_standard_home_shape(Path::new(
            "/System/Volumes/Data/home/alice"
        )));
        assert!(is_standard_home_shape(Path::new(
            "/System/Volumes/Data/Users/alice"
        )));
        assert!(!is_standard_home_shape(Path::new(
            "/System/Volumes/Data/home/alice/project"
        )));
        assert!(!is_standard_home_shape(Path::new("/workspace/project-a")));
    }
}
