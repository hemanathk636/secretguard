use crate::SecretGuardEngine;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WORKER_POOL_SIZE: usize = 16;
const WORKER_QUEUE_CAPACITY: usize = 16;
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_AUTH_BODY_BYTES: usize = 1024;
const MAX_HEADERS: usize = 64;
const DEFAULT_BOOTSTRAP_TTL: Duration = Duration::from_secs(120);
const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const DEFAULT_SESSION_ABS_LIFETIME: Duration = Duration::from_secs(60 * 60);
const DEFAULT_MAX_SESSIONS: usize = 64;
const DEFAULT_BOOTSTRAP_MAX_FAILURES: u32 = 5;
const DEFAULT_BOOTSTRAP_RATE_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_BOOTSTRAP_LOCKOUT: Duration = Duration::from_secs(60);
const SESSION_COOKIE_NAME: &str = "sg_session";

const SECURITY_HEADERS: &str = concat!(
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n",
    "X-Frame-Options: DENY\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Cache-Control: no-store\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Connection: close\r\n",
);

#[derive(Clone)]
pub struct DashboardAuthConfig {
    pub bootstrap_ttl: Duration,
    pub session_idle_timeout: Duration,
    pub session_abs_lifetime: Duration,
    pub max_sessions: usize,
    pub bootstrap_max_failures: u32,
    pub bootstrap_rate_window: Duration,
    pub bootstrap_lockout_duration: Duration,
    pub audit_ledger_path: Option<PathBuf>,
    pub vault_path: Option<PathBuf>,
    pub lifecycle_path: Option<PathBuf>,
    pub agent_sessions: Option<Arc<crate::agent_session::AgentSessionManager>>,
    pub tool_auth: Option<Arc<crate::tool_auth::ToolAuthorizationEngine>>,
}

impl std::fmt::Debug for DashboardAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashboardAuthConfig")
            .field("bootstrap_ttl", &self.bootstrap_ttl)
            .field("session_idle_timeout", &self.session_idle_timeout)
            .field("session_abs_lifetime", &self.session_abs_lifetime)
            .field("max_sessions", &self.max_sessions)
            .field("audit_ledger_path", &self.audit_ledger_path)
            .field("vault_path", &self.vault_path)
            .field("lifecycle_path", &self.lifecycle_path)
            .field("agent_sessions_attached", &self.agent_sessions.is_some())
            .field("tool_auth_attached", &self.tool_auth.is_some())
            .finish()
    }
}

impl Default for DashboardAuthConfig {
    fn default() -> Self {
        Self {
            bootstrap_ttl: DEFAULT_BOOTSTRAP_TTL,
            session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
            session_abs_lifetime: DEFAULT_SESSION_ABS_LIFETIME,
            max_sessions: DEFAULT_MAX_SESSIONS,
            bootstrap_max_failures: DEFAULT_BOOTSTRAP_MAX_FAILURES,
            bootstrap_rate_window: DEFAULT_BOOTSTRAP_RATE_WINDOW,
            bootstrap_lockout_duration: DEFAULT_BOOTSTRAP_LOCKOUT,
            audit_ledger_path: None,
            vault_path: None,
            lifecycle_path: None,
            agent_sessions: None,
            tool_auth: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditIntegrityState {
    Verified,
    Unverified,
    Unavailable,
    IntegrityFailure,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditIntegrityDTO {
    pub state: AuditIntegrityState,
    pub ledger_available: bool,
    pub verified_at_epoch_secs: u64,
    pub record_count: Option<usize>,
    pub head_sequence: Option<u64>,
    pub external_integrity_anchor: bool,
    pub sanitized_error: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PolicyStatusDTO {
    pub available: bool,
    pub validation_status: &'static str,
    pub rule_count: usize,
    pub decision_categories: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VaultStatusDTO {
    pub available: bool,
    pub encryption_scheme: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct ShieldsSummaryDTO {
    pub terminal_hook: &'static str,
    pub ghost_tokens: &'static str,
    pub tls_swapper: &'static str,
    pub screen_shield: &'static str,
    pub clipboard_guardian: &'static str,
    pub ai_firewall: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardStatusDTO {
    pub status: &'static str,
    pub read_only_mode: bool,
    pub version: &'static str,
    pub checked_at_epoch_secs: u64,
    pub latency_us: f64,
    pub patterns_loaded: usize,
    pub policy: PolicyStatusDTO,
    pub vault: VaultStatusDTO,
    pub audit: AuditIntegrityDTO,
    pub shields: ShieldsSummaryDTO,
    pub warnings: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct VaultIntelligenceDTO {
    pub available: bool,
    pub format_version: &'static str,
    pub passphrase_protected: Option<bool>,
    pub master_key_present: bool,
    pub encryption_scheme: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleCatalogEntryDTO {
    pub rule_id: String,
    pub name: String,
    pub severity: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleInventoryDTO {
    pub patterns_loaded: usize,
    pub builtin_count: usize,
    pub custom_count: usize,
    pub redaction_capabilities: Vec<&'static str>,
    pub rule_catalog: Vec<RuleCatalogEntryDTO>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LifecycleSummaryDTO {
    pub available: bool,
    pub status: &'static str,
    pub sanitized_error: Option<&'static str>,
    pub total_tracked: usize,
    pub active_count: usize,
    pub quarantined_count: usize,
    pub pending_rotation_count: usize,
    pub revoked_count: usize,
    pub expired_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct SecretIntelligenceDTO {
    pub read_only_mode: bool,
    pub checked_at_epoch_secs: u64,
    pub vault_posture: VaultIntelligenceDTO,
    pub rules: RuleInventoryDTO,
    pub lifecycle: LifecycleSummaryDTO,
    pub audit: AuditIntegrityDTO,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentSessionLimitsDTO {
    pub max_active_sessions: usize,
    pub idle_ttl_secs: u64,
    pub max_lifetime_secs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentSessionViewDTO {
    pub session_fingerprint: String,
    pub pid: u32,
    pub executable_name: String,
    pub requester_type: &'static str,
    pub trust_tier: &'static str,
    pub workspace_label: String,
    pub created_at_epoch: u64,
    pub is_active: bool,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct AgentDecisionCountsDTO {
    pub total_verified_events: usize,
    pub allowed: usize,
    pub denied: usize,
    pub approval_required: usize,
    pub other: usize,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct RequesterBreakdownDTO {
    pub human_interactive: usize,
    pub approved_ide: usize,
    pub autonomous_agent: usize,
    pub mcp_server: usize,
    pub build_or_script: usize,
    pub unknown_process: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentActivityEventDTO {
    pub sequence_number: u64,
    pub timestamp_epoch_secs: u64,
    pub requester_type: &'static str,
    pub requester_name: String,
    pub operation: String,
    pub decision: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustTierInfoDTO {
    pub tier: &'static str,
    pub score_range: &'static str,
    pub scope: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct AgentCommandCenterDTO {
    pub read_only_mode: bool,
    pub checked_at_epoch_secs: u64,
    pub live_sessions_attached: bool,
    pub connectivity_mode: &'static str,
    pub connectivity_note: &'static str,
    pub session_limits: AgentSessionLimitsDTO,
    pub active_session_count: usize,
    pub sessions: Vec<AgentSessionViewDTO>,
    pub decision_counts: AgentDecisionCountsDTO,
    pub requester_breakdown: RequesterBreakdownDTO,
    pub recent_activity: Vec<AgentActivityEventDTO>,
    pub trust_tiers: Vec<TrustTierInfoDTO>,
    pub audit: AuditIntegrityDTO,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTelemetryState {
    Available,
    DefaultStandalone,
    Unavailable,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionCapabilityViewDTO {
    pub allow_file_read: bool,
    pub allow_file_write: bool,
    pub allow_network_egress: bool,
    pub allow_private_network: bool,
    pub allowed_shell_programs: Vec<String>,
    pub approval_required_shell_programs: Vec<String>,
    pub allowed_network_domains: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct ExplicitDenyCountsDTO {
    pub domains: usize,
    pub programs: usize,
    pub paths: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolPolicyPostureDTO {
    pub policy_state: PolicyTelemetryState,
    pub sanitized_error: Option<&'static str>,
    pub default_capability: Option<SessionCapabilityViewDTO>,
    pub session_capability_count: usize,
    pub max_session_capabilities: usize,
    pub explicit_deny_counts: ExplicitDenyCountsDTO,
    pub audit_failure_count: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct McpToolCatalogEntryDTO {
    pub name: &'static str,
    pub category: &'static str,
    pub auth_required: bool,
    pub purpose: &'static str,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct ToolCategoryCountsDTO {
    pub file_read: usize,
    pub file_write: usize,
    pub shell_exec: usize,
    pub network_egress: usize,
    pub other_mcp: usize,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct McpDecisionCountsDTO {
    pub total_verified_tool_events: usize,
    pub allowed: usize,
    pub denied: usize,
    pub approval_required: usize,
    pub other: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct McpToolEventDTO {
    pub sequence_number: u64,
    pub timestamp_epoch_secs: u64,
    pub category: String,
    pub requester_type: &'static str,
    pub requester_name: String,
    pub decision: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct McpToolMonitoringDTO {
    pub read_only_mode: bool,
    pub checked_at_epoch_secs: u64,
    pub tool_policy_attached: bool,
    pub connectivity_mode: &'static str,
    pub connectivity_note: &'static str,
    pub policy_posture: ToolPolicyPostureDTO,
    pub registered_tools: Vec<McpToolCatalogEntryDTO>,
    pub decision_counts: McpDecisionCountsDTO,
    pub category_breakdown: ToolCategoryCountsDTO,
    pub recent_tool_events: Vec<McpToolEventDTO>,
    pub audit: AuditIntegrityDTO,
}

#[derive(Clone)]
struct DashboardDataSources {
    audit_ledger_path: Option<PathBuf>,
    vault_path: Option<PathBuf>,
    lifecycle_path: Option<PathBuf>,
    agent_sessions: Option<Arc<crate::agent_session::AgentSessionManager>>,
    tool_auth: Option<Arc<crate::tool_auth::ToolAuthorizationEngine>>,
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn probe_verified_audit_ledger(
    custom_path: Option<&Path>,
) -> (AuditIntegrityDTO, Option<Vec<crate::audit::AuditRecord>>) {
    let checked_at = current_epoch_secs();

    match crate::audit::AuditLedger::probe_and_load_readonly(custom_path) {
        crate::audit::AuditReadonlyLoad::PathUnreadable => (
            AuditIntegrityDTO {
                state: AuditIntegrityState::Unavailable,
                ledger_available: false,
                verified_at_epoch_secs: checked_at,
                record_count: None,
                head_sequence: None,
                external_integrity_anchor: false,
                sanitized_error: Some("Audit ledger path unreadable"),
            },
            None,
        ),
        crate::audit::AuditReadonlyLoad::NotInitialized => (
            AuditIntegrityDTO {
                state: AuditIntegrityState::Unavailable,
                ledger_available: false,
                verified_at_epoch_secs: checked_at,
                record_count: None,
                head_sequence: None,
                external_integrity_anchor: false,
                sanitized_error: Some("Audit ledger not initialized"),
            },
            None,
        ),
        crate::audit::AuditReadonlyLoad::Loaded(ledger) => {
            if ledger.records.is_empty() {
                return (
                    AuditIntegrityDTO {
                        state: AuditIntegrityState::Unverified,
                        ledger_available: true,
                        verified_at_epoch_secs: checked_at,
                        record_count: Some(0),
                        head_sequence: None,
                        external_integrity_anchor: false,
                        sanitized_error: Some("Audit ledger contains zero records"),
                    },
                    None,
                );
            }
            match ledger.verify_integrity() {
                Ok(count) => {
                    let head_seq = ledger.records.last().map(|r| r.sequence_number);
                    (
                        AuditIntegrityDTO {
                            state: AuditIntegrityState::Verified,
                            ledger_available: true,
                            verified_at_epoch_secs: checked_at,
                            record_count: Some(count),
                            head_sequence: head_seq,
                            external_integrity_anchor: false,
                            sanitized_error: None,
                        },
                        Some(ledger.records),
                    )
                }
                Err(err) => {
                    let msg = match err {
                        crate::audit::AuditIntegrityError::EmptyLedger => {
                            "Audit ledger contains zero records"
                        }
                        crate::audit::AuditIntegrityError::KeyError(_) => {
                            "Audit HMAC key verification failed"
                        }
                        crate::audit::AuditIntegrityError::SequenceMismatch { .. } => {
                            "Audit sequence mismatch detected"
                        }
                        crate::audit::AuditIntegrityError::TimestampRegression { .. } => {
                            "Audit timestamp regression detected"
                        }
                        crate::audit::AuditIntegrityError::PrevHashMismatch { .. } => {
                            "Audit hash-chain break detected"
                        }
                        crate::audit::AuditIntegrityError::HashVerificationFailed { .. } => {
                            "Audit record MAC verification failed"
                        }
                        crate::audit::AuditIntegrityError::TruncationDetected { .. } => {
                            "Audit truncation or checkpoint mismatch detected"
                        }
                    };
                    (
                        AuditIntegrityDTO {
                            state: AuditIntegrityState::IntegrityFailure,
                            ledger_available: true,
                            verified_at_epoch_secs: checked_at,
                            record_count: None,
                            head_sequence: None,
                            external_integrity_anchor: false,
                            sanitized_error: Some(msg),
                        },
                        None,
                    )
                }
            }
        }
        crate::audit::AuditReadonlyLoad::LoadError {
            ledger_exists,
            error: err,
        } => {
            let is_integrity = err.contains("Security Alert")
                || err.contains("Invalid audit JSON")
                || err.contains("checkpoint")
                || err.contains("HMAC")
                || err.contains("Corrupt");
            (
                AuditIntegrityDTO {
                    state: if is_integrity {
                        AuditIntegrityState::IntegrityFailure
                    } else {
                        AuditIntegrityState::Unavailable
                    },
                    ledger_available: ledger_exists,
                    verified_at_epoch_secs: checked_at,
                    record_count: None,
                    head_sequence: None,
                    external_integrity_anchor: false,
                    sanitized_error: Some(if is_integrity {
                        "Audit integrity verification failed"
                    } else {
                        "Audit ledger unavailable"
                    }),
                },
                None,
            )
        }
    }
}

/// Narrowly-scoped read-only audit integrity inspection.
/// Never auto-initializes, repairs, or mutates ledger or HMAC key files.
pub fn get_audit_integrity_status(custom_path: Option<&Path>) -> AuditIntegrityDTO {
    probe_verified_audit_ledger(custom_path).0
}

/// Narrowly-scoped read-only policy summary without exposing raw rule paths or credentials.
pub fn get_safe_policy_summary() -> PolicyStatusDTO {
    let policy = crate::policy::PolicyEngine::default();
    let rule_count = policy.rules.len();
    PolicyStatusDTO {
        available: rule_count > 0,
        validation_status: if rule_count > 0 {
            "valid"
        } else {
            "unavailable"
        },
        rule_count,
        decision_categories: vec!["human_interactive", "delegated_agent"],
    }
}

/// Narrowly-scoped read-only vault availability check.
/// Never calls `load_vault`, never reads or decrypts secrets or master keys.
pub fn get_safe_vault_status(custom_vault_path: Option<&Path>) -> VaultStatusDTO {
    let available = match custom_vault_path {
        Some(p) => matches!(crate::vault::open_secure_file_for_read(p), Ok(Some(_))),
        None => match crate::vault::get_vault_path() {
            Ok(p) => matches!(crate::vault::open_secure_file_for_read(&p), Ok(Some(_))),
            Err(_) => false,
        },
    };
    VaultStatusDTO {
        available,
        encryption_scheme: "AES-256-GCM (Argon2id + CSPRNG)",
    }
}

/// Bounded, header-only read-only vault posture check.
/// Reads at most `VAULT_V4_HEADER_LEN + 12 + 16` (66) bytes (v4 header, nonce, and GCM tag);
/// never reads master-key bytes or decrypts secrets.
pub fn get_safe_vault_intelligence(custom_vault_path: Option<&Path>) -> VaultIntelligenceDTO {
    let vault_file_res = match custom_vault_path {
        Some(p) => crate::vault::open_secure_file_for_read(p),
        None => match crate::vault::get_vault_path() {
            Ok(p) => crate::vault::open_secure_file_for_read(&p),
            Err(e) => Err(e),
        },
    };

    let master_key_present = if custom_vault_path.is_some() {
        false
    } else {
        match crate::vault::get_master_key_path() {
            Ok(p) => matches!(crate::vault::open_secure_file_for_read(&p), Ok(Some(_))),
            Err(_) => false,
        }
    };

    let (available, format_version, passphrase_protected) = match vault_file_res {
        Ok(Some(mut file)) => {
            let mut header_buf = [0u8; crate::vault::VAULT_V4_HEADER_LEN + 12 + 16];
            let mut total_read = 0usize;
            let mut read_err = false;
            while total_read < header_buf.len() {
                match file.read(&mut header_buf[total_read..]) {
                    Ok(0) => break,
                    Ok(n) => total_read += n,
                    Err(_) => {
                        read_err = true;
                        break;
                    }
                }
            }
            if read_err {
                (true, "unreadable", None)
            } else if total_read >= crate::vault::VAULT_V4_MAGIC.len()
                && &header_buf[..crate::vault::VAULT_V4_MAGIC.len()] == crate::vault::VAULT_V4_MAGIC
            {
                match crate::vault::VaultV4Header::parse_and_validate(&header_buf[..total_read]) {
                    Ok(hdr) => (
                        true,
                        "SGVAULT4",
                        Some(hdr.flags == crate::vault::VAULT_V4_FLAG_ARGON2ID),
                    ),
                    Err(_) => (true, "v4-invalid-header", None),
                }
            } else if total_read > 0 {
                (true, "legacy-v3", None)
            } else {
                (true, "empty", None)
            }
        }
        Ok(None) => (false, "none", None),
        Err(_) => (false, "unreadable", None),
    };

    VaultIntelligenceDTO {
        available,
        format_version,
        passphrase_protected,
        master_key_present,
        encryption_scheme: "AES-256-GCM (Argon2id + CSPRNG)",
    }
}

/// Aggregate-only read-only credential lifecycle summary.
/// Uses `LifecycleManager::probe_and_load_readonly` directly (without `Path::exists()`)
/// so symlinks, permission failures, oversized files, and malformed JSON are distinguished from missing files.
/// Never exposes credential names, provider associations, or fingerprints.
pub fn get_safe_lifecycle_summary(custom_lifecycle_path: Option<&Path>) -> LifecycleSummaryDTO {
    let mgr =
        match crate::lifecycle::LifecycleManager::probe_and_load_readonly(custom_lifecycle_path) {
            crate::lifecycle::LifecycleReadonlyLoad::NotFound => {
                return LifecycleSummaryDTO {
                    available: false,
                    status: "not_initialized",
                    sanitized_error: None,
                    total_tracked: 0,
                    active_count: 0,
                    quarantined_count: 0,
                    pending_rotation_count: 0,
                    revoked_count: 0,
                    expired_count: 0,
                };
            }
            crate::lifecycle::LifecycleReadonlyLoad::Error(msg) => {
                return LifecycleSummaryDTO {
                    available: false,
                    status: "error",
                    sanitized_error: Some(msg),
                    total_tracked: 0,
                    active_count: 0,
                    quarantined_count: 0,
                    pending_rotation_count: 0,
                    revoked_count: 0,
                    expired_count: 0,
                };
            }
            crate::lifecycle::LifecycleReadonlyLoad::Loaded(mgr) => mgr,
        };

    let mut active_count = 0usize;
    let mut quarantined_count = 0usize;
    let mut pending_rotation_count = 0usize;
    let mut revoked_count = 0usize;
    let mut expired_count = 0usize;

    for rec in mgr.credentials.values() {
        match rec.state {
            crate::lifecycle::CredentialState::Active => active_count += 1,
            crate::lifecycle::CredentialState::Quarantined { .. } => quarantined_count += 1,
            crate::lifecycle::CredentialState::PendingManualRotation { .. } => {
                pending_rotation_count += 1
            }
            crate::lifecycle::CredentialState::Revoked { .. } => revoked_count += 1,
            crate::lifecycle::CredentialState::Expired { .. } => expired_count += 1,
        }
    }

    LifecycleSummaryDTO {
        available: true,
        status: "available",
        sanitized_error: None,
        total_tracked: mgr.credentials.len(),
        active_count,
        quarantined_count,
        pending_rotation_count,
        revoked_count,
        expired_count,
    }
}

/// Narrowly-scoped read-only Secret Intelligence Center snapshot.
/// Never decrypts vaults, reads master keys, exposes credential names/providers/fingerprints,
/// or auto-repairs/initializes the audit ledger.
pub fn get_safe_secret_intelligence(
    engine: &SecretGuardEngine,
    audit_path: Option<&Path>,
    vault_path: Option<&Path>,
    lifecycle_path: Option<&Path>,
) -> SecretIntelligenceDTO {
    let checked_at = current_epoch_secs();
    let vault_posture = get_safe_vault_intelligence(vault_path);
    let lifecycle = get_safe_lifecycle_summary(lifecycle_path);
    let audit = get_audit_integrity_status(audit_path);
    let (builtin_count, custom_count, catalog) = engine.pattern_inventory();
    let rule_catalog = catalog
        .into_iter()
        .map(|(rule_id, name, severity)| RuleCatalogEntryDTO {
            rule_id: rule_id.to_string(),
            name: name.to_string(),
            severity,
        })
        .collect();

    SecretIntelligenceDTO {
        read_only_mode: true,
        checked_at_epoch_secs: checked_at,
        vault_posture,
        rules: RuleInventoryDTO {
            patterns_loaded: builtin_count + custom_count,
            builtin_count,
            custom_count,
            redaction_capabilities: vec![
                "Structured Patterns",
                "Multiline PEM",
                "Ghost Token Virtualization",
                "Entropy & Encoded Payloads",
            ],
            rule_catalog,
        },
        lifecycle,
        audit,
    }
}

fn requester_type_label(rt: crate::identity::RequesterType) -> &'static str {
    match rt {
        crate::identity::RequesterType::HumanInteractive => "human_interactive",
        crate::identity::RequesterType::ApprovedIde => "approved_ide",
        crate::identity::RequesterType::AutonomousAgent => "autonomous_agent",
        crate::identity::RequesterType::McpServer => "mcp_server",
        crate::identity::RequesterType::BuildOrScript => "build_or_script",
        crate::identity::RequesterType::UnknownProcess => "unknown_process",
    }
}

fn trust_tier_label(tier: crate::identity::TrustTier) -> &'static str {
    match tier {
        crate::identity::TrustTier::Tier3Privileged => "Tier3Privileged",
        crate::identity::TrustTier::Tier2StandardAgent => "Tier2StandardAgent",
        crate::identity::TrustTier::Tier1Restricted => "Tier1Restricted",
        crate::identity::TrustTier::Tier0Blocked => "Tier0Blocked",
    }
}

/// Narrowly-scoped read-only AI Agent Command Center telemetry.
/// Never exposes raw `session_id`, `credential_name`, raw `target_resource`, or full host paths.
pub fn get_safe_agent_command_center(
    audit_path: Option<&Path>,
    agent_sessions: Option<&crate::agent_session::AgentSessionManager>,
) -> AgentCommandCenterDTO {
    const MAX_RECENT_AGENT_EVENTS: usize = 25;
    let checked_at = current_epoch_secs();

    let (
        live_sessions_attached,
        connectivity_mode,
        connectivity_note,
        session_limits,
        active_session_count,
        sessions,
    ) = if let Some(mgr) = agent_sessions {
        let limits = mgr.limits();
        let summaries = mgr.active_session_summaries();
        let active_count = summaries.len();
        let session_views = summaries
            .into_iter()
            .map(|s| {
                let workspace_label = s
                    .workspace_scope
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|n| !n.is_empty())
                    .unwrap_or("workspace")
                    .to_string();
                AgentSessionViewDTO {
                    session_fingerprint: s.session_fingerprint,
                    pid: s.pid,
                    executable_name: s.executable_name,
                    requester_type: requester_type_label(s.requester_type),
                    trust_tier: trust_tier_label(s.trust_tier),
                    workspace_label,
                    created_at_epoch: s.created_at_epoch,
                    is_active: s.is_active,
                }
            })
            .collect();
        (
            true,
            "attached_broker",
            "Live in-memory broker session telemetry attached.",
            AgentSessionLimitsDTO {
                max_active_sessions: limits.max_active_sessions,
                idle_ttl_secs: limits.idle_ttl.as_secs(),
                max_lifetime_secs: limits.max_lifetime.as_secs(),
            },
            active_count,
            session_views,
        )
    } else {
        let defaults = crate::agent_session::SessionLimits::default();
        (
            false,
            "standalone_cli",
            "Standalone CLI dashboard: MCP brokers run per-process; no live broker attached.",
            AgentSessionLimitsDTO {
                max_active_sessions: defaults.max_active_sessions,
                idle_ttl_secs: defaults.idle_ttl.as_secs(),
                max_lifetime_secs: defaults.max_lifetime.as_secs(),
            },
            0,
            Vec::new(),
        )
    };

    let (audit, verified_records) = probe_verified_audit_ledger(audit_path);
    let mut decision_counts = AgentDecisionCountsDTO::default();
    let mut requester_breakdown = RequesterBreakdownDTO::default();
    let mut recent_activity = Vec::new();

    if let Some(records) = verified_records {
        decision_counts.total_verified_events = records.len();
        for rec in &records {
            let dec_upper = rec.decision.to_ascii_uppercase();
            if dec_upper.contains("ALLOW") {
                decision_counts.allowed += 1;
            } else if dec_upper.contains("APPROVAL") {
                decision_counts.approval_required += 1;
            } else if dec_upper.contains("DENY") || dec_upper.contains("BLOCK") {
                decision_counts.denied += 1;
            } else {
                decision_counts.other += 1;
            }

            match rec.requester_type {
                crate::identity::RequesterType::HumanInteractive => {
                    requester_breakdown.human_interactive += 1
                }
                crate::identity::RequesterType::ApprovedIde => {
                    requester_breakdown.approved_ide += 1
                }
                crate::identity::RequesterType::AutonomousAgent => {
                    requester_breakdown.autonomous_agent += 1
                }
                crate::identity::RequesterType::McpServer => requester_breakdown.mcp_server += 1,
                crate::identity::RequesterType::BuildOrScript => {
                    requester_breakdown.build_or_script += 1
                }
                crate::identity::RequesterType::UnknownProcess => {
                    requester_breakdown.unknown_process += 1
                }
            }
        }

        recent_activity = records
            .iter()
            .rev()
            .take(MAX_RECENT_AGENT_EVENTS)
            .map(|rec| AgentActivityEventDTO {
                sequence_number: rec.sequence_number,
                timestamp_epoch_secs: rec.timestamp_epoch_secs,
                requester_type: requester_type_label(rec.requester_type),
                requester_name: rec.requester_name.clone(),
                operation: rec.operation.clone(),
                decision: rec.decision.clone(),
            })
            .collect();
    }

    AgentCommandCenterDTO {
        read_only_mode: true,
        checked_at_epoch_secs: checked_at,
        live_sessions_attached,
        connectivity_mode,
        connectivity_note,
        session_limits,
        active_session_count,
        sessions,
        decision_counts,
        requester_breakdown,
        recent_activity,
        trust_tiers: vec![
            TrustTierInfoDTO {
                tier: "Tier3Privileged",
                score_range: "80-100",
                scope: "Human developer or verified interactive console",
            },
            TrustTierInfoDTO {
                tier: "Tier2StandardAgent",
                score_range: "50-79",
                scope: "Approved IDE or autonomous AI agent under policy rules",
            },
            TrustTierInfoDTO {
                tier: "Tier1Restricted",
                score_range: "20-49",
                scope: "MCP server or build/script worker (read-only/restricted)",
            },
            TrustTierInfoDTO {
                tier: "Tier0Blocked",
                score_range: "0-19",
                scope: "Untrusted or unverified process (all access denied)",
            },
        ],
        audit,
    }
}

fn capability_to_dto(cap: &crate::tool_auth::SessionCapability) -> SessionCapabilityViewDTO {
    const MAX_LIST_ITEMS: usize = 32;
    SessionCapabilityViewDTO {
        allow_file_read: cap.allow_file_read,
        allow_file_write: cap.allow_file_write,
        allow_network_egress: cap.allow_network_egress,
        allow_private_network: cap.allow_private_network,
        allowed_shell_programs: cap
            .allowed_shell_programs
            .iter()
            .take(MAX_LIST_ITEMS)
            .cloned()
            .collect(),
        approval_required_shell_programs: cap
            .approval_required_shell_programs
            .iter()
            .take(MAX_LIST_ITEMS)
            .cloned()
            .collect(),
        allowed_network_domains: cap
            .allowed_network_domains
            .iter()
            .take(MAX_LIST_ITEMS)
            .cloned()
            .collect(),
    }
}

fn extract_tool_auth_category(target_resource: &str) -> &'static str {
    for token in target_resource.split_whitespace() {
        if let Some(cat) = token.strip_prefix("cat=") {
            return match cat {
                "file_read" => "file_read",
                "file_write" => "file_write",
                "shell_exec" => "shell_exec",
                "network_egress" => "network_egress",
                _ => "mcp_call",
            };
        }
    }
    "mcp_call"
}

fn registered_mcp_tools_catalog() -> Vec<McpToolCatalogEntryDTO> {
    vec![
        McpToolCatalogEntryDTO {
            name: "authorize_tool_action",
            category: "tool_authorization",
            auth_required: true,
            purpose: "Mediates file_read, file_write, shell_exec, and network_egress against session capabilities.",
        },
        McpToolCatalogEntryDTO {
            name: "authorize_operation",
            category: "policy_mediation",
            auth_required: true,
            purpose: "Mediates and authorizes an operation or API access request before execution.",
        },
        McpToolCatalogEntryDTO {
            name: "execute_delegated_call",
            category: "delegated_broker",
            auth_required: true,
            purpose: "Executes an authorized HTTP API call in-memory without returning raw secrets.",
        },
        McpToolCatalogEntryDTO {
            name: "inspect_call_safety",
            category: "firewall_inspection",
            auth_required: true,
            purpose: "Inspects tool arguments and responses for prompt injections, leaks, and exfiltration.",
        },
        McpToolCatalogEntryDTO {
            name: "get_security_posture",
            category: "posture_telemetry",
            auth_required: true,
            purpose: "Returns active runtime zero-trust policies, trust tier assessment, and audit integrity.",
        },
        McpToolCatalogEntryDTO {
            name: "scan_secrets",
            category: "secret_scanning",
            auth_required: true,
            purpose: "Scans input text or code for exposed API keys, tokens, private keys, or passwords.",
        },
        McpToolCatalogEntryDTO {
            name: "redact_secrets",
            category: "secret_redaction",
            auth_required: true,
            purpose: "Scans input text and redacts detected secrets with safe placeholders.",
        },
        McpToolCatalogEntryDTO {
            name: "mock_secrets",
            category: "secret_mocking",
            auth_required: true,
            purpose: "Replaces detected secrets with format-preserving synthetic dummy tokens.",
        },
        McpToolCatalogEntryDTO {
            name: "scan_path",
            category: "workspace_scanning",
            auth_required: true,
            purpose: "Scans a local file or directory path under file_read capability mediation.",
        },
        McpToolCatalogEntryDTO {
            name: "eval_firewall_policy",
            category: "firewall_policy",
            auth_required: true,
            purpose: "Evaluates proposed agent commands against destructive-command and injection policies.",
        },
    ]
}

pub fn get_safe_mcp_tool_monitoring(
    audit_path: Option<&Path>,
    tool_auth: Option<&crate::tool_auth::ToolAuthorizationEngine>,
) -> McpToolMonitoringDTO {
    const MAX_RECENT_TOOL_EVENTS: usize = 25;
    let checked_at = current_epoch_secs();

    let (tool_policy_attached, connectivity_mode, connectivity_note, policy_posture) = if let Some(
        engine,
    ) =
        tool_auth
    {
        let audit_failure_count = engine.audit_failure_count();
        let posture = match engine.policy().read() {
            Ok(policy) => ToolPolicyPostureDTO {
                policy_state: PolicyTelemetryState::Available,
                sanitized_error: None,
                default_capability: Some(capability_to_dto(&policy.default_capability)),
                session_capability_count: policy.session_capabilities.len(),
                max_session_capabilities: crate::tool_auth::MAX_SESSION_CAPABILITIES,
                explicit_deny_counts: ExplicitDenyCountsDTO {
                    domains: policy.explicit_deny_domains.len(),
                    programs: policy.explicit_deny_programs.len(),
                    paths: policy.explicit_deny_paths.len(),
                },
                audit_failure_count,
            },
            Err(_) => ToolPolicyPostureDTO {
                // Fail-closed: never treat a poisoned policy lock as a permissive or default profile.
                policy_state: PolicyTelemetryState::Unavailable,
                sanitized_error: Some("Tool authorization policy lock is poisoned (unavailable)."),
                default_capability: None,
                session_capability_count: 0,
                max_session_capabilities: crate::tool_auth::MAX_SESSION_CAPABILITIES,
                explicit_deny_counts: ExplicitDenyCountsDTO::default(),
                audit_failure_count,
            },
        };
        (
            true,
            "attached_broker",
            "Live ToolAuthorizationEngine policy telemetry attached (read-only view).",
            posture,
        )
    } else {
        let default_cap = crate::tool_auth::SessionCapability::default();
        (
                false,
                "standalone_cli",
                "Standalone CLI dashboard: MCP servers run per-process; showing deny-by-default baseline.",
                ToolPolicyPostureDTO {
                    policy_state: PolicyTelemetryState::DefaultStandalone,
                    sanitized_error: None,
                    default_capability: Some(capability_to_dto(&default_cap)),
                    session_capability_count: 0,
                    max_session_capabilities: crate::tool_auth::MAX_SESSION_CAPABILITIES,
                    explicit_deny_counts: ExplicitDenyCountsDTO::default(),
                    audit_failure_count: 0,
                },
            )
    };

    let (audit, verified_records) = probe_verified_audit_ledger(audit_path);
    let mut decision_counts = McpDecisionCountsDTO::default();
    let mut category_breakdown = ToolCategoryCountsDTO::default();
    let mut recent_tool_events = Vec::new();

    if let Some(records) = verified_records {
        let tool_records: Vec<&crate::audit::AuditRecord> = records
            .iter()
            .filter(|rec| {
                rec.operation == "mcp:call"
                    || matches!(
                        rec.requester_type,
                        crate::identity::RequesterType::McpServer
                    )
            })
            .collect();

        decision_counts.total_verified_tool_events = tool_records.len();
        for rec in &tool_records {
            if rec.decision == "AllowDelegated" || rec.decision == "AllowPrivileged" {
                decision_counts.allowed += 1;
            } else if rec.decision.starts_with("Deny") {
                decision_counts.denied += 1;
            } else if rec.decision.starts_with("RequireHumanApproval") {
                decision_counts.approval_required += 1;
            } else {
                decision_counts.other += 1;
            }

            let cat = if rec.operation == "mcp:call" {
                extract_tool_auth_category(&rec.target_resource)
            } else {
                "mcp_call"
            };
            match cat {
                "file_read" => category_breakdown.file_read += 1,
                "file_write" => category_breakdown.file_write += 1,
                "shell_exec" => category_breakdown.shell_exec += 1,
                "network_egress" => category_breakdown.network_egress += 1,
                _ => category_breakdown.other_mcp += 1,
            }
        }

        recent_tool_events = tool_records
            .iter()
            .rev()
            .take(MAX_RECENT_TOOL_EVENTS)
            .map(|rec| {
                let category = if rec.operation == "mcp:call" {
                    extract_tool_auth_category(&rec.target_resource)
                } else {
                    "mcp_call"
                };
                McpToolEventDTO {
                    sequence_number: rec.sequence_number,
                    timestamp_epoch_secs: rec.timestamp_epoch_secs,
                    category: category.to_string(),
                    requester_type: requester_type_label(rec.requester_type),
                    requester_name: rec.requester_name.clone(),
                    decision: rec.decision.clone(),
                }
            })
            .collect();
    }

    McpToolMonitoringDTO {
        read_only_mode: true,
        checked_at_epoch_secs: checked_at,
        tool_policy_attached,
        connectivity_mode,
        connectivity_note,
        policy_posture,
        registered_tools: registered_mcp_tools_catalog(),
        decision_counts,
        category_breakdown,
        recent_tool_events,
        audit,
    }
}

pub fn get_safe_dashboard_status(
    engine: &SecretGuardEngine,
    audit_path: Option<&Path>,
    vault_path: Option<&Path>,
) -> DashboardStatusDTO {
    let checked_at = current_epoch_secs();
    let policy = get_safe_policy_summary();
    let vault = get_safe_vault_status(vault_path);
    let audit = get_audit_integrity_status(audit_path);

    let bench_input = format!(
        "export OPENAI_API_KEY={}-proj-{}",
        "sk", "9999888877776666555544443333222211110000"
    );
    let start = Instant::now();
    for _ in 0..10 {
        let _ = engine.scan_and_sanitize(&bench_input);
    }
    let dynamic_latency_us = (start.elapsed().as_nanos() as f64) / 10000.0;
    let patterns_loaded = engine.patterns_len();

    let mut warnings = Vec::new();
    if !audit.external_integrity_anchor {
        warnings.push("No external audit integrity anchor configured");
    }
    if !vault.available {
        warnings.push("Vault keystore not configured");
    }
    match audit.state {
        AuditIntegrityState::IntegrityFailure => {
            warnings.push("Audit ledger integrity verification failed");
        }
        AuditIntegrityState::Unverified => {
            warnings.push("Audit ledger is unverified (zero records)");
        }
        AuditIntegrityState::Unavailable => {
            warnings.push("Audit ledger is unavailable");
        }
        AuditIntegrityState::Verified => {}
    }

    let policy_available = policy.available;
    let status = match audit.state {
        AuditIntegrityState::Verified if policy_available => "healthy",
        AuditIntegrityState::IntegrityFailure => "integrity_failure",
        _ => "degraded",
    };

    DashboardStatusDTO {
        status,
        read_only_mode: true,
        version: env!("CARGO_PKG_VERSION"),
        checked_at_epoch_secs: checked_at,
        latency_us: dynamic_latency_us,
        patterns_loaded,
        policy,
        vault,
        audit,
        shields: ShieldsSummaryDTO {
            terminal_hook: "Not Probed (Local Shell Hook - run secretguard doctor)",
            ghost_tokens: if patterns_loaded > 0 {
                "Ready (Scanner & Sanitizer Loaded)"
            } else {
                "Unavailable (Zero Patterns Loaded)"
            },
            tls_swapper: "Standby (127.0.0.1:9090 - Local Simulation Testbed)",
            screen_shield: "Not Probed (Local Runtime - run secretguard doctor)",
            clipboard_guardian: "Not Probed (Local Daemon - run secretguard doctor)",
            ai_firewall: if policy_available {
                "Ready (Policy Rules Loaded)"
            } else {
                "Degraded (Policy Unavailable)"
            },
        },
        warnings,
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn generate_random_hex_256() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    hex
}

struct SessionRecord {
    csrf_token: String,
    created_at: Instant,
    last_seen_at: Instant,
}

enum BootstrapError {
    Unauthorized,
    RateLimited,
}

struct AuthState {
    config: DashboardAuthConfig,
    bootstrap_token_hash: Option<[u8; 32]>,
    bootstrap_expires_at: Instant,
    bootstrap_redeemed: bool,
    failed_bootstrap_attempts: u32,
    rate_limit_window_start: Instant,
    lockout_until: Option<Instant>,
    sessions: HashMap<[u8; 32], SessionRecord>,
}

impl AuthState {
    fn new(config: DashboardAuthConfig, bootstrap_token: &str) -> Self {
        let now = Instant::now();
        Self {
            bootstrap_expires_at: now + config.bootstrap_ttl,
            bootstrap_token_hash: Some(sha256_bytes(bootstrap_token.as_bytes())),
            bootstrap_redeemed: false,
            failed_bootstrap_attempts: 0,
            rate_limit_window_start: now,
            lockout_until: None,
            sessions: HashMap::new(),
            config,
        }
    }

    fn prune_expired_sessions(&mut self, now: Instant) {
        let idle = self.config.session_idle_timeout;
        let abs = self.config.session_abs_lifetime;
        self.sessions.retain(|_, rec| {
            now.duration_since(rec.last_seen_at) < idle && now.duration_since(rec.created_at) < abs
        });
    }

    fn record_failed_bootstrap(&mut self, now: Instant) {
        if now.duration_since(self.rate_limit_window_start) >= self.config.bootstrap_rate_window {
            self.rate_limit_window_start = now;
            self.failed_bootstrap_attempts = 0;
        }
        self.failed_bootstrap_attempts = self.failed_bootstrap_attempts.saturating_add(1);
        if self.failed_bootstrap_attempts >= self.config.bootstrap_max_failures {
            self.lockout_until = Some(now + self.config.bootstrap_lockout_duration);
        }
    }

    fn redeem_bootstrap(
        &mut self,
        candidate_token: &str,
        now: Instant,
    ) -> Result<(String, String), BootstrapError> {
        if let Some(until) = self.lockout_until {
            if now < until {
                return Err(BootstrapError::RateLimited);
            }
            self.lockout_until = None;
            self.failed_bootstrap_attempts = 0;
            self.rate_limit_window_start = now;
        }

        let Some(stored_hash) = self.bootstrap_token_hash else {
            self.record_failed_bootstrap(now);
            return Err(BootstrapError::Unauthorized);
        };

        if self.bootstrap_redeemed || now >= self.bootstrap_expires_at {
            self.bootstrap_token_hash = None;
            self.record_failed_bootstrap(now);
            return Err(BootstrapError::Unauthorized);
        }

        let candidate_hash = sha256_bytes(candidate_token.as_bytes());
        if !crate::constant_time_eq(&candidate_hash, &stored_hash) {
            self.record_failed_bootstrap(now);
            return Err(BootstrapError::Unauthorized);
        }

        self.bootstrap_redeemed = true;
        self.bootstrap_token_hash = None;
        self.failed_bootstrap_attempts = 0;
        self.lockout_until = None;

        self.prune_expired_sessions(now);
        if self.sessions.len() >= self.config.max_sessions {
            if let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen_at)
                .map(|(k, _)| *k)
            {
                self.sessions.remove(&oldest_key);
            }
        }

        let session_id = generate_random_hex_256();
        let csrf_token = generate_random_hex_256();
        let sid_hash = sha256_bytes(session_id.as_bytes());
        self.sessions.insert(
            sid_hash,
            SessionRecord {
                csrf_token: csrf_token.clone(),
                created_at: now,
                last_seen_at: now,
            },
        );
        Ok((session_id, csrf_token))
    }

    fn validate_session(&mut self, session_id: &str, now: Instant) -> Option<String> {
        if session_id.len() != 64 || !session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.prune_expired_sessions(now);
        let sid_hash = sha256_bytes(session_id.as_bytes());
        let rec = self.sessions.get_mut(&sid_hash)?;
        rec.last_seen_at = now;
        Some(rec.csrf_token.clone())
    }

    fn validate_session_and_csrf(
        &mut self,
        session_id: &str,
        csrf_candidate: Option<&str>,
        now: Instant,
    ) -> Result<(), u16> {
        if session_id.len() != 64 || !session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(401);
        }
        self.prune_expired_sessions(now);
        let sid_hash = sha256_bytes(session_id.as_bytes());
        let expected_hash = match self.sessions.get(&sid_hash) {
            Some(rec) => sha256_bytes(rec.csrf_token.as_bytes()),
            None => return Err(401),
        };
        let Some(provided) = csrf_candidate else {
            return Err(403);
        };
        let provided_hash = sha256_bytes(provided.as_bytes());
        if !crate::constant_time_eq(&provided_hash, &expected_hash) {
            return Err(403);
        }
        if let Some(rec) = self.sessions.get_mut(&sid_hash) {
            rec.last_seen_at = now;
        }
        Ok(())
    }

    fn revoke_session(
        &mut self,
        session_id: &str,
        csrf_candidate: Option<&str>,
        now: Instant,
    ) -> Result<(), u16> {
        self.validate_session_and_csrf(session_id, csrf_candidate, now)?;
        let sid_hash = sha256_bytes(session_id.as_bytes());
        self.sessions.remove(&sid_hash);
        Ok(())
    }
}

#[cfg(test)]
struct TestPoolState {
    /// Monotonic count of streams successfully enqueued into `tx` (`Ok(())`).
    total_enqueued: usize,
    /// Monotonic count of streams dequeued by workers entering the hold gate.
    total_started: usize,
    release: bool,
}

#[cfg(test)]
struct TestPoolHooks {
    state: Mutex<TestPoolState>,
    cv: std::sync::Condvar,
}

#[cfg(test)]
impl TestPoolHooks {
    fn new() -> Self {
        Self {
            state: Mutex::new(TestPoolState {
                total_enqueued: 0,
                total_started: 0,
                release: false,
            }),
            cv: std::sync::Condvar::new(),
        }
    }

    fn release_all(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.release = true;
        self.cv.notify_all();
    }
}

pub struct DashboardServer;

pub struct DashboardServerHandle {
    port: u16,
    bootstrap_token: String,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl DashboardServerHandle {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn bootstrap_token(&self) -> &str {
        &self.bootstrap_token
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DashboardServerHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

impl DashboardServer {
    pub fn start(port: u16) -> Result<DashboardServerHandle, String> {
        Self::start_with_config(port, DashboardAuthConfig::default())
    }

    pub fn start_with_config(
        port: u16,
        config: DashboardAuthConfig,
    ) -> Result<DashboardServerHandle, String> {
        Self::start_with_config_inner(
            port,
            config,
            #[cfg(test)]
            None,
        )
    }

    fn start_with_config_inner(
        port: u16,
        config: DashboardAuthConfig,
        #[cfg(test)] test_hooks: Option<Arc<TestPoolHooks>>,
    ) -> Result<DashboardServerHandle, String> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
            .map_err(|e| format!("Failed to bind to port {}: {}", port, e))?;
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("Failed to read bound address: {}", e))?
            .port();

        let data_sources = DashboardDataSources {
            audit_ledger_path: config.audit_ledger_path.clone(),
            vault_path: config.vault_path.clone(),
            lifecycle_path: config.lifecycle_path.clone(),
            agent_sessions: config.agent_sessions.clone(),
            tool_auth: config.tool_auth.clone(),
        };
        let bootstrap_token = generate_random_hex_256();
        let auth_state = Arc::new(Mutex::new(AuthState::new(config, &bootstrap_token)));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let shared_engine = Arc::new(SecretGuardEngine::new());

        let (tx, rx) = mpsc::sync_channel::<TcpStream>(WORKER_QUEUE_CAPACITY);
        let shared_rx = Arc::new(Mutex::new(rx));

        let mut workers = Vec::with_capacity(WORKER_POOL_SIZE);
        for _ in 0..WORKER_POOL_SIZE {
            let worker_rx = Arc::clone(&shared_rx);
            let engine_clone = Arc::clone(&shared_engine);
            let auth_clone = Arc::clone(&auth_state);
            let worker_shutdown = Arc::clone(&shutdown);
            let worker_sources = data_sources.clone();
            #[cfg(test)]
            let worker_hooks = test_hooks.as_ref().map(Arc::clone);
            workers.push(thread::spawn(move || loop {
                if worker_shutdown.load(Ordering::Acquire) {
                    break;
                }
                let next_stream = {
                    let Ok(guard) = worker_rx.lock() else {
                        break;
                    };
                    guard.recv()
                };
                match next_stream {
                    Ok(stream) => {
                        if worker_shutdown.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        #[cfg(test)]
                        if let Some(ref hooks) = worker_hooks {
                            if let Ok(mut st) = hooks.state.lock() {
                                st.total_started += 1;
                                hooks.cv.notify_all();
                                drop(hooks.cv.wait_while(st, |s| !s.release));
                            }
                            if worker_shutdown.load(Ordering::Acquire) {
                                drop(stream);
                                break;
                            }
                        }
                        handle_connection(
                            stream,
                            &engine_clone,
                            &auth_clone,
                            &worker_sources,
                            bound_port,
                        );
                    }
                    Err(_) => break,
                }
            }));
        }

        #[cfg(test)]
        let accept_hooks = test_hooks;
        let accept_thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_clone.load(Ordering::Acquire) {
                    break;
                }
                let stream = match incoming {
                    Ok(s) => s,
                    Err(_) => {
                        if shutdown_clone.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                };
                if shutdown_clone.load(Ordering::Acquire) {
                    drop(stream);
                    break;
                }
                match tx.try_send(stream) {
                    Ok(()) => {
                        // Stream accepted into the bounded worker queue.
                        #[cfg(test)]
                        if let Some(ref hooks) = accept_hooks {
                            if let Ok(mut st) = hooks.state.lock() {
                                st.total_enqueued += 1;
                                hooks.cv.notify_all();
                            }
                        }
                    }
                    Err(TrySendError::Full(mut rejected)) => {
                        let _ = rejected.set_write_timeout(Some(Duration::from_millis(500)));
                        write_error_response(
                            &mut rejected,
                            503,
                            "Service Unavailable",
                            "Server busy",
                        );
                        // Non-blocking drain of any already-buffered request bytes so
                        // closing the socket on Windows does not emit TCP RST before
                        // the client reads the 503 response.
                        let _ = rejected.set_nonblocking(true);
                        let mut drain = [0u8; 2048];
                        let _ = rejected.read(&mut drain);
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            drop(tx);
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(DashboardServerHandle {
            port: bound_port,
            bootstrap_token,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn run_cli(args: &[String], _engine: &SecretGuardEngine) {
        let mut port = 0u16;
        let mut no_open = false;

        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--port" | "-p" => {
                    if idx + 1 < args.len() {
                        if let Ok(p) = args[idx + 1].parse::<u16>() {
                            port = p;
                            idx += 1;
                        }
                    }
                }
                "--no-open" => {
                    no_open = true;
                }
                _ => {}
            }
            idx += 1;
        }

        let handle = match Self::start(port) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("❌ {}", e);
                std::process::exit(1);
            }
        };
        let bound_port = handle.port();

        println!("🚀 Launching SecretGuard Real-Time Security Dashboard...");
        println!("🌐 Address: http://127.0.0.1:{}/", bound_port);
        println!("🔐 Auth:    Ephemeral single-use browser bootstrap enabled (token not logged)");
        println!("⚡ Mode:    Zero-Telemetry In-Memory Telemetry & Active Shield Monitor");
        println!("🔒 Press Ctrl+C to terminate dashboard server\n");

        if !no_open {
            let url = format!(
                "http://127.0.0.1:{}/#bootstrap={}",
                bound_port,
                handle.bootstrap_token()
            );
            // Hand off the bootstrap token via an owner-only temporary HTML redirect file
            // instead of passing `#bootstrap=<token>` directly in browser-launch CLI arguments.
            let handoff_name = format!(
                "sg_dashboard_launch_{}.html",
                &generate_random_hex_256()[..32]
            );
            let handoff_path = std::env::temp_dir().join(handoff_name);
            let html = format!(
                "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={}\"><title>SecretGuard Dashboard</title>",
                url
            );
            let create_res = crate::vault::create_secure_file_exclusive(&handoff_path, 0o600)
                .and_then(|mut f| {
                    f.write_all(html.as_bytes())
                        .and_then(|()| f.flush())
                        .map_err(|e| format!("failed to write handoff HTML: {}", e))
                });
            match create_res {
                Ok(()) => {
                    let target = handoff_path.to_string_lossy().to_string();
                    #[cfg(target_os = "windows")]
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", &target])
                        .spawn();
                    #[cfg(target_os = "macos")]
                    let _ = std::process::Command::new("open").arg(&target).spawn();
                    #[cfg(target_os = "linux")]
                    let _ = std::process::Command::new("xdg-open").arg(&target).spawn();
                    let cleanup_path = handoff_path;
                    let _ = thread::spawn(move || {
                        thread::sleep(Duration::from_secs(15));
                        let _ = std::fs::remove_file(cleanup_path);
                    });
                }
                Err(e) => {
                    eprintln!(
                        "⚠️  Could not create secure browser-launch handoff file ({}); refusing to pass bootstrap token on command line.",
                        e
                    );
                }
            }
        }

        loop {
            thread::park();
            let _ = &handle;
        }
    }
}

struct ParsedRequest {
    method: String,
    path: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

fn write_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}\r\n",
        status,
        reason,
        content_type,
        body.len(),
        extra_headers,
        SECURITY_HEADERS
    );
    let _ = stream.write_all(header.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    write_response_with_headers(stream, status, reason, content_type, "", body);
}

fn write_error_response(stream: &mut TcpStream, status: u16, reason: &str, message: &str) {
    let body = serde_json::json!({ "error": message }).to_string();
    write_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        body.as_bytes(),
    );
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn has_control_chars(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    timeout_msg: &'static str,
) -> Result<usize, (u16, &'static str, &'static str)> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err((408, "Request Timeout", timeout_msg));
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err((408, "Request Timeout", timeout_msg));
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return Err((400, "Bad Request", "Socket configuration error"));
        }
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err((408, "Request Timeout", timeout_msg));
            }
            Err(_) => {
                return Err((400, "Bad Request", "Socket read error"));
            }
        }
    }
}

fn read_and_parse_request(
    stream: &mut TcpStream,
    bound_port: u16,
) -> Result<ParsedRequest, (u16, &'static str, &'static str)> {
    let deadline = Instant::now() + SOCKET_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err((
                    431,
                    "Request Header Fields Too Large",
                    "Headers exceed 8 KiB",
                ));
            }
            break pos;
        }
        if find_subslice(&buf, b"\n\n").is_some() {
            return Err((400, "Bad Request", "Malformed line endings"));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((
                431,
                "Request Header Fields Too Large",
                "Headers exceed 8 KiB",
            ));
        }
        match read_with_deadline(stream, &mut chunk, deadline, "Request header timeout")? {
            0 => return Err((400, "Bad Request", "Incomplete HTTP request")),
            n => buf.extend_from_slice(&chunk[..n]),
        }
    };

    let header_bytes = &buf[..header_end];

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| (400, "Bad Request", "Headers must be valid UTF-8"))?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or((400, "Bad Request", "Missing request line"))?;

    if has_control_chars(request_line.as_bytes()) {
        return Err((400, "Bad Request", "Control characters in request line"));
    }

    let req_parts: Vec<&str> = request_line.split(' ').collect();
    if req_parts.len() != 3 {
        return Err((400, "Bad Request", "Invalid HTTP request line"));
    }

    let method = req_parts[0];
    let target = req_parts[1];
    let version = req_parts[2];

    if !is_valid_token(method) {
        return Err((400, "Bad Request", "Invalid HTTP method"));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err((400, "Bad Request", "Invalid request target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "Bad Request", "Unsupported HTTP version"));
    }

    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut header_count = 0usize;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err((431, "Request Header Fields Too Large", "Too many headers"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err((400, "Bad Request", "Obsolete line folding not allowed"));
        }
        if has_control_chars(line.as_bytes()) {
            return Err((400, "Bad Request", "Control characters in header"));
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err((400, "Bad Request", "Malformed header line"));
        };
        if !is_valid_token(raw_name) {
            return Err((400, "Bad Request", "Invalid header name"));
        }
        let name = raw_name.to_ascii_lowercase();
        let value = raw_val.trim_matches(|c| c == ' ' || c == '\t').to_string();
        headers.entry(name).or_default().push(value);
    }

    if headers.contains_key("transfer-encoding") {
        return Err((501, "Not Implemented", "Transfer-Encoding is not supported"));
    }

    let host_vals = headers
        .get("host")
        .ok_or((400, "Bad Request", "Missing Host header"))?;
    if host_vals.len() != 1 {
        return Err((400, "Bad Request", "Duplicate Host header"));
    }
    let host = host_vals[0].to_ascii_lowercase();
    let expected_ip_host = format!("127.0.0.1:{}", bound_port);
    let expected_name_host = format!("localhost:{}", bound_port);
    if host != expected_ip_host && host != expected_name_host {
        return Err((403, "Forbidden", "Invalid Host header"));
    }

    if let Some(origin_vals) = headers.get("origin") {
        if origin_vals.len() != 1 {
            return Err((403, "Forbidden", "Duplicate Origin header"));
        }
        let origin = origin_vals[0].to_ascii_lowercase();
        let expected_ip_origin = format!("http://127.0.0.1:{}", bound_port);
        let expected_name_origin = format!("http://localhost:{}", bound_port);
        if origin != expected_ip_origin && origin != expected_name_origin {
            return Err((403, "Forbidden", "Cross-origin request rejected"));
        }
    }

    if let Some(fetch_site_vals) = headers.get("sec-fetch-site") {
        if fetch_site_vals.len() != 1 {
            return Err((403, "Forbidden", "Duplicate Sec-Fetch-Site header"));
        }
        let site = fetch_site_vals[0].to_ascii_lowercase();
        if site != "same-origin" && site != "none" {
            return Err((403, "Forbidden", "Cross-site fetch rejected"));
        }
    }

    let content_length = if let Some(cl_vals) = headers.get("content-length") {
        if cl_vals.len() != 1 {
            return Err((400, "Bad Request", "Duplicate Content-Length header"));
        }
        let cl_str = &cl_vals[0];
        if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "Bad Request", "Invalid Content-Length header"));
        }
        let len = cl_str
            .parse::<usize>()
            .map_err(|_| (413, "Payload Too Large", "Content-Length overflow"))?;
        if len > MAX_BODY_BYTES {
            return Err((413, "Payload Too Large", "Request body exceeds 64 KiB"));
        }
        if (method == "GET" || method == "HEAD") && len > 0 {
            return Err((400, "Bad Request", "Body not allowed on GET/HEAD"));
        }
        len
    } else {
        0
    };

    let body_prefix = &buf[header_end + 4..];
    let mut body = Vec::with_capacity(content_length);
    if content_length > 0 {
        let take = body_prefix.len().min(content_length);
        body.extend_from_slice(&body_prefix[..take]);
        while body.len() < content_length {
            match read_with_deadline(stream, &mut chunk, deadline, "Request body timeout")? {
                0 => return Err((400, "Bad Request", "Incomplete request body")),
                n => {
                    let remaining = content_length - body.len();
                    let to_copy = n.min(remaining);
                    body.extend_from_slice(&chunk[..to_copy]);
                }
            }
        }
    }

    Ok(ParsedRequest {
        method: method.to_string(),
        path: target.to_string(),
        headers,
        body,
    })
}

fn extract_session_cookie(
    req: &ParsedRequest,
) -> Result<Option<String>, (u16, &'static str, &'static str)> {
    let Some(cookie_headers) = req.headers.get("cookie") else {
        return Ok(None);
    };
    if cookie_headers.len() != 1 {
        return Err((400, "Bad Request", "Duplicate Cookie header"));
    }
    let mut found: Option<String> = None;
    for part in cookie_headers[0].split(';') {
        let trimmed = part.trim();
        if let Some((name, val)) = trimmed.split_once('=') {
            if name.trim() == SESSION_COOKIE_NAME {
                if found.is_some() {
                    return Err((400, "Bad Request", "Duplicate session cookie"));
                }
                found = Some(val.trim().to_string());
            }
        }
    }
    Ok(found)
}

fn extract_json_content_type(req: &ParsedRequest) -> Result<(), (u16, &'static str, &'static str)> {
    let Some(ct_vals) = req.headers.get("content-type") else {
        return Err((
            415,
            "Unsupported Media Type",
            "Content-Type: application/json required",
        ));
    };
    if ct_vals.len() != 1 {
        return Err((
            415,
            "Unsupported Media Type",
            "Duplicate Content-Type header",
        ));
    }
    let media_type = ct_vals[0]
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return Err((
            415,
            "Unsupported Media Type",
            "Content-Type must be application/json",
        ));
    }
    Ok(())
}

fn require_authenticated_session(
    req: &ParsedRequest,
    auth_state: &Arc<Mutex<AuthState>>,
    stream: &mut TcpStream,
) -> bool {
    let sid = match extract_session_cookie(req) {
        Ok(Some(s)) => s,
        Ok(None) => {
            write_error_response(stream, 401, "Unauthorized", "Authentication required");
            return false;
        }
        Err((status, reason, msg)) => {
            write_error_response(stream, status, reason, msg);
            return false;
        }
    };
    let valid = {
        let Ok(mut guard) = auth_state.lock() else {
            write_error_response(
                stream,
                503,
                "Service Unavailable",
                "Security state unavailable",
            );
            return false;
        };
        guard.validate_session(&sid, Instant::now()).is_some()
    };
    if !valid {
        write_error_response(stream, 401, "Unauthorized", "Authentication required");
        return false;
    }
    true
}

fn extract_csrf_header(req: &ParsedRequest) -> Option<&str> {
    let vals = req.headers.get("x-csrf-token")?;
    if vals.len() != 1 {
        return None;
    }
    Some(vals[0].as_str())
}

fn handle_connection(
    mut stream: TcpStream,
    engine: &SecretGuardEngine,
    auth_state: &Arc<Mutex<AuthState>>,
    data_sources: &DashboardDataSources,
    bound_port: u16,
) {
    if stream.set_read_timeout(Some(SOCKET_READ_TIMEOUT)).is_err()
        || stream
            .set_write_timeout(Some(SOCKET_WRITE_TIMEOUT))
            .is_err()
    {
        return;
    }

    let req = match read_and_parse_request(&mut stream, bound_port) {
        Ok(r) => r,
        Err((status, reason, msg)) => {
            write_error_response(&mut stream, status, reason, msg);
            return;
        }
    };

    if req.method == "GET" && req.path == "/" {
        write_response(
            &mut stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes(),
        );
    } else if req.method == "GET" && req.path == "/app.js" {
        write_response(
            &mut stream,
            200,
            "OK",
            "application/javascript; charset=utf-8",
            DASHBOARD_APP_JS.as_bytes(),
        );
    } else if req.method == "POST" && req.path == "/api/auth/bootstrap" {
        if let Err((status, reason, msg)) = extract_json_content_type(&req) {
            write_error_response(&mut stream, status, reason, msg);
            return;
        }
        if req.body.len() > MAX_AUTH_BODY_BYTES {
            write_error_response(
                &mut stream,
                413,
                "Payload Too Large",
                "Authentication payload too large",
            );
            return;
        }
        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                write_error_response(&mut stream, 400, "Bad Request", "Invalid JSON payload");
                return;
            }
        };
        let Some(token) = parsed.get("token").and_then(|v| v.as_str()) else {
            write_error_response(
                &mut stream,
                400,
                "Bad Request",
                "JSON object with string 'token' field required",
            );
            return;
        };
        if token.is_empty() || token.len() > 256 {
            write_error_response(&mut stream, 400, "Bad Request", "Malformed token");
            return;
        }

        let now = Instant::now();
        let result = {
            let Ok(mut guard) = auth_state.lock() else {
                write_error_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "Security state unavailable",
                );
                return;
            };
            guard.redeem_bootstrap(token, now)
        };

        match result {
            Ok((session_id, csrf_token)) => {
                let set_cookie = format!(
                    "Set-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
                    SESSION_COOKIE_NAME, session_id
                );
                let json_body = serde_json::json!({
                    "authenticated": true,
                    "csrf_token": csrf_token
                })
                .to_string();
                write_response_with_headers(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &set_cookie,
                    json_body.as_bytes(),
                );
            }
            Err(BootstrapError::RateLimited) => {
                write_error_response(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "Too many authentication attempts",
                );
            }
            Err(BootstrapError::Unauthorized) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication failed");
            }
        }
    } else if req.method == "GET" && req.path == "/api/auth/session" {
        let sid = match extract_session_cookie(&req) {
            Ok(Some(s)) => s,
            Ok(None) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
                return;
            }
            Err((status, reason, msg)) => {
                write_error_response(&mut stream, status, reason, msg);
                return;
            }
        };
        let csrf = {
            let Ok(mut guard) = auth_state.lock() else {
                write_error_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "Security state unavailable",
                );
                return;
            };
            guard.validate_session(&sid, Instant::now())
        };
        if let Some(csrf_token) = csrf {
            let json_body = serde_json::json!({
                "authenticated": true,
                "csrf_token": csrf_token
            })
            .to_string();
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                json_body.as_bytes(),
            );
        } else {
            write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
        }
    } else if req.method == "POST" && req.path == "/api/auth/logout" {
        let sid = match extract_session_cookie(&req) {
            Ok(Some(s)) => s,
            Ok(None) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
                return;
            }
            Err((status, reason, msg)) => {
                write_error_response(&mut stream, status, reason, msg);
                return;
            }
        };
        let csrf_header = extract_csrf_header(&req);
        let res = {
            let Ok(mut guard) = auth_state.lock() else {
                write_error_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "Security state unavailable",
                );
                return;
            };
            guard.revoke_session(&sid, csrf_header, Instant::now())
        };
        match res {
            Ok(()) => {
                let clear_cookie = format!(
                    "Set-Cookie: {}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n",
                    SESSION_COOKIE_NAME
                );
                let json_body = serde_json::json!({ "authenticated": false }).to_string();
                write_response_with_headers(
                    &mut stream,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &clear_cookie,
                    json_body.as_bytes(),
                );
            }
            Err(403) => {
                write_error_response(&mut stream, 403, "Forbidden", "CSRF validation failed");
            }
            Err(_) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
            }
        }
    } else if req.method == "GET" && req.path == "/api/status" {
        if !require_authenticated_session(&req, auth_state, &mut stream) {
            return;
        }

        let status_dto = get_safe_dashboard_status(
            engine,
            data_sources.audit_ledger_path.as_deref(),
            data_sources.vault_path.as_deref(),
        );
        let json_body = match serde_json::to_string(&status_dto) {
            Ok(s) => s,
            Err(_) => {
                write_error_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "Failed to serialize dashboard status",
                );
                return;
            }
        };

        write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            json_body.as_bytes(),
        );
    } else if req.method == "GET" && req.path == "/api/secrets/intelligence" {
        if !require_authenticated_session(&req, auth_state, &mut stream) {
            return;
        }

        let intel_dto = get_safe_secret_intelligence(
            engine,
            data_sources.audit_ledger_path.as_deref(),
            data_sources.vault_path.as_deref(),
            data_sources.lifecycle_path.as_deref(),
        );
        let json_body = match serde_json::to_string(&intel_dto) {
            Ok(s) => s,
            Err(_) => {
                write_error_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "Failed to serialize secret intelligence",
                );
                return;
            }
        };

        write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            json_body.as_bytes(),
        );
    } else if req.method == "GET" && req.path == "/api/agents/overview" {
        if !require_authenticated_session(&req, auth_state, &mut stream) {
            return;
        }

        let agent_dto = get_safe_agent_command_center(
            data_sources.audit_ledger_path.as_deref(),
            data_sources.agent_sessions.as_deref(),
        );
        let json_body = match serde_json::to_string(&agent_dto) {
            Ok(s) => s,
            Err(_) => {
                write_error_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "Failed to serialize agent command center",
                );
                return;
            }
        };

        write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            json_body.as_bytes(),
        );
    } else if req.method == "GET" && req.path == "/api/mcp/overview" {
        if !require_authenticated_session(&req, auth_state, &mut stream) {
            return;
        }

        let mcp_dto = get_safe_mcp_tool_monitoring(
            data_sources.audit_ledger_path.as_deref(),
            data_sources.tool_auth.as_deref(),
        );
        let json_body = match serde_json::to_string(&mcp_dto) {
            Ok(s) => s,
            Err(_) => {
                write_error_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "Failed to serialize MCP monitoring overview",
                );
                return;
            }
        };

        write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            json_body.as_bytes(),
        );
    } else if req.method == "POST" && req.path == "/api/scan" {
        let sid = match extract_session_cookie(&req) {
            Ok(Some(s)) => s,
            Ok(None) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
                return;
            }
            Err((status, reason, msg)) => {
                write_error_response(&mut stream, status, reason, msg);
                return;
            }
        };
        let csrf_header = extract_csrf_header(&req);
        let auth_res = {
            let Ok(mut guard) = auth_state.lock() else {
                write_error_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "Security state unavailable",
                );
                return;
            };
            guard.validate_session_and_csrf(&sid, csrf_header, Instant::now())
        };
        match auth_res {
            Ok(()) => {}
            Err(403) => {
                write_error_response(&mut stream, 403, "Forbidden", "CSRF validation failed");
                return;
            }
            Err(_) => {
                write_error_response(&mut stream, 401, "Unauthorized", "Authentication required");
                return;
            }
        }

        if let Err((status, reason, msg)) = extract_json_content_type(&req) {
            write_error_response(&mut stream, status, reason, msg);
            return;
        }

        let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                write_error_response(&mut stream, 400, "Bad Request", "Invalid JSON payload");
                return;
            }
        };
        let Some(text_to_scan) = parsed.get("text").and_then(|v| v.as_str()) else {
            write_error_response(
                &mut stream,
                400,
                "Bad Request",
                "JSON object with string 'text' field required",
            );
            return;
        };

        let start = std::time::Instant::now();
        let res = engine.scan_and_sanitize(text_to_scan);
        let elapsed_us = start.elapsed().as_micros();

        let json_body = serde_json::json!({
            "has_secret": res.has_secret,
            "sanitized_text": res.sanitized_text,
            "synthetic_text": res.synthetic_text,
            "matched_rules": res.matched_rules,
            "latency_us": elapsed_us
        })
        .to_string();

        write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            json_body.as_bytes(),
        );
    } else {
        write_error_response(&mut stream, 404, "Not Found", "Not Found");
    }
}

const DASHBOARD_HTML: &str = concat!(
    r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecretGuard — Unified Developer Security Command Center</title>
    <style>
        :root {
            --bg: #050811;
            --surface: rgba(15, 23, 42, 0.78);
            --surface-alt: rgba(9, 14, 28, 0.85);
            --border: rgba(56, 189, 248, 0.16);
            --border-strong: rgba(56, 189, 248, 0.34);
            --cyan: #22d3ee;
            --cyan-glow: rgba(34, 211, 238, 0.18);
            --accent: #10b981;
            --accent-glow: rgba(16, 185, 129, 0.2);
            --danger: #ef4444;
            --warning: #f59e0b;
            --text-main: #f1f5f9;
            --text-muted: #94a3b8;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "JetBrains Mono", monospace; }
        body {
            background-color: var(--bg);
            background-image:
                radial-gradient(circle at 15% 0%, rgba(34, 211, 238, 0.08), transparent 42%),
                radial-gradient(circle at 85% 10%, rgba(16, 185, 129, 0.07), transparent 38%);
            color: var(--text-main);
            min-height: 100vh;
            padding: 24px;
        }
        .container { max-width: 1260px; margin: 0 auto; }

        :focus-visible { outline: 2px solid var(--cyan); outline-offset: 2px; }

        header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 16px; }
        .brand { display: flex; align-items: center; gap: 12px; }
        .logo-badge { background: linear-gradient(135deg, #22d3ee, #0ea5e9); color: #04131c; padding: 8px 14px; border-radius: 10px; font-weight: 800; font-size: 20px; letter-spacing: -0.5px; box-shadow: 0 0 20px var(--cyan-glow); }
        .brand-text h1 { font-size: 20px; font-weight: 700; letter-spacing: -0.2px; }
        .brand-text p { font-size: 12px; color: var(--text-muted); }
        .header-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
        .status-pill { display: flex; align-items: center; gap: 8px; background: rgba(16, 185, 129, 0.12); border: 1px solid var(--accent); color: #34d399; padding: 6px 14px; border-radius: 999px; font-size: 12px; font-weight: 700; }
        .status-dot { width: 8px; height: 8px; background: var(--accent); border-radius: 50%; box-shadow: 0 0 10px var(--accent); animation: pulse 2s infinite; }

        @keyframes pulse {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.4; transform: scale(0.85); }
        }

        .cmd-nav { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
        .nav-tab { background: var(--surface); color: var(--text-muted); border: 1px solid var(--border); padding: 8px 14px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer; backdrop-filter: blur(8px); }
        .nav-tab:hover { color: var(--text-main); border-color: var(--border-strong); transform: none; background: var(--surface); }
        .nav-tab[aria-selected="true"] { background: rgba(34, 211, 238, 0.14); color: #67e8f9; border-color: var(--cyan); box-shadow: 0 0 14px var(--cyan-glow); }
        .nav-badge-planned { margin-left: 6px; font-size: 10px; text-transform: uppercase; color: var(--text-muted); }

        .btn-secondary { background: var(--surface); color: var(--text-main); border: 1px solid var(--border); padding: 8px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer; }
        .btn-secondary:hover { background: rgba(30, 41, 59, 0.9); border-color: var(--border-strong); transform: none; }
        .toggle-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-muted); cursor: pointer; padding: 6px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }

        .banner { display: none; margin-bottom: 16px; padding: 12px 16px; border-radius: 8px; font-size: 13px; }
        .banner-auth { background: rgba(239,68,68,0.12); border: 1px solid var(--danger); color: #fecaca; }
        .banner-audit { background: rgba(239,68,68,0.18); border: 1px solid var(--danger); color: #fecaca; font-weight: 700; }

        .posture-hero { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 16px 20px; margin-bottom: 20px; backdrop-filter: blur(12px); box-shadow: 0 8px 28px rgba(0, 0, 0, 0.35); }
        .posture-left { display: flex; flex-wrap: wrap; align-items: center; gap: 14px; }
        .posture-badge { font-size: 12px; font-weight: 800; letter-spacing: 0.6px; padding: 6px 14px; border-radius: 999px; border: 1px solid var(--border); background: rgba(148, 163, 184, 0.12); color: var(--text-muted); }
        .posture-healthy { background: rgba(16, 185, 129, 0.15); border-color: rgba(16, 185, 129, 0.45); color: #34d399; }
        .posture-degraded { background: rgba(245, 158, 11, 0.15); border-color: rgba(245, 158, 11, 0.45); color: #fbbf24; }
        .posture-critical { background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.5); color: #fca5a5; }
        .posture-meta { display: flex; flex-wrap: wrap; gap: 16px; font-size: 12px; color: var(--text-muted); }
        .posture-meta strong { color: var(--text-main); }

        .grid-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; margin-bottom: 20px; }
        .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px; box-shadow: 0 8px 28px rgba(0,0,0,0.34); backdrop-filter: blur(12px); }
        .card-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--text-muted); margin-bottom: 8px; }
        .card-metric { font-size: 28px; font-weight: 800; color: #fff; margin-bottom: 4px; display: flex; align-items: baseline; gap: 6px; }
        .card-metric span { font-size: 13px; font-weight: 500; color: var(--text-muted); }
        .card-sub { font-size: 12px; color: var(--cyan); font-weight: 600; }
        .card-meta { font-size: 11px; color: var(--text-muted); margin-top: 6px; }

        .intel-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 20px; }
        @media(max-width: 1024px) { .intel-grid { grid-template-columns: 1fr; } }

        .kv-list { display: flex; flex-direction: column; gap: 10px; }
        .kv-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; padding: 10px 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; font-size: 12px; }
        .kv-label { color: var(--text-muted); }
        .kv-value { color: var(--text-main); font-weight: 600; text-align: right; word-break: break-word; }

        .feed-list { display: flex; flex-direction: column; gap: 8px; max-height: 220px; overflow-y: auto; }
        .feed-item { padding: 10px 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; font-size: 12px; }
        .feed-warn { border-color: rgba(245, 158, 11, 0.4); background: rgba(245, 158, 11, 0.08); color: #fde68a; }
        .feed-crit { border-color: rgba(239, 68, 68, 0.45); background: rgba(239, 68, 68, 0.12); color: #fecaca; }
        .feed-ok { border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.08); color: #a7f3d0; }
        .diag-note { margin-top: 12px; padding: 10px 12px; border-radius: 8px; background: rgba(34, 211, 238, 0.06); border: 1px solid var(--border); font-size: 11px; color: var(--text-muted); line-height: 1.5; }
        .diag-note code { color: #67e8f9; }

        .main-layout { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 24px; }
        @media(max-width: 900px) { .main-layout { grid-template-columns: 1fr; } }

        .section-header { font-size: 15px; font-weight: 700; margin-bottom: 14px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }

        .shield-list { display: flex; flex-direction: column; gap: 10px; }
        .shield-item { display: flex; justify-content: space-between; align-items: center; gap: 12px; background: var(--surface-alt); border: 1px solid var(--border); padding: 12px 14px; border-radius: 10px; }
        .shield-info h4 { font-size: 13px; font-weight: 600; margin-bottom: 2px; }
        .shield-info p { font-size: 11px; color: var(--text-muted); }
        .shield-status { font-size: 11px; font-weight: 700; padding: 4px 10px; border-radius: 6px; text-align: right; flex-shrink: 0; max-width: 48%; }
        .active-status { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.35); }
        .standby-status { background: rgba(56, 189, 248, 0.12); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.3); }
        .unprobed-status { background: rgba(148, 163, 184, 0.12); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.28); }
        .degraded-status { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }

        .sandbox-box { display: flex; flex-direction: column; gap: 12px; }
        textarea { width: 100%; height: 110px; background: #060a14; border: 1px solid var(--border); border-radius: 8px; padding: 12px; color: #f1f5f9; font-family: monospace; font-size: 13px; resize: none; }
        textarea:focus { border-color: var(--cyan); box-shadow: 0 0 12px var(--cyan-glow); }
        button { background: linear-gradient(135deg, #22d3ee, #10b981); color: #04131c; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 700; font-size: 13px; cursor: pointer; transition: all 0.2s; align-self: flex-start; }
        button:hover { filter: brightness(1.08); transform: translateY(-1px); }
        .sandbox-result { background: #060a14; border: 1px solid var(--border); border-radius: 8px; padding: 14px; font-family: monospace; font-size: 13px; min-height: 90px; word-break: break-all; }
        .leak-alert { color: var(--danger); font-weight: bold; margin-bottom: 6px; }
        .clean-alert { color: var(--accent); font-weight: bold; }

        .planned-panel { display: none; margin-bottom: 24px; }
        .secrets-panel { display: none; margin-bottom: 24px; }
        .rule-list { display: flex; flex-direction: column; gap: 8px; max-height: 260px; overflow-y: auto; }
        .rule-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 8px 12px; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; font-size: 12px; }
        .sev-pill { font-size: 10px; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border); }
        .sev-critical { background: rgba(239,68,68,0.16); color: #fca5a5; border-color: rgba(239,68,68,0.45); }
        .sev-high { background: rgba(245,158,11,0.16); color: #fde68a; border-color: rgba(245,158,11,0.45); }
        .sev-medium { background: rgba(56,189,248,0.14); color: #7dd3fc; border-color: rgba(56,189,248,0.35); }
        .sev-low { background: rgba(148,163,184,0.14); color: #cbd5e1; }
        .planned-badge { display: inline-block; padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: 700; background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); margin-bottom: 12px; }

        .qual-badges { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; margin-bottom: 12px; }
        .qual-badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; background: rgba(245, 158, 11, 0.12); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
        footer { text-align: center; border-top: 1px solid var(--border); padding-top: 20px; font-size: 12px; color: var(--text-muted); }
        footer a { color: #67e8f9; text-decoration: none; }

        @media (prefers-reduced-motion: reduce) {
            .status-dot { animation: none; }
            button { transition: none; }
            button:hover { transform: none; }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="brand">
                <div class="logo-badge" aria-hidden="true">SG</div>
                <div class="brand-text">
                    <h1>SecretGuard Security Command Center</h1>
                    <p>Local-First Developer &amp; AI-Agent Security Gateway</p>
                </div>
            </div>
            <div class="header-controls">
                <div class="status-pill" id="auth-status-pill" role="status" aria-live="polite">
                    <div class="status-dot" aria-hidden="true"></div>
                    <span id="auth-status-text">AUTHENTICATING...</span>
                </div>
                <button id="refresh-btn" class="btn-secondary" type="button">Refresh</button>
                <label class="toggle-label" for="auto-refresh-toggle">
                    <input id="auto-refresh-toggle" type="checkbox">
                    <span>Auto-refresh (30s)</span>
                </label>
                <button id="logout-btn" class="btn-secondary" type="button">Logout</button>
            </div>
        </header>

        <nav class="cmd-nav" aria-label="Command Center Views" role="tablist">
            <button id="tab-overview" class="nav-tab" type="button" role="tab" aria-selected="true" aria-controls="panel-overview" data-view="overview">Overview</button>
            <button id="tab-secrets" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-secrets" data-view="secrets" data-phase="Phase 24" data-title="Secret Intelligence Center">Secret Intelligence</button>
            <button id="tab-agents" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-agents" data-view="agents" data-phase="Phase 25" data-title="AI Agent Command Center">AI Agents</button>
            <button id="tab-mcp" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-mcp" data-view="mcp" data-phase="Phase 26" data-title="MCP &amp; Tool Monitoring">MCP &amp; Tools</button>
            <button id="tab-firewall" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-planned" data-view="firewall" data-phase="Phase 27" data-title="Firewall &amp; OpenShell Control Center">Firewall &amp; OpenShell<span class="nav-badge-planned">Planned</span></button>
            <button id="tab-audit" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-planned" data-view="audit" data-phase="Phase 28" data-title="Audit &amp; Investigation Center">Audit &amp; Investigation<span class="nav-badge-planned">Planned</span></button>
            <button id="tab-policy" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-planned" data-view="policy" data-phase="Phase 29" data-title="Policy &amp; Configuration Center">Policy &amp; Config<span class="nav-badge-planned">Planned</span></button>
            <button id="tab-diagnostics" class="nav-tab" type="button" role="tab" aria-selected="false" aria-controls="panel-planned" data-view="diagnostics" data-phase="Phase 30" data-title="Performance &amp; Diagnostics Center">Diagnostics<span class="nav-badge-planned">Planned</span></button>
        </nav>

        <main>
            <div id="auth-banner" class="banner banner-auth" role="status" aria-live="polite"></div>
            <div id="audit-alert-banner" class="banner banner-audit" role="alert"></div>

            <section id="panel-overview" role="tabpanel" aria-labelledby="tab-overview">
                <div class="posture-hero" id="posture-hero">
                    <div class="posture-left">
                        <span class="posture-badge" id="posture-badge">AUTHENTICATING</span>
                        <div>
                            <div style="font-size:14px; font-weight:700;">Live Security Posture</div>
                            <div style="font-size:12px; color:var(--text-muted);" id="posture-summary">Awaiting authenticated backend telemetry...</div>
                        </div>
                    </div>
                    <div class="posture-meta">
                        <span>Version: <strong id="posture-version">--</strong></span>
                        <span>Mode: <strong>Read-Only</strong></span>
                        <span>Last Checked: <strong id="posture-checked-at">--</strong></span>
                    </div>
                </div>

                <div class="grid-stats">
                    <div class="card">
                        <div class="card-title">Interception Latency</div>
                        <div class="card-metric" id="metric-latency">-- <span>µs</span></div>
                        <div class="card-sub">Authenticated runtime measurement</div>
                    </div>
                    <div class="card">
                        <div class="card-title">Detection Rules</div>
                        <div class="card-metric" id="metric-patterns">-- <span>Rules</span></div>
                        <div class="card-sub">Loaded pattern definitions</div>
                    </div>
                    <div class="card">
                        <div class="card-title">Vault &amp; Policy</div>
                        <div class="card-metric" id="metric-vault-policy">-- <span>Status</span></div>
                        <div class="card-sub" id="vault-policy-sub" style="color:var(--text-muted);">Awaiting authentication...</div>
                    </div>
                    <div class="card">
                        <div class="card-title">Audit Integrity</div>
                        <div class="card-metric" id="metric-compliance">-- <span>Ledger</span></div>
                        <div class="card-sub" id="audit-sub" style="color:var(--text-muted);">Awaiting authentication...</div>
                        <div class="card-meta" id="audit-meta">Sequence: -- • Anchor: --</div>
                    </div>
                </div>

                <div class="intel-grid">
                    <div class="card">
                        <div class="section-header">
                            <span>Posture Warnings &amp; Diagnostics</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="warnings-count-label">--</span>
                        </div>
                        <div class="feed-list" id="warnings-list">
                            <div class="feed-item">Awaiting authentication...</div>
                        </div>
                        <div class="diag-note">
                            Unprobed local hooks/daemons are never marked active without verification. Run <code>secretguard doctor</code> in your shell to inspect host hooks, clipboard, and runtime posture.
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Vault &amp; Policy Intelligence</span>
                            <span style="font-size:11px; color:var(--text-muted);">Metadata Only</span>
                        </div>
                        <div class="kv-list" id="intel-vault-policy">
                            <div class="kv-row"><span class="kv-label">Vault Keystore</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Encryption Scheme</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Policy Validation</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Decision Categories</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>System Activity</span>
                            <span style="font-size:11px; color:var(--text-muted);">Genuine Events Only</span>
                        </div>
                        <div class="feed-list" id="activity-feed">
                            <div class="feed-item">No authenticated session events recorded yet.</div>
                        </div>
                    </div>
                </div>

                <div class="main-layout">
                    <div class="card">
                        <div class="section-header">
                            <span>Protection Capabilities &amp; Diagnostics</span>
                            <span style="font-size:12px; color:var(--text-muted);">Verified vs. Unprobed</span>
                        </div>
                        <div class="shield-list">
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>Ghost Tokens Context Virtualizer</h4>
                                    <p>In-process scanner &amp; polymorphic sanitization</p>
                                </div>
                                <div class="shield-status unprobed-status" id="shield-ghost">AUTHENTICATING</div>
                            </div>
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>AI Firewall &amp; MCP Policy Engine</h4>
                                    <p>Cooperative protocol-level mediation (not an OS sandbox)</p>
                                </div>
                                <div class="shield-status unprobed-status" id="shield-firewall">AUTHENTICATING</div>
                            </div>
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>Terminal Line Pre-Execution Hook</h4>
                                    <p>Zsh, Bash, PowerShell, Fish &amp; NuShell command guard</p>
                                </div>
                                <div class="shield-status unprobed-status" id="shield-terminal">AUTHENTICATING</div>
                            </div>
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>Clipboard Guardian</h4>
                                    <p>Clipboard secret hygiene (local daemon)</p>
                                </div>
                                <div class="shield-status unprobed-status" id="shield-clipboard">AUTHENTICATING</div>
                            </div>
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>Screen Shield</h4>
                                    <p>Terminal masking &amp; screen capture protection</p>
                                </div>
                                <div class="shield-status unprobed-status" id="shield-screen">AUTHENTICATING</div>
                            </div>
                            <div class="shield-item">
                                <div class="shield-info">
                                    <h4>TLS Swapper Testbed</h4>
                                    <p>Local simulation listener (127.0.0.1:9090)</p>
                                </div>
                                <div class="shield-status standby-status" id="shield-tls">AUTHENTICATING</div>
                            </div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Live Interactive Secret Sandbox</span>
                            <span style="font-size:12px; color:var(--text-muted);">Local In-Memory Evaluation</span>
                        </div>
                        <div class="sandbox-box">
                            <textarea id="sample-input" aria-label="Sample command or text to scan" placeholder="Type or paste any terminal command, prompt, or encoded secret (e.g., export API_KEY=...)"></textarea>
                            <button id="run-scan-btn" type="button">Intercept &amp; Sanitize Test</button>
                            <div class="sandbox-result" id="sandbox-output" aria-live="polite">
                                <span style="color:var(--text-muted);">Authenticate via SecretGuard CLI to run scans.</span>
                            </div>
                        </div>
                    </div>
                </div>
            </section>

            <section id="panel-secrets" class="secrets-panel" role="tabpanel" aria-labelledby="tab-secrets">
                <div class="posture-hero">
                    <div class="posture-left">
                        <span class="posture-badge posture-healthy" id="secrets-mode-badge">READ-ONLY METADATA</span>
                        <div>
                            <div style="font-size:14px; font-weight:700;">Secret Intelligence Center</div>
                            <div style="font-size:12px; color:var(--text-muted);">Header-only vault posture, aggregate lifecycle counts, rule catalog, and in-memory redaction</div>
                        </div>
                    </div>
                    <div class="posture-meta">
                        <span>Secrets Exposed: <strong>Never</strong></span>
                        <span>Last Checked: <strong id="secrets-checked-at">--</strong></span>
                    </div>
                </div>

                <div class="intel-grid">
                    <div class="card">
                        <div class="section-header">
                            <span>Vault Format &amp; Keystore</span>
                            <span style="font-size:11px; color:var(--text-muted);">Header-Only</span>
                        </div>
                        <div class="kv-list" id="secrets-vault-kv">
                            <div class="kv-row"><span class="kv-label">Vault File</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Format Version</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Passphrase KDF</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Master Key File</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Lifecycle State Summary</span>
                            <span style="font-size:11px; color:var(--text-muted);">Aggregates Only</span>
                        </div>
                        <div class="kv-list" id="secrets-lifecycle-kv">
                            <div class="kv-row"><span class="kv-label">Tracked Credentials</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Active</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Quarantined</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Rotation / Revoked / Expired</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Audit Ledger Integrity</span>
                            <span style="font-size:11px; color:var(--text-muted);">Fail-Closed</span>
                        </div>
                        <div class="kv-list" id="secrets-audit-kv">
                            <div class="kv-row"><span class="kv-label">Integrity State</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Verified Records</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Head Sequence</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Diagnostic</span><span class="kv-value">--</span></div>
                        </div>
                    </div>
                </div>

                <div class="main-layout">
                    <div class="card">
                        <div class="section-header">
                            <span>Detection Rule Catalog</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="secrets-rules-meta">--</span>
                        </div>
                        <div class="rule-list" id="secrets-rules-list">
                            <div class="rule-row"><span>Awaiting authentication...</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Exposure &amp; Redaction Analyzer</span>
                            <span style="font-size:12px; color:var(--text-muted);">Zero Persistence</span>
                        </div>
                        <div class="sandbox-box">
                            <textarea id="secrets-sample-input" aria-label="Text to classify and redact" placeholder="Paste text to classify matched rules, redacted output, and Ghost Token replacement..."></textarea>
                            <button id="secrets-run-scan-btn" type="button">Analyze &amp; Redact</button>
                            <div class="sandbox-result" id="secrets-sandbox-output" aria-live="polite">
                                <span style="color:var(--text-muted);">Authenticate via SecretGuard CLI to analyze exposures.</span>
                            </div>
                        </div>
                    </div>
                </div>
            </section>

            <section id="panel-agents" class="secrets-panel" role="tabpanel" aria-labelledby="tab-agents">
                <div class="posture-hero">
                    <div class="posture-left">
                        <span class="posture-badge" id="agents-mode-badge">AUTHENTICATING</span>
                        <div>
                            <div style="font-size:14px; font-weight:700;">AI Agent Command Center</div>
                            <div style="font-size:12px; color:var(--text-muted);" id="agents-connectivity-note">Awaiting authenticated broker and audit telemetry...</div>
                        </div>
                    </div>
                    <div class="posture-meta">
                        <span>Active Sessions: <strong id="agents-active-count">--</strong></span>
                        <span>Last Checked: <strong id="agents-checked-at">--</strong></span>
                    </div>
                </div>

                <div class="intel-grid">
                    <div class="card">
                        <div class="section-header">
                            <span>Security Decision Intelligence</span>
                            <span style="font-size:11px; color:var(--text-muted);">Verified Audit Only</span>
                        </div>
                        <div class="kv-list" id="agents-decisions-kv">
                            <div class="kv-row"><span class="kv-label">Verified Events</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Allowed</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Denied / Blocked</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Approval Required</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Requester &amp; Identity Breakdown</span>
                            <span style="font-size:11px; color:var(--text-muted);">OS-Verified Classes</span>
                        </div>
                        <div class="kv-list" id="agents-requesters-kv">
                            <div class="kv-row"><span class="kv-label">Autonomous Agents</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">MCP Servers</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Approved IDEs</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Human / Build / Unknown</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Trust Tiers &amp; Session Limits</span>
                            <span style="font-size:11px; color:var(--text-muted);">Least Privilege</span>
                        </div>
                        <div class="kv-list" id="agents-tiers-kv">
                            <div class="kv-row"><span class="kv-label">Tier3Privileged</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Tier2StandardAgent</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Tier1Restricted</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Session Limits</span><span class="kv-value">--</span></div>
                        </div>
                    </div>
                </div>

                <div class="main-layout">
                    <div class="card">
                        <div class="section-header">
                            <span>Agent Fleet &amp; Live Sessions</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="agents-fleet-meta">--</span>
                        </div>
                        <div class="feed-list" id="agents-fleet-list">
                            <div class="feed-item">Awaiting authentication...</div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Agent Activity Timeline</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="agents-activity-meta">Latest 25 Verified</span>
                        </div>
                        <div class="feed-list" id="agents-activity-list">
                            <div class="feed-item">Awaiting authentication...</div>
                        </div>
                    </div>
                </div>
            </section>

            <section id="panel-mcp" class="secrets-panel" role="tabpanel" aria-labelledby="tab-mcp">
                <div class="posture-hero">
                    <div>
                        <div style="display:flex; align-items:center; gap:10px; margin-bottom:6px;">
                            <h2 style="font-size:18px; font-weight:700;">MCP &amp; Tool Monitoring</h2>
                            <span class="posture-badge" id="mcp-mode-badge">LOCKED</span>
                        </div>
                        <p id="mcp-connectivity-note" style="font-size:12px; color:var(--text-muted);">Awaiting authenticated MCP policy and audit telemetry...</p>
                    </div>
                    <div class="posture-meta">
                        <span>Registered Tools: <strong id="mcp-tools-count">--</strong></span>
                        <span>Last Checked: <strong id="mcp-checked-at">--</strong></span>
                    </div>
                </div>

                <div class="intel-grid">
                    <div class="card">
                        <div class="section-header">
                            <span>Tool Authorization Decisions</span>
                            <span style="font-size:11px; color:var(--text-muted);">Verified Audit</span>
                        </div>
                        <div class="kv-list" id="mcp-decisions-kv">
                            <div class="kv-row"><span class="kv-label">Verified Tool Events</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Allowed</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Denied / Blocked</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Approval Required</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Tool Category Breakdown</span>
                            <span style="font-size:11px; color:var(--text-muted);">ToolAction Scope</span>
                        </div>
                        <div class="kv-list" id="mcp-categories-kv">
                            <div class="kv-row"><span class="kv-label">File Read</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">File Write</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Shell Exec</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Network Egress / Other</span><span class="kv-value">--</span></div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Capability Profile &amp; Deny Posture</span>
                            <span style="font-size:11px; color:var(--text-muted);">Configured Policy</span>
                        </div>
                        <div class="kv-list" id="mcp-policy-kv">
                            <div class="kv-row"><span class="kv-label">Policy State</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Default Permissions</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Overrides / Explicit Denies</span><span class="kv-value">--</span></div>
                            <div class="kv-row"><span class="kv-label">Engine Audit Failures</span><span class="kv-value">--</span></div>
                        </div>
                    </div>
                </div>

                <div class="main-layout">
                    <div class="card">
                        <div class="section-header">
                            <span>Registered MCP Tools (Static Catalog)</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="mcp-tools-meta">--</span>
                        </div>
                        <div class="feed-list" id="mcp-tools-list">
                            <div class="feed-item">Awaiting authentication...</div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="section-header">
                            <span>Tool Authorization Timeline</span>
                            <span style="font-size:11px; color:var(--text-muted);" id="mcp-activity-meta">Latest 25 Verified</span>
                        </div>
                        <div class="feed-list" id="mcp-activity-list">
                            <div class="feed-item">Awaiting authentication...</div>
                        </div>
                    </div>
                </div>
            </section>

            <section id="panel-planned" class="card planned-panel" role="tabpanel" aria-labelledby="tab-firewall">
                <div class="planned-badge" id="planned-phase-badge">Planned / Not Yet Connected</div>
                <h2 id="planned-panel-title" style="font-size:18px; margin-bottom:8px;">Planned View</h2>
                <p id="planned-panel-desc" style="font-size:13px; color:var(--text-muted);">This Stage 4 view is planned and not yet connected to a backend endpoint. No fabricated telemetry is displayed.</p>
            </section>
        </main>

        <footer>
            <div class="qual-badges" aria-label="Security Qualifications">
                <span class="qual-badge" id="qual-audit-deferred">External Security Audit: Deferred</span>
                <span class="qual-badge" id="qual-openshell-exp">OpenShell Compatibility: Experimental</span>
            </div>
            <p>SecretGuard (v"#,
    env!("CARGO_PKG_VERSION"),
    r#") • Dual-Licensed under MIT and Apache-2.0 • 100% Free and Open Source • <a href="https://github.com/hemanathk636/secretguard" target="_blank" rel="noopener noreferrer">GitHub Repository</a> • <a href="https://crates.io/crates/secretguard" target="_blank" rel="noopener noreferrer">Crates.io</a></p>
        </footer>
    </div>

    <script src="/app.js"></script>
</body>
</html>
"#
);

const DASHBOARD_APP_JS: &str = r#"let csrfToken = null;
let authEpoch = 0;
let autoRefreshTimer = null;
const inFlightControllers = new Map();
const sessionActivity = [];
const REQUEST_TIMEOUT_MS = 5000;
const AUTO_REFRESH_INTERVAL_MS = 30000;
const MAX_ACTIVITY_ITEMS = 12;

function stopAutoRefresh() {
    if (autoRefreshTimer !== null) {
        clearInterval(autoRefreshTimer);
        autoRefreshTimer = null;
    }
}

function syncAutoRefresh() {
    stopAutoRefresh();
    const toggle = document.getElementById('auto-refresh-toggle');
    if (!csrfToken || !toggle || !toggle.checked) {
        return;
    }
    if (document.visibilityState !== 'visible') {
        return;
    }
    autoRefreshTimer = setInterval(() => {
        if (csrfToken && document.visibilityState === 'visible') {
            loadStatus();
            const secPanel = document.getElementById('panel-secrets');
            if (secPanel && secPanel.style.display === 'block') {
                loadSecretsIntelligence();
            }
            const agentsPanel = document.getElementById('panel-agents');
            if (agentsPanel && agentsPanel.style.display === 'block') {
                loadAgentsOverview();
            }
            const mcpPanel = document.getElementById('panel-mcp');
            if (mcpPanel && mcpPanel.style.display === 'block') {
                loadMcpOverview();
            }
        }
    }, AUTO_REFRESH_INTERVAL_MS);
}

function setAuthState(authenticated, message) {
    const statusText = document.getElementById('auth-status-text');
    const banner = document.getElementById('auth-banner');
    if (statusText) {
        statusText.textContent = authenticated ? 'AIR-GAP SHIELD ACTIVE' : 'SESSION LOCKED';
    }
    if (banner) {
        if (message) {
            banner.textContent = message;
            banner.style.display = 'block';
        } else {
            banner.textContent = '';
            banner.style.display = 'none';
        }
    }
    syncAutoRefresh();
}

function formatEpoch(epochSecs) {
    if (!epochSecs || typeof epochSecs !== 'number') return '--';
    try {
        return new Date(epochSecs * 1000).toLocaleTimeString();
    } catch (_e) {
        return String(epochSecs);
    }
}

function makeKvRow(label, value) {
    const row = document.createElement('div');
    row.className = 'kv-row';
    const k = document.createElement('span');
    k.className = 'kv-label';
    k.textContent = label;
    const v = document.createElement('span');
    v.className = 'kv-value';
    v.textContent = value;
    row.appendChild(k);
    row.appendChild(v);
    return row;
}

function renderActivityFeed() {
    const feed = document.getElementById('activity-feed');
    if (!feed) return;
    if (sessionActivity.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'feed-item';
        empty.textContent = 'No authenticated session events recorded yet.';
        feed.replaceChildren(empty);
        return;
    }
    const nodes = sessionActivity.map((entry) => {
        const item = document.createElement('div');
        item.className = 'feed-item ' + entry.cls;
        item.textContent = '[' + entry.time + '] ' + entry.text;
        return item;
    });
    feed.replaceChildren(...nodes);
}

function appendActivity(cls, text) {
    const time = new Date().toLocaleTimeString();
    sessionActivity.unshift({ cls, text, time });
    if (sessionActivity.length > MAX_ACTIVITY_ITEMS) {
        sessionActivity.length = MAX_ACTIVITY_ITEMS;
    }
    renderActivityFeed();
}

function clearDashboardData() {
    csrfToken = null;
    authEpoch += 1;
    sessionActivity.length = 0;
    stopAutoRefresh();
    for (const ctrl of inFlightControllers.values()) {
        try { ctrl.abort(); } catch (_e) {}
    }
    inFlightControllers.clear();

    const postureBadge = document.getElementById('posture-badge');
    if (postureBadge) {
        postureBadge.className = 'posture-badge';
        postureBadge.textContent = 'LOCKED';
    }
    const postureSummary = document.getElementById('posture-summary');
    if (postureSummary) {
        postureSummary.textContent = 'Awaiting authenticated backend telemetry...';
    }
    const postureVersion = document.getElementById('posture-version');
    if (postureVersion) postureVersion.textContent = '--';
    const postureChecked = document.getElementById('posture-checked-at');
    if (postureChecked) postureChecked.textContent = '--';

    const latencyEl = document.getElementById('metric-latency');
    if (latencyEl) {
        const unit = document.createElement('span');
        unit.textContent = 'µs';
        latencyEl.replaceChildren(document.createTextNode('-- '), unit);
    }
    const patternsEl = document.getElementById('metric-patterns');
    if (patternsEl) {
        const unit = document.createElement('span');
        unit.textContent = 'Rules';
        patternsEl.replaceChildren(document.createTextNode('-- '), unit);
    }
    const vaultPolicyEl = document.getElementById('metric-vault-policy');
    if (vaultPolicyEl) {
        const unit = document.createElement('span');
        unit.textContent = 'Status';
        vaultPolicyEl.style.color = '#fff';
        vaultPolicyEl.replaceChildren(document.createTextNode('-- '), unit);
    }
    const vaultPolicySub = document.getElementById('vault-policy-sub');
    if (vaultPolicySub) {
        vaultPolicySub.style.color = 'var(--text-muted)';
        vaultPolicySub.textContent = 'Awaiting authentication...';
    }
    const complianceEl = document.getElementById('metric-compliance');
    if (complianceEl) {
        const unit = document.createElement('span');
        unit.textContent = 'Ledger';
        complianceEl.style.color = '#fff';
        complianceEl.replaceChildren(document.createTextNode('-- '), unit);
    }
    const auditSub = document.getElementById('audit-sub');
    if (auditSub) {
        auditSub.style.color = 'var(--text-muted)';
        auditSub.textContent = 'Awaiting authentication...';
    }
    const auditMeta = document.getElementById('audit-meta');
    if (auditMeta) {
        auditMeta.textContent = 'Sequence: -- • Anchor: --';
    }
    const auditBanner = document.getElementById('audit-alert-banner');
    if (auditBanner) {
        auditBanner.textContent = '';
        auditBanner.style.display = 'none';
    }
    const warnCount = document.getElementById('warnings-count-label');
    if (warnCount) warnCount.textContent = '--';
    const warnList = document.getElementById('warnings-list');
    if (warnList) {
        const item = document.createElement('div');
        item.className = 'feed-item';
        item.textContent = 'Awaiting authentication...';
        warnList.replaceChildren(item);
    }
    const intelBox = document.getElementById('intel-vault-policy');
    if (intelBox) {
        intelBox.replaceChildren(
            makeKvRow('Vault Keystore', '--'),
            makeKvRow('Encryption Scheme', '--'),
            makeKvRow('Policy Validation', '--'),
            makeKvRow('Decision Categories', '--')
        );
    }
    renderActivityFeed();
    for (const id of ['shield-terminal', 'shield-ghost', 'shield-firewall', 'shield-clipboard', 'shield-screen', 'shield-tls']) {
        const el = document.getElementById(id);
        if (el) {
            el.className = 'shield-status unprobed-status';
            el.textContent = 'LOCKED';
        }
    }
    const sampleInput = document.getElementById('sample-input');
    if (sampleInput) {
        sampleInput.value = '';
    }
    const outputBox = document.getElementById('sandbox-output');
    if (outputBox) {
        setMutedMessage(outputBox, 'Authenticate via SecretGuard CLI to run scans.', 'var(--text-muted)');
    }
    const secChecked = document.getElementById('secrets-checked-at');
    if (secChecked) secChecked.textContent = '--';
    const secVault = document.getElementById('secrets-vault-kv');
    if (secVault) {
        secVault.replaceChildren(
            makeKvRow('Vault File', '--'),
            makeKvRow('Format Version', '--'),
            makeKvRow('Passphrase KDF', '--'),
            makeKvRow('Master Key File', '--')
        );
    }
    const secLife = document.getElementById('secrets-lifecycle-kv');
    if (secLife) {
        secLife.replaceChildren(
            makeKvRow('Tracked Credentials', '--'),
            makeKvRow('Active', '--'),
            makeKvRow('Quarantined', '--'),
            makeKvRow('Rotation / Revoked / Expired', '--')
        );
    }
    const secAudit = document.getElementById('secrets-audit-kv');
    if (secAudit) {
        secAudit.replaceChildren(
            makeKvRow('Integrity State', '--'),
            makeKvRow('Verified Records', '--'),
            makeKvRow('Head Sequence', '--'),
            makeKvRow('Diagnostic', '--')
        );
    }
    const secRulesMeta = document.getElementById('secrets-rules-meta');
    if (secRulesMeta) secRulesMeta.textContent = '--';
    const secRulesList = document.getElementById('secrets-rules-list');
    if (secRulesList) {
        const row = document.createElement('div');
        row.className = 'rule-row';
        const span = document.createElement('span');
        span.textContent = 'Awaiting authentication...';
        row.appendChild(span);
        secRulesList.replaceChildren(row);
    }
    const secSampleInput = document.getElementById('secrets-sample-input');
    if (secSampleInput) secSampleInput.value = '';
    const secOutputBox = document.getElementById('secrets-sandbox-output');
    if (secOutputBox) {
        setMutedMessage(secOutputBox, 'Authenticate via SecretGuard CLI to analyze exposures.', 'var(--text-muted)');
    }
    const agentsBadge = document.getElementById('agents-mode-badge');
    if (agentsBadge) {
        agentsBadge.className = 'posture-badge';
        agentsBadge.textContent = 'LOCKED';
    }
    const agentsNote = document.getElementById('agents-connectivity-note');
    if (agentsNote) agentsNote.textContent = 'Awaiting authenticated broker and audit telemetry...';
    const agentsActive = document.getElementById('agents-active-count');
    if (agentsActive) agentsActive.textContent = '--';
    const agentsChecked = document.getElementById('agents-checked-at');
    if (agentsChecked) agentsChecked.textContent = '--';
    const agentsDec = document.getElementById('agents-decisions-kv');
    if (agentsDec) {
        agentsDec.replaceChildren(
            makeKvRow('Verified Events', '--'),
            makeKvRow('Allowed', '--'),
            makeKvRow('Denied / Blocked', '--'),
            makeKvRow('Approval Required', '--')
        );
    }
    const agentsReq = document.getElementById('agents-requesters-kv');
    if (agentsReq) {
        agentsReq.replaceChildren(
            makeKvRow('Autonomous Agents', '--'),
            makeKvRow('MCP Servers', '--'),
            makeKvRow('Approved IDEs', '--'),
            makeKvRow('Human / Build / Unknown', '--')
        );
    }
    const agentsTiers = document.getElementById('agents-tiers-kv');
    if (agentsTiers) {
        agentsTiers.replaceChildren(
            makeKvRow('Tier3Privileged', '--'),
            makeKvRow('Tier2StandardAgent', '--'),
            makeKvRow('Tier1Restricted', '--'),
            makeKvRow('Session Limits', '--')
        );
    }
    const agentsFleetMeta = document.getElementById('agents-fleet-meta');
    if (agentsFleetMeta) agentsFleetMeta.textContent = '--';
    const agentsFleetList = document.getElementById('agents-fleet-list');
    if (agentsFleetList) {
        const item = document.createElement('div');
        item.className = 'feed-item';
        item.textContent = 'Awaiting authentication...';
        agentsFleetList.replaceChildren(item);
    }
    const agentsActMeta = document.getElementById('agents-activity-meta');
    if (agentsActMeta) agentsActMeta.textContent = 'Latest 25 Verified';
    const agentsActList = document.getElementById('agents-activity-list');
    if (agentsActList) {
        const item = document.createElement('div');
        item.className = 'feed-item';
        item.textContent = 'Awaiting authentication...';
        agentsActList.replaceChildren(item);
    }
    const mcpBadge = document.getElementById('mcp-mode-badge');
    if (mcpBadge) {
        mcpBadge.className = 'posture-badge';
        mcpBadge.textContent = 'LOCKED';
    }
    const mcpNote = document.getElementById('mcp-connectivity-note');
    if (mcpNote) mcpNote.textContent = 'Awaiting authenticated MCP policy and audit telemetry...';
    const mcpCount = document.getElementById('mcp-tools-count');
    if (mcpCount) mcpCount.textContent = '--';
    const mcpChecked = document.getElementById('mcp-checked-at');
    if (mcpChecked) mcpChecked.textContent = '--';
    const mcpDec = document.getElementById('mcp-decisions-kv');
    if (mcpDec) {
        mcpDec.replaceChildren(
            makeKvRow('Verified Tool Events', '--'),
            makeKvRow('Allowed', '--'),
            makeKvRow('Denied / Blocked', '--'),
            makeKvRow('Approval Required', '--')
        );
    }
    const mcpCat = document.getElementById('mcp-categories-kv');
    if (mcpCat) {
        mcpCat.replaceChildren(
            makeKvRow('File Read', '--'),
            makeKvRow('File Write', '--'),
            makeKvRow('Shell Exec', '--'),
            makeKvRow('Network Egress / Other', '--')
        );
    }
    const mcpPol = document.getElementById('mcp-policy-kv');
    if (mcpPol) {
        mcpPol.replaceChildren(
            makeKvRow('Policy State', '--'),
            makeKvRow('Default Permissions', '--'),
            makeKvRow('Overrides / Explicit Denies', '--'),
            makeKvRow('Engine Audit Failures', '--')
        );
    }
    const mcpToolsMeta = document.getElementById('mcp-tools-meta');
    if (mcpToolsMeta) mcpToolsMeta.textContent = '--';
    const mcpToolsList = document.getElementById('mcp-tools-list');
    if (mcpToolsList) {
        const item = document.createElement('div');
        item.className = 'feed-item';
        item.textContent = 'Awaiting authentication...';
        mcpToolsList.replaceChildren(item);
    }
    const mcpActMeta = document.getElementById('mcp-activity-meta');
    if (mcpActMeta) mcpActMeta.textContent = 'Latest 25 Verified';
    const mcpActList = document.getElementById('mcp-activity-list');
    if (mcpActList) {
        const item = document.createElement('div');
        item.className = 'feed-item';
        item.textContent = 'Awaiting authentication...';
        mcpActList.replaceChildren(item);
    }
}

async function apiRequest(endpoint, options) {
    if (inFlightControllers.has(endpoint)) {
        return { skipped: true };
    }
    const opts = options || {};
    if (opts.requireCsrf && !csrfToken) {
        return { ok: false, status: 401 };
    }

    const controller = new AbortController();
    inFlightControllers.set(endpoint, controller);
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    try {
        const headers = Object.assign({}, opts.headers || {});
        if (opts.requireCsrf && csrfToken) {
            headers['X-CSRF-Token'] = csrfToken;
        }
        const res = await fetch(endpoint, {
            method: opts.method || 'GET',
            headers,
            body: opts.body,
            credentials: 'same-origin',
            signal: controller.signal
        });
        if (res.status === 401) {
            clearDashboardData();
            setAuthState(false, 'Session expired or unauthenticated. Relaunch via secretguard dashboard.');
            return { ok: false, status: 401 };
        }
        if (res.status === 403) {
            clearDashboardData();
            setAuthState(false, 'CSRF validation failed. Relaunch via secretguard dashboard.');
            return { ok: false, status: 403 };
        }
        const data = res.ok ? await res.json() : null;
        return { ok: res.ok, status: res.status, data };
    } catch (_e) {
        return { ok: false, status: 0 };
    } finally {
        clearTimeout(timer);
        if (inFlightControllers.get(endpoint) === controller) {
            inFlightControllers.delete(endpoint);
        }
    }
}

function renderPosture(data) {
    const badge = document.getElementById('posture-badge');
    const summary = document.getElementById('posture-summary');
    const version = document.getElementById('posture-version');
    const checkedAt = document.getElementById('posture-checked-at');
    const status = String(data.status || 'unavailable');

    if (badge) {
        if (status === 'healthy') {
            badge.className = 'posture-badge posture-healthy';
            badge.textContent = 'HEALTHY';
        } else if (status === 'integrity_failure') {
            badge.className = 'posture-badge posture-critical';
            badge.textContent = 'INTEGRITY FAILURE';
        } else if (status === 'degraded') {
            badge.className = 'posture-badge posture-degraded';
            badge.textContent = 'DEGRADED';
        } else {
            badge.className = 'posture-badge';
            badge.textContent = status.toUpperCase();
        }
    }
    if (summary) {
        const warnLen = Array.isArray(data.warnings) ? data.warnings.length : 0;
        if (status === 'healthy' && warnLen === 0) {
            summary.textContent = 'All probed local controls nominal.';
        } else if (status === 'integrity_failure') {
            summary.textContent = 'Critical audit integrity failure detected — inspect alerts immediately.';
        } else {
            summary.textContent = String(warnLen) + ' posture warning(s) reported by local control plane.';
        }
    }
    if (version && data.version) {
        version.textContent = 'v' + String(data.version);
    }
    if (checkedAt) {
        checkedAt.textContent = formatEpoch(data.checked_at_epoch_secs);
    }
}

function renderVaultAndPolicy(vault, policy) {
    const metric = document.getElementById('metric-vault-policy');
    const sub = document.getElementById('vault-policy-sub');
    const intelBox = document.getElementById('intel-vault-policy');

    const vaultAvail = Boolean(vault && vault.available);
    const policyAvail = Boolean(policy && policy.available);
    const ruleCount = policy && typeof policy.rule_count === 'number' ? policy.rule_count : 0;

    if (metric) {
        const unit = document.createElement('span');
        unit.textContent = String(ruleCount) + ' Policy Rules';
        if (vaultAvail && policyAvail) {
            metric.style.color = 'var(--accent)';
            metric.replaceChildren(document.createTextNode('READY '), unit);
        } else {
            metric.style.color = 'var(--warning)';
            metric.replaceChildren(document.createTextNode('PARTIAL '), unit);
        }
    }
    if (sub) {
        sub.style.color = vaultAvail ? 'var(--accent)' : 'var(--warning)';
        sub.textContent = vaultAvail ? 'Vault keystore present (read-only)' : 'Vault keystore not configured';
    }
    if (intelBox) {
        const cats = policy && Array.isArray(policy.decision_categories) ? policy.decision_categories.join(', ') : '--';
        intelBox.replaceChildren(
            makeKvRow('Vault Keystore', vaultAvail ? 'Configured (metadata only)' : 'Not configured'),
            makeKvRow('Encryption Scheme', vault && vault.encryption_scheme ? String(vault.encryption_scheme) : '--'),
            makeKvRow('Policy Validation', policy && policy.validation_status ? String(policy.validation_status).toUpperCase() + ' (' + String(ruleCount) + ' rules)' : '--'),
            makeKvRow('Decision Categories', cats)
        );
    }
}

function renderWarnings(warnings) {
    const list = document.getElementById('warnings-list');
    const label = document.getElementById('warnings-count-label');
    const items = Array.isArray(warnings) ? warnings : [];
    if (label) {
        label.textContent = String(items.length) + ' active';
    }
    if (!list) return;
    if (items.length === 0) {
        const ok = document.createElement('div');
        ok.className = 'feed-item feed-ok';
        ok.textContent = 'Zero active warnings — all probed local controls nominal.';
        list.replaceChildren(ok);
        return;
    }
    const nodes = items.map((w) => {
        const text = String(w);
        const div = document.createElement('div');
        const isCrit = text.toLowerCase().includes('integrity verification failed');
        div.className = isCrit ? 'feed-item feed-crit' : 'feed-item feed-warn';
        div.textContent = text;
        return div;
    });
    list.replaceChildren(...nodes);
}

function renderAuditState(audit) {
    const el = document.getElementById('metric-compliance');
    const sub = document.getElementById('audit-sub');
    const meta = document.getElementById('audit-meta');
    const alertBanner = document.getElementById('audit-alert-banner');
    if (!el || !sub || !audit) return;

    const unit = document.createElement('span');
    const state = String(audit.state || 'unavailable');

    if (meta) {
        const seq = audit.head_sequence !== null && audit.head_sequence !== undefined ? String(audit.head_sequence) : '--';
        const anchor = audit.external_integrity_anchor ? 'Configured' : 'None';
        meta.textContent = 'Sequence: ' + seq + ' • Anchor: ' + anchor + ' • Checked: ' + formatEpoch(audit.verified_at_epoch_secs);
    }

    if (state === 'verified') {
        el.style.color = 'var(--accent)';
        unit.textContent = String(audit.record_count || 0) + ' Records';
        el.replaceChildren(document.createTextNode('VERIFIED '), unit);
        sub.style.color = 'var(--accent)';
        sub.textContent = 'HMAC hash-chain verified';
        if (alertBanner) {
            alertBanner.textContent = '';
            alertBanner.style.display = 'none';
        }
    } else if (state === 'unverified') {
        el.style.color = 'var(--warning)';
        unit.textContent = '0 Records';
        el.replaceChildren(document.createTextNode('UNVERIFIED '), unit);
        sub.style.color = 'var(--warning)';
        sub.textContent = audit.sanitized_error || 'Audit ledger has zero records';
        if (alertBanner) {
            alertBanner.textContent = '';
            alertBanner.style.display = 'none';
        }
    } else if (state === 'integrity_failure') {
        el.style.color = 'var(--danger)';
        unit.textContent = 'BREACH';
        el.replaceChildren(document.createTextNode('INTEGRITY FAILURE '), unit);
        sub.style.color = 'var(--danger)';
        sub.textContent = audit.sanitized_error || 'Audit integrity verification failed';
        if (alertBanner) {
            alertBanner.textContent = 'CRITICAL: ' + (audit.sanitized_error || 'Audit integrity verification failed');
            alertBanner.style.display = 'block';
        }
    } else {
        el.style.color = 'var(--text-muted)';
        unit.textContent = 'Offline';
        el.replaceChildren(document.createTextNode('UNAVAILABLE '), unit);
        sub.style.color = 'var(--text-muted)';
        sub.textContent = audit.sanitized_error || 'Audit ledger unavailable';
        if (alertBanner) {
            alertBanner.textContent = '';
            alertBanner.style.display = 'none';
        }
    }
}

function classifyShieldStatus(val) {
    const lower = String(val || '').toLowerCase();
    if (lower.startsWith('ready')) return 'shield-status active-status';
    if (lower.startsWith('standby')) return 'shield-status standby-status';
    if (lower.startsWith('degraded') || lower.startsWith('unavailable')) return 'shield-status degraded-status';
    return 'shield-status unprobed-status';
}

function renderShields(shields) {
    if (!shields) return;
    const map = [
        ['shield-terminal', shields.terminal_hook],
        ['shield-ghost', shields.ghost_tokens],
        ['shield-firewall', shields.ai_firewall],
        ['shield-clipboard', shields.clipboard_guardian],
        ['shield-screen', shields.screen_shield],
        ['shield-tls', shields.tls_swapper]
    ];
    for (const [id, val] of map) {
        const el = document.getElementById(id);
        if (el && val) {
            el.className = classifyShieldStatus(val);
            el.textContent = String(val).toUpperCase();
        }
    }
}

async function loadStatus() {
    if (!csrfToken) return;
    const requestEpoch = authEpoch;
    const res = await apiRequest('/api/status');
    if (!csrfToken || requestEpoch !== authEpoch) return;
    if (res.skipped || !res.ok || !res.data) return;
    const data = res.data;
    renderPosture(data);
    if (typeof data.latency_us === 'number') {
        const el = document.getElementById('metric-latency');
        if (el) {
            const unit = document.createElement('span');
            unit.textContent = 'µs';
            el.replaceChildren(document.createTextNode(data.latency_us.toFixed(1) + ' '), unit);
        }
    }
    if (data.patterns_loaded !== undefined) {
        const el = document.getElementById('metric-patterns');
        if (el) {
            const unit = document.createElement('span');
            unit.textContent = 'Rules';
            el.replaceChildren(document.createTextNode(String(data.patterns_loaded) + ' '), unit);
        }
    }
    renderVaultAndPolicy(data.vault, data.policy);
    renderWarnings(data.warnings);
    if (data.audit) {
        renderAuditState(data.audit);
    }
    if (data.shields) {
        renderShields(data.shields);
    }
    const auditState = data.audit && data.audit.state ? String(data.audit.state) : 'unavailable';
    appendActivity(
        data.status === 'healthy' ? 'feed-ok' : 'feed-warn',
        'Status check: ' + String(data.status || 'unknown').toUpperCase() + ' (audit: ' + auditState + ', patterns: ' + String(data.patterns_loaded || 0) + ')'
    );
}

function setMutedMessage(outputBox, text, color) {
    const span = document.createElement('span');
    span.style.color = color;
    span.textContent = text;
    outputBox.replaceChildren(span);
}

function renderSecretsIntelligence(data) {
    const checked = document.getElementById('secrets-checked-at');
    if (checked) checked.textContent = formatEpoch(data.checked_at_epoch_secs);

    const vaultKv = document.getElementById('secrets-vault-kv');
    if (vaultKv && data.vault_posture) {
        const v = data.vault_posture;
        const kdf = v.passphrase_protected === true ? 'Argon2id (passphrase)' : (v.passphrase_protected === false ? 'Key-bound (no passphrase)' : '--');
        vaultKv.replaceChildren(
            makeKvRow('Vault File', v.available ? 'Present (header-only)' : 'Not configured'),
            makeKvRow('Format Version', String(v.format_version || 'none')),
            makeKvRow('Passphrase KDF', kdf),
            makeKvRow('Master Key File', v.master_key_present ? 'Present (unread)' : 'Not detected')
        );
    }

    const lifeKv = document.getElementById('secrets-lifecycle-kv');
    if (lifeKv && data.lifecycle) {
        const l = data.lifecycle;
        const other = String(l.pending_rotation_count || 0) + ' / ' + String(l.revoked_count || 0) + ' / ' + String(l.expired_count || 0);
        const trackedLabel = l.status === 'error'
            ? ('Error: ' + String(l.sanitized_error || 'Validation failed'))
            : (l.available ? String(l.total_tracked || 0) : 'Not initialized');
        lifeKv.replaceChildren(
            makeKvRow('Tracked Credentials', trackedLabel),
            makeKvRow('Active', String(l.active_count || 0)),
            makeKvRow('Quarantined', String(l.quarantined_count || 0)),
            makeKvRow('Rotation / Revoked / Expired', other)
        );
    }

    const auditKv = document.getElementById('secrets-audit-kv');
    if (auditKv && data.audit) {
        renderAuditState(data.audit);
        const a = data.audit;
        const stateText = String(a.state || 'unavailable').toUpperCase();
        const recText = a.record_count !== null && a.record_count !== undefined ? String(a.record_count) : '--';
        const seqText = a.head_sequence !== null && a.head_sequence !== undefined ? String(a.head_sequence) : '--';
        const diagText = a.sanitized_error ? String(a.sanitized_error) : (a.state === 'verified' ? 'HMAC hash-chain verified' : 'No diagnostic');
        auditKv.replaceChildren(
            makeKvRow('Integrity State', stateText),
            makeKvRow('Verified Records', recText),
            makeKvRow('Head Sequence', seqText),
            makeKvRow('Diagnostic', diagText)
        );
    }

    const rulesMeta = document.getElementById('secrets-rules-meta');
    const rulesList = document.getElementById('secrets-rules-list');
    if (data.rules) {
        if (rulesMeta) {
            rulesMeta.textContent = String(data.rules.patterns_loaded || 0) + ' rules (' + String(data.rules.builtin_count || 0) + ' builtin, ' + String(data.rules.custom_count || 0) + ' custom)';
        }
        if (rulesList && Array.isArray(data.rules.rule_catalog)) {
            const rows = data.rules.rule_catalog.map((r) => {
                const row = document.createElement('div');
                row.className = 'rule-row';
                const left = document.createElement('span');
                left.textContent = String(r.rule_id || '') + ' — ' + String(r.name || '');
                const sev = document.createElement('span');
                const sevLower = String(r.severity || 'low').toLowerCase();
                sev.className = 'sev-pill sev-' + (['critical', 'high', 'medium', 'low'].includes(sevLower) ? sevLower : 'low');
                sev.textContent = sevLower.toUpperCase();
                row.appendChild(left);
                row.appendChild(sev);
                return row;
            });
            rulesList.replaceChildren(...rows);
        }
    }
}

async function loadSecretsIntelligence() {
    if (!csrfToken) return;
    const requestEpoch = authEpoch;
    const res = await apiRequest('/api/secrets/intelligence');
    if (!csrfToken || requestEpoch !== authEpoch) return;
    if (res.skipped || !res.ok || !res.data) return;
    renderSecretsIntelligence(res.data);
}

function renderAgentsOverview(data) {
    if (!data) return;
    const badge = document.getElementById('agents-mode-badge');
    const note = document.getElementById('agents-connectivity-note');
    const active = document.getElementById('agents-active-count');
    const checked = document.getElementById('agents-checked-at');

    if (badge) {
        if (data.live_sessions_attached) {
            badge.className = 'posture-badge posture-healthy';
            badge.textContent = 'ATTACHED BROKER';
        } else {
            badge.className = 'posture-badge posture-degraded';
            badge.textContent = 'STANDALONE CLI';
        }
    }
    if (note && data.connectivity_note) {
        note.textContent = String(data.connectivity_note);
    }
    if (active) {
        active.textContent = data.live_sessions_attached ? String(data.active_session_count || 0) : 'Not Attached';
    }
    if (checked) {
        checked.textContent = formatEpoch(data.checked_at_epoch_secs);
    }

    if (data.audit) {
        renderAuditState(data.audit);
    }

    const auditVerified = data.audit && data.audit.state === 'verified';
    const decKv = document.getElementById('agents-decisions-kv');
    if (decKv && data.decision_counts) {
        const d = data.decision_counts;
        if (auditVerified) {
            decKv.replaceChildren(
                makeKvRow('Verified Events', String(d.total_verified_events || 0)),
                makeKvRow('Allowed', String(d.allowed || 0)),
                makeKvRow('Denied / Blocked', String(d.denied || 0)),
                makeKvRow('Approval Required / Other', String(d.approval_required || 0) + ' / ' + String(d.other || 0))
            );
        } else {
            const stateLabel = data.audit && data.audit.state ? String(data.audit.state).toUpperCase() : 'UNAVAILABLE';
            decKv.replaceChildren(
                makeKvRow('Audit State', stateLabel),
                makeKvRow('Allowed', 'Suppressed (unverified)'),
                makeKvRow('Denied / Blocked', 'Suppressed (unverified)'),
                makeKvRow('Diagnostic', data.audit && data.audit.sanitized_error ? String(data.audit.sanitized_error) : 'No verified ledger')
            );
        }
    }

    const reqKv = document.getElementById('agents-requesters-kv');
    if (reqKv && data.requester_breakdown) {
        if (auditVerified) {
            const r = data.requester_breakdown;
            const other = String(r.human_interactive || 0) + ' / ' + String(r.build_or_script || 0) + ' / ' + String(r.unknown_process || 0);
            reqKv.replaceChildren(
                makeKvRow('Autonomous Agents', String(r.autonomous_agent || 0)),
                makeKvRow('MCP Servers', String(r.mcp_server || 0)),
                makeKvRow('Approved IDEs', String(r.approved_ide || 0)),
                makeKvRow('Human / Build / Unknown', other)
            );
        } else {
            reqKv.replaceChildren(
                makeKvRow('Autonomous Agents', 'Suppressed (unverified)'),
                makeKvRow('MCP Servers', 'Suppressed (unverified)'),
                makeKvRow('Approved IDEs', 'Suppressed (unverified)'),
                makeKvRow('Human / Build / Unknown', 'Suppressed (unverified)')
            );
        }
    }

    const tiersKv = document.getElementById('agents-tiers-kv');
    if (tiersKv && data.session_limits) {
        const lim = data.session_limits;
        const limitsText = String(lim.max_active_sessions || 0) + ' max • ' + String(lim.idle_ttl_secs || 0) + 's idle';
        tiersKv.replaceChildren(
            makeKvRow('Tier3Privileged', '80-100 (Human console)'),
            makeKvRow('Tier2StandardAgent', '50-79 (Approved IDE / Agent)'),
            makeKvRow('Tier1Restricted', '20-49 (MCP / Build worker)'),
            makeKvRow('Session Limits', limitsText)
        );
    }

    const fleetMeta = document.getElementById('agents-fleet-meta');
    const fleetList = document.getElementById('agents-fleet-list');
    if (fleetMeta) {
        fleetMeta.textContent = data.live_sessions_attached ? (String(data.active_session_count || 0) + ' active') : 'Standalone mode';
    }
    if (fleetList) {
        const sessions = Array.isArray(data.sessions) ? data.sessions : [];
        if (!data.live_sessions_attached) {
            const info = document.createElement('div');
            info.className = 'feed-item';
            info.textContent = 'No live broker attached in standalone CLI mode. Each MCP server isolates sessions per process.';
            fleetList.replaceChildren(info);
        } else if (sessions.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'feed-item';
            empty.textContent = 'Broker attached — zero active agent sessions.';
            fleetList.replaceChildren(empty);
        } else {
            const nodes = sessions.map((s) => {
                const item = document.createElement('div');
                item.className = s.is_active ? 'feed-item feed-ok' : 'feed-item feed-warn';
                item.textContent = String(s.executable_name || 'agent') + ' (PID ' + String(s.pid || 0) + ') • ' + String(s.requester_type || '') + ' • ' + String(s.trust_tier || '') + ' • ws:' + String(s.workspace_label || 'workspace') + ' • fp:' + String(s.session_fingerprint || '').slice(0, 12);
                return item;
            });
            fleetList.replaceChildren(...nodes);
        }
    }

    const actMeta = document.getElementById('agents-activity-meta');
    const actList = document.getElementById('agents-activity-list');
    const events = Array.isArray(data.recent_activity) ? data.recent_activity : [];
    if (actMeta) {
        actMeta.textContent = auditVerified ? (String(events.length) + ' shown') : 'Suppressed';
    }
    if (actList) {
        if (!auditVerified) {
            const warn = document.createElement('div');
            warn.className = (data.audit && data.audit.state === 'integrity_failure') ? 'feed-item feed-crit' : 'feed-item feed-warn';
            warn.textContent = (data.audit && data.audit.sanitized_error) ? String(data.audit.sanitized_error) : 'Audit ledger unverified; agent activity suppressed.';
            actList.replaceChildren(warn);
        } else if (events.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'feed-item';
            empty.textContent = 'No verified agent/tool decisions recorded.';
            actList.replaceChildren(empty);
        } else {
            const nodes = events.map((ev) => {
                const item = document.createElement('div');
                const decUpper = String(ev.decision || '').toUpperCase();
                item.className = decUpper.includes('ALLOW') ? 'feed-item feed-ok' : (decUpper.includes('DENY') || decUpper.includes('BLOCK') ? 'feed-item feed-crit' : 'feed-item feed-warn');
                item.textContent = '#' + String(ev.sequence_number || 0) + ' [' + formatEpoch(ev.timestamp_epoch_secs) + '] ' + String(ev.requester_name || '') + ' (' + String(ev.requester_type || '') + ') • ' + String(ev.operation || '') + ' -> ' + String(ev.decision || '');
                return item;
            });
            actList.replaceChildren(...nodes);
        }
    }
}

async function loadAgentsOverview() {
    if (!csrfToken) return;
    const requestEpoch = authEpoch;
    const res = await apiRequest('/api/agents/overview');
    if (!csrfToken || requestEpoch !== authEpoch) return;
    if (res.skipped || !res.ok || !res.data) return;
    renderAgentsOverview(res.data);
}

function renderMcpOverview(data) {
    if (!data) return;
    if (data.audit) {
        renderAuditState(data.audit);
    }
    const badge = document.getElementById('mcp-mode-badge');
    const policyPosture = data.policy_posture || {};
    const policyUnavailable = policyPosture.policy_state === 'unavailable';
    if (badge) {
        if (policyUnavailable) {
            badge.className = 'posture-badge posture-critical';
            badge.textContent = 'POLICY LOCK POISONED';
        } else if (data.tool_policy_attached) {
            badge.className = 'posture-badge posture-healthy';
            badge.textContent = 'ATTACHED POLICY';
        } else {
            badge.className = 'posture-badge posture-degraded';
            badge.textContent = 'STANDALONE CLI';
        }
    }
    const note = document.getElementById('mcp-connectivity-note');
    if (note) {
        note.textContent = policyUnavailable && policyPosture.sanitized_error
            ? String(policyPosture.sanitized_error)
            : String(data.connectivity_note || '');
    }
    const tools = Array.isArray(data.registered_tools) ? data.registered_tools : [];
    const toolsCountEl = document.getElementById('mcp-tools-count');
    if (toolsCountEl) toolsCountEl.textContent = String(tools.length) + ' cataloged';
    const checkedEl = document.getElementById('mcp-checked-at');
    if (checkedEl) checkedEl.textContent = formatEpoch(data.checked_at_epoch_secs);

    const auditVerified = data.audit && data.audit.state === 'verified';
    const decKv = document.getElementById('mcp-decisions-kv');
    if (decKv && data.decision_counts) {
        const d = data.decision_counts;
        if (auditVerified) {
            decKv.replaceChildren(
                makeKvRow('Verified Tool Events', String(d.total_verified_tool_events || 0)),
                makeKvRow('Allowed', String(d.allowed || 0)),
                makeKvRow('Denied / Blocked', String(d.denied || 0)),
                makeKvRow('Approval Required / Other', String(d.approval_required || 0) + ' / ' + String(d.other || 0))
            );
        } else {
            const stateLabel = data.audit && data.audit.state ? String(data.audit.state).toUpperCase() : 'UNAVAILABLE';
            decKv.replaceChildren(
                makeKvRow('Audit State', stateLabel),
                makeKvRow('Allowed', 'Suppressed (unverified)'),
                makeKvRow('Denied / Blocked', 'Suppressed (unverified)'),
                makeKvRow('Diagnostic', data.audit && data.audit.sanitized_error ? String(data.audit.sanitized_error) : 'No verified ledger')
            );
        }
    }

    const catKv = document.getElementById('mcp-categories-kv');
    if (catKv && data.category_breakdown) {
        if (auditVerified) {
            const c = data.category_breakdown;
            catKv.replaceChildren(
                makeKvRow('File Read', String(c.file_read || 0)),
                makeKvRow('File Write', String(c.file_write || 0)),
                makeKvRow('Shell Exec', String(c.shell_exec || 0)),
                makeKvRow('Network Egress / Other', String(c.network_egress || 0) + ' / ' + String(c.other_mcp || 0))
            );
        } else {
            catKv.replaceChildren(
                makeKvRow('File Read', 'Suppressed (unverified)'),
                makeKvRow('File Write', 'Suppressed (unverified)'),
                makeKvRow('Shell Exec', 'Suppressed (unverified)'),
                makeKvRow('Network Egress / Other', 'Suppressed (unverified)')
            );
        }
    }

    const polKv = document.getElementById('mcp-policy-kv');
    if (polKv) {
        const stateText = policyUnavailable
            ? 'UNAVAILABLE (lock poisoned)'
            : (policyPosture.policy_state === 'available' ? 'AVAILABLE (attached)' : 'DEFAULT (standalone deny-by-default)');
        let permText = 'Unavailable (fail-closed)';
        if (!policyUnavailable && policyPosture.default_capability) {
            const cap = policyPosture.default_capability;
            permText = 'read:' + (cap.allow_file_read ? 'allow' : 'deny')
                + ' • write:' + (cap.allow_file_write ? 'allow' : 'deny')
                + ' • net:' + (cap.allow_network_egress ? 'allow' : 'deny')
                + ' • privNet:' + (cap.allow_private_network ? 'allow' : 'deny');
        }
        const denies = policyPosture.explicit_deny_counts || {};
        const overridesText = policyUnavailable
            ? 'Unavailable'
            : String(policyPosture.session_capability_count || 0) + '/' + String(policyPosture.max_session_capabilities || 0)
                + ' overrides • ' + String(denies.domains || 0) + 'd/' + String(denies.programs || 0) + 'p/' + String(denies.paths || 0) + 'path denies';
        polKv.replaceChildren(
            makeKvRow('Policy State', stateText),
            makeKvRow('Default Permissions', permText),
            makeKvRow('Overrides / Explicit Denies', overridesText),
            makeKvRow('Engine Audit Failures', String(policyPosture.audit_failure_count || 0) + ' (separate from ledger integrity)')
        );
    }

    const toolsMeta = document.getElementById('mcp-tools-meta');
    const toolsList = document.getElementById('mcp-tools-list');
    if (toolsMeta) {
        toolsMeta.textContent = String(tools.length) + ' tools (static metadata, not invocation proof)';
    }
    if (toolsList) {
        if (tools.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'feed-item';
            empty.textContent = 'No MCP tools registered.';
            toolsList.replaceChildren(empty);
        } else {
            const nodes = tools.map((t) => {
                const item = document.createElement('div');
                item.className = 'feed-item';
                item.textContent = String(t.name || '') + ' [' + String(t.category || '') + '] • ' + (t.auth_required ? 'Auth required' : 'Public') + ' — ' + String(t.purpose || '');
                return item;
            });
            toolsList.replaceChildren(...nodes);
        }
    }

    const actMeta = document.getElementById('mcp-activity-meta');
    const actList = document.getElementById('mcp-activity-list');
    const events = Array.isArray(data.recent_tool_events) ? data.recent_tool_events : [];
    if (actMeta) {
        actMeta.textContent = auditVerified ? (String(events.length) + ' shown') : 'Suppressed';
    }
    if (actList) {
        if (!auditVerified) {
            const warn = document.createElement('div');
            warn.className = (data.audit && data.audit.state === 'integrity_failure') ? 'feed-item feed-crit' : 'feed-item feed-warn';
            warn.textContent = (data.audit && data.audit.sanitized_error) ? String(data.audit.sanitized_error) : 'Audit ledger unverified; tool activity suppressed.';
            actList.replaceChildren(warn);
        } else if (events.length === 0) {
            const empty = document.createElement('div');
            empty.className = 'feed-item';
            empty.textContent = 'No verified MCP or tool authorization events recorded.';
            actList.replaceChildren(empty);
        } else {
            const nodes = events.map((ev) => {
                const item = document.createElement('div');
                const decUpper = String(ev.decision || '').toUpperCase();
                item.className = decUpper.includes('ALLOW') ? 'feed-item feed-ok' : (decUpper.includes('DENY') || decUpper.includes('BLOCK') ? 'feed-item feed-crit' : 'feed-item feed-warn');
                item.textContent = '#' + String(ev.sequence_number || 0) + ' [' + formatEpoch(ev.timestamp_epoch_secs) + '] ' + String(ev.requester_name || '') + ' (' + String(ev.requester_type || '') + ') • ' + String(ev.category || '') + ' -> ' + String(ev.decision || '');
                return item;
            });
            actList.replaceChildren(...nodes);
        }
    }
}

async function loadMcpOverview() {
    if (!csrfToken) return;
    const requestEpoch = authEpoch;
    const res = await apiRequest('/api/mcp/overview');
    if (!csrfToken || requestEpoch !== authEpoch) return;
    if (res.skipped || !res.ok || !res.data) return;
    renderMcpOverview(res.data);
}

async function evaluateScanInput(inputId, outputId) {
    const inputEl = document.getElementById(inputId);
    const outputBox = document.getElementById(outputId);
    if (!inputEl || !outputBox) return;
    const input = inputEl.value;
    if (!csrfToken) {
        setMutedMessage(outputBox, 'Authentication required.', 'var(--danger)');
        return;
    }
    if (!input.trim()) {
        setMutedMessage(outputBox, 'Please enter text or command to test.', 'var(--text-muted)');
        return;
    }

    const requestEpoch = authEpoch;
    const res = await apiRequest('/api/scan', {
        method: 'POST',
        requireCsrf: true,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: input })
    });
    if (!csrfToken || requestEpoch !== authEpoch) return;
    if (res.skipped) return;
    if (!res.ok || !res.data) {
        if (res.status !== 401 && res.status !== 403) {
            setMutedMessage(outputBox, 'Error evaluating test command.', 'var(--danger)');
        }
        return;
    }
    const data = res.data;

    if (data.has_secret) {
        const alertDiv = document.createElement('div');
        alertDiv.className = 'leak-alert';
        alertDiv.textContent = 'SECRET INTERCEPTED (' + String(data.latency_us) + ' µs)';

        const rulesDiv = document.createElement('div');
        rulesDiv.style.marginBottom = '6px';
        const rulesLabel = document.createElement('strong');
        rulesLabel.textContent = 'Matched Rules: ';
        const rulesList = Array.isArray(data.matched_rules) ? data.matched_rules.join(', ') : '';
        rulesDiv.appendChild(rulesLabel);
        rulesDiv.appendChild(document.createTextNode(rulesList));

        const redactedDiv = document.createElement('div');
        redactedDiv.style.marginBottom = '6px';
        redactedDiv.style.color = '#34d399';
        const redactedLabel = document.createElement('strong');
        redactedLabel.textContent = 'Redacted Output:';
        redactedDiv.appendChild(redactedLabel);
        redactedDiv.appendChild(document.createElement('br'));
        redactedDiv.appendChild(document.createTextNode(String(data.sanitized_text || '')));

        const syntheticDiv = document.createElement('div');
        syntheticDiv.style.color = '#60a5fa';
        const syntheticLabel = document.createElement('strong');
        syntheticLabel.textContent = 'Synthetic Mock Context:';
        syntheticDiv.appendChild(syntheticLabel);
        syntheticDiv.appendChild(document.createElement('br'));
        syntheticDiv.appendChild(document.createTextNode(String(data.synthetic_text || '')));

        outputBox.replaceChildren(alertDiv, rulesDiv, redactedDiv, syntheticDiv);
        const matchCount = Array.isArray(data.matched_rules) ? data.matched_rules.length : 0;
        appendActivity('feed-warn', 'Sandbox scan: SECRET INTERCEPTED (' + String(matchCount) + ' rule match(es))');
    } else {
        const cleanDiv = document.createElement('div');
        cleanDiv.className = 'clean-alert';
        cleanDiv.textContent = 'CLEAN (Zero Secrets Detected) — Scanned in ' + String(data.latency_us) + ' µs';

        const textDiv = document.createElement('div');
        textDiv.style.color = 'var(--text-muted)';
        textDiv.style.marginTop = '6px';
        textDiv.textContent = String(data.sanitized_text || '');

        outputBox.replaceChildren(cleanDiv, textDiv);
        appendActivity('feed-ok', 'Sandbox scan: CLEAN (' + String(data.latency_us) + ' µs)');
    }
}

async function runTestScan() {
    await evaluateScanInput('sample-input', 'sandbox-output');
}

function selectView(tabBtn) {
    const tabs = document.querySelectorAll('.nav-tab');
    for (const t of tabs) {
        t.setAttribute('aria-selected', t === tabBtn ? 'true' : 'false');
    }
    const overview = document.getElementById('panel-overview');
    const secrets = document.getElementById('panel-secrets');
    const agents = document.getElementById('panel-agents');
    const mcp = document.getElementById('panel-mcp');
    const planned = document.getElementById('panel-planned');
    const view = tabBtn.getAttribute('data-view');
    if (view === 'overview') {
        if (overview) overview.style.display = 'block';
        if (secrets) secrets.style.display = 'none';
        if (agents) agents.style.display = 'none';
        if (mcp) mcp.style.display = 'none';
        if (planned) planned.style.display = 'none';
    } else if (view === 'secrets') {
        if (overview) overview.style.display = 'none';
        if (secrets) secrets.style.display = 'block';
        if (agents) agents.style.display = 'none';
        if (mcp) mcp.style.display = 'none';
        if (planned) planned.style.display = 'none';
        loadSecretsIntelligence();
    } else if (view === 'agents') {
        if (overview) overview.style.display = 'none';
        if (secrets) secrets.style.display = 'none';
        if (agents) agents.style.display = 'block';
        if (mcp) mcp.style.display = 'none';
        if (planned) planned.style.display = 'none';
        loadAgentsOverview();
    } else if (view === 'mcp') {
        if (overview) overview.style.display = 'none';
        if (secrets) secrets.style.display = 'none';
        if (agents) agents.style.display = 'none';
        if (mcp) mcp.style.display = 'block';
        if (planned) planned.style.display = 'none';
        loadMcpOverview();
    } else {
        if (overview) overview.style.display = 'none';
        if (secrets) secrets.style.display = 'none';
        if (agents) agents.style.display = 'none';
        if (mcp) mcp.style.display = 'none';
        if (planned) {
            planned.setAttribute('aria-labelledby', tabBtn.id);
            const badge = document.getElementById('planned-phase-badge');
            const title = document.getElementById('planned-panel-title');
            const desc = document.getElementById('planned-panel-desc');
            const phase = tabBtn.getAttribute('data-phase') || 'Stage 4';
            const label = tabBtn.getAttribute('data-title') || 'Planned View';
            if (badge) badge.textContent = phase + ' — Planned / Not Yet Connected';
            if (title) title.textContent = label;
            if (desc) desc.textContent = 'This view is reserved for ' + phase + ' and is not yet connected to a backend endpoint. No fabricated telemetry is displayed.';
            planned.style.display = 'block';
        }
    }
}

async function performBootstrapOrSessionCheck() {
    let bootstrapToken = null;
    const rawHash = window.location.hash || '';
    if (rawHash.startsWith('#bootstrap=')) {
        bootstrapToken = rawHash.slice('#bootstrap='.length);
    }
    if (window.location.hash) {
        history.replaceState(null, '', window.location.pathname + window.location.search);
    }

    if (bootstrapToken) {
        const tokenToSend = bootstrapToken;
        bootstrapToken = null;
        const res = await apiRequest('/api/auth/bootstrap', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: tokenToSend })
        });
        if (!res.ok || !res.data) {
            clearDashboardData();
            setAuthState(false, 'Authentication failed. Relaunch via secretguard dashboard.');
            return;
        }
        csrfToken = res.data.csrf_token || null;
        setAuthState(true, null);
        await loadStatus();
        return;
    }

    const res = await apiRequest('/api/auth/session');
    if (!res.ok || !res.data) {
        clearDashboardData();
        setAuthState(false, 'Authentication required. Launch via secretguard dashboard.');
        return;
    }
    csrfToken = res.data.csrf_token || null;
    setAuthState(true, null);
    await loadStatus();
}

async function performLogout() {
    if (!csrfToken) {
        clearDashboardData();
        setAuthState(false, 'Logged out.');
        return;
    }
    await apiRequest('/api/auth/logout', {
        method: 'POST',
        requireCsrf: true
    });
    clearDashboardData();
    setAuthState(false, 'Logged out. Session revoked.');
}

window.addEventListener('DOMContentLoaded', () => {
    performBootstrapOrSessionCheck();
    const btn = document.getElementById('run-scan-btn');
    if (btn) btn.addEventListener('click', runTestScan);
    const secBtn = document.getElementById('secrets-run-scan-btn');
    if (secBtn) secBtn.addEventListener('click', () => evaluateScanInput('secrets-sample-input', 'secrets-sandbox-output'));
    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) logoutBtn.addEventListener('click', performLogout);
    const refreshBtn = document.getElementById('refresh-btn');
    if (refreshBtn) refreshBtn.addEventListener('click', () => {
        loadStatus();
        const secPanel = document.getElementById('panel-secrets');
        if (secPanel && secPanel.style.display === 'block') {
            loadSecretsIntelligence();
        }
        const agentsPanel = document.getElementById('panel-agents');
        if (agentsPanel && agentsPanel.style.display === 'block') {
            loadAgentsOverview();
        }
        const mcpPanel = document.getElementById('panel-mcp');
        if (mcpPanel && mcpPanel.style.display === 'block') {
            loadMcpOverview();
        }
    });
    const autoToggle = document.getElementById('auto-refresh-toggle');
    if (autoToggle) autoToggle.addEventListener('change', syncAutoRefresh);
    document.addEventListener('visibilitychange', syncAutoRefresh);
    for (const tab of document.querySelectorAll('.nav-tab')) {
        tab.addEventListener('click', () => selectView(tab));
    }
});
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_session_and_csrf_hashes_to_fixed_digest() {
        let now = Instant::now();
        let bootstrap = generate_random_hex_256();
        let mut auth = AuthState::new(DashboardAuthConfig::default(), &bootstrap);
        let Ok((sid, csrf)) = auth.redeem_bootstrap(&bootstrap, now) else {
            panic!("redeem bootstrap failed");
        };

        // Exact match succeeds
        assert!(auth
            .validate_session_and_csrf(&sid, Some(&csrf), now)
            .is_ok());

        // Missing CSRF fails with 403
        assert_eq!(auth.validate_session_and_csrf(&sid, None, now), Err(403));

        // Same-length wrong CSRF fails with 403
        let mut wrong_same_len = csrf.clone();
        let last = wrong_same_len.pop().unwrap();
        wrong_same_len.push(if last == 'a' { 'b' } else { 'a' });
        assert_eq!(
            auth.validate_session_and_csrf(&sid, Some(&wrong_same_len), now),
            Err(403)
        );

        // Different-length CSRF fails with 403
        assert_eq!(
            auth.validate_session_and_csrf(&sid, Some("short"), now),
            Err(403)
        );
        assert_eq!(
            auth.validate_session_and_csrf(&sid, Some(&format!("{}_extra", csrf)), now),
            Err(403)
        );

        // Failed CSRF requests must NOT refresh last_seen_at
        let sid_hash = sha256_bytes(sid.as_bytes());
        let later = now + Duration::from_secs(30);
        assert_eq!(auth.validate_session_and_csrf(&sid, None, later), Err(403));
        assert_eq!(
            auth.validate_session_and_csrf(&sid, Some(&wrong_same_len), later),
            Err(403)
        );
        assert_eq!(auth.sessions.get(&sid_hash).unwrap().last_seen_at, now);

        // Valid CSRF DOES refresh last_seen_at
        assert!(auth
            .validate_session_and_csrf(&sid, Some(&csrf), later)
            .is_ok());
        assert_eq!(auth.sessions.get(&sid_hash).unwrap().last_seen_at, later);
    }

    #[test]
    fn test_http_worker_pool_saturation_returns_503() {
        struct SaturationGuard {
            hooks: Arc<TestPoolHooks>,
            stalled: Vec<TcpStream>,
            server: Option<DashboardServerHandle>,
        }

        impl Drop for SaturationGuard {
            fn drop(&mut self) {
                if let Some(ref server) = self.server {
                    server.shutdown.store(true, Ordering::SeqCst);
                }
                self.hooks.release_all();
                self.stalled.clear();
                if let Some(server) = self.server.take() {
                    server.shutdown();
                }
            }
        }

        let hooks = Arc::new(TestPoolHooks::new());
        let server = DashboardServer::start_with_config_inner(
            0,
            DashboardAuthConfig::default(),
            Some(Arc::clone(&hooks)),
        )
        .expect("start server");
        let port = server.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        let total_capacity = WORKER_POOL_SIZE + WORKER_QUEUE_CAPACITY;
        let mut guard = SaturationGuard {
            hooks: Arc::clone(&hooks),
            stalled: Vec::with_capacity(total_capacity),
            server: Some(server),
        };

        // Phase 1: Open exactly WORKER_POOL_SIZE connections so the bounded queue (capacity 16)
        // can never overflow before all newly-spawned workers wake up and drain their first stream.
        for _ in 0..WORKER_POOL_SIZE {
            let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
            s.flush().unwrap();
            guard.stalled.push(s);
        }
        {
            let st = guard.hooks.state.lock().unwrap();
            let (st, wait_res) = guard
                .hooks
                .cv
                .wait_timeout_while(st, Duration::from_secs(10), |s| {
                    s.total_started < WORKER_POOL_SIZE || s.total_enqueued < WORKER_POOL_SIZE
                })
                .unwrap();
            assert!(
                !wait_res.timed_out(),
                "timed out waiting for phase-1 worker hold (started={}/{}, enqueued={}/{})",
                st.total_started,
                WORKER_POOL_SIZE,
                st.total_enqueued,
                WORKER_POOL_SIZE
            );
            assert_eq!(st.total_started, WORKER_POOL_SIZE);
            assert_eq!(st.total_enqueued, WORKER_POOL_SIZE);
        }

        // Phase 2: All 16 workers are held at the gate and the queue is empty. Open the remaining
        // WORKER_QUEUE_CAPACITY connections and wait until all 16 queue slots are occupied.
        for _ in 0..WORKER_QUEUE_CAPACITY {
            let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
            s.flush().unwrap();
            guard.stalled.push(s);
        }
        {
            let st = guard.hooks.state.lock().unwrap();
            let (st, wait_res) = guard
                .hooks
                .cv
                .wait_timeout_while(st, Duration::from_secs(10), |s| {
                    s.total_started < WORKER_POOL_SIZE || s.total_enqueued < total_capacity
                })
                .unwrap();
            assert!(
                !wait_res.timed_out(),
                "timed out waiting for phase-2 queue fill (started={}/{}, enqueued={}/{})",
                st.total_started,
                WORKER_POOL_SIZE,
                st.total_enqueued,
                total_capacity
            );
            assert_eq!(st.total_started, WORKER_POOL_SIZE);
            assert_eq!(st.total_enqueued, total_capacity);
        }

        // Step 3: With 16/16 workers active and 16/16 queue slots full, the very first request
        // must be rejected immediately with HTTP 503 and standard security headers.
        let req = format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        );
        let mut probe = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
            .expect("connect overload probe");
        probe
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        probe
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        probe.write_all(req.as_bytes()).unwrap();
        probe.flush().unwrap();

        let mut resp = Vec::new();
        let _ = probe.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        let headers = text
            .split_once("\r\n\r\n")
            .map(|(h, _)| h)
            .unwrap_or(text.as_ref());
        let code = headers
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        assert_eq!(code, 503);
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains("content-security-policy:"));
        assert!(lower.contains("script-src 'self'"));
        assert!(lower.contains("x-frame-options: deny"));
        assert!(lower.contains("x-content-type-options: nosniff"));
        assert!(lower.contains("cache-control: no-store"));
        assert!(lower.contains("referrer-policy: no-referrer"));
        assert!(lower.contains("connection: close"));
    }
}
