use secretguard::agent_session::{
    AgentIdentity, AgentSessionError, AgentSessionManager, SessionLimits,
};
use secretguard::audit::AuditLedger;
use secretguard::identity::{IdentityContext, RequesterType, TrustTier};
use secretguard::tool_auth::{
    SessionCapability, ToolAction, ToolAuthDecision, ToolAuthError, ToolAuthPolicy,
    ToolAuthRequest, ToolAuthorizationEngine,
};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static TOOL_AUTH_ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvSandbox {
    dir: PathBuf,
    audit_path: PathBuf,
    ws_dir: PathBuf,
    outside_dir: PathBuf,
}

impl EnvSandbox {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!("{}_{}", prefix, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sg_dir = base.join("sg_dir");
        let ws_dir = base.join("workspace");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(&sg_dir).expect("create sg_dir");
        std::fs::create_dir_all(&ws_dir).expect("create ws_dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside_dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("SECRETGUARD_DIR", &sg_dir);
        let audit_path = sg_dir.join("tool_auth_audit.jsonl");
        Self {
            dir: base,
            audit_path,
            ws_dir,
            outside_dir,
        }
    }
}

impl Drop for EnvSandbox {
    fn drop(&mut self) {
        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn synthetic_agent(pid: u32, trust_tier: TrustTier) -> AgentIdentity {
    AgentIdentity {
        pid,
        ppid: Some(1),
        executable_name: "synthetic-agent".to_string(),
        executable_path: Some(PathBuf::from("/usr/local/bin/synthetic-agent")),
        binary_hash: Some("synthetic-sha256".to_string()),
        requester_type: RequesterType::AutonomousAgent,
        trust_tier,
        working_dir: PathBuf::from("."),
        git_repo: Some("org/repo".to_string()),
        process_start_time: Some(42),
    }
}

fn setup_engine(
    sandbox: &EnvSandbox,
    limits: SessionLimits,
    live_proc: bool,
) -> (Arc<AgentSessionManager>, ToolAuthorizationEngine) {
    let mgr = Arc::new(AgentSessionManager::new(limits));
    let engine = ToolAuthorizationEngine::new(
        Arc::clone(&mgr),
        ToolAuthPolicy::default(),
        Some(sandbox.audit_path.clone()),
    )
    .with_live_process_verification(live_proc);
    (mgr, engine)
}

#[test]
fn test_tool_auth_file_read_write_and_workspace_escapes() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_file");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    // 1. Deny-by-default before capabilities are granted
    let deny_default = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("src/main.rs"),
            },
        })
        .expect("authorize returns decision");
    assert_eq!(deny_default.rule_id, "deny-default-file-read");
    assert!(!deny_default.decision.is_allowed());

    // Grant read-only capability
    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            allow_file_write: false,
            ..Default::default()
        },
    );

    // 2. Allowed FileRead inside workspace
    let allow_read = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("src/lib.rs"),
            },
        })
        .expect("allow read");
    assert_eq!(allow_read.decision, ToolAuthDecision::Allow);
    assert_eq!(allow_read.rule_id, "allow-workspace-file-read");

    // 3. FileWrite still denied without allow_file_write
    let deny_write = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 3,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileWrite {
                path: sb.ws_dir.join("src/lib.rs"),
                create_if_missing: false,
            },
        })
        .expect("deny write");
    assert_eq!(deny_write.rule_id, "deny-default-file-write");

    // 4. Traversal '..' and outside workspace denied even with read capability
    let traversal = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 4,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("..").join("outside").join("secret.txt"),
            },
        })
        .expect("traversal decision");
    assert_eq!(traversal.rule_id, "deny-path-traversal");

    let outside = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 5,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.outside_dir.join("data.txt"),
            },
        })
        .expect("outside decision");
    assert_eq!(outside.rule_id, "deny-workspace-escape");
}

#[test]
fn test_tool_auth_sensitive_paths_always_denied() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_sens");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1002, TrustTier::Tier3Privileged),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            allow_file_write: true,
            ..Default::default()
        },
    );

    let sensitive_paths = [
        sb.ws_dir.join(".env"),
        sb.ws_dir.join(".env.production"),
        sb.ws_dir.join(".ssh").join("id_ed25519"),
        sb.ws_dir.join(".aws").join("credentials"),
        sb.ws_dir.join(".secretguard").join("vault.enc"),
        sb.ws_dir.join(".git").join("hooks").join("pre-commit"),
        sb.ws_dir.join(".git").join("config"),
        sb.ws_dir.join(".npmrc"),
    ];

    for (idx, path) in sensitive_paths.iter().enumerate() {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: (idx as u64) + 1,
                peer_pid: Some(1002),
                expected_workspace: None,
                action: ToolAction::FileRead { path: path.clone() },
            })
            .expect("sensitive path decision");
        assert_eq!(
            res.rule_id,
            "deny-sensitive-path",
            "Expected deny-sensitive-path for {}",
            path.display()
        );
        assert!(!res.decision.is_allowed());
    }
}

#[test]
fn test_tool_auth_shell_restrictions() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_shell");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1003, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allowed_shell_programs: vec!["cargo".to_string(), "git".to_string()],
            approval_required_shell_programs: vec!["npm".to_string()],
            ..Default::default()
        },
    );

    // 1. Allowed structured command
    let ok = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1003),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["test".to_string(), "--locked".to_string()],
                working_dir: Some(sb.ws_dir.clone()),
            },
        })
        .expect("cargo test allowed");
    assert_eq!(ok.decision, ToolAuthDecision::Allow);

    // 2. Approval required program
    let approval = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(1003),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "npm".to_string(),
                args: vec!["publish".to_string()],
                working_dir: Some(sb.ws_dir.clone()),
            },
        })
        .expect("npm requires approval");
    assert!(matches!(
        approval.decision,
        ToolAuthDecision::ApprovalRequired { .. }
    ));

    // 3. Shell interpreter blocked
    let bash_deny = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 3,
            peer_pid: Some(1003),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "bash".to_string(),
                args: vec!["-c".to_string(), "echo hi".to_string()],
                working_dir: None,
            },
        })
        .expect("bash denied");
    assert_eq!(bash_deny.rule_id, "deny-shell-interpreter");

    // 4. Chaining / command substitution / obfuscation in args denied
    for (seq, bad_arg) in [
        (4u64, "status; rm -rf /"),
        (5, "$(whoami)"),
        (6, "-EncodedCommand SQBFAFgA"),
        (7, ">/tmp/out"),
    ] {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1003),
                expected_workspace: None,
                action: ToolAction::ShellExec {
                    program: "git".to_string(),
                    args: vec![bad_arg.to_string()],
                    working_dir: None,
                },
            })
            .expect("injection denied");
        assert_eq!(res.rule_id, "deny-shell-chaining-or-obfuscation");
    }

    // 5. Dangerous command class denied
    let rm_deny = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 8,
            peer_pid: Some(1003),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "rm".to_string(),
                args: vec!["-rf".to_string(), "build".to_string()],
                working_dir: None,
            },
        })
        .expect("rm denied");
    assert_eq!(rm_deny.rule_id, "deny-dangerous-command-class");

    // 6. Shell working_dir escaping workspace denied
    let wd_escape = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 9,
            peer_pid: Some(1003),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["check".to_string()],
                working_dir: Some(sb.outside_dir.clone()),
            },
        })
        .expect("working_dir escape denied");
    assert_eq!(wd_escape.rule_id, "deny-shell-workspace-escape");
}

#[test]
fn test_tool_auth_network_ssrf_and_dns_consistency() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_net");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1004, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_network_egress: true,
            allowed_network_domains: vec!["api.github.com".to_string()],
            allow_private_network: false,
            ..Default::default()
        },
    );

    // 1. Allowlisted domain with public resolved IP allowed
    let allow = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1004),
            expected_workspace: None,
            action: ToolAction::NetworkEgress {
                url: "https://api.github.com/user".to_string(),
                method: "GET".to_string(),
                resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(140, 82, 113, 6))],
            },
        })
        .expect("allowlisted domain");
    assert_eq!(allow.decision, ToolAuthDecision::Allow);

    // 2. Non-allowlisted domain denied
    let not_listed = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(1004),
            expected_workspace: None,
            action: ToolAction::NetworkEgress {
                url: "https://example.com/collect".to_string(),
                method: "POST".to_string(),
                resolved_ips: vec![],
            },
        })
        .expect("non-allowlisted denied");
    assert_eq!(not_listed.rule_id, "deny-network-not-allowlisted");

    // 3. Loopback, metadata, private, and obfuscated IPs denied
    for (seq, url, expected_rule) in [
        (3u64, "http://127.0.0.1:8080/status", "deny-ssrf-private-ip"),
        (4, "http://localhost:3000/", "deny-ssrf-internal-host"),
        (
            5,
            "http://169.254.169.254/latest/meta-data/",
            "deny-ssrf-invalid-url",
        ),
        (6, "http://2130706433/", "deny-ssrf-private-ip"),
        (7, "http://0177.0.0.1/", "deny-ssrf-private-ip"),
        (8, "https://user@api.github.com/", "deny-ssrf-invalid-url"),
    ] {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1004),
                expected_workspace: None,
                action: ToolAction::NetworkEgress {
                    url: url.to_string(),
                    method: "GET".to_string(),
                    resolved_ips: vec![],
                },
            })
            .expect("SSRF denied");
        assert_eq!(res.rule_id, expected_rule, "URL: {}", url);
    }

    // 4. DNS rebinding / resolution inconsistency: allowlisted host resolving to private IP denied
    let rebind = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 9,
            peer_pid: Some(1004),
            expected_workspace: None,
            action: ToolAction::NetworkEgress {
                url: "https://api.github.com/user".to_string(),
                method: "GET".to_string(),
                resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            },
        })
        .expect("DNS rebinding denied");
    assert_eq!(rebind.rule_id, "deny-ssrf-resolved-private-ip");
}

#[test]
fn test_tool_auth_unknown_action_precedence_and_isolation() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_prec");
    let mgr = Arc::new(AgentSessionManager::new(SessionLimits::default()));
    let policy = ToolAuthPolicy {
        explicit_deny_domains: vec!["blocked.example.com".to_string()],
        explicit_deny_programs: vec!["cargo".to_string()],
        ..Default::default()
    };
    let engine =
        ToolAuthorizationEngine::new(Arc::clone(&mgr), policy, Some(sb.audit_path.clone()))
            .with_live_process_verification(false);

    let s1 = mgr
        .create_session(
            synthetic_agent(2001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create s1");
    let s2 = mgr
        .create_session(
            synthetic_agent(2002, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create s2");
    let s_blocked = mgr
        .create_session(
            synthetic_agent(2003, TrustTier::Tier0Blocked),
            sb.ws_dir.clone(),
        )
        .expect("create s_blocked");

    // Grant s1 and s_blocked broad capabilities, leave s2 with defaults
    for fp in [&s1.session_fingerprint, &s_blocked.session_fingerprint] {
        engine.set_session_capability(
            fp,
            SessionCapability {
                allow_file_read: true,
                allowed_shell_programs: vec!["cargo".to_string()],
                allow_network_egress: true,
                allowed_network_domains: vec!["blocked.example.com".to_string()],
                ..Default::default()
            },
        );
    }

    // 1. Unknown action denied
    let unk = engine
        .authorize(&ToolAuthRequest {
            session_id: s1.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(2001),
            expected_workspace: None,
            action: ToolAction::Unknown {
                action_name: "arbitrary_exec".to_string(),
            },
        })
        .expect("unknown denied");
    assert_eq!(unk.rule_id, "deny-unknown-action");

    // 2. Explicit deny overrides session allow for shell & network
    let deny_prog = engine
        .authorize(&ToolAuthRequest {
            session_id: s1.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(2001),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["build".to_string()],
                working_dir: None,
            },
        })
        .expect("explicit deny prog");
    assert_eq!(deny_prog.rule_id, "deny-explicit-program");

    let deny_dom = engine
        .authorize(&ToolAuthRequest {
            session_id: s1.session_id().to_string(),
            sequence: 3,
            peer_pid: Some(2001),
            expected_workspace: None,
            action: ToolAction::NetworkEgress {
                url: "https://blocked.example.com/api".to_string(),
                method: "GET".to_string(),
                resolved_ips: vec![],
            },
        })
        .expect("explicit deny domain");
    assert_eq!(deny_dom.rule_id, "deny-explicit-domain");

    // 3. Tier0Blocked cannot read even with session capability
    let tier0 = engine
        .authorize(&ToolAuthRequest {
            session_id: s_blocked.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(2003),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("README.md"),
            },
        })
        .expect("tier0 denied");
    assert_eq!(tier0.rule_id, "deny-trust-tier-blocked");

    // 4. Session isolation: s2 does not inherit s1's FileRead capability
    let s2_read = engine
        .authorize(&ToolAuthRequest {
            session_id: s2.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(2002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("README.md"),
            },
        })
        .expect("s2 isolated");
    assert_eq!(s2_read.rule_id, "deny-default-file-read");

    // 5. Audit ledger never contains raw session_id
    let raw_audit = std::fs::read_to_string(&sb.audit_path).expect("read audit");
    assert!(!raw_audit.contains(s1.session_id()));
    assert!(!raw_audit.contains(s2.session_id()));
    assert!(raw_audit.contains(&s1.session_fingerprint));
}

#[test]
fn test_tool_auth_revoked_expired_and_invalid_identity_fail_closed() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_sess");
    let limits = SessionLimits {
        max_active_sessions: 8,
        idle_ttl: Duration::from_secs(1),
        max_lifetime: Duration::from_secs(2),
        require_sequence: true,
    };
    let (mgr, engine_live) = setup_engine(&sb, limits, true);

    // 1. Live process identity verification fails closed for nonexistent PID
    let bad_pid_sess = mgr
        .create_session(
            synthetic_agent(888_888, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create bad pid session");
    let err_live = engine_live
        .authorize(&ToolAuthRequest {
            session_id: bad_pid_sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(888_888),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("a.txt"),
            },
        })
        .expect_err("nonexistent live PID must fail closed");
    assert!(matches!(
        err_live,
        ToolAuthError::Session(AgentSessionError::IdentityMismatch(_))
    ));

    // 2. Peer PID mismatch fails closed for real current PID
    let real_ident = AgentIdentity::from_identity_context(&IdentityContext::current());
    let real_pid = real_ident.pid;
    let real_sess = mgr
        .create_session(real_ident, sb.ws_dir.clone())
        .expect("create real session");
    let err_peer = engine_live
        .authorize(&ToolAuthRequest {
            session_id: real_sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(real_pid + 1),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("a.txt"),
            },
        })
        .expect_err("peer PID mismatch must fail closed");
    assert!(matches!(
        err_peer,
        ToolAuthError::Session(AgentSessionError::IdentityMismatch(_))
    ));

    // 3. Revoked session fails closed
    mgr.revoke_session(real_sess.session_id(), "revoked in test")
        .expect("revoke");
    let err_rev = engine_live
        .authorize(&ToolAuthRequest {
            session_id: real_sess.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(real_pid),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("a.txt"),
            },
        })
        .expect_err("revoked session must fail closed");
    assert_eq!(
        err_rev,
        ToolAuthError::Session(AgentSessionError::SessionRevoked)
    );

    // 4. Expired session fails closed
    let t0 = Instant::now();
    let exp_sess = mgr
        .create_session_at(
            synthetic_agent(3001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
            t0 - Duration::from_secs(10),
        )
        .expect("create already-expired session");
    let err_exp = engine_live
        .authorize(&ToolAuthRequest {
            session_id: exp_sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(3001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("a.txt"),
            },
        })
        .expect_err("expired session must fail closed");
    assert_eq!(
        err_exp,
        ToolAuthError::Session(AgentSessionError::SessionExpired)
    );
}

#[test]
fn test_tool_auth_audit_failure_fails_closed() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_audit_fail");
    // Corrupt the audit ledger so append_decision_atomic fails
    std::fs::write(&sb.audit_path, "corrupted-json-line\n").expect("write corrupt audit");

    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    let sess = mgr
        .create_session(
            synthetic_agent(4001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");
    engine.set_session_capability(
        &sess.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    let err = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(4001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("safe.txt"),
            },
        })
        .expect_err("corrupt audit ledger must fail closed");
    assert!(matches!(err, ToolAuthError::AuditFailure(_)));
}

#[test]
fn test_tool_auth_concurrent_requests_and_symlink_junction_escape() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_conc");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    let engine = Arc::new(engine);

    // 1. Symlink / Windows junction escape check
    let s_link = mgr
        .create_session(
            synthetic_agent(5001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create s_link");
    engine.set_session_capability(
        &s_link.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    let escape_link = sb.ws_dir.join("escape_link");
    let link_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&sb.outside_dir, &escape_link).is_ok()
        }
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &escape_link.to_string_lossy(),
                    &sb.outside_dir.to_string_lossy(),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    };
    if link_created {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: s_link.session_id().to_string(),
                sequence: 1,
                peer_pid: Some(5001),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: escape_link.join("secret.txt"),
                },
            })
            .expect("escape link decision");
        assert_eq!(res.rule_id, "deny-workspace-escape");
        assert!(!res.decision.is_allowed());
    }

    // 2. Concurrent authorization across 6 independent sessions (5 requests each = 30 records)
    let mut handles = Vec::new();
    for t in 0..6u32 {
        let sess = mgr
            .create_session(
                synthetic_agent(6000 + t, TrustTier::Tier2StandardAgent),
                sb.ws_dir.clone(),
            )
            .expect("create worker session");
        engine.set_session_capability(
            &sess.session_fingerprint,
            SessionCapability {
                allow_file_read: true,
                ..Default::default()
            },
        );
        let eng = Arc::clone(&engine);
        let ws = sb.ws_dir.clone();
        handles.push(std::thread::spawn(move || {
            for seq in 1..=5u64 {
                let res = eng
                    .authorize(&ToolAuthRequest {
                        session_id: sess.session_id().to_string(),
                        sequence: seq,
                        peer_pid: Some(6000 + t),
                        expected_workspace: None,
                        action: ToolAction::FileRead {
                            path: ws.join(format!("file_{}.rs", seq)),
                        },
                    })
                    .expect("concurrent authorize");
                assert_eq!(res.decision, ToolAuthDecision::Allow);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let ledger = AuditLedger::load(Some(&sb.audit_path)).expect("load audit ledger");
    ledger
        .verify_integrity()
        .expect("concurrent tool auth audit ledger integrity must verify");
    assert!(ledger.records.len() >= 30);
}

#[test]
fn test_ipc_tool_authorize_dispatch_and_security() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use secretguard::agent_session::fingerprint_session_id;
    use secretguard::ipc::{IpcMessage, IpcServer};

    let sb = EnvSandbox::new("ipc_dispatch");
    let safe_file = PathBuf::from("src/lib.rs");
    assert!(safe_file.exists(), "src/lib.rs must exist in workspace");

    let limits = SessionLimits {
        require_sequence: true,
        ..Default::default()
    };
    let (_mgr, engine) = setup_engine(&sb, limits, false);
    let server = Arc::new(IpcServer::new().with_tool_auth(Arc::new(engine)));
    let token = server.expected_token.clone();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let uds = Arc::clone(&server)
        .start_uds_background()
        .expect("start UDS IPC background server");
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let port = Arc::clone(&server)
        .start_background()
        .expect("start IPC background server");

    let send_req = |msg: &IpcMessage| -> Result<IpcMessage, String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            secretguard::ipc::send_ipc_request_uds(uds.socket_path(), msg)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            secretguard::ipc::send_ipc_request(port, msg)
        }
    };

    // 1. Authenticate over real kernel-verified IPC transport (UDS on Linux/macOS, loopback TCP on Windows)
    let my_pid = std::process::id();
    let auth_msg = IpcMessage::Authenticate {
        token,
        client_name: "test-tool-agent".to_string(),
        pid: my_pid,
    };
    let auth_resp = send_req(&auth_msg).expect("authenticate");
    let session_id = match auth_resp {
        IpcMessage::AuthenticateResponse {
            authenticated,
            session_id,
            ..
        } => {
            assert!(authenticated);
            session_id
        }
        other => panic!("Expected AuthenticateResponse, got {:?}", other),
    };

    let _auth_fp = fingerprint_session_id(&session_id);

    let cwd = std::env::current_dir().expect("get current dir");

    // 2. Register an explicit Tier0Blocked unvetted session and grant file_read capability;
    // Tier0Blocked must remain denied even when session capability allows file_read.
    let blocked_ident = AgentIdentity {
        pid: my_pid,
        requester_type: RequesterType::UnknownProcess,
        trust_tier: TrustTier::Tier0Blocked,
        working_dir: cwd.clone(),
        process_start_time: Some(0),
        ..synthetic_agent(my_pid, TrustTier::Tier0Blocked)
    };
    let blocked_sess = server
        .agent_sessions
        .create_session(blocked_ident, cwd.clone())
        .expect("create Tier0Blocked session");
    let blocked_sid = blocked_sess.session_id().to_string();
    let blocked_fp = fingerprint_session_id(&blocked_sid);
    server.tool_auth.set_session_capability(
        &blocked_fp,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    // 3. Dispatch ToolAuthorizeRequest for Tier0Blocked client (Deny: Tier0Blocked enforcement)
    let block_req = IpcMessage::ToolAuthorizeRequest {
        session_id: blocked_sid,
        sequence: 1,
        action: ToolAction::FileRead {
            path: safe_file.clone(),
        },
    };
    let block_resp = send_req(&block_req).expect("send block_req");
    match block_resp {
        IpcMessage::ToolAuthorizeResponse {
            allowed,
            decision,
            rule_id,
            ..
        } => {
            assert!(!allowed, "Tier0Blocked agent must be denied");
            assert_eq!(decision, "Deny");
            assert_eq!(rule_id, "deny-trust-tier-blocked");
        }
        other => panic!("Expected ToolAuthorizeResponse denial, got {:?}", other),
    }

    // 4. Create an authorized Tier2Standard agent session bound to workspace
    let trusted_ident = AgentIdentity {
        pid: my_pid,
        requester_type: RequesterType::AutonomousAgent,
        trust_tier: TrustTier::Tier2StandardAgent,
        working_dir: cwd.clone(),
        process_start_time: Some(0),
        ..synthetic_agent(my_pid, TrustTier::Tier2StandardAgent)
    };
    let trusted_sess = server
        .agent_sessions
        .create_session(trusted_ident, cwd)
        .expect("create trusted session");
    let trusted_id = trusted_sess.session_id().to_string();
    let trusted_fp = fingerprint_session_id(&trusted_id);

    server.tool_auth.set_session_capability(
        &trusted_fp,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    // 5. Dispatch ToolAuthorizeRequest with sequence: 1 (Allowed)
    let req1 = IpcMessage::ToolAuthorizeRequest {
        session_id: trusted_id.clone(),
        sequence: 1,
        action: ToolAction::FileRead {
            path: safe_file.clone(),
        },
    };
    let resp1 = send_req(&req1).expect("send req1");
    match resp1 {
        IpcMessage::ToolAuthorizeResponse {
            allowed,
            decision,
            action_category,
            rule_id,
            audit_sequence,
            ..
        } => {
            assert!(allowed);
            assert_eq!(decision, "Allow");
            assert_eq!(action_category, "file_read");
            assert_eq!(rule_id, "allow-workspace-file-read");
            assert_eq!(audit_sequence, 2);
        }
        other => panic!("Expected ToolAuthorizeResponse, got {:?}", other),
    }

    // 6. Replay attack: send identical sequence: 1 again (Must fail with Error)
    let replay_req = IpcMessage::ToolAuthorizeRequest {
        session_id: trusted_id.clone(),
        sequence: 1,
        action: ToolAction::FileRead {
            path: safe_file.clone(),
        },
    };
    let replay_resp = send_req(&replay_req).expect("send replay");
    match replay_resp {
        IpcMessage::Error { code, message } => {
            assert_eq!(code, -32002);
            assert!(
                message.contains("replay detected") || message.contains("Replay"),
                "Replayed sequence number must be rejected: {}",
                message
            );
        }
        other => panic!(
            "Expected Error code -32002 for replayed sequence, got {:?}",
            other
        ),
    }

    // 7. Monotonic sequence: 2 on sensitive file (.env) denied fail-closed
    let env_file = PathBuf::from(".env");
    let req2 = IpcMessage::ToolAuthorizeRequest {
        session_id: trusted_id.clone(),
        sequence: 2,
        action: ToolAction::FileRead { path: env_file },
    };
    let resp2 = send_req(&req2).expect("send req2");
    match resp2 {
        IpcMessage::ToolAuthorizeResponse {
            allowed,
            decision,
            rule_id,
            ..
        } => {
            assert!(!allowed);
            assert_eq!(decision, "Deny");
            assert_eq!(rule_id, "deny-sensitive-path");
        }
        other => panic!("Expected ToolAuthorizeResponse denial, got {:?}", other),
    }

    // 8. Immediate revocation: revoke session, subsequent requests must fail closed
    server
        .revoke_session(&trusted_id, "security audit test")
        .expect("revoke session");

    let req3 = IpcMessage::ToolAuthorizeRequest {
        session_id: trusted_id.clone(),
        sequence: 3,
        action: ToolAction::FileRead { path: safe_file },
    };
    let resp3 = send_req(&req3).expect("send req3 after revocation");
    match resp3 {
        IpcMessage::Error { code, message } => {
            assert_eq!(code, -32002);
            assert!(
                message.contains("revoked") || message.contains("Revoked"),
                "Revoked session must be rejected: {}",
                message
            );
        }
        other => panic!(
            "Expected Error code -32002 for revoked session, got {:?}",
            other
        ),
    }

    // 9. Legacy routes validation: AuthorizeRequest requires non-empty credential_name
    let empty_cred_req = IpcMessage::AuthorizeRequest {
        session_id: session_id.clone(),
        credential_name: "   ".to_string(),
        operation: "GET".to_string(),
        target_resource: "https://api.github.com".to_string(),
        sequence: Some(4),
    };
    let empty_cred_resp = send_req(&empty_cred_req).expect("send empty cred");
    match empty_cred_resp {
        IpcMessage::Error { code, message } => {
            assert_eq!(code, -32602);
            assert!(
                message.contains("credential_name must not be empty"),
                "Empty credential_name must be rejected: {}",
                message
            );
        }
        other => panic!(
            "Expected Error code -32602 for empty credential_name, got {:?}",
            other
        ),
    }

    // 10. Audit ledger integrity verification
    let ledger = AuditLedger::load(Some(&sb.audit_path)).expect("load audit ledger");
    ledger
        .verify_integrity()
        .expect("IPC tool authorization ledger integrity must verify");
    assert!(ledger.records.len() >= 3);
}

#[cfg(windows)]
#[test]
fn test_tool_auth_windows_ads_trailing_and_device_paths_denied() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_win_ads");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1009, TrustTier::Tier3Privileged),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            allow_file_write: true,
            ..Default::default()
        },
    );

    // Create real dummy files inside workspace so both existing and nonexistent ADS/trailing-dot paths are exercised
    std::fs::create_dir_all(sb.ws_dir.join("src")).expect("create src dir");
    let safe_existing = sb.ws_dir.join("src").join("lib.rs");
    std::fs::write(&safe_existing, "pub fn ok() {}\n").expect("write safe file");
    std::fs::write(sb.ws_dir.join(".env"), "DUMMY=1\n").expect("write dummy .env");
    std::fs::write(sb.ws_dir.join("vault.enc"), "dummy").expect("write dummy vault");

    let mut seq = 1u64;

    // 1. Sensitive filenames with ADS, trailing dots/spaces, case variations, and extended-length prefixes
    let ws_canon = std::fs::canonicalize(&sb.ws_dir).expect("canonicalize ws");
    let ws_str = ws_canon.to_string_lossy();
    let sensitive_variants = vec![
        sb.ws_dir.join(".env:secret"),
        sb.ws_dir.join(".env.:secret"),
        sb.ws_dir.join(".env :secret"),
        sb.ws_dir.join(".env::$DATA"),
        sb.ws_dir.join("vault.enc:secret"),
        sb.ws_dir.join(".ssh").join("id_rsa:secret"),
        sb.ws_dir.join(".ssh:stream").join("id_rsa"),
        sb.ws_dir.join(".aws").join("credentials:secret"),
        sb.ws_dir.join(".git").join("config:secret"),
        sb.ws_dir.join(".ENV:Secret"),
        sb.ws_dir.join(".Env :foo"),
        sb.ws_dir.join(".env."),
        sb.ws_dir.join(".env "),
        sb.ws_dir.join(".env. ."),
        sb.ws_dir.join("vault.enc."),
        sb.ws_dir.join("vault.enc "),
        sb.ws_dir.join(".ssh ").join("id_ed25519"),
        sb.ws_dir.join(".git.").join("hooks").join("pre-commit"),
        PathBuf::from(format!(r"{}\.env:secret", ws_str)),
        PathBuf::from(format!(r"{}\.env ", ws_str)),
    ];

    for path in sensitive_variants {
        for is_write in [false, true] {
            let action = if is_write {
                ToolAction::FileWrite {
                    path: path.clone(),
                    create_if_missing: true,
                }
            } else {
                ToolAction::FileRead { path: path.clone() }
            };
            let res = engine
                .authorize(&ToolAuthRequest {
                    session_id: session.session_id().to_string(),
                    sequence: seq,
                    peer_pid: Some(1009),
                    expected_workspace: None,
                    action,
                })
                .expect("sensitive Windows path decision");
            seq += 1;
            assert_eq!(
                res.rule_id,
                "deny-sensitive-path",
                "Expected deny-sensitive-path for {}",
                path.display()
            );
            assert!(!res.decision.is_allowed());
        }
    }

    // 2. Malformed ADS syntax & Windows device/NT namespaces must fail closed before canonicalization
    let unsafe_windows_paths = vec![
        sb.ws_dir.join(":secret"),
        sb.ws_dir.join(".:secret"),
        sb.ws_dir.join("notes.txt:"),
        sb.ws_dir.join("notes.txt:a:b:c"),
        PathBuf::from(r"\\.\C:\Windows\System32\drivers\etc\hosts"),
        PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolume1\.env"),
        PathBuf::from(r"\??\C:\.env"),
    ];

    for path in unsafe_windows_paths {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1009),
                expected_workspace: None,
                action: ToolAction::FileRead { path: path.clone() },
            })
            .expect("unsafe Windows path decision");
        seq += 1;
        assert_eq!(
            res.rule_id,
            "deny-unsafe-windows-path",
            "Expected deny-unsafe-windows-path for {}",
            path.display()
        );
        assert!(!res.decision.is_allowed());
    }

    // 3. Ordinary non-sensitive workspace paths (including verbatim disk prefix) remain allowed
    let safe_paths = vec![
        safe_existing,
        sb.ws_dir.join("src").join("new_module.rs"),
        PathBuf::from(format!(r"{}\src\lib.rs", ws_str)),
    ];

    for path in safe_paths {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1009),
                expected_workspace: None,
                action: ToolAction::FileRead { path: path.clone() },
            })
            .expect("safe workspace path decision");
        seq += 1;
        assert_eq!(
            res.rule_id,
            "allow-workspace-file-read",
            "Expected allow-workspace-file-read for {}",
            path.display()
        );
        assert!(res.decision.is_allowed());
    }
}

#[cfg(not(windows))]
#[test]
fn test_tool_auth_posix_colon_filename_allowed_when_nonsensitive() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_posix_colon");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1010, TrustTier::Tier3Privileged),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    let colon_file = sb.ws_dir.join("notes:tag.txt");
    std::fs::write(&colon_file, "ok\n").expect("write colon file");

    let res = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1010),
            expected_workspace: None,
            action: ToolAction::FileRead { path: colon_file },
        })
        .expect("posix colon file decision");
    assert_eq!(res.rule_id, "allow-workspace-file-read");
    assert!(res.decision.is_allowed());
}

#[cfg(windows)]
#[test]
fn test_tool_auth_explicit_deny_paths_windows_hardening() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_h1b_win");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1011, TrustTier::Tier3Privileged),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            allow_file_write: true,
            ..Default::default()
        },
    );

    // Existing & nonexistent files/directories inside workspace
    std::fs::create_dir_all(sb.ws_dir.join("src")).expect("create src");
    std::fs::create_dir_all(sb.ws_dir.join("private_dir")).expect("create private_dir");
    std::fs::create_dir_all(sb.ws_dir.join("private_dir_sibling")).expect("create sibling dir");
    std::fs::write(sb.ws_dir.join("src").join("lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");
    std::fs::write(sb.ws_dir.join("custom_secret.txt"), "dummy\n").expect("write custom_secret");
    std::fs::write(
        sb.ws_dir.join("custom_secret_sibling.txt"),
        "safe sibling\n",
    )
    .expect("write sibling");
    std::fs::write(
        sb.ws_dir.join("private_dir").join("key.txt"),
        "private key\n",
    )
    .expect("write private key");
    std::fs::write(
        sb.ws_dir.join("private_dir_sibling").join("ok.txt"),
        "safe\n",
    )
    .expect("write sibling ok");

    {
        let mut pol = engine.policy().write().expect("write policy");
        pol.explicit_deny_paths = vec![
            sb.ws_dir.join("Custom_Secret.txt"), // existing file (mixed-case policy)
            sb.ws_dir.join("Future_Secret.txt"), // nonexistent file (mixed-case policy)
            sb.ws_dir.join("Private_Dir"),       // existing directory (mixed-case policy)
            sb.ws_dir.join("Future_Private_Dir"), // nonexistent directory (mixed-case policy)
        ];
    }

    let mut seq = 1u64;

    // 1. All denied file & directory variants (ADS, trailing dot/space, case, descendants)
    let denied_targets = vec![
        sb.ws_dir.join("custom_secret.txt"),
        sb.ws_dir.join("CUSTOM_SECRET.TXT"),
        sb.ws_dir.join("custom_secret.txt:stream"),
        sb.ws_dir.join("custom_secret.txt.:stream"),
        sb.ws_dir.join("custom_secret.txt :stream"),
        sb.ws_dir.join("custom_secret.txt."),
        sb.ws_dir.join("custom_secret.txt "),
        sb.ws_dir.join("future_secret.txt"),
        sb.ws_dir.join("FUTURE_SECRET.TXT:ads"),
        sb.ws_dir.join("future_secret.txt."),
        sb.ws_dir.join("future_secret.txt "),
        sb.ws_dir.join("private_dir").join("key.txt"),
        sb.ws_dir.join("PRIVATE_DIR").join("KEY.TXT"),
        sb.ws_dir.join("private_dir:stream").join("key.txt"),
        sb.ws_dir.join("private_dir.").join("key.txt"),
        sb.ws_dir.join("private_dir ").join("key.txt"),
        sb.ws_dir
            .join("future_private_dir")
            .join("nested")
            .join("new.txt"),
        sb.ws_dir.join("FUTURE_PRIVATE_DIR:ads").join("new.txt"),
        sb.ws_dir.join("future_private_dir.").join("new.txt"),
        sb.ws_dir.join("future_private_dir ").join("new.txt"),
    ];

    for target in denied_targets {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1011),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: target.clone(),
                },
            })
            .expect("explicit deny decision");
        seq += 1;
        assert_eq!(
            res.rule_id,
            "deny-explicit-path",
            "Expected deny-explicit-path for {}",
            target.display()
        );
        assert!(!res.decision.is_allowed());
    }

    // 2. Sibling files/dirs and ordinary workspace paths must NOT be denied
    let allowed_targets = vec![
        sb.ws_dir.join("src").join("lib.rs"),
        sb.ws_dir.join("custom_secret_sibling.txt"),
        sb.ws_dir.join("custom_secret.txt.bak"),
        sb.ws_dir.join("private_dir_sibling").join("ok.txt"),
    ];

    for target in allowed_targets {
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1011),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: target.clone(),
                },
            })
            .expect("allowed sibling decision");
        seq += 1;
        assert_eq!(
            res.rule_id,
            "allow-workspace-file-read",
            "Expected allow-workspace-file-read for {}",
            target.display()
        );
        assert!(res.decision.is_allowed());
    }

    // 3. Invalid or unresolvable explicit_deny_paths entry must fail closed (never silently skipped)
    let invalid_policies = vec![
        vec![sb.ws_dir.join("..").join("outside.txt")],
        vec![sb.ws_dir.join(":bad_stream")],
        vec![PathBuf::from(r"\\.\pipe\secret_pipe")],
        vec![PathBuf::from("nonexistent_relative_dir\\missing.txt")],
    ];

    for bad_pol in invalid_policies {
        {
            let mut pol = engine.policy().write().expect("write bad policy");
            pol.explicit_deny_paths = bad_pol;
        }
        let res = engine
            .authorize(&ToolAuthRequest {
                session_id: session.session_id().to_string(),
                sequence: seq,
                peer_pid: Some(1011),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: sb.ws_dir.join("src").join("lib.rs"),
                },
            })
            .expect("fail-closed explicit deny decision");
        seq += 1;
        assert_eq!(res.rule_id, "deny-explicit-path");
        assert!(!res.decision.is_allowed());
    }

    // 4. Prefix boundary unit checks: drive letters, verbatim-disk, UNC, verbatim-UNC
    use secretguard::tool_auth::path_starts_with_policy;
    use std::path::Path;
    assert!(path_starts_with_policy(
        Path::new(r"\\?\c:\ws\Secret.txt:ads"),
        Path::new(r"C:\ws\secret.txt")
    ));
    assert!(!path_starts_with_policy(
        Path::new(r"D:\ws\secret.txt"),
        Path::new(r"C:\ws\secret.txt")
    ));
    assert!(path_starts_with_policy(
        Path::new(r"\\?\UNC\Server\Share\dir\file.txt:stream"),
        Path::new(r"\\server\share\DIR")
    ));
    assert!(!path_starts_with_policy(
        Path::new(r"\\server2\share\dir\file.txt"),
        Path::new(r"\\server1\share\dir")
    ));
    assert!(!path_starts_with_policy(
        Path::new(r"\\server\share2\dir\file.txt"),
        Path::new(r"\\server\share1\dir")
    ));
}

#[cfg(not(windows))]
#[test]
fn test_tool_auth_explicit_deny_paths_posix_semantics_preserved() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_h1b_posix");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    let session = mgr
        .create_session(
            synthetic_agent(1012, TrustTier::Tier3Privileged),
            sb.ws_dir.clone(),
        )
        .expect("create session");

    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    let denied_file = sb.ws_dir.join("custom_secret.txt");
    let colon_sibling = sb.ws_dir.join("custom_secret.txt:tag");
    std::fs::write(&denied_file, "secret\n").expect("write denied");
    std::fs::write(&colon_sibling, "allowed posix colon file\n").expect("write colon sibling");

    {
        let mut pol = engine.policy().write().expect("write policy");
        pol.explicit_deny_paths = vec![denied_file.clone()];
    }

    let denied_res = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1012),
            expected_workspace: None,
            action: ToolAction::FileRead { path: denied_file },
        })
        .expect("denied posix file");
    assert_eq!(denied_res.rule_id, "deny-explicit-path");
    assert!(!denied_res.decision.is_allowed());

    let allowed_res = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(1012),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: colon_sibling,
            },
        })
        .expect("allowed posix colon sibling");
    assert_eq!(allowed_res.rule_id, "allow-workspace-file-read");
    assert!(allowed_res.decision.is_allowed());
}

#[test]
fn test_tool_auth_invalid_session_successful_audit_keeps_counter_zero() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_h2_ok");
    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);

    assert_eq!(engine.audit_failure_count(), 0);

    // 1. Unknown session
    let err_unknown = engine
        .authorize(&ToolAuthRequest {
            session_id: "sg_sess_nonexistent_123456".to_string(),
            sequence: 1,
            peer_pid: Some(1001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("note.txt"),
            },
        })
        .expect_err("unknown session must fail closed");
    assert_eq!(
        err_unknown,
        ToolAuthError::Session(AgentSessionError::UnknownSession)
    );

    // 2. Revoked session
    let sess = mgr
        .create_session(
            synthetic_agent(1002, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");
    mgr.revoke_session(sess.session_id(), "revoked for h2 test")
        .expect("revoke session");
    let err_revoked = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(1002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("note.txt"),
            },
        })
        .expect_err("revoked session must fail closed");
    assert_eq!(
        err_revoked,
        ToolAuthError::Session(AgentSessionError::SessionRevoked)
    );

    assert_eq!(engine.audit_failure_count(), 0);

    let ledger = AuditLedger::load(Some(&sb.audit_path)).expect("load healthy audit ledger");
    assert_eq!(ledger.records.len(), 2);
    assert!(ledger
        .records
        .iter()
        .all(|r| r.target_resource.contains("rule=deny-session-invalid")));
}

#[test]
fn test_tool_auth_invalid_session_audit_failure_counter_and_recovery() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_h2_fail_recover");
    std::fs::write(&sb.audit_path, "corrupted-json-line\n").expect("write corrupt audit");

    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    assert_eq!(engine.audit_failure_count(), 0);

    // 1. Unknown session with broken audit ledger -> still Session error, counter = 1
    let err1 = engine
        .authorize(&ToolAuthRequest {
            session_id: "sg_sess_invalid_alpha".to_string(),
            sequence: 1,
            peer_pid: Some(2001),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("a.txt"),
            },
        })
        .expect_err("invalid session must remain denied");
    assert_eq!(
        err1,
        ToolAuthError::Session(AgentSessionError::UnknownSession)
    );
    assert_eq!(engine.audit_failure_count(), 1);

    // 2. Revoked session with broken audit ledger -> still SessionRevoked, counter = 2
    let sess = mgr
        .create_session(
            synthetic_agent(2002, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");
    mgr.revoke_session(sess.session_id(), "revoked")
        .expect("revoke");
    let err2 = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(2002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("b.txt"),
            },
        })
        .expect_err("revoked session must remain denied");
    assert_eq!(
        err2,
        ToolAuthError::Session(AgentSessionError::SessionRevoked)
    );
    assert_eq!(engine.audit_failure_count(), 2);

    // 3. Repeated invalid-session failures -> counter increments accurately
    for seq in 1..=3 {
        let err = engine
            .authorize(&ToolAuthRequest {
                session_id: "sg_sess_invalid_repeat".to_string(),
                sequence: seq,
                peer_pid: Some(2003),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: sb.ws_dir.join("c.txt"),
                },
            })
            .expect_err("repeated invalid session must remain denied");
        assert_eq!(
            err,
            ToolAuthError::Session(AgentSessionError::UnknownSession)
        );
    }
    assert_eq!(engine.audit_failure_count(), 5);

    // 4. Audit recovery: remove corrupt ledger so audit recording succeeds again
    std::fs::remove_file(&sb.audit_path).expect("remove corrupt audit ledger");
    let err_recovered = engine
        .authorize(&ToolAuthRequest {
            session_id: "sg_sess_invalid_after_recovery".to_string(),
            sequence: 1,
            peer_pid: Some(2004),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("d.txt"),
            },
        })
        .expect_err("invalid session must still be denied after audit recovery");
    assert_eq!(
        err_recovered,
        ToolAuthError::Session(AgentSessionError::UnknownSession)
    );
    // Counter must remain at 5 after recovery
    assert_eq!(engine.audit_failure_count(), 5);

    let ledger = AuditLedger::load(Some(&sb.audit_path)).expect("load recovered ledger");
    assert_eq!(ledger.records.len(), 1);

    // 5. Subsequent audit failure increments from 5 -> 6
    std::fs::write(&sb.audit_path, "corrupted-again\n").expect("corrupt audit again");
    let err_again = engine
        .authorize(&ToolAuthRequest {
            session_id: "sg_sess_invalid_second_outage".to_string(),
            sequence: 2,
            peer_pid: Some(2005),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: sb.ws_dir.join("e.txt"),
            },
        })
        .expect_err("invalid session must remain denied");
    assert_eq!(
        err_again,
        ToolAuthError::Session(AgentSessionError::UnknownSession)
    );
    assert_eq!(engine.audit_failure_count(), 6);
}

#[test]
fn test_tool_auth_invalid_session_concurrent_audit_failures() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_h2_concurrent");
    std::fs::write(&sb.audit_path, "corrupted-json-line\n").expect("write corrupt audit");

    let (_mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    let engine = Arc::new(engine);
    let ws_dir = sb.ws_dir.clone();

    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let eng = Arc::clone(&engine);
        let ws = ws_dir.clone();
        handles.push(std::thread::spawn(move || {
            for iter in 1..=5u64 {
                let err = eng
                    .authorize(&ToolAuthRequest {
                        session_id: format!("sg_sess_concurrent_invalid_{}", tid),
                        sequence: iter,
                        peer_pid: Some(3000 + tid),
                        expected_workspace: None,
                        action: ToolAction::FileRead {
                            path: ws.join("file.txt"),
                        },
                    })
                    .expect_err("concurrent invalid session must fail closed");
                assert_eq!(
                    err,
                    ToolAuthError::Session(AgentSessionError::UnknownSession)
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("join thread");
    }

    assert_eq!(engine.audit_failure_count(), 40);
}

#[test]
fn test_shell_exec_relative_working_dir_and_cwd_isolation() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_shell_rel_wd");
    let sub_dir = sb.ws_dir.join("sub");
    let public_cwd = sb.ws_dir.join("other_cwd");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::create_dir_all(&public_cwd).unwrap();

    let escape_link = sb.ws_dir.join("escape_link");
    #[cfg(unix)]
    let link_ok = std::os::unix::fs::symlink(&sb.outside_dir, &escape_link).is_ok();
    #[cfg(windows)]
    let link_ok = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &escape_link.to_string_lossy(),
            &sb.outside_dir.to_string_lossy(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    let sess = mgr
        .create_session(
            synthetic_agent(7001, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");
    engine.set_session_capability(
        &sess.session_fingerprint,
        SessionCapability {
            allowed_shell_programs: vec!["cargo".to_string()],
            ..Default::default()
        },
    );

    // Move process CWD away from workspace root (into outside_dir)
    struct CwdGuard(PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }
    let _cwd = CwdGuard(std::env::current_dir().unwrap());
    std::env::set_current_dir(&sb.outside_dir).unwrap();

    // 1. Valid relative working_dir anchored to workspace_scope succeeds even when CWD is outside
    let r_ok = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(7001),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["test".to_string()],
                working_dir: Some(PathBuf::from("sub")),
            },
        })
        .expect("valid relative working_dir");
    assert!(r_ok.decision.is_allowed());

    // 2. Outside-workspace absolute working_dir denied
    let r_out = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(7001),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["test".to_string()],
                working_dir: Some(sb.outside_dir.clone()),
            },
        })
        .expect("outside working_dir");
    assert_eq!(r_out.rule_id, "deny-shell-workspace-escape");

    // 3. Traversal working_dir denied
    let r_trav = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 3,
            peer_pid: Some(7001),
            expected_workspace: None,
            action: ToolAction::ShellExec {
                program: "cargo".to_string(),
                args: vec!["test".to_string()],
                working_dir: Some(PathBuf::from("../outside")),
            },
        })
        .expect("traversal working_dir");
    assert_eq!(r_trav.rule_id, "deny-shell-workspace-escape");

    // 4. Symlink/junction working_dir denied
    if link_ok {
        let r_link = engine
            .authorize(&ToolAuthRequest {
                session_id: sess.session_id().to_string(),
                sequence: 4,
                peer_pid: Some(7001),
                expected_workspace: None,
                action: ToolAction::ShellExec {
                    program: "cargo".to_string(),
                    args: vec!["test".to_string()],
                    working_dir: Some(PathBuf::from("escape_link")),
                },
            })
            .expect("symlink working_dir");
        assert_eq!(r_link.rule_id, "deny-shell-workspace-escape");
    }
}

#[test]
fn test_explicit_deny_paths_relative_absolute_case_and_symlink_safety() {
    let _guard = TOOL_AUTH_ENV_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EnvSandbox::new("sg_ta_rel_explicit_deny");
    let rel_denied_dir = sb.ws_dir.join("RelDenied");
    let abs_denied_dir = sb.ws_dir.join("AbsDenied");
    let allowed_dir = sb.ws_dir.join("Allowed");
    std::fs::create_dir_all(&rel_denied_dir).unwrap();
    std::fs::create_dir_all(&abs_denied_dir).unwrap();
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::write(rel_denied_dir.join("secret.txt"), "rel-secret").unwrap();
    std::fs::write(abs_denied_dir.join("secret.txt"), "abs-secret").unwrap();
    std::fs::write(allowed_dir.join("ok.txt"), "ok").unwrap();

    let (mgr, engine) = setup_engine(&sb, SessionLimits::default(), false);
    {
        let mut pol = engine.policy().write().unwrap();
        pol.explicit_deny_paths = vec![PathBuf::from("RelDenied"), abs_denied_dir.clone()];
    }
    let sess = mgr
        .create_session(
            synthetic_agent(7002, TrustTier::Tier2StandardAgent),
            sb.ws_dir.clone(),
        )
        .expect("create session");
    engine.set_session_capability(
        &sess.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );

    // Move CWD outside workspace so relative deny entry would fail if anchored to CWD
    struct CwdGuard(PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }
    let _cwd = CwdGuard(std::env::current_dir().unwrap());
    std::env::set_current_dir(&sb.outside_dir).unwrap();

    // 1. Relative deny entry blocks RelDenied/secret.txt
    let r_rel = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(7002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: PathBuf::from("RelDenied/secret.txt"),
            },
        })
        .expect("relative deny");
    assert_eq!(r_rel.rule_id, "deny-explicit-path");
    assert!(!r_rel.decision.is_allowed());

    // 2. Absolute deny entry blocks AbsDenied/secret.txt
    let r_abs = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(7002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: abs_denied_dir.join("secret.txt"),
            },
        })
        .expect("abs deny");
    assert_eq!(r_abs.rule_id, "deny-explicit-path");

    // 3. Windows case variant of denied path is still denied
    #[cfg(windows)]
    {
        let upper_target = PathBuf::from(
            rel_denied_dir
                .join("SECRET.TXT")
                .to_string_lossy()
                .to_uppercase(),
        );
        let r_case = engine
            .authorize(&ToolAuthRequest {
                session_id: sess.session_id().to_string(),
                sequence: 3,
                peer_pid: Some(7002),
                expected_workspace: None,
                action: ToolAction::FileRead { path: upper_target },
            })
            .expect("case variant deny");
        assert_eq!(r_case.rule_id, "deny-explicit-path");
    }

    // 4. Allowed workspace file remains allowed
    let r_ok = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 4,
            peer_pid: Some(7002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: PathBuf::from("Allowed/ok.txt"),
            },
        })
        .expect("allowed file");
    assert!(r_ok.decision.is_allowed());

    // 5. Traversal in explicit_deny_paths fails closed even for Allowed/ok.txt
    {
        let mut pol = engine.policy().write().unwrap();
        pol.explicit_deny_paths.push(PathBuf::from("../outside"));
    }
    let r_fail_closed = engine
        .authorize(&ToolAuthRequest {
            session_id: sess.session_id().to_string(),
            sequence: 5,
            peer_pid: Some(7002),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: PathBuf::from("Allowed/ok.txt"),
            },
        })
        .expect("traversal deny policy fails closed");
    assert_eq!(r_fail_closed.rule_id, "deny-explicit-path");

    // 6. Symlink/junction entry in explicit_deny_paths blocks access to the resolved target
    let link_target_dir = sb.ws_dir.join("LinkTargetDenied");
    std::fs::create_dir_all(&link_target_dir).unwrap();
    std::fs::write(link_target_dir.join("secret.txt"), "link-denied-secret").unwrap();
    let deny_link = sb.ws_dir.join("deny_link");
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&link_target_dir, &deny_link).is_ok();
    #[cfg(windows)]
    let link_created = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &deny_link.to_string_lossy(),
            &link_target_dir.to_string_lossy(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if link_created {
        {
            let mut pol = engine.policy().write().unwrap();
            pol.explicit_deny_paths = vec![PathBuf::from("deny_link")];
        }
        let r_sym_target = engine
            .authorize(&ToolAuthRequest {
                session_id: sess.session_id().to_string(),
                sequence: 6,
                peer_pid: Some(7002),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: link_target_dir.join("secret.txt"),
                },
            })
            .expect("symlink explicit deny blocks resolved target");
        assert_eq!(r_sym_target.rule_id, "deny-explicit-path");

        let r_sym_link = engine
            .authorize(&ToolAuthRequest {
                session_id: sess.session_id().to_string(),
                sequence: 7,
                peer_pid: Some(7002),
                expected_workspace: None,
                action: ToolAction::FileRead {
                    path: PathBuf::from("deny_link/secret.txt"),
                },
            })
            .expect("symlink explicit deny blocks link path");
        assert_eq!(r_sym_link.rule_id, "deny-explicit-path");
    }
}
