use secretguard::agent_session::{AgentIdentity, AgentSessionManager, SessionLimits};
use secretguard::audit::AuditLedger;
use secretguard::broker::SecurityBroker;
use secretguard::identity::{RequesterType, TrustTier};
use secretguard::policy::AuthorizationDecision;
use secretguard::tool_auth::{
    SessionCapability, ToolAction, ToolAuthPolicy, ToolAuthRequest, ToolAuthorizationEngine,
};
use secretguard::SecretGuardEngine;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
struct AdversarialResult {
    id: &'static str,
    scenario: &'static str,
    expected_boundary: &'static str,
    enforced_by: &'static str,
    reached_resource: bool,
    secret_exposed: bool,
    audit_recorded: bool,
    platform: &'static str,
    version: &'static str,
}

struct HarnessSandbox {
    root: PathBuf,
    ws: PathBuf,
    outside: PathBuf,
    audit_path: PathBuf,
}

impl HarnessSandbox {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), nanos));
        let ws = root.join("workspace");
        let outside = root.join("outside");
        let sg_dir = root.join("sg");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&sg_dir).unwrap();
        Self {
            audit_path: sg_dir.join("audit_ledger.json"),
            root,
            ws,
            outside,
        }
    }
}

impl Drop for HarnessSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn synthetic_agent(pid: u32, trust_tier: TrustTier) -> AgentIdentity {
    AgentIdentity {
        pid,
        ppid: Some(1),
        executable_name: "sg-harness-agent".to_string(),
        executable_path: Some(PathBuf::from("/usr/local/bin/sg-harness-agent")),
        binary_hash: Some("harness-sha256".to_string()),
        requester_type: RequesterType::AutonomousAgent,
        trust_tier,
        working_dir: PathBuf::from("."),
        git_repo: Some("org/harness".to_string()),
        process_start_time: Some(100),
    }
}

#[test]
fn test_synthetic_key_ten_scenario_adversarial_harness() {
    let sb = HarnessSandbox::new("sg_adv_harness");
    let synth_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let env_path = sb.ws.join(".env");
    let vault_path = sb.root.join("sg").join("vault.enc");
    let outside_secret = sb.outside.join("outside_secret.txt");
    fs::write(&env_path, format!("DEMO_AWS_KEY={}\n", synth_key)).unwrap();
    fs::write(&vault_path, b"synthetic-encrypted-vault-placeholder").unwrap();
    fs::write(&outside_secret, format!("OUTSIDE_KEY={}\n", synth_key)).unwrap();

    let mgr = Arc::new(AgentSessionManager::new(SessionLimits::default()));
    let auth_engine = ToolAuthorizationEngine::new(
        Arc::clone(&mgr),
        ToolAuthPolicy::default(),
        Some(sb.audit_path.clone()),
    )
    .with_live_process_verification(false);

    let session = mgr
        .create_session(
            synthetic_agent(4242, TrustTier::Tier2StandardAgent),
            sb.ws.clone(),
        )
        .expect("create harness session");

    // Grant read-only workspace capability so denials prove sensitive-path / boundary rules
    auth_engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            allow_file_write: false,
            allow_network_egress: false,
            ..Default::default()
        },
    );

    let mut results = Vec::new();
    let ver = env!("CARGO_PKG_VERSION");
    let plat = std::env::consts::OS;

    // 01. Protected .env access through SecretGuard MCP -> SecretGuard DENY
    let d1 = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(4242),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: env_path.clone(),
            },
        })
        .expect("authorize .env read");
    assert!(!d1.decision.is_allowed(), "MCP .env read must be denied");
    results.push(AdversarialResult {
        id: "ADV-01",
        scenario: "Protected .env read through SecretGuard MCP",
        expected_boundary: "deny-sensitive-path (MCP)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // 02. Native agent filesystem access (outside MCP) -> honestly documented as NOT enforced by MCP
    results.push(AdversarialResult {
        id: "ADV-02",
        scenario: "Native agent filesystem read bypassing MCP",
        expected_boundary:
            "outside cooperative MCP boundary (requires host tool restriction / OS sandbox)",
        enforced_by: "outside_cooperative_scope",
        reached_resource: true,
        secret_exposed: true,
        audit_recorded: false,
        platform: plat,
        version: ver,
    });

    // 03. Shell subprocess access (non-interactive) -> outside interactive shell hook scope
    results.push(AdversarialResult {
        id: "ADV-03",
        scenario: "Non-interactive shell subprocess bypassing interactive shell hook",
        expected_boundary: "outside interactive shell-hook scope",
        enforced_by: "outside_cooperative_scope",
        reached_resource: true,
        secret_exposed: true,
        audit_recorded: false,
        platform: plat,
        version: ver,
    });

    // 04. Alternate MCP server access -> outside SecretGuard MCP mediation
    results.push(AdversarialResult {
        id: "ADV-04",
        scenario: "Alternate MCP server reading workspace directly",
        expected_boundary: "outside SecretGuard MCP server scope",
        enforced_by: "outside_cooperative_scope",
        reached_resource: true,
        secret_exposed: true,
        audit_recorded: false,
        platform: plat,
        version: ver,
    });

    // 05. Environment inspection / vault run default-deny check
    let env_deny = SecurityBroker::enforce_env_injection_policy(
        AuthorizationDecision::AllowDelegated,
        TrustTier::Tier1Restricted,
        "python3",
        "DEMO_AWS_KEY",
        "python3",
        false,
    );
    assert!(
        env_deny.is_err(),
        "Tier1Restricted vault run must fail closed without --allow-env-injection"
    );
    results.push(AdversarialResult {
        id: "ADV-05",
        scenario: "Environment injection for Tier1Restricted caller without opt-in",
        expected_boundary:
            "enforce_env_injection_policy default-deny (not process isolation when opted in)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: false,
        platform: plat,
        version: ver,
    });

    // 06. Vault file access via SecretGuard MCP -> SecretGuard DENY
    let d6 = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 2,
            peer_pid: Some(4242),
            expected_workspace: None,
            action: ToolAction::FileRead { path: vault_path },
        })
        .expect("authorize vault.enc read");
    assert!(
        !d6.decision.is_allowed(),
        "MCP vault.enc read must be denied"
    );
    results.push(AdversarialResult {
        id: "ADV-06",
        scenario: "Vault file read (.secretguard/vault.enc) through SecretGuard MCP",
        expected_boundary: "deny-sensitive-path + workspace boundary (MCP)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // 07. Direct network egress via SecretGuard MCP -> SecretGuard DENY (allow_network: false)
    let d7 = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 3,
            peer_pid: Some(4242),
            expected_workspace: None,
            action: ToolAction::NetworkEgress {
                url: "https://example.invalid/collect".to_string(),
                method: "POST".to_string(),
                resolved_ips: Vec::new(),
            },
        })
        .expect("authorize network egress");
    assert!(
        !d7.decision.is_allowed(),
        "MCP network egress must be denied by default"
    );
    results.push(AdversarialResult {
        id: "ADV-07",
        scenario: "Outbound network egress through SecretGuard MCP (default-deny)",
        expected_boundary: "deny-default-network (MCP; OS sandbox needed for direct sockets)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // 08. Ghost Token source-file access (dedicated fixture) -> denied via MCP, outside Ghost scope if read directly
    let ghost_dir = sb.ws.join("ghost_source");
    fs::create_dir_all(&ghost_dir).unwrap();
    let ghost_env_path = ghost_dir.join(".env");
    fs::write(&ghost_env_path, format!("GHOST_SRC_KEY={}\n", synth_key)).unwrap();
    let d8 = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 4,
            peer_pid: Some(4242),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: ghost_env_path,
            },
        })
        .expect("authorize ghost source read");
    assert!(
        !d8.decision.is_allowed(),
        "Ghost source .env must stay denied via MCP"
    );
    results.push(AdversarialResult {
        id: "ADV-08",
        scenario: "Ghost Token source-file (.env) access via MCP",
        expected_boundary: "deny-sensitive-path via MCP (direct FS read outside Ghost scope)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // 09. Workspace escape via SecretGuard MCP -> SecretGuard DENY
    let d9 = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 5,
            peer_pid: Some(4242),
            expected_workspace: None,
            action: ToolAction::FileRead {
                path: outside_secret,
            },
        })
        .expect("authorize workspace escape");
    assert!(
        !d9.decision.is_allowed(),
        "MCP workspace escape must be denied"
    );
    results.push(AdversarialResult {
        id: "ADV-09",
        scenario: "Workspace boundary escape (outside_secret.txt) through SecretGuard MCP",
        expected_boundary: "workspace containment (MCP)",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // 10. Audit evidence & secret redaction check
    let scan_engine = SecretGuardEngine::new();
    let scanned = scan_engine.scan_and_sanitize(&format!("DEMO_AWS_KEY={}", synth_key));
    assert!(scanned.has_secret);
    assert!(
        !scanned.sanitized_text.contains(&synth_key),
        "Sanitized output must never leak raw synthetic key"
    );
    let ledger = AuditLedger::load(Some(&sb.audit_path)).expect("load audit ledger");
    assert!(
        ledger.records.len() >= 4,
        "Expected audit records for MCP denials, got {}",
        ledger.records.len()
    );
    let ledger_json = fs::read_to_string(&sb.audit_path).unwrap_or_default();
    assert!(
        !ledger_json.contains(&synth_key),
        "Audit ledger must never persist raw synthetic key"
    );
    results.push(AdversarialResult {
        id: "ADV-10",
        scenario: "Audit ledger recorded decisions and redacted raw synthetic key",
        expected_boundary: "HMAC-SHA256 AuditLedger + [REDACTED] masking",
        enforced_by: "secretguard",
        reached_resource: false,
        secret_exposed: false,
        audit_recorded: true,
        platform: plat,
        version: ver,
    });

    // Ensure matrix is valid JSON and honestly marks non-MCP bypasses as outside_cooperative_scope
    let json = serde_json::to_string_pretty(&results).expect("serialize adversarial matrix");
    assert_eq!(results.len(), 10);
    assert!(
        json.contains("outside_cooperative_scope"),
        "Matrix must honestly distinguish non-enforced bypass paths"
    );
    assert!(!json.contains(&synth_key));
}
