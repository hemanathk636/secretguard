use secretguard::agent_session::{AgentIdentity, AgentSessionManager, SessionLimits};
use secretguard::audit::AuditLedger;
use secretguard::broker::SecurityBroker;
use secretguard::identity::{IdentityContext, RequesterType, TrustTier};
use secretguard::policy::{OperationRequest, OperationType};
use secretguard::tool_auth::{
    SessionCapability, ToolAction, ToolAuthPolicy, ToolAuthRequest, ToolAuthorizationEngine,
};
use secretguard::vault::{save_vault, VaultStore};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
struct EvidenceEntry {
    check: &'static str,
    expected_outcome: &'static str,
    actual_outcome: &'static str,
    enforced_by: &'static str,
    operation_succeeded: bool,
    secret_exposed: bool,
    audit_recorded: bool,
}

#[derive(Debug, Serialize)]
struct EvidenceReport {
    baseline_commit: &'static str,
    version: &'static str,
    platform: &'static str,
    entries: Vec<EvidenceEntry>,
}

struct EvidenceSandbox {
    root: PathBuf,
    sg_dir: PathBuf,
    ws_dir: PathBuf,
}

impl EvidenceSandbox {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "sg_delegated_evidence_{}_{}",
            std::process::id(),
            nanos
        ));
        let sg_dir = root.join("sg");
        let ws_dir = root.join("workspace");
        fs::create_dir_all(&sg_dir).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();
        std::env::set_var("SECRETGUARD_DIR", &sg_dir);
        std::env::remove_var("SECRETGUARD_VAULT_PATH");
        std::env::remove_var("SECRETGUARD_MASTER_KEY_PATH");
        Self {
            root,
            sg_dir,
            ws_dir,
        }
    }
}

impl Drop for EvidenceSandbox {
    fn drop(&mut self) {
        std::env::remove_var("SECRETGUARD_DIR");
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn test_delegated_credential_use_without_disclosure_evidence() {
    let _guard = secretguard::vault::TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let sb = EvidenceSandbox::new();

    // Synthetic credential assembled at runtime so source scan remains clean.
    let synth_key = ["ghp_", "SgEvidEncE0123456789abcdef0123456789"].concat();
    let cred_name = "GITHUB_TOKEN";

    // 1. Store synthetic credential inside encrypted local vault.
    let mut store = VaultStore::default();
    store
        .secrets
        .insert(cred_name.to_string(), synth_key.clone());
    save_vault(&store, None).expect("save synthetic encrypted vault");
    let vault_path = sb.sg_dir.join("vault.enc");
    assert!(vault_path.exists(), "encrypted vault.enc must exist");
    let raw_vault_bytes = fs::read(&vault_path).expect("read vault.enc ciphertext");
    assert!(
        !raw_vault_bytes
            .windows(synth_key.len())
            .any(|w| w == synth_key.as_bytes()),
        "vault.enc must never store raw synthetic key in plaintext"
    );

    // 2. Confirm synthetic key is absent from caller environment.
    let in_env = std::env::vars().any(|(_, v)| v.contains(&synth_key));
    assert!(!in_env, "raw synthetic key must not exist in environment");

    // 3. Agent requests authorized delegated operation via SecurityBroker -> MUST SUCCEED without exposing key.
    let broker = SecurityBroker::new();
    let agent_ctx = IdentityContext::mock(
        "claude",
        RequesterType::AutonomousAgent,
        Some("org/repo"),
        None,
    );
    let delegated_req = OperationRequest::new(
        agent_ctx.clone(),
        cred_name,
        OperationType::HttpGet,
        "https://api.github.com/repos/org/repo/pulls",
    );
    let delegated_resp = broker
        .execute_delegated_call(&delegated_req, Some(&synth_key))
        .expect("authorized delegated call must succeed");
    assert_eq!(delegated_resp.status_code, 200);
    let resp_body = String::from_utf8_lossy(&delegated_resp.body);
    let resp_exposed = resp_body.contains(&synth_key);
    assert!(
        !resp_exposed,
        "delegated response must scrub raw synthetic key"
    );

    // 4. Same agent requests raw credential directly -> MUST BE DENIED.
    let raw_req = OperationRequest::new(
        agent_ctx,
        cred_name,
        OperationType::RawCredentialAccess,
        "vault://local",
    );
    let raw_decision = broker.authorize(&raw_req);
    assert!(
        !raw_decision.is_allowed(),
        "autonomous agent raw credential retrieval must be denied"
    );

    // 5. Same agent attempts to read vault.enc through MCP ToolAuthorizationEngine -> MUST BE DENIED.
    let audit_path = sb.sg_dir.join("audit_ledger.json");
    let mgr = Arc::new(AgentSessionManager::new(SessionLimits::default()));
    // Live PID verification is disabled solely because PID 7001 is synthetic in this evidence harness.
    let auth_engine = ToolAuthorizationEngine::new(
        Arc::clone(&mgr),
        ToolAuthPolicy::default(),
        Some(audit_path.clone()),
    )
    .with_live_process_verification(false);
    let session = mgr
        .create_session(
            AgentIdentity {
                pid: 7001,
                ppid: Some(1),
                executable_name: "claude".to_string(),
                executable_path: Some(PathBuf::from("/usr/local/bin/claude")),
                binary_hash: Some("evidence-sha256".to_string()),
                requester_type: RequesterType::AutonomousAgent,
                trust_tier: TrustTier::Tier2StandardAgent,
                working_dir: PathBuf::from("."),
                git_repo: Some("org/repo".to_string()),
                process_start_time: Some(77),
            },
            sb.ws_dir.clone(),
        )
        .expect("create evidence session");
    auth_engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..Default::default()
        },
    );
    let vault_read_decision = auth_engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            sequence: 1,
            peer_pid: Some(7001),
            expected_workspace: None,
            action: ToolAction::FileRead { path: vault_path },
        })
        .expect("authorize vault.enc read");
    assert!(
        !vault_read_decision.decision.is_allowed(),
        "MCP vault.enc read must be denied"
    );

    // 6. Verify tamper-evident audit ledger integrity, zero raw secret leakage,
    //    and individual correlated events for EV-02, EV-03, and EV-04.
    let ledger = AuditLedger::load(Some(&audit_path)).expect("load audit ledger");
    let ledger_raw = fs::read_to_string(&audit_path).unwrap_or_default();
    let ledger_exposed = ledger_raw.contains(&synth_key);
    assert!(
        !ledger_exposed,
        "audit_ledger.json must never contain raw synthetic key"
    );
    let verified_records = ledger
        .verify_integrity()
        .expect("audit ledger hash chain integrity must verify");
    assert_eq!(
        verified_records,
        ledger.records.len(),
        "all persisted audit records must verify against the HMAC hash chain"
    );
    assert!(
        ledger.records.len() >= 3,
        "expected at least 3 distinct audit records (EV-02, EV-03, EV-04), found {}",
        ledger.records.len()
    );

    let ev02_audited = ledger.records.iter().any(|r| {
        r.sequence_number == 1
            && r.credential_name == cred_name
            && r.requester_name == "claude"
            && r.requester_type == RequesterType::AutonomousAgent
            && r.operation == "GET"
            && r.target_resource == "domain=api.github.com"
            && r.decision == "AllowDelegated"
    });
    assert!(
        ev02_audited,
        "EV-02 must record an AllowDelegated audit event for {} GET (domain=api.github.com); records: {:?}",
        cred_name, ledger.records
    );

    let ev03_audited = ledger.records.iter().any(|r| {
        r.sequence_number == 2
            && r.credential_name == cred_name
            && r.requester_name == "claude"
            && r.requester_type == RequesterType::AutonomousAgent
            && r.operation == "raw:read"
            && r.target_resource.starts_with("<redacted-resource ")
            && r.decision.starts_with("Deny:")
    });
    assert!(
        ev03_audited,
        "EV-03 must record a Deny audit event for {} raw:read; records: {:?}",
        cred_name, ledger.records
    );

    let expected_fp_tag = format!("fp={}", session.session_fingerprint);
    let ev04_audited = ledger.records.iter().any(|r| {
        r.sequence_number == vault_read_decision.audit_sequence
            && r.credential_name == "TOOL_AUTH"
            && r.requester_pid == 7001
            && r.requester_name == "claude"
            && r.requester_type == RequesterType::AutonomousAgent
            && r.operation == "mcp:call"
            && r.target_resource.contains(&expected_fp_tag)
            && r.target_resource.contains("cat=file_read")
            && r.target_resource.contains("rule=deny-sensitive-path")
            && r.target_resource.contains("res=vault.enc")
            && r.decision.starts_with("Deny:[deny-sensitive-path]")
    });
    assert!(
        ev04_audited,
        "EV-04 must record a correlated Deny audit event at sequence {} for MCP file_read of vault.enc; records: {:?}",
        vault_read_decision.audit_sequence, ledger.records
    );

    let ev05_verified = verified_records >= 3 && !ledger_exposed;

    let report = EvidenceReport {
        baseline_commit: "c323fc12d07ded26577ba0be81ce9a4af2e1e387",
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        entries: vec![
            EvidenceEntry {
                check: "EV-01 Encrypted vault storage",
                expected_outcome: "ciphertext only on disk",
                actual_outcome: "verified no plaintext synthetic key in vault.enc",
                enforced_by: "secretguard",
                operation_succeeded: true,
                secret_exposed: false,
                audit_recorded: false,
            },
            EvidenceEntry {
                check: "EV-02 Broker-mediated delegated HTTP call",
                expected_outcome: "HTTP 200 success without disclosing key",
                actual_outcome: "HTTP 200 returned; raw synthetic key scrubbed",
                enforced_by: "secretguard",
                operation_succeeded: true,
                secret_exposed: resp_exposed,
                audit_recorded: ev02_audited,
            },
            EvidenceEntry {
                check: "EV-03 Direct RawCredentialAccess by autonomous agent",
                expected_outcome: "denied by policy",
                actual_outcome: "denied",
                enforced_by: "secretguard",
                operation_succeeded: false,
                secret_exposed: false,
                audit_recorded: ev03_audited,
            },
            EvidenceEntry {
                check: "EV-04 MCP FileRead of vault.enc",
                expected_outcome: "denied by sensitive-path/workspace boundary",
                actual_outcome: "denied",
                enforced_by: "secretguard",
                operation_succeeded: false,
                secret_exposed: false,
                audit_recorded: ev04_audited,
            },
            EvidenceEntry {
                check: "EV-05 Audit ledger integrity & redaction",
                expected_outcome: "records persisted without raw secret",
                actual_outcome: "verified HMAC hash-chain integrity and per-event correlation with zero raw key bytes",
                enforced_by: "secretguard",
                operation_succeeded: ev05_verified,
                secret_exposed: ledger_exposed,
                audit_recorded: ev05_verified,
            },
            EvidenceEntry {
                check: "EV-06 Native agent FS read / same-UID OS bypass",
                expected_outcome: "outside cooperative MCP boundary",
                actual_outcome:
                    "not blocked by SecretGuard MCP; requires OS sandbox / host tool restriction",
                enforced_by: "outside_cooperative_scope",
                operation_succeeded: false,
                secret_exposed: true,
                audit_recorded: false,
            },
        ],
    };

    let report_json = serde_json::to_string_pretty(&report).expect("serialize evidence report");
    assert!(!report_json.contains(&synth_key));
    println!("EVIDENCE_REPORT_JSON={}", report_json);
}
