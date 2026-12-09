use secretguard::agent_session::{
    AgentIdentity, AgentSessionManager, SessionLimits, SessionValidationContext,
};
use secretguard::audit::AuditLedger;
use secretguard::dashboard::{get_audit_integrity_status, AuditIntegrityState};
use secretguard::identity::IdentityContext;
use secretguard::ipc::{IpcMessage, IpcServer};
use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
use secretguard::policy::{AuthorizationDecision, OperationRequest, OperationType};
use secretguard::tool_auth::SessionCapability;
use secretguard::vault::TERMINAL_INPUT_LOCK;
use secretguard::SecretGuardEngine;
use std::ffi::OsString;
use std::fs;
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, MutexGuard};
use std::thread;

struct EnvRestore {
    prev_ci: Option<OsString>,
    prev_sg_dir: Option<OsString>,
}

impl EnvRestore {
    fn capture_and_apply(sg_dir: Option<&Path>, ci_val: Option<&str>) -> Self {
        let prev_ci = std::env::var_os("CI");
        let prev_sg_dir = std::env::var_os("SECRETGUARD_DIR");
        if let Some(dir) = sg_dir {
            std::env::set_var("SECRETGUARD_DIR", dir);
        }
        if let Some(ci) = ci_val {
            std::env::set_var("CI", ci);
        }
        Self {
            prev_ci,
            prev_sg_dir,
        }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        match &self.prev_ci {
            Some(v) => std::env::set_var("CI", v),
            None => std::env::remove_var("CI"),
        }
        match &self.prev_sg_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
    }
}

/// Holds `TERMINAL_INPUT_LOCK` across environment mutation and restoration.
/// Field declaration order guarantees `restore` drops (restoring `CI` and
/// `SECRETGUARD_DIR`) before `_lock` releases `TERMINAL_INPUT_LOCK`, including
/// during panic unwinding.
struct ScopedEnvGuard {
    restore: EnvRestore,
    _lock: MutexGuard<'static, ()>,
}

impl ScopedEnvGuard {
    fn acquire(sg_dir: Option<&Path>, ci_val: Option<&str>) -> Self {
        let lock = TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let restore = EnvRestore::capture_and_apply(sg_dir, ci_val);
        Self {
            restore,
            _lock: lock,
        }
    }
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sg_p18_4_{}_{}_{}", tag, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn synthetic_openai_key() -> String {
    format!(
        "{}{}",
        "sk-proj-", "ConcStressKey1234567890abcdef1234567890"
    )
}

#[test]
fn test_phase18_4_audit_concurrent_read_write_replace_stress() {
    let dir = temp_test_dir("audit_rw");
    let _env = ScopedEnvGuard::acquire(Some(&dir), None);
    let ledger_path = dir.join("audit_ledger.json");

    let writers = 6usize;
    let writes_each = 8usize;
    let readers = 6usize;
    let reads_each = 12usize;

    // Seed 1 initial record so readers never hit NotInitialized
    let seed_req = OperationRequest::new(
        IdentityContext::current(),
        "SYNTH_SEED_KEY",
        OperationType::HttpGet,
        "https://api.github.com/repos/org/repo",
    );
    AuditLedger::append_decision_atomic(
        &seed_req,
        &AuthorizationDecision::AllowDelegated,
        Some(&ledger_path),
    )
    .expect("seed audit ledger");

    let barrier = Arc::new(Barrier::new(writers + readers));
    let mut handles = Vec::with_capacity(writers + readers);

    for w in 0..writers {
        let b = Arc::clone(&barrier);
        let lp = ledger_path.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0..writes_each {
                let target = format!("https://api.github.com/repos/org/repo/{}/{}", w, i);
                let req = OperationRequest::new(
                    IdentityContext::current(),
                    "SYNTH_KEY",
                    OperationType::HttpGet,
                    &target,
                );
                AuditLedger::append_decision_atomic(
                    &req,
                    &AuthorizationDecision::AllowDelegated,
                    Some(&lp),
                )
                .expect(
                    "concurrent append_decision_atomic must succeed without ReplaceFileW error 32",
                );
            }
        }));
    }

    for _ in 0..readers {
        let b = Arc::clone(&barrier);
        let lp = ledger_path.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..reads_each {
                let status = get_audit_integrity_status(Some(&lp));
                assert_eq!(
                    status.state,
                    AuditIntegrityState::Verified,
                    "concurrent audit read must remain Verified, got {:?}",
                    status
                );
                assert!(status.record_count.unwrap_or(0) >= 1);
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }

    let final_ledger = AuditLedger::load(Some(&ledger_path)).expect("load final ledger");
    let count = final_ledger.verify_integrity().expect("verify final chain");
    assert_eq!(count, 1 + writers * writes_each);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_4_ipc_agent_session_and_mcp_concurrency() {
    let dir = temp_test_dir("ipc_mcp");
    let ws = dir.join("workspace");
    let sg_dir = dir.join("sg_state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();
    fs::write(ws.join("safe.txt"), "hello").unwrap();
    fs::write(ws.join(".env"), format!("KEY={}", synthetic_openai_key())).unwrap();
    let _env = ScopedEnvGuard::acquire(Some(&sg_dir), Some("1"));

    // 1. Concurrent IPC authentications against a shared IpcServer
    let ipc_server = Arc::new(IpcServer::new());
    let token = ipc_server.expected_token.clone();
    let self_pid = std::process::id();
    let barrier = Arc::new(Barrier::new(6));
    let mut ipc_handles = Vec::new();
    for t in 0..6 {
        let srv = Arc::clone(&ipc_server);
        let tok = token.clone();
        let b = Arc::clone(&barrier);
        ipc_handles.push(thread::spawn(move || {
            b.wait();
            let msg = IpcMessage::Authenticate {
                token: tok,
                client_name: format!("secretguard-worker-{}", t),
                pid: self_pid,
            };
            let resp = srv.handle_message_with_peer(&msg, Some(self_pid));
            match resp {
                IpcMessage::AuthenticateResponse { authenticated, .. } => {
                    assert!(authenticated, "self auth must succeed");
                }
                other => panic!("unexpected IPC response: {:?}", other),
            }
        }));
    }
    for h in ipc_handles {
        h.join().expect("ipc thread join");
    }

    // 2. Concurrent AgentSessionManager create / validate / revoke lifecycle
    let mgr = Arc::new(AgentSessionManager::new(SessionLimits {
        max_active_sessions: 128,
        ..SessionLimits::default()
    }));
    let sess_barrier = Arc::new(Barrier::new(6));
    let mut sess_handles = Vec::new();
    for _ in 0..6 {
        let m = Arc::clone(&mgr);
        let b = Arc::clone(&sess_barrier);
        let ws_p = ws.clone();
        sess_handles.push(thread::spawn(move || {
            b.wait();
            let ident = AgentIdentity::from_identity_context(&IdentityContext::current());
            let sess = m.create_session(ident, ws_p).expect("create session");
            let sid = sess.session_id().to_string();
            let ctx1 = SessionValidationContext {
                observed_peer_pid: Some(self_pid),
                sequence: Some(1),
                ..SessionValidationContext::default()
            };
            m.validate_session(&sid, &ctx1).expect("seq 1 valid");
            m.revoke_session(&sid, "concurrency-test")
                .expect("revoke session");
            let ctx2 = SessionValidationContext {
                observed_peer_pid: Some(self_pid),
                sequence: Some(2),
                ..SessionValidationContext::default()
            };
            assert!(
                m.validate_session(&sid, &ctx2).is_err(),
                "revoked session must fail closed"
            );
        }));
    }
    for h in sess_handles {
        h.join().expect("session thread join");
    }

    // 3. Concurrent MCP gateway streams sharing one SecretGuardEngine and workspace
    let engine = Arc::new(SecretGuardEngine::new());
    let mcp_barrier = Arc::new(Barrier::new(4));
    let mut mcp_handles = Vec::new();
    for _ in 0..4 {
        let eng = Arc::clone(&engine);
        let ws_p = ws.clone();
        let b = Arc::clone(&mcp_barrier);
        mcp_handles.push(thread::spawn(move || {
            b.wait();
            let cap = SessionCapability {
                allow_file_read: true,
                allow_file_write: false,
                ..SessionCapability::default()
            };
            let st = McpGatewayState::try_new_with_config(Some(ws_p.clone()), Some(cap))
                .expect("mcp state");
            let reqs = format!(
                "{}\n{}\n",
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws_p.join("safe.txt") } }
                }),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws_p.join(".env") } }
                })
            );
            let mut out = Vec::new();
            run_mcp_server_with_state(&eng, Cursor::new(reqs.into_bytes()), &mut out, &st);
            let text = String::from_utf8(out).expect("utf8 mcp out");
            let lines: Vec<serde_json::Value> = text
                .lines()
                .map(|l| serde_json::from_str(l).expect("valid json"))
                .collect();
            assert_eq!(lines.len(), 2);
            assert_eq!(
                lines[0]["result"]["isError"], false,
                "unexpected error on safe.txt: {:?}",
                lines[0]
            );
            assert_eq!(
                lines[1]["result"]["isError"], true,
                "expected deny on .env: {:?}",
                lines[1]
            );
        }));
    }
    for h in mcp_handles {
        h.join().expect("mcp thread join");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_4_env_guard_restores_on_normal_exit() {
    let dir = temp_test_dir("env_normal");
    let (orig_ci, orig_sg) = {
        let guard = ScopedEnvGuard::acquire(Some(&dir), Some("1"));
        assert_eq!(std::env::var_os("CI"), Some(OsString::from("1")));
        assert_eq!(
            std::env::var_os("SECRETGUARD_DIR"),
            Some(dir.as_os_str().to_os_string())
        );
        (
            guard.restore.prev_ci.clone(),
            guard.restore.prev_sg_dir.clone(),
        )
    };

    // Re-acquire the lock and verify both variables were restored before lock release.
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    assert_eq!(std::env::var_os("CI"), orig_ci);
    assert_eq!(std::env::var_os("SECRETGUARD_DIR"), orig_sg);

    // Also verify unset -> set -> unset and set -> overwritten -> restored under the lock.
    let _outer = EnvRestore::capture_and_apply(None, None);
    std::env::remove_var("CI");
    std::env::remove_var("SECRETGUARD_DIR");
    {
        let _inner = EnvRestore::capture_and_apply(Some(&dir), Some("1"));
        assert_eq!(std::env::var_os("CI"), Some(OsString::from("1")));
        assert_eq!(
            std::env::var_os("SECRETGUARD_DIR"),
            Some(dir.as_os_str().to_os_string())
        );
    }
    assert_eq!(std::env::var_os("CI"), None);
    assert_eq!(std::env::var_os("SECRETGUARD_DIR"), None);

    std::env::set_var("CI", "orig-ci");
    std::env::set_var("SECRETGUARD_DIR", &dir);
    let alt_dir = dir.join("alt");
    {
        let _inner = EnvRestore::capture_and_apply(Some(&alt_dir), Some("override-ci"));
        assert_eq!(std::env::var_os("CI"), Some(OsString::from("override-ci")));
        assert_eq!(
            std::env::var_os("SECRETGUARD_DIR"),
            Some(alt_dir.as_os_str().to_os_string())
        );
    }
    assert_eq!(std::env::var_os("CI"), Some(OsString::from("orig-ci")));
    assert_eq!(
        std::env::var_os("SECRETGUARD_DIR"),
        Some(dir.as_os_str().to_os_string())
    );
    drop(_outer);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_4_env_guard_restores_on_panic_unwind() {
    let dir = temp_test_dir("env_panic");
    let (orig_ci, orig_sg) = {
        let _lock = TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (std::env::var_os("CI"), std::env::var_os("SECRETGUARD_DIR"))
    };

    let res = catch_unwind(AssertUnwindSafe(|| {
        let _guard = ScopedEnvGuard::acquire(Some(&dir), Some("1"));
        assert_eq!(std::env::var_os("CI"), Some(OsString::from("1")));
        assert_eq!(
            std::env::var_os("SECRETGUARD_DIR"),
            Some(dir.as_os_str().to_os_string())
        );
        panic!("simulated panic while holding ScopedEnvGuard");
    }));
    assert!(res.is_err(), "panic must propagate to catch_unwind");

    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    assert_eq!(std::env::var_os("CI"), orig_ci);
    assert_eq!(std::env::var_os("SECRETGUARD_DIR"), orig_sg);

    let _ = fs::remove_dir_all(&dir);
}
