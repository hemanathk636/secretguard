use secretguard::agent_session::{AgentIdentity, AgentSessionManager, SessionLimits};
use secretguard::audit::AuditLedger;
use secretguard::dashboard::{get_audit_integrity_status, AuditIntegrityState};
use secretguard::identity::IdentityContext;
use secretguard::ipc::{send_ipc_request, IpcMessage, IpcServer};
use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
use secretguard::tool_auth::{
    SessionCapability, ToolAction, ToolAuthDecision, ToolAuthError, ToolAuthPolicy,
    ToolAuthRequest, ToolAuthorizationEngine,
};
use secretguard::vault::TERMINAL_INPUT_LOCK;
use secretguard::SecretGuardEngine;
use std::ffi::OsString;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ScopedEnvGuard {
    prev_ci: Option<OsString>,
    prev_sg_dir: Option<OsString>,
    _lock: MutexGuard<'static, ()>,
}

impl ScopedEnvGuard {
    fn acquire(sg_dir: &Path, ci_val: Option<&str>) -> Self {
        let lock = TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_ci = std::env::var_os("CI");
        let prev_sg_dir = std::env::var_os("SECRETGUARD_DIR");
        std::env::set_var("SECRETGUARD_DIR", sg_dir);
        if let Some(ci) = ci_val {
            std::env::set_var("CI", ci);
        }
        Self {
            prev_ci,
            prev_sg_dir,
            _lock: lock,
        }
    }
}

impl Drop for ScopedEnvGuard {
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

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sg_p18_6_{}_{}_{}", tag, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_phase18_6_ipc_client_eof_invalid_utf8_and_slow_trickle_fail_closed() {
    let msg = IpcMessage::Authenticate {
        token: "tok".to_string(),
        client_name: "client".to_string(),
        pid: std::process::id(),
    };

    // 1. Partial-read EOF before newline must fail closed.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind eof mock");
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(br#"{"type":"AuthenticateResponse""#);
                let _ = s.flush();
            }
        });
        let err = send_ipc_request(port, &msg).expect_err("partial EOF must fail closed");
        assert!(
            err.contains("Failed to read IPC response"),
            "unexpected EOF error: {}",
            err
        );
        let _ = h.join();
    }

    // 2. Invalid UTF-8 response must fail closed.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind utf8 mock");
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&[0xff, 0xfe, b'\n']);
                let _ = s.flush();
            }
        });
        let err = send_ipc_request(port, &msg).expect_err("invalid UTF-8 must fail closed");
        assert!(
            err.contains("Failed to read IPC response"),
            "unexpected UTF-8 error: {}",
            err
        );
        let _ = h.join();
    }

    // 3. Slow-trickle response must hit the absolute 5s deadline without resetting.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind trickle mock");
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                // Trickle for up to 10s (40 * 250ms); a per-read 5s timeout would reset
                // on every byte and only fail at 10s EOF, whereas an absolute 5s deadline
                // must abort around ~5s.
                for _ in 0..40 {
                    if s.write_all(b" ").is_err() {
                        break;
                    }
                    let _ = s.flush();
                    thread::sleep(Duration::from_millis(250));
                }
            }
        });
        let start = Instant::now();
        let err = send_ipc_request(port, &msg).expect_err("slow-trickle must hit deadline");
        let elapsed = start.elapsed();
        assert!(
            err.contains("deadline"),
            "expected absolute deadline error, got: {}",
            err
        );
        assert!(
            elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
            "expected ~5s absolute deadline, elapsed: {:?}",
            elapsed
        );
        let _ = h.join();
    }
}

#[test]
fn test_phase18_6_ipc_server_saturation_and_recovery() {
    let dir = temp_test_dir("ipc_sat_rec");
    let _dir_guard = TempDirGuard(dir.clone());
    let _env = ScopedEnvGuard::acquire(&dir, Some("1"));

    let server = Arc::new(IpcServer::new());
    let token = server.expected_token.clone();

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use secretguard::ipc::send_ipc_request_uds;
        use std::os::unix::net::UnixStream;

        let uds = Arc::clone(&server)
            .start_uds_background()
            .expect("start UDS ipc server");

        // Saturate 16 worker threads + 16 queued slots with 34 silent stalled connections.
        let mut stalled = Vec::with_capacity(48);
        for _ in 0..34 {
            let s = UnixStream::connect(uds.socket_path()).expect("connect stalled UDS IPC client");
            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
            stalled.push(s);
        }
        assert_eq!(
            stalled.len(),
            34,
            "all 34 silent UDS connections must be established"
        );

        // Deterministically wait for the accept loop to saturate all 32 slots and reject an
        // excess silent connection with -32000 / Server busy (without sending invalid JSON).
        let mut saw_overload = false;
        let mut last_probe_resp = String::new();
        for _ in 0..25 {
            for s in &mut stalled {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let msg = String::from_utf8_lossy(&buf[..n]);
                        if msg.contains("-32000") && msg.contains("Server busy") {
                            saw_overload = true;
                            break;
                        }
                        last_probe_resp = msg.into_owned();
                    }
                }
            }
            if saw_overload {
                break;
            }
            if let Ok(mut probe) = UnixStream::connect(uds.socket_path()) {
                let _ = probe.set_read_timeout(Some(Duration::from_millis(100)));
                let mut resp = String::new();
                let _ = probe.read_to_string(&mut resp);
                if resp.contains("-32000") && resp.contains("Server busy") {
                    saw_overload = true;
                    break;
                }
                if !resp.is_empty() {
                    last_probe_resp = resp;
                }
                if stalled.len() < 48 {
                    let _ = probe.set_read_timeout(Some(Duration::from_millis(50)));
                    stalled.push(probe);
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            saw_overload,
            "expected -32000 / Server busy overload rejection while saturated, last: {}",
            last_probe_resp
        );

        // Drop stalled connections so workers drain EOF and the pool recovers.
        drop(stalled);

        let auth_msg = IpcMessage::Authenticate {
            token,
            client_name: "secretguard-recovery".to_string(),
            pid: std::process::id(),
        };
        let mut recovered = false;
        for _ in 0..30 {
            if let Ok(IpcMessage::AuthenticateResponse { authenticated, .. }) =
                send_ipc_request_uds(uds.socket_path(), &auth_msg)
            {
                if authenticated {
                    recovered = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        assert!(
            recovered,
            "IpcServer UDS must recover and authenticate valid requests after saturation clears"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        use std::net::{SocketAddr, TcpStream};

        // Note: IpcServer::start_background spawns 1 listener + 16 worker threads that
        // remain alive for the test binary lifetime (no shutdown channel).
        let port = Arc::clone(&server)
            .start_background()
            .expect("start ipc server");
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        // Saturate 16 worker threads + 16 queued slots with 34 silent stalled connections.
        let mut stalled = Vec::with_capacity(48);
        for _ in 0..34 {
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
                .expect("connect stalled IPC client");
            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
            stalled.push(s);
        }
        assert_eq!(
            stalled.len(),
            34,
            "all 34 silent connections must be established"
        );

        // Deterministically wait for the accept loop to saturate all 32 slots and reject an
        // excess silent connection with -32000 / Server busy (without sending invalid JSON).
        let mut saw_overload = false;
        let mut last_probe_resp = String::new();
        for _ in 0..25 {
            for s in &mut stalled {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let msg = String::from_utf8_lossy(&buf[..n]);
                        if msg.contains("-32000") && msg.contains("Server busy") {
                            saw_overload = true;
                            break;
                        }
                        last_probe_resp = msg.into_owned();
                    }
                }
            }
            if saw_overload {
                break;
            }
            if let Ok(mut probe) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
                let _ = probe.set_read_timeout(Some(Duration::from_millis(100)));
                let mut resp = String::new();
                let _ = probe.read_to_string(&mut resp);
                if resp.contains("-32000") && resp.contains("Server busy") {
                    saw_overload = true;
                    break;
                }
                if !resp.is_empty() {
                    last_probe_resp = resp;
                }
                if stalled.len() < 48 {
                    let _ = probe.set_read_timeout(Some(Duration::from_millis(50)));
                    stalled.push(probe);
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            saw_overload,
            "expected -32000 / Server busy overload rejection while saturated, last: {}",
            last_probe_resp
        );

        // Drop stalled connections so workers time out/drain and the pool recovers.
        drop(stalled);

        let auth_msg = IpcMessage::Authenticate {
            token,
            client_name: "secretguard-recovery".to_string(),
            pid: std::process::id(),
        };
        let mut recovered = false;
        for _ in 0..30 {
            if let Ok(IpcMessage::AuthenticateResponse { authenticated, .. }) =
                send_ipc_request(port, &auth_msg)
            {
                if authenticated {
                    recovered = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        assert!(
            recovered,
            "IpcServer must recover and authenticate valid requests after saturation clears"
        );
    }
}

#[test]
fn test_phase18_6_audit_fault_injection_fail_closed_and_recovery() {
    let dir = temp_test_dir("audit_fault");
    let sg_dir = dir.join("sg_state");
    let ws = dir.join("ws");
    fs::create_dir_all(&sg_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let _env = ScopedEnvGuard::acquire(&sg_dir, Some("1"));

    // Create a regular file where the audit parent directory will be expected.
    let audit_parent = dir.join("audit_store");
    fs::write(&audit_parent, b"blocking-file").unwrap();
    let audit_path = audit_parent.join("audit_ledger.json");

    let mgr = Arc::new(AgentSessionManager::new(SessionLimits::default()));
    let session = mgr
        .create_session(
            AgentIdentity::from_identity_context(&IdentityContext::current()),
            ws.clone(),
        )
        .expect("create session");
    let engine = ToolAuthorizationEngine::new(
        Arc::clone(&mgr),
        ToolAuthPolicy::default(),
        Some(audit_path.clone()),
    );
    engine.set_session_capability(
        &session.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..SessionCapability::default()
        },
    );

    // 1. Under injected audit-storage fault, authorization MUST fail closed.
    let err = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            peer_pid: Some(std::process::id()),
            sequence: 1,
            expected_workspace: Some(ws.clone()),
            action: ToolAction::FileRead {
                path: ws.join("readme.txt"),
            },
        })
        .expect_err("audit fault must fail closed");
    assert!(matches!(err, ToolAuthError::AuditFailure(_)));

    // 2. Clear the storage fault and verify clean recovery + valid hash chain.
    fs::remove_file(&audit_parent).unwrap();
    fs::create_dir_all(&audit_parent).unwrap();

    let ok_res = engine
        .authorize(&ToolAuthRequest {
            session_id: session.session_id().to_string(),
            peer_pid: Some(std::process::id()),
            sequence: 2,
            expected_workspace: Some(ws.clone()),
            action: ToolAction::FileRead {
                path: ws.join("readme.txt"),
            },
        })
        .expect("authorization must recover after audit storage fault clears");
    assert!(matches!(ok_res.decision, ToolAuthDecision::Allow));

    let ledger = AuditLedger::load(Some(&audit_path)).expect("load recovered ledger");
    let count = ledger.verify_integrity().expect("verify recovered chain");
    assert_eq!(count, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_6_cross_phase_sustained_mcp_session_revocation_and_audit_chain() {
    let dir = temp_test_dir("xphase_mcp");
    let sg_dir = dir.join("sg_state");
    let ws = dir.join("workspace");
    fs::create_dir_all(&sg_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("ok.txt"), "hello").unwrap();
    fs::write(ws.join(".env"), "SECRET=123").unwrap();
    let _env = ScopedEnvGuard::acquire(&sg_dir, Some("1"));

    let engine = SecretGuardEngine::new();
    let cap = SessionCapability {
        allow_file_read: true,
        allow_file_write: false,
        ..SessionCapability::default()
    };

    // 1. First MCP session executes allowed + denied actions across multiple rounds.
    let state1 =
        McpGatewayState::try_new_with_config(Some(ws.clone()), Some(cap.clone())).expect("mcp1");
    let sid1 = state1.current_session_id.clone().expect("sid1");
    let batch1 = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws.join("ok.txt") } }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws.join(".env") } }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "authorize_tool_action", "arguments": { "action_type": "network_egress", "url": "http://169.254.169.254/latest/meta-data" } }
        }),
    );
    let mut out1 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(batch1.into_bytes()),
        &mut out1,
        &state1,
    );
    let resps1: Vec<serde_json::Value> = String::from_utf8(out1)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resps1.len(), 3);
    assert_eq!(resps1[0]["result"]["isError"], false);
    assert_eq!(resps1[1]["result"]["isError"], true);
    assert!(
        resps1[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("deny-sensitive-path"),
        "expected deny-sensitive-path for .env, got: {:?}",
        resps1[1]
    );
    assert_eq!(resps1[2]["result"]["isError"], true);
    assert!(
        resps1[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("deny-ssrf-invalid-url"),
        "expected deny-ssrf-invalid-url for metadata URL, got: {:?}",
        resps1[2]
    );

    // 2. Revoke session 1 mid-flight and confirm subsequent calls fail closed.
    state1
        .broker_server
        .agent_sessions
        .revoke_session(&sid1, "phase18_6-test")
        .expect("revoke sid1");
    let after_revoke = format!(
        "{}\n",
        serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws.join("ok.txt") } }
        }),
    );
    let mut out_rev = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(after_revoke.into_bytes()),
        &mut out_rev,
        &state1,
    );
    let rev_resp: serde_json::Value =
        serde_json::from_str(String::from_utf8(out_rev).unwrap().trim()).unwrap();
    assert_eq!(rev_resp["result"]["isError"], true);
    assert!(
        rev_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("revoked"),
        "expected revoked-session error, got: {:?}",
        rev_resp
    );

    // 3. Spin up a fresh MCP session against the same SECRETGUARD_DIR and verify recovery.
    let state2 = McpGatewayState::try_new_with_config(Some(ws.clone()), Some(cap)).expect("mcp2");
    let batch2 = format!(
        "{}\n",
        serde_json::json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "authorize_tool_action", "arguments": { "action_type": "file_read", "path": ws.join("ok.txt") } }
        }),
    );
    let mut out2 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(batch2.into_bytes()),
        &mut out2,
        &state2,
    );
    let resp2: serde_json::Value =
        serde_json::from_str(String::from_utf8(out2).unwrap().trim()).unwrap();
    assert_eq!(resp2["result"]["isError"], false);

    // 4. Verify Dashboard read-only audit integrity status and underlying chain.
    let ledger_path = sg_dir.join("audit_ledger.json");
    let status = get_audit_integrity_status(Some(&ledger_path));
    assert_eq!(status.state, AuditIntegrityState::Verified);
    assert!(status.record_count.unwrap_or(0) >= 4);

    let _ = fs::remove_dir_all(&dir);
}
