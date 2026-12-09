use secretguard::agent_session::{AgentIdentity, AgentSessionManager, SessionLimits};
use secretguard::audit::{AuditLedger, AuditReadonlyLoad, MAX_AUDIT_KEY_FILE_BYTES};
use secretguard::identity::IdentityContext;
use secretguard::ipc::{send_ipc_request, IpcMessage};
use secretguard::proxy::MockProxyServer;
use secretguard::tool_auth::{
    SessionCapability, ToolAuthPolicy, ToolAuthorizationEngine, MAX_SESSION_CAPABILITIES,
};
use secretguard::vault::TERMINAL_INPUT_LOCK;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::MutexGuard;
use std::thread;
use std::time::Duration;

struct ScopedSgDir {
    prev: Option<OsString>,
    _lock: MutexGuard<'static, ()>,
}

impl ScopedSgDir {
    fn acquire(dir: &Path) -> Self {
        let lock = TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("SECRETGUARD_DIR");
        std::env::set_var("SECRETGUARD_DIR", dir);
        Self { prev, _lock: lock }
    }
}

impl Drop for ScopedSgDir {
    fn drop(&mut self) {
        match &self.prev {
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
        std::env::temp_dir().join(format!("sg_p18_5_{}_{}_{}", tag, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_phase18_5_ipc_client_rejects_oversized_response_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ipc");
    let port = listener.local_addr().unwrap().port();

    let server_handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let oversized = vec![b'x'; 70 * 1024];
            let _ = stream.write_all(&oversized);
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
        }
    });

    let msg = IpcMessage::Authenticate {
        token: "tok".to_string(),
        client_name: "client".to_string(),
        pid: std::process::id(),
    };
    let err = send_ipc_request(port, &msg).expect_err("oversized IPC response must fail closed");
    assert!(
        err.contains("exceeds maximum allowed size") || err.contains("Failed to read IPC response"),
        "unexpected error: {}",
        err
    );
    let _ = server_handle.join();
}

#[test]
fn test_phase18_5_tool_auth_prunes_stale_capabilities_and_enforces_cap() {
    let dir = temp_test_dir("tool_auth_cap");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mgr = std::sync::Arc::new(AgentSessionManager::new(SessionLimits {
        max_active_sessions: 16,
        ..SessionLimits::default()
    }));
    let engine =
        ToolAuthorizationEngine::new(std::sync::Arc::clone(&mgr), ToolAuthPolicy::default(), None);

    // Create, grant capability, and revoke 80 sessions (> 64 prune threshold).
    for _ in 0..80 {
        let ident = AgentIdentity::from_identity_context(&IdentityContext::current());
        let sess = mgr.create_session(ident, ws.clone()).expect("create");
        let fp = sess.session_fingerprint.clone();
        engine.set_session_capability(
            &fp,
            SessionCapability {
                allow_file_read: true,
                ..SessionCapability::default()
            },
        );
        mgr.revoke_session(sess.session_id(), "cleanup")
            .expect("revoke");
    }

    // Create one active session and grant its capability; stale entries must be pruned.
    let active = mgr
        .create_session(
            AgentIdentity::from_identity_context(&IdentityContext::current()),
            ws.clone(),
        )
        .expect("create active");
    engine.set_session_capability(
        &active.session_fingerprint,
        SessionCapability {
            allow_file_read: true,
            ..SessionCapability::default()
        },
    );
    {
        let pol = engine.policy().read().unwrap();
        assert!(
            pol.session_capabilities.len() <= 64,
            "stale revoked capabilities must be pruned below threshold, got {}",
            pol.session_capabilities.len()
        );
    }

    // Verify hard cap MAX_SESSION_CAPABILITIES is enforced fail-closed.
    for i in 0..(MAX_SESSION_CAPABILITIES + 20) {
        engine.set_session_capability(
            &format!("synthetic_fp_{}", i),
            SessionCapability {
                allow_file_read: true,
                ..SessionCapability::default()
            },
        );
    }
    {
        let pol = engine.policy().read().unwrap();
        assert!(
            pol.session_capabilities.len() <= MAX_SESSION_CAPABILITIES,
            "session_capabilities must never exceed MAX_SESSION_CAPABILITIES ({})",
            MAX_SESSION_CAPABILITIES
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_5_audit_rejects_oversized_key_file_fail_closed() {
    let dir = temp_test_dir("audit_key_cap");
    let _guard = ScopedSgDir::acquire(&dir);

    let key_path = dir.join("audit.hmac.key");
    let ledger_path = dir.join("audit_ledger.json");
    fs::write(&key_path, vec![b'k'; MAX_AUDIT_KEY_FILE_BYTES + 128]).unwrap();
    fs::write(&ledger_path, b"[]").unwrap();

    let res = AuditLedger::load(Some(&ledger_path));
    assert!(res.is_err(), "oversized audit.hmac.key must fail closed");

    match AuditLedger::probe_and_load_readonly(Some(&ledger_path)) {
        AuditReadonlyLoad::LoadError { .. } => {}
        other => panic!("expected LoadError on oversized audit key, got {:?}", other),
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_5_mock_proxy_degrades_with_503_and_recovers() {
    let addr_str = MockProxyServer::start("127.0.0.1:0").expect("start mock proxy");
    let addr: SocketAddr = addr_str.parse().expect("parse addr");

    // Saturate all 32 concurrent slots with stalled connections.
    let mut stalled = Vec::with_capacity(32);
    for _ in 0..32 {
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stalled.push(s);
    }

    // Poll until the accept loop has drained all 32 stalled connections into worker slots
    // and rejects a new probe with 503 Service Unavailable.
    let mut got_503 = false;
    let mut last_resp = String::new();
    for _ in 0..80 {
        if let Ok(mut probe) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            let _ = probe.set_read_timeout(Some(Duration::from_secs(2)));
            let _ =
                probe.write_all(b"GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut resp = String::new();
            let _ = probe.read_to_string(&mut resp);
            if resp.contains("503 Service Unavailable") {
                got_503 = true;
                break;
            }
            last_resp = resp;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        got_503,
        "expected 503 under saturation, last response: {}",
        last_resp
    );

    // Drop stalled clients and wait for worker threads to hit timeout or EOF?
    // Closing stalled sockets triggers EOF/error only if read() was waiting; drop them now.
    drop(stalled);

    // Wait briefly for worker threads to drop ActiveClientGuard after EOF on stalled sockets.
    let mut recovered = false;
    for _ in 0..40 {
        if let Ok(mut ok_stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            let _ = ok_stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = ok_stream
                .write_all(b"GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut ok_resp = String::new();
            let _ = ok_stream.read_to_string(&mut ok_resp);
            if ok_resp.contains("200 OK") {
                recovered = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        recovered,
        "MockProxyServer must recover 200 OK after saturation clears"
    );
}

#[test]
fn test_phase18_5_agent_session_saturation_fails_closed_and_recovers() {
    let dir = temp_test_dir("sess_sat");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mgr = AgentSessionManager::new(SessionLimits {
        max_active_sessions: 4,
        ..SessionLimits::default()
    });
    let mut ids = Vec::new();
    for _ in 0..4 {
        let s = mgr
            .create_session(
                AgentIdentity::from_identity_context(&IdentityContext::current()),
                ws.clone(),
            )
            .expect("within capacity");
        ids.push(s.session_id().to_string());
    }

    // 5th session must fail closed.
    assert!(
        mgr.create_session(
            AgentIdentity::from_identity_context(&IdentityContext::current()),
            ws.clone(),
        )
        .is_err(),
        "saturated session manager must fail closed"
    );

    // Revoking 1 session allows recovery.
    mgr.revoke_session(&ids[0], "free slot").expect("revoke");
    assert!(
        mgr.create_session(
            AgentIdentity::from_identity_context(&IdentityContext::current()),
            ws.clone(),
        )
        .is_ok(),
        "session manager must recover after revocation"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_5_concurrent_capability_grant_and_pruning_race_free() {
    let dir = temp_test_dir("cap_race");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();

    let mgr = std::sync::Arc::new(AgentSessionManager::new(SessionLimits {
        max_active_sessions: 32,
        idle_ttl: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(120),
        ..SessionLimits::default()
    }));
    let engine = std::sync::Arc::new(ToolAuthorizationEngine::new(
        std::sync::Arc::clone(&mgr),
        ToolAuthPolicy::default(),
        None,
    ));

    // Pre-populate 64 revoked entries so session_capabilities sits at the pruning threshold.
    for _ in 0..64 {
        let s = mgr
            .create_session(
                AgentIdentity::from_identity_context(&IdentityContext::current()),
                ws.clone(),
            )
            .expect("seed");
        let fp = s.session_fingerprint.clone();
        engine.set_session_capability(
            &fp,
            SessionCapability {
                allow_file_read: true,
                ..SessionCapability::default()
            },
        );
        mgr.revoke_session(s.session_id(), "seed-revoke")
            .expect("revoke");
    }

    // Create 1 baseline active session whose capability must survive all pruning.
    let baseline = mgr
        .create_session(
            AgentIdentity::from_identity_context(&IdentityContext::current()),
            ws.clone(),
        )
        .expect("baseline active");
    let baseline_fp = baseline.session_fingerprint.clone();
    engine.set_session_capability(
        &baseline_fp,
        SessionCapability {
            allow_file_read: true,
            ..SessionCapability::default()
        },
    );

    // Barrier-coordinated race: 4 threads grant restricted capabilities on newly created
    // active sessions while 4 threads concurrently trigger pruning at >= 64 entries.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut active_handles = Vec::new();
    let mut pruner_handles = Vec::new();

    for _ in 0..4 {
        let m = std::sync::Arc::clone(&mgr);
        let e = std::sync::Arc::clone(&engine);
        let b = std::sync::Arc::clone(&barrier);
        let w = ws.clone();
        active_handles.push(thread::spawn(move || {
            b.wait();
            let mut fps = Vec::new();
            for _ in 0..3 {
                let s = m
                    .create_session(
                        AgentIdentity::from_identity_context(&IdentityContext::current()),
                        w.clone(),
                    )
                    .expect("create active session");
                let fp = s.session_fingerprint.clone();
                e.set_session_capability(
                    &fp,
                    SessionCapability {
                        allow_file_read: false,
                        allow_file_write: false,
                        ..SessionCapability::default()
                    },
                );
                fps.push(fp);
            }
            fps
        }));
    }

    for _ in 0..4 {
        let m = std::sync::Arc::clone(&mgr);
        let e = std::sync::Arc::clone(&engine);
        let b = std::sync::Arc::clone(&barrier);
        let w = ws.clone();
        pruner_handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..4 {
                if let Ok(s) = m.create_session(
                    AgentIdentity::from_identity_context(&IdentityContext::current()),
                    w.clone(),
                ) {
                    let fp = s.session_fingerprint.clone();
                    e.set_session_capability(
                        &fp,
                        SessionCapability {
                            allow_file_read: true,
                            ..SessionCapability::default()
                        },
                    );
                    let _ = m.revoke_session(s.session_id(), "concurrent-prune");
                }
            }
        }));
    }

    let mut expected_active_fps = vec![baseline_fp];
    for h in active_handles {
        expected_active_fps.extend(h.join().expect("active thread join"));
    }
    for h in pruner_handles {
        h.join().expect("pruner thread join");
    }

    let pol = engine.policy().read().unwrap();
    for fp in &expected_active_fps {
        assert!(
            pol.session_capabilities.contains_key(fp),
            "active session capability {} was evicted by concurrent pruning",
            fp
        );
    }
    assert!(
        pol.session_capabilities.len() <= MAX_SESSION_CAPABILITIES,
        "table exceeded hard cap: {}",
        pol.session_capabilities.len()
    );
    drop(pol);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_5_empty_active_session_store_prunes_stale_capabilities() {
    let mgr = std::sync::Arc::new(AgentSessionManager::new(SessionLimits::default()));
    let engine =
        ToolAuthorizationEngine::new(std::sync::Arc::clone(&mgr), ToolAuthPolicy::default(), None);

    // Seed 64 stale capability entries while the session store is genuinely empty.
    for i in 0..64 {
        engine.set_session_capability(
            &format!("stale_fp_{}", i),
            SessionCapability {
                allow_file_read: true,
                ..SessionCapability::default()
            },
        );
    }

    // With a genuinely empty, unpoisoned session store, the next grant at >= 64
    // must prune all 64 stale entries and insert only the new entry.
    engine.set_session_capability(
        "fresh_fp",
        SessionCapability {
            allow_file_read: false,
            ..SessionCapability::default()
        },
    );

    let pol = engine.policy().read().unwrap();
    assert_eq!(pol.session_capabilities.len(), 1);
    assert!(pol.session_capabilities.contains_key("fresh_fp"));
}
