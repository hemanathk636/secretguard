use secretguard::audit::{AuditCheckpoint, AuditLedger};
use secretguard::dashboard::{
    get_audit_integrity_status, get_safe_vault_status, AuditIntegrityState, DashboardAuthConfig,
    DashboardServer, DashboardServerHandle,
};
use secretguard::identity::IdentityContext;
use secretguard::ipc::IpcServer;
use secretguard::policy::{AuthorizationDecision, OperationRequest, OperationType};
use secretguard::vault::{load_vault, save_vault, VaultStore, TERMINAL_INPUT_LOCK};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_p804_{}_{}_{}",
            prefix,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn append_audit_record(ledger_path: &Path) {
    let requester = IdentityContext::current();
    let req = OperationRequest::new(
        requester,
        "P804_CRED",
        OperationType::HttpGet,
        "https://api.github.com/user",
    );
    AuditLedger::append_decision_atomic(
        &req,
        &AuthorizationDecision::AllowDelegated,
        Some(ledger_path),
    )
    .expect("append audit record");
}

fn send_raw_http(port: u16, raw: &[u8]) -> (u16, String, String) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .expect("connect to dashboard server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).to_string();
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .unwrap_or((text.clone(), String::new()));
    let status_line = headers.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, headers, body)
}

fn bootstrap_session(server: &DashboardServerHandle) -> (String, String) {
    let port = server.port();
    let payload = serde_json::json!({ "token": server.bootstrap_token() }).to_string();
    let (code, headers, body) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 200, "bootstrap failed: {}", body);
    let mut sid = None;
    for line in headers.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("set-cookie") {
                if let Some(first) = val.trim().split(';').next() {
                    if let Some((cname, cval)) = first.trim().split_once('=') {
                        if cname.trim() == "sg_session" {
                            sid = Some(cval.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    (
        sid.expect("missing sg_session cookie"),
        parsed["csrf_token"].as_str().unwrap().to_string(),
    )
}

#[test]
fn test_p8_04_multiprocess_audit_writers_and_concurrent_dashboard_readers() {
    if let Ok(role) = std::env::var("SG_P804_AUDIT_CHILD") {
        if role == "append" {
            let ledger_path = PathBuf::from(std::env::var("SG_P804_LEDGER_PATH").unwrap());
            for _ in 0..4 {
                append_audit_record(&ledger_path);
            }
            return;
        }
    }

    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("mp_audit_dash");
    std::env::set_var("SECRETGUARD_DIR", dir.path());
    let ledger_path = dir.path().join("audit_ledger.json");
    append_audit_record(&ledger_path);

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let exe = std::env::current_exe().unwrap();
    let num_children = 4;
    let num_readers = 4;
    let barrier = Arc::new(Barrier::new(num_readers + 1));
    let mut reader_handles = Vec::with_capacity(num_readers);

    for _ in 0..num_readers {
        let b = Arc::clone(&barrier);
        let s = sid.clone();
        reader_handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..8 {
                let (code, _, body) = send_raw_http(
                    port,
                    format!(
                        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
                        port, s
                    )
                    .as_bytes(),
                );
                assert_eq!(code, 200);
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    parsed["audit"]["state"], "verified",
                    "multiprocess audit writes must never cause false integrity failure: {}",
                    body
                );
                assert_eq!(parsed["status"], "healthy");
            }
        }));
    }

    let mut children = Vec::with_capacity(num_children);
    barrier.wait();
    for _ in 0..num_children {
        let child = Command::new(&exe)
            .args([
                "--exact",
                "test_p8_04_multiprocess_audit_writers_and_concurrent_dashboard_readers",
                "--nocapture",
            ])
            .env("SECRETGUARD_DIR", dir.path())
            .env("SG_P804_AUDIT_CHILD", "append")
            .env("SG_P804_LEDGER_PATH", &ledger_path)
            .spawn()
            .expect("spawn child audit writer");
        children.push(child);
    }

    for mut c in children {
        let status = c.wait().expect("wait child");
        assert!(status.success(), "child writer failed: {:?}", status);
    }
    for h in reader_handles {
        h.join().unwrap();
    }

    let expected = 1 + (num_children * 4);
    let final_dto = get_audit_integrity_status(Some(&ledger_path));
    assert_eq!(final_dto.state, AuditIntegrityState::Verified);
    assert_eq!(final_dto.record_count, Some(expected));
    assert_eq!(final_dto.head_sequence, Some(expected as u64));

    server.shutdown();
    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_p8_04_audit_checkpoint_crash_consistency_matrix() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("cp_crash");
    std::env::set_var("SECRETGUARD_DIR", dir.path());

    let ledger_path = dir.path().join("audit_ledger.json");
    let cp_path = AuditCheckpoint::path_for(&ledger_path);
    let key_path = dir.path().join("audit.hmac.key");

    append_audit_record(&ledger_path);
    append_audit_record(&ledger_path);
    let ledger_seq2 = std::fs::read(&ledger_path).unwrap();
    let cp_seq2 = std::fs::read(&cp_path).unwrap();

    append_audit_record(&ledger_path);
    let ledger_seq3 = std::fs::read(&ledger_path).unwrap();
    let cp_seq3 = std::fs::read(&cp_path).unwrap();

    // Case A: Crash after ledger updated (seq 3) before checkpoint updated (seq 2).
    // Because seq 2's hash matches cp_seq2 and seq 3 extends the valid HMAC chain,
    // verify_checkpoint_at accepts forward progress as Verified.
    std::fs::write(&ledger_path, &ledger_seq3).unwrap();
    std::fs::write(&cp_path, &cp_seq2).unwrap();
    let dto_a = get_audit_integrity_status(Some(&ledger_path));
    assert_eq!(dto_a.state, AuditIntegrityState::Verified);

    // Case B: Crash after checkpoint updated (seq 3) before ledger updated (seq 2) / rollback
    std::fs::write(&ledger_path, &ledger_seq2).unwrap();
    std::fs::write(&cp_path, &cp_seq3).unwrap();
    let dto_b = get_audit_integrity_status(Some(&ledger_path));
    assert_eq!(dto_b.state, AuditIntegrityState::IntegrityFailure);

    // Case C: Missing HMAC key while non-empty ledger exists -> IntegrityFailure, no key regen
    std::fs::write(&ledger_path, &ledger_seq3).unwrap();
    std::fs::remove_file(&key_path).unwrap();
    let dto_c = get_audit_integrity_status(Some(&ledger_path));
    assert_eq!(dto_c.state, AuditIntegrityState::IntegrityFailure);
    assert!(
        !key_path.exists(),
        "dashboard must never regenerate HMAC key"
    );

    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_p8_04_ipc_worker_saturation_under_load() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("ipc_sat");
    std::env::set_var("SECRETGUARD_DIR", dir.path());

    let server = Arc::new(IpcServer::new());
    let port = Arc::clone(&server)
        .start_background()
        .expect("start IPC server");

    // First occupy all 16 IPC workers with partial requests, wait briefly so all 16
    // workers pull them into handle_ipc_stream, then fill all 16 queued slots.
    let mut stalled = Vec::with_capacity(32);
    for _ in 0..16 {
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        let _ = s.write_all(b"{\"partial\":");
        let _ = s.flush();
        stalled.push(s);
    }
    std::thread::sleep(Duration::from_millis(120));

    for _ in 0..16 {
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        let _ = s.write_all(b"{\"partial\":");
        let _ = s.flush();
        stalled.push(s);
    }
    std::thread::sleep(Duration::from_millis(80));

    // Next connection must receive immediate -32000 Server busy without blocking
    let mut resp = String::new();
    for _ in 0..25 {
        if let Ok(overflow) = TcpStream::connect(format!("127.0.0.1:{}", port)) {
            let _ = overflow.set_read_timeout(Some(Duration::from_millis(500)));
            let mut reader = BufReader::new(overflow);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && line.contains("-32000") {
                resp = line;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        resp.contains("-32000") && resp.contains("capacity exceeded"),
        "Expected -32000 saturation rejection, got: {}",
        resp
    );

    drop(stalled);
    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_p8_04_vault_atomic_replacement_and_crash_leftovers() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("vault_atomic");
    let vault_path = dir.path().join("vault.enc");
    std::env::set_var("SECRETGUARD_DIR", dir.path());
    std::env::set_var("SECRETGUARD_VAULT_PATH", &vault_path);

    let pass_owned = ["test_", "pass_", "0000"].concat();
    let pass = pass_owned.as_str();
    let mut store = VaultStore::default();
    store
        .secrets
        .insert("KEY_V1".to_string(), "synth_val_v1".to_string());
    save_vault(&store, Some(pass)).expect("save v1");

    store
        .secrets
        .insert("KEY_V2".to_string(), "synth_val_v2".to_string());
    save_vault(&store, Some(pass)).expect("atomic replace v2");

    // Leftover .tmp file must not affect valid vault or dashboard check
    std::fs::write(dir.path().join(".vault.crash.tmp"), b"corrupt-leftover").unwrap();

    let loaded = load_vault(Some(pass)).expect("load v2 vault");
    assert_eq!(loaded.secrets.get("KEY_V2").unwrap(), "synth_val_v2");

    let vault_dto = get_safe_vault_status(Some(&vault_path));
    assert!(vault_dto.available);
    let json = serde_json::to_string(&vault_dto).unwrap();
    assert!(!json.contains("synth_val_v2"));
    assert!(!json.contains("KEY_V2"));

    std::env::remove_var("SECRETGUARD_VAULT_PATH");
    std::env::remove_var("SECRETGUARD_DIR");
}
