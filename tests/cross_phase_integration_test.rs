use secretguard::audit::AuditLedger;
use secretguard::dashboard::{DashboardAuthConfig, DashboardServer, DashboardServerHandle};
use secretguard::identity::IdentityContext;
use secretguard::policy::{AuthorizationDecision, OperationRequest, OperationType};
use secretguard::vault::{save_vault, VaultStore, TERMINAL_INPUT_LOCK};
use secretguard::SecretGuardEngine;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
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
            "sg_p802b_{}_{}_{}",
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

fn append_sample_record(ledger_path: &Path) {
    let requester = IdentityContext::current();
    let req = OperationRequest::new(
        requester,
        "SYNTH_API_TOKEN",
        OperationType::HttpGet,
        "https://api.github.com/repos/org/repo",
    );
    let decision = AuthorizationDecision::AllowDelegated;
    AuditLedger::append_decision_atomic(&req, &decision, Some(ledger_path))
        .expect("append audit record");
}

#[test]
fn test_p8_02b_concurrent_broker_audit_writes_and_dashboard_verification() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("audit_dash_conc");
    std::env::set_var("SECRETGUARD_DIR", dir.path());
    let ledger_path = dir.path().join("audit_ledger.json");
    append_sample_record(&ledger_path);

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let writers = 4;
    let writes_per_writer = 5;
    let readers = 4;
    let reads_per_reader = 6;
    let barrier = Arc::new(Barrier::new(writers + readers));
    let mut handles = Vec::new();

    for _ in 0..writers {
        let b = Arc::clone(&barrier);
        let lp = ledger_path.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..writes_per_writer {
                append_sample_record(&lp);
            }
        }));
    }

    for _ in 0..readers {
        let b = Arc::clone(&barrier);
        let s = sid.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..reads_per_reader {
                let (code, _, body) = send_raw_http(
                    port,
                    format!(
                        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
                        port, s
                    )
                    .as_bytes(),
                );
                assert_eq!(code, 200, "unexpected status code: {}", body);
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    parsed["audit"]["state"], "verified",
                    "concurrent audit verification must never fail-open or false-alarm: {}",
                    body
                );
                assert_eq!(parsed["status"], "healthy");
                assert!(parsed["audit"]["record_count"].as_u64().unwrap() >= 1);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Final check after all concurrent writers complete
    let expected_total = 1 + (writers * writes_per_writer);
    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["record_count"], expected_total);
    assert_eq!(parsed["audit"]["head_sequence"], expected_total);

    let ledger = AuditLedger::load(Some(&ledger_path)).expect("load final ledger");
    assert_eq!(
        ledger.verify_integrity().expect("verify final ledger"),
        expected_total
    );

    server.shutdown();
    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_p8_02b_real_encrypted_vault_store_isolation_from_dashboard() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("vault_iso");
    let vault_path = dir.path().join("vault.enc");
    let ledger_path = dir.path().join("audit_ledger.json");

    std::env::set_var("SECRETGUARD_DIR", dir.path());
    std::env::set_var("SECRETGUARD_VAULT_PATH", &vault_path);

    let synth_key_name = "SYNTH_PROD_DB_URL";
    let synth_secret_val = [
        "postgres://",
        "synth_user:",
        "synth_pass_9988@",
        "db.internal:5432/app",
    ]
    .concat();
    let passphrase = "synth-passphrase-for-test-only";

    let mut store = VaultStore::default();
    store
        .secrets
        .insert(synth_key_name.to_string(), synth_secret_val.clone());
    save_vault(&store, Some(passphrase)).expect("save encrypted VaultStore");
    assert!(vault_path.exists());

    append_sample_record(&ledger_path);

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path),
        vault_path: Some(vault_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    // Dashboard must report vault available WITHOUT decrypting it (passphrase-protected!)
    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["vault"]["available"], true);
    assert_eq!(parsed["status"], "healthy");
    assert!(!body.contains(synth_key_name));
    assert!(!body.contains(&synth_secret_val));
    assert!(!body.contains(passphrase));

    server.shutdown();
    std::env::remove_var("SECRETGUARD_VAULT_PATH");
    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_p8_02b_scanner_near_limit_multi_layer_obfuscation_stress() {
    let engine = SecretGuardEngine::new();
    let _ = engine.scan_and_sanitize("warmup");
    let synth_aws = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let ansi_chunk =
        "\x1b[31mINFO\x1b[0m \x1b]0;shell\x07 \u{200B}\u{202E}clean_log_entry %2F%3A\n";

    // Build ~1.5 MiB near-limit payload with dense ANSI/OSC + invisible Unicode + URL encoding
    let mut big_payload = String::with_capacity(1_600_000);
    while big_payload.len() < 1_500_000 {
        big_payload.push_str(ansi_chunk);
    }
    big_payload.push_str(&format!(
        "\nexport \u{200B}AWS_ACCESS_KEY_ID\u{FEFF}={}\n",
        synth_aws
    ));

    let start = std::time::Instant::now();
    let res = engine.scan_and_sanitize(&big_payload);
    let elapsed = start.elapsed();

    assert!(
        res.has_secret,
        "must detect secret inside 1.5 MiB obfuscated payload"
    );
    assert!(res.sanitized_text.contains("[REDACTED]"));
    assert!(!res.sanitized_text.contains(&synth_aws));
    // Unoptimized debug builds are significantly slower than release builds on dense 1.5 MiB
    // multi-layer obfuscated payloads; use 30s only as a coarse guard against catastrophic O(n^2)
    // regressions (not a production performance target), while keeping the strict 10s bound in release.
    #[cfg(debug_assertions)]
    let max_elapsed = Duration::from_secs(30);
    #[cfg(not(debug_assertions))]
    let max_elapsed = Duration::from_secs(10);

    assert!(
        elapsed < max_elapsed,
        "1.5 MiB obfuscated scan exceeded {:?} ceiling: {:?}",
        max_elapsed,
        elapsed
    );

    // Also test ~56 KiB payload via POST /api/scan (near 64 KiB MAX_BODY_BYTES)
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    let mut api_text = String::with_capacity(35_000);
    while api_text.len() < 30_000 {
        api_text.push_str(ansi_chunk);
    }
    api_text.push_str(&format!(" KEY={}", synth_aws));
    let json_body = serde_json::json!({ "text": api_text }).to_string();
    assert!(json_body.len() < 64 * 1024);

    let (code, _, resp_body) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            json_body.len(),
            json_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(parsed["has_secret"], true);
    assert!(!resp_body.contains(&synth_aws));

    server.shutdown();
}

#[test]
fn test_p8_02b_crash_recovery_leftover_tmp_files_safe() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("tmp_recovery");
    std::env::set_var("SECRETGUARD_DIR", dir.path());
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");

    append_sample_record(&ledger_path);
    std::fs::write(&vault_path, b"valid-vault-placeholder").unwrap();

    // Simulate interrupted atomic writes leaving leftover .tmp files
    std::fs::write(dir.path().join("audit_ledger.json.tmp"), b"{corrupt-tmp").unwrap();
    std::fs::write(dir.path().join("audit_checkpoint.json.tmp"), b"{corrupt-cp").unwrap();
    std::fs::write(dir.path().join(".vault.99999.tmp"), b"corrupt-vault-tmp").unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "verified");
    assert_eq!(parsed["vault"]["available"], true);
    assert_eq!(parsed["status"], "healthy");

    server.shutdown();
    std::env::remove_var("SECRETGUARD_DIR");
}
