use secretguard::audit::AuditLedger;
use secretguard::dashboard::DashboardServer;
use secretguard::encoding::{decode_base64, decode_url_percent, find_encoded_candidates};
use secretguard::identity::IdentityContext;
use secretguard::ipc::IpcServer;
use secretguard::policy::{AuthorizationDecision, OperationRequest, OperationType};
use secretguard::vault::{load_vault, save_vault, VaultStore, TERMINAL_INPUT_LOCK};
use secretguard::{parse_ansi_escape_len, SecretGuardEngine};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Deterministic SplitMix64 PRNG for 100% reproducible offline fuzzing across OSes.
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        if out.len() > max_len {
            out.truncate(max_len);
        }
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] ^= 1u8 << (self.next_usize(8) as u8);
                }
                1 if out.len() > 1 => {
                    let new_len = 1 + self.next_usize(out.len());
                    out.truncate(new_len);
                }
                2 if out.len() < max_len => {
                    let idx = self.next_usize(out.len() + 1);
                    let byte = (self.next_u64() & 0xff) as u8;
                    out.insert(idx, byte);
                }
                3 if !out.is_empty() && out.len() + 2 <= max_len => {
                    let idx = self.next_usize(out.len());
                    let b = out[idx];
                    out.insert(idx, b);
                }
                _ if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] = match self.next_usize(6) {
                        0 => 0x00,
                        1 => b'\n',
                        2 => b'\r',
                        3 => b'%',
                        4 => 0x1b,
                        _ => b'=',
                    };
                }
                _ => {}
            }
        }
        out
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_p803_{}_{}_{}",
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

#[test]
fn test_fuzz_encoding_decoders_and_candidate_extraction() {
    let mut rng = DetRng::new(0x5EC7_E76A_D008_0001);
    let seeds: &[&[u8]] = &[
        b"SGVsbG8td29ybGQtMTIzNDU2Nzg5MA==",
        b"dGVzdF9wYXlsb2FkX3dpdGhfcGFkZGluZz09",
        b"====\r\n====",
        b"%2F%3A%40%00%FF%25%2",
        b"export SAMPLE=SGVsbG8td29ybGQtMTIzNDU2&other=%2Fapi%2Fv1",
        b"\xef\xbb\xbf\xe2\x80\x8b%73%6b%2dtest",
    ];

    for i in 0..500 {
        let mutated = if i % 4 == 0 {
            let len = rng.next_usize(512);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            buf
        } else {
            let seed = seeds[i % seeds.len()];
            rng.mutate_bytes(seed, 2048)
        };
        let input = String::from_utf8_lossy(&mutated).into_owned();

        let b1 = decode_base64(&input);
        let b2 = decode_base64(&input);
        assert_eq!(b1, b2, "decode_base64 must be deterministic");
        if let Some(ref decoded) = b1 {
            assert!(decoded.len() <= input.len());
        }

        let u1 = decode_url_percent(&input);
        let u2 = decode_url_percent(&input);
        assert_eq!(u1, u2, "decode_url_percent must be deterministic");
        if let Some(ref decoded) = u1 {
            assert!(decoded.len() <= input.len());
        }

        let c1 = find_encoded_candidates(&input);
        let c2 = find_encoded_candidates(&input);
        assert_eq!(c1, c2, "find_encoded_candidates must be deterministic");
    }
}

#[test]
fn test_fuzz_scanner_and_ansi_unicode_parsers() {
    let mut rng = DetRng::new(0x5EC7_E76A_D008_0002);
    let engine = SecretGuardEngine::new();
    let _ = engine.scan_and_sanitize("warmup");

    // 1. Fuzz parse_ansi_escape_len across arbitrary byte slices & offsets
    let ansi_seeds: &[&[u8]] = &[
        b"\x1b[31;1mSECRET\x1b[0m",
        b"\x1b]0;window title\x07",
        b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\",
        b"\x9b31mCSI_C1\x1b",
        b"\x1b[999999999999999999999m",
    ];
    for i in 0..300 {
        let bytes = if i % 3 == 0 {
            let len = rng.next_usize(256);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            buf
        } else {
            rng.mutate_bytes(ansi_seeds[i % ansi_seeds.len()], 512)
        };
        for start in 0..bytes.len().min(32) {
            if let Some(seq_len) = parse_ansi_escape_len(&bytes, start) {
                assert!(seq_len >= 1);
                assert!(start + seq_len <= bytes.len());
            }
        }
    }

    // 2. Fuzz SecretGuardEngine::scan_and_sanitize with mixed ANSI + invisible Unicode + NULs
    let scan_seeds: &[&[u8]] = &[
        b"export \x1b[31mAPI_KEY\x1b[0m=\xe2\x80\x8bsynth_val",
        b"\x00\x00\xef\xbb\xbf\xe2\x80\xaeAKIA_PARTIAL",
        b"curl -H 'Authorization: Bearer test' https://example.com",
    ];
    for i in 0..200 {
        let bytes = rng.mutate_bytes(scan_seeds[i % scan_seeds.len()], 4096);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let r1 = engine.scan_and_sanitize(&text);
        let r2 = engine.scan_and_sanitize(&text);
        assert_eq!(r1.has_secret, r2.has_secret);
        assert_eq!(r1.matched_rules, r2.matched_rules);
        assert_eq!(r1.sanitized_text, r2.sanitized_text);
    }
}

#[test]
fn test_fuzz_dashboard_http_framing_and_malformed_requests() {
    let mut rng = DetRng::new(0x5EC7_E76A_D008_0003);
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let seeds: Vec<Vec<u8>> = vec![
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).into_bytes(),
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{{\"text\":\"abc\"}}",
            port
        )
        .into_bytes(),
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session=bad\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{{\"token\":\"x\"}}",
            port
        )
        .into_bytes(),
    ];

    for i in 0..40 {
        let mut mutated = rng.mutate_bytes(&seeds[i % seeds.len()], 2048);
        // Ensure mutated HTTP headers terminate with \r\n\r\n so tests do not wait 5s per case
        if !mutated.windows(4).any(|w| w == b"\r\n\r\n") {
            mutated.extend_from_slice(b"\r\n\r\n");
        }
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.write_all(&mutated);
        let _ = s.flush();
        let _ = s.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        if !resp.is_empty() {
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 "),
                "response must be valid HTTP/1.1, got: {}",
                text
            );
        }
    }

    // Server must still serve valid requests cleanly after fuzzing
    let mut ok_stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let _ = ok_stream.set_read_timeout(Some(Duration::from_secs(3)));
    ok_stream
        .write_all(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes())
        .unwrap();
    let _ = ok_stream.flush();
    let mut ok_resp = Vec::new();
    let _ = ok_stream.read_to_end(&mut ok_resp);
    assert!(String::from_utf8_lossy(&ok_resp).starts_with("HTTP/1.1 200 OK"));

    server.shutdown();
}

#[test]
fn test_fuzz_ipc_framing_and_malformed_json() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("ipc_fuzz");
    std::env::set_var("SECRETGUARD_DIR", dir.path());

    let mut rng = DetRng::new(0x5EC7_E76A_D008_0004);
    let server = Arc::new(IpcServer::new());
    let port = Arc::clone(&server)
        .start_background()
        .expect("start IPC server");

    let seeds: &[&[u8]] = &[
        b"{\"Authenticate\":{\"token\":\"bad\",\"client_name\":\"fuzz\",\"pid\":1}}\n",
        b"{\"InvalidVariant\":{}}\n",
        b"not-json-at-all\n",
    ];

    for i in 0..40 {
        let mut mutated = rng.mutate_bytes(seeds[i % seeds.len()], 2048);
        if !mutated.contains(&b'\n') {
            mutated.push(b'\n');
        }
        let mut s = TcpStream::connect(format!("127.0.0.1:{}", port)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = s.write_all(&mutated);
        let _ = s.flush();
        let _ = s.shutdown(Shutdown::Write);
        let mut line = String::new();
        let mut reader = BufReader::new(s);
        let _ = reader.read_line(&mut line);
        assert!(
            line.contains("-32700")
                || line.contains("-32600")
                || line.contains("AuthenticateResponse"),
            "unexpected IPC fuzz response: {}",
            line
        );
    }

    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_fuzz_audit_ledger_and_checkpoint_deserialization_fail_closed() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("audit_fuzz");
    std::env::set_var("SECRETGUARD_DIR", dir.path());

    let ledger_path = dir.path().join("audit_ledger.json");
    let checkpoint_path = dir.path().join("audit_checkpoint.json");

    let requester = IdentityContext::current();
    let req = OperationRequest::new(
        requester,
        "FUZZ_CRED",
        OperationType::HttpGet,
        "https://api.github.com/user",
    );
    AuditLedger::append_decision_atomic(
        &req,
        &AuthorizationDecision::AllowDelegated,
        Some(&ledger_path),
    )
    .expect("seed valid ledger");

    let valid_ledger_bytes = std::fs::read(&ledger_path).unwrap();
    let valid_cp_bytes = std::fs::read(&checkpoint_path).unwrap();
    let valid_ledger_val: serde_json::Value = serde_json::from_slice(&valid_ledger_bytes).unwrap();
    let valid_cp_val: serde_json::Value = serde_json::from_slice(&valid_cp_bytes).unwrap();

    let mut rng = DetRng::new(0x5EC7_E76A_D008_0005);
    for i in 0..100 {
        if i % 2 == 0 {
            let mutated_ledger = rng.mutate_bytes(&valid_ledger_bytes, 8192);
            if mutated_ledger == valid_ledger_bytes
                || serde_json::from_slice::<serde_json::Value>(&mutated_ledger)
                    .ok()
                    .as_ref()
                    == Some(&valid_ledger_val)
            {
                continue;
            }
            std::fs::write(&ledger_path, &mutated_ledger).unwrap();
            std::fs::write(&checkpoint_path, &valid_cp_bytes).unwrap();
        } else {
            let mutated_cp = rng.mutate_bytes(&valid_cp_bytes, 4096);
            if mutated_cp == valid_cp_bytes
                || serde_json::from_slice::<serde_json::Value>(&mutated_cp)
                    .ok()
                    .as_ref()
                    == Some(&valid_cp_val)
            {
                continue;
            }
            std::fs::write(&ledger_path, &valid_ledger_bytes).unwrap();
            std::fs::write(&checkpoint_path, &mutated_cp).unwrap();
        }

        if let Ok(loaded) = AuditLedger::load(Some(&ledger_path)) {
            // If load returned Ok (e.g. empty), verify_integrity must NOT report Ok(n > 0)
            if let Ok(count) = loaded.verify_integrity() {
                assert_eq!(
                    count, 0,
                    "mutated ledger must never verify non-zero records"
                );
            }
        }
    }

    // Explicit semantic mutation checks on non-zero ledger and checkpoint
    let ledger_str = String::from_utf8(valid_ledger_bytes.clone()).unwrap();
    let tampered_target = ledger_str.replace("domain=api.github.com", "domain=api.github.con");
    assert_ne!(ledger_str, tampered_target);
    std::fs::write(&ledger_path, tampered_target.as_bytes()).unwrap();
    std::fs::write(&checkpoint_path, &valid_cp_bytes).unwrap();
    assert!(
        AuditLedger::load(Some(&ledger_path)).is_err(),
        "semantic target_resource mutation must fail closed"
    );

    let cp_str = String::from_utf8(valid_cp_bytes.clone()).unwrap();
    let tampered_cp = cp_str.replacen("0", "1", 1);
    assert_ne!(cp_str, tampered_cp);
    std::fs::write(&ledger_path, &valid_ledger_bytes).unwrap();
    std::fs::write(&checkpoint_path, tampered_cp.as_bytes()).unwrap();
    assert!(
        AuditLedger::load(Some(&ledger_path)).is_err(),
        "semantic checkpoint mutation must fail closed"
    );

    std::env::remove_var("SECRETGUARD_DIR");
}

#[test]
fn test_fuzz_vault_corrupted_ciphertext_and_headers_fail_closed() {
    let _lock = TERMINAL_INPUT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TempDirGuard::new("vault_fuzz");
    let vault_path = dir.path().join("vault.enc");
    std::env::set_var("SECRETGUARD_DIR", dir.path());
    std::env::set_var("SECRETGUARD_VAULT_PATH", &vault_path);

    let passphrase = "fuzz-vault-passphrase";
    let mut store = VaultStore::default();
    store
        .secrets
        .insert("SYNTH_KEY".to_string(), "synth-value-123".to_string());
    save_vault(&store, Some(passphrase)).expect("save seed vault");

    let valid_vault_bytes = std::fs::read(&vault_path).unwrap();
    let mut rng = DetRng::new(0x5EC7_E76A_D008_0006);

    for _ in 0..30 {
        let mutated = rng.mutate_bytes(&valid_vault_bytes, valid_vault_bytes.len() + 64);
        if mutated == valid_vault_bytes {
            continue;
        }
        std::fs::write(&vault_path, &mutated).unwrap();
        let res = load_vault(Some(passphrase));
        assert!(
            res.is_err(),
            "corrupted vault ciphertext/header must fail closed"
        );
    }

    std::env::remove_var("SECRETGUARD_VAULT_PATH");
    std::env::remove_var("SECRETGUARD_DIR");
}
