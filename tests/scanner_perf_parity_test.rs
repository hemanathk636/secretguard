use secretguard::scanner::{scan_staged_blobs_in_dir_with_limit, DEFAULT_MAX_STAGED_BLOB_SIZE};
use secretguard::vault::StreamSanitizer;
use secretguard::SecretGuardEngine;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sg_p18_2_{}_{}_{}", tag, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn synthetic_openai_key() -> String {
    format!(
        "{}{}",
        "sk-proj-", "PerfParityKey1234567890abcdef1234567890"
    )
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn synthetic_github_token() -> String {
    format!("{}{}", "ghp_", "PerfParityToken1234567890abcdef12345")
}

#[test]
fn test_phase18_2_clean_secret_unicode_ansi_nul_base64_and_whitelist_parity() {
    let oai = synthetic_openai_key();
    let gh = synthetic_github_token();
    let whitelisted = format!("{}{}", "sk-proj-", "WhitelistedExampleKey1234567890abcdef");
    let engine = SecretGuardEngine::new().with_whitelist(vec![whitelisted.clone()]);

    // 1. Clean input fast path preserves exact text and reports no secret
    let clean = "cargo test --locked --all -- --test-threads=1\nexport APP_MODE=safe\n";
    let res_clean = engine.scan_and_sanitize(clean);
    assert!(!res_clean.has_secret);
    assert_eq!(res_clean.sanitized_text, clean);
    assert_eq!(res_clean.synthetic_text, clean);
    assert!(res_clean.matched_rules.is_empty());

    // 2. Single and multiple secrets (including overlapping/adjacent tokens)
    let multi = format!(
        "PRIMARY={}\nSECONDARY={}\nWHITELIST={}\n",
        oai, gh, whitelisted
    );
    let res_multi = engine.scan_and_sanitize(&multi);
    assert!(res_multi.has_secret);
    assert!(!res_multi.sanitized_text.contains(&oai));
    assert!(!res_multi.sanitized_text.contains(&gh));
    assert!(res_multi.sanitized_text.contains(&whitelisted));
    assert!(res_multi.sanitized_text.contains("[REDACTED]"));

    // 3. Invisible Unicode + ANSI CSI obfuscation
    let ansi_unicode = format!(
        "TOKEN=\x1b[31m{}\u{200B}{}\x1b[0m\n",
        &oai[..10],
        &oai[10..]
    );
    let res_obf = engine.scan_and_sanitize(&ansi_unicode);
    assert!(res_obf.has_secret);
    assert!(!res_obf.sanitized_text.contains(&oai[10..]));

    // 4. NUL-byte separation handled safely without crashing or leaking
    let nul_payload = format!("SAFE\0SECRET={}\0END", gh);
    let res_nul = engine.scan_and_sanitize(&nul_payload);
    assert!(res_nul.has_secret);
    assert!(!res_nul.sanitized_text.contains(&gh));

    // 5. Base64-encoded secret detection
    let b64_payload = format!("AUTH_B64={}", encode_b64(oai.as_bytes()));
    let res_b64 = engine.scan_and_sanitize(&b64_payload);
    assert!(res_b64.has_secret);
    assert!(res_b64.sanitized_text.contains("[REDACTED_ENCODED_SECRET]"));
}

#[test]
fn test_phase18_2_concurrent_engine_construction_and_large_bounded_input() {
    let oai = Arc::new(synthetic_openai_key());
    let mut handles = Vec::new();
    for t in 0..8 {
        let key = Arc::clone(&oai);
        handles.push(thread::spawn(move || {
            for i in 0..10 {
                let engine = SecretGuardEngine::new();
                assert!(engine.patterns_len() >= 24);
                let clean = format!("thread={} iter={} status=ok\n", t, i);
                let r_clean = engine.scan_and_sanitize(&clean);
                assert!(!r_clean.has_secret);

                let dirty = format!("thread={} KEY={}\n", t, key);
                let r_dirty = engine.scan_and_sanitize(&dirty);
                assert!(r_dirty.has_secret);
                assert!(!r_dirty.sanitized_text.contains(key.as_str()));
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // Large bounded input (256 KiB clean + 1 secret)
    let engine = SecretGuardEngine::new();
    let mut large = "export CLEAN_LINE=1234567890\n".repeat(9000);
    large.push_str(&format!("LEAK={}\n", oai));
    let res = engine.scan_and_sanitize(&large);
    assert!(res.has_secret);
    assert!(!res.sanitized_text.contains(oai.as_str()));
}

#[test]
fn test_phase18_2_staged_scanning_and_stream_sanitizer_holdback_parity() {
    // 1. Staged scanning parity in a temporary git repo
    let dir = temp_test_dir("staged_parity");
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .expect("git cmd");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "user.name", "SecretGuard Test"]);
    run_git(&["config", "user.email", "test@secretguard.dev"]);

    let oai = synthetic_openai_key();
    fs::write(dir.join("clean.txt"), "APP_MODE=safe\n").unwrap();
    fs::write(dir.join("leak.env"), format!("OPENAI_API_KEY={}\n", oai)).unwrap();
    run_git(&["add", "clean.txt", "leak.env"]);

    let engine = SecretGuardEngine::new();
    let findings =
        scan_staged_blobs_in_dir_with_limit(&engine, Some(&dir), DEFAULT_MAX_STAGED_BLOB_SIZE)
            .expect("scan staged blobs");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "leak.env");

    // 2. StreamSanitizer 16 KiB holdback parity across split chunks
    let mut sanitizer = StreamSanitizer::new();
    let mut out = Vec::new();
    let mut huge_pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    huge_pem.push_str(&"A".repeat(StreamSanitizer::MAX_STATEFUL_HOLD_LIMIT + 128));
    let bytes = huge_pem.as_bytes();
    for chunk in bytes.chunks(1024) {
        sanitizer
            .sanitize_chunk(chunk, &engine, &mut out)
            .expect("sanitize_chunk");
    }
    sanitizer
        .flush_final(&engine, &mut out)
        .expect("flush_final");
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        rendered.contains("REDACTED")
            || !rendered.contains(&"A".repeat(StreamSanitizer::MAX_STATEFUL_HOLD_LIMIT))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase18_2_rust_native_latency_measurement() {
    // Deterministic in-process measurement (no brittle wall-clock pass/fail thresholds)
    let mut new_samples_us = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let eng = SecretGuardEngine::new();
        std::hint::black_box(eng.patterns_len());
        new_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    new_samples_us.sort_by(|a, b| a.total_cmp(b));

    let engine = SecretGuardEngine::new();
    let clean = "cargo test --locked --all -- --test-threads=1 && git status";
    let mut clean_samples_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let res = engine.scan_and_sanitize(clean);
        std::hint::black_box(res.has_secret);
        clean_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    clean_samples_us.sort_by(|a, b| a.total_cmp(b));

    let dirty = format!("export OPENAI_API_KEY={}", synthetic_openai_key());
    let mut dirty_samples_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let res = engine.scan_and_sanitize(&dirty);
        std::hint::black_box(res.has_secret);
        dirty_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    dirty_samples_us.sort_by(|a, b| a.total_cmp(b));

    println!(
        "[Phase 18.2 Perf] Engine::new() median={:.2}us p95={:.2}us (n=50)",
        new_samples_us[25], new_samples_us[47]
    );
    println!(
        "[Phase 18.2 Perf] scan_and_sanitize(clean) median={:.2}us p95={:.2}us (n=500)",
        clean_samples_us[250], clean_samples_us[475]
    );
    println!(
        "[Phase 18.2 Perf] scan_and_sanitize(secret) median={:.2}us p95={:.2}us (n=500)",
        dirty_samples_us[250], dirty_samples_us[475]
    );
}
