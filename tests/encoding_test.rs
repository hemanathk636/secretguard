mod common;

use secretguard::encoding::decode_base64;
use secretguard::SecretGuardEngine;

#[test]
fn test_base64_decode_utility() {
    let raw = "Hello, SecretGuard!";
    // "Hello, SecretGuard!" in base64: SGVsbG8sIFNlY3JldEd1YXJkIQ==
    let b64 = "SGVsbG8sIFNlY3JldEd1YXJkIQ==";
    let decoded = decode_base64(b64).expect("Failed to decode valid base64");
    assert_eq!(decoded, raw);
}

#[test]
fn test_base64_encoded_openai_key_detection() {
    let engine = SecretGuardEngine::new();

    let raw_key = common::synth_openai_key();
    let b64_token = encode_b64(raw_key.as_bytes());
    let command = format!("echo {} | base64 -d", b64_token);

    let res = engine.scan_and_sanitize(&command);
    assert!(
        res.has_secret,
        "Engine failed to catch Base64-encoded OpenAI key"
    );
    assert!(res
        .matched_rules
        .iter()
        .any(|r| r.contains("Encoded (OpenAI API Key)")));
    assert!(!res.sanitized_text.contains(&b64_token));
    assert!(res.sanitized_text.contains("[REDACTED_ENCODED_SECRET]"));
}

#[test]
fn test_base64_encoded_aws_key_detection() {
    let engine = SecretGuardEngine::new();

    let raw_aws = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let b64_token = encode_b64(raw_aws.as_bytes());
    let command = format!("export AWS_B64_KEY={}", b64_token);

    let res = engine.scan_and_sanitize(&command);
    assert!(
        res.has_secret,
        "Engine failed to catch Base64-encoded AWS key"
    );
    assert!(res
        .matched_rules
        .iter()
        .any(|r| r.contains("Encoded (AWS Access Key)")));
    assert!(!res.sanitized_text.contains(&b64_token));
}

#[test]
fn test_url_encoded_secret_detection() {
    let engine = SecretGuardEngine::new();

    // Database connection string with percent-encoded characters (assembled dynamically)
    let url_encoded = [
        "postgres%3A%2F%2F",
        "admin%3A",
        "my",
        "pass",
        "word123%40",
        "db.internal%3A5432%2Fprod",
    ]
    .concat();
    let command = format!("DATABASE_URL={}", url_encoded);

    let res = engine.scan_and_sanitize(&command);
    assert!(
        res.has_secret,
        "Engine failed to catch URL percent-encoded database connection string"
    );
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn test_base64_utf8_invisible_unicode_detection_and_binary_rejection() {
    let engine = SecretGuardEngine::new();
    let openai = ["sk-proj-", "1234567890", "abcdef", "1234567890", "abcdef"].concat();

    // 1. Base64 credential containing U+200D is detected
    let with_zwj = format!("{}\u{200D}{}", &openai[..10], &openai[10..]);
    let b64_zwj = encode_b64(with_zwj.as_bytes());
    let res_zwj = engine.scan_and_sanitize(&format!("echo {} | base64 -d", b64_zwj));
    assert!(res_zwj.has_secret);
    assert!(res_zwj
        .matched_rules
        .iter()
        .any(|r| r.contains("Encoded (OpenAI API Key)")));
    assert!(!res_zwj.sanitized_text.contains(&b64_zwj));

    // 2. Base64 credential containing multiple invisible Unicode chars is detected
    let with_multi = format!(
        "{}\u{200B}{}\u{200C}{}\u{200D}{}\u{FEFF}{}\u{00AD}{}\u{2060}{}",
        &openai[..6],
        &openai[6..12],
        &openai[12..18],
        &openai[18..24],
        &openai[24..30],
        &openai[30..36],
        &openai[36..],
    );
    let b64_multi = encode_b64(with_multi.as_bytes());
    let res_multi = engine.scan_and_sanitize(&format!("echo {} | base64 -d", b64_multi));
    assert!(res_multi.has_secret);
    assert!(res_multi
        .matched_rules
        .iter()
        .any(|r| r.contains("Encoded (OpenAI API Key)")));
    assert!(!res_multi.sanitized_text.contains(&b64_multi));

    // 3. Valid ordinary Unicode text is accepted by decode_base64
    let unicode_text = "café 日本語 🚀 ключ";
    let b64_unicode = encode_b64(unicode_text.as_bytes());
    assert_eq!(decode_base64(&b64_unicode).as_deref(), Some(unicode_text));

    // 4. Invalid UTF-8 payload is rejected
    let invalid_utf8: [u8; 12] = [
        0xFF, 0xFE, 0x80, 0x81, b'a', b'b', b'c', b'd', b'e', b'f', 0xC3, 0x28,
    ];
    let b64_invalid = encode_b64(&invalid_utf8);
    assert_eq!(decode_base64(&b64_invalid), None);

    // 5. Binary / control-heavy payload is rejected (C0 NUL/SOH and C1 control)
    let binary_bytes: [u8; 12] = [
        0x00, 0x01, 0x02, 0x07, b't', b'e', b's', b't', 0x7F, 0x1B, b'a', b'b',
    ];
    let b64_bin = encode_b64(&binary_bytes);
    assert_eq!(decode_base64(&b64_bin), None);

    let c1_ctrl = "hello\u{0085}world123";
    let b64_c1 = encode_b64(c1_ctrl.as_bytes());
    assert_eq!(decode_base64(&b64_c1), None);
}
