use secretguard::artifact::{scan_artifact_bytes, ArtifactFormat, ArtifactScanLimits};
use secretguard::vault::StreamSanitizer;
use secretguard::SecretGuardEngine;
use std::io::{Cursor, Write};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn test_detection_quality_multiline_pem_and_unicode_delimiters() {
    let engine = SecretGuardEngine::new();
    let pem = format!(
        "{}RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y5k1vABCDEFGH1234567890=\n-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN "
    );
    // Line-oriented engine detects the PEM header; StreamSanitizer performs full multiline body redaction.
    let res = engine.scan_and_sanitize(&pem);
    assert!(res.has_secret, "Multiline PEM block must be detected");
    assert!(
        !res.sanitized_text
            .contains(&format!("{}RSA PRIVATE KEY-----", "-----BEGIN ")),
        "PEM header must be redacted"
    );

    let mut pem_sanitizer = StreamSanitizer::new();
    let mut pem_out = Vec::new();
    pem_sanitizer
        .sanitize_chunk(pem.as_bytes(), &engine, &mut pem_out)
        .unwrap();
    pem_sanitizer.flush_final(&engine, &mut pem_out).unwrap();
    let pem_sanitized = String::from_utf8_lossy(&pem_out);
    assert!(
        !pem_sanitized.contains("MIIEowIBAAKCAQEA"),
        "StreamSanitizer must redact multiline PEM body without partial leakage"
    );

    let aws = ["AKIA", "9X8W7V6U5T4S3R2Q"].concat();
    let unicode_line = format!("TOKEN\u{200B}=\u{202E}\"{}\"", aws);
    let ures = engine.scan_and_sanitize(&unicode_line);
    assert!(
        ures.has_secret,
        "Zero-width/BiDi obfuscated key must be detected"
    );
    assert!(
        !ures.sanitized_text.contains(&aws),
        "Unicode-obfuscated key must be redacted"
    );
}

#[test]
fn test_detection_quality_quoted_escaped_and_placeholders() {
    let engine = SecretGuardEngine::new();
    let aws = ["AKIA", "9X8W7V6U5T4S3R2Q"].concat();
    let quoted = format!("AWS_KEY='{}' DB_PASS='{}'", aws, "Str0ngP@ss\\!'123");
    let res = engine.scan_and_sanitize(&quoted);
    assert!(res.has_secret, "Quoted key must be detected");
    assert!(!res.sanitized_text.contains(&aws));

    let clean_placeholder = [
        "API_KEY=",
        "$YOUR_API_KEY_HERE\n",
        "OTHER=",
        "${TOKEN_FROM_ENV}\n",
    ]
    .concat();
    let pres = engine.scan_and_sanitize(&clean_placeholder);
    assert!(
        !pres.has_secret,
        "Environment variable references/placeholders must not trigger false positives"
    );
}

#[test]
fn test_detection_quality_streaming_chunk_boundary_zero_leak() {
    let engine = SecretGuardEngine::new();
    let mut sanitizer = StreamSanitizer::new();
    let key = ["ghp_", "1234567890abcdef1234567890abcdef1234"].concat();
    let full = format!("prefix {} suffix\n", key);
    let split = full.find(&key).unwrap() + 10;

    let mut out1 = Vec::new();
    sanitizer
        .sanitize_chunk(&full.as_bytes()[..split], &engine, &mut out1)
        .unwrap();
    let mut out2 = Vec::new();
    sanitizer
        .sanitize_chunk(&full.as_bytes()[split..], &engine, &mut out2)
        .unwrap();
    sanitizer.flush_final(&engine, &mut out2).unwrap();

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out1),
        String::from_utf8_lossy(&out2)
    );
    assert!(
        !combined.contains(&key),
        "Split-chunk key must never leak raw bytes"
    );
    assert!(
        combined.contains("[REDACTED]"),
        "Split-chunk key must be redacted"
    );
}

#[test]
fn test_detection_quality_binary_archive_bounds_and_json_sarif_redaction() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let aws = ["AKIA", "9X8W7V6U5T4S3R2Q"].concat();
    let binary_blob = [0x00, 0x01, 0x02, 0xFF, 0xFE, 0x00, b'A'];
    let bytes = build_zip(&[
        ("bin/data.bin", &binary_blob),
        ("cfg/.env", format!("AWS_KEY={}\n", aws).as_bytes()),
    ]);

    let report = scan_artifact_bytes("bundle.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect("scan ok");
    assert!(!report.clean);
    let json = serde_json::to_string(&report).expect("serialize json");
    assert!(!json.contains(&aws), "JSON report must redact raw key");
    assert!(
        json.contains("[REDACTED]"),
        "JSON report must contain [REDACTED]"
    );

    let sarif_log = secretguard::sarif::sarif_from_artifact(&report, true);
    let sarif = serde_json::to_string(&sarif_log).expect("serialize sarif");
    assert!(!sarif.contains(&aws), "SARIF report must redact raw key");

    let tight_limits = ArtifactScanLimits {
        max_archive_bytes: 8,
        ..ArtifactScanLimits::default()
    };
    let err = scan_artifact_bytes(
        "huge.zip",
        &bytes,
        ArtifactFormat::Zip,
        &tight_limits,
        &engine,
    )
    .expect_err("oversized archive must fail closed");
    assert!(err.contains("huge.zip"));
}
