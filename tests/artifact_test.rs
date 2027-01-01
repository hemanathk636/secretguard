use flate2::write::GzEncoder;
use flate2::Compression;
use secretguard::artifact::{
    sanitize_display_path, sanitize_entry_path, scan_artifact_bytes, scan_artifact_path,
    ArtifactFormat, ArtifactScanLimits,
};
use secretguard::SecretGuardEngine;
use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::Command;
use tar::{Builder as TarBuilder, EntryType, Header as TarHeader};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).expect("start zip entry");
            zw.write_all(data).expect("write zip entry");
        }
        zw.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut tb = TarBuilder::new(&mut buf);
        for (name, data) in entries {
            let mut hdr = TarHeader::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_cksum();
            tb.append_data(&mut hdr, *name, Cursor::new(*data))
                .expect("append tar entry");
        }
        tb.finish().expect("finish tar");
    }
    buf
}

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let tar_bytes = build_tar(entries);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&tar_bytes).expect("write gzip");
    enc.finish().expect("finish gzip")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_artifact_test_{}_{}_{:x}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("mkdir temp");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_clean_zip_tar_targz_report_clean() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let files = [("src/index.js", b"console.log('hello world');\n".as_slice())];

    for (name, bytes, fmt) in [
        ("clean.zip", build_zip(&files), ArtifactFormat::Zip),
        ("clean.tar", build_tar(&files), ArtifactFormat::Tar),
        ("clean.tar.gz", build_tar_gz(&files), ArtifactFormat::TarGz),
    ] {
        let report = scan_artifact_bytes(name, &bytes, fmt, &limits, &engine).expect("scan ok");
        assert!(report.clean, "{} should be clean", name);
        assert_eq!(report.findings.len(), 0);
        assert_eq!(report.stats.entries_scanned, 1);
    }
}

#[test]
fn test_secret_detected_without_raw_leak_across_formats() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let suffix = "ArtifactSecretLeakTest9876543210abcd";
    let fake_key = format!("{}{}", "sk-proj-", suffix);
    let content = format!("OPENAI_API_KEY={}\n", fake_key);
    let files = [("dist/config.txt", content.as_bytes())];

    for (name, bytes, fmt) in [
        ("leak.zip", build_zip(&files), ArtifactFormat::Zip),
        ("leak.tar", build_tar(&files), ArtifactFormat::Tar),
        ("leak.tar.gz", build_tar_gz(&files), ArtifactFormat::TarGz),
    ] {
        let report = scan_artifact_bytes(name, &bytes, fmt, &limits, &engine).expect("scan ok");
        assert!(!report.clean, "{} should detect secret", name);
        assert!(!report.findings.is_empty());
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(
            !json.contains(suffix),
            "raw secret leaked in JSON for {}",
            name
        );
        assert!(
            json.contains("[REDACTED]"),
            "expected redaction marker in {}",
            name
        );
    }
}

#[test]
fn test_sensitive_filename_flagged_and_example_ignored() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let bytes = build_zip(&[
        (".env.production", b"APP_NAME=demo\n"),
        (".env.example", b"APP_NAME=demo\n"),
    ]);
    let report = scan_artifact_bytes("pkg.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect("scan ok");
    assert!(!report.clean);
    assert!(report
        .findings
        .iter()
        .any(|f| f.entry_path == ".env.production" && f.rule_id == "SG_FILE_ENV"));
    assert!(!report
        .findings
        .iter()
        .any(|f| f.entry_path == ".env.example"));
}

#[test]
fn test_nested_archive_scanned_and_depth_limit_enforced() {
    let engine = SecretGuardEngine::new();
    let suffix = "NestedArchiveToken9876543210abcdef12";
    let fake_key = format!("{}{}", "sk-proj-", suffix);
    let inner_tgz = build_tar_gz(&[("inner.txt", format!("API_KEY={}\n", fake_key).as_bytes())]);
    let outer_zip = build_zip(&[("layer.tar.gz", inner_tgz.as_slice())]);

    let ok_limits = ArtifactScanLimits::default();
    let report = scan_artifact_bytes(
        "outer.zip",
        &outer_zip,
        ArtifactFormat::Zip,
        &ok_limits,
        &engine,
    )
    .expect("nested scan ok");
    assert!(!report.clean);
    assert_eq!(report.stats.nested_archives_scanned, 1);
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(!json.contains(suffix));

    let shallow_limits = ArtifactScanLimits {
        max_depth: 0,
        ..ArtifactScanLimits::default()
    };
    let err = scan_artifact_bytes(
        "outer.zip",
        &outer_zip,
        ArtifactFormat::Zip,
        &shallow_limits,
        &engine,
    )
    .unwrap_err();
    assert!(err.contains("maximum nesting depth"));
}

#[test]
fn test_path_traversal_and_absolute_paths_rejected() {
    assert!(sanitize_entry_path("../../etc/passwd").is_err());
    assert!(sanitize_entry_path("/etc/shadow").is_err());
    assert!(sanitize_entry_path("C:\\Windows\\win.ini").is_err());
    assert!(sanitize_entry_path("a\0b").is_err());
    assert_eq!(sanitize_entry_path("src\\app.js").unwrap(), "src/app.js");

    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let bytes = build_zip(&[("../../evil.txt", b"safe content\n")]);
    let report = scan_artifact_bytes("trav.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect("scan ok");
    assert_eq!(report.stats.unsafe_paths_skipped, 1);
    assert!(report.findings.iter().any(|f| f.rule_id == "SG_ART_PATH"));
}

#[test]
fn test_tar_symlink_skipped_safely() {
    let mut buf = Vec::new();
    {
        let mut tb = TarBuilder::new(&mut buf);
        let mut hdr = TarHeader::new_gnu();
        hdr.set_entry_type(EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_link_name("/etc/passwd").expect("link name");
        hdr.set_cksum();
        tb.append_data(&mut hdr, "link_to_passwd", Cursor::new(&[] as &[u8]))
            .expect("append symlink");
        tb.finish().expect("finish tar");
    }

    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let report = scan_artifact_bytes("sym.tar", &buf, ArtifactFormat::Tar, &limits, &engine)
        .expect("scan ok");
    assert_eq!(report.stats.symlinks_skipped, 1);
    assert!(report.clean);
}

#[test]
fn test_entry_count_and_compression_ratio_limits_fail_closed() {
    let engine = SecretGuardEngine::new();
    let many = build_zip(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
    let count_limits = ArtifactScanLimits {
        max_entries: 2,
        ..ArtifactScanLimits::default()
    };
    let err = scan_artifact_bytes(
        "many.zip",
        &many,
        ArtifactFormat::Zip,
        &count_limits,
        &engine,
    )
    .unwrap_err();
    assert!(err.contains("entry count limit"));

    let bomb = build_zip(&[("zeros.txt", &vec![b'A'; 500_000])]);
    let ratio_limits = ArtifactScanLimits {
        max_compression_ratio: 10,
        ..ArtifactScanLimits::default()
    };
    let err = scan_artifact_bytes(
        "bomb.zip",
        &bomb,
        ArtifactFormat::Zip,
        &ratio_limits,
        &engine,
    )
    .unwrap_err();
    assert!(err.contains("Decompression-bomb"));
}

#[test]
fn test_malformed_archives_fail_closed() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let garbage = b"not a valid archive at all";
    assert!(
        scan_artifact_bytes("bad.zip", garbage, ArtifactFormat::Zip, &limits, &engine).is_err()
    );
    assert!(
        scan_artifact_bytes("bad.tar", garbage, ArtifactFormat::Tar, &limits, &engine).is_err()
    );
    assert!(scan_artifact_bytes(
        "bad.tar.gz",
        garbage,
        ArtifactFormat::TarGz,
        &limits,
        &engine
    )
    .is_err());
}

#[test]
fn test_multiline_pem_inside_archive_detected_and_redacted() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let hdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let ftr = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let pem = format!("{}\nMIIEowIBAAKCAQEAtestbody\n{}\n", hdr, ftr);
    let bytes = build_tar_gz(&[("certs/server.txt", pem.as_bytes())]);

    let report = scan_artifact_bytes(
        "pem.tar.gz",
        &bytes,
        ArtifactFormat::TarGz,
        &limits,
        &engine,
    )
    .expect("scan ok");
    assert!(!report.clean);
    assert!(report.findings.iter().any(|f| f.rule_id == "SG010"));
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(!json.contains("MIIEowIBAAKCAQEAtestbody"));
}

#[test]
fn test_cli_artifact_scan_exit_codes_and_json() {
    let tmp = TempDirGuard::new("cli");
    let bin = env!("CARGO_BIN_EXE_secretguard");

    let clean_path = tmp.0.join("clean.zip");
    fs::write(&clean_path, build_zip(&[("ok.txt", b"hello\n")])).expect("write clean");
    let ok_out = Command::new(bin)
        .args(["artifact", "scan", clean_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run clean artifact scan");
    assert_eq!(ok_out.status.code(), Some(0));

    let suffix = "ArtifactCliExit1Test9876543210abcdef";
    let fake_key = format!("{}{}", "sk-proj-", suffix);
    let leak_path = tmp.0.join("leak.tar.gz");
    fs::write(
        &leak_path,
        build_tar_gz(&[("app.env", format!("TOKEN={}\n", fake_key).as_bytes())]),
    )
    .expect("write leak");
    let leak_out = Command::new(bin)
        .args(["artifact", "scan", leak_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run leak artifact scan");
    assert_eq!(leak_out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&leak_out.stdout);
    assert!(
        !stdout.contains(suffix),
        "raw secret leaked in CLI JSON output"
    );
    assert!(stdout.contains("\"clean\": false"));

    let missing_out = Command::new(bin)
        .args([
            "artifact",
            "scan",
            tmp.0.join("missing.zip").to_str().unwrap(),
        ])
        .output()
        .expect("run missing artifact scan");
    assert_eq!(missing_out.status.code(), Some(2));

    // Direct path API check on directory
    let dir_report = scan_artifact_path(
        &tmp.0,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan dir");
    assert!(!dir_report.clean);
}

#[test]
fn test_targz_decompression_bomb_and_zip_total_budget_fail_closed() {
    let engine = SecretGuardEngine::new();

    // 1. .tar.gz compression-ratio bomb caught by BoundedReader
    let tgz_bomb = build_tar_gz(&[("zeros.bin", &vec![0u8; 400_000])]);
    let ratio_limits = ArtifactScanLimits {
        max_compression_ratio: 10,
        ..ArtifactScanLimits::default()
    };
    let err = scan_artifact_bytes(
        "bomb.tar.gz",
        &tgz_bomb,
        ArtifactFormat::TarGz,
        &ratio_limits,
        &engine,
    )
    .unwrap_err();
    assert!(
        err.contains("Decompression-bomb") || err.contains("total uncompressed size limit"),
        "unexpected error: {}",
        err
    );

    // 2. ZIP many entries slightly over max_entry_bytes must still count against total budget
    let payload = vec![b'X'; 50];
    let many_over = build_zip(&[
        ("a.txt", &payload),
        ("b.txt", &payload),
        ("c.txt", &payload),
    ]);
    let tight_limits = ArtifactScanLimits {
        max_entry_bytes: 40,
        max_total_uncompressed_bytes: 100,
        ..ArtifactScanLimits::default()
    };
    let err2 = scan_artifact_bytes(
        "over.zip",
        &many_over,
        ArtifactFormat::Zip,
        &tight_limits,
        &engine,
    )
    .unwrap_err();
    assert!(
        err2.contains("total uncompressed size limit"),
        "unexpected error: {}",
        err2
    );

    // 3. Control characters rejected in entry paths
    assert!(sanitize_entry_path("bad\x1b[31m.txt").is_err());
    assert!(sanitize_entry_path("bad\r\n.txt").is_err());
}

fn build_raw_tar_with_unsafe_path(unsafe_path: &str, payload: &[u8]) -> Vec<u8> {
    let mut hdr = TarHeader::new_gnu();
    hdr.set_entry_type(EntryType::Regular);
    hdr.set_mode(0o644);
    hdr.set_size(payload.len() as u64);
    let raw = hdr.as_mut_bytes();
    let path_bytes = unsafe_path.as_bytes();
    raw[..path_bytes.len()].copy_from_slice(path_bytes);
    hdr.set_cksum();

    let mut out = Vec::new();
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    // End-of-archive two 512-byte zero blocks.
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn test_nested_tar_skipped_entry_shares_total_budget() {
    let engine = SecretGuardEngine::new();
    let payload = vec![b'Z'; 4096];
    let nested_tar = build_raw_tar_with_unsafe_path("../skip.bin", &payload);
    let outer_zip = build_zip(&[("a.tar", &nested_tar), ("b.tar", &nested_tar)]);

    // One nested tar (~6 KiB raw + ~6 KiB parsed = ~12 KiB) fits inside 18 KiB,
    // but two nested tars whose skipped unsafe-path entries share the global
    // ScanState::total_bytes_read must exceed 18 KiB and fail closed.
    let limits = ArtifactScanLimits {
        max_total_uncompressed_bytes: 18 * 1024,
        ..ArtifactScanLimits::default()
    };
    let single_zip = build_zip(&[("a.tar", &nested_tar)]);
    let single_report = scan_artifact_bytes(
        "single.zip",
        &single_zip,
        ArtifactFormat::Zip,
        &limits,
        &engine,
    )
    .expect("single nested tar should fit within budget");
    assert_eq!(single_report.stats.unsafe_paths_skipped, 1);

    let err = scan_artifact_bytes(
        "double.zip",
        &outer_zip,
        ArtifactFormat::Zip,
        &limits,
        &engine,
    )
    .unwrap_err();
    assert!(
        err.contains("total uncompressed size limit"),
        "expected shared budget failure, got: {}",
        err
    );
}

#[test]
fn test_unicode_control_characters_rejected_and_sanitized() {
    // ASCII C0/DEL and Unicode C1 controls (e.g., U+009B CSI, U+0085 NEL) rejected.
    assert!(sanitize_entry_path("bad\u{009B}31m.txt").is_err());
    assert!(sanitize_entry_path("bad\u{0085}file.txt").is_err());
    assert!(sanitize_entry_path("bad\u{007F}file.txt").is_err());

    let cleaned = sanitize_display_path("dir/evil\u{009B}31m\r\n.txt");
    assert!(!cleaned.chars().any(char::is_control));
    assert!(cleaned.contains("\\u{009B}"));
    assert!(cleaned.contains("\\u{000D}"));
    assert!(cleaned.contains("\\u{000A}"));

    // Ensure JSON output from scanning an archive with a C1 control path is safe.
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let bytes = build_zip(&[("evil\u{009B}31m.txt", b"hello\n")]);
    let report = scan_artifact_bytes("c1.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect("scan ok");
    assert_eq!(report.stats.unsafe_paths_skipped, 1);
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(!json.contains('\u{009B}'));
    assert!(json.contains("SG_ART_PATH"));
}

#[cfg(unix)]
#[test]
fn test_directory_fifo_does_not_block() {
    use std::ffi::CString;
    let tmp = TempDirGuard::new("artifact-fifo");
    let fifo = tmp.0.join("pipe");
    let c_path = CString::new(fifo.to_str().expect("utf8 path")).expect("cstr");
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");

    let report = scan_artifact_path(
        &tmp.0,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan directory with FIFO should not block or fail");
    assert!(report.clean);
}

#[test]
fn test_zip_symlink_and_special_unix_mode_skipped() {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        // Use zip 9.x's native add_symlink (unix_permissions masks off upper file-type bits).
        zw.add_symlink("evil_link", "/etc/passwd", SimpleFileOptions::default())
            .expect("add symlink entry");

        // Write a normal placeholder entry, then patch its central directory header
        // to S_IFIFO (0o010644) with Unix version-made-by (3) to simulate a crafted ZIP.
        let fifo_opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("evil_fifo", fifo_opts)
            .expect("start fifo entry");
        zw.write_all(b"").expect("write fifo");

        let normal_opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("ok.txt", normal_opts)
            .expect("start normal entry");
        zw.write_all(b"clean content\n").expect("write normal");
        zw.finish().expect("finish zip");
    }
    let mut bytes = cursor.into_inner();
    // Locate central directory header (PK\x01\x02) whose filename is "evil_fifo".
    let cd_sig = [0x50u8, 0x4b, 0x01, 0x02];
    let mut patched = false;
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(4).position(|w| w == cd_sig) {
        let off = pos + rel;
        let name_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
        let name_start = off + 46;
        if bytes.get(name_start..name_start + name_len) == Some(b"evil_fifo") {
            bytes[off + 5] = 3; // Unix made-by
            let attr = (0o010644u32) << 16; // S_IFIFO | 0644
            bytes[off + 38..off + 42].copy_from_slice(&attr.to_le_bytes());
            patched = true;
            break;
        }
        pos = off + 4;
    }
    assert!(
        patched,
        "failed to patch evil_fifo central directory header"
    );

    let report = scan_artifact_bytes(
        "modes.zip",
        &bytes,
        ArtifactFormat::Zip,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan zip with symlink and fifo modes");
    assert!(report.clean);
    assert_eq!(report.stats.symlinks_skipped, 2);
    assert_eq!(report.stats.entries_scanned, 1);
}

#[test]
fn test_preserves_exact_rule_id_severity_and_multiple_rules_on_one_line() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let aws = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let gh = format!("{}_{}", "ghp", "1234567890abcdefghijklmnopqrstuvwxyz");
    let line = format!("AWS={} GH={}\n", aws, gh);
    let bytes = build_zip(&[("app/config.env", line.as_bytes())]);

    let report = scan_artifact_bytes("multi.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect("scan ok");
    assert!(!report.clean);
    assert!(
        report.findings.len() >= 2,
        "expected both rules preserved on single line, got: {:?}",
        report.findings
    );

    let aws_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "SG001")
        .expect("expected SG001 preserved (not collapsed to SG_ART)");
    assert_eq!(aws_finding.severity, secretguard::Severity::Critical);
    assert!(!aws_finding.redacted_snippet.contains(&aws));

    let gh_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "SG004")
        .expect("expected SG004 preserved (not dropped on same line)");
    assert_eq!(gh_finding.severity, secretguard::Severity::Critical);
    assert!(!gh_finding.redacted_snippet.contains(&gh));
}

#[test]
fn test_fail_on_critical_blocks_critical_line_level_secret_via_cli() {
    let tmp = TempDirGuard::new("artifact-crit-gate");
    let zip_path = tmp.0.join("crit.zip");
    let aws = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let bytes = build_zip(&[(
        "config.env",
        format!("AWS_ACCESS_KEY_ID={}\n", aws).as_bytes(),
    )]);
    std::fs::write(&zip_path, bytes).expect("write zip");

    let bin = env!("CARGO_BIN_EXE_secretguard");
    let status = std::process::Command::new(bin)
        .args([
            "artifact",
            "scan",
            zip_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "critical",
        ])
        .status()
        .expect("run secretguard");
    assert_eq!(
        status.code(),
        Some(1),
        "--fail-on critical must block Critical line-level secrets (exit 1)"
    );
}

#[test]
fn test_max_findings_cap_fails_closed() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits {
        max_findings: 2,
        ..ArtifactScanLimits::default()
    };
    let aws1 = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let aws2 = format!("{}{}", "AKIA", "1234567890ABCDEF");
    let aws3 = format!("{}{}", "AKIA", "ZZZZZZZZZZZZZZZZ");
    let body = format!("A={}\nB={}\nC={}\n", aws1, aws2, aws3);
    let bytes = build_zip(&[("many.env", body.as_bytes())]);

    let err = scan_artifact_bytes("many.zip", &bytes, ArtifactFormat::Zip, &limits, &engine)
        .expect_err("exceeding max_findings must fail closed");
    assert!(
        err.contains("maximum findings limit"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn test_artifact_json_sanitizes_bidi_in_target_and_entry_path() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let bidi_name = "dir/evil\u{202E}gpj.txt";
    let aws = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let bytes = build_zip(&[(bidi_name, format!("KEY={}\n", aws).as_bytes())]);
    let report = scan_artifact_bytes(
        "target\u{202E}.zip",
        &bytes,
        ArtifactFormat::Zip,
        &limits,
        &engine,
    )
    .expect("scan ok");
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(!json.contains('\u{202E}'));
    assert!(json.contains("\\u{202E}") || json.contains("\\\\u{202E}"));
}

#[test]
fn test_malformed_zip_error_includes_archive_name() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let err = scan_artifact_bytes(
        "bad-bundle.zip",
        b"not a valid zip archive payload",
        ArtifactFormat::Zip,
        &limits,
        &engine,
    )
    .expect_err("malformed zip must fail closed");

    assert!(
        err.contains("bad-bundle.zip"),
        "Expected malformed ZIP error to include archive filename, got: {}",
        err
    );
    assert!(
        !err.contains("''"),
        "Malformed ZIP error must not contain empty quotes: {}",
        err
    );
}

#[test]
fn test_utf16_le_and_be_secrets_detected_inside_zip_and_binary_skipped() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let aws = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let line = format!("AWS_ACCESS_KEY_ID={}\n", aws);

    let encode_utf16 = |s: &str, le: bool, bom: bool| -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2 + 2);
        if bom {
            out.extend_from_slice(if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] });
        }
        for u in s.encode_utf16() {
            out.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        out
    };

    let utf16_le_bom = encode_utf16(&line, true, true);
    let utf16_be_bom = encode_utf16(&line, false, true);
    let utf16_le_nobom = encode_utf16(&line, true, false);
    let utf16_be_nobom = encode_utf16(&line, false, false);
    let binary_blob = vec![
        0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02, 0x03, 0x00, 0xFF, 0xFE,
        0xFD,
    ];

    let bytes = build_zip(&[
        ("le_bom.env", &utf16_le_bom),
        ("be_bom.env", &utf16_be_bom),
        ("le_nobom.env", &utf16_le_nobom),
        ("be_nobom.env", &utf16_be_nobom),
        ("image.png", &binary_blob),
    ]);

    let report = scan_artifact_bytes(
        "utf16-bundle.zip",
        &bytes,
        ArtifactFormat::Zip,
        &limits,
        &engine,
    )
    .expect("scan utf16 zip");

    assert_eq!(report.stats.binary_entries_skipped, 1);
    for entry in ["le_bom.env", "be_bom.env", "le_nobom.env", "be_nobom.env"] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.entry_path.ends_with(entry) && f.rule_id == "SG001"),
            "expected SG001 finding in UTF-16 entry {}, got: {:?}",
            entry,
            report.findings
        );
    }
    for f in &report.findings {
        assert!(!f.redacted_snippet.contains(&aws));
    }
}
