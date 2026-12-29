use secretguard::artifact::{
    ArtifactFinding, ArtifactFormat, ArtifactScanReport, ArtifactScanStats,
};
use secretguard::docker::{DockerImageFinding, DockerImageFormat, DockerImageScanReport};
use secretguard::package::{
    PackageFinding, PackageMetadataSummary, PackageScanReport, PackageType,
};
use secretguard::patterns::{Confidence, Severity};
use secretguard::sarif::{
    build_sarif_log, compute_sarif_fingerprint, normalize_sarif_uri, parse_scan_cli_options,
    sarif_from_artifact, sarif_from_docker_image, sarif_from_package, write_report_file,
    FailOnThreshold, NormalizedFinding, OutputFormat, MAX_SARIF_RESULTS, SARIF_SCHEMA_URI,
    SARIF_VERSION,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_sarif_{}_{}_{}",
            prefix,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_canonical_fingerprint_prevents_boundary_collisions() {
    let fp_a = compute_sarif_fingerprint("artifact", "SG001", "a/bc", 1, "snip");
    let fp_b = compute_sarif_fingerprint("artifact", "SG001", "ab/c", 1, "snip");
    let fp_c = compute_sarif_fingerprint("artifactSG", "001", "a/bc", 1, "snip");
    let fp_d = compute_sarif_fingerprint("artifact", "SG001", "a/bc", 2, "snip");
    let fp_repeat = compute_sarif_fingerprint("artifact", "SG001", "a/bc", 1, "snip");

    assert_eq!(fp_a.len(), 64);
    assert_eq!(fp_a, fp_repeat);
    assert_ne!(fp_a, fp_b);
    assert_ne!(fp_a, fp_c);
    assert_ne!(fp_a, fp_d);
}

#[test]
fn test_normalize_sarif_uri_handles_windows_unicode_bidi_and_traversal() {
    assert_eq!(
        normalize_sarif_uri(r"C:\Users\dev\app\dist\pkg.tgz!\package\.npmrc"),
        "Users/dev/app/dist/pkg.tgz!/package/.npmrc"
    );
    assert_eq!(
        normalize_sarif_uri("file:///tmp/../etc/passwd"),
        "tmp/sanitized-parent/etc/passwd"
    );
    assert_eq!(
        normalize_sarif_uri("file:///C:/Users/dev/secret.env"),
        "Users/dev/secret.env"
    );
    let traversed = normalize_sarif_uri("../../secret?.env#frag");
    assert!(!traversed.contains(".."));
    assert!(!traversed.to_ascii_lowercase().contains("%2e%2e"));
    assert!(!traversed.contains('?'));
    assert!(!traversed.contains('#'));

    // Unicode + BiDi override chars must be escaped/sanitized cleanly without spurious '/' segments.
    let bidi = normalize_sarif_uri("dir/file\u{202E}gpj.env");
    assert!(!bidi.contains('\u{202E}'));
    assert_eq!(bidi.matches('/').count(), 1);

    let unicode = normalize_sarif_uri("dir/café/secrets.env");
    assert!(unicode.is_ascii());
    assert!(unicode.contains("caf%C3%A9"));
}

#[test]
fn test_build_sarif_log_does_not_skip_prefix_on_sibling_names() {
    let log = build_sarif_log(
        "artifact",
        vec![NormalizedFinding {
            scanner: "artifact",
            target_uri: "app".to_string(),
            entry_path: "apple/secret.env".to_string(),
            line: 1,
            rule_id: "SG001".to_string(),
            rule_name: "AWS Access Key".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            redacted_snippet: "[REDACTED]".to_string(),
            properties: BTreeMap::new(),
        }],
        true,
    );
    assert_eq!(
        log.runs[0].results[0].locations[0]
            .physical_location
            .artifact_location
            .uri,
        "app!/apple/secret.env"
    );
}

#[test]
fn test_severity_threshold_matrix_all_combinations() {
    let cases = [
        (FailOnThreshold::Low, [true, true, true, true]),
        (FailOnThreshold::Medium, [false, true, true, true]),
        (FailOnThreshold::High, [false, false, true, true]),
        (FailOnThreshold::Critical, [false, false, false, true]),
        (FailOnThreshold::None, [false, false, false, false]),
    ];
    let severities = [
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    for (threshold, expected) in cases {
        for (sev, exp) in severities.iter().zip(expected.iter()) {
            assert_eq!(
                threshold.should_fail(*sev),
                *exp,
                "threshold={:?}, severity={:?}",
                threshold,
                sev
            );
            assert_eq!(threshold.exit_code([*sev]), if *exp { 1 } else { 0 });
        }
        assert_eq!(threshold.exit_code([]), 0);
    }
}

#[test]
fn test_parse_scan_cli_options_contracts_and_conflicts() {
    let args = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let usage = "usage";

    let ok_json = parse_scan_cli_options(&args(&["dist.zip", "--json"]), usage).unwrap();
    assert_eq!(ok_json.format, OutputFormat::Json);
    assert_eq!(ok_json.fail_on, FailOnThreshold::Low);
    assert!(ok_json.include_snippet);

    let ok_sarif = parse_scan_cli_options(
        &args(&[
            "dist.zip",
            "--format=sarif",
            "--output",
            "out.sarif",
            "--fail-on=high",
            "--sarif-no-snippet",
        ]),
        usage,
    )
    .unwrap();
    assert_eq!(ok_sarif.format, OutputFormat::Sarif);
    assert_eq!(ok_sarif.output_path.as_deref(), Some("out.sarif"));
    assert_eq!(ok_sarif.fail_on, FailOnThreshold::High);
    assert!(!ok_sarif.include_snippet);

    // Conflicts & invalid values fail closed.
    assert!(
        parse_scan_cli_options(&args(&["a.zip", "--json", "--format", "sarif"]), usage).is_err()
    );
    assert!(parse_scan_cli_options(&args(&["a.zip", "--format", "xml"]), usage).is_err());
    assert!(parse_scan_cli_options(&args(&["a.zip", "--fail-on", "extreme"]), usage).is_err());
    assert!(parse_scan_cli_options(&args(&["a.zip", "--output"]), usage).is_err());
    assert!(
        parse_scan_cli_options(&args(&["a.zip", "--output", "a", "--output", "b"]), usage).is_err()
    );
    assert!(parse_scan_cli_options(&args(&["--format", "sarif"]), usage).is_err());
}

#[test]
fn test_write_report_file_atomic_and_rejects_unsafe_targets() {
    let dir = TempDir::new("writer");
    let target = dir.0.join("report.sarif");

    write_report_file(&target, "{\"v\":1}").expect("initial write");
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}");

    write_report_file(&target, "{\"v\":2}").expect("atomic overwrite");
    assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}");

    // Directory target rejected.
    assert!(write_report_file(&dir.0, "x").is_err());
    // Missing parent rejected.
    assert!(write_report_file(&dir.0.join("missing").join("out.sarif"), "x").is_err());
    // Empty/trailing-slash rejected.
    assert!(write_report_file(PathBuf::from("dir/").as_path(), "x").is_err());

    #[cfg(unix)]
    {
        let victim = dir.0.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        let sym = dir.0.join("sym.sarif");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        assert!(write_report_file(&sym, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

        let real_dir = dir.0.join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let sym_dir = dir.0.join("sym_dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(write_report_file(&sym_dir.join("out.sarif"), "bad").is_err());
    }
}

#[test]
fn test_sarif_adapters_deterministic_and_privacy_preserving() {
    let artifact_report = ArtifactScanReport {
        target: "dist/app.zip".to_string(),
        format: ArtifactFormat::Zip,
        status: "findings".to_string(),
        clean: false,
        stats: ArtifactScanStats::default(),
        findings: vec![
            ArtifactFinding {
                entry_path: "z/config.env".to_string(),
                line: 5,
                rule_id: "SG002".to_string(),
                rule_name: "OpenAI API Key".to_string(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                redacted_snippet: "KEY=[REDACTED_SG002]".to_string(),
            },
            ArtifactFinding {
                entry_path: "a/config.env".to_string(),
                line: 2,
                rule_id: "SG001".to_string(),
                rule_name: "AWS Access Key".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                redacted_snippet: "AWS=[REDACTED_SG001]".to_string(),
            },
        ],
        scan_duration_ms: 1,
    };

    let log = sarif_from_artifact(&artifact_report, true);
    assert_eq!(log.schema, SARIF_SCHEMA_URI);
    assert_eq!(log.version, SARIF_VERSION);
    let run = &log.runs[0];
    assert_eq!(run.tool.driver.rules.len(), 2);
    assert_eq!(run.tool.driver.rules[0].id, "SG001");
    assert_eq!(run.tool.driver.rules[1].id, "SG002");
    assert_eq!(run.results[0].rule_id, "SG001");
    assert_eq!(run.results[1].rule_id, "SG002");
    assert!(run.results[0]
        .partial_fingerprints
        .contains_key("secretguard/v1"));
    assert_eq!(
        run.results[0].locations[0]
            .physical_location
            .region
            .snippet
            .as_ref()
            .unwrap()
            .text,
        "AWS=[REDACTED_SG001]"
    );

    let no_snip = sarif_from_artifact(&artifact_report, false);
    assert!(no_snip.runs[0].results[0].locations[0]
        .physical_location
        .region
        .snippet
        .is_none());

    let docker_report = DockerImageScanReport {
        target: "image.tar".to_string(),
        format: DockerImageFormat::DockerSave,
        repo_tags: vec!["app:latest".to_string()],
        layers_total: 2,
        layers_scanned: 2,
        env_vars_scanned: 0,
        history_entries_scanned: 0,
        whiteouts_detected: 1,
        deleted_layer_findings: 1,
        status: "findings".to_string(),
        clean: false,
        stats: ArtifactScanStats::default(),
        findings: vec![DockerImageFinding {
            source: "layer".to_string(),
            layer_index: Some(0),
            layer_digest: Some("sha256:abcd".to_string()),
            entry_path: "etc/secret.env".to_string(),
            line: 1,
            rule_id: "SG001".to_string(),
            rule_name: "AWS Access Key".to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            redacted_snippet: "[REDACTED]".to_string(),
            deleted_in_later_layer: true,
            deleted_by_layer: Some(1),
        }],
        scan_duration_ms: 2,
    };
    let d_log = sarif_from_docker_image(&docker_report, true);
    let d_props = &d_log.runs[0].results[0].properties;
    assert_eq!(d_props.get("layerIndex"), Some(&serde_json::json!(0)));
    assert_eq!(
        d_props.get("deletedInLaterLayer"),
        Some(&serde_json::json!(true))
    );

    let pkg_report = PackageScanReport {
        target: "pkg-1.0.0.tgz".to_string(),
        package_type: PackageType::Npm,
        archive_format: ArtifactFormat::TarGz,
        metadata: PackageMetadataSummary {
            name: Some("pkg".to_string()),
            version: Some("1.0.0".to_string()),
            metadata_files: vec!["package/package.json".to_string()],
        },
        status: "findings".to_string(),
        clean: false,
        stats: ArtifactScanStats::default(),
        findings: vec![PackageFinding {
            package_type: PackageType::Npm,
            category: "metadata".to_string(),
            entry_path: "package/.npmrc".to_string(),
            line: 1,
            rule_id: "SG004".to_string(),
            rule_name: "GitHub Token".to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            redacted_snippet: "//registry:[REDACTED]".to_string(),
        }],
        scan_duration_ms: 3,
    };
    let p_log = sarif_from_package(&pkg_report, true);
    let p_props = &p_log.runs[0].results[0].properties;
    assert_eq!(p_props.get("packageType"), Some(&serde_json::json!("npm")));
    assert_eq!(p_props.get("packageName"), Some(&serde_json::json!("pkg")));
}

#[test]
fn test_sarif_truncates_above_max_results_with_warning() {
    let mut findings = Vec::with_capacity(MAX_SARIF_RESULTS + 5);
    for i in 0..(MAX_SARIF_RESULTS + 5) {
        findings.push(NormalizedFinding {
            scanner: "artifact",
            target_uri: "big.zip".to_string(),
            entry_path: format!("f_{}.txt", i),
            line: 1,
            rule_id: "SG001".to_string(),
            rule_name: "AWS Access Key".to_string(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            redacted_snippet: "[REDACTED]".to_string(),
            properties: BTreeMap::new(),
        });
    }
    let log = build_sarif_log("artifact", findings, true);
    assert_eq!(log.runs[0].results.len(), MAX_SARIF_RESULTS);
    assert_eq!(
        log.runs[0].invocations[0]
            .tool_execution_notifications
            .len(),
        1
    );
    assert!(log.runs[0].invocations[0].tool_execution_notifications[0]
        .message
        .text
        .contains("5 additional finding(s) omitted"));
}

#[test]
fn test_cli_fail_on_none_still_exits_2_on_missing_input() {
    let bin = env!("CARGO_BIN_EXE_secretguard");
    let status = Command::new(bin)
        .args([
            "artifact",
            "scan",
            "/nonexistent-sg-stage-g-test.zip",
            "--format",
            "sarif",
            "--fail-on",
            "none",
        ])
        .status()
        .expect("run secretguard");
    assert_eq!(status.code(), Some(2));
}

#[test]
fn test_cli_output_bare_relative_and_absolute_paths_preserve_exit_codes() {
    let dir = TempDir::new("bare_out");
    let bin = env!("CARGO_BIN_EXE_secretguard");

    // Clean directory target (no findings -> exit 0)
    let clean_dir = dir.0.join("clean_dir");
    fs::create_dir(&clean_dir).unwrap();
    fs::write(clean_dir.join("hello.txt"), "safe content\n").unwrap();

    // Bare relative filename ("bare.sarif")
    let st_bare = Command::new(bin)
        .current_dir(&dir.0)
        .args([
            "artifact",
            "scan",
            clean_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            "bare.sarif",
        ])
        .status()
        .expect("bare output");
    assert_eq!(st_bare.code(), Some(0));
    assert!(dir.0.join("bare.sarif").exists());

    // Explicit relative filename ("./rel.sarif")
    let st_rel = Command::new(bin)
        .current_dir(&dir.0)
        .args([
            "artifact",
            "scan",
            clean_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            "./rel.sarif",
        ])
        .status()
        .expect("rel output");
    assert_eq!(st_rel.code(), Some(0));
    assert!(dir.0.join("rel.sarif").exists());

    // Absolute filename with secret finding -> exit 1
    let leaky_dir = dir.0.join("leaky_dir");
    fs::create_dir(&leaky_dir).unwrap();
    let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    fs::write(leaky_dir.join("cfg.env"), format!("AWS={}\n", aws)).unwrap();
    let abs_out = dir.0.join("abs.sarif");
    let st_abs = Command::new(bin)
        .args([
            "artifact",
            "scan",
            leaky_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            abs_out.to_str().unwrap(),
        ])
        .status()
        .expect("abs output");
    assert_eq!(st_abs.code(), Some(1));
    let content = fs::read_to_string(&abs_out).unwrap();
    assert!(!content.contains("IOSFODNN7EXAMPLE"));
    assert!(content.contains("SG001"));

    // Bare relative filename with finding -> exit 1 (not exit 2 from fsync(""))
    let st_bare_leak = Command::new(bin)
        .current_dir(&dir.0)
        .args([
            "artifact",
            "scan",
            leaky_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            "bare_leak.sarif",
        ])
        .status()
        .expect("bare leak output");
    assert_eq!(st_bare_leak.code(), Some(1));
    assert!(dir.0.join("bare_leak.sarif").exists());
}
