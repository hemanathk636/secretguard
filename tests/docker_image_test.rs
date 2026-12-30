use flate2::write::GzEncoder;
use flate2::Compression;
use secretguard::artifact::{ArtifactFormat, ArtifactScanLimits};
use secretguard::docker::{DockerImageFormat, DockerScanner};
use secretguard::SecretGuardEngine;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::Command;
use tar::{Builder as TarBuilder, EntryType, Header as TarHeader};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sg-{}-{}-{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut tb = TarBuilder::new(&mut buf);
        for (name, data) in entries {
            let mut hdr = TarHeader::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_mode(0o644);
            hdr.set_size(data.len() as u64);
            hdr.set_cksum();
            tb.append_data(&mut hdr, *name, Cursor::new(*data))
                .expect("append tar entry");
        }
        tb.finish().expect("finish tar");
    }
    buf
}

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(bytes).expect("gzip write");
    enc.finish().expect("gzip finish")
}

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

fn build_docker_save_tar(
    config_json: &str,
    layers: &[(&str, Vec<u8>)],
    repo_tags: &[&str],
) -> Vec<u8> {
    let config_name = "cfg123.json";
    let layer_names: Vec<&str> = layers.iter().map(|(n, _)| *n).collect();
    let manifest = serde_json::json!([
        {
            "Config": config_name,
            "RepoTags": repo_tags,
            "Layers": layer_names
        }
    ]);
    let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("manifest.json", manifest_bytes.as_slice()),
        (config_name, config_json.as_bytes()),
    ];
    for (name, data) in layers {
        entries.push((*name, data.as_slice()));
    }
    build_tar(&entries)
}

#[test]
fn test_clean_docker_save_image_passes() {
    let layer0 = build_tar(&[("app/server.js", b"console.log('hello');\n")]);
    let cfg = serde_json::json!({
        "config": {
            "Env": ["NODE_ENV=production"],
            "Cmd": ["node", "app/server.js"]
        },
        "history": [
            { "created_by": "COPY app /app", "empty_layer": false }
        ]
    })
    .to_string();
    let image = build_docker_save_tar(&cfg, &[("l0/layer.tar", layer0)], &["demo:1.0"]);

    let report = DockerScanner::scan_image_bytes(
        "demo.tar",
        &image,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan clean docker save image");
    assert!(report.clean);
    assert_eq!(report.format, DockerImageFormat::DockerSave);
    assert_eq!(report.repo_tags, vec!["demo:1.0"]);
    assert_eq!(report.layers_total, 1);
    assert_eq!(report.layers_scanned, 1);
    assert_eq!(report.env_vars_scanned, 1);
    assert_eq!(report.history_entries_scanned, 1);
}

#[test]
fn test_docker_save_detects_env_history_labels_and_deleted_layer_secrets() {
    let env_suffix = "DockerEnvLeakTest1234567890abcdef";
    let hist_suffix = "DockerHistLeakTest1234567890abcd";
    let label_suffix = "DockerLabelLeakTest1234567890abc";
    let layer_suffix = "DockerLayerLeakTest1234567890abc";

    let env_key = format!("{}{}", "sk-proj-", env_suffix);
    let hist_key = format!("{}{}", "ghp_", hist_suffix);
    let label_key = format!("{}{}", "sk-proj-", label_suffix);
    let layer_key = format!("{}{}", "sk-proj-", layer_suffix);

    let layer0 = build_tar(&[
        (
            "app/secret.txt",
            format!("API_KEY={}\n", layer_key).as_bytes(),
        ),
        ("app/sub/.env", b"APP_MODE=prod\n"),
    ]);
    // Layer 1 deletes app/secret.txt via file whiteout and wipes app/sub via opaque whiteout.
    let layer1 = build_tar(&[("app/.wh.secret.txt", b""), ("app/sub/.wh..wh..opq", b"")]);

    let cfg = serde_json::json!({
        "config": {
            "Env": [format!("OPENAI_API_KEY={}", env_key)],
            "Labels": { "com.example.token": label_key }
        },
        "history": [
            { "created_by": format!("RUN export GH_TOKEN={}", hist_key), "empty_layer": false },
            { "created_by": "RUN rm /app/secret.txt", "empty_layer": false }
        ]
    })
    .to_string();

    let image = build_docker_save_tar(
        &cfg,
        &[("l0/layer.tar", layer0), ("l1/layer.tar", layer1)],
        &["app:latest"],
    );

    let report = DockerScanner::scan_image_bytes(
        "leaky.tar",
        &image,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan leaky docker save image");
    assert!(!report.clean);
    assert_eq!(report.whiteouts_detected, 2);
    assert!(report.deleted_layer_findings >= 2);
    assert!(report.findings.iter().any(|f| f.source == "env"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.source == "history" && f.layer_index == Some(0)));
    assert!(report.findings.iter().any(|f| f.source == "config"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.source == "layer" && f.deleted_in_later_layer && f.deleted_by_layer == Some(1)));

    // Verify zero raw secrets leak anywhere in serialized JSON.
    let json = serde_json::to_string(&report).expect("serialize");
    for s in [env_suffix, hist_suffix, label_suffix, layer_suffix] {
        assert!(!json.contains(s), "raw secret leaked in JSON report: {}", s);
    }
}

#[test]
fn test_oci_layout_gzipped_extensionless_layer_and_nested_zip() {
    let suffix = "OciNestedZipToken9876543210abcdef";
    let key = format!("{}{}", "sk-proj-", suffix);
    let inner_zip = build_zip(&[("creds.txt", format!("TOKEN={}\n", key).as_bytes())]);
    let layer_tar = build_tar(&[("opt/bundle.zip", inner_zip.as_slice())]);
    let layer_gz = gzip_bytes(&layer_tar);
    let layer_hex = sha256_hex(&layer_gz);
    let layer_digest = format!("sha256:{}", layer_hex);

    let cfg_bytes = serde_json::to_vec(&serde_json::json!({
        "config": { "Env": ["PATH=/usr/bin"] },
        "history": [{ "created_by": "ADD bundle.zip /opt/bundle.zip", "empty_layer": false }]
    }))
    .expect("cfg");
    let cfg_hex = sha256_hex(&cfg_bytes);
    let cfg_digest = format!("sha256:{}", cfg_hex);

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": { "digest": cfg_digest },
        "layers": [{ "digest": layer_digest }]
    }))
    .expect("manifest");
    let manifest_hex = sha256_hex(&manifest_bytes);
    let manifest_digest = format!("sha256:{}", manifest_hex);

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{ "digest": manifest_digest }]
    }))
    .expect("index");

    let manifest_blob_path = format!("blobs/sha256/{}", manifest_hex);
    let cfg_blob_path = format!("blobs/sha256/{}", cfg_hex);
    let layer_blob_path = format!("blobs/sha256/{}", layer_hex);

    let oci_tar = build_tar(&[
        ("index.json", &index_bytes),
        (manifest_blob_path.as_str(), &manifest_bytes),
        (cfg_blob_path.as_str(), &cfg_bytes),
        (layer_blob_path.as_str(), &layer_gz),
    ]);

    let report = DockerScanner::scan_image_bytes(
        "oci.tar",
        &oci_tar,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &SecretGuardEngine::new(),
    )
    .expect("scan OCI image");
    assert!(!report.clean);
    assert_eq!(report.format, DockerImageFormat::Oci);
    assert_eq!(report.stats.nested_archives_scanned, 1);
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(!json.contains(suffix), "raw secret leaked in OCI JSON");
}

#[test]
fn test_docker_image_rejects_malformed_traversal_and_invalid_digests() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();

    // 1. Missing manifest.json and index.json
    let plain_tar = build_tar(&[("hello.txt", b"world\n")]);
    assert!(DockerScanner::scan_image_bytes(
        "plain.tar",
        &plain_tar,
        ArtifactFormat::Tar,
        &limits,
        &engine
    )
    .is_err());

    // 2. Traversal in Docker manifest.json
    let bad_manifest = serde_json::to_vec(&serde_json::json!([
        { "Config": "../../etc/passwd", "Layers": [] }
    ]))
    .expect("bad manifest");
    let bad_tar = build_tar(&[("manifest.json", &bad_manifest)]);
    let err =
        DockerScanner::scan_image_bytes("bad.tar", &bad_tar, ArtifactFormat::Tar, &limits, &engine)
            .unwrap_err();
    assert!(err.contains("Unsafe Docker config path"));

    // 3. Invalid OCI digest (path traversal / non-hex)
    let bad_index = serde_json::to_vec(&serde_json::json!({
        "manifests": [{ "digest": "sha256:../../etc/passwd" }]
    }))
    .expect("bad index");
    let bad_oci = build_tar(&[("index.json", &bad_index)]);
    let err2 = DockerScanner::scan_image_bytes(
        "bad_oci.tar",
        &bad_oci,
        ArtifactFormat::Tar,
        &limits,
        &engine,
    )
    .unwrap_err();
    assert!(err2.contains("Invalid sha256 digest"));
}

#[test]
fn test_docker_image_symlink_skipped_and_shared_budget_enforced() {
    let engine = SecretGuardEngine::new();

    // 1. Symlink inside layer is skipped safely
    let mut layer_buf = Vec::new();
    {
        let mut tb = TarBuilder::new(&mut layer_buf);
        let mut hdr = TarHeader::new_gnu();
        hdr.set_entry_type(EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_link_name("/etc/shadow").expect("link");
        hdr.set_cksum();
        tb.append_data(&mut hdr, "etc/evil_link", Cursor::new(&[] as &[u8]))
            .expect("append symlink");
        tb.finish().expect("finish");
    }
    let cfg = serde_json::json!({ "config": {}, "history": [] }).to_string();
    let img = build_docker_save_tar(&cfg, &[("l0/layer.tar", layer_buf)], &["sym:1"]);
    let rep = DockerScanner::scan_image_bytes(
        "sym.tar",
        &img,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &engine,
    )
    .expect("scan symlink image");
    assert!(rep.clean);
    assert_eq!(rep.stats.symlinks_skipped, 1);

    // 2. Shared total uncompressed budget across multiple layers fails closed
    let big_layer = build_tar(&[("data.bin", &vec![b'A'; 4096])]);
    let img2 = build_docker_save_tar(
        &cfg,
        &[
            ("l0/layer.tar", big_layer.clone()),
            ("l1/layer.tar", big_layer),
        ],
        &["budget:1"],
    );
    let tight = ArtifactScanLimits {
        max_total_uncompressed_bytes: 16 * 1024,
        ..ArtifactScanLimits::default()
    };
    let err =
        DockerScanner::scan_image_bytes("big.tar", &img2, ArtifactFormat::Tar, &tight, &engine)
            .unwrap_err();
    assert!(
        err.contains("total uncompressed size limit"),
        "expected shared budget error, got: {}",
        err
    );
}

#[test]
fn test_docker_image_cli_exit_codes_and_json_output() {
    let tmp = TempDirGuard::new("docker-image-cli");
    let bin = env!("CARGO_BIN_EXE_secretguard");

    let clean_layer = build_tar(&[("ok.txt", b"hello\n")]);
    let clean_cfg = serde_json::json!({ "config": {}, "history": [] }).to_string();
    let clean_img = tmp.0.join("clean.tar");
    fs::write(
        &clean_img,
        build_docker_save_tar(&clean_cfg, &[("l0/layer.tar", clean_layer)], &["ok:1"]),
    )
    .expect("write clean");

    let out_clean = Command::new(bin)
        .args(["docker", "image", clean_img.to_str().unwrap(), "--json"])
        .output()
        .expect("run clean docker image");
    assert_eq!(out_clean.status.code(), Some(0));

    let suffix = "DockerCliExit1Secret9876543210abc";
    let key = format!("{}{}", "sk-proj-", suffix);
    let leak_cfg = serde_json::json!({
        "config": { "Env": [format!("TOKEN={}", key)] },
        "history": []
    })
    .to_string();
    let leak_img = tmp.0.join("leak.tar");
    fs::write(&leak_img, build_docker_save_tar(&leak_cfg, &[], &["bad:1"])).expect("write leak");

    let out_leak = Command::new(bin)
        .args(["docker", "image", leak_img.to_str().unwrap(), "--json"])
        .output()
        .expect("run leak docker image");
    assert_eq!(out_leak.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out_leak.stdout);
    assert!(!stdout.contains(suffix), "raw secret leaked in CLI JSON");
    assert!(stdout.contains("\"clean\": false"));

    let out_err = Command::new(bin)
        .args([
            "docker",
            "image",
            tmp.0.join("missing.tar").to_str().unwrap(),
        ])
        .output()
        .expect("run missing docker image");
    assert_eq!(out_err.status.code(), Some(2));
}

#[test]
fn test_docker_image_shared_max_entries_across_layers() {
    let engine = SecretGuardEngine::new();
    let cfg = serde_json::json!({ "config": {}, "history": [] }).to_string();
    let l0 = build_tar(&[("a.txt", b"1"), ("b.txt", b"2")]);
    let l1 = build_tar(&[("c.txt", b"3"), ("d.txt", b"4")]);
    let img = build_docker_save_tar(
        &cfg,
        &[("l0/layer.tar", l0), ("l1/layer.tar", l1)],
        &["entries:1"],
    );
    // Outer image has 4 entries (manifest, cfg, l0, l1); layers add 4 more = 8 total.
    let tight = ArtifactScanLimits {
        max_entries: 6,
        ..ArtifactScanLimits::default()
    };
    let err =
        DockerScanner::scan_image_bytes("entries.tar", &img, ArtifactFormat::Tar, &tight, &engine)
            .unwrap_err();
    assert!(
        err.contains("maximum entry count limit"),
        "expected shared entry limit error, got: {}",
        err
    );
}

#[test]
fn test_docker_image_deduplicates_layers_and_rejects_duplicate_outer_entries() {
    let engine = SecretGuardEngine::new();
    let cfg = serde_json::json!({ "config": {}, "history": [] }).to_string();
    let l0 = build_tar(&[("ok.txt", b"hello\n")]);

    // 1. Duplicate layer references in manifest.json are deduplicated (scanned once).
    let manifest_dup_layer = serde_json::to_vec(&serde_json::json!([
        {
            "Config": "cfg.json",
            "RepoTags": ["dup:1"],
            "Layers": ["l0/layer.tar", "l0/layer.tar", "l0/layer.tar"]
        }
    ]))
    .expect("manifest");
    let dup_layer_img = build_tar(&[
        ("manifest.json", &manifest_dup_layer),
        ("cfg.json", cfg.as_bytes()),
        ("l0/layer.tar", &l0),
    ]);
    let rep = DockerScanner::scan_image_bytes(
        "dup_layer.tar",
        &dup_layer_img,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &engine,
    )
    .expect("scan with duplicate layer refs");
    assert!(rep.clean);
    assert_eq!(rep.layers_total, 3);
    assert_eq!(rep.layers_scanned, 1);

    // 2. Duplicate outer TAR entry paths fail closed.
    let manifest_ok = serde_json::to_vec(&serde_json::json!([
        { "Config": "cfg.json", "Layers": [] }
    ]))
    .expect("manifest");
    let dup_outer_img = build_tar(&[
        ("manifest.json", &manifest_ok),
        ("manifest.json", &manifest_ok),
        ("cfg.json", cfg.as_bytes()),
    ]);
    let err = DockerScanner::scan_image_bytes(
        "dup_outer.tar",
        &dup_outer_img,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &engine,
    )
    .unwrap_err();
    assert!(
        err.contains("Duplicate entry"),
        "expected duplicate outer entry error, got: {}",
        err
    );
}

#[test]
fn test_docker_image_sanitizes_control_chars_in_repo_tags_and_label_keys() {
    let engine = SecretGuardEngine::new();
    let key_suffix = "DockerLabelKeySecret1234567890abc";
    let label_name = format!("{}{}", "sk-proj-", key_suffix);
    let cfg = serde_json::json!({
        "config": {
            "Env": ["SAFE=1"],
            "Labels": {
                label_name: "ok\u{009B}31m"
            }
        },
        "history": []
    })
    .to_string();
    let img = build_docker_save_tar(&cfg, &[], &["repo\x1b[31m:latest\u{009B}0m"]);
    let rep = DockerScanner::scan_image_bytes(
        "ctrl.tar",
        &img,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &engine,
    )
    .expect("scan ctrl image");
    assert!(!rep.clean);
    assert!(!rep.repo_tags[0].chars().any(char::is_control));
    assert!(rep.repo_tags[0].contains("\\u{001B}"));
    assert!(rep.repo_tags[0].contains("\\u{009B}"));

    let json = serde_json::to_string(&rep).expect("serialize");
    assert!(
        !json.contains(key_suffix),
        "raw secret in label key leaked into JSON"
    );
    assert!(!json.contains('\u{009B}'));
}

#[test]
fn test_docker_metadata_findings_respect_max_findings_cap() {
    let engine = SecretGuardEngine::new();
    let aws1 = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let aws2 = format!("{}{}", "AKIA", "1234567890ABCDEF");
    let aws3 = format!("{}{}", "AKIA", "ZZZZZZZZZZZZZZZZ");
    let cfg = serde_json::json!({
        "config": {
            "Env": [
                format!("A={}", aws1),
                format!("B={}", aws2),
                format!("C={}", aws3)
            ]
        },
        "history": []
    })
    .to_string();
    let img = build_docker_save_tar(&cfg, &[], &["cap:1"]);
    let tight = ArtifactScanLimits {
        max_findings: 2,
        ..ArtifactScanLimits::default()
    };
    let err =
        DockerScanner::scan_image_bytes("cap.tar", &img, ArtifactFormat::Tar, &tight, &engine)
            .expect_err("exceeding max_findings in Docker metadata must fail closed");
    assert!(
        err.contains("maximum findings limit"),
        "expected max_findings error, got: {}",
        err
    );
}

#[test]
fn test_docker_metadata_preserves_exact_rule_ids_multiple_rules_and_sarif_consistency() {
    use secretguard::patterns::Severity;
    use secretguard::sarif::{sarif_from_docker_image, FailOnThreshold};

    let engine = SecretGuardEngine::new();
    let aws_fake = format!("{}{}", "AKIA", "9X8W7V6U5T4S3R2Q");
    let gh_fake = format!("{}{}", "ghp_", "1234567890abcdefghijklmnopqrstuvwxyz");
    let cfg = serde_json::json!({
        "config": {
            "Env": [format!("COMBO={} {}", aws_fake, gh_fake)],
            "Labels": {
                "com.example.dup": format!("{} {}", aws_fake, aws_fake)
            }
        },
        "history": []
    })
    .to_string();
    let img = build_docker_save_tar(&cfg, &[], &["meta-exact:1"]);
    let rep = DockerScanner::scan_image_bytes(
        "meta-exact.tar",
        &img,
        ArtifactFormat::Tar,
        &ArtifactScanLimits::default(),
        &engine,
    )
    .expect("scan metadata image");

    let env_findings: Vec<_> = rep.findings.iter().filter(|f| f.source == "env").collect();
    assert!(
        env_findings.len() >= 2,
        "expected distinct findings for both rules on one Env line, got: {:?}",
        env_findings
    );
    assert!(
        env_findings
            .iter()
            .all(|f| !f.rule_id.starts_with("SG_DOCKER_")),
        "classified metadata matches must preserve exact rule_id instead of SG_DOCKER_*, got: {:?}",
        env_findings
    );
    let rule_ids: std::collections::HashSet<&str> =
        env_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains("SG001"),
        "missing SG001 in {:?}",
        rule_ids
    );
    assert!(
        rule_ids.contains("SG004"),
        "missing SG004 in {:?}",
        rule_ids
    );
    assert!(
        env_findings
            .iter()
            .any(|f| f.severity == Severity::Critical),
        "expected Critical severity preserved"
    );

    // Same-rule duplicates on one Label line must deduplicate to a single finding
    let label_findings: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.entry_path.contains("config.Labels["))
        .collect();
    assert_eq!(
        label_findings.len(),
        1,
        "same rule repeated on one line must deduplicate, got: {:?}",
        label_findings
    );

    // JSON & SARIF must carry the exact rule IDs and leak zero raw secrets
    let json = serde_json::to_string(&rep).expect("json");
    assert!(!json.contains(&aws_fake));
    assert!(!json.contains(&gh_fake));

    let sarif_log = sarif_from_docker_image(&rep, true);
    let sarif_json = serde_json::to_string(&sarif_log).expect("sarif json");
    assert!(sarif_json.contains("SG001"));
    assert!(sarif_json.contains("SG004"));
    assert!(!sarif_json.contains(&aws_fake));
    assert!(!sarif_json.contains(&gh_fake));
    assert_eq!(
        FailOnThreshold::Critical.exit_code(rep.findings.iter().map(|f| f.severity)),
        1,
        "--fail-on critical must fail on Critical metadata finding"
    );
}
