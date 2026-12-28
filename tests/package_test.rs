use flate2::write::GzEncoder;
use flate2::Compression;
use secretguard::artifact::{ArtifactFormat, ArtifactScanLimits};
use secretguard::package::{PackageScanner, PackageType};
use secretguard::SecretGuardEngine;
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

fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut tb = TarBuilder::new(&mut tar_buf);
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
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).expect("gzip write");
    gz.finish().expect("gzip finish")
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

#[test]
fn test_npm_tgz_clean_and_leaky_with_metadata_and_nested_archive() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();

    let clean_pkg = build_tar_gz(&[
        (
            "package/package.json",
            br#"{"name":"demo-lib","version":"1.2.3","main":"index.js"}"#,
        ),
        ("package/index.js", b"module.exports = () => 42;\n"),
    ]);
    let clean_rep = PackageScanner::scan_package_bytes(
        "demo-lib-1.2.3.tgz",
        &clean_pkg,
        ArtifactFormat::TarGz,
        PackageType::Npm,
        &limits,
        &engine,
    )
    .expect("scan clean npm pkg");
    assert!(clean_rep.clean);
    assert_eq!(clean_rep.package_type, PackageType::Npm);
    assert_eq!(clean_rep.metadata.name.as_deref(), Some("demo-lib"));
    assert_eq!(clean_rep.metadata.version.as_deref(), Some("1.2.3"));

    let meta_suffix = "NpmMetaLeakToken1234567890abcdef";
    let src_suffix = "NpmSrcLeakToken1234567890abcdef1";
    let nested_suffix = "NpmNestedLeakToken1234567890abcd";
    let meta_key = format!("{}{}", "sk-proj-", meta_suffix);
    let src_key = format!("{}{}", "ghp_", src_suffix);
    let nested_key = format!("{}{}", "sk-proj-", nested_suffix);

    let pkg_json = format!(
        r#"{{"name":"bad-pkg","version":"0.0.1","description":"{}"}}"#,
        meta_key
    );
    let src_js = format!("const TOKEN = \"{}\";\n", src_key);
    let nested_zip = build_zip(&[("inner.txt", format!("KEY={}\n", nested_key).as_bytes())]);

    let bad_pkg = build_tar_gz(&[
        ("package/package.json", pkg_json.as_bytes()),
        ("package/index.js", src_js.as_bytes()),
        ("package/.npmrc", b"registry=https://registry.npmjs.org/\n"),
        ("package/dist/bundle.zip", nested_zip.as_slice()),
    ]);
    let bad_rep = PackageScanner::scan_package_bytes(
        "bad-pkg-0.0.1.tgz",
        &bad_pkg,
        ArtifactFormat::TarGz,
        PackageType::Npm,
        &limits,
        &engine,
    )
    .expect("scan leaky npm pkg");
    assert!(!bad_rep.clean);
    assert!(bad_rep.findings.iter().any(|f| f.category == "metadata"));
    assert!(bad_rep.findings.iter().any(|f| f.category == "source"));
    assert!(bad_rep
        .findings
        .iter()
        .any(|f| f.category == "nested_archive"));
    let json = serde_json::to_string(&bad_rep).expect("serialize");
    for s in [meta_suffix, src_suffix, nested_suffix] {
        assert!(!json.contains(s), "raw secret leaked in npm JSON: {}", s);
    }
}

#[test]
fn test_python_whl_and_sdist_metadata_config_and_source_detection() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();

    let whl_suffix = "PyWhlLeakToken1234567890abcdefgh";
    let whl_key = format!("{}{}", "sk-proj-", whl_suffix);
    let whl_bytes = build_zip(&[
        (
            "demo_pkg-2.0.0.dist-info/METADATA",
            format!(
                "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 2.0.0\n\n{}\n",
                whl_key
            )
            .as_bytes(),
        ),
        (
            "demo_pkg-2.0.0.dist-info/entry_points.txt",
            b"[console_scripts]\ndemo = demo_pkg:main\n",
        ),
        ("demo_pkg/__init__.py", b"VALUE = 1\n"),
    ]);
    let whl_rep = PackageScanner::scan_package_bytes(
        "demo_pkg-2.0.0-py3-none-any.whl",
        &whl_bytes,
        ArtifactFormat::Zip,
        PackageType::PythonWheel,
        &limits,
        &engine,
    )
    .expect("scan wheel");
    assert!(!whl_rep.clean);
    assert_eq!(whl_rep.package_type, PackageType::PythonWheel);
    assert_eq!(whl_rep.metadata.name.as_deref(), Some("demo-pkg"));
    assert_eq!(whl_rep.metadata.version.as_deref(), Some("2.0.0"));
    assert!(whl_rep.findings.iter().any(|f| f.category == "metadata"));
    assert!(!serde_json::to_string(&whl_rep)
        .expect("json")
        .contains(whl_suffix));

    let sdist_suffix = "PySdistLeakToken1234567890abcdef";
    let sdist_key = format!("{}{}", "ghp_", sdist_suffix);
    let sdist_bytes = build_tar_gz(&[
        (
            "demo_pkg-2.0.0/PKG-INFO",
            b"Metadata-Version: 2.1\nName: demo-sdist\nVersion: 2.0.0\n",
        ),
        (
            "demo_pkg-2.0.0/pyproject.toml",
            format!("[tool.demo]\ntoken = \"{}\"\n", sdist_key).as_bytes(),
        ),
        ("demo_pkg-2.0.0/src/app.py", b"print('ok')\n"),
    ]);
    let sdist_rep = PackageScanner::scan_package_bytes(
        "demo_pkg-2.0.0.tar.gz",
        &sdist_bytes,
        ArtifactFormat::TarGz,
        PackageType::PythonSdist,
        &limits,
        &engine,
    )
    .expect("scan sdist");
    assert!(!sdist_rep.clean);
    assert_eq!(sdist_rep.package_type, PackageType::PythonSdist);
    assert_eq!(sdist_rep.metadata.name.as_deref(), Some("demo-sdist"));
    assert!(sdist_rep.findings.iter().any(|f| f.category == "metadata"));
    assert!(!serde_json::to_string(&sdist_rep)
        .expect("json")
        .contains(sdist_suffix));
}

#[test]
fn test_java_jar_manifest_and_properties_detection() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let suffix = "JavaJarLeakToken1234567890abcdef";
    let key = format!("{}{}", "sk-proj-", suffix);

    let jar_bytes = build_zip(&[
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\nImplementation-Title: demo-service\nImplementation-Version: 3.1.4\n",
        ),
        (
            "application.properties",
            format!("openai.api.key={}\n", key).as_bytes(),
        ),
        ("com/example/Main.txt", b"class placeholder\n"),
    ]);
    let rep = PackageScanner::scan_package_bytes(
        "demo-service-3.1.4.jar",
        &jar_bytes,
        ArtifactFormat::Zip,
        PackageType::JavaJar,
        &limits,
        &engine,
    )
    .expect("scan jar");
    assert!(!rep.clean);
    assert_eq!(rep.package_type, PackageType::JavaJar);
    assert_eq!(rep.metadata.name.as_deref(), Some("demo-service"));
    assert_eq!(rep.metadata.version.as_deref(), Some("3.1.4"));
    assert!(rep.findings.iter().any(|f| f.category == "config"));
    assert!(!serde_json::to_string(&rep).expect("json").contains(suffix));
}

#[test]
fn test_package_rejects_duplicates_malformed_traversal_symlinks_and_bombs() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();

    // 1. Format mismatch (ZIP passed as npm)
    let zip_ok = build_zip(&[("a.txt", b"ok")]);
    assert!(PackageScanner::scan_package_bytes(
        "bad.tgz",
        &zip_ok,
        ArtifactFormat::Zip,
        PackageType::Npm,
        &limits,
        &engine
    )
    .is_err());

    // 2. Case-colliding duplicate entries inside ZIP (.jar) fail closed
    let dup_jar = build_zip(&[
        ("META-INF/MANIFEST.MF", b"one"),
        ("meta-inf/manifest.mf", b"two"),
    ]);
    let err = PackageScanner::scan_package_bytes(
        "dup.jar",
        &dup_jar,
        ArtifactFormat::Zip,
        PackageType::JavaJar,
        &limits,
        &engine,
    )
    .unwrap_err();
    assert!(err.contains("Duplicate entry"), "unexpected error: {}", err);

    // 2b. Duplicate entries inside a nested TAR.GZ archive fail closed
    let inner_dup = build_tar_gz(&[("inner.txt", b"one"), ("inner.txt", b"two")]);
    let outer_nested_dup = build_zip(&[("nested.tar.gz", inner_dup.as_slice())]);
    let nested_err = PackageScanner::scan_package_bytes(
        "nested_dup.jar",
        &outer_nested_dup,
        ArtifactFormat::Zip,
        PackageType::JavaJar,
        &limits,
        &engine,
    )
    .unwrap_err();
    assert!(
        nested_err.contains("Duplicate entry"),
        "unexpected nested duplicate error: {}",
        nested_err
    );

    // 3. Traversal path skipped & flagged SG_ART_PATH
    let trav_jar = build_zip(&[("../../evil.txt", b"safe\n")]);
    let trav_rep = PackageScanner::scan_package_bytes(
        "trav.jar",
        &trav_jar,
        ArtifactFormat::Zip,
        PackageType::JavaJar,
        &limits,
        &engine,
    )
    .expect("scan trav jar");
    assert_eq!(trav_rep.stats.unsafe_paths_skipped, 1);
    assert!(trav_rep.findings.iter().any(|f| f.rule_id == "SG_ART_PATH"));

    // 4. Symlink inside .whl skipped safely
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        zw.add_symlink("evil_link", "/etc/passwd", SimpleFileOptions::default())
            .expect("add symlink");
        zw.start_file("ok.py", SimpleFileOptions::default())
            .expect("start file");
        zw.write_all(b"x = 1\n").expect("write");
        zw.finish().expect("finish");
    }
    let sym_rep = PackageScanner::scan_package_bytes(
        "sym.whl",
        &cursor.into_inner(),
        ArtifactFormat::Zip,
        PackageType::PythonWheel,
        &limits,
        &engine,
    )
    .expect("scan symlink whl");
    assert!(sym_rep.clean);
    assert_eq!(sym_rep.stats.symlinks_skipped, 1);

    // 5. Compression-ratio bomb fails closed
    let bomb = build_tar_gz(&[("zeros.bin", &vec![0u8; 300_000])]);
    let strict = ArtifactScanLimits {
        max_compression_ratio: 10,
        ..ArtifactScanLimits::default()
    };
    let bomb_err = PackageScanner::scan_package_bytes(
        "bomb.tgz",
        &bomb,
        ArtifactFormat::TarGz,
        PackageType::Npm,
        &strict,
        &engine,
    )
    .unwrap_err();
    assert!(
        bomb_err.contains("Decompression-bomb") || bomb_err.contains("total uncompressed"),
        "unexpected error: {}",
        bomb_err
    );
}

#[test]
fn test_package_metadata_control_chars_and_secrets_sanitized() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();
    let suffix = "PkgMetaNameLeak1234567890abcdef1";
    let name_token = format!("{}{}", "sk-proj-", suffix);
    let pkg_json = format!(
        r#"{{"name":"pkg \u009B31m\u202E\u200B {}","version":"1.0\u001B[0m"}}"#,
        name_token
    );
    let pkg = build_tar_gz(&[("package/package.json", pkg_json.as_bytes())]);
    let rep = PackageScanner::scan_package_bytes(
        "ctrl\x1b.tgz",
        &pkg,
        ArtifactFormat::TarGz,
        PackageType::Npm,
        &limits,
        &engine,
    )
    .expect("scan ctrl pkg");
    assert!(!rep.clean);
    assert!(!rep.target.chars().any(char::is_control));
    let name_out = rep.metadata.name.as_deref().unwrap_or("");
    assert!(!name_out.contains('\u{202E}'));
    assert!(!name_out.contains('\u{200B}'));
    assert!(!name_out.contains('\u{009B}'));
    let json = serde_json::to_string(&rep).expect("serialize");
    assert!(!json.contains(suffix), "secret leaked in metadata JSON");
    assert!(!json.contains('\u{009B}'));
    assert!(!json.contains('\u{202E}'));
    assert!(!json.contains('\u{200B}'));
}

#[test]
fn test_targz_npm_disambiguation_preserves_metadata_and_jar_meta_cap() {
    let engine = SecretGuardEngine::new();
    let limits = ArtifactScanLimits::default();

    // 1. Ambiguous .tar.gz with only package/package.json resolves to Npm WITH populated metadata
    let npm_targz = build_tar_gz(&[
        (
            "package/package.json",
            br#"{"name":"my-npm-pkg","version":"4.5.6"}"#,
        ),
        ("package/index.js", b"export const ok = true;\n"),
    ]);
    let rep = PackageScanner::scan_package_bytes(
        "my-npm-pkg-4.5.6.tar.gz",
        &npm_targz,
        ArtifactFormat::TarGz,
        PackageType::PythonSdist,
        &limits,
        &engine,
    )
    .expect("scan npm tar.gz");
    assert!(rep.clean);
    assert_eq!(rep.package_type, PackageType::Npm);
    assert_eq!(rep.metadata.name.as_deref(), Some("my-npm-pkg"));
    assert_eq!(rep.metadata.version.as_deref(), Some("4.5.6"));
    assert_eq!(rep.metadata.metadata_files, vec!["package/package.json"]);

    // 2. Crafted .jar with >100 META-INF entries caps metadata_files at 64
    let mut names = Vec::with_capacity(110);
    for i in 0..110 {
        names.push(format!("META-INF/extra-{}.txt", i));
    }
    let refs: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), b"x" as &[u8])).collect();
    let jar_many = build_zip(&refs);
    let jar_rep = PackageScanner::scan_package_bytes(
        "many-meta.jar",
        &jar_many,
        ArtifactFormat::Zip,
        PackageType::JavaJar,
        &limits,
        &engine,
    )
    .expect("scan many-meta jar");
    assert!(jar_rep.clean);
    assert_eq!(jar_rep.metadata.metadata_files.len(), 64);
}

#[test]
fn test_package_cli_exit_codes_and_json_output() {
    let tmp = TempDirGuard::new("package-cli");
    let bin = env!("CARGO_BIN_EXE_secretguard");

    let clean_path = tmp.0.join("clean-1.0.0.tgz");
    fs::write(
        &clean_path,
        build_tar_gz(&[(
            "package/package.json",
            br#"{"name":"clean","version":"1.0.0"}"#,
        )]),
    )
    .expect("write clean pkg");
    let out_clean = Command::new(bin)
        .args(["package", "scan", clean_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run clean package scan");
    assert_eq!(out_clean.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_clean.stdout).contains("\"clean\": true"));

    let suffix = "PkgCliExit1Secret9876543210abcde";
    let key = format!("{}{}", "sk-proj-", suffix);
    let leak_path = tmp.0.join("leak-1.0.0.whl");
    fs::write(
        &leak_path,
        build_zip(&[(
            "leak/config.py",
            format!("API_KEY = \"{}\"\n", key).as_bytes(),
        )]),
    )
    .expect("write leak pkg");
    let out_leak = Command::new(bin)
        .args(["package", "scan", leak_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run leak package scan");
    assert_eq!(out_leak.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out_leak.stdout);
    assert!(!stdout.contains(suffix), "raw secret leaked in CLI JSON");
    assert!(stdout.contains("\"clean\": false"));

    let out_err = Command::new(bin)
        .args([
            "package",
            "scan",
            tmp.0.join("missing.jar").to_str().unwrap(),
        ])
        .output()
        .expect("run missing package scan");
    assert_eq!(out_err.status.code(), Some(2));
}
