//! Package Publishing Guard (Stage F).
//!
//! Offline pre-publish scanner for npm (`.tgz`), Python (`.whl`, `.tar.gz`), and Java (`.jar`)
//! packages. Strictly reuses Stage E's `src/artifact.rs` for archive parsing, path sanitization,
//! symlink/special-mode skipping, decompression-bomb protection, and shared resource budgets.
//! Never executes package code, runs install scripts, or accesses external registries.

use crate::artifact::{
    read_regular_archive_file, sanitize_display_path, scan_artifact_bytes_with_budget,
    ArtifactFormat, ArtifactScanLimits, ArtifactScanStats, BudgetedScanOptions, SharedScanBudget,
};
use crate::patterns::{Confidence, Severity};
use crate::SecretGuardEngine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::process;
use std::time::Instant;

/// Supported distributable package formats for pre-publish scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageType {
    Npm,
    PythonWheel,
    PythonSdist,
    JavaJar,
}

impl PackageType {
    pub fn as_str(&self) -> &'static str {
        match self {
            PackageType::Npm => "npm",
            PackageType::PythonWheel => "python_wheel",
            PackageType::PythonSdist => "python_sdist",
            PackageType::JavaJar => "java_jar",
        }
    }
}

/// Sanitized metadata summary extracted from package descriptors.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageMetadataSummary {
    pub name: Option<String>,
    pub version: Option<String>,
    pub metadata_files: Vec<String>,
}

/// A sanitized finding inside a distributable package. Raw secret values are never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageFinding {
    pub package_type: PackageType,
    pub category: String,
    pub entry_path: String,
    pub line: usize,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub redacted_snippet: String,
}

/// Complete JSON-serializable report produced by the Package Publishing Guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageScanReport {
    pub target: String,
    pub package_type: PackageType,
    pub archive_format: ArtifactFormat,
    pub metadata: PackageMetadataSummary,
    pub status: String,
    pub clean: bool,
    pub stats: ArtifactScanStats,
    pub findings: Vec<PackageFinding>,
    pub scan_duration_ms: u64,
}

const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_METADATA_FILES: usize = 64;

fn sanitize_meta_value(raw: &str, engine: &SecretGuardEngine) -> String {
    let trimmed = raw.trim();
    let redacted = engine.scan_and_sanitize(trimmed).sanitized_text;
    let safe = sanitize_display_path(&redacted);
    if safe.chars().count() > MAX_METADATA_VALUE_LEN {
        let mut s: String = safe.chars().take(MAX_METADATA_VALUE_LEN).collect();
        s.push_str("...");
        s
    } else {
        safe
    }
}

fn is_metadata_entry(package_type: PackageType, entry_path: &str) -> bool {
    let base = entry_path.split('!').next().unwrap_or(entry_path);
    let lower = base.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    match package_type {
        PackageType::Npm => {
            file_name == "package.json"
                || file_name == ".npmrc"
                || file_name == "npm-shrinkwrap.json"
        }
        PackageType::PythonWheel => {
            lower.contains(".dist-info/")
                && matches!(
                    file_name,
                    "metadata" | "wheel" | "entry_points.txt" | "record" | "direct_url.json"
                )
        }
        PackageType::PythonSdist => {
            matches!(
                file_name,
                "pkg-info" | "setup.py" | "setup.cfg" | "pyproject.toml" | "entry_points.txt"
            ) || (lower.contains(".egg-info/")
                && matches!(file_name, "pkg-info" | "entry_points.txt" | "requires.txt"))
        }
        PackageType::JavaJar => {
            lower.starts_with("meta-inf/")
                || matches!(file_name, "manifest.mf" | "pom.properties" | "pom.xml")
        }
    }
}

fn is_config_entry(entry_path: &str) -> bool {
    let base = entry_path.split('!').next().unwrap_or(entry_path);
    let lower = base.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name == ".env"
        || file_name.starts_with(".env.")
        || matches!(
            file_name,
            ".npmrc" | ".pypirc" | "credentials.json" | "kubeconfig"
        )
        || lower.ends_with(".properties")
        || lower.ends_with(".toml")
        || lower.ends_with(".ini")
        || lower.ends_with(".cfg")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".xml")
        || lower.ends_with(".json")
}

fn classify_finding_category(package_type: PackageType, entry_path: &str) -> String {
    if entry_path.contains('!') {
        "nested_archive".to_string()
    } else if is_metadata_entry(package_type, entry_path) {
        "metadata".to_string()
    } else if is_config_entry(entry_path) {
        "config".to_string()
    } else {
        "source".to_string()
    }
}

fn detect_package_type_from_name(
    name: &str,
    archive_format: ArtifactFormat,
) -> Option<PackageType> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".whl") && archive_format == ArtifactFormat::Zip {
        Some(PackageType::PythonWheel)
    } else if lower.ends_with(".jar") && archive_format == ArtifactFormat::Zip {
        Some(PackageType::JavaJar)
    } else if lower.ends_with(".tgz") && archive_format == ArtifactFormat::TarGz {
        Some(PackageType::Npm)
    } else if lower.ends_with(".tar.gz") && archive_format == ArtifactFormat::TarGz {
        // Disambiguated further by inspecting PKG-INFO vs package.json if needed.
        Some(PackageType::PythonSdist)
    } else {
        None
    }
}

fn parse_rfc822_field(text: &str, field: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break; // Stop at end of header section
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case(field) {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn is_root_descriptor(entry_path: &str) -> bool {
    entry_path.bytes().filter(|&b| b == b'/').count() <= 1
}

fn record_metadata_file(
    meta: &mut PackageMetadataSummary,
    seen_meta_files: &mut HashSet<String>,
    entry_path: &str,
    engine: &SecretGuardEngine,
) {
    if meta.metadata_files.len() >= MAX_METADATA_FILES {
        return;
    }
    let redacted = engine.scan_and_sanitize(entry_path).sanitized_text;
    let safe_entry = sanitize_display_path(&redacted);
    if seen_meta_files.insert(safe_entry.clone()) {
        meta.metadata_files.push(safe_entry);
    }
}

fn extract_npm_package_json_fields(
    data: &[u8],
    engine: &SecretGuardEngine,
    meta: &mut PackageMetadataSummary,
) {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
        if meta.name.is_none() {
            if let Some(n) = val.get("name").and_then(|v| v.as_str()) {
                meta.name = Some(sanitize_meta_value(n, engine));
            }
        }
        if meta.version.is_none() {
            if let Some(v) = val.get("version").and_then(|v| v.as_str()) {
                meta.version = Some(sanitize_meta_value(v, engine));
            }
        }
    }
}

fn extract_metadata_fields(
    package_type: PackageType,
    entry_path: &str,
    data: &[u8],
    engine: &SecretGuardEngine,
    meta: &mut PackageMetadataSummary,
    seen_meta_files: &mut HashSet<String>,
) {
    if entry_path.contains('!') || !is_metadata_entry(package_type, entry_path) {
        return;
    }
    record_metadata_file(meta, seen_meta_files, entry_path, engine);
    if data.len() > 256 * 1024 || !is_root_descriptor(entry_path) {
        return;
    }
    let lower = entry_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    match package_type {
        PackageType::Npm if file_name == "package.json" => {
            extract_npm_package_json_fields(data, engine, meta);
        }
        PackageType::PythonWheel if file_name == "metadata" => {
            let text = String::from_utf8_lossy(data);
            if meta.name.is_none() {
                if let Some(n) = parse_rfc822_field(&text, "Name") {
                    meta.name = Some(sanitize_meta_value(&n, engine));
                }
            }
            if meta.version.is_none() {
                if let Some(v) = parse_rfc822_field(&text, "Version") {
                    meta.version = Some(sanitize_meta_value(&v, engine));
                }
            }
        }
        PackageType::PythonSdist if file_name == "pkg-info" => {
            let text = String::from_utf8_lossy(data);
            if meta.name.is_none() {
                if let Some(n) = parse_rfc822_field(&text, "Name") {
                    meta.name = Some(sanitize_meta_value(&n, engine));
                }
            }
            if meta.version.is_none() {
                if let Some(v) = parse_rfc822_field(&text, "Version") {
                    meta.version = Some(sanitize_meta_value(&v, engine));
                }
            }
        }
        PackageType::JavaJar if file_name == "manifest.mf" => {
            let text = String::from_utf8_lossy(data);
            if meta.name.is_none() {
                if let Some(n) = parse_rfc822_field(&text, "Implementation-Title")
                    .or_else(|| parse_rfc822_field(&text, "Bundle-SymbolicName"))
                {
                    meta.name = Some(sanitize_meta_value(&n, engine));
                }
            }
            if meta.version.is_none() {
                if let Some(v) = parse_rfc822_field(&text, "Implementation-Version")
                    .or_else(|| parse_rfc822_field(&text, "Bundle-Version"))
                {
                    meta.version = Some(sanitize_meta_value(&v, engine));
                }
            }
        }
        _ => {}
    }
}

pub struct PackageScanner;

impl PackageScanner {
    /// Scans an npm (`.tgz`), Python (`.whl`/`.tar.gz`), or Java (`.jar`) package file on disk.
    /// Reuses Stage E's `src/artifact.rs` exclusively for archive extraction and resource limits.
    pub fn scan_package_path(
        path: &Path,
        limits: &ArtifactScanLimits,
        engine: &SecretGuardEngine,
    ) -> Result<PackageScanReport, String> {
        let (name, bytes, format) = read_regular_archive_file(path, limits)?;
        let initial_type = detect_package_type_from_name(&name, format).ok_or_else(|| {
            format!(
                "Unsupported package format for '{}'. Supported: npm (.tgz), Python (.whl, .tar.gz), Java (.jar).",
                sanitize_display_path(&name)
            )
        })?;
        Self::scan_package_bytes(&name, &bytes, format, initial_type, limits, engine)
    }

    /// Scans an in-memory package archive with strict resource limits, duplicate-entry rejection,
    /// metadata inspection, and sanitized findings.
    pub fn scan_package_bytes(
        name: &str,
        bytes: &[u8],
        archive_format: ArtifactFormat,
        package_type: PackageType,
        limits: &ArtifactScanLimits,
        engine: &SecretGuardEngine,
    ) -> Result<PackageScanReport, String> {
        let start = Instant::now();
        match (package_type, archive_format) {
            (PackageType::PythonWheel | PackageType::JavaJar, ArtifactFormat::Zip) => {}
            (PackageType::Npm | PackageType::PythonSdist, ArtifactFormat::TarGz) => {}
            _ => {
                return Err(format!(
                    "Incompatible archive format '{:?}' for package type '{}'.",
                    archive_format,
                    package_type.as_str()
                ));
            }
        }

        let budget = SharedScanBudget::new();
        let mut seen_entries: HashSet<String> = HashSet::new();
        let mut seen_meta_files: HashSet<String> = HashSet::new();
        let mut metadata = PackageMetadataSummary::default();
        let mut npm_candidate = PackageMetadataSummary::default();
        let mut seen_npm_meta_files: HashSet<String> = HashSet::new();
        let mut saw_npm_pkg_json = false;
        let mut saw_py_pkg_info = false;

        let report = {
            let mut obs = |entry_path: &str, data: &[u8]| -> Result<(), String> {
                let normalized_key = entry_path.to_ascii_lowercase();
                if !seen_entries.insert(normalized_key) {
                    return Err(format!(
                        "Duplicate entry '{}' in package archive (fail-closed).",
                        sanitize_display_path(entry_path)
                    ));
                }
                if !entry_path.contains('!') {
                    let lower = entry_path.to_ascii_lowercase();
                    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
                    if file_name == "package.json" && is_root_descriptor(entry_path) {
                        saw_npm_pkg_json = true;
                        if package_type == PackageType::PythonSdist && data.len() <= 256 * 1024 {
                            record_metadata_file(
                                &mut npm_candidate,
                                &mut seen_npm_meta_files,
                                entry_path,
                                engine,
                            );
                            extract_npm_package_json_fields(data, engine, &mut npm_candidate);
                        }
                    }
                    if file_name == "pkg-info" && is_root_descriptor(entry_path) {
                        saw_py_pkg_info = true;
                    }
                }
                extract_metadata_fields(
                    package_type,
                    entry_path,
                    data,
                    engine,
                    &mut metadata,
                    &mut seen_meta_files,
                );
                Ok(())
            };
            scan_artifact_bytes_with_budget(
                name,
                bytes,
                archive_format,
                limits,
                engine,
                BudgetedScanOptions {
                    budget: &budget,
                    observer: Some(&mut obs),
                    scan_contents: true,
                },
            )?
        };

        // Refine ambiguous .tar.gz classification if npm package.json is present without PKG-INFO.
        let effective_type =
            if package_type == PackageType::PythonSdist && saw_npm_pkg_json && !saw_py_pkg_info {
                metadata = npm_candidate;
                PackageType::Npm
            } else {
                package_type
            };

        let mut findings = Vec::with_capacity(report.findings.len());
        for f in report.findings {
            let safe_path = sanitize_display_path(&f.entry_path);
            let category = if f.rule_id == "SG_ART_PATH" {
                "artifact".to_string()
            } else {
                classify_finding_category(effective_type, &safe_path)
            };
            findings.push(PackageFinding {
                package_type: effective_type,
                category,
                entry_path: safe_path,
                line: f.line,
                rule_id: f.rule_id,
                rule_name: sanitize_display_path(&f.rule_name),
                severity: f.severity,
                confidence: f.confidence,
                redacted_snippet: sanitize_display_path(&f.redacted_snippet),
            });
        }

        let mut stats = report.stats;
        stats.findings_count = findings.len();
        let clean = findings.is_empty();
        Ok(PackageScanReport {
            target: sanitize_display_path(name),
            package_type: effective_type,
            archive_format,
            metadata,
            status: if clean {
                "clean".to_string()
            } else {
                "findings".to_string()
            },
            clean,
            stats,
            findings,
            scan_duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// CLI entrypoint for `secretguard package scan <FILE> [--json]`.
    pub fn run_cli(args: &[String], engine: &SecretGuardEngine) {
        if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
            eprintln!(
                "SecretGuard Package Publishing Guard (npm .tgz, Python .whl/.tar.gz, Java .jar)"
            );
            eprintln!("USAGE:\n    secretguard package scan <FILE> [--json]");
            process::exit(0);
        }
        if args[0] != "scan" {
            eprintln!(
                "Unknown package subcommand: '{}'. Expected: scan",
                sanitize_display_path(&args[0])
            );
            process::exit(2);
        }
        const USAGE: &str = "Usage: secretguard package scan <FILE> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]";
        let opts = match crate::sarif::parse_scan_cli_options(&args[1..], USAGE) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("{}", e);
                process::exit(2);
            }
        };

        let limits = ArtifactScanLimits::default();
        match Self::scan_package_path(Path::new(&opts.target), &limits, engine) {
            Ok(report) => {
                let rendered = match opts.format {
                    crate::sarif::OutputFormat::Json => serde_json::to_string_pretty(&report),
                    crate::sarif::OutputFormat::Sarif => {
                        let log = crate::sarif::sarif_from_package(&report, opts.include_snippet);
                        serde_json::to_string_pretty(&log)
                    }
                    crate::sarif::OutputFormat::Text => {
                        let mut out = format!(
                            "📦 SecretGuard Package Guard: {} ({})",
                            sanitize_display_path(&report.target),
                            report.package_type.as_str()
                        );
                        if report.metadata.name.is_some() || report.metadata.version.is_some() {
                            out.push_str(&format!(
                                "\n   Package: {} @ {}",
                                sanitize_display_path(
                                    report.metadata.name.as_deref().unwrap_or("unknown")
                                ),
                                sanitize_display_path(
                                    report.metadata.version.as_deref().unwrap_or("unknown")
                                )
                            ));
                        }
                        out.push_str(&format!(
                            "\n   Entries scanned: {} | Metadata files: {} | Nested archives: {} | Symlinks skipped: {} | Unsafe paths: {}",
                            report.stats.entries_scanned,
                            report.metadata.metadata_files.len(),
                            report.stats.nested_archives_scanned,
                            report.stats.symlinks_skipped,
                            report.stats.unsafe_paths_skipped
                        ));
                        for f in &report.findings {
                            out.push_str(&format!(
                                "\n   ⚠️  [{:?}] {} [{}] ({}:{}) — {}",
                                f.severity,
                                sanitize_display_path(&f.rule_name),
                                f.category,
                                sanitize_display_path(&f.entry_path),
                                f.line,
                                sanitize_display_path(&f.redacted_snippet)
                            ));
                        }
                        if report.clean {
                            out.push_str("\n✅ Clean! Zero findings detected.");
                        } else {
                            out.push_str(&format!(
                                "\n❌ {} finding(s) detected.",
                                report.findings.len()
                            ));
                        }
                        Ok(out)
                    }
                };
                let content = match rendered {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!(
                            "❌ Failed to serialize package report: {}",
                            sanitize_display_path(&e.to_string())
                        );
                        process::exit(2);
                    }
                };
                if let Err(e) =
                    crate::sarif::emit_report_output(opts.output_path.as_deref(), &content)
                {
                    eprintln!(
                        "❌ Failed to write package report: {}",
                        sanitize_display_path(&e)
                    );
                    process::exit(2);
                }
                let code = opts
                    .fail_on
                    .exit_code(report.findings.iter().map(|f| f.severity));
                process::exit(code);
            }
            Err(e) => {
                eprintln!("❌ Package scan failed: {}", sanitize_display_path(&e));
                process::exit(2);
            }
        }
    }
}
