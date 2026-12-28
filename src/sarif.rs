//! Unified SARIF 2.1.0 Reporting, Publishing Thresholds & Safe Output Writer (Stage G).
//!
//! Normalizes findings from the Universal Artifact Scanner (`src/artifact.rs`),
//! Docker/OCI Image Layer Scanner (`src/docker.rs`), and Package Publishing Guard
//! (`src/package.rs`) into deterministic, privacy-first SARIF 2.1.0 JSON using only
//! redacted snippets and sanitized relative logical URIs.

use crate::artifact::{sanitize_display_path, ArtifactScanReport};
use crate::docker::DockerImageScanReport;
use crate::package::PackageScanReport;
use crate::patterns::{Confidence, Severity};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

/// Canonical SARIF 2.1.0 schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// SARIF specification version emitted by SecretGuard.
pub const SARIF_VERSION: &str = "2.1.0";
/// Hard cap on emitted SARIF results to prevent oversized report DoS.
pub const MAX_SARIF_RESULTS: usize = 10_000;
/// Maximum UTF-8 character count emitted in any redacted SARIF snippet.
const MAX_SARIF_SNIPPET_CHARS: usize = 256;

/// Output serialization format shared across publishing-protection CLI scanners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Sarif,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            other => Err(format!(
                "Invalid --format value '{}'. Expected one of: text, json, sarif.",
                sanitize_display_path(other)
            )),
        }
    }
}

/// Minimum finding severity that causes a non-zero publishing-gate exit code (`1`).
///
/// NOTE: `FailOnThreshold::None` disables failure for findings only.
/// Malformed inputs, resource-limit violations, and output-write errors ALWAYS exit `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailOnThreshold {
    #[default]
    Low,
    Medium,
    High,
    Critical,
    None,
}

impl FailOnThreshold {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            "none" => Ok(Self::None),
            other => Err(format!(
                "Invalid --fail-on value '{}'. Expected one of: low, medium, high, critical, none.",
                sanitize_display_path(other)
            )),
        }
    }

    /// Returns `true` if a finding with `severity` should fail the publishing gate.
    pub fn should_fail(self, severity: Severity) -> bool {
        match self {
            Self::None => false,
            Self::Low => true,
            Self::Medium => matches!(severity, Severity::Medium | Severity::High | Severity::Critical),
            Self::High => matches!(severity, Severity::High | Severity::Critical),
            Self::Critical => matches!(severity, Severity::Critical),
        }
    }

    /// Computes the publishing-gate exit code (`0` pass, `1` blocked) for an iterator of severities.
    pub fn exit_code<I: IntoIterator<Item = Severity>>(self, severities: I) -> i32 {
        if severities.into_iter().any(|s| self.should_fail(s)) {
            1
        } else {
            0
        }
    }
}

/// Shared CLI options for `artifact scan`, `docker image`, and `package scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCliOptions {
    pub target: String,
    pub format: OutputFormat,
    pub output_path: Option<String>,
    pub fail_on: FailOnThreshold,
    pub include_snippet: bool,
}

/// Parses common publishing-protection CLI flags fail-closed.
pub fn parse_scan_cli_options(args: &[String], usage: &str) -> Result<ScanCliOptions, String> {
    let mut target: Option<String> = None;
    let mut format: Option<OutputFormat> = None;
    let mut saw_json_alias = false;
    let mut output_path: Option<String> = None;
    let mut fail_on: Option<FailOnThreshold> = None;
    let mut include_snippet = true;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--json" {
            if let Some(prev) = format {
                if prev != OutputFormat::Json {
                    return Err(
                        "Conflicting flags: cannot combine '--json' with non-JSON '--format'."
                            .to_string(),
                    );
                }
            }
            saw_json_alias = true;
            format = Some(OutputFormat::Json);
        } else if arg == "--sarif-no-snippet" {
            include_snippet = false;
        } else if arg == "--format" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "Missing value for '--format'.".to_string())?;
            let parsed = OutputFormat::parse(val)?;
            if saw_json_alias && parsed != OutputFormat::Json {
                return Err(
                    "Conflicting flags: cannot combine '--json' with non-JSON '--format'."
                        .to_string(),
                );
            }
            if let Some(prev) = format {
                if prev != parsed {
                    return Err("Conflicting '--format' flags provided.".to_string());
                }
            }
            format = Some(parsed);
        } else if let Some(val) = arg.strip_prefix("--format=") {
            let parsed = OutputFormat::parse(val)?;
            if saw_json_alias && parsed != OutputFormat::Json {
                return Err(
                    "Conflicting flags: cannot combine '--json' with non-JSON '--format'."
                        .to_string(),
                );
            }
            if let Some(prev) = format {
                if prev != parsed {
                    return Err("Conflicting '--format' flags provided.".to_string());
                }
            }
            format = Some(parsed);
        } else if arg == "--output" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "Missing value for '--output'.".to_string())?;
            if output_path.is_some() {
                return Err("Duplicate '--output' flag provided.".to_string());
            }
            output_path = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--output=") {
            if output_path.is_some() {
                return Err("Duplicate '--output' flag provided.".to_string());
            }
            output_path = Some(val.to_string());
        } else if arg == "--fail-on" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "Missing value for '--fail-on'.".to_string())?;
            if fail_on.is_some() {
                return Err("Duplicate '--fail-on' flag provided.".to_string());
            }
            fail_on = Some(FailOnThreshold::parse(val)?);
        } else if let Some(val) = arg.strip_prefix("--fail-on=") {
            if fail_on.is_some() {
                return Err("Duplicate '--fail-on' flag provided.".to_string());
            }
            fail_on = Some(FailOnThreshold::parse(val)?);
        } else if arg.starts_with('-') {
            return Err(format!("Unknown flag: '{}'", sanitize_display_path(arg)));
        } else if target.is_none() {
            target = Some(arg.to_string());
        } else {
            return Err(format!(
                "Unexpected extra argument: '{}'",
                sanitize_display_path(arg)
            ));
        }
        i += 1;
    }

    let Some(target) = target else {
        return Err(usage.to_string());
    };

    Ok(ScanCliOptions {
        target,
        format: format.unwrap_or(OutputFormat::Text),
        output_path,
        fail_on: fail_on.unwrap_or(FailOnThreshold::Low),
        include_snippet,
    })
}

/// Writes a serialized report safely and atomically:
/// - Refuses empty paths, directory targets, and existing symlinks.
/// - Refuses non-existent or symlinked parent directories.
/// - Uses an exclusive `0o600` temp file in the parent directory + atomic replacement.
pub fn write_report_file(path: &Path, content: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.ends_with('/') || raw.ends_with('\\') {
        return Err("Invalid --output path: must be a regular file path.".to_string());
    }

    // Refuse existing symlink or directory at target path before creating any temp file.
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to write report to symlink '{}'.",
                    sanitize_display_path(&raw)
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing to write report to non-regular file '{}'.",
                    sanitize_display_path(&raw)
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Failed to inspect output path '{}': {}",
                sanitize_display_path(&raw),
                e
            ));
        }
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "Invalid --output parent directory '{}': {}",
            sanitize_display_path(&parent.to_string_lossy()),
            e
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "Refusing to write report inside symlinked or non-directory parent '{}'.",
            sanitize_display_path(&parent.to_string_lossy())
        ));
    }

    let tmp_name = format!(
        ".secretguard-report.{}.{:x}.tmp",
        std::process::id(),
        OsRng.next_u64()
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = crate::vault::create_secure_file_exclusive(&tmp_path, 0o600)
            .map_err(|e| format!("Failed to create temporary report file: {}", e))?;
        let write_res = f.write_all(content.as_bytes()).and_then(|_| f.sync_all());
        if let Err(e) = write_res {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write temporary report file: {}", e));
        }
    }

    // Re-check target path right before atomic replace to narrow TOCTOU window.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file '{}'.",
                sanitize_display_path(&raw)
            ));
        }
    }

    if let Err(e) = crate::vault::atomic_replace_file(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to atomically replace output file: {}", e));
    }
    Ok(())
}

/// Normalizes a finding path into a safe, relative, RFC 3986 percent-encoded SARIF URI.
///
/// Security properties:
/// - Converts Windows backslashes (`\`) to `/`.
/// - Strips URI schemes (e.g. `file://`) and Windows drive colons (`C:`).
/// - Eliminates `.`, empty, and `..` traversal segments (replacing `..` with `sanitized-parent`
///   rather than `%2E%2E`, so downstream URI decoders cannot reconstruct traversal).
/// - Replaces control, zero-width, and BiDi override/isolate chars before percent-encoding.
/// - Preserves logical container separator `!` (e.g. `pkg.tgz!/package/.npmrc`).
pub fn normalize_sarif_uri(raw: &str) -> String {
    let slash_norm = raw.replace('\\', "/");
    let cleaned = sanitize_display_path(&slash_norm);
    let without_scheme = if let Some(idx) = cleaned.find("://") {
        &cleaned[idx + 3..]
    } else {
        cleaned.as_str()
    };

    let mut normalized_segments: Vec<String> = Vec::new();
    for seg in without_scheme.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            normalized_segments.push("sanitized-parent".to_string());
            continue;
        }
        // Handle Windows drive letter prefix such as "C:" even after stripped "file:///"
        let seg_clean = if normalized_segments.is_empty()
            && seg.len() == 2
            && seg.as_bytes()[0].is_ascii_alphabetic()
            && seg.as_bytes()[1] == b':'
        {
            continue;
        } else {
            seg
        };
        let encoded = percent_encode_uri_segment(seg_clean);
        if !encoded.is_empty() {
            normalized_segments.push(encoded);
        }
    }

    if normalized_segments.is_empty() {
        "unknown".to_string()
    } else {
        normalized_segments.join("/")
    }
}

fn percent_encode_uri_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        let is_safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'!');
        if is_safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Computes a collision-resistant, domain-separated, length-prefixed SHA-256 fingerprint
/// for deterministic SARIF result deduplication without storing raw secret material.
pub fn compute_sarif_fingerprint(
    scanner: &str,
    rule_id: &str,
    normalized_uri: &str,
    line: usize,
    redacted_snippet: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"secretguard-sarif-fp-v1\0");
    write_len_prefixed(&mut hasher, scanner.as_bytes());
    write_len_prefixed(&mut hasher, rule_id.as_bytes());
    write_len_prefixed(&mut hasher, normalized_uri.as_bytes());
    hasher.update((line as u64).to_le_bytes());
    write_len_prefixed(&mut hasher, redacted_snippet.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn truncate_snippet(s: &str) -> String {
    let clean = sanitize_display_path(s);
    if clean.chars().count() > MAX_SARIF_SNIPPET_CHARS {
        let mut t: String = clean.chars().take(MAX_SARIF_SNIPPET_CHARS).collect();
        t.push_str("...");
        t
    } else {
        clean
    }
}

fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn severity_to_security_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
    }
}

fn confidence_as_str(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

/// Scanner-agnostic normalized finding converted into SARIF 2.1.0.
#[derive(Debug, Clone)]
pub struct NormalizedFinding {
    pub scanner: &'static str,
    pub target_uri: String,
    pub entry_path: String,
    pub line: usize,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub redacted_snippet: String,
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub invocations: Vec<SarifInvocation>,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifRuleConfig,
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRuleConfig {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifInvocation {
    #[serde(rename = "executionSuccessful")]
    pub execution_successful: bool,
    #[serde(
        rename = "toolExecutionNotifications",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifNotification {
    pub level: String,
    pub message: SarifMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    pub partial_fingerprints: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub snippet: Option<SarifMessage>,
}

/// Builds a deterministic, bounded SARIF 2.1.0 log from normalized findings.
pub fn build_sarif_log(
    scanner_label: &str,
    mut findings: Vec<NormalizedFinding>,
    include_snippet: bool,
) -> SarifLog {
    // Deterministic ordering independent of archive iteration order.
    let mut prepared: Vec<(String, NormalizedFinding)> = findings
        .drain(..)
        .map(|f| {
            let entry_norm = normalize_sarif_uri(&f.entry_path);
            let target_norm = normalize_sarif_uri(&f.target_uri);
            let already_prefixed = entry_norm == target_norm
                || entry_norm.starts_with(&format!("{}/", target_norm))
                || entry_norm.starts_with(&format!("{}!", target_norm));
            let uri = if target_norm == "unknown" || already_prefixed {
                entry_norm
            } else {
                format!("{}!/{}", target_norm, entry_norm)
            };
            (uri, f)
        })
        .collect();

    prepared.sort_by(|(uri_a, a), (uri_b, b)| {
        uri_a
            .cmp(uri_b)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.rule_name.cmp(&b.rule_name))
    });

    let total_count = prepared.len();
    let truncated = total_count.saturating_sub(MAX_SARIF_RESULTS);
    if truncated > 0 {
        prepared.truncate(MAX_SARIF_RESULTS);
    }

    let mut rules_map: BTreeMap<String, SarifRule> = BTreeMap::new();
    let mut results: Vec<SarifResult> = Vec::with_capacity(prepared.len());

    for (uri, f) in prepared {
        let level = severity_to_sarif_level(f.severity);
        rules_map
            .entry(f.rule_id.clone())
            .or_insert_with(|| {
                let mut rule_props = BTreeMap::new();
                rule_props.insert(
                    "security-severity".to_string(),
                    serde_json::Value::String(severity_to_security_score(f.severity).to_string()),
                );
                rule_props.insert(
                    "tags".to_string(),
                    serde_json::json!(["security", "secrets", scanner_label]),
                );
                SarifRule {
                    id: f.rule_id.clone(),
                    name: sanitize_display_path(&f.rule_name),
                    short_description: SarifMessage {
                        text: format!(
                            "Potential exposed secret detected: {}",
                            sanitize_display_path(&f.rule_name)
                        ),
                    },
                    default_configuration: SarifRuleConfig {
                        level: level.to_string(),
                    },
                    properties: rule_props,
                }
            });

        let safe_snippet = truncate_snippet(&f.redacted_snippet);
        let fp = compute_sarif_fingerprint(f.scanner, &f.rule_id, &uri, f.line, &safe_snippet);
        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert("secretguard/v1".to_string(), fp);

        let mut props = f.properties;
        props.insert(
            "confidence".to_string(),
            serde_json::Value::String(confidence_as_str(f.confidence).to_string()),
        );
        props.insert(
            "scanner".to_string(),
            serde_json::Value::String(f.scanner.to_string()),
        );

        let message_text = format!(
            "{} detected by SecretGuard {} scanner (severity: {:?}, confidence: {}).",
            sanitize_display_path(&f.rule_name),
            f.scanner,
            f.severity,
            confidence_as_str(f.confidence)
        );

        let start_line = f.line.max(1);
        results.push(SarifResult {
            rule_id: f.rule_id,
            level: level.to_string(),
            message: SarifMessage { text: message_text },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri },
                    region: SarifRegion {
                        start_line,
                        snippet: if include_snippet {
                            Some(SarifMessage { text: safe_snippet })
                        } else {
                            None
                        },
                    },
                },
            }],
            partial_fingerprints,
            properties: props,
        });
    }

    let mut notifications = Vec::new();
    if truncated > 0 {
        notifications.push(SarifNotification {
            level: "warning".to_string(),
            message: SarifMessage {
                text: format!(
                    "SARIF output truncated: {} additional finding(s) omitted above MAX_SARIF_RESULTS ({}).",
                    truncated, MAX_SARIF_RESULTS
                ),
            },
        });
    }

    SarifLog {
        schema: SARIF_SCHEMA_URI.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "SecretGuard".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    information_uri: "https://github.com/hemanathk636/secretguard".to_string(),
                    rules: rules_map.into_values().collect(),
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
                tool_execution_notifications: notifications,
            }],
            results,
        }],
    }
}

/// Converts an `ArtifactScanReport` (Stage E) into SARIF 2.1.0.
pub fn sarif_from_artifact(report: &ArtifactScanReport, include_snippet: bool) -> SarifLog {
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let mut props = BTreeMap::new();
            props.insert(
                "artifactFormat".to_string(),
                serde_json::to_value(report.format).unwrap_or(serde_json::Value::Null),
            );
            NormalizedFinding {
                scanner: "artifact",
                target_uri: report.target.clone(),
                entry_path: f.entry_path.clone(),
                line: f.line,
                rule_id: f.rule_id.clone(),
                rule_name: f.rule_name.clone(),
                severity: f.severity,
                confidence: f.confidence,
                redacted_snippet: f.redacted_snippet.clone(),
                properties: props,
            }
        })
        .collect();
    build_sarif_log("artifact", findings, include_snippet)
}

/// Converts a `DockerImageScanReport` (Stage D) into SARIF 2.1.0.
pub fn sarif_from_docker_image(report: &DockerImageScanReport, include_snippet: bool) -> SarifLog {
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let mut props = BTreeMap::new();
            props.insert(
                "source".to_string(),
                serde_json::Value::String(sanitize_display_path(&f.source)),
            );
            if let Some(idx) = f.layer_index {
                props.insert("layerIndex".to_string(), serde_json::json!(idx));
            }
            if let Some(ref digest) = f.layer_digest {
                props.insert(
                    "layerDigest".to_string(),
                    serde_json::Value::String(sanitize_display_path(digest)),
                );
            }
            props.insert(
                "deletedInLaterLayer".to_string(),
                serde_json::json!(f.deleted_in_later_layer),
            );
            if let Some(dl) = f.deleted_by_layer {
                props.insert("deletedByLayer".to_string(), serde_json::json!(dl));
            }
            let entry_with_layer = match f.layer_index {
                Some(idx) => format!("layer-{}/{}", idx, f.entry_path),
                None => format!("{}/{}", f.source, f.entry_path),
            };
            NormalizedFinding {
                scanner: "docker_image",
                target_uri: report.target.clone(),
                entry_path: entry_with_layer,
                line: f.line,
                rule_id: f.rule_id.clone(),
                rule_name: f.rule_name.clone(),
                severity: f.severity,
                confidence: f.confidence,
                redacted_snippet: f.redacted_snippet.clone(),
                properties: props,
            }
        })
        .collect();
    build_sarif_log("docker-image", findings, include_snippet)
}

/// Converts a `PackageScanReport` (Stage F) into SARIF 2.1.0.
pub fn sarif_from_package(report: &PackageScanReport, include_snippet: bool) -> SarifLog {
    let findings = report
        .findings
        .iter()
        .map(|f| {
            let mut props = BTreeMap::new();
            props.insert(
                "packageType".to_string(),
                serde_json::Value::String(f.package_type.as_str().to_string()),
            );
            props.insert(
                "category".to_string(),
                serde_json::Value::String(sanitize_display_path(&f.category)),
            );
            if let Some(ref name) = report.metadata.name {
                props.insert(
                    "packageName".to_string(),
                    serde_json::Value::String(sanitize_display_path(name)),
                );
            }
            if let Some(ref version) = report.metadata.version {
                props.insert(
                    "packageVersion".to_string(),
                    serde_json::Value::String(sanitize_display_path(version)),
                );
            }
            NormalizedFinding {
                scanner: "package",
                target_uri: report.target.clone(),
                entry_path: f.entry_path.clone(),
                line: f.line,
                rule_id: f.rule_id.clone(),
                rule_name: f.rule_name.clone(),
                severity: f.severity,
                confidence: f.confidence,
                redacted_snippet: f.redacted_snippet.clone(),
                properties: props,
            }
        })
        .collect();
    build_sarif_log("package", findings, include_snippet)
}

/// Emits formatted output to `--output <PATH>` (safe atomic write) or stdout.
pub fn emit_report_output(output_path: Option<&str>, content: &str) -> Result<(), String> {
    if let Some(p) = output_path {
        write_report_file(Path::new(p), content)?;
    } else {
        println!("{}", content);
    }
    Ok(())
}
