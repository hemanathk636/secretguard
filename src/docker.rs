use crate::artifact::{
    detect_format_from_name, read_regular_archive_file, sanitize_display_path, sanitize_entry_path,
    scan_artifact_bytes_with_budget, sniff_tar_format, ArtifactFormat, ArtifactScanLimits,
    ArtifactScanStats, BudgetedScanOptions, SharedScanBudget,
};
use crate::patterns::{Confidence, Severity};
use crate::SecretGuardEngine;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerLayerLeak {
    pub line_number: usize,
    pub instruction: String,
    pub raw_line: String,
    pub detected_secrets: Vec<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerScanReport {
    pub dockerfile_path: String,
    pub leaks: Vec<DockerLayerLeak>,
    pub clean: bool,
}

/// Supported offline Docker/OCI image archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerImageFormat {
    DockerSave,
    Oci,
}

/// A sanitized finding inside a Docker/OCI image archive. Raw secrets are never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerImageFinding {
    pub source: String,
    pub layer_index: Option<usize>,
    pub layer_digest: Option<String>,
    pub entry_path: String,
    pub line: usize,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub redacted_snippet: String,
    pub deleted_in_later_layer: bool,
    pub deleted_by_layer: Option<usize>,
}

/// Complete JSON-serializable report for an offline Docker/OCI image scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerImageScanReport {
    pub target: String,
    pub format: DockerImageFormat,
    pub repo_tags: Vec<String>,
    pub layers_total: usize,
    pub layers_scanned: usize,
    pub env_vars_scanned: usize,
    pub history_entries_scanned: usize,
    pub whiteouts_detected: usize,
    pub deleted_layer_findings: usize,
    pub status: String,
    pub clean: bool,
    pub stats: ArtifactScanStats,
    pub findings: Vec<DockerImageFinding>,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct OciIndex {
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    digest: String,
}

#[derive(Debug, Default, Deserialize)]
struct ImageConfigFile {
    #[serde(default)]
    config: Option<ImageRuntimeConfig>,
    #[serde(default)]
    history: Vec<ImageHistoryEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct ImageRuntimeConfig {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Labels", default)]
    labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Default, Deserialize)]
struct ImageHistoryEntry {
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default)]
    empty_layer: Option<bool>,
}

#[derive(Debug)]
struct WhiteoutEvent {
    layer_index: usize,
    target_path: String,
    is_opaque_dir: bool,
}

fn digest_to_blob_path(digest: &str) -> Result<String, String> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        format!(
            "Unsupported or invalid OCI digest '{}'.",
            sanitize_display_path(digest)
        )
    })?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(format!(
            "Invalid sha256 digest format '{}'.",
            sanitize_display_path(digest)
        ));
    }
    Ok(format!("blobs/sha256/{}", hex))
}

fn merge_stats(dst: &mut ArtifactScanStats, src: &ArtifactScanStats) {
    dst.entries_scanned = dst.entries_scanned.saturating_add(src.entries_scanned);
    dst.nested_archives_scanned = dst
        .nested_archives_scanned
        .saturating_add(src.nested_archives_scanned);
    dst.bytes_scanned = dst.bytes_scanned.saturating_add(src.bytes_scanned);
    dst.symlinks_skipped = dst.symlinks_skipped.saturating_add(src.symlinks_skipped);
    dst.unsafe_paths_skipped = dst
        .unsafe_paths_skipped
        .saturating_add(src.unsafe_paths_skipped);
    dst.binary_entries_skipped = dst
        .binary_entries_skipped
        .saturating_add(src.binary_entries_skipped);
    dst.large_entries_skipped = dst
        .large_entries_skipped
        .saturating_add(src.large_entries_skipped);
    dst.depth_limited_skipped = dst
        .depth_limited_skipped
        .saturating_add(src.depth_limited_skipped);
}

fn parse_whiteout_event(layer_index: usize, entry_path: &str) -> Option<WhiteoutEvent> {
    // Only inspect direct layer paths, not entries inside nested archives (which contain '!').
    if entry_path.contains('!') {
        return None;
    }
    let (dir, name) = match entry_path.rsplit_once('/') {
        Some((d, n)) => (d, n),
        None => ("", entry_path),
    };
    if name == ".wh..wh..opq" {
        return Some(WhiteoutEvent {
            layer_index,
            target_path: dir.to_string(),
            is_opaque_dir: true,
        });
    }
    if let Some(removed_name) = name.strip_prefix(".wh.") {
        if removed_name.is_empty() || removed_name == "." || removed_name == ".." {
            return None;
        }
        let target_path = if dir.is_empty() {
            removed_name.to_string()
        } else {
            format!("{}/{}", dir, removed_name)
        };
        return Some(WhiteoutEvent {
            layer_index,
            target_path,
            is_opaque_dir: false,
        });
    }
    None
}

fn path_covered_by_whiteout(entry_path: &str, event: &WhiteoutEvent) -> bool {
    let base_path = entry_path.split('!').next().unwrap_or(entry_path);
    if event.is_opaque_dir {
        if event.target_path.is_empty() {
            true
        } else {
            base_path
                .strip_prefix(&event.target_path)
                .map(|rest| rest.starts_with('/'))
                .unwrap_or(false)
        }
    } else if base_path == event.target_path {
        true
    } else {
        base_path
            .strip_prefix(&event.target_path)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
    }
}

struct MetadataTarget<'a> {
    source: &'a str,
    entry_path: String,
    layer_index: Option<usize>,
    layer_digest: Option<&'a str>,
    line: usize,
}

fn push_or_upgrade_metadata_finding(
    findings: &mut Vec<DockerImageFinding>,
    seen: &mut HashSet<(String, String, String, usize)>,
    budget: &SharedScanBudget,
    max_findings: usize,
    finding: DockerImageFinding,
) -> Result<(), String> {
    let key = (
        finding.source.clone(),
        finding.entry_path.clone(),
        finding.rule_id.clone(),
        finding.line,
    );
    if seen.insert(key) {
        let counter = budget.clone_findings();
        let next = counter.get().saturating_add(1);
        if next > max_findings {
            return Err(format!(
                "Docker image scan exceeded maximum findings limit ({}). Aborting to fail closed.",
                max_findings
            ));
        }
        counter.set(next);
        findings.push(finding);
    } else if let Some(existing) = findings.iter_mut().find(|f| {
        f.source == finding.source
            && f.entry_path == finding.entry_path
            && f.rule_id == finding.rule_id
            && f.line == finding.line
    }) {
        if finding.severity > existing.severity {
            existing.severity = finding.severity;
        }
        if finding.confidence > existing.confidence {
            existing.confidence = finding.confidence;
        }
    }
    Ok(())
}

fn scan_metadata_line(
    engine: &SecretGuardEngine,
    text: &str,
    target: MetadataTarget<'_>,
    findings: &mut Vec<DockerImageFinding>,
    seen: &mut HashSet<(String, String, String, usize)>,
    budget: &SharedScanBudget,
    max_findings: usize,
) -> Result<(), String> {
    let res = engine.scan_and_sanitize(text);
    if !res.has_secret {
        return Ok(());
    }
    let safe_path = sanitize_display_path(&target.entry_path);
    let redacted_snippet = sanitize_display_path(&res.sanitized_text);

    if !res.findings.is_empty() {
        for fm in &res.findings {
            let rule_id = sanitize_display_path(&fm.rule_id);
            let rule_name = sanitize_display_path(&fm.rule_name);
            push_or_upgrade_metadata_finding(
                findings,
                seen,
                budget,
                max_findings,
                DockerImageFinding {
                    source: target.source.to_string(),
                    layer_index: target.layer_index,
                    layer_digest: target.layer_digest.map(|s| s.to_string()),
                    entry_path: safe_path.clone(),
                    line: target.line,
                    rule_id,
                    rule_name,
                    severity: fm.severity,
                    confidence: fm.confidence,
                    redacted_snippet: redacted_snippet.clone(),
                    deleted_in_later_layer: false,
                    deleted_by_layer: None,
                },
            )?;
        }
    } else {
        let rule_name = sanitize_display_path(
            &res.matched_rules
                .first()
                .cloned()
                .unwrap_or_else(|| "Sensitive Credential".to_string()),
        );
        let rule_id = format!("SG_DOCKER_{}", target.source.to_ascii_uppercase());
        push_or_upgrade_metadata_finding(
            findings,
            seen,
            budget,
            max_findings,
            DockerImageFinding {
                source: target.source.to_string(),
                layer_index: target.layer_index,
                layer_digest: target.layer_digest.map(|s| s.to_string()),
                entry_path: safe_path,
                line: target.line,
                rule_id,
                rule_name,
                severity: Severity::Critical,
                confidence: Confidence::High,
                redacted_snippet,
                deleted_in_later_layer: false,
                deleted_by_layer: None,
            },
        )?;
    }
    Ok(())
}

pub struct DockerScanner;

impl DockerScanner {
    /// Scans a Dockerfile for baked-in environment variables, build arguments, or hardcoded secrets
    pub fn scan_dockerfile(
        path: &Path,
        engine: &SecretGuardEngine,
    ) -> Result<DockerScanReport, String> {
        if !path.exists() {
            return Err(format!("Dockerfile not found at: {}", path.display()));
        }

        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read Dockerfile: {}", e))?;

        let mut leaks = Vec::new();

        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let upper = trimmed.to_uppercase();
            let is_copy_dot = upper.starts_with("COPY . .") || upper.starts_with("ADD . .");

            // 1. Scan for actual secret patterns in the line
            let res = engine.scan_and_sanitize(trimmed);
            if res.has_secret {
                leaks.push(DockerLayerLeak {
                    line_number: idx + 1,
                    instruction: trimmed.split_whitespace().next().unwrap_or("").to_string(),
                    raw_line: res.sanitized_text,
                    detected_secrets: res.matched_rules,
                    recommendation: "Never bake secrets into ENV or ARG directives. Use Docker BuildKit secrets: `RUN --mount=type=secret...`".to_string(),
                });
            } else if is_copy_dot {
                // Warning on unrestricted COPY . . without verified .dockerignore
                leaks.push(DockerLayerLeak {
                    line_number: idx + 1,
                    instruction: "COPY".to_string(),
                    raw_line: trimmed.to_string(),
                    detected_secrets: vec!["Dangerous Unrestricted Directory Copy".to_string()],
                    recommendation: "Ensure .env and credentials are listed in .dockerignore so they are not baked into public image layers.".to_string(),
                });
            }
        }

        let clean = leaks.is_empty();
        Ok(DockerScanReport {
            dockerfile_path: path.display().to_string(),
            leaks,
            clean,
        })
    }

    /// Scans an offline Docker save (`docker save`) or OCI image tarball on disk.
    /// Reuses Stage E's `src/artifact.rs` exclusively for archive parsing and resource bounds.
    pub fn scan_image_path(
        path: &Path,
        limits: &ArtifactScanLimits,
        engine: &SecretGuardEngine,
    ) -> Result<DockerImageScanReport, String> {
        let (name, bytes, format) = read_regular_archive_file(path, limits)?;
        Self::scan_image_bytes(&name, &bytes, format, limits, engine)
    }

    /// Scans an in-memory Docker save or OCI image tarball.
    pub fn scan_image_bytes(
        name: &str,
        bytes: &[u8],
        format: ArtifactFormat,
        limits: &ArtifactScanLimits,
        engine: &SecretGuardEngine,
    ) -> Result<DockerImageScanReport, String> {
        let start = Instant::now();
        if !matches!(format, ArtifactFormat::Tar | ArtifactFormat::TarGz) {
            return Err(format!(
                "Unsupported Docker/OCI image archive format '{:?}' (expected TAR or TAR.GZ).",
                format
            ));
        }

        let budget = SharedScanBudget::new();
        // Outer container members (such as layer tarballs) may be up to max_archive_bytes,
        // while total uncompressed bytes remain strictly bounded by max_total_uncompressed_bytes.
        let outer_limits = ArtifactScanLimits {
            max_entry_bytes: limits.max_archive_bytes.max(limits.max_entry_bytes),
            ..*limits
        };
        let mut outer_entries: HashMap<String, Vec<u8>> = HashMap::new();
        let mut total_stats = ArtifactScanStats::default();
        let mut findings: Vec<DockerImageFinding> = Vec::new();
        let mut seen_meta: HashSet<(String, String, String, usize)> = HashSet::new();

        let outer_report = {
            let mut collector = |entry_path: &str, data: &[u8]| -> Result<(), String> {
                if outer_entries.contains_key(entry_path) {
                    return Err(format!(
                        "Duplicate entry '{}' in Docker/OCI archive (fail-closed).",
                        sanitize_display_path(entry_path)
                    ));
                }
                outer_entries.insert(entry_path.to_string(), data.to_vec());
                Ok(())
            };
            scan_artifact_bytes_with_budget(
                name,
                bytes,
                format,
                &outer_limits,
                engine,
                BudgetedScanOptions {
                    budget: &budget,
                    observer: Some(&mut collector),
                    scan_contents: false,
                },
            )?
        };
        merge_stats(&mut total_stats, &outer_report.stats);

        // Preserve any unsafe-path findings emitted while reading the outer container.
        for f in outer_report.findings {
            findings.push(DockerImageFinding {
                source: "artifact".to_string(),
                layer_index: None,
                layer_digest: None,
                entry_path: sanitize_display_path(&f.entry_path),
                line: f.line,
                rule_id: f.rule_id,
                rule_name: f.rule_name,
                severity: f.severity,
                confidence: f.confidence,
                redacted_snippet: sanitize_display_path(&f.redacted_snippet),
                deleted_in_later_layer: false,
                deleted_by_layer: None,
            });
        }

        let (image_format, repo_tags, config_path, layer_refs) = if let Some(manifest_bytes) =
            outer_entries.get("manifest.json")
        {
            let manifests: Vec<DockerSaveManifestEntry> = serde_json::from_slice(manifest_bytes)
                .map_err(|e| format!("Invalid Docker manifest.json: {}", e))?;
            let first = manifests
                .first()
                .ok_or_else(|| "Docker manifest.json contains no image entries.".to_string())?;
            let cfg_path = sanitize_entry_path(&first.config)
                .map_err(|r| format!("Unsafe Docker config path in manifest.json ({}).", r))?;
            let mut layers = Vec::with_capacity(first.layers.len());
            for raw_layer in &first.layers {
                let clean = sanitize_entry_path(raw_layer)
                    .map_err(|r| format!("Unsafe Docker layer path in manifest.json ({}).", r))?;
                layers.push((clean.clone(), clean));
            }
            (
                DockerImageFormat::DockerSave,
                first
                    .repo_tags
                    .clone()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| sanitize_display_path(&t))
                    .collect(),
                cfg_path,
                layers,
            )
        } else if let Some(index_bytes) = outer_entries.get("index.json") {
            let index: OciIndex = serde_json::from_slice(index_bytes)
                .map_err(|e| format!("Invalid OCI index.json: {}", e))?;
            let desc = index
                .manifests
                .first()
                .ok_or_else(|| "OCI index.json contains no manifest descriptors.".to_string())?;
            let manifest_blob_path = digest_to_blob_path(&desc.digest)?;
            let manifest_bytes = outer_entries.get(&manifest_blob_path).ok_or_else(|| {
                format!(
                    "OCI manifest blob '{}' missing from archive.",
                    sanitize_display_path(&manifest_blob_path)
                )
            })?;
            let manifest: OciManifest = serde_json::from_slice(manifest_bytes)
                .map_err(|e| format!("Invalid OCI manifest JSON: {}", e))?;
            let cfg_path = digest_to_blob_path(&manifest.config.digest)?;
            let mut layers = Vec::with_capacity(manifest.layers.len());
            for l in &manifest.layers {
                let blob_path = digest_to_blob_path(&l.digest)?;
                layers.push((l.digest.clone(), blob_path));
            }
            (DockerImageFormat::Oci, Vec::new(), cfg_path, layers)
        } else {
            return Err(
                    "Not a recognized Docker save or OCI image archive (missing manifest.json and index.json)."
                        .to_string(),
                );
        };

        // 1. Parse and scan image configuration (env, history, labels, cmd, entrypoint).
        let config_bytes = outer_entries.get(&config_path).ok_or_else(|| {
            format!(
                "Image config '{}' missing from archive.",
                sanitize_display_path(&config_path)
            )
        })?;
        let image_cfg: ImageConfigFile = serde_json::from_slice(config_bytes)
            .map_err(|e| format!("Invalid image config JSON: {}", e))?;

        let mut env_vars_scanned = 0usize;
        if let Some(ref runtime) = image_cfg.config {
            if let Some(ref envs) = runtime.env {
                for (i, env_entry) in envs.iter().enumerate() {
                    env_vars_scanned += 1;
                    scan_metadata_line(
                        engine,
                        env_entry,
                        MetadataTarget {
                            source: "env",
                            entry_path: format!("{}:config.Env[{}]", config_path, i),
                            layer_index: None,
                            layer_digest: None,
                            line: i + 1,
                        },
                        &mut findings,
                        &mut seen_meta,
                        &budget,
                        limits.max_findings,
                    )?;
                }
            }
            if let Some(ref labels) = runtime.labels {
                for (k, v) in labels {
                    let safe_key =
                        sanitize_display_path(&engine.scan_and_sanitize(k).sanitized_text);
                    let combined = format!("{}={}", k, v);
                    scan_metadata_line(
                        engine,
                        &combined,
                        MetadataTarget {
                            source: "config",
                            entry_path: format!("{}:config.Labels[{}]", config_path, safe_key),
                            layer_index: None,
                            layer_digest: None,
                            line: 0,
                        },
                        &mut findings,
                        &mut seen_meta,
                        &budget,
                        limits.max_findings,
                    )?;
                }
            }
            if let Some(ref cmd) = runtime.cmd {
                let joined = cmd.join(" ");
                scan_metadata_line(
                    engine,
                    &joined,
                    MetadataTarget {
                        source: "config",
                        entry_path: format!("{}:config.Cmd", config_path),
                        layer_index: None,
                        layer_digest: None,
                        line: 0,
                    },
                    &mut findings,
                    &mut seen_meta,
                    &budget,
                    limits.max_findings,
                )?;
            }
            if let Some(ref ep) = runtime.entrypoint {
                let joined = ep.join(" ");
                scan_metadata_line(
                    engine,
                    &joined,
                    MetadataTarget {
                        source: "config",
                        entry_path: format!("{}:config.Entrypoint", config_path),
                        layer_index: None,
                        layer_digest: None,
                        line: 0,
                    },
                    &mut findings,
                    &mut seen_meta,
                    &budget,
                    limits.max_findings,
                )?;
            }
        }

        let mut history_entries_scanned = 0usize;
        let mut non_empty_layer_cursor = 0usize;
        for (idx, hist) in image_cfg.history.iter().enumerate() {
            let is_empty = hist.empty_layer.unwrap_or(false);
            let mapped_layer = if !is_empty && non_empty_layer_cursor < layer_refs.len() {
                let cur = non_empty_layer_cursor;
                non_empty_layer_cursor += 1;
                Some(cur)
            } else {
                None
            };
            if let Some(ref created_by) = hist.created_by {
                history_entries_scanned += 1;
                let digest =
                    mapped_layer.and_then(|li| layer_refs.get(li).map(|(d, _)| d.as_str()));
                scan_metadata_line(
                    engine,
                    created_by,
                    MetadataTarget {
                        source: "history",
                        entry_path: format!("{}:history[{}]", config_path, idx),
                        layer_index: mapped_layer,
                        layer_digest: digest,
                        line: idx + 1,
                    },
                    &mut findings,
                    &mut seen_meta,
                    &budget,
                    limits.max_findings,
                )?;
            }
        }

        // 2. Scan ordered filesystem layers via Stage E's artifact scanner & collect whiteouts.
        if layer_refs.len() > limits.max_entries {
            return Err(format!(
                "Image manifest references {} layers, exceeding maximum entry limit ({}).",
                layer_refs.len(),
                limits.max_entries
            ));
        }
        let mut whiteouts: Vec<WhiteoutEvent> = Vec::new();
        let mut scanned_layer_blobs: HashSet<String> = HashSet::new();
        let mut layers_scanned = 0usize;
        for (layer_idx, (layer_digest, layer_path)) in layer_refs.iter().enumerate() {
            if !scanned_layer_blobs.insert(layer_path.clone()) {
                // Skip re-scanning duplicate layer blob references to prevent CPU amplification.
                continue;
            }
            let layer_bytes = outer_entries.get(layer_path).ok_or_else(|| {
                format!(
                    "Image layer '{}' missing from archive.",
                    sanitize_display_path(layer_path)
                )
            })?;
            let layer_fmt = detect_format_from_name(layer_path)
                .or_else(|| sniff_tar_format(layer_bytes))
                .ok_or_else(|| {
                    format!(
                        "Unsupported or malformed layer format for '{}' (expected TAR or TAR.GZ).",
                        sanitize_display_path(layer_path)
                    )
                })?;

            let mut layer_whiteouts = Vec::new();
            let layer_report = {
                let mut obs = |entry_path: &str, _data: &[u8]| -> Result<(), String> {
                    if let Some(ev) = parse_whiteout_event(layer_idx, entry_path) {
                        layer_whiteouts.push(ev);
                    }
                    Ok(())
                };
                scan_artifact_bytes_with_budget(
                    layer_path,
                    layer_bytes,
                    layer_fmt,
                    limits,
                    engine,
                    BudgetedScanOptions {
                        budget: &budget,
                        observer: Some(&mut obs),
                        scan_contents: true,
                    },
                )?
            };
            layers_scanned += 1;
            merge_stats(&mut total_stats, &layer_report.stats);
            whiteouts.extend(layer_whiteouts);

            for f in layer_report.findings {
                findings.push(DockerImageFinding {
                    source: "layer".to_string(),
                    layer_index: Some(layer_idx),
                    layer_digest: Some(sanitize_display_path(layer_digest)),
                    entry_path: sanitize_display_path(&f.entry_path),
                    line: f.line,
                    rule_id: f.rule_id,
                    rule_name: f.rule_name,
                    severity: f.severity,
                    confidence: f.confidence,
                    redacted_snippet: sanitize_display_path(&f.redacted_snippet),
                    deleted_in_later_layer: false,
                    deleted_by_layer: None,
                });
            }
        }

        // 3. Annotate historical findings whose files were deleted/whiteout'd in later layers.
        let mut deleted_layer_findings = 0usize;
        for f in &mut findings {
            if f.source != "layer" {
                continue;
            }
            let Some(orig_layer) = f.layer_index else {
                continue;
            };
            if let Some(ev) = whiteouts
                .iter()
                .find(|w| w.layer_index > orig_layer && path_covered_by_whiteout(&f.entry_path, w))
            {
                f.deleted_in_later_layer = true;
                f.deleted_by_layer = Some(ev.layer_index);
                deleted_layer_findings += 1;
            }
        }

        total_stats.findings_count = findings.len();
        let clean = findings.is_empty();
        Ok(DockerImageScanReport {
            target: sanitize_display_path(name),
            format: image_format,
            repo_tags,
            layers_total: layer_refs.len(),
            layers_scanned,
            env_vars_scanned,
            history_entries_scanned,
            whiteouts_detected: whiteouts.len(),
            deleted_layer_findings,
            status: if clean {
                "clean".to_string()
            } else {
                "findings".to_string()
            },
            clean,
            stats: total_stats,
            findings,
            scan_duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn run_image_cli(args: &[String], engine: &SecretGuardEngine) {
        const USAGE: &str = "Usage: secretguard docker image <IMAGE_TAR> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]";
        if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
            eprintln!("SecretGuard Offline Docker/OCI Image Layer Scanner");
            eprintln!("USAGE:\n    {}", USAGE);
            std::process::exit(0);
        }
        let opts = match crate::sarif::parse_scan_cli_options(args, USAGE) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(2);
            }
        };
        let limits = ArtifactScanLimits::default();
        match Self::scan_image_path(Path::new(&opts.target), &limits, engine) {
            Ok(report) => {
                let rendered = match opts.format {
                    crate::sarif::OutputFormat::Json => serde_json::to_string_pretty(&report),
                    crate::sarif::OutputFormat::Sarif => {
                        let log =
                            crate::sarif::sarif_from_docker_image(&report, opts.include_snippet);
                        serde_json::to_string_pretty(&log)
                    }
                    crate::sarif::OutputFormat::Text => {
                        let mut out = format!(
                            "🐳 SecretGuard Docker/OCI Image Scan: {} ({:?})\n   Layers: {}/{} | Env vars: {} | History entries: {} | Whiteouts: {} | Deleted-layer findings: {}",
                            sanitize_display_path(&report.target),
                            report.format,
                            report.layers_scanned,
                            report.layers_total,
                            report.env_vars_scanned,
                            report.history_entries_scanned,
                            report.whiteouts_detected,
                            report.deleted_layer_findings
                        );
                        for f in &report.findings {
                            let layer_tag = f
                                .layer_index
                                .map(|i| format!("layer {}", i))
                                .unwrap_or_else(|| f.source.clone());
                            let deleted_note = f
                                .deleted_by_layer
                                .map(|dl| format!(" [DELETED IN LAYER {} — STILL EXPOSED]", dl))
                                .unwrap_or_default();
                            out.push_str(&format!(
                                "\n   ⚠️  [{:?}] {} ({} | {}:{}) — {}{}",
                                f.severity,
                                sanitize_display_path(&f.rule_name),
                                layer_tag,
                                sanitize_display_path(&f.entry_path),
                                f.line,
                                sanitize_display_path(&f.redacted_snippet),
                                deleted_note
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
                        eprintln!("❌ Failed to serialize image report: {}", e);
                        std::process::exit(2);
                    }
                };
                if let Err(e) =
                    crate::sarif::emit_report_output(opts.output_path.as_deref(), &content)
                {
                    eprintln!(
                        "❌ Failed to write image report: {}",
                        sanitize_display_path(&e)
                    );
                    std::process::exit(2);
                }
                let code = opts
                    .fail_on
                    .exit_code(report.findings.iter().map(|f| f.severity));
                std::process::exit(code);
            }
            Err(e) => {
                eprintln!("❌ Docker image scan failed: {}", sanitize_display_path(&e));
                std::process::exit(2);
            }
        }
    }

    /// CLI Handler for `secretguard docker [Dockerfile]` and `secretguard docker image <TAR> [--json]`
    pub fn run_cli(args: &[String], engine: &SecretGuardEngine) {
        if !args.is_empty() && args[0] == "image" {
            Self::run_image_cli(&args[1..], engine);
            return;
        }

        let dockerfile_path = if !args.is_empty() && !args[0].starts_with('-') {
            Path::new(&args[0])
        } else {
            Path::new("Dockerfile")
        };

        println!(
            "🐳 Running Docker Layer & Build Argument X-Ray on \x1b[36m{}\x1b[0m...\n",
            dockerfile_path.display()
        );

        match Self::scan_dockerfile(dockerfile_path, engine) {
            Ok(report) => {
                if report.clean {
                    println!("✅ 100% Clean! Zero hardcoded credentials or risky build layer copies found in Dockerfile.");
                } else {
                    println!(
                        "🚨 Detected {} Docker image security vulnerabilities:\n",
                        report.leaks.len()
                    );
                    for leak in &report.leaks {
                        println!(
                            "  • \x1b[31mLine {}\x1b[0m [{}]: \x1b[33m{}\x1b[0m",
                            leak.line_number, leak.instruction, leak.raw_line
                        );
                        println!(
                            "    ├── Detected: \x1b[36m{}\x1b[0m",
                            leak.detected_secrets.join(", ")
                        );
                        println!("    └── Fix:      {}", leak.recommendation);
                        println!();
                    }
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("❌ Docker scan error: {}", e);
                std::process::exit(1);
            }
        }
    }
}
