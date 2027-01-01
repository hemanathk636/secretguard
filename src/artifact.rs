//! Universal in-memory artifact scanner (Stage E).
//!
//! Safely inspects ZIP, TAR, TAR.GZ (and derived formats such as `.whl`, `.jar`, `.tgz`)
//! plus build directories without ever extracting files to disk or executing archive contents.
//! Reuses `SecretGuardEngine` and `scanner::find_multiline_pem_blocks`.

use crate::patterns::{Confidence, Severity};
use crate::scanner::find_multiline_pem_blocks;
use crate::SecretGuardEngine;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::process;
use std::rc::Rc;
use std::time::Instant;
use tar::{Archive as TarArchive, EntryType};
use zip::ZipArchive;

/// Supported archive and container formats for universal artifact scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    Zip,
    Tar,
    TarGz,
    Directory,
}

/// Strict resource limits enforced fail-closed to prevent archive/decompression bombs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ArtifactScanLimits {
    pub max_archive_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_entry_bytes: u64,
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_compression_ratio: u64,
    pub max_findings: usize,
}

impl Default for ArtifactScanLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 64 * 1024 * 1024,             // 64 MiB
            max_total_uncompressed_bytes: 256 * 1024 * 1024, // 256 MiB
            max_entry_bytes: 8 * 1024 * 1024,                // 8 MiB
            max_entries: 10_000,
            max_depth: 3,
            max_compression_ratio: 100,
            max_findings: 10_000,
        }
    }
}

/// A sanitized finding inside an artifact. Raw secret values are never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactFinding {
    pub entry_path: String,
    pub line: usize,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub redacted_snippet: String,
}

/// Scan statistics returned with every artifact report.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactScanStats {
    pub entries_scanned: usize,
    pub nested_archives_scanned: usize,
    pub bytes_scanned: u64,
    pub symlinks_skipped: usize,
    pub unsafe_paths_skipped: usize,
    pub binary_entries_skipped: usize,
    pub large_entries_skipped: usize,
    pub depth_limited_skipped: usize,
    pub findings_count: usize,
}

/// Complete JSON-serializable report produced by the universal artifact scanner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactScanReport {
    pub target: String,
    pub format: ArtifactFormat,
    pub status: String,
    pub clean: bool,
    pub stats: ArtifactScanStats,
    pub findings: Vec<ArtifactFinding>,
    pub scan_duration_ms: u64,
}

/// A `Read` wrapper that enforces a hard upper bound on bytes read (for `GzDecoder`
/// and TAR streams so `tar`'s entry iterator cannot silently drain unbounded data).
/// Shares `shared_total_bytes` with `ScanState` so bytes drained from skipped entries
/// inside nested TAR/TAR.GZ archives count against the global scan budget.
struct BoundedReader<R: Read> {
    inner: R,
    stream_bytes_read: u64,
    shared_total_bytes: Rc<Cell<u64>>,
    max_total_bytes: u64,
    compressed_bytes: Option<u64>,
    max_ratio: u64,
    label: String,
}

impl<R: Read> BoundedReader<R> {
    fn new(
        inner: R,
        shared_total_bytes: Rc<Cell<u64>>,
        max_total_bytes: u64,
        compressed_bytes: Option<u64>,
        max_ratio: u64,
        label: String,
    ) -> Self {
        Self {
            inner,
            stream_bytes_read: 0,
            shared_total_bytes,
            max_total_bytes,
            compressed_bytes,
            max_ratio,
            label,
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let delta = n as u64;
            self.stream_bytes_read = self.stream_bytes_read.saturating_add(delta);
            let new_total = self.shared_total_bytes.get().saturating_add(delta);
            self.shared_total_bytes.set(new_total);
            if new_total > self.max_total_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Artifact '{}' exceeded total uncompressed size limit ({} bytes).",
                        self.label, self.max_total_bytes
                    ),
                ));
            }
            if let Some(comp) = self.compressed_bytes {
                if comp > 0 && self.stream_bytes_read > comp.saturating_mul(self.max_ratio) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Decompression-bomb protection triggered on '{}' (ratio {}x exceeds limit {}x).",
                            self.label,
                            self.stream_bytes_read / comp,
                            self.max_ratio
                        ),
                    ));
                } else if comp == 0 && self.stream_bytes_read > 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Inconsistent compressed size (0) for non-empty archive '{}'.",
                            self.label
                        ),
                    ));
                }
            }
        }
        Ok(n)
    }
}

/// Shared uncompressed-byte, entry-count, and findings budget across multi-stage scans (e.g., Docker/OCI layers).
#[derive(Clone)]
pub(crate) struct SharedScanBudget {
    bytes_read: Rc<Cell<u64>>,
    entries_seen: Rc<Cell<usize>>,
    findings_recorded: Rc<Cell<usize>>,
}

impl SharedScanBudget {
    pub(crate) fn new() -> Self {
        Self {
            bytes_read: Rc::new(Cell::new(0)),
            entries_seen: Rc::new(Cell::new(0)),
            findings_recorded: Rc::new(Cell::new(0)),
        }
    }

    pub(crate) fn clone_bytes(&self) -> Rc<Cell<u64>> {
        Rc::clone(&self.bytes_read)
    }

    pub(crate) fn clone_entries(&self) -> Rc<Cell<usize>> {
        Rc::clone(&self.entries_seen)
    }

    pub(crate) fn clone_findings(&self) -> Rc<Cell<usize>> {
        Rc::clone(&self.findings_recorded)
    }
}

/// Callback invoked for each validated, bounded regular file entry during archive scanning.
pub(crate) type EntryObserver<'b> = dyn FnMut(&str, &[u8]) -> Result<(), String> + 'b;

struct ScanState<'a, 'b> {
    limits: &'a ArtifactScanLimits,
    engine: &'a SecretGuardEngine,
    stats: ArtifactScanStats,
    findings: Vec<ArtifactFinding>,
    seen: HashSet<(String, String, usize)>,
    total_bytes_read: Rc<Cell<u64>>,
    total_entries_seen: Rc<Cell<usize>>,
    total_findings_recorded: Rc<Cell<usize>>,
    observer: Option<&'b mut EntryObserver<'b>>,
    scan_contents: bool,
}

impl<'a, 'b> ScanState<'a, 'b> {
    fn new(limits: &'a ArtifactScanLimits, engine: &'a SecretGuardEngine) -> Self {
        Self {
            limits,
            engine,
            stats: ArtifactScanStats::default(),
            findings: Vec::new(),
            seen: HashSet::new(),
            total_bytes_read: Rc::new(Cell::new(0)),
            total_entries_seen: Rc::new(Cell::new(0)),
            total_findings_recorded: Rc::new(Cell::new(0)),
            observer: None,
            scan_contents: true,
        }
    }

    fn with_budget(
        limits: &'a ArtifactScanLimits,
        engine: &'a SecretGuardEngine,
        budget: &SharedScanBudget,
        observer: Option<&'b mut EntryObserver<'b>>,
        scan_contents: bool,
    ) -> Self {
        Self {
            limits,
            engine,
            stats: ArtifactScanStats::default(),
            findings: Vec::new(),
            seen: HashSet::new(),
            total_bytes_read: budget.clone_bytes(),
            total_entries_seen: budget.clone_entries(),
            total_findings_recorded: budget.clone_findings(),
            observer,
            scan_contents,
        }
    }

    fn record_finding(&mut self, mut finding: ArtifactFinding) -> Result<(), String> {
        finding.entry_path = sanitize_display_path(&finding.entry_path);
        finding.rule_name = sanitize_display_path(&finding.rule_name);
        finding.redacted_snippet = sanitize_display_path(&finding.redacted_snippet);
        let key = (
            finding.entry_path.clone(),
            finding.rule_id.clone(),
            finding.line,
        );
        if self.seen.insert(key) {
            let next = self.total_findings_recorded.get().saturating_add(1);
            if next > self.limits.max_findings {
                return Err(format!(
                    "Artifact scan exceeded maximum findings limit ({}). Aborting to fail closed.",
                    self.limits.max_findings
                ));
            }
            self.total_findings_recorded.set(next);
            self.findings.push(finding);
        } else if let Some(existing) = self.findings.iter_mut().find(|f| {
            f.entry_path == finding.entry_path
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

    fn check_entry_budget(&mut self) -> Result<(), String> {
        let next = self.total_entries_seen.get().saturating_add(1);
        self.total_entries_seen.set(next);
        if next > self.limits.max_entries {
            return Err(format!(
                "Artifact exceeded maximum entry count limit ({}). Aborting to fail closed.",
                self.limits.max_entries
            ));
        }
        Ok(())
    }

    fn remaining_bytes(&self) -> u64 {
        self.limits
            .max_total_uncompressed_bytes
            .saturating_sub(self.total_bytes_read.get())
    }

    fn read_bounded<R: Read>(
        &mut self,
        reader: R,
        entry_path: &str,
        compressed_size: Option<u64>,
        already_tracked: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let remaining = self.remaining_bytes();
        if remaining == 0 {
            return Err(format!(
                "Artifact exceeded total uncompressed size limit ({} bytes). Aborting to fail closed.",
                self.limits.max_total_uncompressed_bytes
            ));
        }

        let per_entry_cap = self.limits.max_entry_bytes.min(remaining);
        let read_limit = per_entry_cap.saturating_add(1);
        let mut buf = Vec::new();
        let mut limited = reader.take(read_limit);
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading archive entry '{}': {}", entry_path, e))?;

        let read_len = buf.len() as u64;
        if let Some(comp) = compressed_size {
            if comp == 0 && read_len > 0 {
                return Err(format!(
                    "Inconsistent ZIP metadata on '{}': compressed_size is 0 for non-empty entry.",
                    entry_path
                ));
            }
            if comp > 0 && read_len > comp.saturating_mul(self.limits.max_compression_ratio) {
                return Err(format!(
                    "Decompression-bomb protection triggered on '{}' (ratio {}x exceeds limit {}x).",
                    entry_path,
                    read_len / comp,
                    self.limits.max_compression_ratio
                ));
            }
        }

        if !already_tracked {
            if read_len > remaining {
                return Err(format!(
                    "Artifact exceeded total uncompressed size limit ({} bytes). Aborting to fail closed.",
                    self.limits.max_total_uncompressed_bytes
                ));
            }

            // Account for bytes read BEFORE checking per-entry skip so many oversized
            // entries cannot bypass max_total_uncompressed_bytes.
            self.total_bytes_read
                .set(self.total_bytes_read.get().saturating_add(read_len));
        }

        if read_len > self.limits.max_entry_bytes {
            self.stats.large_entries_skipped += 1;
            return Ok(None);
        }

        Ok(Some(buf))
    }

    fn scan_entry_content(
        &mut self,
        display_path: &str,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        if let Some(obs) = self.observer.as_deref_mut() {
            obs(display_path, bytes)?;
        }
        if !self.scan_contents {
            return Ok(());
        }
        self.stats.bytes_scanned = self.stats.bytes_scanned.saturating_add(bytes.len() as u64);

        // 1. Sensitive filename check (even if file is empty or binary).
        if let Some((rule_id, rule_name, severity)) = classify_sensitive_filename(display_path) {
            self.record_finding(ArtifactFinding {
                entry_path: display_path.to_string(),
                line: 0,
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
                severity,
                confidence: Confidence::High,
                redacted_snippet: "[SENSITIVE_FILE_INCLUDED]".to_string(),
            })?;
        }

        // 2. Recursive nested archive inspection.
        if let Some(nested_fmt) = detect_format_from_name(display_path) {
            if depth >= self.limits.max_depth {
                self.stats.depth_limited_skipped += 1;
                return Err(format!(
                    "Nested archive '{}' exceeds maximum nesting depth ({}). Aborting to fail closed.",
                    display_path, self.limits.max_depth
                ));
            }
            self.stats.nested_archives_scanned += 1;
            return match nested_fmt {
                ArtifactFormat::Zip => scan_zip_reader(
                    self,
                    Cursor::new(bytes),
                    display_path,
                    display_path,
                    depth + 1,
                ),
                ArtifactFormat::Tar => {
                    let bounded = BoundedReader::new(
                        Cursor::new(bytes),
                        Rc::clone(&self.total_bytes_read),
                        self.limits.max_total_uncompressed_bytes,
                        None,
                        self.limits.max_compression_ratio,
                        display_path.to_string(),
                    );
                    scan_tar_reader(self, bounded, display_path, display_path, depth + 1)
                }
                ArtifactFormat::TarGz => {
                    let gz = GzDecoder::new(Cursor::new(bytes));
                    let bounded = BoundedReader::new(
                        gz,
                        Rc::clone(&self.total_bytes_read),
                        self.limits.max_total_uncompressed_bytes,
                        Some(bytes.len() as u64),
                        self.limits.max_compression_ratio,
                        display_path.to_string(),
                    );
                    scan_tar_reader(self, bounded, display_path, display_path, depth + 1)
                }
                ArtifactFormat::Directory => Ok(()),
            };
        }

        // 3. Decode UTF-8 / UTF-16 LE/BE (BOM or BOM-less) using the shared scanner decoder,
        // skipping only genuinely binary payloads (not UTF-16 or NUL-padded text).
        let (is_binary, text) = crate::scanner::decode_buffer_text(bytes);
        if is_binary {
            self.stats.binary_entries_skipped += 1;
            return Ok(());
        }
        self.stats.entries_scanned += 1;

        // 4. Multiline PEM private key block detection (reusing crate::scanner).
        let pem_blocks = find_multiline_pem_blocks(&text);
        let mut pem_lines = HashSet::new();
        for (start_off, end_off) in pem_blocks {
            let start_line = text[..start_off].bytes().filter(|&b| b == b'\n').count() + 1;
            let end_line = text[..end_off].bytes().filter(|&b| b == b'\n').count() + 1;
            for l in start_line..=end_line {
                pem_lines.insert(l);
            }
            self.record_finding(ArtifactFinding {
                entry_path: display_path.to_string(),
                line: start_line,
                rule_id: "SG010".to_string(),
                rule_name: "Private Key Block".to_string(),
                severity: Severity::Critical,
                confidence: Confidence::High,
                redacted_snippet: "[REDACTED_PRIVATE_KEY_BLOCK]".to_string(),
            })?;
        }

        // 5. Line-by-line detection reusing SecretGuardEngine, preserving exact rule metadata & severity.
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if pem_lines.contains(&line_no) {
                continue;
            }
            let res = self.engine.scan_and_sanitize(line);
            if res.has_secret {
                if !res.findings.is_empty() {
                    for fm in &res.findings {
                        self.record_finding(ArtifactFinding {
                            entry_path: display_path.to_string(),
                            line: line_no,
                            rule_id: fm.rule_id.clone(),
                            rule_name: fm.rule_name.clone(),
                            severity: fm.severity,
                            confidence: fm.confidence,
                            redacted_snippet: res.sanitized_text.clone(),
                        })?;
                    }
                } else {
                    let rule_name = res
                        .matched_rules
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "Detected Secret".to_string());
                    self.record_finding(ArtifactFinding {
                        entry_path: display_path.to_string(),
                        line: line_no,
                        rule_id: "SG_ART".to_string(),
                        rule_name,
                        severity: Severity::High,
                        confidence: Confidence::High,
                        redacted_snippet: res.sanitized_text,
                    })?;
                }
            }
        }

        Ok(())
    }
}

/// Detects archive format from filename extension (case-insensitive).
pub fn detect_format_from_name(name: &str) -> Option<ArtifactFormat> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(ArtifactFormat::TarGz)
    } else if lower.ends_with(".tar") {
        Some(ArtifactFormat::Tar)
    } else if lower.ends_with(".zip") || lower.ends_with(".whl") || lower.ends_with(".jar") {
        Some(ArtifactFormat::Zip)
    } else {
        None
    }
}

/// Escapes ASCII/Unicode control, BiDi override/isolate, and zero-width characters
/// so paths and snippets are safe for terminal and JSON output.
pub fn sanitize_display_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let is_bidi_or_zw = matches!(
            c,
            '\u{200B}'..='\u{200D}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        );
        if c.is_control() || is_bidi_or_zw {
            out.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Normalizes and validates an archive entry path. Returns `Err` for traversal, absolute paths, or control characters.
pub fn sanitize_entry_path(raw: &str) -> Result<String, &'static str> {
    if raw.chars().any(char::is_control) {
        return Err("entry path contains control character");
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err("entry path is absolute");
    }
    // Reject Windows drive prefixes such as "C:/..."
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("entry path contains drive prefix");
    }
    for part in normalized.split('/') {
        if part == ".." {
            return Err("entry path contains parent traversal");
        }
    }
    let cleaned = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/");
    if cleaned.is_empty() {
        return Err("entry path is empty");
    }
    Ok(cleaned)
}

/// Flags high-risk credential filenames embedded inside artifacts/packages.
pub fn classify_sensitive_filename(path: &str) -> Option<(&'static str, &'static str, Severity)> {
    let file_name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if matches!(
        file_name.as_str(),
        ".env.example" | ".env.sample" | ".env.template"
    ) {
        return None;
    }
    if file_name == ".env" || file_name.starts_with(".env.") {
        return Some(("SG_FILE_ENV", "Embedded Environment File", Severity::High));
    }
    if matches!(
        file_name.as_str(),
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
    ) {
        return Some((
            "SG_FILE_SSHKEY",
            "Embedded SSH Private Key",
            Severity::Critical,
        ));
    }
    if matches!(
        file_name.as_str(),
        ".npmrc" | ".pypirc" | "credentials.json" | "kubeconfig"
    ) {
        return Some((
            "SG_FILE_CREDS",
            "Embedded Registry/Cloud Credentials File",
            Severity::High,
        ));
    }
    if file_name.ends_with(".pem") || file_name.ends_with(".key") || file_name.ends_with(".p12") {
        return Some((
            "SG_FILE_KEY",
            "Embedded Key/Certificate File",
            Severity::High,
        ));
    }
    None
}

fn scan_zip_reader<R: Read + io::Seek>(
    state: &mut ScanState<'_, '_>,
    reader: R,
    prefix: &str,
    archive_label: &str,
    depth: usize,
) -> Result<(), String> {
    let raw_label = if prefix.is_empty() {
        archive_label
    } else {
        prefix
    };
    let err_label = sanitize_display_path(raw_label);
    let mut archive = ZipArchive::new(reader).map_err(|e| {
        if err_label.is_empty() {
            format!("Invalid or corrupted ZIP archive: {}", e)
        } else {
            format!("Invalid or corrupted ZIP archive '{}': {}", err_label, e)
        }
    })?;

    for i in 0..archive.len() {
        state.check_entry_budget()?;
        let mut entry = archive.by_index(i).map_err(|e| {
            if err_label.is_empty() {
                format!("Failed reading ZIP entry #{}: {}", i, e)
            } else {
                format!("Failed reading ZIP entry #{} in '{}': {}", i, err_label, e)
            }
        })?;
        if entry.is_dir() {
            continue;
        }
        // Skip symlinks and any special Unix file type inside ZIP archives.
        if let Some(mode) = entry.unix_mode() {
            let ftype = mode & 0o170000;
            if ftype != 0 && ftype != 0o100000 && ftype != 0o040000 {
                state.stats.symlinks_skipped += 1;
                continue;
            }
        }
        let raw_name = entry
            .name()
            .map_err(|e| {
                if err_label.is_empty() {
                    format!("Invalid ZIP entry name at #{}: {}", i, e)
                } else {
                    format!("Invalid ZIP entry name at #{} in '{}': {}", i, err_label, e)
                }
            })?
            .into_owned();
        let clean_name = match sanitize_entry_path(&raw_name) {
            Ok(n) => n,
            Err(reason) => {
                state.stats.unsafe_paths_skipped += 1;
                state.record_finding(ArtifactFinding {
                    entry_path: format!("{}:{}", prefix, "[UNSAFE_PATH]"),
                    line: 0,
                    rule_id: "SG_ART_PATH".to_string(),
                    rule_name: format!("Unsafe archive path skipped ({})", reason),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    redacted_snippet: "[PATH_REJECTED]".to_string(),
                })?;
                continue;
            }
        };
        let display_path = if prefix.is_empty() {
            clean_name
        } else {
            format!("{}!{}", prefix, clean_name)
        };
        let comp_size = entry.compressed_size();
        if let Some(buf) = state.read_bounded(&mut entry, &display_path, Some(comp_size), false)? {
            state.scan_entry_content(&display_path, &buf, depth)?;
        }
    }
    Ok(())
}

fn scan_tar_reader<R: Read>(
    state: &mut ScanState<'_, '_>,
    reader: R,
    prefix: &str,
    archive_label: &str,
    depth: usize,
) -> Result<(), String> {
    let raw_label = if prefix.is_empty() {
        archive_label
    } else {
        prefix
    };
    let err_label = sanitize_display_path(raw_label);
    let mut archive = TarArchive::new(reader);
    let entries = archive.entries().map_err(|e| {
        if err_label.is_empty() {
            format!("Invalid or corrupted TAR archive: {}", e)
        } else {
            format!("Invalid or corrupted TAR archive '{}': {}", err_label, e)
        }
    })?;

    for item in entries {
        state.check_entry_budget()?;
        let mut entry = item.map_err(|e| {
            if err_label.is_empty() {
                format!("Failed reading TAR entry: {}", e)
            } else {
                format!("Failed reading TAR entry in '{}': {}", err_label, e)
            }
        })?;
        let etype = entry.header().entry_type();
        if etype.is_dir() {
            continue;
        }
        if matches!(
            etype,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Char
                | EntryType::Block
                | EntryType::Fifo
        ) {
            state.stats.symlinks_skipped += 1;
            continue;
        }
        if !etype.is_file() {
            continue;
        }
        let raw_name = entry
            .path()
            .map_err(|e| {
                if err_label.is_empty() {
                    format!("Invalid TAR entry path: {}", e)
                } else {
                    format!("Invalid TAR entry path in '{}': {}", err_label, e)
                }
            })?
            .to_string_lossy()
            .to_string();
        let clean_name = match sanitize_entry_path(&raw_name) {
            Ok(n) => n,
            Err(reason) => {
                state.stats.unsafe_paths_skipped += 1;
                state.record_finding(ArtifactFinding {
                    entry_path: format!("{}:{}", prefix, "[UNSAFE_PATH]"),
                    line: 0,
                    rule_id: "SG_ART_PATH".to_string(),
                    rule_name: format!("Unsafe archive path skipped ({})", reason),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    redacted_snippet: "[PATH_REJECTED]".to_string(),
                })?;
                continue;
            }
        };
        let display_path = if prefix.is_empty() {
            clean_name
        } else {
            format!("{}!{}", prefix, clean_name)
        };
        if let Some(buf) = state.read_bounded(&mut entry, &display_path, None, true)? {
            state.scan_entry_content(&display_path, &buf, depth)?;
        } else {
            // Fail closed on oversized TAR entries instead of letting tar's iterator
            // silently drain unbounded bytes from the underlying stream.
            return Err(format!(
                "TAR entry '{}' exceeded maximum entry size limit ({} bytes). Aborting to fail closed.",
                display_path, state.limits.max_entry_bytes
            ));
        }
    }
    Ok(())
}

fn scan_directory_recursive(
    state: &mut ScanState<'_, '_>,
    root: &Path,
    dir: &Path,
    depth: usize,
) -> Result<(), String> {
    if depth > state.limits.max_depth {
        state.stats.depth_limited_skipped += 1;
        return Err(format!(
            "Directory nesting exceeded maximum depth ({}). Aborting to fail closed.",
            state.limits.max_depth
        ));
    }
    let read_dir = fs::read_dir(dir)
        .map_err(|e| format!("Failed reading directory '{}': {}", dir.display(), e))?;
    for entry in read_dir {
        state.check_entry_budget()?;
        let entry = entry.map_err(|e| format!("Failed iterating directory: {}", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed inspecting '{}': {}", path.display(), e))?;
        if meta.file_type().is_symlink() {
            state.stats.symlinks_skipped += 1;
            continue;
        }
        if meta.is_dir() {
            scan_directory_recursive(state, root, &path, depth + 1)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let raw_rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = if raw_rel.chars().any(char::is_control) {
            let safe = sanitize_display_path(&raw_rel);
            state.stats.unsafe_paths_skipped += 1;
            state.record_finding(ArtifactFinding {
                entry_path: safe.clone(),
                line: 0,
                rule_id: "SG_ART_PATH".to_string(),
                rule_name: "Unsafe directory path contains control character".to_string(),
                severity: Severity::Medium,
                confidence: Confidence::High,
                redacted_snippet: "[CONTROL_CHAR_PATH]".to_string(),
            })?;
            safe
        } else {
            raw_rel
        };
        let file = open_regular_nofollow(&path)?;
        if let Some(buf) = state.read_bounded(file, &rel, None, false)? {
            state.scan_entry_content(&rel, &buf, depth)?;
        }
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<File, String> {
    #[cfg(any(unix, windows))]
    {
        crate::scanner::open_regular_file_no_follow(path)
            .map_err(|e| format!("Failed opening '{}' safely: {}", path.display(), e))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let file =
            File::open(path).map_err(|e| format!("Failed opening '{}': {}", path.display(), e))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed reading metadata for '{}': {}", path.display(), e))?;
        if !meta.is_file() {
            return Err(format!(
                "Refusing to scan non-regular file '{}' (fail-closed).",
                path.display()
            ));
        }
        Ok(file)
    }
}

/// Detects TAR or TAR.GZ format from magic bytes (for extensionless OCI layer blobs).
pub(crate) fn sniff_tar_format(bytes: &[u8]) -> Option<ArtifactFormat> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        Some(ArtifactFormat::TarGz)
    } else if bytes.len() >= 262 && &bytes[257..262] == b"ustar" {
        Some(ArtifactFormat::Tar)
    } else {
        None
    }
}

/// Validates and reads a regular archive file without following symlinks (fail-closed).
pub(crate) fn read_regular_archive_file(
    path: &Path,
    limits: &ArtifactScanLimits,
) -> Result<(String, Vec<u8>, ArtifactFormat), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect '{}': {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to scan symlink target '{}' directly (fail-closed).",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "Unsupported target type for '{}' (expected regular file).",
            path.display()
        ));
    }
    if meta.len() > limits.max_archive_bytes {
        return Err(format!(
            "Artifact '{}' ({} bytes) exceeds maximum archive size limit ({} bytes).",
            path.display(),
            meta.len(),
            limits.max_archive_bytes
        ));
    }
    let name = path.display().to_string();
    let mut file = open_regular_nofollow(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limits.max_archive_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read '{}': {}", name, e))?;
    if bytes.len() as u64 > limits.max_archive_bytes {
        return Err(format!(
            "Artifact '{}' ({} bytes) exceeds maximum archive size limit ({} bytes).",
            name,
            bytes.len(),
            limits.max_archive_bytes
        ));
    }
    let format = detect_format_from_name(&name)
        .or_else(|| sniff_tar_format(&bytes))
        .ok_or_else(|| {
            format!(
                "Unsupported archive format for '{}'. Expected TAR or TAR.GZ.",
                name
            )
        })?;
    Ok((name, bytes, format))
}

/// Options for multi-stage budgeted scanning (shared byte/entry limits and optional observer).
pub(crate) struct BudgetedScanOptions<'b> {
    pub(crate) budget: &'b SharedScanBudget,
    pub(crate) observer: Option<&'b mut EntryObserver<'b>>,
    pub(crate) scan_contents: bool,
}

/// Scans an in-memory archive using a caller-supplied shared byte/entry budget and optional observer.
/// When `opts.scan_contents` is `false`, validated entries are delivered only to `opts.observer`.
pub(crate) fn scan_artifact_bytes_with_budget(
    name: &str,
    bytes: &[u8],
    format: ArtifactFormat,
    limits: &ArtifactScanLimits,
    engine: &SecretGuardEngine,
    opts: BudgetedScanOptions<'_>,
) -> Result<ArtifactScanReport, String> {
    let start = Instant::now();
    if bytes.len() as u64 > limits.max_archive_bytes {
        return Err(format!(
            "Artifact '{}' ({} bytes) exceeds maximum archive size limit ({} bytes).",
            name,
            bytes.len(),
            limits.max_archive_bytes
        ));
    }
    let mut state = ScanState::with_budget(
        limits,
        engine,
        opts.budget,
        opts.observer,
        opts.scan_contents,
    );
    match format {
        ArtifactFormat::Zip => scan_zip_reader(&mut state, Cursor::new(bytes), "", name, 0)?,
        ArtifactFormat::Tar => {
            let bounded = BoundedReader::new(
                Cursor::new(bytes),
                Rc::clone(&state.total_bytes_read),
                limits.max_total_uncompressed_bytes,
                None,
                limits.max_compression_ratio,
                name.to_string(),
            );
            scan_tar_reader(&mut state, bounded, "", name, 0)?;
        }
        ArtifactFormat::TarGz => {
            let gz = GzDecoder::new(Cursor::new(bytes));
            let bounded = BoundedReader::new(
                gz,
                Rc::clone(&state.total_bytes_read),
                limits.max_total_uncompressed_bytes,
                Some(bytes.len() as u64),
                limits.max_compression_ratio,
                name.to_string(),
            );
            scan_tar_reader(&mut state, bounded, "", name, 0)?;
        }
        ArtifactFormat::Directory => {
            return Err("Directory format requires a filesystem path.".to_string());
        }
    }
    state.stats.findings_count = state.findings.len();
    let clean = state.findings.is_empty();
    Ok(ArtifactScanReport {
        target: sanitize_display_path(name),
        format,
        status: if clean {
            "clean".to_string()
        } else {
            "findings".to_string()
        },
        clean,
        stats: state.stats,
        findings: state.findings,
        scan_duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Scans an in-memory archive buffer with strict resource and security bounds.
pub fn scan_artifact_bytes(
    name: &str,
    bytes: &[u8],
    format: ArtifactFormat,
    limits: &ArtifactScanLimits,
    engine: &SecretGuardEngine,
) -> Result<ArtifactScanReport, String> {
    let budget = SharedScanBudget::new();
    scan_artifact_bytes_with_budget(
        name,
        bytes,
        format,
        limits,
        engine,
        BudgetedScanOptions {
            budget: &budget,
            observer: None,
            scan_contents: true,
        },
    )
}

/// Scans a ZIP, TAR, TAR.GZ (or `.whl`/`.jar`/`.tgz`) archive or build directory on disk.
pub fn scan_artifact_path(
    path: &Path,
    limits: &ArtifactScanLimits,
    engine: &SecretGuardEngine,
) -> Result<ArtifactScanReport, String> {
    let start = Instant::now();
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect '{}': {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to scan symlink target '{}' directly (fail-closed).",
            path.display()
        ));
    }
    if meta.is_dir() {
        let mut state = ScanState::new(limits, engine);
        scan_directory_recursive(&mut state, path, path, 0)?;
        state.stats.findings_count = state.findings.len();
        let clean = state.findings.is_empty();
        return Ok(ArtifactScanReport {
            target: sanitize_display_path(&path.display().to_string()),
            format: ArtifactFormat::Directory,
            status: if clean {
                "clean".to_string()
            } else {
                "findings".to_string()
            },
            clean,
            stats: state.stats,
            findings: state.findings,
            scan_duration_ms: start.elapsed().as_millis() as u64,
        });
    }
    if !meta.is_file() {
        return Err(format!(
            "Unsupported target type for '{}' (expected regular file or directory).",
            path.display()
        ));
    }
    if meta.len() > limits.max_archive_bytes {
        return Err(format!(
            "Artifact '{}' ({} bytes) exceeds maximum archive size limit ({} bytes).",
            path.display(),
            meta.len(),
            limits.max_archive_bytes
        ));
    }
    let name = path.display().to_string();
    let format = detect_format_from_name(&name).ok_or_else(|| {
        format!(
            "Unsupported artifact format for '{}'. Supported: .zip, .tar, .tar.gz, .tgz, .whl, .jar, or directory.",
            name
        )
    })?;
    let mut file = open_regular_nofollow(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limits.max_archive_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read '{}': {}", name, e))?;
    let mut report = scan_artifact_bytes(&name, &bytes, format, limits, engine)?;
    report.scan_duration_ms = start.elapsed().as_millis() as u64;
    Ok(report)
}

/// CLI entrypoint for `secretguard artifact scan <PATH> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]`.
pub struct ArtifactScanner;

impl ArtifactScanner {
    pub fn run_cli(args: &[String], engine: &SecretGuardEngine) {
        const USAGE: &str = "Usage: secretguard artifact scan <PATH> [--format text|json|sarif] [--json] [--output FILE] [--fail-on low|medium|high|critical|none] [--sarif-no-snippet]";
        if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
            eprintln!("SecretGuard Universal Artifact Scanner (ZIP, TAR, TAR.GZ, WHL, JAR, dirs)");
            eprintln!("USAGE:\n    {}", USAGE);
            process::exit(0);
        }
        if args[0] != "scan" {
            eprintln!(
                "Unknown artifact subcommand: '{}'. Expected: scan",
                sanitize_display_path(&args[0])
            );
            process::exit(2);
        }
        let opts = match crate::sarif::parse_scan_cli_options(&args[1..], USAGE) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("{}", e);
                process::exit(2);
            }
        };

        let limits = ArtifactScanLimits::default();
        match scan_artifact_path(Path::new(&opts.target), &limits, engine) {
            Ok(report) => {
                let rendered = match opts.format {
                    crate::sarif::OutputFormat::Json => serde_json::to_string_pretty(&report),
                    crate::sarif::OutputFormat::Sarif => {
                        let log = crate::sarif::sarif_from_artifact(&report, opts.include_snippet);
                        serde_json::to_string_pretty(&log)
                    }
                    crate::sarif::OutputFormat::Text => {
                        let mut out = format!(
                            "📦 SecretGuard Artifact Scan: {} ({:?})\n   Entries scanned: {} | Nested archives: {} | Symlinks skipped: {} | Unsafe paths: {}",
                            sanitize_display_path(&report.target),
                            report.format,
                            report.stats.entries_scanned,
                            report.stats.nested_archives_scanned,
                            report.stats.symlinks_skipped,
                            report.stats.unsafe_paths_skipped
                        );
                        for f in &report.findings {
                            out.push_str(&format!(
                                "\n   ⚠️  [{:?}] {} ({}:{}) — {}",
                                f.severity,
                                sanitize_display_path(&f.rule_name),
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
                            "❌ Failed to serialize report: {}",
                            sanitize_display_path(&e.to_string())
                        );
                        process::exit(2);
                    }
                };
                if let Err(e) =
                    crate::sarif::emit_report_output(opts.output_path.as_deref(), &content)
                {
                    eprintln!("❌ Failed to write report: {}", sanitize_display_path(&e));
                    process::exit(2);
                }
                let code = opts
                    .fail_on
                    .exit_code(report.findings.iter().map(|f| f.severity));
                process::exit(code);
            }
            Err(e) => {
                eprintln!("❌ Artifact scan failed: {}", sanitize_display_path(&e));
                process::exit(2);
            }
        }
    }
}
