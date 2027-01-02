pub mod agent_session;
pub mod artifact;
pub mod audit;
pub mod blastradius;
pub mod broker;
pub mod canary;
pub mod clipboard;
pub mod completions;
pub mod compliance;
pub mod config;
pub mod containment;
pub mod dashboard;
pub mod docker;
pub mod encoding;
pub mod entropy;
pub mod firewall;
pub mod ghost;
pub mod identity;
pub mod immune;
pub mod init;
pub mod ipc;
pub mod lifecycle;
pub mod mcp;
pub mod mesh;
pub mod package;
pub mod panic;
pub mod patterns;
pub mod pii;
pub mod policy;
pub mod proxy;
pub mod radar;
pub mod sarif;
pub mod scanner;
pub mod self_test;
pub mod shield;
pub mod swapper;
pub mod synthetic;
pub mod timemachine;
pub mod tool_auth;
pub mod vault;
pub mod verifier;
pub mod workspace_fs;

use entropy::{scan_contextual_entropy, scan_contextual_entropy_detailed};
use patterns::get_high_confidence_patterns;
pub use patterns::{Confidence, SecretPattern, Severity};
use synthetic::generate_synthetic_token;

/// Compares two equal-length byte slices without data-dependent early exit.
/// Note: returns `false` immediately when `a.len() != b.len()` (does not provide
/// length-independent timing for variable-length inputs; hash to fixed length first if needed).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FindingMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub reason: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub has_secret: bool,
    pub sanitized_text: String,
    pub synthetic_text: String,
    pub matched_rules: Vec<String>,
    pub redacted_pairs: Vec<(String, String)>,
    pub findings: Vec<FindingMatch>,
}

static BUILTIN_PATTERNS: std::sync::OnceLock<Vec<SecretPattern>> = std::sync::OnceLock::new();

#[derive(Clone)]
pub struct SecretGuardEngine {
    builtin_patterns: &'static [SecretPattern],
    custom_patterns: Vec<SecretPattern>,
    whitelist: Vec<String>,
}

/// Invisible Unicode formatting characters that attackers insert inside tokens to evade regex/entropy matching:
/// - U+200B ZERO WIDTH SPACE
/// - U+200C ZERO WIDTH NON-JOINER
/// - U+200D ZERO WIDTH JOINER
/// - U+FEFF ZERO WIDTH NO-BREAK SPACE / BOM
/// - U+00AD SOFT HYPHEN
/// - U+2060 WORD JOINER
pub fn is_invisible_evasion_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{2060}'
    )
}

/// Maps a `[norm_start, norm_end)` byte range in the normalized string back to `[orig_start, orig_end)`
/// in the original string without swallowing leading or trailing invisible characters outside the match.
fn map_norm_range_to_orig(
    jumps: &[(usize, usize)],
    norm_start: usize,
    norm_end: usize,
) -> (usize, usize) {
    let start_idx = jumps
        .partition_point(|&(norm_pos, _)| norm_pos <= norm_start)
        .saturating_sub(1);
    let orig_start = norm_start + jumps[start_idx].1;
    if norm_end <= norm_start {
        return (orig_start, orig_start);
    }
    let end_idx = jumps
        .partition_point(|&(norm_pos, _)| norm_pos < norm_end)
        .saturating_sub(1);
    let orig_end = norm_end + jumps[end_idx].1;
    (orig_start, orig_end)
}

const MAX_ANSI_CSI_PARAMS: usize = 64;
const MAX_ANSI_CSI_INTERMEDIATES: usize = 16;
const MAX_ANSI_STRING_PAYLOAD: usize = 512;

fn is_c1_escape_introducer(c: char) -> bool {
    matches!(
        c,
        '\u{0090}' | '\u{0098}' | '\u{009B}' | '\u{009C}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
    )
}

fn contains_ansi_or_c1(s: &str) -> bool {
    s.contains('\x1b') || s.chars().any(is_c1_escape_introducer)
}

fn contains_evasion_seq(s: &str) -> bool {
    s.contains('\x1b')
        || s.chars()
            .any(|c| is_invisible_evasion_char(c) || is_c1_escape_introducer(c))
}

fn parse_csi_body(bytes: &[u8], body_start: usize) -> Option<usize> {
    let mut i = body_start;
    let mut params = 0usize;
    while i < bytes.len() && (0x30..=0x3F).contains(&bytes[i]) {
        params += 1;
        if params > MAX_ANSI_CSI_PARAMS {
            return None;
        }
        i += 1;
    }
    let mut inter = 0usize;
    while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
        inter += 1;
        if inter > MAX_ANSI_CSI_INTERMEDIATES {
            return None;
        }
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
        Some(i + 1 - body_start)
    } else {
        None
    }
}

fn parse_string_terminated(bytes: &[u8], body_start: usize, allow_bel: bool) -> Option<usize> {
    let mut i = body_start;
    let limit = bytes
        .len()
        .min(body_start.saturating_add(MAX_ANSI_STRING_PAYLOAD));
    while i < limit {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' || b == 0 {
            return None;
        }
        if allow_bel && b == 0x07 {
            return Some(i + 1 - body_start);
        }
        if b == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return Some(i + 2 - body_start);
        }
        // C1 ST (\u{009C} -> 0xC2 0x9C)
        if b == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
            return Some(i + 2 - body_start);
        }
        i += 1;
    }
    None
}

/// Parses a valid, bounded 7-bit or C1 ANSI/OSC/DCS/SOS/PM/APC/ESC sequence starting at `bytes[start]`.
/// Returns `Some(byte_len)` only for complete, well-formed sequences; malformed/unterminated sequences
/// return `None` so they never swallow arbitrary subsequent content.
pub fn parse_ansi_escape_len(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() {
        return None;
    }
    if bytes[start] == 0x1B {
        if start + 1 >= bytes.len() {
            return None;
        }
        let next = bytes[start + 1];
        match next {
            b'[' => parse_csi_body(bytes, start + 2).map(|n| 2 + n),
            b']' => parse_string_terminated(bytes, start + 2, true).map(|n| 2 + n),
            b'P' | b'X' | b'^' | b'_' => {
                parse_string_terminated(bytes, start + 2, false).map(|n| 2 + n)
            }
            0x20..=0x2F => {
                let mut i = start + 1;
                let mut inter = 0usize;
                while i < bytes.len() && (0x20..=0x2F).contains(&bytes[i]) {
                    inter += 1;
                    if inter > 4 {
                        return None;
                    }
                    i += 1;
                }
                if i < bytes.len() && (0x30..=0x7E).contains(&bytes[i]) {
                    Some(i + 1 - start)
                } else {
                    None
                }
            }
            0x40..=0x7E => Some(2),
            _ => None,
        }
    } else if bytes[start] == 0xC2 && start + 1 < bytes.len() {
        match bytes[start + 1] {
            0x9B => parse_csi_body(bytes, start + 2).map(|n| 2 + n),
            0x9D => parse_string_terminated(bytes, start + 2, true).map(|n| 2 + n),
            0x90 | 0x98 | 0x9E | 0x9F => {
                parse_string_terminated(bytes, start + 2, false).map(|n| 2 + n)
            }
            0x9C => Some(2),
            _ => None,
        }
    } else {
        None
    }
}

/// Strips ANSI/OSC/C1 escape sequences and invisible Unicode evasion characters in a single bounded pass
/// while building a delta-jump table `(norm_byte_pos, cumulative_skipped_orig_bytes)` for exact redaction.
fn strip_evasion_seqs_with_map(s: &str) -> (String, Vec<(usize, usize)>) {
    let bytes = s.as_bytes();
    let mut normalized = String::with_capacity(s.len());
    let mut jumps: Vec<(usize, usize)> = vec![(0, 0)];
    let mut skipped_bytes = 0usize;
    let mut i = 0usize;

    let mut record_skip = |norm_pos: usize, skip_len: usize| {
        skipped_bytes += skip_len;
        if let Some(last) = jumps.last_mut() {
            if last.0 == norm_pos {
                last.1 = skipped_bytes;
            } else {
                jumps.push((norm_pos, skipped_bytes));
            }
        }
    };

    while i < bytes.len() {
        if let Some(seq_len) = parse_ansi_escape_len(bytes, i) {
            record_skip(normalized.len(), seq_len);
            i += seq_len;
            continue;
        }
        if bytes[i] == 0x1B {
            let skip_len = if i + 1 < bytes.len()
                && matches!(bytes[i + 1], b'[' | b']' | b'P' | b'X' | b'^' | b'_')
            {
                2
            } else {
                1
            };
            record_skip(normalized.len(), skip_len);
            i += skip_len;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if is_invisible_evasion_char(ch) || is_c1_escape_introducer(ch) {
            record_skip(normalized.len(), ch_len);
        } else {
            normalized.push(ch);
        }
        i += ch_len;
    }

    (normalized, jumps)
}

/// Strips standard and extended ANSI/OSC/C1 terminal control sequences
/// to prevent evasion of pattern detection via terminal styling or control artifacts.
pub fn strip_ansi_escapes(s: &str) -> String {
    if !contains_ansi_or_c1(s) {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(seq_len) = parse_ansi_escape_len(bytes, i) {
            i += seq_len;
            continue;
        }
        if bytes[i] == 0x1B {
            i += if i + 1 < bytes.len()
                && matches!(bytes[i + 1], b'[' | b']' | b'P' | b'X' | b'^' | b'_')
            {
                2
            } else {
                1
            };
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        if !is_c1_escape_introducer(ch) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

fn is_shell_var_reference(val: &str) -> bool {
    let Some(rest) = val.strip_prefix('$') else {
        return false;
    };
    if let Some(braced) = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        return !braced.is_empty()
            && braced
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_password_placeholder_match(rule_id: &str, matched: &str) -> bool {
    let raw_val = match rule_id {
        "SG025" => matched
            .match_indices("-p")
            .find(|&(i, _)| i > 0 && matched.as_bytes()[i - 1].is_ascii_whitespace())
            .map(|(i, _)| &matched[i + 2..])
            .unwrap_or(""),
        "SG026" => matched.split_once('=').map(|(_, v)| v).unwrap_or(""),
        "SG027" => matched
            .rfind("--password=")
            .map(|i| &matched[i + "--password=".len()..])
            .unwrap_or(""),
        "SG028" => {
            let arg_slice = matched
                .rfind("--user")
                .map(|i| &matched[i + "--user".len()..])
                .or_else(|| {
                    matched
                        .match_indices("-u")
                        .filter(|&(i, _)| i > 0 && matched.as_bytes()[i - 1].is_ascii_whitespace())
                        .last()
                        .map(|(i, _)| &matched[i + 2..])
                })
                .unwrap_or(matched);
            arg_slice.split_once(':').map(|(_, v)| v).unwrap_or("")
        }
        "SG029" => {
            if let Some(pos) = matched.rfind("--password") {
                matched[pos + "--password".len()..].trim_start_matches('=')
            } else {
                matched
                    .match_indices("-p")
                    .find(|&(i, _)| i > 0 && matched.as_bytes()[i - 1].is_ascii_whitespace())
                    .map(|(i, _)| &matched[i + 2..])
                    .unwrap_or("")
            }
        }
        "SG001" => {
            // Suppress only the exact official AWS documentation example access key ID.
            // Zero normalization, case folding, or prefix/suffix matching is permitted here.
            return matched == concat!("AKIA", "IOSFODNN7EXAMPLE");
        }
        "SG030" => matched
            .to_ascii_lowercase()
            .find("bearer")
            .map(|i| &matched[i + "bearer".len()..])
            .unwrap_or(""),
        _ => return false,
    }
    .trim();
    let is_single_quoted = raw_val.starts_with('\'') && raw_val.ends_with('\'');
    let unquoted = raw_val.trim_matches(|c| c == '"' || c == '\'');
    if !is_single_quoted && is_shell_var_reference(unquoted) {
        return true;
    }
    if is_single_quoted && unquoted.starts_with("${") {
        return false;
    }
    entropy::is_placeholder_value(unquoted)
}

impl SecretGuardEngine {
    pub fn new() -> Self {
        let cfg = config::SecretGuardConfig::load();
        let builtin_patterns = BUILTIN_PATTERNS
            .get_or_init(get_high_confidence_patterns)
            .as_slice();
        let mut custom_patterns = Vec::with_capacity(cfg.custom_patterns.len());

        for cp in &cfg.custom_patterns {
            if let Ok(re) = regex::Regex::new(&cp.regex) {
                custom_patterns.push(SecretPattern {
                    rule_id: "SG900",
                    name: std::borrow::Cow::Owned(cp.name.clone()),
                    description: std::borrow::Cow::Owned(
                        cp.description.clone().unwrap_or_default(),
                    ),
                    severity: Severity::High,
                    regex: re,
                });
            }
        }

        Self {
            builtin_patterns,
            custom_patterns,
            whitelist: cfg.whitelist,
        }
    }

    pub fn with_whitelist(mut self, whitelist: Vec<String>) -> Self {
        self.whitelist = whitelist;
        self
    }

    pub fn patterns_len(&self) -> usize {
        self.builtin_patterns.len() + self.custom_patterns.len()
    }

    /// Returns `(builtin_count, custom_count, catalog)` with borrowed `(rule_id, name, severity)`
    /// without exposing pattern regexes or sensitive configuration paths.
    pub fn pattern_inventory(&self) -> (usize, usize, Vec<(&str, &str, &'static str)>) {
        let catalog = self
            .all_patterns()
            .map(|p| {
                let sev = match p.severity {
                    Severity::Critical => "critical",
                    Severity::High => "high",
                    Severity::Medium => "medium",
                    Severity::Low => "low",
                };
                (p.rule_id, p.name.as_ref(), sev)
            })
            .collect();
        (
            self.builtin_patterns.len(),
            self.custom_patterns.len(),
            catalog,
        )
    }

    fn all_patterns(&self) -> impl Iterator<Item = &SecretPattern> {
        self.builtin_patterns
            .iter()
            .chain(self.custom_patterns.iter())
    }

    fn is_token_whitelisted(&self, candidate: &str) -> bool {
        let trimmed = candidate.trim();
        self.whitelist
            .iter()
            .any(|w| !w.is_empty() && (candidate == w || trimmed == w))
    }

    /// Fast scan, sanitize (with redaction masks), and generate format-preserving synthetic mocks.
    pub fn scan_and_sanitize(&self, input: &str) -> ScanResult {
        let mut sanitized: std::borrow::Cow<'_, str> = std::borrow::Cow::Borrowed(input);
        let mut synthetic: std::borrow::Cow<'_, str> = std::borrow::Cow::Borrowed(input);
        let mut matched_rules = Vec::new();
        let mut redacted_pairs = Vec::new();
        let mut findings = Vec::new();

        // Tier 1: High-confidence structured patterns (with ANSI/OSC + invisible-Unicode normalization + mapped redaction)
        let mut norm_cache = if contains_evasion_seq(sanitized.as_ref()) {
            Some(strip_evasion_seqs_with_map(sanitized.as_ref()))
        } else {
            None
        };

        for p in self.all_patterns() {
            let matches_to_redact: Vec<(usize, usize, String, String)> = match &norm_cache {
                None => p
                    .regex
                    .find_iter(sanitized.as_ref())
                    .filter(|m| {
                        !self.is_token_whitelisted(m.as_str())
                            && !is_password_placeholder_match(p.rule_id, m.as_str())
                    })
                    .map(|m| {
                        let s = m.as_str().to_string();
                        (m.start(), m.end(), s.clone(), s)
                    })
                    .collect(),
                Some((norm, jumps)) => p
                    .regex
                    .find_iter(norm)
                    .filter_map(|m| {
                        let norm_matched = m.as_str();
                        let (orig_start, orig_end) =
                            map_norm_range_to_orig(jumps, m.start(), m.end());
                        let orig_matched = sanitized.get(orig_start..orig_end)?;
                        let is_placeholder = if p.rule_id == "SG001" {
                            // SG001 doc-example exception applies strictly to raw unmodified bytes.
                            is_password_placeholder_match(p.rule_id, orig_matched)
                        } else {
                            is_password_placeholder_match(p.rule_id, norm_matched)
                                || is_password_placeholder_match(p.rule_id, orig_matched)
                        };
                        if self.is_token_whitelisted(norm_matched)
                            || self.is_token_whitelisted(orig_matched)
                            || is_placeholder
                        {
                            None
                        } else {
                            Some((
                                orig_start,
                                orig_end,
                                orig_matched.to_string(),
                                norm_matched.to_string(),
                            ))
                        }
                    })
                    .collect(),
            };

            if !matches_to_redact.is_empty() {
                let any_ansi = matches_to_redact
                    .iter()
                    .any(|(_, _, orig, _)| contains_ansi_or_c1(orig));
                let rule_label = if any_ansi {
                    format!("ANSI-Obfuscated ({})", p.name)
                } else {
                    p.name.to_string()
                };
                matched_rules.push(rule_label.clone());
                for &(start, end, ref orig_matched, _) in &matches_to_redact {
                    redacted_pairs.push((orig_matched.clone(), "[REDACTED]".to_string()));
                    findings.push(FindingMatch {
                        rule_id: p.rule_id.to_string(),
                        rule_name: rule_label.clone(),
                        severity: p.severity,
                        confidence: Confidence::High,
                        reason: format!("Matched provider pattern: {}", p.description),
                        start,
                        end,
                    });
                }

                // Apply non-overlapping replacements right-to-left on original `sanitized` and `synthetic`
                let mut sorted = matches_to_redact;
                sorted.sort_by_key(|m| std::cmp::Reverse(m.0));
                let mut prev_start = usize::MAX;
                for (orig_start, orig_end, orig_matched, norm_matched) in sorted {
                    if orig_end > prev_start || orig_end > sanitized.len() || orig_start > orig_end
                    {
                        continue;
                    }
                    prev_start = orig_start;
                    sanitized
                        .to_mut()
                        .replace_range(orig_start..orig_end, "[REDACTED]");
                    let mock_val = generate_synthetic_token(p.name.as_ref(), &norm_matched);
                    let updated_synth = synthetic.replace(&orig_matched, &mock_val);
                    synthetic = std::borrow::Cow::Owned(updated_synth);
                }

                if norm_cache.is_some() {
                    norm_cache = if contains_evasion_seq(sanitized.as_ref()) {
                        Some(strip_evasion_seqs_with_map(sanitized.as_ref()))
                    } else {
                        None
                    };
                }
            }
        }

        // Tier 2: Contextual entropy (catches passwords, random JWTs, unknown tokens)
        let mut entropy_hits: Vec<(usize, usize, String, Confidence, String)> =
            if contains_evasion_seq(sanitized.as_ref()) {
                let (norm, jumps) = strip_evasion_seqs_with_map(sanitized.as_ref());
                scan_contextual_entropy_detailed(&norm)
                    .into_iter()
                    .filter_map(|hit| {
                        let (orig_start, orig_end) =
                            map_norm_range_to_orig(&jumps, hit.start, hit.end);
                        let orig_val = sanitized.get(orig_start..orig_end)?;
                        if self.is_token_whitelisted(&hit.value)
                            || self.is_token_whitelisted(orig_val)
                        {
                            None
                        } else {
                            Some((
                                orig_start,
                                orig_end,
                                orig_val.to_string(),
                                hit.confidence,
                                hit.reason,
                            ))
                        }
                    })
                    .collect()
            } else {
                scan_contextual_entropy_detailed(sanitized.as_ref())
                    .into_iter()
                    .filter(|hit| !self.is_token_whitelisted(&hit.value))
                    .map(|hit| (hit.start, hit.end, hit.value, hit.confidence, hit.reason))
                    .collect()
            };
        if !entropy_hits.is_empty() {
            let any_ansi = entropy_hits
                .iter()
                .any(|(_, _, orig, _, _)| contains_ansi_or_c1(orig));
            if any_ansi {
                matched_rules
                    .push("ANSI-Obfuscated (Contextual Entropy Password/Token)".to_string());
            } else {
                matched_rules.push("Contextual Entropy Password/Token".to_string());
            }
            // Sort descending by start byte offset so in-place range replacements don't shift earlier offsets
            entropy_hits.sort_by_key(|a| std::cmp::Reverse(a.0));
            let mut prev_start = usize::MAX;
            for (orig_start, orig_end, orig_val, confidence, reason) in entropy_hits {
                if orig_end > prev_start || orig_end > sanitized.len() || orig_start > orig_end {
                    continue;
                }
                prev_start = orig_start;
                let mock_val = generate_synthetic_token("Entropy", &orig_val);
                let masked = "[REDACTED]".to_string();
                redacted_pairs.push((orig_val.clone(), masked.clone()));
                sanitized
                    .to_mut()
                    .replace_range(orig_start..orig_end, &masked);
                let updated_synth = synthetic.replace(&orig_val, &mock_val);
                synthetic = std::borrow::Cow::Owned(updated_synth);
                let sev = match confidence {
                    Confidence::High => Severity::High,
                    Confidence::Medium => Severity::Medium,
                    Confidence::Low => Severity::Low,
                };
                findings.push(FindingMatch {
                    rule_id: "SG100".to_string(),
                    rule_name: "Contextual Entropy Password/Token".to_string(),
                    severity: sev,
                    confidence,
                    reason,
                    start: orig_start,
                    end: orig_end,
                });
            }
        }

        // Tier 3: In-Memory Encoded Secret Inspection (Base64 & URL percent-encoding)
        let tier3_norm_map = if contains_ansi_or_c1(sanitized.as_ref()) {
            Some(strip_evasion_seqs_with_map(sanitized.as_ref()))
        } else {
            None
        };
        let encoded_candidates = match &tier3_norm_map {
            Some((norm, _)) => encoding::find_encoded_candidates(norm),
            None => encoding::find_encoded_candidates(input),
        };
        for (encoded_str, decoded_str) in encoded_candidates {
            let decoded_norm = if contains_evasion_seq(&decoded_str) {
                strip_evasion_seqs_with_map(&decoded_str).0
            } else {
                decoded_str.clone()
            };
            if self.is_token_whitelisted(&encoded_str)
                || self.is_token_whitelisted(&decoded_str)
                || self.is_token_whitelisted(&decoded_norm)
            {
                continue;
            }
            let mut detected_rule = None;
            let mut detected_conf = Confidence::Medium;
            for p in self.all_patterns() {
                if p.regex
                    .find_iter(&decoded_norm)
                    .any(|m| !self.is_token_whitelisted(m.as_str()))
                {
                    detected_rule = Some(format!("Encoded ({})", p.name));
                    detected_conf = Confidence::High;
                    break;
                }
            }

            // Also check if decoded string contains contextual entropy or high-risk password/token
            if detected_rule.is_none() {
                let hits: Vec<(String, usize, usize)> = scan_contextual_entropy(&decoded_norm)
                    .into_iter()
                    .filter(|(val, _, _)| !self.is_token_whitelisted(val))
                    .collect();
                let lower = decoded_norm.to_lowercase();
                let is_basic_auth = if let Some((user, pass)) =
                    extract_basic_auth_pair(&encoded_str, &decoded_norm)
                {
                    !user.is_empty()
                        && !pass.is_empty()
                        && !user.contains(char::is_whitespace)
                        && !pass.contains(char::is_whitespace)
                        && !user.contains('/')
                        && !user.contains('<')
                        && (pass.len() >= 6
                            || scan_contextual_entropy(&pass)
                                .into_iter()
                                .any(|(val, _, _)| !self.is_token_whitelisted(&val)))
                        && (lower.contains("pass") || lower.contains("secret") || {
                            let input_lower = input.to_ascii_lowercase();
                            input_lower.contains("basic") || input_lower.contains("auth")
                        })
                } else {
                    false
                };

                if !hits.is_empty()
                    || lower.contains("password=")
                    || lower.contains("secret=")
                    || is_basic_auth
                {
                    detected_rule = Some("Encoded (Credential/Token)".to_string());
                }
            }

            if let Some(rule) = detected_rule {
                matched_rules.push(rule.clone());
                let mask = "[REDACTED_ENCODED_SECRET]".to_string();
                let (orig_encoded, start, end) = match &tier3_norm_map {
                    Some((norm, jumps)) => {
                        if let Some(ns) = norm.find(&encoded_str) {
                            let (os, oe) =
                                map_norm_range_to_orig(jumps, ns, ns + encoded_str.len());
                            if let Some(slice) = sanitized.get(os..oe) {
                                (slice.to_string(), os, oe)
                            } else {
                                (encoded_str.clone(), 0, 0)
                            }
                        } else {
                            (encoded_str.clone(), 0, 0)
                        }
                    }
                    None => {
                        let s = input.find(&encoded_str).unwrap_or(0);
                        (encoded_str.clone(), s, s + encoded_str.len())
                    }
                };
                redacted_pairs.push((orig_encoded.clone(), mask.clone()));
                let updated_san = sanitized.replace(&orig_encoded, &mask);
                sanitized = std::borrow::Cow::Owned(updated_san);
                let updated_syn =
                    synthetic.replace(&orig_encoded, "[SYNTHETIC_MOCK_ENCODED_TOKEN]");
                synthetic = std::borrow::Cow::Owned(updated_syn);
                findings.push(FindingMatch {
                    rule_id: "SG200".to_string(),
                    rule_name: rule,
                    severity: Severity::High,
                    confidence: detected_conf,
                    reason: "Encoded payload decoded to credential pattern or high-entropy secret"
                        .to_string(),
                    start,
                    end,
                });
            }
        }

        let has_secret = !matched_rules.is_empty();

        ScanResult {
            has_secret,
            sanitized_text: sanitized.into_owned(),
            synthetic_text: synthetic.into_owned(),
            matched_rules,
            redacted_pairs,
            findings,
        }
    }
}

impl Default for SecretGuardEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn is_valid_url_scheme(scheme: &str) -> bool {
    !scheme.is_empty()
        && scheme.chars().enumerate().all(|(i, c)| {
            if i == 0 {
                c.is_ascii_alphabetic()
            } else {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
            }
        })
}

/// Extracts a `(user, pass)` pair for Basic Auth inspection while distinguishing
/// URL scheme delimiters (`scheme://`) and host:port authorities from `user:pass`.
/// Evaluates unencoded delimiters on `encoded` when it has a `scheme://` prefix so
/// percent-encoded `/`, `?`, `#`, and `@` in userinfo are preserved.
fn extract_basic_auth_pair(encoded: &str, decoded_norm: &str) -> Option<(String, String)> {
    if let Some((scheme, raw_rest)) = encoded.split_once("://") {
        if is_valid_url_scheme(scheme) {
            let raw_authority = raw_rest.split(['/', '?', '#']).next().unwrap_or("");
            let decoded_auth = encoding::decode_url_percent(raw_authority)
                .unwrap_or_else(|| raw_authority.to_string());
            let clean_auth = if contains_evasion_seq(&decoded_auth) {
                strip_evasion_seqs_with_map(&decoded_auth).0
            } else {
                decoded_auth
            };
            let userinfo = clean_auth.rsplit_once('@').map(|(u, _)| u)?;
            return userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()));
        }
    }
    if let Some((scheme, rest)) = decoded_norm.split_once("://") {
        if is_valid_url_scheme(scheme) {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let userinfo = authority.rsplit_once('@').map(|(u, _)| u)?;
            return userinfo
                .split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string()));
        }
    }
    decoded_norm
        .split_once(':')
        .map(|(u, p)| (u.to_string(), p.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_encode_b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = *chunk.get(1).unwrap_or(&0) as usize;
            let b2 = *chunk.get(2).unwrap_or(&0) as usize;
            out.push(TABLE[b0 >> 2] as char);
            out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[b2 & 0x3f] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn test_encoded_basic_auth_distinguishes_url_schemes_from_credentials() {
        let engine = SecretGuardEngine::new();

        // Percent-encoded URL fixtures with auth/basic context must not trigger Basic Auth
        let benign_urls = [
            "auth test: https://user%40api.github.com/user",
            "basic ssrf check: http://user%40example.com:8080/path?q=1",
            "auth port check: https://example.com%3A8443/path",
        ];
        for sample in benign_urls {
            let res = engine.scan_and_sanitize(sample);
            assert!(
                !res.has_secret,
                "percent-encoded URL without user:pass must not trigger secret detection: {} -> {:?}",
                sample, res.matched_rules
            );
        }

        // Genuine encoded user:pass credentials constructed dynamically at runtime
        // to avoid committing literal encoded secrets in source code
        let user = "alice";
        let pw = ["super", "secret_pass1"].concat();
        let colon = "%3A";
        let at = "%40";
        let pct_slash = "%2F";
        let pct_q = "%3F";
        let pct_h = "%23";
        let b64 = test_encode_b64(format!("{}:{}", user, pw).as_bytes());
        let encoded_creds = [
            format!("Authorization: Basic {}", b64),
            format!("auth={}{}{}", user, colon, pw),
            format!(
                "auth_url=https://{}{}{}{}api.github.com/user",
                user, colon, pw, at
            ),
            format!(
                "auth_email_user=https://{}{}example.com{}{}{}api.github.com/user",
                user, at, colon, pw, at
            ),
            format!(
                "auth_at_pass=https://{}{}p{}ssword123{}api.github.com/user",
                user, colon, at, at
            ),
            format!(
                "auth_slash_pass=https://{}{}super{}secret_pass1{}api.github.com/user",
                user, colon, pct_slash, at
            ),
            format!(
                "auth_query_pass=https://{}{}super{}secret_pass1{}api.github.com/user",
                user, colon, pct_q, at
            ),
            format!(
                "auth_hash_pass=https://{}{}super{}secret_pass1{}api.github.com/user",
                user, colon, pct_h, at
            ),
            format!(
                "auth={}{}http{}{}{}supersecret1",
                user, colon, colon, pct_slash, pct_slash
            ),
        ];
        for sample in &encoded_creds {
            let res = engine.scan_and_sanitize(sample);
            assert!(
                res.has_secret,
                "encoded Basic Auth credential must be detected: {}",
                sample
            );
            assert!(
                res.sanitized_text.contains("[REDACTED_ENCODED_SECRET]"),
                "encoded Basic Auth credential must be redacted: {}",
                res.sanitized_text
            );
        }
    }
}
