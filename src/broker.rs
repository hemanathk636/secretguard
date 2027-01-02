//! Local Security Broker for SecretGuard
//! Sits between clients, AI agents, and protected credentials.
//! Authorizes operations, executes delegated tasks, and prevents raw token leakage.

use crate::audit::AuditLedger;
use crate::identity::{IdentityContext, RequesterType};
use crate::policy::{AuthorizationDecision, OperationRequest, OperationType, PolicyEngine};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Checks if an IP address belongs to loopback, link-local, private RFC1918, CGNAT, multicast, or broadcast ranges
pub fn is_private_or_restricted_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            // Loopback 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            // Link-local / Cloud metadata 169.254.0.0/16
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            // RFC1918 Private: 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // RFC1918 Private: 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // RFC1918 Private: 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // Carrier-grade NAT (CGNAT): 100.64.0.0/10
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return true;
            }
            // Unspecified 0.0.0.0/8 or Broadcast 255.255.255.255
            if octets[0] == 0 || ipv4.is_broadcast() {
                return true;
            }
            // Multicast 224.0.0.0/4
            if ipv4.is_multicast() {
                return true;
            }
            false
        }
        IpAddr::V6(ipv6) => {
            if ipv6.is_loopback() || ipv6.is_unspecified() || ipv6.is_multicast() {
                return true;
            }
            let segments = ipv6.segments();
            // Link-local fe80::/10
            if (segments[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // Unique local fc00::/7 (ULA)
            if (segments[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // IPv4-mapped IPv6 (::ffff:0:0/96)
            if let Some(mapped_v4) = ipv6.to_ipv4_mapped() {
                return is_private_or_restricted_ip(&IpAddr::V4(mapped_v4));
            }
            // AWS IPv6 metadata: fd00:ec2::254
            segments[0] == 0xfd00 && segments[1] == 0x0ec2 && segments[7] == 0x0254
        }
    }
}

/// Result of SSRF and destination validation, including DNS pinning information
#[derive(Debug, Clone)]
pub struct ValidatedDestination {
    pub host: String,
    pub port: u16,
    pub pinned_ip: Option<IpAddr>,
    pub is_mock: bool,
}

fn has_ambiguous_ip_format(host: &str) -> bool {
    if host.starts_with("0x") || host.starts_with("0X") {
        return true;
    }
    // Pure integer format e.g. 2130706433
    if host.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        for p in parts {
            if p.len() > 1 && p.starts_with('0') {
                return true; // Octal notation or leading zero ambiguity
            }
        }
    }
    false
}

/// Locates the authentic system curl binary to prevent PATH hijacking
pub fn get_secure_curl_binary_path() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let sys32_curl = std::path::PathBuf::from(&system_root)
            .join("System32")
            .join("curl.exe");
        if sys32_curl.is_file() {
            return Ok(sys32_curl);
        }
        let sys_curl = std::path::PathBuf::from("C:\\Windows\\System32\\curl.exe");
        if sys_curl.is_file() {
            return Ok(sys_curl);
        }
    }
    #[cfg(unix)]
    {
        for path in &["/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"] {
            let p = std::path::PathBuf::from(path);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    // Fail-safe lookup in PATH only if it does NOT come from current working directory or relative path
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() || dir == std::path::Path::new(".") {
                continue; // Reject relative/current directory
            }
            #[cfg(windows)]
            let cand = dir.join("curl.exe");
            #[cfg(not(windows))]
            let cand = dir.join("curl");

            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err("Secure system curl executable not found in protected system paths".to_string())
}

/// Canonical RFC 3986 URL authority and host parser that strictly forbids userinfo
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrlAuthority {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn parse_canonical_url(url_str: &str) -> Result<CanonicalUrlAuthority, String> {
    if url_str.contains("169.254.169.254")
        || url_str.contains("metadata.google.internal")
        || url_str.contains("169.254.170.2")
        || url_str.contains("fd00:ec2::254")
        || url_str.contains("metadata.azure.com")
    {
        return Err(
            "Security Violation: Target resource attempts Cloud Metadata SSRF (SSRF Protection)."
                .to_string(),
        );
    }

    // 1. Parse scheme cleanly
    let scheme_end = match url_str.find("://") {
        Some(pos) => pos,
        None => {
            return Err(format!(
                "Invalid URL format: '{}' must specify a valid protocol scheme (e.g. https://).",
                url_str
            ));
        }
    };
    let scheme = url_str[..scheme_end].to_lowercase();
    if scheme != "https" && scheme != "http" && scheme != "mock" && scheme != "test" {
        return Err(format!(
            "Unsupported protocol scheme '{}'. Only HTTPS (or local HTTP) is permitted.",
            scheme
        ));
    }

    let after_scheme = &url_str[scheme_end + 3..];

    // 2. Extract authority (everything up to first '/', '?', '#', or end of string)
    let (authority, path_and_query) = match after_scheme.find(['/', '?', '#']) {
        Some(pos) => (&after_scheme[..pos], &after_scheme[pos..]),
        None => (after_scheme, "/"),
    };

    if authority.is_empty() {
        return Err(
            "Security Violation: URL missing authority/host (SSRF Protection).".to_string(),
        );
    }

    // 3. STRICT USERINFO REJECTION:
    // URLs containing '@', percent-encoded userinfo '%40', or backslashes ('\' / '%5c')
    // are strictly forbidden to prevent credential exfiltration and authority confusion.
    if authority.contains('@')
        || authority.contains("%40")
        || authority.contains('\\')
        || authority.contains("%5c")
        || authority.contains("%5C")
    {
        return Err(
            "Security Violation: URLs containing user information ('@') or backslashes are strictly forbidden to prevent credential exfiltration (SSRF Protection)."
                .to_string(),
        );
    }

    if scheme == "mock" || scheme == "test" {
        let h = if authority.is_empty() {
            "mock"
        } else {
            authority
        };
        return Ok(CanonicalUrlAuthority {
            scheme,
            host: h.to_lowercase(),
            port: 0,
            path_and_query: path_and_query.to_string(),
        });
    }

    // 4. Host and Port parsing
    let (host, port) = if authority.starts_with('[') {
        // IPv6 bracketed address
        let bracket_end = authority.find(']').ok_or_else(|| {
            "Security Violation: Malformed bracketed IPv6 address in URL (SSRF Protection)."
                .to_string()
        })?;
        let h = &authority[1..bracket_end];
        let rest = &authority[bracket_end + 1..];
        let p = if let Some(colon_pos) = rest.find(':') {
            rest[colon_pos + 1..]
                .parse::<u16>()
                .map_err(|_| "Invalid port number in IPv6 URL".to_string())?
        } else if scheme == "https" {
            443
        } else {
            80
        };
        (h, p)
    } else if let Some(colon_pos) = authority.rfind(':') {
        let h = &authority[..colon_pos];
        let p = authority[colon_pos + 1..]
            .parse::<u16>()
            .map_err(|_| "Invalid port number in URL".to_string())?;
        (h, p)
    } else {
        (authority, if scheme == "https" { 443 } else { 80 })
    };

    // Strip trailing dots from FQDN
    let host_clean = host.trim_end_matches('.');
    if host_clean.is_empty() {
        return Err("Security Violation: Hostname cannot be empty (SSRF Protection).".to_string());
    }

    // Validate characters: host must not contain spaces, control characters, or delimiters
    if host_clean.chars().any(|c| {
        c.is_whitespace() || c == '/' || c == '?' || c == '#' || c == ':' || c == '@' || c == '\\'
    }) {
        return Err(format!(
            "Security Violation: Hostname '{}' contains invalid characters (SSRF Protection).",
            host_clean
        ));
    }

    Ok(CanonicalUrlAuthority {
        scheme,
        host: host_clean.to_lowercase(),
        port,
        path_and_query: path_and_query.to_string(),
    })
}

/// Comprehensive SSRF and URL validation preventing attacks against cloud metadata, internal subnets, and DNS rebinding
pub fn validate_url_and_destination(url_str: &str) -> Result<ValidatedDestination, String> {
    validate_destination_internal(url_str, false)
}

/// Internal destination validator with offline mock tolerance for network-isolated unit testing
fn validate_destination_internal(
    url_str: &str,
    is_offline_mock: bool,
) -> Result<ValidatedDestination, String> {
    let canonical = parse_canonical_url(url_str)?;
    let host = &canonical.host;
    let port = canonical.port;
    let scheme = &canonical.scheme;

    if scheme == "mock" || scheme == "test" {
        return Ok(ValidatedDestination {
            host: host.to_string(),
            port: 0,
            pinned_ip: None,
            is_mock: true,
        });
    }

    // Strict protocol check:
    // Only HTTPS is permitted, EXCEPT local HTTP where host is strictly localhost, 127.0.0.1, or ::1
    let is_strict_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
    let is_https = scheme == "https";
    let is_local_http = scheme == "http" && is_strict_loopback;

    if !is_https && !is_local_http {
        return Err(format!(
            "Invalid Protocol: URL '{}' must use secure HTTPS (or strictly localhost/127.0.0.1 for local testing).",
            url_str
        ));
    }

    // Check for ambiguous / non-canonical IP representations (octal, hex, dword)
    if has_ambiguous_ip_format(host) {
        return Err(format!(
            "Security Violation: Ambiguous non-canonical IP address format '{}' rejected (SSRF Protection).",
            host
        ));
    }

    // Direct IP address check
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_local_http && ip.is_loopback() {
            return Ok(ValidatedDestination {
                host: host.to_string(),
                port,
                pinned_ip: Some(ip),
                is_mock: false,
            });
        }
        if is_private_or_restricted_ip(&ip) {
            return Err(format!(
                "Security Violation: Target IP '{}' is a private/restricted network or cloud metadata address (SSRF Protection).",
                ip
            ));
        }
        return Ok(ValidatedDestination {
            host: host.to_string(),
            port,
            pinned_ip: Some(ip),
            is_mock: false,
        });
    }

    // Hostname: resolve via DNS with strict fail-closed handling
    if is_local_http && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1") {
        return Ok(ValidatedDestination {
            host: host.to_string(),
            port,
            pinned_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            is_mock: false,
        });
    }

    if host.contains("localhost")
        || host.ends_with(".internal")
        || host.ends_with(".local")
        || host.contains("169.254")
    {
        return Err(format!(
            "Security Violation: Target host '{}' is an internal or metadata domain (SSRF Protection).",
            host
        ));
    }

    if is_offline_mock {
        // In offline mock simulations without real network I/O, lexical/IP/domain SSRF checks
        // above still apply without depending on runner DNS or sinkhole resolvers.
        return Ok(ValidatedDestination {
            host: host.to_string(),
            port,
            pinned_ip: None,
            is_mock: true,
        });
    }

    let socket_addr_str = format!("{}:{}", host, port);
    match socket_addr_str.to_socket_addrs() {
        Ok(addrs) => {
            let mut resolved_ips = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if is_private_or_restricted_ip(&ip) {
                    return Err(format!(
                        "Security Violation: Destination '{}' resolves to private/restricted IP '{}' (SSRF Protection).",
                        host, ip
                    ));
                }
                resolved_ips.push(ip);
            }

            let pinned_ip = resolved_ips.into_iter().next().ok_or_else(|| {
                format!(
                    "Security Violation: No IP addresses resolved for host '{}' (Fail-Closed SSRF Protection).",
                    host
                )
            })?;

            Ok(ValidatedDestination {
                host: host.to_string(),
                port,
                pinned_ip: Some(pinned_ip),
                is_mock: false,
            })
        }
        Err(e) => Err(format!(
            "Security Violation: DNS resolution failed for destination '{}': {} (Fail-Closed SSRF Protection).",
            host, e
        )),
    }
}

/// Result of an approved delegated operation executed by the broker
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatedResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
    pub scrubbed_tokens_count: usize,
    pub audit_sequence: u64,
}

pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 60;

/// Application-level v1 payload constraints for Secretless Execution `github:create_issue`.
pub const MAX_GITHUB_ISSUE_TITLE_CHARS: usize = 256;
pub const MAX_GITHUB_ISSUE_BODY_BYTES: usize = 64 * 1024;
pub const MAX_GITHUB_ISSUE_RESPONSE_BYTES: usize = 256 * 1024;

/// Strictly projected result of an approved, secretless `github:create_issue` execution.
/// Never contains raw credentials, authorization headers, or unbounded API payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCreateIssueResponse {
    pub status_code: u16,
    pub issue_number: u64,
    pub html_url: String,
    pub state: String,
    pub scrubbed_tokens_count: usize,
    pub audit_sequence: u64,
    pub outcome_audit_sequence: u64,
}

/// RAII guard ensuring a spawned child process is always terminated and reaped on early exit.
struct ChildReapGuard(Option<std::process::Child>);

impl ChildReapGuard {
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.0.as_mut().and_then(|c| c.stdin.take())
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.0.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.0.as_mut().and_then(|c| c.stderr.take())
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        match self.0.take() {
            Some(mut child) => child.wait(),
            None => Err(std::io::Error::other("child process already reaped")),
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// RAII guard for a restricted temporary curl config file.
/// Overwrites file contents with zeros and unlinks the file on drop.
struct ZeroizingTempConfigFile {
    path: std::path::PathBuf,
}

impl ZeroizingTempConfigFile {
    fn create(content: &[u8]) -> Result<Self, String> {
        let mut rand = [0u8; 16];
        OsRng.fill_bytes(&mut rand);
        let hex: String = rand.iter().map(|b| format!("{:02x}", b)).collect();
        let file_name = format!(".sg_curl_cfg_{}_{}", std::process::id(), hex);
        let path = std::env::temp_dir().join(file_name);

        let mut file = crate::vault::create_secure_file_exclusive(&path, 0o600).map_err(|e| {
            format!(
                "Security Fail-Closed: Failed to create restricted curl config file: {}",
                e
            )
        })?;
        use std::io::Write;
        if let Err(e) = file.write_all(content).and_then(|()| file.flush()) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(format!(
                "Security Fail-Closed: Failed to write restricted curl config file: {}",
                e
            ));
        }
        drop(file);
        Ok(Self { path })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for ZeroizingTempConfigFile {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_symlink() {
                let len = meta.len() as usize;
                if len > 0 && len <= 64 * 1024 {
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
                        use std::io::Write;
                        let zeros = vec![0u8; len];
                        let _ = f.write_all(&zeros);
                        let _ = f.flush();
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Strictly scoped v1 payload for the `github:create_issue` capability.
/// Labels and assignees are intentionally deferred in v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCreateIssuePayload {
    pub owner: String,
    pub repo: String,
    pub title: String,
    pub body: String,
}

impl GitHubCreateIssuePayload {
    fn is_valid_github_segment(segment: &str) -> bool {
        if segment.is_empty() || segment == "." || segment == ".." || segment.len() > 100 {
            return false;
        }
        segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    /// Validates owner, repository, title, and body against v1 constraints.
    pub fn validate(&self) -> Result<(), String> {
        if !Self::is_valid_github_segment(&self.owner) {
            return Err(
                "Invalid GitHub repository owner: must be non-empty ASCII [A-Za-z0-9_.-] and not '.' or '..'."
                    .to_string(),
            );
        }
        if !Self::is_valid_github_segment(&self.repo) {
            return Err(
                "Invalid GitHub repository name: must be non-empty ASCII [A-Za-z0-9_.-] and not '.' or '..'."
                    .to_string(),
            );
        }
        if self.title.trim().is_empty() {
            return Err("GitHub issue title must not be empty.".to_string());
        }
        if self.title.chars().any(char::is_control) {
            return Err(
                "GitHub issue title must not contain ASCII or Unicode control characters."
                    .to_string(),
            );
        }
        if self.title.chars().count() > MAX_GITHUB_ISSUE_TITLE_CHARS {
            return Err(format!(
                "GitHub issue title exceeds maximum length of {} characters.",
                MAX_GITHUB_ISSUE_TITLE_CHARS
            ));
        }
        if self.body.len() > MAX_GITHUB_ISSUE_BODY_BYTES {
            return Err(format!(
                "GitHub issue body exceeds maximum size of {} bytes.",
                MAX_GITHUB_ISSUE_BODY_BYTES
            ));
        }
        Ok(())
    }

    /// Returns canonical lowercase `owner/repo` identifier.
    pub fn canonical_repository(&self) -> String {
        format!(
            "{}/{}",
            self.owner.to_ascii_lowercase(),
            self.repo.to_ascii_lowercase()
        )
    }

    /// Returns the fixed GitHub REST API endpoint for creating an issue in this repository.
    pub fn canonical_endpoint_url(&self) -> Result<String, String> {
        self.validate()?;
        Ok(format!(
            "https://api.github.com/repos/{}/issues",
            self.canonical_repository()
        ))
    }

    /// Computes a deterministic, length-prefixed SHA-256 digest over canonical payload fields.
    pub fn canonical_payload_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"secretguard-gh-create-issue-payload-v1");
        ApprovalManager::write_len_prefixed(
            &mut hasher,
            self.owner.to_ascii_lowercase().as_bytes(),
        );
        ApprovalManager::write_len_prefixed(&mut hasher, self.repo.to_ascii_lowercase().as_bytes());
        ApprovalManager::write_len_prefixed(&mut hasher, self.title.as_bytes());
        ApprovalManager::write_len_prefixed(&mut hasher, self.body.as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub nonce: String,
    pub request_fingerprint: String,
    pub expires_at_epoch_secs: u64,
    pub prompt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalToken {
    pub nonce: String,
    pub request_fingerprint: String,
    pub expires_at_epoch_secs: u64,
    #[serde(default)]
    pub signature: String,
}

struct NonceLockGuard {
    file: Option<std::fs::File>,
    lock_path: std::path::PathBuf,
    owner_tag: String,
    released: bool,
}

impl NonceLockGuard {
    const STALE_LOCK_AGE_SECS: u64 = 30;

    fn parse_pid(content: &str) -> Option<u32> {
        content.lines().find_map(|l| {
            l.strip_prefix("pid=")
                .and_then(|v| v.trim().parse::<u32>().ok())
        })
    }

    #[cfg(windows)]
    fn mark_handle_delete_on_close(
        file: &std::fs::File,
        lock_path: &std::path::Path,
    ) -> Result<(), String> {
        use std::os::windows::io::AsRawHandle;

        const FILE_DISPOSITION_INFO: u32 = 4;

        #[repr(C)]
        struct FileDispositionInfo {
            delete_file: u8,
        }

        extern "system" {
            fn SetFileInformationByHandle(
                hFile: *mut std::ffi::c_void,
                FileInformationClass: u32,
                lpFileInformation: *const std::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }

        let info = FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_DISPOSITION_INFO,
                &info as *const FileDispositionInfo as *const std::ffi::c_void,
                std::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(format!(
                "Failed to mark approval nonce lockfile '{}' for deletion: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn try_reclaim_stale_lock(lock_path: &std::path::Path) -> Result<(), String> {
        let path_meta = match std::fs::symlink_metadata(lock_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            // On Windows NTFS, a concurrent delete-pending file (FileDispositionInfo)
            // surfaces STATUS_DELETE_PENDING as ERROR_ACCESS_DENIED (os error 5).
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(5) => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "Failed to inspect approval nonce lockfile '{}': {}",
                    lock_path.display(),
                    e
                ))
            }
        };
        if path_meta.file_type().is_symlink() {
            return Err(format!(
                "Security Error: Approval nonce lockfile '{}' is a symlink/reparse point.",
                lock_path.display()
            ));
        }
        let Some(path_elapsed) = path_meta.modified().ok().and_then(|m| m.elapsed().ok()) else {
            return Ok(());
        };
        if path_elapsed.as_secs() < Self::STALE_LOCK_AGE_SECS {
            return Ok(());
        }

        #[cfg(windows)]
        {
            use std::io::Read;
            use std::os::windows::fs::OpenOptionsExt;

            const GENERIC_READ: u32 = 0x8000_0000;
            const DELETE: u32 = 0x0001_0000;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

            // Exclusive open with DELETE access; fails with ERROR_SHARING_VIOLATION if any
            // live holder or racing reclaimer currently holds the file.
            let mut f = match std::fs::OpenOptions::new()
                .access_mode(GENERIC_READ | DELETE)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(lock_path)
            {
                Ok(f) => f,
                Err(_) => return Ok(()),
            };

            let meta = match f.metadata() {
                Ok(m) => m,
                Err(_) => return Ok(()),
            };
            let Some(elapsed) = meta.modified().ok().and_then(|m| m.elapsed().ok()) else {
                return Ok(());
            };
            if elapsed.as_secs() < Self::STALE_LOCK_AGE_SECS {
                return Ok(());
            }

            let mut content = String::new();
            let _ = f.read_to_string(&mut content);
            let pid_alive = Self::parse_pid(&content)
                .map(crate::ghost::is_pid_alive)
                .unwrap_or(false);
            if pid_alive {
                return Ok(());
            }

            Self::mark_handle_delete_on_close(&f, lock_path)?;
            drop(f);
            Ok(())
        }

        #[cfg(unix)]
        {
            use std::io::Read;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            use std::os::unix::io::AsRawFd;

            let mut f = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)
            {
                Ok(f) => f,
                Err(_) => return Ok(()),
            };

            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Ok(());
            }

            let f_meta = match f.metadata() {
                Ok(m) => m,
                Err(_) => return Ok(()),
            };
            let curr_path_meta = match std::fs::symlink_metadata(lock_path) {
                Ok(m) => m,
                Err(_) => return Ok(()),
            };
            if curr_path_meta.file_type().is_symlink() || curr_path_meta.ino() != f_meta.ino() {
                return Ok(());
            }

            let Some(elapsed) = f_meta.modified().ok().and_then(|m| m.elapsed().ok()) else {
                return Ok(());
            };
            if elapsed.as_secs() < Self::STALE_LOCK_AGE_SECS {
                return Ok(());
            }

            let mut content = String::new();
            let _ = f.read_to_string(&mut content);
            let pid_alive = Self::parse_pid(&content)
                .map(crate::ghost::is_pid_alive)
                .unwrap_or(false);
            if pid_alive {
                return Ok(());
            }

            // Still holding LOCK_EX on `f` whose inode matches `lock_path`.
            let _ = std::fs::remove_file(lock_path);
            drop(f);
            Ok(())
        }

        #[cfg(not(any(windows, unix)))]
        {
            let Some(elapsed) = path_meta.modified().ok().and_then(|m| m.elapsed().ok()) else {
                return Ok(());
            };
            if elapsed.as_secs() >= Self::STALE_LOCK_AGE_SECS {
                let pid_alive = std::fs::read_to_string(lock_path)
                    .ok()
                    .and_then(|s| Self::parse_pid(&s))
                    .map(crate::ghost::is_pid_alive)
                    .unwrap_or(false);
                if !pid_alive {
                    let _ = std::fs::remove_file(lock_path);
                }
            }
            Ok(())
        }
    }

    fn acquire(lock_path: &std::path::Path) -> Result<Self, String> {
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce_hex: String = nonce_bytes.iter().map(|b| format!("{:02x}", b)).collect();
        let owner_tag = format!("pid={}\nnonce={}\n", std::process::id(), nonce_hex);

        let max_attempts = 50;
        for attempt in 0..max_attempts {
            match crate::vault::create_secure_file_exclusive(lock_path, 0o600) {
                Ok(mut f) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::io::AsRawFd;
                        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
                        {
                            drop(f);
                            if attempt < max_attempts - 1 {
                                std::thread::sleep(std::time::Duration::from_millis(25));
                            }
                            continue;
                        }
                    }

                    use std::io::Write;
                    let write_res = f.write_all(owner_tag.as_bytes()).and_then(|_| f.sync_all());
                    if let Err(e) = write_res {
                        drop(f);
                        let _ = std::fs::remove_file(lock_path);
                        return Err(format!(
                            "Failed to write approval nonce lock ownership metadata: {}",
                            e
                        ));
                    }

                    return Ok(Self {
                        file: Some(f),
                        lock_path: lock_path.to_path_buf(),
                        owner_tag,
                        released: false,
                    });
                }
                Err(err) => {
                    if err.contains("symlink")
                        || err.contains("reparse")
                        || err.contains("Insecure permissions")
                    {
                        return Err(err);
                    }
                    Self::try_reclaim_stale_lock(lock_path)?;
                }
            }

            if attempt < max_attempts - 1 {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }

        Err("Failed to acquire approval nonce store lock (concurrent contention).".to_string())
    }

    fn cleanup(&mut self) -> Result<(), String> {
        if self.released {
            return Ok(());
        }
        self.released = true;

        #[cfg(windows)]
        {
            use std::io::Read;
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

            const GENERIC_READ: u32 = 0x8000_0000;
            const DELETE: u32 = 0x0001_0000;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

            // Close our original exclusive Windows handle BEFORE re-opening with DELETE access.
            drop(self.file.take());

            let meta = match std::fs::symlink_metadata(&self.lock_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect approval nonce lockfile '{}' during cleanup: {}",
                        self.lock_path.display(),
                        e
                    ))
                }
            };
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Security Error: Approval nonce lockfile '{}' became a symlink/reparse point.",
                    self.lock_path.display()
                ));
            }

            let mut f_opt = None;
            for attempt in 0..10 {
                match std::fs::OpenOptions::new()
                    .access_mode(GENERIC_READ | DELETE)
                    .share_mode(0)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&self.lock_path)
                {
                    Ok(f) => {
                        f_opt = Some(f);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(e) if attempt < 9 && e.raw_os_error() == Some(32) => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => {
                        return Err(format!(
                            "Failed to verify approval nonce lockfile '{}' ownership during cleanup: {}",
                            self.lock_path.display(),
                            e
                        ))
                    }
                }
            }
            let mut f = f_opt.ok_or_else(|| {
                format!(
                    "Failed to verify approval nonce lockfile '{}' ownership during cleanup (sharing violation).",
                    self.lock_path.display()
                )
            })?;

            let handle_meta = f.metadata().map_err(|e| {
                format!(
                    "Failed to inspect open approval nonce lockfile '{}' handle during cleanup: {}",
                    self.lock_path.display(),
                    e
                )
            })?;
            if (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!(
                    "Security Error: Approval nonce lockfile '{}' handle is a reparse point.",
                    self.lock_path.display()
                ));
            }

            let mut content = String::new();
            f.read_to_string(&mut content).map_err(|e| {
                format!(
                    "Failed to read approval nonce lockfile '{}' during cleanup: {}",
                    self.lock_path.display(),
                    e
                )
            })?;

            if content != self.owner_tag {
                return Err(format!(
                    "Security Error: Approval nonce lockfile '{}' ownership mismatch during cleanup.",
                    self.lock_path.display()
                ));
            }

            // Delete through the exact verified exclusive handle while it is still open.
            Self::mark_handle_delete_on_close(&f, &self.lock_path)?;
            drop(f);
            Ok(())
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let file_ino = self
                .file
                .as_ref()
                .and_then(|f| f.metadata().ok())
                .map(|m| m.ino());
            let path_meta = match std::fs::symlink_metadata(&self.lock_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    drop(self.file.take());
                    return Ok(());
                }
                Err(e) => {
                    drop(self.file.take());
                    return Err(format!(
                        "Failed to inspect approval nonce lockfile '{}' during cleanup: {}",
                        self.lock_path.display(),
                        e
                    ));
                }
            };
            if path_meta.file_type().is_symlink() {
                drop(self.file.take());
                return Err(format!(
                    "Security Error: Approval nonce lockfile '{}' became a symlink.",
                    self.lock_path.display()
                ));
            }
            if let Some(expected_ino) = file_ino {
                if path_meta.ino() != expected_ino {
                    drop(self.file.take());
                    return Err(format!(
                        "Security Error: Approval nonce lockfile '{}' inode mismatch during cleanup.",
                        self.lock_path.display()
                    ));
                }
            }
            match std::fs::read_to_string(&self.lock_path) {
                Ok(content) if content == self.owner_tag => {}
                Ok(_) => {
                    drop(self.file.take());
                    return Err(format!(
                        "Security Error: Approval nonce lockfile '{}' ownership mismatch during cleanup.",
                        self.lock_path.display()
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    drop(self.file.take());
                    return Ok(());
                }
                Err(e) => {
                    drop(self.file.take());
                    return Err(format!(
                        "Failed to read approval nonce lockfile '{}' during cleanup: {}",
                        self.lock_path.display(),
                        e
                    ));
                }
            }
            let remove_res = std::fs::remove_file(&self.lock_path);
            drop(self.file.take());
            match remove_res {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "Failed to remove approval nonce lockfile '{}': {}",
                    self.lock_path.display(),
                    e
                )),
            }
        }

        #[cfg(not(any(windows, unix)))]
        {
            drop(self.file.take());
            match std::fs::read_to_string(&self.lock_path) {
                Ok(content) if content == self.owner_tag => {
                    std::fs::remove_file(&self.lock_path).map_err(|e| {
                        format!(
                            "Failed to remove approval nonce lockfile '{}': {}",
                            self.lock_path.display(),
                            e
                        )
                    })
                }
                Ok(_) => Err(format!(
                    "Security Error: Approval nonce lockfile '{}' ownership mismatch during cleanup.",
                    self.lock_path.display()
                )),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!(
                    "Failed to verify approval nonce lockfile '{}' during cleanup: {}",
                    self.lock_path.display(),
                    e
                )),
            }
        }
    }

    fn release(mut self) -> Result<(), String> {
        self.cleanup()
    }
}

impl Drop for NonceLockGuard {
    fn drop(&mut self) {
        if !self.released {
            if let Err(e) = self.cleanup() {
                eprintln!("SecretGuard warning: {}", e);
            }
        }
    }
}

#[derive(Default)]
pub struct ApprovalManager {
    consumed_nonces: Mutex<HashSet<String>>,
}

impl ApprovalManager {
    fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }

    fn write_opt_len_prefixed(hasher: &mut Sha256, opt: Option<&[u8]>) {
        match opt {
            None => hasher.update([0u8]),
            Some(bytes) => {
                hasher.update([1u8]);
                Self::write_len_prefixed(hasher, bytes);
            }
        }
    }

    /// Computes a domain-separated, canonical length-prefixed SHA-256 fingerprint
    /// over every request identity field, distinguishing `None` from `Some("")`.
    pub fn compute_request_fingerprint(req: &OperationRequest) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"secretguard-req-fp-v2");
        hasher.update(req.requester.pid.to_le_bytes());
        Self::write_len_prefixed(&mut hasher, req.requester.executable_name.as_bytes());

        let exe_path_owned = req
            .requester
            .executable_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        Self::write_opt_len_prefixed(&mut hasher, exe_path_owned.as_deref().map(str::as_bytes));
        Self::write_opt_len_prefixed(
            &mut hasher,
            req.requester.binary_hash.as_deref().map(str::as_bytes),
        );

        let req_type = format!("{:?}", req.requester.requester_type);
        Self::write_len_prefixed(&mut hasher, req_type.as_bytes());
        Self::write_len_prefixed(&mut hasher, req.operation.as_str().as_bytes());
        Self::write_len_prefixed(&mut hasher, req.credential_name.as_bytes());
        Self::write_len_prefixed(&mut hasher, req.target_resource.as_bytes());

        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    /// Computes a domain-separated `v3`, canonical length-prefixed SHA-256 fingerprint
    /// binding requester identity, session, capability, credential, canonical repository,
    /// target destination, and exact `GitHubCreateIssuePayload` fields.
    ///
    /// Preserves [`Self::compute_request_fingerprint`] (`v2`) unchanged for existing callers.
    pub fn compute_request_fingerprint_v3(
        req: &OperationRequest,
        session_id: Option<&str>,
        payload: &GitHubCreateIssuePayload,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"secretguard-req-fp-v3");

        // Requester identity & session
        hasher.update(req.requester.pid.to_le_bytes());
        match req.requester.ppid {
            None => hasher.update([0u8]),
            Some(ppid) => {
                hasher.update([1u8]);
                hasher.update(ppid.to_le_bytes());
            }
        }
        Self::write_len_prefixed(&mut hasher, req.requester.executable_name.as_bytes());
        let exe_path_owned = req
            .requester
            .executable_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        Self::write_opt_len_prefixed(&mut hasher, exe_path_owned.as_deref().map(str::as_bytes));
        Self::write_opt_len_prefixed(
            &mut hasher,
            req.requester.binary_hash.as_deref().map(str::as_bytes),
        );
        let req_type = format!("{:?}", req.requester.requester_type);
        Self::write_len_prefixed(&mut hasher, req_type.as_bytes());
        let trust_tier = format!("{:?}", req.requester.trust_tier);
        Self::write_len_prefixed(&mut hasher, trust_tier.as_bytes());
        Self::write_opt_len_prefixed(
            &mut hasher,
            req.requester
                .git_repo
                .as_deref()
                .map(|r| r.to_ascii_lowercase())
                .as_deref()
                .map(str::as_bytes),
        );
        Self::write_opt_len_prefixed(&mut hasher, session_id.map(str::as_bytes));

        // Capability, credential, canonical destination & repository
        Self::write_len_prefixed(&mut hasher, req.operation.as_str().as_bytes());
        Self::write_len_prefixed(&mut hasher, req.credential_name.as_bytes());
        Self::write_len_prefixed(&mut hasher, req.target_resource.as_bytes());
        Self::write_opt_len_prefixed(
            &mut hasher,
            req.target_domain
                .as_deref()
                .map(|d| d.to_ascii_lowercase())
                .as_deref()
                .map(str::as_bytes),
        );
        Self::write_opt_len_prefixed(
            &mut hasher,
            req.repository
                .as_deref()
                .map(|r| r.to_ascii_lowercase())
                .as_deref()
                .map(str::as_bytes),
        );

        // Exact canonical payload binding (owner, repo, title, body)
        Self::write_len_prefixed(&mut hasher, payload.owner.to_ascii_lowercase().as_bytes());
        Self::write_len_prefixed(&mut hasher, payload.repo.to_ascii_lowercase().as_bytes());
        Self::write_len_prefixed(&mut hasher, payload.title.as_bytes());
        Self::write_len_prefixed(&mut hasher, payload.body.as_bytes());

        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    fn get_approval_hmac_key() -> Result<[u8; 32], String> {
        crate::vault::derive_vault_key(Some("secretguard_approval_hmac_v1")).map_err(|e| {
            format!(
                "Security Fail-Closed: Persistent approval signing key unavailable ({}).",
                e
            )
        })
    }

    fn compute_token_signature(
        nonce: &str,
        request_fingerprint: &str,
        expires_at_epoch_secs: u64,
    ) -> Result<String, String> {
        let mut key = Self::get_approval_hmac_key()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&key)
            .map_err(|e| format!("Failed to initialize approval HMAC: {}", e))?;
        crate::vault::volatile_zeroize(&mut key);

        mac.update(b"secretguard-approval-token-v1|");
        mac.update(nonce.as_bytes());
        mac.update(b"|");
        mac.update(request_fingerprint.as_bytes());
        mac.update(b"|");
        mac.update(expires_at_epoch_secs.to_string().as_bytes());

        let result = mac.finalize().into_bytes();
        Ok(result.iter().map(|b| format!("{:02x}", b)).collect())
    }

    fn verify_token_signature(token: &ApprovalToken) -> Result<(), String> {
        if token.signature.is_empty() || token.signature.len() != 64 {
            return Err("Approval token is missing a valid cryptographic signature.".to_string());
        }
        let sig_bytes: Vec<u8> = (0..token.signature.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&token.signature[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| "Approval token signature is malformed hex.".to_string())?;

        let mut key = Self::get_approval_hmac_key()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&key)
            .map_err(|e| format!("Failed to initialize approval HMAC: {}", e))?;
        crate::vault::volatile_zeroize(&mut key);

        mac.update(b"secretguard-approval-token-v1|");
        mac.update(token.nonce.as_bytes());
        mac.update(b"|");
        mac.update(token.request_fingerprint.as_bytes());
        mac.update(b"|");
        mac.update(token.expires_at_epoch_secs.to_string().as_bytes());

        mac.verify_slice(&sig_bytes).map_err(|_| {
            "Approval token signature verification failed (possible forgery).".to_string()
        })
    }

    /// Resolves the persistent approval nonce store path.
    ///
    /// Trust-boundary note: `SECRETGUARD_DIR` is a same-UID configuration override (shared with
    /// `vault.rs` and `audit.rs` for custom directories and isolated tests); callers operating under
    /// the same OS user already share OS-level access to SecretGuard's state directory.
    fn get_nonces_store_path() -> std::path::PathBuf {
        let base = std::env::var("SECRETGUARD_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                crate::vault::get_vault_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from(".secretguard"))
            });
        let base = crate::vault::resolve_canonical_security_path(&base).unwrap_or(base);
        base.join("approval_nonces.json")
    }

    fn record_consumed_nonce_persistent(
        nonce: &str,
        expires_at: u64,
        now: u64,
    ) -> Result<(), String> {
        let store_path = Self::get_nonces_store_path();
        if let Some(parent) = store_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let lock_path = store_path.with_extension("lock");
        let guard = NonceLockGuard::acquire(&lock_path)?;

        let update_res = (|| -> Result<(), String> {
            let mut store: HashMap<String, u64> = if store_path.exists() {
                crate::vault::validate_secure_path(&store_path, true)
                    .map_err(|e| format!("Approval nonce store path unsafe: {}", e))?;
                let raw = std::fs::read_to_string(&store_path)
                    .map_err(|e| format!("Failed to read approval nonce store: {}", e))?;
                if raw.trim().is_empty() {
                    HashMap::new()
                } else {
                    serde_json::from_str(&raw)
                        .map_err(|e| format!("Corrupted approval nonce store: {}", e))?
                }
            } else {
                HashMap::new()
            };

            // Prune expired nonces so the store stays bounded
            store.retain(|_, &mut exp| exp >= now);

            if store.contains_key(nonce) {
                return Err("Approval token replay detected (already consumed).".to_string());
            }
            store.insert(nonce.to_string(), expires_at);

            let json = serde_json::to_string(&store)
                .map_err(|e| format!("Failed to serialize approval nonce store: {}", e))?;
            let tmp_name = format!(
                ".approval_nonces.{}.{:x}.tmp",
                std::process::id(),
                OsRng.next_u64()
            );
            let tmp_path = store_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(tmp_name);
            {
                use std::io::Write;
                let mut f = crate::vault::create_secure_file_exclusive(&tmp_path, 0o600)
                    .map_err(|e| format!("Failed to create temp approval nonce store: {}", e))?;
                f.write_all(json.as_bytes())
                    .map_err(|e| format!("Failed to write temp approval nonce store: {}", e))?;
                f.sync_all()
                    .map_err(|e| format!("Failed to sync temp approval nonce store: {}", e))?;
            }
            crate::vault::atomic_replace_file(&tmp_path, &store_path)
                .map_err(|e| format!("Failed to persist approval nonce store: {}", e))?;
            Ok(())
        })();

        let release_res = guard.release();
        update_res?;
        release_res?;
        Ok(())
    }

    pub fn configured_ttl_secs() -> u64 {
        std::env::var("SECRETGUARD_APPROVAL_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0 && n <= 3600)
            .unwrap_or(DEFAULT_APPROVAL_TTL_SECS)
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn issue_challenge(
        &self,
        req: &OperationRequest,
        ttl_secs: Option<u64>,
    ) -> ApprovalChallenge {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let nonce: String = raw.iter().map(|b| format!("{:02x}", b)).collect();
        let ttl = ttl_secs.unwrap_or_else(Self::configured_ttl_secs);
        let expires = Self::now_secs().saturating_add(ttl);
        let fp = Self::compute_request_fingerprint(req);
        // Never expose secret values in approval prompts — only caller, operation, credential name, and target
        let prompt = format!(
            "Approve '{}' (PID {}) to perform '{}' on '{}' using credential '{}'? (expires in {}s)",
            req.requester.executable_name,
            req.requester.pid,
            req.operation.as_str(),
            crate::audit::sanitize_audit_target(&req.target_resource),
            req.credential_name,
            ttl
        );
        ApprovalChallenge {
            nonce,
            request_fingerprint: fp,
            expires_at_epoch_secs: expires,
            prompt,
        }
    }

    pub fn approve_challenge(
        &self,
        challenge: &ApprovalChallenge,
    ) -> Result<ApprovalToken, String> {
        if Self::now_secs() > challenge.expires_at_epoch_secs {
            return Err("Approval challenge expired before confirmation.".to_string());
        }
        let signature = Self::compute_token_signature(
            &challenge.nonce,
            &challenge.request_fingerprint,
            challenge.expires_at_epoch_secs,
        )?;
        Ok(ApprovalToken {
            nonce: challenge.nonce.clone(),
            request_fingerprint: challenge.request_fingerprint.clone(),
            expires_at_epoch_secs: challenge.expires_at_epoch_secs,
            signature,
        })
    }

    pub fn consume_approval(
        &self,
        req: &OperationRequest,
        token: &ApprovalToken,
    ) -> Result<(), String> {
        let now = Self::now_secs();
        if now > token.expires_at_epoch_secs {
            return Err("Approval token has expired.".to_string());
        }
        Self::verify_token_signature(token)?;
        let expected_fp = Self::compute_request_fingerprint(req);
        if token.request_fingerprint != expected_fp {
            return Err("Approval token does not match this exact request.".to_string());
        }
        {
            let consumed = self
                .consumed_nonces
                .lock()
                .map_err(|_| "Approval nonce store mutex poisoned".to_string())?;
            if consumed.contains(&token.nonce) {
                return Err("Approval token replay detected (already consumed).".to_string());
            }
        }
        Self::record_consumed_nonce_persistent(&token.nonce, token.expires_at_epoch_secs, now)?;
        let mut consumed = self
            .consumed_nonces
            .lock()
            .map_err(|_| "Approval nonce store mutex poisoned".to_string())?;
        consumed.insert(token.nonce.clone());
        Ok(())
    }

    /// Enforces exact consistency between `OperationRequest` and `GitHubCreateIssuePayload`
    /// before issuing or consuming a `v3` payload-bound approval. Fails closed on any mismatch.
    pub fn validate_request_payload_consistency(
        req: &OperationRequest,
        payload: &GitHubCreateIssuePayload,
    ) -> Result<(), String> {
        payload.validate()?;
        if req.operation != OperationType::GitHubCreateIssue {
            return Err(format!(
                "Security Fail-Closed: Expected capability 'github:create_issue', got '{}'.",
                req.operation.as_str()
            ));
        }
        let expected_url = payload.canonical_endpoint_url()?;
        if req.target_resource != expected_url {
            return Err(
                "Security Fail-Closed: Request target resource does not match canonical GitHub issues endpoint."
                    .to_string(),
            );
        }
        let expected_repo = payload.canonical_repository();
        match req.repository.as_deref() {
            Some(repo) if repo.eq_ignore_ascii_case(&expected_repo) => Ok(()),
            _ => Err(
                "Security Fail-Closed: Request repository does not match canonical payload repository."
                    .to_string(),
            ),
        }
    }

    /// Computes a full 256-bit domain-separated SHA-256 session-binding digest
    /// from an authenticated session ID using unambiguous length-prefixed encoding.
    ///
    /// Distinct from `agent_session::fingerprint_session_id` (48-bit log/UI display tag).
    /// Never use a raw bearer session ID as the approval fingerprint.
    pub fn compute_session_binding_digest(session_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"secretguard-session-binding-v1");
        Self::write_len_prefixed(&mut hasher, session_id.as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    /// Validates an agent session through `AgentSessionManager` bound to a kernel-verified
    /// `validation_ctx.observed_peer_pid` and `req.requester`, returning a full 256-bit
    /// domain-separated session-binding digest (`compute_session_binding_digest`).
    ///
    /// Security invariants (fail-closed):
    /// - Never overwrites `validation_ctx.observed_peer_pid` or `observed_binary_hash`.
    /// - Requires `validation_ctx.observed_peer_pid == Some(req.requester.pid)`.
    /// - Rejects mismatches when both `observed_binary_hash` and `req.requester.binary_hash` are present.
    /// - When `require_production_attestation` is `true`, enforces `verify_live_process == true`
    ///   and requires non-empty `observed_binary_hash`, `req.requester.binary_hash`, and stored
    ///   `session.identity.binary_hash` to all be present and equal.
    pub fn authenticate_session_fingerprint_with_policy(
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        req: &OperationRequest,
        validation_ctx: &crate::agent_session::SessionValidationContext,
        require_production_attestation: bool,
    ) -> Result<String, String> {
        let session_id = candidate_session_id.filter(|s| !s.is_empty()).ok_or_else(|| {
            "Security Fail-Closed: Verified agent session context is required for github:create_issue."
                .to_string()
        })?;

        let observed_peer_pid = validation_ctx.observed_peer_pid.ok_or_else(|| {
            "Security Fail-Closed: Missing kernel-verified observed_peer_pid in session validation context."
                .to_string()
        })?;
        if observed_peer_pid != req.requester.pid {
            return Err(format!(
                "Security Fail-Closed: Kernel-verified peer PID {} does not match requester PID {}.",
                observed_peer_pid, req.requester.pid
            ));
        }

        if let (Some(obs_hash), Some(req_hash)) = (
            validation_ctx.observed_binary_hash.as_deref(),
            req.requester.binary_hash.as_deref(),
        ) {
            if obs_hash != req_hash {
                return Err(
                    "Security Fail-Closed: Observed binary hash does not match requester binary hash."
                        .to_string(),
                );
            }
        }

        if require_production_attestation {
            if !validation_ctx.verify_live_process {
                return Err(
                    "Security Fail-Closed: Production IPC session validation requires verify_live_process = true."
                        .to_string(),
                );
            }
            let obs_hash = validation_ctx
                .observed_binary_hash
                .as_deref()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| {
                    "Security Fail-Closed: Production IPC session validation requires observed binary hash."
                        .to_string()
                })?;
            let req_hash = req
                .requester
                .binary_hash
                .as_deref()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| {
                    "Security Fail-Closed: Production IPC session validation requires requester binary hash."
                        .to_string()
                })?;
            if obs_hash != req_hash {
                return Err(
                    "Security Fail-Closed: Observed binary hash does not match requester binary hash."
                        .to_string(),
                );
            }
        }

        let session = session_manager
            .validate_session(session_id, validation_ctx)
            .map_err(|e| {
                format!(
                    "Security Fail-Closed: Agent session authentication failed ({:?}).",
                    e
                )
            })?;

        if session.identity.pid != observed_peer_pid || session.identity.pid != req.requester.pid {
            return Err(
                "Security Fail-Closed: Authenticated session PID does not match verified peer PID."
                    .to_string(),
            );
        }

        if require_production_attestation {
            let stored_hash = session
                .identity
                .binary_hash
                .as_deref()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| {
                    "Security Fail-Closed: Production session record is missing stored binary hash."
                        .to_string()
                })?;
            if validation_ctx.observed_binary_hash.as_deref() != Some(stored_hash) {
                return Err(
                    "Security Fail-Closed: Observed binary hash does not match stored session binary hash."
                        .to_string(),
                );
            }
        }

        Ok(Self::compute_session_binding_digest(session.session_id()))
    }

    /// Validates an agent session through `AgentSessionManager` bound to a kernel-verified
    /// `validation_ctx.observed_peer_pid` and `req.requester`, returning a full 256-bit
    /// domain-separated session-binding digest.
    pub fn authenticate_session_fingerprint(
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        req: &OperationRequest,
        validation_ctx: &crate::agent_session::SessionValidationContext,
    ) -> Result<String, String> {
        Self::authenticate_session_fingerprint_with_policy(
            session_manager,
            candidate_session_id,
            req,
            validation_ctx,
            false,
        )
    }

    /// Issues a single-use approval challenge bound to the exact `v3` payload fingerprint
    /// and a session verified through `AgentSessionManager`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_authenticated_payload_challenge(
        &self,
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        validation_ctx: &crate::agent_session::SessionValidationContext,
        req: &OperationRequest,
        payload: &GitHubCreateIssuePayload,
        ttl_secs: Option<u64>,
    ) -> Result<ApprovalChallenge, String> {
        Self::validate_request_payload_consistency(req, payload)?;
        let session_fp = Self::authenticate_session_fingerprint(
            session_manager,
            candidate_session_id,
            req,
            validation_ctx,
        )?;
        self.issue_payload_challenge(req, Some(&session_fp), payload, ttl_secs)
    }

    /// Consumes a single-use approval token bound to the exact `v3` payload fingerprint
    /// and a session verified through `AgentSessionManager`.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_authenticated_payload_approval(
        &self,
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        validation_ctx: &crate::agent_session::SessionValidationContext,
        req: &OperationRequest,
        payload: &GitHubCreateIssuePayload,
        token: &ApprovalToken,
    ) -> Result<(), String> {
        Self::validate_request_payload_consistency(req, payload)?;
        let session_fp = Self::authenticate_session_fingerprint(
            session_manager,
            candidate_session_id,
            req,
            validation_ctx,
        )?;
        self.consume_payload_approval(req, Some(&session_fp), payload, token)
    }

    /// Issues a single-use approval challenge bound to the exact `v3` payload fingerprint.
    /// Never includes raw credentials in the prompt.
    pub fn issue_payload_challenge(
        &self,
        req: &OperationRequest,
        session_id: Option<&str>,
        payload: &GitHubCreateIssuePayload,
        ttl_secs: Option<u64>,
    ) -> Result<ApprovalChallenge, String> {
        Self::validate_request_payload_consistency(req, payload)?;
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let nonce: String = raw.iter().map(|b| format!("{:02x}", b)).collect();
        let ttl = ttl_secs.unwrap_or_else(Self::configured_ttl_secs);
        let expires = Self::now_secs().saturating_add(ttl);
        let fp = Self::compute_request_fingerprint_v3(req, session_id, payload);
        let payload_digest = payload.canonical_payload_digest();
        let prompt = format!(
            "Approve '{}' (PID {}) to perform '{}' on '{}' using credential '{}' (payload_sha256={})? (expires in {}s)",
            req.requester.executable_name,
            req.requester.pid,
            req.operation.as_str(),
            payload.canonical_repository(),
            req.credential_name,
            &payload_digest[..12],
            ttl
        );
        Ok(ApprovalChallenge {
            nonce,
            request_fingerprint: fp,
            expires_at_epoch_secs: expires,
            prompt,
        })
    }

    /// Consumes a single-use approval token bound to the exact `v3` payload fingerprint.
    /// Enforces TTL, HMAC signature verification, exact fingerprint match, and persistent
    /// cross-process replay rejection.
    pub fn consume_payload_approval(
        &self,
        req: &OperationRequest,
        session_id: Option<&str>,
        payload: &GitHubCreateIssuePayload,
        token: &ApprovalToken,
    ) -> Result<(), String> {
        Self::validate_request_payload_consistency(req, payload)?;
        let now = Self::now_secs();
        if now > token.expires_at_epoch_secs {
            return Err("Approval token has expired.".to_string());
        }
        Self::verify_token_signature(token)?;
        let expected_fp = Self::compute_request_fingerprint_v3(req, session_id, payload);
        if token.request_fingerprint != expected_fp {
            return Err(
                "Approval token does not match this exact request and payload.".to_string(),
            );
        }
        {
            let consumed = self
                .consumed_nonces
                .lock()
                .map_err(|_| "Approval nonce store mutex poisoned".to_string())?;
            if consumed.contains(&token.nonce) {
                return Err("Approval token replay detected (already consumed).".to_string());
            }
        }
        Self::record_consumed_nonce_persistent(&token.nonce, token.expires_at_epoch_secs, now)?;
        let mut consumed = self
            .consumed_nonces
            .lock()
            .map_err(|_| "Approval nonce store mutex poisoned".to_string())?;
        consumed.insert(token.nonce.clone());
        Ok(())
    }
}

/// The Local Security Broker
pub struct SecurityBroker {
    pub policy_engine: Arc<RwLock<PolicyEngine>>,
    pub audit_ledger: Arc<Mutex<AuditLedger>>,
    pub approval_manager: Arc<ApprovalManager>,
}

impl Default for SecurityBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityBroker {
    /// Initializes a new SecurityBroker safely; fails closed if existing audit ledger is corrupted
    pub fn try_new() -> Result<Self, String> {
        let policy_engine = Arc::new(RwLock::new(PolicyEngine::default()));

        let audit_path = AuditLedger::get_default_path();
        let ledger = if audit_path.exists() {
            AuditLedger::load(None).map_err(|e| {
                format!(
                    "Security Fail-Closed: Existing audit ledger is corrupted or tampered ({}). Refusing to start broker.",
                    e
                )
            })?
        } else {
            AuditLedger::new()
        };

        Ok(Self {
            policy_engine,
            audit_ledger: Arc::new(Mutex::new(ledger)),
            approval_manager: Arc::new(ApprovalManager::default()),
        })
    }

    /// Initializes a new SecurityBroker instance loading policy and audit ledger
    pub fn new() -> Self {
        Self::try_new().unwrap_or_else(|e| {
            eprintln!("CRITICAL SECURITY REFUSAL: {}", e);
            panic!("{}", e);
        })
    }

    fn record_and_persist(
        &self,
        req: &OperationRequest,
        decision: &AuthorizationDecision,
    ) -> Result<u64, String> {
        let rec = AuditLedger::append_decision_atomic(req, decision, None)?;
        let seq = rec.sequence_number;
        if let Ok(mut ledger) = self.audit_ledger.lock() {
            ledger.records.push(rec);
        }
        Ok(seq)
    }

    fn authorize_with_sequence(&self, req: &OperationRequest) -> (AuthorizationDecision, u64) {
        let decision = match self.policy_engine.read() {
            Ok(engine) => engine.evaluate(req),
            Err(_) => {
                return (
                    AuthorizationDecision::Deny {
                        reason: "Security Fail-Closed: Policy engine lock poisoned.".to_string(),
                    },
                    0,
                );
            }
        };

        match self.record_and_persist(req, &decision) {
            Ok(seq) => (decision, seq),
            Err(e) => (
                AuthorizationDecision::Deny {
                    reason: format!(
                        "Security Fail-Closed: Failed to record audit log ({}). Access denied.",
                        e
                    ),
                },
                0,
            ),
        }
    }

    /// Evaluates an OperationRequest, records it to the tamper-evident audit ledger, and returns the decision
    pub fn authorize(&self, req: &OperationRequest) -> AuthorizationDecision {
        self.authorize_with_sequence(req).0
    }

    /// Evaluates an OperationRequest with an optional single-use, request-bound ApprovalToken.
    pub fn authorize_with_approval(
        &self,
        req: &OperationRequest,
        approval: Option<&ApprovalToken>,
    ) -> AuthorizationDecision {
        let raw_decision = match self.policy_engine.read() {
            Ok(engine) => engine.evaluate(req),
            Err(_) => {
                return AuthorizationDecision::Deny {
                    reason: "Security Fail-Closed: Policy engine lock poisoned.".to_string(),
                };
            }
        };

        let final_decision = match raw_decision {
            AuthorizationDecision::RequireHumanApproval { .. } => match approval {
                Some(tok) => match self.approval_manager.consume_approval(req, tok) {
                    Ok(()) => {
                        if req.requester.requester_type == RequesterType::HumanInteractive {
                            AuthorizationDecision::AllowRaw
                        } else {
                            AuthorizationDecision::AllowDelegated
                        }
                    }
                    Err(err) => AuthorizationDecision::Deny {
                        reason: format!("Approval rejected: {}", err),
                    },
                },
                None => raw_decision,
            },
            other => other,
        };

        if let Err(e) = self.record_and_persist(req, &final_decision) {
            return AuthorizationDecision::Deny {
                reason: format!(
                    "Security Fail-Closed: Failed to record audit log ({}). Access denied.",
                    e
                ),
            };
        }

        final_decision
    }

    /// Centralized control-plane authorization for local CLI secret-access entry points
    /// (`vault get`, `vault run`, `ghost virtualize`).
    pub fn authorize_local_secret_access(
        op: OperationType,
        credential_name: &str,
        target_resource: &str,
        is_interactive_tty: bool,
    ) -> Result<AuthorizationDecision, String> {
        let my_pid = std::process::id();
        let parent_pid = crate::identity::get_parent_pid(my_pid).unwrap_or(my_pid);
        let caller = IdentityContext::from_pid_with_tty(parent_pid, is_interactive_tty)
            .or_else(|_| IdentityContext::from_pid_with_tty(my_pid, is_interactive_tty))?;

        let broker = Self::try_new()?;
        let req = OperationRequest::new(caller, credential_name, op, target_resource);
        let decision = broker.authorize(&req);
        if decision.is_allowed() {
            Ok(decision)
        } else {
            match decision {
                AuthorizationDecision::Deny { reason } => Err(reason),
                AuthorizationDecision::RequireHumanApproval { prompt, .. } => Err(prompt),
                _ => unreachable!(),
            }
        }
    }

    /// Authorization gate for `vault run` environment injection.
    ///
    /// Policy (fail-closed):
    /// - `Tier0Blocked` is always denied (even with `--allow-env-injection`).
    /// - `Tier1Restricted` is denied by default unless `allow_env_injection` is explicitly `true`
    ///   for this invocation (TTY presence alone is NOT sufficient approval).
    /// - Higher trusted tiers follow existing policy rules without broadening permissions.
    pub fn authorize_local_env_injection(
        credential_name: &str,
        target_resource: &str,
        is_interactive_tty: bool,
        allow_env_injection: bool,
    ) -> Result<(AuthorizationDecision, crate::identity::TrustTier), String> {
        let my_pid = std::process::id();
        let parent_pid = crate::identity::get_parent_pid(my_pid).unwrap_or(my_pid);
        let caller = IdentityContext::from_pid_with_tty(parent_pid, is_interactive_tty)
            .or_else(|_| IdentityContext::from_pid_with_tty(my_pid, is_interactive_tty))?;
        let caller_tier = caller.trust_tier;
        let caller_exe = caller.executable_name.clone();

        let broker = Self::try_new()?;
        let req = OperationRequest::new(
            caller,
            credential_name,
            OperationType::DelegatedProcessExec,
            target_resource,
        );
        let decision = broker.authorize(&req);
        Self::enforce_env_injection_policy(
            decision,
            caller_tier,
            &caller_exe,
            credential_name,
            target_resource,
            allow_env_injection,
        )
    }

    /// Pure policy check separating decision evaluation from OS PID resolution for deterministic tests.
    pub fn enforce_env_injection_policy(
        decision: AuthorizationDecision,
        caller_tier: crate::identity::TrustTier,
        caller_exe: &str,
        credential_name: &str,
        target_resource: &str,
        allow_env_injection: bool,
    ) -> Result<(AuthorizationDecision, crate::identity::TrustTier), String> {
        if !decision.is_allowed() {
            return match decision {
                AuthorizationDecision::Deny { reason } => Err(reason),
                AuthorizationDecision::RequireHumanApproval { prompt, .. } => Err(prompt),
                _ => Err("Denied by authorization policy.".to_string()),
            };
        }

        if caller_tier == crate::identity::TrustTier::Tier0Blocked {
            return Err(format!(
                "Tier0Blocked caller '{}' is never permitted to inject credentials.",
                caller_exe
            ));
        }

        if caller_tier == crate::identity::TrustTier::Tier1Restricted && !allow_env_injection {
            return Err(format!(
                "Environment injection denied for calling parent process '{}' (Tier1Restricted, default-deny). \
                 Policy evaluates the calling parent process, not only '{}'. \
                 Re-run with '--allow-env-injection' to explicitly grant '{}' and its descendants access to '{}'. \
                 Note: 'vault run' is environment injection, NOT process isolation; for AI agents, prefer broker-mediated execute_delegated_call.",
                caller_exe, target_resource, target_resource, credential_name
            ));
        }

        Ok((decision, caller_tier))
    }

    /// Fail-closed authorization contract for the typed `github:create_issue` secretless executor.
    ///
    /// Unlike generic local operations, `github:create_issue` must **never** expose raw credentials
    /// or honor `AuthorizationDecision::AllowRaw`, regardless of caller role or trust tier
    /// (including `HumanInteractive` / `Tier3Privileged`).
    pub fn enforce_secretless_create_issue_decision(
        decision: AuthorizationDecision,
    ) -> Result<(), String> {
        match decision {
            AuthorizationDecision::AllowDelegated => Ok(()),
            AuthorizationDecision::AllowRaw => Err(
                "Security Fail-Closed: github:create_issue is strictly secretless and never permits raw credential exposure (AllowRaw rejected)."
                    .to_string(),
            ),
            AuthorizationDecision::RequireHumanApproval { prompt, .. } => Err(format!(
                "Operation suspended: Human approval required ('{}').",
                prompt
            )),
            AuthorizationDecision::Deny { reason } => Err(format!("Access Denied: {}", reason)),
        }
    }

    fn scrub_secret_text(text: &str, secret_value: &str) -> (String, usize) {
        let mut out = text.to_string();
        let mut count = 0usize;
        if !secret_value.is_empty() && out.contains(secret_value) {
            out = out.replace(secret_value, "[DELEGATED_SECRET_MASKED]");
            count += 1;
        }
        let engine = crate::SecretGuardEngine::new();
        let scanned = engine.scan_and_sanitize(&out);
        if scanned.has_secret {
            out = scanned.sanitized_text;
            count += 1;
        }
        (out, count)
    }

    /// Executes the narrowly scoped `github:create_issue` secretless operation.
    ///
    /// Security invariants enforced unconditionally:
    /// - Production attestation (`require_production_attestation = true`) with no fallback.
    /// - Fixed `https://api.github.com/repos/{owner}/{repo}/issues` destination only.
    /// - Outbound secret detection on `title` and `body` **blocks** (never silently redacts).
    /// - Policy must resolve to `AllowDelegated` (via single-use, payload-bound `v3` approval
    ///   when required); `AllowRaw` is always rejected.
    /// - Token is retrieved solely from the vault into `Zeroizing<String>`, written to an
    ///   owner-only `ZeroizingTempConfigFile` for `curl --config`, and never placed in argv/env/logs.
    /// - Response is capped at `MAX_GITHUB_ISSUE_RESPONSE_BYTES` (256 KiB), scrubbed, and
    ///   strictly projected to allowlisted fields.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_github_create_issue(
        &self,
        caller: IdentityContext,
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        validation_ctx: &crate::agent_session::SessionValidationContext,
        credential_name: &str,
        payload: &GitHubCreateIssuePayload,
        approval: Option<&ApprovalToken>,
    ) -> Result<GitHubCreateIssueResponse, String> {
        self.execute_github_create_issue_inner(
            caller,
            session_manager,
            candidate_session_id,
            validation_ctx,
            credential_name,
            payload,
            approval,
            None,
            |target_url, secret_value, json_body| {
                // DNS resolution and destination pinning run ONLY after authentication,
                // outbound secret blocking, policy, approval, and pre-execution audit succeed.
                let dest = validate_url_and_destination(target_url)?;
                if !dest.host.eq_ignore_ascii_case("api.github.com") {
                    return Err(
                        "Security Fail-Closed: github:create_issue destination host must be api.github.com."
                            .to_string(),
                    );
                }
                Self::dispatch_protected_github_issue_post(
                    target_url,
                    &dest,
                    secret_value,
                    json_body,
                )
            },
        )
    }

    fn dispatch_protected_github_issue_post(
        url: &str,
        dest: &ValidatedDestination,
        secret_value: &str,
        json_body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        use std::io::{Read, Write};

        let sanitized_url = url
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(['\r', '\n'], "");
        let sanitized_auth = format!("Authorization: token {}", secret_value)
            .replace('\\', "\\\\")
            .replace('"', "\\\"");

        let mut cfg_content = format!(
            "url = \"{}\"\n\
             header = \"{}\"\n\
             header = \"Accept: application/vnd.github+json\"\n\
             header = \"Content-Type: application/json\"\n\
             header = \"X-GitHub-Api-Version: 2022-11-28\"\n\
             header = \"User-Agent: SecretGuard-Security-Broker/1.0\"\n",
            sanitized_url, sanitized_auth
        )
        .into_bytes();
        let cfg_guard = ZeroizingTempConfigFile::create(&cfg_content)?;
        crate::vault::volatile_zeroize(&mut cfg_content);

        let curl_bin = get_secure_curl_binary_path()?;
        let mut curl_cmd = std::process::Command::new(curl_bin);
        curl_cmd.args([
            "-q",
            "-s",
            "-w",
            "\n%{http_code}",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "0",
            "--max-time",
            "15",
            "-X",
            "POST",
        ]);
        curl_cmd
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env_remove("CURL_HOME");

        if let Some(ip) = dest.pinned_ip {
            curl_cmd
                .arg("--resolve")
                .arg(format!("{}:{}:{}", dest.host, dest.port, ip));
        }

        // Sensitive config via owner-only temp file; non-secret JSON body via stdin.
        curl_cmd
            .arg("--config")
            .arg(cfg_guard.path())
            .args(["--data-binary", "@-"]);

        let mut child = ChildReapGuard::new(
            curl_cmd
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| format!("Delegated GitHub dispatch error (spawning curl): {}", e))?,
        );

        if let Some(mut stdin) = child.take_stdin() {
            stdin.write_all(json_body).map_err(|e| {
                format!(
                    "Security Fail-Closed: Failed writing JSON body to curl stdin: {}",
                    e
                )
            })?;
            stdin.flush().map_err(|e| {
                format!(
                    "Security Fail-Closed: Failed flushing JSON body to curl stdin: {}",
                    e
                )
            })?;
            drop(stdin);
        }

        let mut stdout_handle = child
            .take_stdout()
            .ok_or_else(|| "Failed to capture curl stdout stream".to_string())?;
        let mut stderr_handle = child
            .take_stderr()
            .ok_or_else(|| "Failed to capture curl stderr stream".to_string())?;

        // Drain stderr concurrently so curl cannot deadlock on a full OS pipe buffer.
        // Store at most 64 KiB while continuing to drain and discard excess bytes.
        const MAX_STDERR_STORE_BYTES: usize = 64 * 1024;
        let stderr_thread = std::thread::spawn(move || {
            let mut stored = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stderr_handle.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = MAX_STDERR_STORE_BYTES.saturating_sub(stored.len());
                        if remaining > 0 {
                            stored.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                    Err(_) => break,
                }
            }
            stored
        });

        // Allow up to 16 extra bytes for the `\n%{http_code}` status trailer; exact body cap
        // is enforced after separating the trailer below.
        let max_raw_stream_bytes = MAX_GITHUB_ISSUE_RESPONSE_BYTES + 16;
        let mut stdout_bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = match stdout_handle.read(&mut chunk) {
                Ok(n) => n,
                Err(e) => {
                    child.kill_and_reap();
                    let _ = stderr_thread.join();
                    return Err(format!("Failed reading curl stdout: {}", e));
                }
            };
            if n == 0 {
                break;
            }
            stdout_bytes.extend_from_slice(&chunk[..n]);
            if stdout_bytes.len() > max_raw_stream_bytes {
                child.kill_and_reap();
                let _ = stderr_thread.join();
                return Err(format!(
                    "Security Violation: GitHub issue response exceeded {} bytes.",
                    MAX_GITHUB_ISSUE_RESPONSE_BYTES
                ));
            }
        }

        let stderr_bytes = stderr_thread.join().unwrap_or_default();

        let status = child
            .wait()
            .map_err(|e| format!("Delegated GitHub dispatch error (waiting for curl): {}", e))?;
        drop(cfg_guard);

        if !status.success() {
            let stderr_raw = String::from_utf8_lossy(&stderr_bytes);
            let (scrubbed_err, _) = Self::scrub_secret_text(stderr_raw.trim(), secret_value);
            return Err(format!(
                "Delegated GitHub request failed (curl exit code {:?}): {}",
                status.code(),
                scrubbed_err
            ));
        }

        let text = String::from_utf8_lossy(&stdout_bytes).to_string();
        if let Some(last_newline) = text.rfind('\n') {
            let body = text.as_bytes()[..last_newline].to_vec();
            if body.len() > MAX_GITHUB_ISSUE_RESPONSE_BYTES {
                return Err(format!(
                    "Security Violation: GitHub issue response exceeded {} bytes.",
                    MAX_GITHUB_ISSUE_RESPONSE_BYTES
                ));
            }
            let code_str = text[last_newline + 1..].trim();
            let code = code_str
                .parse::<u16>()
                .map_err(|_| "Failed to parse HTTP status code from curl response".to_string())?;
            Ok((code, body))
        } else {
            Err("Malformed curl output: missing HTTP status code trailer".to_string())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_github_create_issue_inner<F>(
        &self,
        caller: IdentityContext,
        session_manager: &crate::agent_session::AgentSessionManager,
        candidate_session_id: Option<&str>,
        validation_ctx: &crate::agent_session::SessionValidationContext,
        credential_name: &str,
        payload: &GitHubCreateIssuePayload,
        approval: Option<&ApprovalToken>,
        secret_override_for_test: Option<&str>,
        transport: F,
    ) -> Result<GitHubCreateIssueResponse, String>
    where
        F: FnOnce(&str, &str, &[u8]) -> Result<(u16, Vec<u8>), String>,
    {
        struct VolatileSecretString(String);
        impl std::ops::Deref for VolatileSecretString {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }
        impl Drop for VolatileSecretString {
            fn drop(&mut self) {
                unsafe {
                    crate::vault::volatile_zeroize(self.0.as_bytes_mut());
                }
            }
        }

        // 1. Validate payload strictly and reject quarantined credentials up front.
        payload.validate()?;
        if credential_name.starts_with("QUARANTINED_") {
            return Err(format!(
                "Security Circuit-Breaker: Credential '{}' is in QUARANTINED state and permanently blocked from use.",
                credential_name
            ));
        }

        // 2. Construct fixed canonical endpoint & request internally (no caller URL/method/headers).
        let url = payload.canonical_endpoint_url()?;
        let mut req = OperationRequest::new(
            caller,
            credential_name,
            OperationType::GitHubCreateIssue,
            &url,
        );
        req.repository = Some(payload.canonical_repository());
        ApprovalManager::validate_request_payload_consistency(&req, payload)?;

        // 3. Mandatory production attestation (hardcoded `true`, no fallback).
        let session_fp = ApprovalManager::authenticate_session_fingerprint_with_policy(
            session_manager,
            candidate_session_id,
            &req,
            validation_ctx,
            true,
        )?;

        // 4. Outbound secret detection: BLOCK on any detected secret (never silently redact).
        let scanner = crate::SecretGuardEngine::new();
        if scanner.scan_and_sanitize(&payload.title).has_secret {
            return Err(
                "Security Fail-Closed: Detected secret material in GitHub issue title. Request blocked."
                    .to_string(),
            );
        }
        if scanner.scan_and_sanitize(&payload.body).has_secret {
            return Err(
                "Security Fail-Closed: Detected secret material in GitHub issue body. Request blocked."
                    .to_string(),
            );
        }

        // 5. Evaluate policy and require single-use payload-bound v3 approval when required.
        let raw_decision = match self.policy_engine.read() {
            Ok(engine) => engine.evaluate(&req),
            Err(_) => {
                return Err("Security Fail-Closed: Policy engine lock poisoned.".to_string());
            }
        };

        let final_decision = match raw_decision {
            AuthorizationDecision::RequireHumanApproval { prompt, risk_level } => {
                match approval {
                    Some(tok) => {
                        match self.approval_manager.consume_payload_approval(
                            &req,
                            Some(&session_fp),
                            payload,
                            tok,
                        ) {
                            Ok(()) => AuthorizationDecision::AllowDelegated,
                            Err(err) => AuthorizationDecision::Deny {
                                reason: format!("Approval rejected: {}", err),
                            },
                        }
                    }
                    None => AuthorizationDecision::RequireHumanApproval { prompt, risk_level },
                }
            }
            other => other,
        };

        // 6. Fail-closed secretless decision gate: strictly AllowDelegated only (never AllowRaw).
        let decision_gate = Self::enforce_secretless_create_issue_decision(final_decision.clone());
        let audit_seq = self.record_and_persist(&req, &final_decision)?;
        decision_gate?;

        // 7. Retrieve credential strictly in-memory inside VolatileSecretString (zeroized on drop).
        let secret_value: VolatileSecretString = if let Some(test_secret) = secret_override_for_test
        {
            VolatileSecretString(test_secret.to_string())
        } else {
            let vault = crate::vault::load_vault(None)
                .map_err(|e| format!("Security Broker failed to load vault: {}", e))?;
            let raw = vault.secrets.get(credential_name).cloned().ok_or_else(|| {
                format!(
                    "Security Broker: Credential '{}' not found in vault.",
                    credential_name
                )
            })?;
            VolatileSecretString(raw)
        };

        if secret_value.starts_with("[QUARANTINED_BLOCKED") {
            return Err(format!(
                "Security Circuit-Breaker: Credential '{}' is in QUARANTINED state and permanently blocked from use.",
                credential_name
            ));
        }
        if secret_value.contains('\r') || secret_value.contains('\n') || secret_value.contains('\0')
        {
            return Err(
                "Security Violation: Secret credential contains invalid newline or null characters (Header Injection Prevention)."
                    .to_string(),
            );
        }

        // 8. Serialize strictly allowlisted v1 JSON payload (no labels/assignees).
        let json_body = serde_json::to_vec(&serde_json::json!({
            "title": payload.title,
            "body": payload.body,
        }))
        .map_err(|e| format!("Failed to serialize GitHub issue payload: {}", e))?;

        let payload_sha256 = payload.canonical_payload_digest();
        let record_outcome =
            |outcome: &crate::audit::ExecutionOutcomeRecord| -> Result<u64, String> {
                let rec = AuditLedger::append_execution_outcome_atomic(&req, outcome, None)?;
                let seq = rec.sequence_number;
                if let Ok(mut ledger) = self.audit_ledger.lock() {
                    ledger.records.push(rec);
                }
                Ok(seq)
            };

        // 9. Execute protected transport.
        let (status_code, raw_body) = match transport(&url, &secret_value, &json_body) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                    pre_execution_sequence: audit_seq,
                    payload_sha256,
                    http_status: None,
                    issue_number: None,
                    html_url: None,
                    scrubbed_tokens_count: 0,
                    succeeded: false,
                    error_class: Some("transport_error".to_string()),
                });
                return Err(err);
            }
        };
        if raw_body.len() > MAX_GITHUB_ISSUE_RESPONSE_BYTES {
            let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                pre_execution_sequence: audit_seq,
                payload_sha256,
                http_status: Some(status_code),
                issue_number: None,
                html_url: None,
                scrubbed_tokens_count: 0,
                succeeded: false,
                error_class: Some("response_oversized".to_string()),
            });
            return Err(format!(
                "Security Violation: GitHub issue response exceeded {} bytes.",
                MAX_GITHUB_ISSUE_RESPONSE_BYTES
            ));
        }

        // 10. Scrub response against exact secret and scanner patterns.
        let body_text = String::from_utf8_lossy(&raw_body);
        let (scrubbed_body, scrubbed_tokens_count) =
            Self::scrub_secret_text(&body_text, &secret_value);

        if !(200..300).contains(&status_code) {
            let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                pre_execution_sequence: audit_seq,
                payload_sha256,
                http_status: Some(status_code),
                issue_number: None,
                html_url: None,
                scrubbed_tokens_count,
                succeeded: false,
                error_class: Some("http_error".to_string()),
            });
            let excerpt: String = scrubbed_body.chars().take(256).collect();
            return Err(format!(
                "GitHub create_issue failed with HTTP {}: {}",
                status_code, excerpt
            ));
        }

        // 11. Strict JSON projection (allowlisted fields only).
        let parsed: serde_json::Value = match serde_json::from_str(&scrubbed_body) {
            Ok(v) => v,
            Err(_) => {
                let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                    pre_execution_sequence: audit_seq,
                    payload_sha256,
                    http_status: Some(status_code),
                    issue_number: None,
                    html_url: None,
                    scrubbed_tokens_count,
                    succeeded: false,
                    error_class: Some("malformed_json".to_string()),
                });
                return Err(
                    "Security Fail-Closed: Malformed JSON response from GitHub API.".to_string(),
                );
            }
        };
        let issue_number = match parsed.get("number").and_then(serde_json::Value::as_u64) {
            Some(n) => n,
            None => {
                let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                    pre_execution_sequence: audit_seq,
                    payload_sha256,
                    http_status: Some(status_code),
                    issue_number: None,
                    html_url: None,
                    scrubbed_tokens_count,
                    succeeded: false,
                    error_class: Some("missing_issue_number".to_string()),
                });
                return Err(
                    "Security Fail-Closed: GitHub issue response missing integer 'number'."
                        .to_string(),
                );
            }
        };
        let html_url = match parsed.get("html_url").and_then(serde_json::Value::as_str) {
            Some(u) => u.to_string(),
            None => {
                let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                    pre_execution_sequence: audit_seq,
                    payload_sha256,
                    http_status: Some(status_code),
                    issue_number: Some(issue_number),
                    html_url: None,
                    scrubbed_tokens_count,
                    succeeded: false,
                    error_class: Some("missing_html_url".to_string()),
                });
                return Err(
                    "Security Fail-Closed: GitHub issue response missing string 'html_url'."
                        .to_string(),
                );
            }
        };
        let state = match parsed.get("state").and_then(serde_json::Value::as_str) {
            Some(s) => s.to_string(),
            None => {
                let _ = record_outcome(&crate::audit::ExecutionOutcomeRecord {
                    pre_execution_sequence: audit_seq,
                    payload_sha256,
                    http_status: Some(status_code),
                    issue_number: Some(issue_number),
                    html_url: Some(html_url),
                    scrubbed_tokens_count,
                    succeeded: false,
                    error_class: Some("missing_state".to_string()),
                });
                return Err(
                    "Security Fail-Closed: GitHub issue response missing string 'state'."
                        .to_string(),
                );
            }
        };

        // 12. Persist post-execution outcome audit record.
        // CRITICAL: Never automatically retry if remote 2xx succeeded and outcome audit fails,
        // because the issue may already exist on GitHub.
        let outcome_audit_sequence = record_outcome(&crate::audit::ExecutionOutcomeRecord {
            pre_execution_sequence: audit_seq,
            payload_sha256,
            http_status: Some(status_code),
            issue_number: Some(issue_number),
            html_url: Some(html_url.clone()),
            scrubbed_tokens_count,
            succeeded: true,
            error_class: None,
        })
        .map_err(|e| {
            format!(
                "OUTCOME_AUDIT_FAILED: Remote GitHub issue creation may have already succeeded (HTTP {}, issue #{}), but post-execution audit persistence failed ({}). Do NOT retry automatically to avoid duplicate issues.",
                status_code, issue_number, e
            )
        })?;

        Ok(GitHubCreateIssueResponse {
            status_code,
            issue_number,
            html_url,
            state,
            scrubbed_tokens_count,
            audit_sequence: audit_seq,
            outcome_audit_sequence,
        })
    }

    /// Safely executes an HTTP operation on behalf of the caller without returning raw tokens
    pub fn execute_delegated_call(
        &self,
        req: &OperationRequest,
        mock_secret_provider: Option<&str>,
    ) -> Result<DelegatedResponse, String> {
        // 0. Quarantined Credential Fast Circuit-Breaker:
        // Quarantined tokens are permanently blocked from any operation or network lookup
        if req.credential_name.starts_with("QUARANTINED_") {
            return Err(format!(
                "Security Circuit-Breaker: Credential '{}' is in QUARANTINED state and permanently blocked from use.",
                req.credential_name
            ));
        }

        // 1. Strict URL and SSRF validation with DNS pinning info
        let url = &req.target_resource;
        let is_mock_call = mock_secret_provider.is_some()
            || url.starts_with("mock://")
            || url.starts_with("test://");
        let dest = validate_destination_internal(url, is_mock_call)?;

        let is_http = url.starts_with("https://")
            || url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost");
        let is_mock_test = dest.is_mock;

        // 2. Authorize via policy engine and audit ledger, preserving exact per-call audit sequence
        let (decision, audit_seq) = self.authorize_with_sequence(req);

        match decision {
            AuthorizationDecision::AllowDelegated => {
                // Fetch the actual credential securely in-memory
                let secret_value = if let Some(mock) = mock_secret_provider {
                    mock.to_string()
                } else if is_mock_test {
                    "SG_MOCK_TEST_SECRET".to_string()
                } else {
                    let vault = crate::vault::load_vault(None)
                        .map_err(|e| format!("Security Broker failed to load vault: {}", e))?;
                    vault
                        .secrets
                        .get(&req.credential_name)
                        .cloned()
                        .ok_or_else(|| {
                            format!(
                                "Security Broker: Credential '{}' not found in vault.",
                                req.credential_name
                            )
                        })?
                };

                if secret_value.starts_with("[QUARANTINED_BLOCKED") {
                    return Err(format!(
                        "Security Circuit-Breaker: Credential '{}' is in QUARANTINED state and permanently blocked from use.",
                        req.credential_name
                    ));
                }

                // Security: Reject control characters that could facilitate HTTP header injection or config corruption
                if secret_value.contains('\r')
                    || secret_value.contains('\n')
                    || secret_value.contains('\0')
                {
                    return Err(
                        "Security Violation: Secret credential contains invalid newline or null characters (Header Injection Prevention)."
                            .to_string(),
                    );
                }

                // 3. Dispatch genuine delegated HTTP call (or mock test harness if mock URL)
                let (raw_status, raw_body) = if is_http && mock_secret_provider.is_none() {
                    let auth_header = if req.credential_name.to_uppercase().contains("GITHUB") {
                        format!("Authorization: token {}", secret_value)
                    } else {
                        format!("Authorization: Bearer {}", secret_value)
                    };

                    let method = req.operation.as_str();

                    // Security: Pass sensitive headers over child stdin pipe using curl's --config -
                    // This ensures secrets NEVER appear in command line arguments or /proc/<pid>/cmdline.
                    // -q MUST be the first argument to disable loading ~/.curlrc or system curl config files.
                    // --noproxy "*" and stripping proxy env vars prevents proxy interception or redirection.
                    // Pre-populate curl's DNS cache using --resolve to eliminate DNS rebinding TOCTOU window.
                    let curl_bin = get_secure_curl_binary_path()?;
                    let mut curl_cmd = std::process::Command::new(curl_bin);
                    curl_cmd.args([
                        "-q",
                        "-s",
                        "-w",
                        "\n%{http_code}",
                        "--noproxy",
                        "*",
                        "--proto",
                        "=https",
                        "--proto-redir",
                        "=https",
                        "--max-redirs",
                        "0",
                        "--max-time",
                        "15",
                        "-X",
                        method,
                    ]);

                    curl_cmd
                        .env_remove("HTTP_PROXY")
                        .env_remove("http_proxy")
                        .env_remove("HTTPS_PROXY")
                        .env_remove("https_proxy")
                        .env_remove("ALL_PROXY")
                        .env_remove("all_proxy")
                        .env_remove("CURL_HOME");

                    let resolve_arg = dest
                        .pinned_ip
                        .map(|ip| format!("{}:{}:{}", dest.host, dest.port, ip));
                    if let Some(ref res_arg) = resolve_arg {
                        curl_cmd.arg("--resolve").arg(res_arg);
                    }

                    curl_cmd.args(["--config", "-"]);

                    let mut child = curl_cmd
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .map_err(|e| {
                            format!("Delegated HTTP dispatch error (spawning curl): {}", e)
                        })?;

                    let sanitized_header = auth_header.replace('\\', "\\\\").replace('"', "\\\"");
                    let sanitized_url = url
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace(['\r', '\n'], "");

                    if let Some(mut stdin) = child.stdin.take() {
                        use std::io::Write;
                        stdin
                            .write_all(format!("url = \"{}\"\n", sanitized_url).as_bytes())
                            .map_err(|e| {
                                format!("Security Error: Failed writing URL to curl stdin: {}", e)
                            })?;
                        stdin
                            .write_all(format!("header = \"{}\"\n", sanitized_header).as_bytes())
                            .map_err(|e| {
                                format!(
                                    "Security Error: Failed writing header to curl stdin: {}",
                                    e
                                )
                            })?;
                        stdin
                            .write_all(b"header = \"User-Agent: SecretGuard-Security-Broker/1.0\"\n")
                            .map_err(|e| {
                                format!(
                                    "Security Error: Failed writing User-Agent to curl stdin: {}",
                                    e
                                )
                            })?;
                        stdin.flush().map_err(|e| {
                            format!("Security Error: Failed flushing curl stdin stream: {}", e)
                        })?;
                        // Drop stdin to signal EOF so curl can execute
                        drop(stdin);
                    }

                    // Security: Read stdout boundedly up to 10 MB to prevent memory exhaustion attacks
                    const MAX_DELEGATED_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
                    use std::io::Read;

                    let mut stdout_handle = child
                        .stdout
                        .take()
                        .ok_or_else(|| "Failed to capture child stdout stream".to_string())?;
                    let mut stderr_handle = child
                        .stderr
                        .take()
                        .ok_or_else(|| "Failed to capture child stderr stream".to_string())?;

                    let mut stdout_bytes = Vec::new();
                    let mut chunk = [0u8; 8192];
                    loop {
                        let n = stdout_handle
                            .read(&mut chunk)
                            .map_err(|e| format!("Failed reading curl stdout: {}", e))?;
                        if n == 0 {
                            break;
                        }
                        stdout_bytes.extend_from_slice(&chunk[..n]);
                        if stdout_bytes.len() > MAX_DELEGATED_RESPONSE_BYTES {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(
                                "Security Violation: Delegated response exceeded maximum permitted size of 10 MB (Memory Exhaustion Prevention)."
                                    .to_string(),
                            );
                        }
                    }

                    let mut stderr_bytes = Vec::new();
                    let _ = stderr_handle.read_to_end(&mut stderr_bytes);

                    let status = child
                        .wait()
                        .map_err(|e| {
                            format!("Delegated HTTP dispatch error (waiting for curl): {}", e)
                        })?;

                    if !status.success() {
                        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
                        return Err(format!(
                            "Delegated HTTP request failed (curl exit code {:?}): {}",
                            status.code(),
                            stderr_text.trim()
                        ));
                    }

                    let text = String::from_utf8_lossy(&stdout_bytes).to_string();
                    if let Some(last_newline) = text.rfind('\n') {
                        let body = text.as_bytes()[..last_newline].to_vec();
                        let code_str = text[last_newline + 1..].trim();
                        let code = code_str.parse::<u16>().map_err(|_| {
                            "Failed to parse HTTP status code from curl response".to_string()
                        })?;
                        (code, body)
                    } else {
                        return Err(
                            "Malformed curl output: missing HTTP status code trailer".to_string()
                        );
                    }
                } else {
                    // Offline test harness execution
                    let body_str = format!(
                        r#"{{"status":"ok","delegated_execution":true,"resource":"{}","operation":"{}"}}"#,
                        req.target_resource,
                        req.operation.as_str()
                    );
                    (200, body_str.into_bytes())
                };

                // 4. Scrubbing: Ensure real secret is NEVER reflected back to caller
                let mut body_str = String::from_utf8_lossy(&raw_body).to_string();
                let mut scrubbed_count = 0;
                if body_str.contains(&secret_value) {
                    body_str = body_str.replace(&secret_value, "[DELEGATED_SECRET_MASKED]");
                    scrubbed_count += 1;
                }

                // Inbound scanner layer: sanitize any other leaked keys in response
                let engine = crate::SecretGuardEngine::new();
                let scanned = engine.scan_and_sanitize(&body_str);
                if scanned.has_secret {
                    body_str = scanned.sanitized_text;
                    scrubbed_count += 1;
                }

                Ok(DelegatedResponse {
                    status_code: raw_status,
                    body: body_str.into_bytes(),
                    scrubbed_tokens_count: scrubbed_count,
                    audit_sequence: audit_seq,
                })
            }
            AuthorizationDecision::RequireHumanApproval { prompt, .. } => Err(format!(
                "Operation suspended: Human approval required ('{}').",
                prompt
            )),
            AuthorizationDecision::Deny { reason } => Err(format!("Access Denied: {}", reason)),
            AuthorizationDecision::AllowRaw => Err(
                "Policy mismatch: Operation requested delegated execution but policy returned AllowRaw."
                    .to_string(),
            ),
        }
    }

    /// CLI Handler for `secretguard broker`
    pub fn run_cli(args: &[String]) {
        if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
            eprintln!(
                r#"secretguard broker - Local Zero-Trust Security Broker & Authorization Plane
Coordinates process identity, policy checks, audit logging, and delegated execution.

USAGE:
    secretguard broker <SUBCOMMAND>

SUBCOMMANDS:
    status                 Displays broker status, active policies, and audit stats
    test-auth <ROLE> <OP>  Simulates authorization check for a role and operation
"#
            );
            return;
        }

        let broker = Self::new();
        match args[0].as_str() {
            "status" => {
                let (Ok(policies), Ok(ledger)) =
                    (broker.policy_engine.read(), broker.audit_ledger.lock())
                else {
                    eprintln!("❌ Security Fail-Closed: Broker status lock poisoned.");
                    return;
                };
                println!("🛡️  SecretGuard Local Security Broker Status");
                println!("────────────────────────────────────────────");
                println!("Active Policy Rules:  {}", policies.rules.len());
                for r in &policies.rules {
                    println!("  • \x1b[36m{}\x1b[0m [{}]", r.name, r.id);
                }
                println!("\nAudit Ledger Records: {}", ledger.records.len());
                if let Ok(count) = ledger.verify_integrity() {
                    println!(
                        "Cryptographic Integrity: ✅ Verified ({} records intact)",
                        count
                    );
                } else if ledger.records.is_empty() {
                    println!("Cryptographic Integrity: ℹ️  Ledger initialized (0 events)");
                } else {
                    println!("Cryptographic Integrity: ❌ CORRUPTED OR TAMPERED");
                }
            }
            "test-auth" => {
                let role_arg = args.get(1).map(|s| s.as_str()).unwrap_or("agent");
                let op_arg = args.get(2).map(|s| s.as_str()).unwrap_or("GET");

                let req_type = match role_arg {
                    "human" | "developer" => RequesterType::HumanInteractive,
                    "agent" | "claude" | "aider" => RequesterType::AutonomousAgent,
                    "mcp" => RequesterType::McpServer,
                    _ => RequesterType::UnknownProcess,
                };

                let op_type = match op_arg.to_uppercase().as_str() {
                    "GET" => OperationType::HttpGet,
                    "POST" => OperationType::HttpPost,
                    "PUT" => OperationType::HttpPut,
                    "DELETE" => OperationType::HttpDelete,
                    "RAW" => OperationType::RawCredentialAccess,
                    _ => OperationType::HttpGet,
                };

                let human = IdentityContext::mock("test-caller", req_type, Some("org/repo"), None);
                let req = OperationRequest::new(
                    human,
                    "GITHUB_TOKEN",
                    op_type,
                    "https://api.github.com/repos/org/repo/pulls",
                );
                let decision = broker.authorize(&req);
                println!(
                    "Test Authorization Decision for '{:?}' performing '{}':",
                    req_type, op_arg
                );
                println!("  Result: {:?}", decision);
            }
            _ => {
                eprintln!(
                    "Unknown broker subcommand '{}'. Run 'secretguard broker --help'.",
                    args[0]
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_broker_delegated_execution_scrubs_secret() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir().join(format!("sg_broker_unit_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);

        let broker = SecurityBroker::new();
        let agent = IdentityContext::mock(
            "claude",
            RequesterType::AutonomousAgent,
            Some("org/repo"),
            None,
        );
        let req = OperationRequest::new(
            agent,
            "GITHUB_TOKEN",
            OperationType::HttpGet,
            "https://api.github.com/repos/org/repo/pulls",
        );

        let secret = "sk-test-super-secret-token";
        let res = broker.execute_delegated_call(&req, Some(secret)).unwrap();
        assert_eq!(res.status_code, 200);
        let body_str = String::from_utf8(res.body).unwrap();
        assert!(!body_str.contains(secret));

        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_nonce_lock_guard_normal_cleanup_mismatch_and_reparse_rejection() {
        let base_dir = std::env::temp_dir().join(format!(
            "sg_nonce_guard_unit_{}_{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&base_dir).unwrap();
        let lock_path = base_dir.join("approval_nonces.lock");

        // 1. Normal acquire + release cleans up lock file
        let guard = NonceLockGuard::acquire(&lock_path).unwrap();
        assert!(lock_path.exists());
        guard.release().unwrap();
        assert!(!lock_path.exists());

        // 2. Owner-tag mismatch fails closed and MUST NOT delete another owner's lock file
        let mut mismatch_guard = NonceLockGuard::acquire(&lock_path).unwrap();
        mismatch_guard.owner_tag = "pid=999999\nnonce=wrong\n".to_string();
        let err = mismatch_guard.cleanup().unwrap_err();
        assert!(
            err.contains("ownership mismatch"),
            "expected ownership mismatch error, got: {}",
            err
        );
        assert!(
            lock_path.exists(),
            "lock file belonging to another owner must NOT be deleted"
        );
        let _ = std::fs::remove_file(&lock_path);

        // 3. Reparse-point / symlink at lock_path is rejected fail-closed
        #[cfg(windows)]
        {
            let target_dir = base_dir.join("junction_target");
            std::fs::create_dir_all(&target_dir).unwrap();
            let mklink = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &lock_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output()
                .unwrap();
            if mklink.status.success() {
                let mut rep_guard = NonceLockGuard {
                    file: None,
                    lock_path: lock_path.clone(),
                    owner_tag: "pid=1\nnonce=00\n".to_string(),
                    released: false,
                };
                let err = rep_guard.cleanup().unwrap_err();
                assert!(
                    err.contains("symlink") || err.contains("reparse"),
                    "expected reparse-point rejection, got: {}",
                    err
                );
                let _ = std::fs::remove_dir(&lock_path);
            }
        }

        // 4. Cleanup failure when lock file is exclusively held (Windows) fails closed
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::write(&lock_path, "pid=1\nnonce=00\n").unwrap();
            let _holder = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&lock_path)
                .unwrap();
            let mut held_guard = NonceLockGuard {
                file: None,
                lock_path: lock_path.clone(),
                owner_tag: "pid=1\nnonce=00\n".to_string(),
                released: false,
            };
            let err = held_guard.cleanup().unwrap_err();
            assert!(
                err.contains("Failed to verify") || err.contains("sharing violation"),
                "expected fail-closed cleanup error, got: {}",
                err
            );
            drop(_holder);
        }

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_ssrf_production_and_offline_mock_boundaries() {
        let ssrf_vectors = [
            "https://127.0.0.1/secret",
            "https://10.0.0.1/secret",
            "https://192.168.1.1/secret",
            "https://[::1]/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://service.internal/api",
            "https://printer.local/api",
            "https://localhost/api",
            "https://user@api.github.com/user",
            "https://user%40api.github.com/user",
            "https://api.github.com\\evil/user",
            "https://api.github.com%5cevil/user",
            "https://api.github.com%5Cevil/user",
            "https://0x7f000001/secret",
        ];

        for bad in ssrf_vectors {
            assert!(
                validate_url_and_destination(bad).is_err(),
                "production SSRF validator must reject {}",
                bad
            );
            assert!(
                validate_destination_internal(bad, true).is_err(),
                "offline mock validator must still reject SSRF vector {}",
                bad
            );
        }

        // Production mode fails closed on unresolvable DNS
        assert!(
            validate_url_and_destination("https://nonexistent.invalid/api").is_err(),
            "production mode must fail closed on DNS failure"
        );

        // Offline mock mode permits public/mock destinations without DNS resolution or network I/O
        for mock_ok in [
            "https://api.github.com/repos/org/repo/pulls",
            "https://nonexistent.invalid/offline-mock",
            "mock://api.github.com/test",
            "test://api.github.com/test",
        ] {
            let dest = validate_destination_internal(mock_ok, true)
                .unwrap_or_else(|e| panic!("offline mock should allow {}: {}", mock_ok, e));
            assert!(dest.is_mock);
            assert!(dest.pinned_ip.is_none());
        }
    }

    #[test]
    fn test_enforce_env_injection_policy_option1() {
        use crate::identity::TrustTier;
        let allow = AuthorizationDecision::AllowDelegated;
        let deny = AuthorizationDecision::Deny {
            reason: "denied".into(),
        };
        let approval = AuthorizationDecision::RequireHumanApproval {
            prompt: "approval required".into(),
            risk_level: "High".into(),
        };

        // Tier0Blocked is ALWAYS denied, even with --allow-env-injection
        assert!(SecurityBroker::enforce_env_injection_policy(
            allow.clone(),
            TrustTier::Tier0Blocked,
            "cmd.exe",
            "OPENAI_API_KEY",
            "cmd",
            true
        )
        .is_err());

        // Tier1Restricted is default-DENIED without --allow-env-injection
        let err_t1 = SecurityBroker::enforce_env_injection_policy(
            allow.clone(),
            TrustTier::Tier1Restricted,
            "python.exe",
            "OPENAI_API_KEY",
            "python",
            false,
        )
        .unwrap_err();
        assert!(err_t1.contains("--allow-env-injection"));
        assert!(err_t1.contains("NOT process isolation"));

        // Tier1Restricted is ALLOWED only with explicit --allow-env-injection
        assert!(SecurityBroker::enforce_env_injection_policy(
            allow.clone(),
            TrustTier::Tier1Restricted,
            "python.exe",
            "OPENAI_API_KEY",
            "python",
            true
        )
        .is_ok());

        // Tier3Privileged preserves existing Allow policy
        assert!(SecurityBroker::enforce_env_injection_policy(
            allow.clone(),
            TrustTier::Tier3Privileged,
            "pwsh.exe",
            "OPENAI_API_KEY",
            "cargo",
            false
        )
        .is_ok());

        // Explicit Deny / RequireHumanApproval can never be bypassed by --allow-env-injection
        assert!(SecurityBroker::enforce_env_injection_policy(
            deny,
            TrustTier::Tier1Restricted,
            "python.exe",
            "OPENAI_API_KEY",
            "python",
            true
        )
        .is_err());
        assert!(SecurityBroker::enforce_env_injection_policy(
            approval,
            TrustTier::Tier3Privileged,
            "pwsh.exe",
            "OPENAI_API_KEY",
            "python",
            true
        )
        .is_err());
    }

    fn sample_issue_req_and_payload() -> (OperationRequest, GitHubCreateIssuePayload) {
        let id = IdentityContext::mock(
            "claude",
            RequesterType::AutonomousAgent,
            Some("org/repo"),
            None,
        );
        let payload = GitHubCreateIssuePayload {
            owner: "Org".to_string(),
            repo: "Repo".to_string(),
            title: "Bug: crash on empty config".to_string(),
            body: "Steps to reproduce...".to_string(),
        };
        let url = payload.canonical_endpoint_url().expect("valid url");
        let req = OperationRequest::new(id, "GITHUB_TOKEN", OperationType::GitHubCreateIssue, &url);
        (req, payload)
    }

    #[test]
    fn test_v3_fingerprint_determinism_and_v2_separation() {
        let (req, payload) = sample_issue_req_and_payload();
        let fp1 = ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &payload);
        let fp2 = ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &payload);
        assert_eq!(fp1, fp2);

        // Canonical lowercase owner/repo produces identical v3 fingerprint
        let mut upper_payload = payload.clone();
        upper_payload.owner = "ORG".to_string();
        upper_payload.repo = "REPO".to_string();
        let fp_upper =
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &upper_payload);
        assert_eq!(fp1, fp_upper);

        // v3 is distinct from v2 domain tag
        let v2_fp = ApprovalManager::compute_request_fingerprint(&req);
        assert_ne!(fp1, v2_fp);
        assert_eq!(v2_fp.len(), 64);
        assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn test_v3_fingerprint_binds_payload_repo_identity_session_and_capability() {
        let (req, payload) = sample_issue_req_and_payload();
        let base = ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &payload);

        // Title change
        let mut p_title = payload.clone();
        p_title.title = "Bug: crash on missing config".to_string();
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &p_title)
        );

        // Body change
        let mut p_body = payload.clone();
        p_body.body = "Injected exfiltration body".to_string();
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &p_body)
        );

        // Repository change
        let mut p_repo = payload.clone();
        p_repo.repo = "other-repo".to_string();
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-1"), &p_repo)
        );

        // Session change
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("sess-2"), &payload)
        );
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req, None, &payload)
        );

        // Identity change
        let mut req_id = req.clone();
        req_id.requester.pid += 1;
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req_id, Some("sess-1"), &payload)
        );

        // Capability change
        let mut req_cap = req.clone();
        req_cap.operation = OperationType::HttpPost;
        assert_ne!(
            base,
            ApprovalManager::compute_request_fingerprint_v3(&req_cap, Some("sess-1"), &payload)
        );
    }

    #[test]
    fn test_v3_fingerprint_field_boundary_ambiguity_resistance() {
        let (req, _) = sample_issue_req_and_payload();
        let a = GitHubCreateIssuePayload {
            owner: "org".to_string(),
            repo: "repo".to_string(),
            title: "ab".to_string(),
            body: "c".to_string(),
        };
        let b = GitHubCreateIssuePayload {
            owner: "org".to_string(),
            repo: "repo".to_string(),
            title: "a".to_string(),
            body: "bc".to_string(),
        };
        assert_ne!(a.canonical_payload_digest(), b.canonical_payload_digest());
        assert_ne!(
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("s"), &a),
            ApprovalManager::compute_request_fingerprint_v3(&req, Some("s"), &b)
        );
    }

    #[test]
    fn test_github_create_issue_payload_validation_limits() {
        let (_, mut payload) = sample_issue_req_and_payload();
        assert!(payload.validate().is_ok());

        // Path traversal / delimiter injection rejected
        payload.owner = "../evil".to_string();
        assert!(payload.validate().is_err());
        payload.owner = "org".to_string();
        payload.repo = "repo?extra=1".to_string();
        assert!(payload.validate().is_err());
        payload.repo = "repo".to_string();

        // Title limits (empty, 256 allowed, 257 rejected)
        payload.title = "   ".to_string();
        assert!(payload.validate().is_err());
        payload.title = "a".repeat(MAX_GITHUB_ISSUE_TITLE_CHARS);
        assert!(payload.validate().is_ok());
        payload.title = "a".repeat(MAX_GITHUB_ISSUE_TITLE_CHARS + 1);
        assert!(payload.validate().is_err());
        payload.title = "valid title".to_string();

        // Body limits (64 KiB allowed, 64 KiB + 1 rejected)
        payload.body = "x".repeat(MAX_GITHUB_ISSUE_BODY_BYTES);
        assert!(payload.validate().is_ok());
        payload.body = "x".repeat(MAX_GITHUB_ISSUE_BODY_BYTES + 1);
        assert!(payload.validate().is_err());
    }

    #[test]
    fn test_v3_payload_approval_single_use_and_swap_rejection() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir =
            std::env::temp_dir().join(format!("sg_v3_approval_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-approval-signing-key-v3");

        let mgr = ApprovalManager::default();
        let (req, payload) = sample_issue_req_and_payload();
        let challenge = mgr
            .issue_payload_challenge(&req, Some("sess-1"), &payload, Some(60))
            .expect("issue payload challenge");
        assert!(!challenge.prompt.contains("GITHUB_TOKEN="));
        assert!(challenge.prompt.contains("github:create_issue"));
        assert!(challenge.prompt.contains("payload_sha256="));

        let token = mgr
            .approve_challenge(&challenge)
            .expect("approve challenge");

        // Swapped payload must be rejected WITHOUT consuming the valid nonce
        let mut swapped = payload.clone();
        swapped.body = "malicious replacement".to_string();
        let err = mgr
            .consume_payload_approval(&req, Some("sess-1"), &swapped, &token)
            .expect_err("swapped payload must fail");
        assert!(err.contains("does not match"));

        // Exact payload succeeds once
        mgr.consume_payload_approval(&req, Some("sess-1"), &payload, &token)
            .expect("exact payload should succeed once");

        // Replay must fail
        let replay_err = mgr
            .consume_payload_approval(&req, Some("sess-1"), &payload, &token)
            .expect_err("replay must fail");
        assert!(replay_err.contains("replay"));

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice1_1_request_payload_consistency_rejects_mismatches() {
        let mgr = ApprovalManager::default();
        let (req, payload) = sample_issue_req_and_payload();
        let token = ApprovalToken {
            nonce: "00".repeat(16),
            request_fingerprint: "00".repeat(32),
            expires_at_epoch_secs: ApprovalManager::now_secs().saturating_add(60),
            signature: "00".repeat(32),
        };

        // Operation mismatch
        let mut bad_op = req.clone();
        bad_op.operation = OperationType::HttpPost;
        assert!(mgr
            .issue_payload_challenge(&bad_op, Some("s"), &payload, Some(60))
            .is_err());
        assert!(mgr
            .consume_payload_approval(&bad_op, Some("s"), &payload, &token)
            .is_err());

        // Endpoint mismatch
        let mut bad_url = req.clone();
        bad_url.target_resource = "https://api.github.com/repos/other/repo/issues".to_string();
        assert!(mgr
            .issue_payload_challenge(&bad_url, Some("s"), &payload, Some(60))
            .is_err());
        assert!(mgr
            .consume_payload_approval(&bad_url, Some("s"), &payload, &token)
            .is_err());

        // Repository mismatch
        let mut bad_repo = req.clone();
        bad_repo.repository = Some("other/repo".to_string());
        assert!(mgr
            .issue_payload_challenge(&bad_repo, Some("s"), &payload, Some(60))
            .is_err());
        assert!(mgr
            .consume_payload_approval(&bad_repo, Some("s"), &payload, &token)
            .is_err());

        // Missing repository
        let mut missing_repo = req;
        missing_repo.repository = None;
        assert!(mgr
            .issue_payload_challenge(&missing_repo, Some("s"), &payload, Some(60))
            .is_err());
        assert!(mgr
            .consume_payload_approval(&missing_repo, Some("s"), &payload, &token)
            .is_err());
    }

    #[test]
    fn test_slice1_1_title_rejects_control_chars_body_preserves_markdown() {
        let (_, mut payload) = sample_issue_req_and_payload();
        for bad_title in [
            "bad\ntitle",
            "bad\rtitle",
            "bad\0title",
            "bad\x1b[31mtitle",
            "bad\u{0085}title",
            "bad\u{009b}title",
        ] {
            payload.title = bad_title.to_string();
            assert!(
                payload.validate().is_err(),
                "Expected control char in title to be rejected: {:?}",
                bad_title
            );
        }

        // Legitimate Markdown formatting in body must remain allowed
        payload.title = "Valid markdown issue".to_string();
        payload.body =
            "# Heading\n\n- item 1\r\n\t- indented\n```rust\nfn main() {}\n```".to_string();
        assert!(payload.validate().is_ok());
    }

    #[test]
    fn test_slice1_1_authenticated_session_contract_and_no_allow_raw() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir =
            std::env::temp_dir().join(format!("sg_slice1_1_auth_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-approval-signing-key-slice1-1");

        let (req, payload) = sample_issue_req_and_payload();
        let session_mgr = crate::agent_session::AgentSessionManager::default();
        let agent_ident =
            crate::agent_session::AgentIdentity::from_identity_context(&req.requester);
        let session = session_mgr
            .create_session(agent_ident.clone(), temp_dir.clone())
            .expect("create session");
        let other_session = session_mgr
            .create_session(agent_ident, temp_dir.clone())
            .expect("create other session");
        let val_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            verify_live_process: false,
            ..Default::default()
        };

        let approval_mgr = ApprovalManager::default();

        // Missing or unknown session fails closed
        assert!(approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                None,
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .is_err());
        assert!(approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                Some("sess_forged_unknown"),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .is_err());

        // Valid session issues challenge; substituted valid session fails consumption
        let challenge = approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .expect("issue authenticated challenge");
        let token = approval_mgr
            .approve_challenge(&challenge)
            .expect("approve challenge");

        let swap_sess_err = approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(other_session.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token,
            )
            .expect_err("substituted session must fail");
        assert!(swap_sess_err.contains("does not match"));

        // Exact authenticated session succeeds once
        approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token,
            )
            .expect("exact authenticated session succeeds");

        // Secretless contract rejects AllowRaw even for HumanInteractive / Tier3Privileged callers
        assert!(SecurityBroker::enforce_secretless_create_issue_decision(
            AuthorizationDecision::AllowDelegated
        )
        .is_ok());
        assert!(SecurityBroker::enforce_secretless_create_issue_decision(
            AuthorizationDecision::AllowRaw
        )
        .is_err());
        assert!(SecurityBroker::enforce_secretless_create_issue_decision(
            AuthorizationDecision::RequireHumanApproval {
                prompt: "approve?".to_string(),
                risk_level: "MEDIUM".to_string(),
            }
        )
        .is_err());
        assert!(SecurityBroker::enforce_secretless_create_issue_decision(
            AuthorizationDecision::Deny {
                reason: "denied".to_string(),
            }
        )
        .is_err());

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice1_2_session_binding_digest_is_full_256_bit_and_distinct_from_display_tag() {
        let digest = ApprovalManager::compute_session_binding_digest("sess_abc123");
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(
            digest,
            crate::agent_session::fingerprint_session_id("sess_abc123")
        );
        assert_eq!(
            digest,
            ApprovalManager::compute_session_binding_digest("sess_abc123")
        );
        assert_ne!(
            digest,
            ApprovalManager::compute_session_binding_digest("sess_abc124")
        );
    }

    #[test]
    fn test_slice1_2_peer_pid_substitution_and_missing_peer_pid_fail_closed() {
        let (req, _) = sample_issue_req_and_payload();
        let temp_dir = std::env::temp_dir().join(format!("sg_slice1_2_pid_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let session_mgr = crate::agent_session::AgentSessionManager::default();
        let agent_ident =
            crate::agent_session::AgentIdentity::from_identity_context(&req.requester);
        let session = session_mgr
            .create_session(agent_ident, temp_dir.clone())
            .expect("create session");

        // Missing kernel-verified observed_peer_pid must fail closed
        let missing_pid_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: None,
            verify_live_process: false,
            ..Default::default()
        };
        let err = ApprovalManager::authenticate_session_fingerprint(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &missing_pid_ctx,
        )
        .expect_err("missing observed_peer_pid must fail closed");
        assert!(err.contains("observed_peer_pid"));

        // Substituted peer PID (differs from req.requester.pid) must fail closed and NEVER be overwritten
        let spoof_pid_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid.wrapping_add(1)),
            verify_live_process: false,
            ..Default::default()
        };
        let err = ApprovalManager::authenticate_session_fingerprint(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &spoof_pid_ctx,
        )
        .expect_err("mismatched observed_peer_pid must fail closed");
        assert!(err.contains("does not match requester PID"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice1_2_binary_hash_mismatch_and_production_attestation_fail_closed() {
        let (mut req, _) = sample_issue_req_and_payload();
        req.requester.binary_hash = Some("aa".repeat(32));
        let temp_dir =
            std::env::temp_dir().join(format!("sg_slice1_2_hash_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let session_mgr = crate::agent_session::AgentSessionManager::default();
        let mut agent_ident =
            crate::agent_session::AgentIdentity::from_identity_context(&req.requester);
        agent_ident.binary_hash = Some("aa".repeat(32));
        let session = session_mgr
            .create_session(agent_ident, temp_dir.clone())
            .expect("create session");

        // Mismatch between observed_binary_hash and req.requester.binary_hash
        let obs_vs_req_mismatch = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            observed_binary_hash: Some("bb".repeat(32)),
            verify_live_process: false,
            ..Default::default()
        };
        let err = ApprovalManager::authenticate_session_fingerprint(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &obs_vs_req_mismatch,
        )
        .expect_err("observed vs requester hash mismatch must fail");
        assert!(err.contains("binary hash"));

        // Mismatch against stored session identity hash
        let mut req_wrong_hash = req.clone();
        req_wrong_hash.requester.binary_hash = Some("cc".repeat(32));
        let stored_mismatch_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            observed_binary_hash: Some("cc".repeat(32)),
            verify_live_process: false,
            ..Default::default()
        };
        assert!(ApprovalManager::authenticate_session_fingerprint(
            &session_mgr,
            Some(session.session_id()),
            &req_wrong_hash,
            &stored_mismatch_ctx,
        )
        .is_err());

        // Production attestation rejects missing verify_live_process or missing binary hash
        let valid_dev_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            observed_binary_hash: Some("aa".repeat(32)),
            verify_live_process: false,
            ..Default::default()
        };
        assert!(
            ApprovalManager::authenticate_session_fingerprint_with_policy(
                &session_mgr,
                Some(session.session_id()),
                &req,
                &valid_dev_ctx,
                true,
            )
            .is_err()
        );

        let missing_hash_prod_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            observed_binary_hash: None,
            verify_live_process: true,
            ..Default::default()
        };
        assert!(
            ApprovalManager::authenticate_session_fingerprint_with_policy(
                &session_mgr,
                Some(session.session_id()),
                &req,
                &missing_hash_prod_ctx,
                true,
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice1_2_revoked_and_expired_sessions_and_cross_session_replay_preserves_nonce() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let temp_dir =
            std::env::temp_dir().join(format!("sg_slice1_2_lifecycle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-approval-signing-key-slice1-2");

        let (req, payload) = sample_issue_req_and_payload();
        let agent_ident =
            crate::agent_session::AgentIdentity::from_identity_context(&req.requester);
        let val_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(req.requester.pid),
            verify_live_process: false,
            ..Default::default()
        };
        let approval_mgr = ApprovalManager::default();

        // 1. Cross-session replay: session B cannot consume session A's token AND does NOT burn A's nonce
        let session_mgr = crate::agent_session::AgentSessionManager::default();
        let sess_a = session_mgr
            .create_session(agent_ident.clone(), temp_dir.clone())
            .expect("create session A");
        let sess_b = session_mgr
            .create_session(agent_ident.clone(), temp_dir.clone())
            .expect("create session B");
        let challenge_a = approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                Some(sess_a.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .expect("issue challenge A");
        let token_a = approval_mgr
            .approve_challenge(&challenge_a)
            .expect("approve challenge A");

        let err_b = approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(sess_b.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token_a,
            )
            .expect_err("session B must not consume session A's approval");
        assert!(err_b.contains("does not match"));

        // Nonce was NOT burned by session B's rejected attempt, so session A succeeds once
        approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(sess_a.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token_a,
            )
            .expect("session A must still be able to consume its own unused approval");

        // Second use by session A fails as replay
        assert!(approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(sess_a.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token_a,
            )
            .is_err());

        // 2. Revoked session fails closed on BOTH challenge issuance and approval consumption
        let sess_r = session_mgr
            .create_session(agent_ident.clone(), temp_dir.clone())
            .expect("create session R");
        let challenge_r = approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                Some(sess_r.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .expect("issue challenge R");
        let token_r = approval_mgr
            .approve_challenge(&challenge_r)
            .expect("approve challenge R");
        let _ = session_mgr.revoke_session(sess_r.session_id(), "test revocation");
        assert!(approval_mgr
            .issue_authenticated_payload_challenge(
                &session_mgr,
                Some(sess_r.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .is_err());
        assert!(approval_mgr
            .consume_authenticated_payload_approval(
                &session_mgr,
                Some(sess_r.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token_r,
            )
            .is_err());

        // 3. Expired session fails closed on BOTH challenge issuance and approval consumption
        let short_limits = crate::agent_session::SessionLimits {
            max_lifetime: std::time::Duration::from_millis(10),
            idle_ttl: std::time::Duration::from_millis(10),
            ..Default::default()
        };
        let exp_mgr = crate::agent_session::AgentSessionManager::new(short_limits);
        let sess_e = exp_mgr
            .create_session(agent_ident, temp_dir.clone())
            .expect("create expiring session");
        let challenge_e = approval_mgr
            .issue_authenticated_payload_challenge(
                &exp_mgr,
                Some(sess_e.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .expect("issue challenge E");
        let token_e = approval_mgr
            .approve_challenge(&challenge_e)
            .expect("approve challenge E");
        std::thread::sleep(std::time::Duration::from_millis(25));
        assert!(approval_mgr
            .issue_authenticated_payload_challenge(
                &exp_mgr,
                Some(sess_e.session_id()),
                &val_ctx,
                &req,
                &payload,
                Some(60),
            )
            .is_err());
        assert!(approval_mgr
            .consume_authenticated_payload_approval(
                &exp_mgr,
                Some(sess_e.session_id()),
                &val_ctx,
                &req,
                &payload,
                &token_e,
            )
            .is_err());

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    fn setup_slice2_live_agent() -> (
        IdentityContext,
        crate::agent_session::AgentSessionManager,
        crate::agent_session::AgentSession,
        crate::agent_session::SessionValidationContext,
        std::path::PathBuf,
    ) {
        let temp_dir = std::env::temp_dir().join(format!("sg_slice2_exec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let my_pid = std::process::id();
        let mut caller = IdentityContext::from_pid(my_pid).expect("real current process identity");
        caller.requester_type = RequesterType::AutonomousAgent;
        caller.trust_tier = crate::identity::TrustTier::Tier1Restricted;
        caller.git_repo = Some("org/repo".to_string());
        if caller.binary_hash.is_none() {
            caller.binary_hash = Some("aa".repeat(32));
        }

        let agent_ident = crate::agent_session::AgentIdentity::from_identity_context(&caller);
        let session_mgr = crate::agent_session::AgentSessionManager::default();
        let session = session_mgr
            .create_session(agent_ident, temp_dir.clone())
            .expect("create live session");
        let val_ctx = crate::agent_session::SessionValidationContext {
            observed_peer_pid: Some(caller.pid),
            observed_binary_hash: caller.binary_hash.clone(),
            verify_live_process: true,
            ..Default::default()
        };
        (caller, session_mgr, session, val_ctx, temp_dir)
    }

    #[test]
    fn test_slice2_end_to_end_secretless_projection_scrub_and_replay() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (caller, session_mgr, session, val_ctx, temp_dir) = setup_slice2_live_agent();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-slice2-signing-key");

        let payload = GitHubCreateIssuePayload {
            owner: "Org".to_string(),
            repo: "Repo".to_string(),
            title: "Track broker hardening".to_string(),
            body: "No secrets here.\n- Step 1\n- Step 2".to_string(),
        };
        let url = payload.canonical_endpoint_url().expect("canonical url");
        let mut req = OperationRequest::new(
            caller.clone(),
            "GITHUB_TOKEN",
            OperationType::GitHubCreateIssue,
            &url,
        );
        req.repository = Some(payload.canonical_repository());

        let broker = SecurityBroker::try_new().expect("init broker");
        let session_fp = ApprovalManager::authenticate_session_fingerprint_with_policy(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &val_ctx,
            true,
        )
        .expect("production session auth");
        let challenge = broker
            .approval_manager
            .issue_payload_challenge(&req, Some(&session_fp), &payload, Some(60))
            .expect("issue challenge");
        let token = broker
            .approval_manager
            .approve_challenge(&challenge)
            .expect("approve challenge");

        let fake_secret = format!("sg_mock_{}", "0".repeat(20));
        let fake_secret = fake_secret.as_str();
        let called = std::sync::atomic::AtomicBool::new(false);
        let resp = broker
            .execute_github_create_issue_inner(
                caller.clone(),
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                "GITHUB_TOKEN",
                &payload,
                Some(&token),
                Some(fake_secret),
                |dest_url, secret, body| {
                    called.store(true, std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(dest_url, "https://api.github.com/repos/org/repo/issues");
                    assert_eq!(secret, fake_secret);
                    let parsed_body: serde_json::Value =
                        serde_json::from_slice(body).expect("valid json body");
                    assert_eq!(parsed_body["title"], "Track broker hardening");
                    assert!(parsed_body.get("labels").is_none());
                    assert!(parsed_body.get("assignees").is_none());
                    let api_json = serde_json::json!({
                        "number": 42,
                        "html_url": "https://github.com/org/repo/issues/42",
                        "state": "open",
                        "echo": fake_secret,
                        "extra_unprojected_field": "drop_me"
                    });
                    Ok((201, serde_json::to_vec(&api_json).unwrap()))
                },
            )
            .expect("approved secretless create_issue succeeds");

        assert!(called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(resp.status_code, 201);
        assert_eq!(resp.issue_number, 42);
        assert_eq!(resp.html_url, "https://github.com/org/repo/issues/42");
        assert_eq!(resp.state, "open");
        assert!(resp.scrubbed_tokens_count >= 1);
        assert!(resp.audit_sequence >= 1);
        assert!(resp.outcome_audit_sequence > resp.audit_sequence);

        // Verify post-execution outcome record in hash-chained ledger contains no raw secret
        let ledger = AuditLedger::load(None).expect("load ledger");
        ledger
            .verify_integrity()
            .expect("ledger chain must remain valid");
        let outcome_rec = ledger
            .records
            .iter()
            .find(|r| r.sequence_number == resp.outcome_audit_sequence)
            .expect("outcome record present");
        assert!(outcome_rec.decision.starts_with("EXECUTION_OUTCOME:"));
        assert!(outcome_rec
            .decision
            .contains(&format!("pre_seq={}", resp.audit_sequence)));
        assert!(outcome_rec.decision.contains("outcome=succeeded"));
        assert!(outcome_rec.decision.contains("status=201"));
        assert!(outcome_rec.decision.contains("issue=42"));
        assert!(outcome_rec
            .decision
            .contains(&payload.canonical_payload_digest()));
        assert!(!outcome_rec.decision.contains(fake_secret));

        // Replay must fail closed without invoking transport
        let replay_called = std::sync::atomic::AtomicBool::new(false);
        assert!(broker
            .execute_github_create_issue_inner(
                caller,
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                "GITHUB_TOKEN",
                &payload,
                Some(&token),
                Some(fake_secret),
                |_, _, _| {
                    replay_called.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok((201, b"{}".to_vec()))
                },
            )
            .is_err());
        assert!(!replay_called.load(std::sync::atomic::Ordering::SeqCst));

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice2_blocks_outbound_secrets_missing_attestation_and_oversized_response() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (caller, session_mgr, session, val_ctx, temp_dir) = setup_slice2_live_agent();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-slice2-blocks-key");

        let broker = SecurityBroker::try_new().expect("init broker");
        let transport_called = std::sync::atomic::AtomicBool::new(false);

        // 1. Outbound secret in body is BLOCKED (never silently redacted)
        let synthetic_tail: String = (0u8..36)
            .map(|i| {
                let mut pool = Vec::with_capacity(62);
                pool.extend(b'0'..=b'9');
                pool.extend(b'A'..=b'Z');
                pool.extend(b'a'..=b'z');
                pool[(i as usize * 7) % pool.len()] as char
            })
            .collect();
        let synthetic_ghp = format!("{}{}", "ghp_", synthetic_tail);
        let secret_payload = GitHubCreateIssuePayload {
            owner: "org".to_string(),
            repo: "repo".to_string(),
            title: "Benign title".to_string(),
            body: format!("Oops leaked {}", synthetic_ghp),
        };
        let err = broker
            .execute_github_create_issue_inner(
                caller.clone(),
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                "GITHUB_TOKEN",
                &secret_payload,
                None,
                Some("dummy"),
                |_, _, _| {
                    transport_called.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok((201, b"{}".to_vec()))
                },
            )
            .expect_err("outbound secret in body must be blocked");
        assert!(err.contains("Detected secret material"));
        assert!(!transport_called.load(std::sync::atomic::Ordering::SeqCst));

        // 2. Non-production validation context (verify_live_process = false) is always rejected
        let mut dev_ctx = val_ctx.clone();
        dev_ctx.verify_live_process = false;
        let clean_payload = GitHubCreateIssuePayload {
            owner: "org".to_string(),
            repo: "repo".to_string(),
            title: "Clean title".to_string(),
            body: "Clean body".to_string(),
        };
        let err = broker
            .execute_github_create_issue_inner(
                caller.clone(),
                &session_mgr,
                Some(session.session_id()),
                &dev_ctx,
                "GITHUB_TOKEN",
                &clean_payload,
                None,
                Some("dummy"),
                |_, _, _| {
                    transport_called.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok((201, b"{}".to_vec()))
                },
            )
            .expect_err("executor must enforce verify_live_process = true");
        assert!(err.contains("verify_live_process"));
        assert!(!transport_called.load(std::sync::atomic::Ordering::SeqCst));

        // 3. Oversized (> 256 KiB) response fails closed
        let url = clean_payload.canonical_endpoint_url().unwrap();
        let mut req = OperationRequest::new(
            caller.clone(),
            "GITHUB_TOKEN",
            OperationType::GitHubCreateIssue,
            &url,
        );
        req.repository = Some(clean_payload.canonical_repository());
        let session_fp = ApprovalManager::authenticate_session_fingerprint_with_policy(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &val_ctx,
            true,
        )
        .unwrap();
        let challenge = broker
            .approval_manager
            .issue_payload_challenge(&req, Some(&session_fp), &clean_payload, Some(60))
            .unwrap();
        let token = broker
            .approval_manager
            .approve_challenge(&challenge)
            .unwrap();
        let oversized = vec![b'x'; MAX_GITHUB_ISSUE_RESPONSE_BYTES + 1];
        let err = broker
            .execute_github_create_issue_inner(
                caller.clone(),
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                "GITHUB_TOKEN",
                &clean_payload,
                Some(&token),
                Some("dummy_secret_val"),
                |_, _, _| Ok((201, oversized)),
            )
            .expect_err("oversized response must fail closed");
        assert!(err.contains("exceeded"));

        // 4. Temp config guard deletes file on drop
        let cfg_path = {
            let guard = ZeroizingTempConfigFile::create(b"header = \"Authorization: token x\"\n")
                .expect("create temp config");
            assert!(guard.path().exists());
            guard.path().to_path_buf()
        };
        assert!(!cfg_path.exists());

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_slice3_outcome_audit_failure_after_remote_success_is_explicit_and_no_retry() {
        let _env_guard = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (caller, session_mgr, session, val_ctx, temp_dir) = setup_slice2_live_agent();
        let prev_dir = std::env::var("SECRETGUARD_DIR").ok();
        let prev_key = std::env::var("SECRETGUARD_KEY").ok();
        std::env::set_var("SECRETGUARD_DIR", &temp_dir);
        std::env::set_var("SECRETGUARD_KEY", "test-slice3-audit-fail-key");

        let payload = GitHubCreateIssuePayload {
            owner: "org".to_string(),
            repo: "repo".to_string(),
            title: "Audit failure test".to_string(),
            body: "Checking explicit post-execution audit failure state.".to_string(),
        };
        let url = payload.canonical_endpoint_url().unwrap();
        let mut req = OperationRequest::new(
            caller.clone(),
            "GITHUB_TOKEN",
            OperationType::GitHubCreateIssue,
            &url,
        );
        req.repository = Some(payload.canonical_repository());

        let broker = SecurityBroker::try_new().expect("init broker");
        let session_fp = ApprovalManager::authenticate_session_fingerprint_with_policy(
            &session_mgr,
            Some(session.session_id()),
            &req,
            &val_ctx,
            true,
        )
        .unwrap();
        let challenge = broker
            .approval_manager
            .issue_payload_challenge(&req, Some(&session_fp), &payload, Some(60))
            .unwrap();
        let token = broker
            .approval_manager
            .approve_challenge(&challenge)
            .unwrap();

        let dispatch_count = std::sync::atomic::AtomicUsize::new(0);
        let err = broker
            .execute_github_create_issue_inner(
                caller,
                &session_mgr,
                Some(session.session_id()),
                &val_ctx,
                "GITHUB_TOKEN",
                &payload,
                Some(&token),
                Some("dummy_secret_val"),
                |_, _, _| {
                    dispatch_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // Corrupt audit ledger file after remote 2xx succeeds so outcome append fails
                    let audit_path = AuditLedger::get_default_path();
                    let _ = std::fs::write(&audit_path, b"corrupted_json_not_a_ledger");
                    let ok_json = serde_json::json!({
                        "number": 99,
                        "html_url": "https://github.com/org/repo/issues/99",
                        "state": "open"
                    });
                    Ok((201, serde_json::to_vec(&ok_json).unwrap()))
                },
            )
            .expect_err("outcome audit failure must not report full success");

        assert!(err.contains("OUTCOME_AUDIT_FAILED"));
        assert!(err.contains("may have already succeeded"));
        assert_eq!(dispatch_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        match prev_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
        match prev_key {
            Some(v) => std::env::set_var("SECRETGUARD_KEY", v),
            None => std::env::remove_var("SECRETGUARD_KEY"),
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
