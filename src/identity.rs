//! Identity & Trust Engine for SecretGuard
//! Inspects calling processes, analyzes lineage, classifies requesters, and assigns trust scores.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Classification of the calling process entity
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequesterType {
    /// Human developer interacting directly via interactive terminal/TTY
    HumanInteractive,
    /// Verified IDE environment (VS Code, Cursor, IntelliJ, Zed, Windsurf)
    ApprovedIde,
    /// Autonomous AI coding assistant (Claude Code, Aider, Copilot, Cline, Goose)
    AutonomousAgent,
    /// Model Context Protocol (MCP) server or tool worker
    McpServer,
    /// Automated build tool, package manager, or script execution
    BuildOrScript,
    /// Unidentified, unverified, or third-party background process
    UnknownProcess,
}

/// Security trust tiers determining allowed authorization scopes
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrustTier {
    /// Score 0-19: Untrusted or flagged process; all credential access blocked
    Tier0Blocked,
    /// Score 20-49: Restricted execution; read-only delegated operations only
    Tier1Restricted,
    /// Score 50-79: Standard AI agent; delegated execution under policy rules
    Tier2StandardAgent,
    /// Score 80-100: Human developer or verified interactive console; full policy scope
    Tier3Privileged,
}

/// Rich identity and trust context for a requesting process
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityContext {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub executable_name: String,
    pub executable_path: Option<PathBuf>,
    pub binary_hash: Option<String>,
    pub lineage: Vec<String>,
    pub requester_type: RequesterType,
    pub trust_tier: TrustTier,
    pub trust_score: u8,
    pub is_interactive_tty: bool,
    pub working_dir: PathBuf,
    pub git_repo: Option<String>,
}

impl IdentityContext {
    /// Inspects the calling process and derives its IdentityContext
    pub fn current() -> Self {
        let pid = std::process::id();
        let current_exe = std::env::current_exe().ok();
        let exe_name = current_exe
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let binary_hash = IdentityContext::get_current_binary_hash();
        let working_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let git_repo = detect_current_git_repo(&working_dir);

        let env_hints = collect_environment_hints();
        let is_interactive_tty = is_terminal_interactive();

        let lineage = collect_process_lineage(pid);
        let (requester_type, trust_tier, trust_score) =
            classify_requester(&exe_name, &lineage, is_interactive_tty, &env_hints);

        Self {
            pid,
            ppid: get_parent_pid(pid).ok(),
            executable_name: exe_name,
            executable_path: current_exe,
            binary_hash,
            lineage,
            requester_type,
            trust_tier,
            trust_score,
            is_interactive_tty,
            working_dir,
            git_repo,
        }
    }

    /// Returns the SHA-256 binary hash of the currently running executable (cached once per process).
    /// Remote process binaries are never cached and are always hashed fresh for TOCTOU safety.
    pub fn get_current_binary_hash() -> Option<String> {
        cached_self_binary_hash().map(|s| s.to_string())
    }

    /// Derives IdentityContext directly from the operating system kernel for a given process ID (PID)
    /// Performs non-forgeable process image query and binary hash verification.
    pub fn from_pid(pid: u32) -> Result<Self, String> {
        Self::from_pid_with_tty(pid, false)
    }

    /// Derives IdentityContext for `pid` using an explicit verified interactive-TTY flag.
    pub fn from_pid_with_tty(pid: u32, is_interactive_tty: bool) -> Result<Self, String> {
        let self_hints = collect_environment_hints();
        Self::from_pid_with_tty_and_self_hints(pid, is_interactive_tty, &self_hints)
    }

    fn from_pid_with_tty_and_self_hints(
        pid: u32,
        is_interactive_tty: bool,
        self_env_hints: &HashMap<String, String>,
    ) -> Result<Self, String> {
        let (current_exe, binary_hash, start_before) = query_live_process_snapshot(pid)?;
        let exe_name = current_exe
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let (working_dir, env_hints) = if pid == std::process::id() {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            (cwd, self_env_hints.clone())
        } else {
            #[cfg(all(unix, target_os = "linux"))]
            {
                let cwd = std::fs::read_link(format!("/proc/{}/cwd", pid)).unwrap_or_else(|_| {
                    current_exe
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| PathBuf::from("."))
                });
                // Never inherit SecretGuard's own env hints onto a remote PID; read only target /proc/<pid>/environ.
                let mut hints = HashMap::new();
                if let Ok(env_data) = std::fs::read(format!("/proc/{}/environ", pid)) {
                    for entry in env_data.split(|&b| b == 0) {
                        if let Ok(s) = std::str::from_utf8(entry) {
                            if let Some(pos) = s.find('=') {
                                hints.insert(s[..pos].to_string(), s[pos + 1..].to_string());
                            }
                        }
                    }
                }
                (cwd, hints)
            }
            #[cfg(not(all(unix, target_os = "linux")))]
            {
                let cwd = current_exe
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."));
                // Never inherit SecretGuard's own IDE/agent env hints onto a remote PID.
                let hints = HashMap::new();
                (cwd, hints)
            }
        };
        let git_repo = detect_current_git_repo(&working_dir);

        let lineage = collect_process_lineage(pid);
        let ppid = get_parent_pid(pid).ok();
        if let Some(expected_start) = start_before {
            let observed_start = query_process_start_time(pid).ok_or_else(|| {
                format!(
                    "Process PID {} terminated or became inaccessible during identity inspection",
                    pid
                )
            })?;
            if expected_start != observed_start {
                return Err(format!(
                    "Process PID {} start timestamp changed during identity inspection (possible PID reuse)",
                    pid
                ));
            }
        }
        let (requester_type, trust_tier, trust_score) = classify_requester_with_hash(
            &exe_name,
            binary_hash.as_deref(),
            &lineage,
            is_interactive_tty,
            &env_hints,
        );

        Ok(Self {
            pid,
            ppid,
            executable_name: exe_name,
            executable_path: Some(current_exe),
            binary_hash,
            lineage,
            requester_type,
            trust_tier,
            trust_score,
            is_interactive_tty,
            working_dir,
            git_repo,
        })
    }

    /// Creates a mock identity context for policy testing and audit simulations
    pub fn mock(
        name: &str,
        requester_type: RequesterType,
        repo: Option<&str>,
        working_dir: Option<PathBuf>,
    ) -> Self {
        let (trust_tier, trust_score) = match requester_type {
            RequesterType::HumanInteractive => (TrustTier::Tier3Privileged, 95),
            RequesterType::ApprovedIde => (TrustTier::Tier2StandardAgent, 75),
            RequesterType::AutonomousAgent => (TrustTier::Tier2StandardAgent, 65),
            RequesterType::McpServer => (TrustTier::Tier1Restricted, 45),
            RequesterType::BuildOrScript => (TrustTier::Tier1Restricted, 35),
            RequesterType::UnknownProcess => (TrustTier::Tier0Blocked, 10),
        };

        Self {
            pid: 1337,
            ppid: Some(1),
            executable_name: name.to_string(),
            executable_path: Some(PathBuf::from(format!("/usr/bin/{}", name))),
            binary_hash: Some("mock_binary_hash_0123456789abcdef".to_string()),
            lineage: vec!["init".to_string()],
            requester_type,
            trust_tier,
            trust_score,
            is_interactive_tty: requester_type == RequesterType::HumanInteractive,
            working_dir: working_dir.unwrap_or_else(|| PathBuf::from("/workspace")),
            git_repo: repo.map(|r| r.to_string()),
        }
    }
}

#[cfg(windows)]
fn query_windows_process_info_and_start_time(
    pid: u32,
) -> Result<(PathBuf, String, Option<u64>), String> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::raw::HANDLE;

    #[repr(C)]
    #[derive(Default, Copy, Clone)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> HANDLE;
        fn QueryFullProcessImageNameW(
            hProcess: HANDLE,
            dwFlags: u32,
            lpExeName: *mut u16,
            lpdwSize: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            hProcess: HANDLE,
            lpCreationTime: *mut FileTime,
            lpExitTime: *mut FileTime,
            lpKernelTime: *mut FileTime,
            lpUserTime: *mut FileTime,
        ) -> i32;
        fn CloseHandle(hObject: HANDLE) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "Kernel refused access to PID {} (Process not found or insufficient access privilege)",
            pid
        ));
    }

    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    let res = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };

    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let times_ok =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };

    unsafe { CloseHandle(handle) };

    if res == 0 || size == 0 {
        return Err(format!(
            "Failed to query full image name from kernel for PID {}",
            pid
        ));
    }

    let os_string = std::ffi::OsString::from_wide(&buf[..size as usize]);
    let path = PathBuf::from(os_string);
    let exe_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.exe".to_string());
    let start_time = if times_ok != 0 {
        Some(((creation.high_date_time as u64) << 32) | (creation.low_date_time as u64))
    } else {
        None
    };

    Ok((path, exe_name, start_time))
}

#[cfg(windows)]
/// Queries the parent process ID from the OS kernel using Toolhelp32 snapshot
pub fn get_parent_pid(pid: u32) -> Result<u32, String> {
    if pid == 0 {
        return Err("Invalid PID: 0".to_string());
    }
    use std::os::windows::raw::HANDLE;

    #[repr(C)]
    struct PROCESSENTRY32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
        fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> i32;
        fn CloseHandle(hObject: HANDLE) -> i32;
    }

    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    let invalid_handle = -1isize as HANDLE;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == invalid_handle {
        return Err("Failed to create toolhelp process snapshot".to_string());
    }

    let mut entry = PROCESSENTRY32W {
        dw_size: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0u16; 260],
    };

    let mut found = None;
    unsafe {
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                if entry.th32_process_id == pid {
                    found = Some(entry.th32_parent_process_id);
                    break;
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }

    found.ok_or_else(|| format!("Parent PID not found for PID {}", pid))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn query_process_info_by_pid(pid: u32) -> Result<(PathBuf, String), String> {
    if pid == std::process::id() {
        if let Ok(exe) = std::env::current_exe() {
            let name = exe
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "secretguard".to_string());
            return Ok((exe, name));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let proc_exe = PathBuf::from(format!("/proc/{}/exe", pid));
        if proc_exe.exists() {
            if let Ok(target) = std::fs::read_link(&proc_exe) {
                let exe_name = target
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                return Ok((target, exe_name));
            }
        }

        let path = PathBuf::from(format!("/proc/{}", pid));
        if !path.exists() {
            return Err(format!("Process with PID {} does not exist in /proc", pid));
        }
        let exe_name = format!("proc_{}", pid);
        Ok((path, exe_name))
    }

    #[cfg(not(any(target_os = "linux")))]
    {
        Err(format!(
            "Process inspection for PID {} is unsupported on this Unix OS (fail-closed)",
            pid
        ))
    }
}

#[cfg(target_os = "macos")]
fn validate_macos_pid(pid: u32) -> Result<libc::c_int, String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(format!("Invalid macOS PID: {}", pid));
    }
    Ok(pid as libc::c_int)
}

#[cfg(target_os = "macos")]
fn macos_start_time_us(info: &libc::proc_bsdinfo) -> Option<u64> {
    if info.pbi_start_tvsec == 0 && info.pbi_start_tvusec == 0 {
        return None;
    }
    info.pbi_start_tvsec
        .checked_mul(1_000_000)?
        .checked_add(info.pbi_start_tvusec)
}

#[cfg(target_os = "macos")]
fn query_macos_bsdinfo(pid: u32) -> Result<libc::proc_bsdinfo, String> {
    let c_pid = validate_macos_pid(pid)?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected_size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            c_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            expected_size,
        )
    };
    if ret != expected_size {
        return Err(format!(
            "macOS proc_pidinfo(PROC_PIDTBSDINFO) failed for PID {} (ret={}, expected={})",
            pid, ret, expected_size
        ));
    }
    if info.pbi_pid != pid {
        return Err(format!(
            "macOS proc_pidinfo PID mismatch: requested {}, got {}",
            pid, info.pbi_pid
        ));
    }
    if info.pbi_status == libc::SZOMB {
        return Err(format!("macOS process PID {} is a terminated zombie", pid));
    }
    Ok(info)
}

#[cfg(any(target_os = "macos", test))]
fn parse_pidpath_buffer(raw_bytes: &[u8]) -> Result<PathBuf, String> {
    let nul_pos = raw_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_bytes.len());
    let path_str = std::str::from_utf8(&raw_bytes[..nul_pos])
        .map_err(|_| "macOS proc_pidpath returned non-UTF-8 executable path".to_string())?;
    if path_str.is_empty() {
        return Err("macOS proc_pidpath returned empty executable path".to_string());
    }
    let path = PathBuf::from(path_str);
    if !path.is_absolute() {
        return Err(format!(
            "macOS proc_pidpath returned non-absolute path '{}'",
            path_str
        ));
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn query_macos_pidpath(pid: u32) -> Result<PathBuf, String> {
    let c_pid = validate_macos_pid(pid)?;
    let max_size = libc::PROC_PIDPATHINFO_MAXSIZE as usize;
    let mut buf = vec![0u8; max_size];
    let ret = unsafe {
        libc::proc_pidpath(
            c_pid,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            max_size as u32,
        )
    };
    if ret <= 0 || (ret as usize) > max_size {
        return Err(format!(
            "macOS proc_pidpath failed for PID {} (ret={})",
            pid, ret
        ));
    }
    parse_pidpath_buffer(&buf[..ret as usize])
}

#[cfg(target_os = "macos")]
fn query_macos_process_snapshot(pid: u32) -> Result<(PathBuf, String, u64), String> {
    let bsd_before = query_macos_bsdinfo(pid)?;
    let start_before = macos_start_time_us(&bsd_before).ok_or_else(|| {
        format!(
            "macOS process PID {} missing valid start timestamp (fail-closed)",
            pid
        )
    })?;
    let exe_path = query_macos_pidpath(pid)?;
    let bsd_after = query_macos_bsdinfo(pid)?;
    let start_after = macos_start_time_us(&bsd_after).ok_or_else(|| {
        format!(
            "macOS process PID {} missing valid start timestamp after path lookup",
            pid
        )
    })?;
    if start_before != start_after || bsd_before.pbi_ppid != bsd_after.pbi_ppid {
        return Err(format!(
            "macOS process PID {} identity changed during inspection (possible PID reuse or termination)",
            pid
        ));
    }
    let exe_name = exe_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "macOS executable path '{}' has no filename",
                exe_path.display()
            )
        })?;
    Ok((exe_path, exe_name, start_after))
}

#[cfg(unix)]
/// Queries the parent process ID from /proc/<pid>/stat, macOS proc_pidinfo, or libc::getppid
pub fn get_parent_pid(pid: u32) -> Result<u32, String> {
    if pid == std::process::id() {
        return Ok(unsafe { libc::getppid() as u32 });
    }
    #[cfg(target_os = "linux")]
    {
        let stat_file = PathBuf::from(format!("/proc/{}/stat", pid));
        if let Ok(content) = std::fs::read_to_string(&stat_file) {
            if let Some(idx) = content.rfind(')') {
                let after = content[idx + 1..].trim_start();
                let mut parts = after.split_whitespace();
                let _state = parts.next();
                if let Some(ppid_str) = parts.next() {
                    if let Ok(ppid) = ppid_str.parse::<u32>() {
                        return Ok(ppid);
                    }
                }
            }
        }
        Err(format!("Parent PID not found for PID {}", pid))
    }
    #[cfg(target_os = "macos")]
    {
        let info = query_macos_bsdinfo(pid)?;
        Ok(info.pbi_ppid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(format!(
            "Parent PID lookup for PID {} is unsupported on this Unix OS",
            pid
        ))
    }
}

/// Computes SHA-256 hash of an executable binary
pub fn compute_file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(format!("{:x}", hasher.finalize()))
}

/// Detects git repository name from working directory or ancestors
pub fn detect_current_git_repo(start_dir: &Path) -> Option<String> {
    let mut curr = start_dir.to_path_buf();
    loop {
        let git_dir = curr.join(".git");
        if git_dir.exists() {
            let config_path = git_dir.join("config");
            if config_path.exists() {
                if let Ok(content) = std::fs::read_to_string(&config_path) {
                    for line in content.lines() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("url = ") {
                            let url = trimmed.trim_start_matches("url = ").trim();
                            // Extract owner/repo from https://github.com/owner/repo.git or git@github.com:owner/repo.git
                            return Some(clean_git_repo_identifier(url));
                        }
                    }
                }
            }
            // Fallback to directory name
            return curr.file_name().map(|s| s.to_string_lossy().to_string());
        }
        if !curr.pop() {
            break;
        }
    }
    None
}

/// Extracts GitHub or Git repository identifier (owner/repo) from a target API URL or clone URL
pub fn extract_repository_from_url(url: &str) -> Option<String> {
    if let Some(pos) = url.find("github.com/repos/") {
        let rest = &url[pos + "github.com/repos/".len()..];
        let mut parts = rest.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if !owner.is_empty() && !repo.is_empty() {
            let clean_repo = repo.trim_end_matches(".git");
            return Some(format!(
                "{}/{}",
                owner.to_lowercase(),
                clean_repo.to_lowercase()
            ));
        }
    } else if let Some(pos) = url.find("github.com/") {
        let rest = &url[pos + "github.com/".len()..];
        let mut parts = rest.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if !owner.is_empty() && !repo.is_empty() && !["api", "settings", "login"].contains(&owner) {
            let clean_repo = repo.trim_end_matches(".git");
            return Some(format!(
                "{}/{}",
                owner.to_lowercase(),
                clean_repo.to_lowercase()
            ));
        }
    }
    None
}

/// Normalizes git repo URLs into clean "owner/repo" format
pub fn clean_git_repo_identifier(raw_url: &str) -> String {
    let stripped = raw_url.trim_end_matches('/').trim_end_matches(".git");
    if let Some(idx) = stripped.rfind('/') {
        if let Some(second_idx) = stripped[..idx].rfind('/') {
            return stripped[second_idx + 1..].to_string();
        } else if let Some(colon_idx) = stripped[..idx].rfind(':') {
            return stripped[colon_idx + 1..].to_string();
        }
    }
    stripped.to_string()
}

/// Checks if stdout/stdin is an interactive terminal
fn is_terminal_interactive() -> bool {
    #[cfg(unix)]
    unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1
    }
    #[cfg(windows)]
    {
        // Require both stdin and stdout to be interactive terminals
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }
}

/// Queries the OS-verified executable name for a live process without reading environment variables.
fn query_verified_process_exe_name(pid: u32) -> Option<String> {
    #[cfg(windows)]
    {
        query_windows_process_info_and_start_time(pid)
            .ok()
            .and_then(|(p, _, _)| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = query_macos_bsdinfo(pid).ok()?;
        query_macos_pidpath(pid)
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .filter(|s| !s.is_empty())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        query_process_info_by_pid(pid)
            .ok()
            .map(|(_, name)| name)
            .filter(|s| !s.is_empty())
    }
}

static SELF_EXECUTABLE_HASH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn cached_self_binary_hash() -> Option<&'static str> {
    SELF_EXECUTABLE_HASH
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| compute_file_sha256(&p))
        })
        .as_deref()
}

/// Collects verified OS parent process names up to a bounded depth.
/// Fails closed (returns empty or partial verified ancestors) if parent lookup is unavailable.
/// Never reads SecretGuard's own environment (e.g. `SECRETGUARD_CALLER_LINEAGE`).
fn collect_process_lineage(pid: u32) -> Vec<String> {
    const MAX_LINEAGE_DEPTH: usize = 6;
    let mut lineage = Vec::new();
    let mut visited = std::collections::HashSet::new();
    visited.insert(pid);
    let mut current_pid = pid;

    for _ in 0..MAX_LINEAGE_DEPTH {
        let Ok(ppid) = get_parent_pid(current_pid) else {
            break;
        };
        if ppid <= 1 || !visited.insert(ppid) {
            break;
        }
        let Some(parent_name) = query_verified_process_exe_name(ppid) else {
            break;
        };
        lineage.push(parent_name);
        current_pid = ppid;
    }
    lineage
}

/// Collects environment variables that provide caller hints
fn collect_environment_hints() -> HashMap<String, String> {
    let mut hints = HashMap::new();
    let target_vars = [
        "TERM_PROGRAM",
        "VSCODE_PID",
        "CURSOR_APP_ID",
        "ZED_TERM",
        "IDEA_INITIAL_DIRECTORY",
        "CLAUDE_CODE",
        "CLAUDECODE",
        "AIDER_MODEL",
        "MCP_SERVER_NAME",
        "CI",
        "GITHUB_ACTIONS",
    ];
    for var in target_vars {
        if let Ok(val) = std::env::var(var) {
            hints.insert(var.to_string(), val);
        }
    }
    hints
}

/// Normalizes an executable name or path to its lowercase stem without `.exe`.
fn normalize_exe_stem(exe_name: &str) -> String {
    let base = exe_name.rsplit(['/', '\\']).next().unwrap_or(exe_name);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn is_agent_stem(stem: &str) -> bool {
    matches!(
        stem,
        "claude" | "claude-code" | "aider" | "copilot" | "github-copilot" | "cline" | "goose"
    )
}

fn is_ide_stem(stem: &str) -> bool {
    matches!(
        stem,
        "code" | "code-insiders" | "cursor" | "idea" | "idea64" | "zed" | "windsurf"
    )
}

fn is_mcp_stem(stem: &str) -> bool {
    stem == "mcp"
        || stem.starts_with("mcp-")
        || stem.starts_with("mcp_")
        || stem.ends_with("-mcp")
        || stem.ends_with("_mcp")
}

fn is_mcp_runtime_stem(stem: &str) -> bool {
    matches!(
        stem,
        "node" | "nodejs" | "python" | "python3" | "npx" | "uvx" | "deno" | "bun"
    )
}

fn is_build_stem(stem: &str) -> bool {
    matches!(
        stem,
        "cargo" | "npm" | "pnpm" | "yarn" | "python" | "python3"
    )
}

fn is_secretguard_stem(stem: &str) -> bool {
    stem == "secretguard" || stem.starts_with("secretguard-")
}

fn is_shell_stem(stem: &str) -> bool {
    matches!(stem, "bash" | "zsh" | "sh" | "pwsh" | "powershell" | "cmd")
}

/// Deterministic heuristic classifier for process identity and trust assignment with cryptographic binary verification
pub fn classify_requester_with_hash(
    exe_name: &str,
    binary_hash: Option<&str>,
    lineage: &[String],
    is_tty: bool,
    env_hints: &HashMap<String, String>,
) -> (RequesterType, TrustTier, u8) {
    let stem = normalize_exe_stem(exe_name);

    // 1. Check for autonomous AI agents with corroborating evidence
    let has_agent_name = is_agent_stem(&stem);
    let has_agent_env = env_hints.contains_key("CLAUDE_CODE")
        || env_hints.contains_key("CLAUDECODE")
        || env_hints.contains_key("AIDER_MODEL")
        || env_hints.contains_key("COPILOT_AGENT")
        || env_hints.contains_key("GOOSE_PROVIDER");
    let has_agent_lineage = lineage
        .iter()
        .any(|p| is_agent_stem(&normalize_exe_stem(p)));

    if has_agent_name && (has_agent_env || has_agent_lineage) {
        return (
            RequesterType::AutonomousAgent,
            TrustTier::Tier2StandardAgent,
            65,
        );
    }

    // 2. Check for MCP server processes (require exact MCP stem/lineage or exact runtime stem + MCP_SERVER_NAME)
    let is_mcp_runtime = is_mcp_runtime_stem(&stem);
    if is_mcp_stem(&stem)
        || (is_mcp_runtime && env_hints.contains_key("MCP_SERVER_NAME"))
        || lineage.iter().any(|p| is_mcp_stem(&normalize_exe_stem(p)))
    {
        return (RequesterType::McpServer, TrustTier::Tier1Restricted, 45);
    }

    // 3. Check for approved IDE environments with corroborating executable + env/lineage evidence
    let has_ide_name = is_ide_stem(&stem);
    let has_ide_env = env_hints.contains_key("VSCODE_PID")
        || env_hints.contains_key("CURSOR_APP_ID")
        || env_hints.contains_key("ZED_TERM")
        || env_hints.contains_key("IDEA_INITIAL_DIRECTORY");
    let has_ide_lineage = lineage.iter().any(|p| is_ide_stem(&normalize_exe_stem(p)));

    if has_ide_name && (has_ide_env || has_ide_lineage) {
        return (
            RequesterType::ApprovedIde,
            TrustTier::Tier2StandardAgent,
            75,
        );
    }

    // 4. Automated build systems or CI runners must never escalate to HumanInteractive even with a pseudo-TTY
    let has_ci_env = env_hints.contains_key("CI") || env_hints.contains_key("GITHUB_ACTIONS");
    if has_ci_env || is_build_stem(&stem) {
        return (RequesterType::BuildOrScript, TrustTier::Tier1Restricted, 40);
    }

    // 5. Check for interactive human developer session or native SecretGuard executable
    // SECURITY: Separate executable trust from human interactive privilege!
    // A matching cryptographic binary hash establishes executable integrity, but NEVER automatically
    // grants HumanInteractive / Tier3Privileged without an actual verified interactive terminal TTY.
    if is_secretguard_stem(&stem) {
        let is_verified_secretguard = match (binary_hash, cached_self_binary_hash()) {
            (Some(claimed_hash), Some(curr_hash)) => claimed_hash == curr_hash,
            _ => false,
        };

        if !is_verified_secretguard {
            // Unverified binary claiming to be secretguard - untrusted/spoofing attempt!
            return (RequesterType::UnknownProcess, TrustTier::Tier0Blocked, 0);
        }

        // Verified SecretGuard binary: human interactive privilege requires an actual interactive terminal TTY
        // and must not be inside an agent, IDE, or CI automation context.
        if is_tty
            && !has_agent_env
            && !has_ide_env
            && !has_ci_env
            && !has_agent_lineage
            && !has_ide_lineage
        {
            return (
                RequesterType::HumanInteractive,
                TrustTier::Tier3Privileged,
                90,
            );
        } else {
            // Verified binary running in background, CI, or automated agent/IDE context
            return (RequesterType::BuildOrScript, TrustTier::Tier1Restricted, 50);
        }
    }

    if is_tty
        && !has_agent_env
        && !has_ide_env
        && !has_ci_env
        && !has_agent_lineage
        && !has_ide_lineage
        && is_shell_stem(&stem)
    {
        return (
            RequesterType::HumanInteractive,
            TrustTier::Tier3Privileged,
            90,
        );
    }

    // 6. Unknown process
    (RequesterType::UnknownProcess, TrustTier::Tier0Blocked, 15)
}

/// Deterministic heuristic classifier for process identity and trust assignment (backward-compatible)
pub fn classify_requester(
    exe_name: &str,
    lineage: &[String],
    is_tty: bool,
    env_hints: &HashMap<String, String>,
) -> (RequesterType, TrustTier, u8) {
    classify_requester_with_hash(exe_name, None, lineage, is_tty, env_hints)
}

/// Queries the OS kernel for a process's immutable creation/start timestamp
/// (100ns ticks on Windows, clock ticks since boot on Linux) to help detect
/// PID reuse across time. Returns `None` if unavailable or unsupported.
#[cfg(windows)]
pub fn query_process_start_time(pid: u32) -> Option<u64> {
    query_windows_process_info_and_start_time(pid)
        .ok()
        .and_then(|(_, _, start)| start)
}

/// Queries live process image path, binary SHA-256, and start timestamp.
/// On Windows, image path and start timestamp are read from the same `OpenProcess`
/// handle; on Linux, `/proc/<pid>/exe` and `/proc/<pid>/stat` are separate reads.
pub fn query_live_process_snapshot(
    pid: u32,
) -> Result<(PathBuf, Option<String>, Option<u64>), String> {
    #[cfg(windows)]
    {
        let (path, _name, start) = query_windows_process_info_and_start_time(pid)?;
        let hash = compute_file_sha256(&path);
        Ok((path, hash, start))
    }
    #[cfg(target_os = "macos")]
    {
        let (path, _name, start_before) = query_macos_process_snapshot(pid)?;
        let hash = compute_file_sha256(&path);
        let bsd_after = query_macos_bsdinfo(pid)?;
        let start_after = macos_start_time_us(&bsd_after).ok_or_else(|| {
            format!(
                "macOS process PID {} missing valid start timestamp after binary hash",
                pid
            )
        })?;
        if start_before != start_after {
            return Err(format!(
                "macOS process PID {} restarted during binary hash verification",
                pid
            ));
        }
        Ok((path, hash, Some(start_after)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let (path, _name) = query_process_info_by_pid(pid)?;
        let hash = compute_file_sha256(&path);
        let start = query_process_start_time(pid);
        Ok((path, hash, start))
    }
}

#[cfg(all(unix, target_os = "linux"))]
pub fn query_process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let rparen = stat.rfind(')')?;
    let after_comm = stat.get(rparen + 2..)?;
    // Field 3 (state) is index 0 after ") ", so field 22 (starttime) is index 19.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[cfg(all(unix, target_os = "macos"))]
pub fn query_process_start_time(pid: u32) -> Option<u64> {
    query_macos_bsdinfo(pid)
        .ok()
        .and_then(|info| macos_start_time_us(&info))
}

#[cfg(not(any(
    windows,
    all(unix, target_os = "linux"),
    all(unix, target_os = "macos")
)))]
pub fn query_process_start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_git_repo_identifier() {
        assert_eq!(
            clean_git_repo_identifier("https://github.com/hemanathk636/secretguard.git"),
            "hemanathk636/secretguard"
        );
        assert_eq!(
            clean_git_repo_identifier("git@github.com:org/repo.git"),
            "org/repo"
        );
    }

    #[test]
    fn test_classify_ai_agent() {
        let mut hints = HashMap::new();
        hints.insert("CLAUDE_CODE".to_string(), "1".to_string());
        let (req_type, tier, score) = classify_requester("claude-code", &[], false, &hints);
        assert_eq!(req_type, RequesterType::AutonomousAgent);
        assert_eq!(tier, TrustTier::Tier2StandardAgent);
        assert!(score >= 60);
    }

    #[test]
    fn test_classify_unverified_claude_process_rejected() {
        let hints = HashMap::new();
        // Standalone executable with no environment proof or lineage is rejected from Tier 2
        let (req_type, tier, _) = classify_requester("claude.exe", &[], false, &hints);
        assert_eq!(req_type, RequesterType::UnknownProcess);
        assert_eq!(tier, TrustTier::Tier0Blocked);
    }

    #[test]
    fn test_classify_mcp_server() {
        let mut hints = HashMap::new();
        hints.insert("MCP_SERVER_NAME".to_string(), "filesystem".to_string());
        let (req_type, tier, score) = classify_requester("node", &[], false, &hints);
        assert_eq!(req_type, RequesterType::McpServer);
        assert_eq!(tier, TrustTier::Tier1Restricted);
        assert_eq!(score, 45);
    }

    #[test]
    fn test_classify_unknown_process() {
        let hints = HashMap::new();
        let (req_type, tier, _) = classify_requester("random_binary_123", &[], false, &hints);
        assert_eq!(req_type, RequesterType::UnknownProcess);
        assert_eq!(tier, TrustTier::Tier0Blocked);
    }

    #[test]
    fn test_classify_fake_secretguard_spoof_rejection() {
        let hints = HashMap::new();
        // Attacker creates a non-TTY process named "secretguard.exe" with a random or missing hash
        let (req_type, tier, score) = classify_requester_with_hash(
            "secretguard.exe",
            Some("fake_attacker_hash_123456"),
            &[],
            false,
            &hints,
        );
        assert_eq!(req_type, RequesterType::UnknownProcess);
        assert_eq!(tier, TrustTier::Tier0Blocked);
        assert_eq!(score, 0);

        let (req_type_none, tier_none, score_none) =
            classify_requester("secretguard.exe", &[], false, &hints);
        assert_eq!(req_type_none, RequesterType::UnknownProcess);
        assert_eq!(tier_none, TrustTier::Tier0Blocked);
        assert_eq!(score_none, 0);
    }

    #[test]
    fn test_get_parent_pid_current_process() {
        let my_pid = std::process::id();
        let ppid_res = get_parent_pid(my_pid);
        assert!(
            ppid_res.is_ok(),
            "get_parent_pid for current process must succeed: {:?}",
            ppid_res
        );
        assert!(ppid_res.unwrap() > 0);
    }

    #[test]
    fn test_parse_pidpath_buffer_validation() {
        #[cfg(unix)]
        let valid_path = b"/usr/bin/env\0garbage";
        #[cfg(windows)]
        let valid_path = br"C:\Windows\System32\cmd.exe\0garbage";
        let parsed = parse_pidpath_buffer(valid_path).expect("valid absolute path");
        assert!(parsed.is_absolute());

        assert!(parse_pidpath_buffer(b"").is_err());
        assert!(parse_pidpath_buffer(b"\0abc").is_err());
        assert!(parse_pidpath_buffer(b"relative/bin").is_err());
        assert!(parse_pidpath_buffer(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn test_invalid_and_nonexistent_pid_fail_closed() {
        assert!(IdentityContext::from_pid(0).is_err());
        assert!(IdentityContext::from_pid(u32::MAX).is_err());
        assert!(query_live_process_snapshot(0).is_err());
        assert!(query_live_process_snapshot(999_999_999).is_err());
        assert!(get_parent_pid(0).is_err());
        assert!(get_parent_pid(999_999_999).is_err());
        assert_eq!(query_process_start_time(0), None);
        assert_eq!(query_process_start_time(999_999_999), None);
    }

    #[test]
    fn test_real_child_process_identity_and_termination_fail_closed() {
        let my_pid = std::process::id();
        let my_ident = IdentityContext::from_pid(my_pid).expect("current process identity");
        assert_eq!(my_ident.pid, my_pid);
        assert!(my_ident.executable_path.is_some());
        assert!(query_process_start_time(my_pid).is_some());

        #[cfg(windows)]
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn child process");
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn child process");

        let child_pid = child.id();
        let child_ident = IdentityContext::from_pid(child_pid).expect("child identity");
        assert_eq!(child_ident.pid, child_pid);
        assert_eq!(child_ident.ppid, Some(my_pid));
        assert_eq!(get_parent_pid(child_pid), Ok(my_pid));
        assert_ne!(child_ident.executable_path, my_ident.executable_path);
        assert!(query_process_start_time(child_pid).is_some());

        let (live_path, _hash, live_start) =
            query_live_process_snapshot(child_pid).expect("live snapshot");
        assert_eq!(Some(live_path), child_ident.executable_path);
        assert!(live_start.is_some());

        let _ = child.kill();
        let _ = child.wait();

        assert!(
            query_live_process_snapshot(child_pid).is_err(),
            "terminated child must fail closed"
        );
        assert!(
            IdentityContext::from_pid(child_pid).is_err(),
            "terminated child IdentityContext::from_pid must fail closed"
        );
    }

    #[test]
    fn test_remote_pid_never_inherits_self_env_hints() {
        let mut ide_hints = HashMap::new();
        ide_hints.insert("VSCODE_PID".to_string(), "12345".to_string());
        ide_hints.insert("CURSOR_APP_ID".to_string(), "cursor".to_string());

        let mut agent_hints = HashMap::new();
        agent_hints.insert("CLAUDECODE".to_string(), "1".to_string());
        agent_hints.insert("CLAUDE_CODE".to_string(), "1".to_string());
        agent_hints.insert("AIDER_MODEL".to_string(), "claude".to_string());
        agent_hints.insert("MCP_SERVER_NAME".to_string(), "fs".to_string());

        // Current process with non-agent/non-IDE executable must NOT escalate to ApprovedIde or AutonomousAgent
        // from env hints alone, and must be blocked from Tier3Privileged when agent/IDE env hints are present.
        let my_pid = std::process::id();
        let self_ide = IdentityContext::from_pid_with_tty_and_self_hints(my_pid, false, &ide_hints)
            .expect("self ide identity");
        assert_ne!(self_ide.requester_type, RequesterType::ApprovedIde);
        assert!(self_ide.trust_tier < TrustTier::Tier3Privileged);

        let self_agent =
            IdentityContext::from_pid_with_tty_and_self_hints(my_pid, true, &agent_hints)
                .expect("self agent identity");
        assert_ne!(self_agent.requester_type, RequesterType::AutonomousAgent);
        assert!(self_agent.trust_tier < TrustTier::Tier3Privileged);

        // Spawn a remote unknown child process; it must NEVER inherit VSCODE_PID or CLAUDECODE
        #[cfg(windows)]
        let mut child = std::process::Command::new("powershell")
            .env_remove("VSCODE_PID")
            .env_remove("CURSOR_APP_ID")
            .env_remove("CLAUDECODE")
            .env_remove("CLAUDE_CODE")
            .env_remove("AIDER_MODEL")
            .env_remove("MCP_SERVER_NAME")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn remote child");
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sleep")
            .env_remove("VSCODE_PID")
            .env_remove("CURSOR_APP_ID")
            .env_remove("CLAUDECODE")
            .env_remove("CLAUDE_CODE")
            .env_remove("AIDER_MODEL")
            .env_remove("MCP_SERVER_NAME")
            .arg("30")
            .spawn()
            .expect("spawn remote child");

        let child_pid = child.id();
        let remote_ide =
            IdentityContext::from_pid_with_tty_and_self_hints(child_pid, false, &ide_hints)
                .expect("remote ide check");
        assert!(
            matches!(
                remote_ide.requester_type,
                RequesterType::UnknownProcess | RequesterType::BuildOrScript
            ),
            "remote child must never escalate via self IDE hints, got {:?}",
            remote_ide.requester_type
        );
        assert!(remote_ide.trust_tier <= TrustTier::Tier1Restricted);

        let remote_agent =
            IdentityContext::from_pid_with_tty_and_self_hints(child_pid, false, &agent_hints)
                .expect("remote agent check");
        assert!(
            matches!(
                remote_agent.requester_type,
                RequesterType::UnknownProcess | RequesterType::BuildOrScript
            ),
            "remote child must never escalate via self agent hints, got {:?}",
            remote_agent.requester_type
        );
        assert!(remote_agent.trust_tier <= TrustTier::Tier1Restricted);

        // Deterministic clean-lineage check proves UnknownProcess / Tier0Blocked without CI runner ancestors
        let empty = HashMap::new();
        let (clean_req, clean_tier, _) =
            classify_requester_with_hash("sleep", None, &[], false, &empty);
        assert_eq!(clean_req, RequesterType::UnknownProcess);
        assert_eq!(clean_tier, TrustTier::Tier0Blocked);

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn test_phase17_2_spoofed_env_and_name_cannot_escalate_identity() {
        let mut spoofed_agent = HashMap::new();
        spoofed_agent.insert("CLAUDECODE".to_string(), "1".to_string());
        spoofed_agent.insert("CLAUDE_CODE".to_string(), "1".to_string());

        // 1. Unrelated binary with spoofed CLAUDECODE must remain Tier0Blocked
        let (req, tier, _) = classify_requester("random_binary", &[], false, &spoofed_agent);
        assert_eq!(req, RequesterType::UnknownProcess);
        assert_eq!(tier, TrustTier::Tier0Blocked);

        // 2. Interactive shell with spoofed CLAUDECODE must not become Tier2 or Tier3Privileged
        let (req_tty, tier_tty, _) = classify_requester("bash", &[], true, &spoofed_agent);
        assert_eq!(req_tty, RequesterType::UnknownProcess);
        assert!(tier_tty < TrustTier::Tier3Privileged);

        // 3. Unrelated binary with spoofed VSCODE_PID must not become ApprovedIde or Tier3
        let mut spoofed_ide = HashMap::new();
        spoofed_ide.insert("VSCODE_PID".to_string(), "4242".to_string());
        let (req_ide, tier_ide, _) = classify_requester("curl", &[], false, &spoofed_ide);
        assert_eq!(req_ide, RequesterType::UnknownProcess);
        assert_eq!(tier_ide, TrustTier::Tier0Blocked);

        let (req_ide_tty, tier_ide_tty, _) = classify_requester("zsh", &[], true, &spoofed_ide);
        assert_eq!(req_ide_tty, RequesterType::UnknownProcess);
        assert!(tier_ide_tty < TrustTier::Tier3Privileged);

        // 4. Unverified executable using legitimate agent/IDE names without corroborating proof
        let empty = HashMap::new();
        for name in ["claude.exe", "aider", "cursor.exe", "code"] {
            let (r, t, _) = classify_requester(name, &[], true, &empty);
            assert_eq!(r, RequesterType::UnknownProcess, "unverified {}", name);
            assert_eq!(t, TrustTier::Tier0Blocked, "unverified {}", name);
        }

        // 5. Legitimate supported agent and IDE with corroborating evidence stay Tier2StandardAgent
        let (claude_req, claude_tier, _) =
            classify_requester("claude-code", &[], false, &spoofed_agent);
        assert_eq!(claude_req, RequesterType::AutonomousAgent);
        assert_eq!(claude_tier, TrustTier::Tier2StandardAgent);

        let (code_req, code_tier, _) = classify_requester("code", &[], false, &spoofed_ide);
        assert_eq!(code_req, RequesterType::ApprovedIde);
        assert_eq!(code_tier, TrustTier::Tier2StandardAgent);
    }

    #[test]
    fn test_phase17_2_os_verified_lineage_for_child_process() {
        #[cfg(windows)]
        let mut child = std::process::Command::new("powershell")
            .env("CLAUDECODE", "1")
            .env("VSCODE_PID", "1234")
            .env("SECRETGUARD_CALLER_LINEAGE", "claude,cursor")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn child");
        #[cfg(not(windows))]
        let mut child = std::process::Command::new("sleep")
            .env("CLAUDECODE", "1")
            .env("VSCODE_PID", "1234")
            .env("SECRETGUARD_CALLER_LINEAGE", "claude,cursor")
            .arg("30")
            .spawn()
            .expect("spawn child");

        let child_pid = child.id();
        let my_exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_default();

        let lineage = collect_process_lineage(child_pid);
        assert!(
            !lineage.is_empty(),
            "OS-verified lineage for live child must include parent executable"
        );
        assert_eq!(
            lineage.first().map(String::as_str),
            Some(my_exe_name.as_str()),
            "first lineage entry must be verified OS parent executable"
        );
        assert!(
            !lineage.iter().any(|p| p == "claude" || p == "cursor"),
            "SECRETGUARD_CALLER_LINEAGE must never pollute verified lineage: {:?}",
            lineage
        );

        let remote_ident = IdentityContext::from_pid(child_pid).expect("child identity");
        assert!(
            matches!(
                remote_ident.requester_type,
                RequesterType::UnknownProcess | RequesterType::BuildOrScript
            ),
            "live child must not classify as AI agent/IDE/MCP/Human, got {:?}",
            remote_ident.requester_type
        );
        assert!(remote_ident.trust_tier <= TrustTier::Tier1Restricted);

        let empty = HashMap::new();
        let (clean_req, clean_tier, _) =
            classify_requester_with_hash("sleep", None, &[], false, &empty);
        assert_eq!(clean_req, RequesterType::UnknownProcess);
        assert_eq!(clean_tier, TrustTier::Tier0Blocked);

        let _ = child.kill();
        let _ = child.wait();
        assert!(
            collect_process_lineage(999_999_999).is_empty(),
            "nonexistent PID lineage must fail closed to empty"
        );
    }

    #[test]
    fn test_phase17_2_1_exact_stem_matching_and_ide_lineage_tier3_guard() {
        let empty = HashMap::new();

        // 1. Substring shell lookalikes must never classify as interactive shells (Tier3Privileged)
        for non_shell in ["ssh", "ssh.exe", "crash", "flash", "push", "hash"] {
            let (req, tier, _) = classify_requester(non_shell, &[], true, &empty);
            assert_eq!(
                req,
                RequesterType::UnknownProcess,
                "non-shell {}",
                non_shell
            );
            assert_eq!(tier, TrustTier::Tier0Blocked, "non-shell {}", non_shell);
        }

        // 2. Substring IDE lookalikes must never classify as ApprovedIde, even with lookalike lineage or VSCODE_PID
        let mut ide_env = HashMap::new();
        ide_env.insert("VSCODE_PID".to_string(), "1234".to_string());
        for non_ide in ["decode", "encode", "unicode", "xcodebuild"] {
            let (req, tier, _) =
                classify_requester(non_ide, &["encode".to_string()], false, &ide_env);
            assert_eq!(req, RequesterType::UnknownProcess, "non-ide {}", non_ide);
            assert_eq!(tier, TrustTier::Tier0Blocked, "non-ide {}", non_ide);
        }

        // 3. Substring MCP runtime lookalikes must never classify as McpServer
        let mut mcp_env = HashMap::new();
        mcp_env.insert("MCP_SERVER_NAME".to_string(), "fs".to_string());
        for bad_runtime in ["node-malicious", "python-malicious"] {
            let (req, tier, _) = classify_requester(bad_runtime, &[], false, &mcp_env);
            assert_eq!(
                req,
                RequesterType::UnknownProcess,
                "bad runtime {}",
                bad_runtime
            );
            assert_eq!(tier, TrustTier::Tier0Blocked, "bad runtime {}", bad_runtime);
        }

        // 4. IDE-spawned shell with TTY and cleared env hints must remain below Tier3Privileged
        let cursor_lineage = vec!["cursor".to_string()];
        let (bash_req, bash_tier, _) = classify_requester("bash", &cursor_lineage, true, &empty);
        assert_ne!(bash_req, RequesterType::HumanInteractive);
        assert!(bash_tier < TrustTier::Tier3Privileged);

        // 5. Verified secretguard binary with TTY and IDE lineage (cleared env hints) must remain below Tier3
        let current_hash = IdentityContext::get_current_binary_hash();
        let (sg_req, sg_tier, _) = classify_requester_with_hash(
            "secretguard",
            current_hash.as_deref(),
            &cursor_lineage,
            true,
            &empty,
        );
        assert_eq!(sg_req, RequesterType::BuildOrScript);
        assert!(sg_tier < TrustTier::Tier3Privileged);

        // 6. Legitimate shell, IDE, agent, and MCP executable names retain intended classifications
        let (sh_req, sh_tier, _) = classify_requester("pwsh.exe", &[], true, &empty);
        assert_eq!(sh_req, RequesterType::HumanInteractive);
        assert_eq!(sh_tier, TrustTier::Tier3Privileged);

        let (code_req, code_tier, _) =
            classify_requester("C:\\Program Files\\VS Code\\Code.exe", &[], false, &ide_env);
        assert_eq!(code_req, RequesterType::ApprovedIde);
        assert_eq!(code_tier, TrustTier::Tier2StandardAgent);

        let mut agent_env = HashMap::new();
        agent_env.insert("AIDER_MODEL".to_string(), "sonnet".to_string());
        let (aider_req, aider_tier, _) = classify_requester("aider", &[], false, &agent_env);
        assert_eq!(aider_req, RequesterType::AutonomousAgent);
        assert_eq!(aider_tier, TrustTier::Tier2StandardAgent);

        let (node_req, node_tier, _) = classify_requester("node", &[], false, &mcp_env);
        assert_eq!(node_req, RequesterType::McpServer);
        assert_eq!(node_tier, TrustTier::Tier1Restricted);

        let (mcp_req, mcp_tier, _) = classify_requester("mcp-server", &[], false, &empty);
        assert_eq!(mcp_req, RequesterType::McpServer);
        assert_eq!(mcp_tier, TrustTier::Tier1Restricted);
    }

    #[test]
    fn test_windows_cmd_shell_classification_matches_other_shells() {
        let empty = HashMap::new();
        let cursor_lineage = vec!["cursor".to_string()];

        for exe in ["cmd", "cmd.exe", "CMD.EXE", r"C:\Windows\System32\cmd.exe"] {
            // Non-TTY cmd must remain Tier0Blocked (matches bash/sh/powershell)
            let (req_nt, tier_nt, _) = classify_requester(exe, &[], false, &empty);
            assert_eq!(req_nt, RequesterType::UnknownProcess, "non-TTY {}", exe);
            assert_eq!(tier_nt, TrustTier::Tier0Blocked, "non-TTY {}", exe);

            // IDE-spawned cmd with TTY must stay below Tier3Privileged
            let (req_ide, tier_ide, _) = classify_requester(exe, &cursor_lineage, true, &empty);
            assert_ne!(
                req_ide,
                RequesterType::HumanInteractive,
                "IDE-lineage {}",
                exe
            );
            assert!(tier_ide < TrustTier::Tier3Privileged, "IDE-lineage {}", exe);

            // Direct interactive human TTY cmd matches pwsh/bash/zsh
            let (req_tty, tier_tty, _) = classify_requester(exe, &[], true, &empty);
            assert_eq!(req_tty, RequesterType::HumanInteractive, "TTY {}", exe);
            assert_eq!(tier_tty, TrustTier::Tier3Privileged, "TTY {}", exe);
        }
    }
}
