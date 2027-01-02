//! Read-only OS-enforced containment capability probe (Linux Slice A).
//!
//! This module detects whether the current host supports the Linux kernel
//! primitives needed for future OS-enforced agent containment:
//! - Landlock LSM (filesystem ABI version query only)
//! - seccomp-bpf: current `PR_GET_SECCOMP` mode separated from disposable-child
//!   `SECCOMP_MODE_FILTER` validation reachability (`EFAULT` on NULL prog)
//! - `PR_SET_NO_NEW_PRIVS` (tested in a disposable forked child only)
//! - Unprivileged user and network namespaces (two-step probe in a disposable forked child)
//! - `close_range` syscall vs `CLOSE_RANGE_CLOEXEC` flag support
//! - Linux kernel release version
//!
//! # Safety & Truthfulness Contract
//! - **Detection only:** Slice A installs **no** Landlock rules, **no** seccomp filters,
//!   and **never** alters the main SecretGuard process's namespaces or privileges.
//! - **No inferred enforcement:** Capability availability never implies active containment.
//!   `probe_linux_containment()` always reports `active_tier: ContainmentTier::CooperativeOnly`
//!   until enforcement slices are implemented and verified active at runtime.
//! - **Environment caveat:** WSL2 Linux validation does not replace testing on native Linux
//!   distributions (e.g. Ubuntu 24.04 AppArmor user-namespace policies).
//! - **Non-Linux hosts:** Return `ProbeOutcome::Unsupported` cleanly without failing builds.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Landlock filesystem access-right bits (stable Linux UAPI, `<linux/landlock.h>`).
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
/// ABI v2+ (Linux 5.19+): cross-directory rename/hardlink.
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
/// ABI v3+ (Linux 6.2+): file truncation.
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
/// ABI v5+ (Linux 6.10+): ioctl on device files.
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

/// Computes the handled filesystem rights mask supported by the queried Landlock ABI.
///
/// Rights introduced in newer ABIs are included only when the runtime kernel supports them,
/// preventing `EINVAL` on older kernels while enforcing the strongest available FS boundary.
/// TCP network rights (ABI v4+) are intentionally outside Slice B (handled by Slice C).
pub fn landlock_handled_access_fs_for_abi(abi: u32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Computes read-only access rights masked to the runtime Landlock ABI.
pub fn landlock_read_only_access_for_abi(abi: u32) -> u64 {
    let ro =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    ro & landlock_handled_access_fs_for_abi(abi)
}

/// Computes read-write access rights masked to the runtime Landlock ABI.
///
/// Excludes `MAKE_CHAR`/`MAKE_BLOCK`/`IOCTL_DEV` so workspace rules never grant device-node creation.
pub fn landlock_read_write_access_for_abi(abi: u32) -> u64 {
    let rw = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_SYM
        | LANDLOCK_ACCESS_FS_REFER
        | LANDLOCK_ACCESS_FS_TRUNCATE;
    rw & landlock_handled_access_fs_for_abi(abi)
}

/// Declarative Landlock filesystem confinement policy (Slice B).
///
/// Strictly default-deny: any path not covered by an explicit rule is denied by the kernel.
/// Zero-rights rules are never used to subtract broader grants — overlapping allowed and
/// denied roots (including ancestors such as `/` or `$HOME`) are rejected at validation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockPolicy {
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    pub ipc_socket_paths: Vec<PathBuf>,
    pub denied_roots: Vec<PathBuf>,
    pub min_abi: u32,
    /// Fail closed (abort child) when Landlock is unavailable or rule installation fails.
    /// Defaults to `true`.
    pub strict: bool,
}

impl Default for LandlockPolicy {
    fn default() -> Self {
        Self {
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            ipc_socket_paths: Vec::new(),
            denied_roots: default_denied_credential_roots(),
            min_abi: 1,
            strict: true,
        }
    }
}

/// Default protected credential directories that must never be overlapped by any allowed root.
pub fn default_denied_credential_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(custom_sg) = std::env::var_os("SECRETGUARD_DIR").map(PathBuf::from) {
        if !custom_sg.as_os_str().is_empty() {
            roots.push(custom_sg);
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
        if !xdg.as_os_str().is_empty() {
            roots.push(xdg.join("gh"));
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        roots.push(home.join(".secretguard"));
        roots.push(home.join(".ssh"));
        roots.push(home.join(".aws"));
        roots.push(home.join(".config").join("gh"));
    }
    roots
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_broad_forbidden_root(path: &Path, home: Option<&Path>) -> bool {
    if path.parent().is_none() {
        return true; // filesystem root "/"
    }
    if let Some(h) = home {
        if path == h {
            return true; // exact $HOME
        }
    }
    false
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

impl LandlockPolicy {
    /// Validates the policy against broad roots (`/`, `$HOME`), `..` traversal,
    /// and any overlap between allowed roots and `denied_roots` (including ancestors).
    pub fn validate(&self) -> Result<(), String> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let all_allowed = self
            .read_only_paths
            .iter()
            .chain(self.read_write_paths.iter())
            .chain(self.ipc_socket_paths.iter());

        for allowed in all_allowed {
            if allowed.as_os_str().is_empty() {
                return Err("Landlock policy error: empty allowed path.".to_string());
            }
            if !allowed.is_absolute() {
                return Err(format!(
                    "Landlock policy error: allowed path '{}' must be absolute.",
                    allowed.display()
                ));
            }
            if has_parent_traversal(allowed) {
                return Err(format!(
                    "Landlock policy error: allowed path '{}' must not contain '..' traversal.",
                    allowed.display()
                ));
            }
            if is_broad_forbidden_root(allowed, home.as_deref()) {
                return Err(format!(
                    "Landlock policy error: overly broad allowed root '{}' is forbidden.",
                    allowed.display()
                ));
            }
            let norm_allowed = std::fs::canonicalize(allowed).unwrap_or_else(|_| allowed.clone());
            if is_broad_forbidden_root(&norm_allowed, home.as_deref()) {
                return Err(format!(
                    "Landlock policy error: canonicalized root '{}' is overly broad and forbidden.",
                    norm_allowed.display()
                ));
            }
            for denied in &self.denied_roots {
                let norm_denied = std::fs::canonicalize(denied).unwrap_or_else(|_| denied.clone());
                if paths_overlap(&norm_allowed, &norm_denied) {
                    return Err(format!(
                        "Landlock policy error: allowed path '{}' overlaps protected credential root '{}'.",
                        norm_allowed.display(),
                        norm_denied.display()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Truthful result of executing a child process under a [`LandlockPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockExecReport {
    pub exit_code: i32,
    pub landlock_abi: Option<u32>,
    pub active_tier: ContainmentTier,
}

/// Result of probing a single OS containment primitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeOutcome {
    /// Feature was detected and, where applicable, verified inside a disposable child process.
    Available { detail: String },
    /// Feature is not supported by the current OS or kernel (`ENOSYS`, `EOPNOTSUPP`, or non-Linux).
    Unsupported,
    /// Kernel feature may exist, but the current process lacks permission to use it (`EPERM`, `EACCES`).
    PermissionDenied { errno: i32 },
    /// Probe failed unexpectedly or was inconclusive (e.g., fork failure, `EINVAL` flag rejection, or unanticipated errno).
    ProbeFailed { reason: String },
}

impl ProbeOutcome {
    pub fn is_available(&self) -> bool {
        matches!(self, ProbeOutcome::Available { .. })
    }
}

/// Truthful runtime containment tier.
///
/// Slice A only probes availability; it never enables enforcement, so
/// [`LinuxContainmentProbe::active_tier`] is always [`ContainmentTier::CooperativeOnly`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainmentTier {
    /// All mandatory configured kernel isolation layers are actively installed and verified.
    Enforced,
    /// At least one kernel isolation layer is active, but one or more mandatory layers are unavailable or disabled.
    Partial,
    /// No kernel-enforced containment is active (cooperative MCP/IPC mediation only).
    CooperativeOnly,
}

/// Parsed Linux kernel release version (e.g. `6.8.0-45-generic` -> `6.8.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub raw: String,
}

/// Full read-only report produced by [`probe_linux_containment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxContainmentProbe {
    pub kernel: Option<KernelVersion>,
    pub landlock_abi: Option<u32>,
    pub landlock: ProbeOutcome,
    pub user_namespace: ProbeOutcome,
    pub network_namespace: ProbeOutcome,
    /// Current-process `PR_GET_SECCOMP` mode (`0` = disabled, `1` = strict, `2` = filter).
    /// Reported separately from [`Self::seccomp`] (filter-installation capability).
    pub seccomp_mode: Option<i32>,
    pub seccomp: ProbeOutcome,
    pub no_new_privs: ProbeOutcome,
    pub close_range: ProbeOutcome,
    pub active_tier: ContainmentTier,
}

/// Parses a kernel release string such as `"6.8.0-45-generic"` into numeric components.
pub fn parse_kernel_version(raw: &str) -> Option<KernelVersion> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let numeric_prefix: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = numeric_prefix.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some(KernelVersion {
        major,
        minor,
        patch,
        raw: trimmed.to_string(),
    })
}

/// Maps a Linux errno value into a precise [`ProbeOutcome`].
///
/// Distinguishes unsupported kernel features (`ENOSYS`, `EOPNOTSUPP`, `EINVAL`)
/// from permission denials (`EPERM`, `EACCES`) and unexpected failures.
pub fn classify_probe_errno(feature: &str, errno: i32) -> ProbeOutcome {
    const EPERM: i32 = 1;
    const EACCES: i32 = 13;
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;
    const EOPNOTSUPP: i32 = 95;

    match errno {
        ENOSYS | EOPNOTSUPP | EINVAL => ProbeOutcome::Unsupported,
        EPERM | EACCES => ProbeOutcome::PermissionDenied { errno },
        other => ProbeOutcome::ProbeFailed {
            reason: format!("{} probe failed with errno {}", feature, other),
        },
    }
}

/// Classifies the errno returned by a disposable-child `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, NULL)`
/// probe (after `PR_SET_NO_NEW_PRIVS = 1`).
///
/// `EFAULT` is evidence that the kernel reached filter-program validation; it is **not** proof
/// that a valid production BPF filter can be installed under every runtime policy.
pub fn classify_seccomp_filter_errno(errno: i32) -> ProbeOutcome {
    const EPERM: i32 = 1;
    const EACCES: i32 = 13;
    const EFAULT: i32 = 14;
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;

    match errno {
        EFAULT => ProbeOutcome::Available {
            detail: "SECCOMP_MODE_FILTER reached filter validation (EFAULT on null prog; not proof of production install)".to_string(),
        },
        ENOSYS | EINVAL => ProbeOutcome::Unsupported,
        EPERM | EACCES => ProbeOutcome::PermissionDenied { errno },
        other => ProbeOutcome::ProbeFailed {
            reason: format!("seccomp filter probe inconclusive (errno {})", other),
        },
    }
}

/// Decodes the exit status of the two-step disposable-child `network_namespace` probe:
/// - `0`: both `CLONE_NEWUSER` and `CLONE_NEWNET` succeeded.
/// - `1..=60`: `CLONE_NEWUSER` succeeded, then `CLONE_NEWNET` failed with `errno = code`.
/// - `65..=124`: `CLONE_NEWUSER` failed first with `errno = code - 64` (so `CLONE_NEWNET` was not reached).
/// - `126` or other: unexpected / out-of-range failure.
pub fn classify_netns_child_exit(code: i32) -> ProbeOutcome {
    match code {
        0 => ProbeOutcome::Available {
            detail: "unshare(CLONE_NEWUSER) then unshare(CLONE_NEWNET) succeeded".to_string(),
        },
        1..=60 => classify_probe_errno("network_namespace(CLONE_NEWNET)", code),
        65..=124 => {
            let userns_errno = code - 64;
            match classify_probe_errno("network_namespace(blocked_by_CLONE_NEWUSER)", userns_errno)
            {
                ProbeOutcome::PermissionDenied { errno } => {
                    ProbeOutcome::PermissionDenied { errno }
                }
                ProbeOutcome::Unsupported => ProbeOutcome::ProbeFailed {
                    reason: format!(
                        "CLONE_NEWUSER unsupported (errno {}), so CLONE_NEWNET could not be tested",
                        userns_errno
                    ),
                },
                other => other,
            }
        }
        _ => ProbeOutcome::ProbeFailed {
            reason: format!("network_namespace probe returned unexpected code {}", code),
        },
    }
}

/// Classifies the errno returned by `SYS_close_range(u32::MAX, u32::MAX, CLOSE_RANGE_CLOEXEC)`.
///
/// Only `rc == 0` reports `CLOSE_RANGE_CLOEXEC` support; `EINVAL` is separated from `ENOSYS`
/// so callers can distinguish missing syscall from unsupported flags or range rejection.
pub fn classify_close_range_errno(errno: i32) -> ProbeOutcome {
    const EINVAL: i32 = 22;
    const ENOSYS: i32 = 38;

    match errno {
        ENOSYS => ProbeOutcome::Unsupported,
        EINVAL => ProbeOutcome::ProbeFailed {
            reason: "SYS_close_range present, but CLOSE_RANGE_CLOEXEC probe returned EINVAL; use /proc/self/fd fallback".to_string(),
        },
        other => classify_probe_errno("close_range", other),
    }
}

/// Computes the truthful active [`ContainmentTier`] from **currently installed** layers.
///
/// Capability availability alone must never be passed as `true` here.
pub fn derive_active_tier(
    landlock_active: bool,
    netns_active: bool,
    seccomp_active: bool,
    require_all_mandatory: bool,
) -> ContainmentTier {
    match (landlock_active, netns_active, seccomp_active) {
        (false, false, false) => ContainmentTier::CooperativeOnly,
        (true, true, true) => ContainmentTier::Enforced,
        _ if require_all_mandatory => ContainmentTier::Partial,
        _ => ContainmentTier::Partial,
    }
}

/// Probes Linux OS-enforced containment capabilities in a strictly read-only manner.
///
/// On non-Linux platforms, returns `ProbeOutcome::Unsupported` for all Linux primitives
/// and `active_tier: ContainmentTier::CooperativeOnly`.
pub fn probe_linux_containment() -> LinuxContainmentProbe {
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe()
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxContainmentProbe {
            kernel: None,
            landlock_abi: None,
            landlock: ProbeOutcome::Unsupported,
            user_namespace: ProbeOutcome::Unsupported,
            network_namespace: ProbeOutcome::Unsupported,
            seccomp_mode: None,
            seccomp: ProbeOutcome::Unsupported,
            no_new_privs: ProbeOutcome::Unsupported,
            close_range: ProbeOutcome::Unsupported,
            active_tier: derive_active_tier(false, false, false, true),
        }
    }
}

/// Executes `program` with `args` inside a child process confined by `policy`.
///
/// Security contract:
/// - Validates `policy` in the parent and opens allowed roots as pinned `O_PATH | O_CLOEXEC`
///   descriptors before `fork()` (eliminating path-reopen TOCTOU races).
/// - Closes every inherited file descriptor not in `0, 1, 2` or `preserve_fds` inside the child.
/// - Installs `PR_SET_NO_NEW_PRIVS` and the ABI-masked Landlock ruleset inside the child only.
/// - Never modifies the parent SecretGuard process.
/// - On success, reports `ContainmentTier::Partial` (Landlock alone never reports `Enforced`).
pub fn run_confined_with_landlock(
    program: &Path,
    args: &[&str],
    policy: &LandlockPolicy,
    preserve_fds: &[i32],
) -> Result<LandlockExecReport, String> {
    run_confined_with_landlock_and_env(program, args, policy, preserve_fds, None)
}

/// Validates an explicit `execve` environment list before `fork()`.
///
/// Rejects empty keys, `'='`, `'\0'`, control characters in keys, duplicate keys,
/// and NUL bytes in values.
pub fn validate_explicit_env(env: &[(&str, &str)]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::with_capacity(env.len());
    for &(k, v) in env {
        if k.is_empty() {
            return Err("Environment validation error: empty key is forbidden.".to_string());
        }
        if k.contains('=') || k.contains('\0') || k.chars().any(char::is_control) {
            return Err(format!(
                "Environment validation error: key {:?} contains forbidden character ('=', NUL, or control).",
                k
            ));
        }
        if !seen.insert(k) {
            return Err(format!(
                "Environment validation error: duplicate key '{}'.",
                k
            ));
        }
        if v.contains('\0') {
            return Err(format!(
                "Environment validation error: value for key '{}' contains NUL byte.",
                k
            ));
        }
    }
    Ok(())
}

/// Decodes bytes read from the child's atomic `O_CLOEXEC` status pipe.
///
/// - `Ok(None)`: clean EOF (`0` bytes, no read error) -> `execve` succeeded.
/// - `Ok(Some((stage, errno)))`: exact 5-byte failure record from child.
/// - `Err(...)`: read error or truncated (`1..=4` byte) status message -> fail closed.
pub fn decode_child_status_pipe(
    bytes: &[u8],
    read_errno: Option<i32>,
) -> Result<Option<(u8, i32)>, String> {
    if let Some(errno) = read_errno {
        return Err(format!(
            "Security Fail-Closed: Failed reading child status pipe (errno {}).",
            errno
        ));
    }
    match bytes.len() {
        0 => Ok(None),
        5 => Ok(Some((
            bytes[0],
            i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
        ))),
        n => Err(format!(
            "Security Fail-Closed: Truncated child status pipe message ({} bytes; expected 0 or 5).",
            n
        )),
    }
}

/// Same as [`run_confined_with_landlock`], allowing an explicit minimal environment slice
/// (`execve`) so parent secrets (e.g., `GITHUB_TOKEN`, `SECRETGUARD_KEY`) are never inherited.
pub fn run_confined_with_landlock_and_env(
    program: &Path,
    args: &[&str],
    policy: &LandlockPolicy,
    preserve_fds: &[i32],
    explicit_env: Option<&[(&str, &str)]>,
) -> Result<LandlockExecReport, String> {
    policy.validate()?;
    if let Some(env) = explicit_env {
        validate_explicit_env(env)?;
    }

    #[cfg(target_os = "linux")]
    {
        linux_impl::run_confined(program, args, policy, preserve_fds, explicit_env)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (program, args, preserve_fds, explicit_env);
        if policy.strict {
            Err(
                "Security Fail-Closed: Landlock enforcement is unavailable on this platform (strict mode)."
                    .to_string(),
            )
        } else {
            Err(
                "Landlock enforcement is unavailable on this platform (active_tier=CooperativeOnly)."
                    .to_string(),
            )
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

    fn read_kernel_version() -> Option<KernelVersion> {
        let content = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
        parse_kernel_version(&content)
    }

    fn probe_landlock() -> (Option<u32>, ProbeOutcome) {
        // SAFETY: Querying LANDLOCK_CREATE_RULESET_VERSION with NULL/0 is a read-only
        // kernel interface check that creates no ruleset and installs no restrictions.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 0 {
            let abi = rc as u32;
            (
                Some(abi),
                ProbeOutcome::Available {
                    detail: format!("Landlock ABI v{}", abi),
                },
            )
        } else {
            let errno = unsafe { *libc::__errno_location() };
            (None, classify_probe_errno("landlock", errno))
        }
    }

    fn probe_seccomp_mode() -> Option<i32> {
        // SAFETY: PR_GET_SECCOMP is a read-only query; it installs no BPF filter.
        let rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        if rc >= 0 {
            Some(rc as i32)
        } else {
            None
        }
    }

    fn probe_seccomp_filter_capability() -> ProbeOutcome {
        // SAFETY: Runs inside a disposable forked child. Sets PR_SET_NO_NEW_PRIVS then probes
        // PR_SET_SECCOMP(SECCOMP_MODE_FILTER, NULL); never installs a filter in parent or child.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let errno = unsafe { *libc::__errno_location() };
            return ProbeOutcome::ProbeFailed {
                reason: format!("seccomp fork failed with errno {}", errno),
            };
        }
        if pid == 0 {
            let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if nnp != 0 {
                let errno = unsafe { *libc::__errno_location() };
                unsafe {
                    libc::_exit(if (1..=125).contains(&errno) {
                        errno
                    } else {
                        126
                    })
                };
            }
            let rc = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    std::ptr::null::<libc::c_void>(),
                    0,
                    0,
                )
            };
            let code = if rc == 0 {
                125 // Unexpected success on NULL prog; report inconclusive.
            } else {
                let errno = unsafe { *libc::__errno_location() };
                if (1..=124).contains(&errno) {
                    errno
                } else {
                    126
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(pid, &mut status, 0) };
            if w < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                return ProbeOutcome::ProbeFailed {
                    reason: format!("seccomp waitpid failed with errno {}", errno),
                };
            }
            break;
        }
        if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            if code == 125 || code == 126 {
                ProbeOutcome::ProbeFailed {
                    reason: format!("seccomp filter probe inconclusive (code {})", code),
                }
            } else {
                classify_seccomp_filter_errno(code)
            }
        } else {
            ProbeOutcome::ProbeFailed {
                reason: "seccomp probe child terminated abnormally".to_string(),
            }
        }
    }

    /// Runs a side-effecting probe closure inside a disposable `fork()` child process
    /// and decodes its exit code (`0` = success, `1..=125` = errno, `126` = unexpected).
    fn run_in_disposable_child<F>(feature: &str, ok_detail: &str, op: F) -> ProbeOutcome
    where
        F: FnOnce() -> i32,
    {
        // SAFETY: The child executes only async-signal-safe syscalls and immediately
        // calls `_exit`, never returning into parent Rust frames or flushing parent stdio.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let errno = unsafe { *libc::__errno_location() };
            return ProbeOutcome::ProbeFailed {
                reason: format!("{} fork failed with errno {}", feature, errno),
            };
        }
        if pid == 0 {
            let code = op();
            let exit_code = if code == 0 {
                0
            } else if (1..=125).contains(&code) {
                code
            } else {
                126
            };
            unsafe { libc::_exit(exit_code) };
        }

        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(pid, &mut status, 0) };
            if w < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                return ProbeOutcome::ProbeFailed {
                    reason: format!("{} waitpid failed with errno {}", feature, errno),
                };
            }
            break;
        }

        if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            if code == 0 {
                ProbeOutcome::Available {
                    detail: ok_detail.to_string(),
                }
            } else if code == 126 {
                ProbeOutcome::ProbeFailed {
                    reason: format!("{} probe returned out-of-range errno", feature),
                }
            } else {
                classify_probe_errno(feature, code)
            }
        } else {
            ProbeOutcome::ProbeFailed {
                reason: format!("{} probe child terminated abnormally", feature),
            }
        }
    }

    fn probe_no_new_privs() -> ProbeOutcome {
        run_in_disposable_child("no_new_privs", "PR_SET_NO_NEW_PRIVS supported", || {
            // SAFETY: Executed only inside disposable child; never affects parent process.
            let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc == 0 {
                0
            } else {
                unsafe { *libc::__errno_location() }
            }
        })
    }

    fn probe_user_namespace() -> ProbeOutcome {
        run_in_disposable_child("user_namespace", "unshare(CLONE_NEWUSER) succeeded", || {
            // SAFETY: Executed only inside disposable child; never alters parent namespaces.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            if rc == 0 {
                0
            } else {
                unsafe { *libc::__errno_location() }
            }
        })
    }

    fn probe_network_namespace() -> ProbeOutcome {
        // Two-step disposable-child probe so CLONE_NEWUSER failures are never
        // misattributed as CLONE_NEWNET failures.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let errno = unsafe { *libc::__errno_location() };
            return ProbeOutcome::ProbeFailed {
                reason: format!("network_namespace fork failed with errno {}", errno),
            };
        }
        if pid == 0 {
            let user_rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            if user_rc != 0 {
                let errno = unsafe { *libc::__errno_location() };
                let code = if (1..=60).contains(&errno) {
                    errno + 64
                } else {
                    126
                };
                unsafe { libc::_exit(code) };
            }
            let net_rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            if net_rc != 0 {
                let errno = unsafe { *libc::__errno_location() };
                let code = if (1..=60).contains(&errno) {
                    errno
                } else {
                    126
                };
                unsafe { libc::_exit(code) };
            }
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(pid, &mut status, 0) };
            if w < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                return ProbeOutcome::ProbeFailed {
                    reason: format!("network_namespace waitpid failed with errno {}", errno),
                };
            }
            break;
        }
        if libc::WIFEXITED(status) {
            classify_netns_child_exit(libc::WEXITSTATUS(status))
        } else {
            ProbeOutcome::ProbeFailed {
                reason: "network_namespace probe child terminated abnormally".to_string(),
            }
        }
    }

    fn probe_close_range() -> ProbeOutcome {
        // SAFETY: Passing first=u32::MAX, last=u32::MAX with CLOSE_RANGE_CLOEXEC marks
        // no real file descriptor and only probes kernel support for SYS_close_range.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                u32::MAX as libc::c_uint,
                u32::MAX as libc::c_uint,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        if rc == 0 {
            ProbeOutcome::Available {
                detail: "SYS_close_range with CLOSE_RANGE_CLOEXEC supported".to_string(),
            }
        } else {
            let errno = unsafe { *libc::__errno_location() };
            classify_close_range_errno(errno)
        }
    }

    pub fn probe() -> LinuxContainmentProbe {
        let kernel = read_kernel_version();
        let (landlock_abi, landlock) = probe_landlock();
        let user_namespace = probe_user_namespace();
        let network_namespace = probe_network_namespace();
        let seccomp_mode = probe_seccomp_mode();
        let seccomp = probe_seccomp_filter_capability();
        let no_new_privs = probe_no_new_privs();
        let close_range = probe_close_range();

        // Slice A never installs enforcement layers, so active_tier is always CooperativeOnly.
        LinuxContainmentProbe {
            kernel,
            landlock_abi,
            landlock,
            user_namespace,
            network_namespace,
            seccomp_mode,
            seccomp,
            no_new_privs,
            close_range,
            active_tier: derive_active_tier(false, false, false, true),
        }
    }

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;

    struct PinnedRuleFd {
        fd: libc::c_int,
        access: u64,
    }

    impl Drop for PinnedRuleFd {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
            }
        }
    }

    fn open_pinned_path_fd(
        path: &Path,
        access: u64,
        require_dir: bool,
        denied_roots: &[PathBuf],
        home: Option<&Path>,
    ) -> Result<PinnedRuleFd, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("Path '{}' contains NUL byte.", path.display()))?;
        // SAFETY: Opens with O_PATH | O_CLOEXEC | O_NOFOLLOW so a final symlink is never followed,
        // the descriptor cannot be used for I/O, and it cannot leak past execve.
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let errno = unsafe { *libc::__errno_location() };
            return Err(format!(
                "Security Fail-Closed: Failed to pin Landlock root '{}' (errno {}; symlinks refused).",
                path.display(),
                errno
            ));
        }

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::close(fd);
            }
            return Err(format!(
                "Failed to fstat pinned Landlock root '{}' (errno {}).",
                path.display(),
                errno
            ));
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            unsafe {
                libc::close(fd);
            }
            return Err(format!(
                "Security Fail-Closed: Landlock root '{}' is a symbolic link.",
                path.display()
            ));
        }
        if require_dir && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            unsafe {
                libc::close(fd);
            }
            return Err(format!(
                "Landlock root '{}' is not a directory.",
                path.display()
            ));
        }
        if st.st_nlink == 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(format!(
                "Security Fail-Closed: Pinned Landlock root '{}' is unlinked (st_nlink == 0).",
                path.display()
            ));
        }

        // Re-verify the kernel-resolved canonical path of the pinned descriptor against
        // forbidden broad roots and denied credential roots (closes validate-to-open TOCTOU).
        // Note: on Linux, bind mounts and mount aliases share device/inode with their source
        // mount; `/proc/self/fd/{fd}` resolves intermediate symlinks in the kernel, though it
        // reflects the opened mount namespace view rather than every possible alias mount.
        let proc_fd_path = format!("/proc/self/fd/{}", fd);
        match std::fs::read_link(&proc_fd_path) {
            Ok(real_path) => {
                if real_path
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(b" (deleted)")
                {
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(format!(
                        "Security Fail-Closed: Pinned Landlock root '{}' resolves to a deleted path.",
                        path.display()
                    ));
                }
                if is_broad_forbidden_root(&real_path, home) {
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(format!(
                        "Security Fail-Closed: Pinned Landlock root resolved to overly broad path '{}'.",
                        real_path.display()
                    ));
                }
                for denied in denied_roots {
                    let norm_denied =
                        std::fs::canonicalize(denied).unwrap_or_else(|_| denied.clone());
                    if paths_overlap(&real_path, &norm_denied) {
                        unsafe {
                            libc::close(fd);
                        }
                        return Err(format!(
                            "Security Fail-Closed: Pinned Landlock root '{}' overlaps protected credential root '{}'.",
                            real_path.display(),
                            norm_denied.display()
                        ));
                    }
                }
            }
            Err(e) => {
                unsafe {
                    libc::close(fd);
                }
                return Err(format!(
                    "Security Fail-Closed: Cannot verify pinned Landlock root via '{}' ({}).",
                    proc_fd_path, e
                ));
            }
        }
        Ok(PinnedRuleFd { fd, access })
    }

    fn parse_fd_name_ascii(bytes: &[u8]) -> Option<i32> {
        if bytes.is_empty() {
            return None;
        }
        let mut val: i32 = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
        }
        Some(val)
    }

    /// Closes every open fd > 2 that is not present in sorted, deduplicated `keep_fds`.
    /// Tries gap-based `SYS_close_range(first, last, 0)` first (covers up to `u32::MAX` in
    /// O(len(keep_fds)) syscalls), falling back to `/proc/self/fd` `getdents64`, then `RLIMIT_NOFILE`.
    /// Uses only async-signal-safe syscalls inside the forked child.
    unsafe fn close_unlisted_fds_child(sorted_keep_fds: &[i32]) {
        // 1. Try gap-based SYS_close_range covering [3..=u32::MAX].
        let mut cursor: u64 = 3;
        let mut close_range_ok = true;
        for &keep in sorted_keep_fds {
            if keep < 3 {
                continue;
            }
            let keep_u64 = keep as u64;
            if keep_u64 > cursor {
                let rc = libc::syscall(
                    libc::SYS_close_range,
                    cursor as libc::c_uint,
                    (keep_u64 - 1) as libc::c_uint,
                    0 as libc::c_uint,
                );
                if rc != 0 {
                    close_range_ok = false;
                    break;
                }
            }
            cursor = keep_u64.saturating_add(1);
        }
        if close_range_ok && cursor <= u32::MAX as u64 {
            let rc = libc::syscall(
                libc::SYS_close_range,
                cursor as libc::c_uint,
                u32::MAX as libc::c_uint,
                0 as libc::c_uint,
            );
            if rc != 0 {
                close_range_ok = false;
            }
        }
        if close_range_ok {
            return;
        }

        // 2. Fallback: walk /proc/self/fd with zero-allocation stack buffer.
        let dir_path = b"/proc/self/fd\0";
        let dfd = libc::open(
            dir_path.as_ptr() as *const libc::c_char,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if dfd < 0 {
            let mut rl: libc::rlimit = std::mem::zeroed();
            let upper = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                (rl.rlim_cur as usize).clamp(4096, 65536) as i32
            } else {
                4096
            };
            for fd in 3..upper {
                if !sorted_keep_fds.contains(&fd) {
                    libc::close(fd);
                }
            }
            return;
        }

        #[repr(C)]
        struct Dirent64Header {
            _d_ino: u64,
            _d_off: i64,
            d_reclen: u16,
            _d_type: u8,
        }

        let mut buf = [0u8; 4096];
        loop {
            let nread = libc::syscall(
                libc::SYS_getdents64,
                dfd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            );
            if nread <= 0 {
                break;
            }
            let mut pos = 0usize;
            while pos < nread as usize {
                let hdr = &*(buf.as_ptr().add(pos) as *const Dirent64Header);
                let reclen = hdr.d_reclen as usize;
                if reclen < std::mem::size_of::<Dirent64Header>() + 1
                    || pos + reclen > nread as usize
                {
                    break;
                }
                let name_start = pos + std::mem::size_of::<Dirent64Header>();
                let mut name_end = name_start;
                while name_end < pos + reclen && buf[name_end] != 0 {
                    name_end += 1;
                }
                if let Some(fd) = parse_fd_name_ascii(&buf[name_start..name_end]) {
                    if fd > 2 && fd != dfd && !sorted_keep_fds.contains(&fd) {
                        libc::close(fd);
                    }
                }
                pos += reclen;
            }
        }
        libc::close(dfd);
    }

    unsafe fn write_child_error(err_fd: libc::c_int, stage: u8, errno: i32) -> ! {
        let mut msg = [0u8; 5];
        msg[0] = stage;
        msg[1..5].copy_from_slice(&errno.to_le_bytes());
        let mut written = 0usize;
        while written < msg.len() {
            let n = libc::write(
                err_fd,
                msg[written..].as_ptr() as *const libc::c_void,
                msg.len() - written,
            );
            if n < 0 {
                if *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            written += n as usize;
        }
        libc::close(err_fd);
        libc::_exit(127);
    }

    pub fn run_confined(
        program: &Path,
        args: &[&str],
        policy: &LandlockPolicy,
        preserve_fds: &[i32],
        explicit_env: Option<&[(&str, &str)]>,
    ) -> Result<LandlockExecReport, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        // Validate preserved FDs in the parent before fork().
        let mut keep_fds: Vec<i32> = Vec::with_capacity(preserve_fds.len() + 1);
        for &fd in preserve_fds {
            if fd < 0 {
                return Err(format!(
                    "Security Fail-Closed: Invalid negative preserved fd {}.",
                    fd
                ));
            }
            if fd > 2 {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(fd, &mut st) } != 0 {
                    return Err(format!(
                        "Security Fail-Closed: Preserved fd {} is not an open descriptor.",
                        fd
                    ));
                }
                keep_fds.push(fd);
            }
        }

        let (abi_opt, landlock_outcome) = probe_landlock();
        let abi = match abi_opt {
            Some(a) if a >= policy.min_abi => a,
            Some(a) if policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock ABI v{} is below required minimum v{}.",
                    a, policy.min_abi
                ));
            }
            None if policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock unavailable ({:?}).",
                    landlock_outcome
                ));
            }
            _ => 0,
        };

        let prog_c = CString::new(program.as_os_str().as_bytes())
            .map_err(|_| format!("Program path '{}' contains NUL byte.", program.display()))?;
        let mut argv_c: Vec<CString> = Vec::with_capacity(args.len() + 1);
        argv_c.push(prog_c.clone());
        for a in args {
            argv_c.push(CString::new(*a).map_err(|_| "Argument contains NUL byte.".to_string())?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let env_c: Option<Vec<CString>> = match explicit_env {
            Some(pairs) => {
                let mut vec = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    vec.push(
                        CString::new(format!("{}={}", k, v))
                            .map_err(|_| "Environment entry contains NUL byte.".to_string())?,
                    );
                }
                Some(vec)
            }
            None => None,
        };
        let env_ptrs: Option<Vec<*const libc::c_char>> = env_c.as_ref().map(|vec| {
            let mut ptrs: Vec<*const libc::c_char> = vec.iter().map(|s| s.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            ptrs
        });

        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        let mut pinned_rules: Vec<PinnedRuleFd> = Vec::new();
        let mut landlock_enabled = false;
        if abi >= 1 {
            let ro_access = landlock_read_only_access_for_abi(abi);
            let rw_access = landlock_read_write_access_for_abi(abi);
            let sock_access = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE)
                & landlock_handled_access_fs_for_abi(abi);
            for p in &policy.read_only_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    ro_access,
                    true,
                    &policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &policy.read_write_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    rw_access,
                    true,
                    &policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &policy.ipc_socket_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    sock_access,
                    false,
                    &policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            landlock_enabled = true;
        }

        let handled_fs = if landlock_enabled {
            landlock_handled_access_fs_for_abi(abi)
        } else {
            0
        };

        // Atomic O_CLOEXEC status pipe eliminates exit-code collisions with real child exits.
        let mut err_pipe = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe2(err_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            let errno = unsafe { *libc::__errno_location() };
            return Err(format!(
                "Security Fail-Closed: Failed to create child status pipe (errno {}).",
                errno
            ));
        }
        let err_read_fd = err_pipe[0];
        let err_write_fd = err_pipe[1];

        keep_fds.push(err_write_fd);
        keep_fds.sort_unstable();
        keep_fds.dedup();

        // SAFETY: All allocations (CString, argv_ptrs, env_ptrs, pinned_rules, keep_fds) happen
        // before fork. Inside the child, only async-signal-safe syscalls execute before execve/_exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::close(err_read_fd);
                libc::close(err_write_fd);
            }
            return Err(format!("Failed to fork confined child (errno {}).", errno));
        }
        if pid == 0 {
            unsafe {
                libc::close(err_read_fd);

                // 1. Harden dumpability & install PR_SET_NO_NEW_PRIVS before Landlock.
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 1, *libc::__errno_location());
                }
                if landlock_enabled && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 2, *libc::__errno_location());
                }

                // 2. Build and enforce Landlock ruleset using parent-pinned O_PATH descriptors.
                if landlock_enabled {
                    let attr = LandlockRulesetAttr {
                        handled_access_fs: handled_fs,
                    };
                    let ruleset_fd = libc::syscall(
                        libc::SYS_landlock_create_ruleset,
                        &attr as *const LandlockRulesetAttr,
                        std::mem::size_of::<LandlockRulesetAttr>(),
                        0u32,
                    ) as libc::c_int;
                    if ruleset_fd < 0 {
                        write_child_error(err_write_fd, 3, *libc::__errno_location());
                    }
                    for rule in &pinned_rules {
                        let pb = LandlockPathBeneathAttr {
                            allowed_access: rule.access,
                            parent_fd: rule.fd,
                        };
                        let rc = libc::syscall(
                            libc::SYS_landlock_add_rule,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            &pb as *const LandlockPathBeneathAttr,
                            0u32,
                        );
                        if rc != 0 {
                            let errno = *libc::__errno_location();
                            libc::close(ruleset_fd);
                            write_child_error(err_write_fd, 4, errno);
                        }
                    }
                    let restrict_rc =
                        libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
                    let restrict_errno = *libc::__errno_location();
                    libc::close(ruleset_fd);
                    if restrict_rc != 0 {
                        write_child_error(err_write_fd, 5, restrict_errno);
                    }
                }

                // 3. Close every descriptor except 0, 1, 2, err_write_fd, and explicitly preserved fds.
                close_unlisted_fds_child(&keep_fds);

                // 4. Replace child image; O_CLOEXEC closes err_write_fd atomically on success.
                match &env_ptrs {
                    Some(ep) => {
                        libc::execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), ep.as_ptr());
                    }
                    None => {
                        libc::execv(prog_c.as_ptr(), argv_ptrs.as_ptr());
                    }
                }
                write_child_error(err_write_fd, 6, *libc::__errno_location());
            }
        }

        // Parent closes write end & pinned O_PATH descriptors promptly.
        unsafe {
            libc::close(err_write_fd);
        }
        drop(pinned_rules);

        let mut status_buf = [0u8; 5];
        let mut status_len = 0usize;
        let mut status_read_errno: Option<i32> = None;
        while status_len < status_buf.len() {
            let n = unsafe {
                libc::read(
                    err_read_fd,
                    status_buf[status_len..].as_mut_ptr() as *mut libc::c_void,
                    status_buf.len() - status_len,
                )
            };
            if n < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                status_read_errno = Some(errno);
                break;
            }
            if n == 0 {
                break;
            }
            status_len += n as usize;
        }
        unsafe {
            libc::close(err_read_fd);
        }

        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(pid, &mut status, 0) };
            if w < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    continue;
                }
                return Err(format!(
                    "waitpid failed for confined child (errno {}).",
                    errno
                ));
            }
            break;
        }

        if let Some((stage, errno)) =
            decode_child_status_pipe(&status_buf[..status_len], status_read_errno)?
        {
            let stage_name = match stage {
                1 => "PR_SET_DUMPABLE",
                2 => "PR_SET_NO_NEW_PRIVS",
                3 => "landlock_create_ruleset",
                4 => "landlock_add_rule",
                5 => "landlock_restrict_self",
                6 => "execve",
                _ => "unknown_stage",
            };
            return Err(format!(
                "Security Fail-Closed: Confined child failed at '{}' (errno {}).",
                stage_name, errno
            ));
        }

        let exit_code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            return Err("Confined child terminated abnormally.".to_string());
        };

        Ok(LandlockExecReport {
            exit_code,
            landlock_abi: if landlock_enabled { Some(abi) } else { None },
            active_tier: derive_active_tier(landlock_enabled, false, false, true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_kernel_version() {
        let v = parse_kernel_version("6.8.0-45-generic\n").expect("valid kernel");
        assert_eq!(v.major, 6);
        assert_eq!(v.minor, 8);
        assert_eq!(v.patch, 0);
        assert_eq!(v.raw, "6.8.0-45-generic");

        let short = parse_kernel_version("5.15").expect("short kernel");
        assert_eq!((short.major, short.minor, short.patch), (5, 15, 0));

        assert!(parse_kernel_version("").is_none());
        assert!(parse_kernel_version("not-a-version").is_none());
    }

    #[test]
    fn test_classify_probe_errno_distinguishes_outcomes() {
        assert_eq!(
            classify_probe_errno("landlock", 38),
            ProbeOutcome::Unsupported
        );
        assert_eq!(
            classify_probe_errno("landlock", 95),
            ProbeOutcome::Unsupported
        );
        assert_eq!(
            classify_probe_errno("landlock", 22),
            ProbeOutcome::Unsupported
        );

        assert_eq!(
            classify_probe_errno("user_namespace", 1),
            ProbeOutcome::PermissionDenied { errno: 1 }
        );
        assert_eq!(
            classify_probe_errno("user_namespace", 13),
            ProbeOutcome::PermissionDenied { errno: 13 }
        );

        match classify_probe_errno("seccomp", 12) {
            ProbeOutcome::ProbeFailed { reason } => {
                assert!(reason.contains("seccomp"));
                assert!(reason.contains("12"));
            }
            other => panic!("Expected ProbeFailed, got {:?}", other),
        }
    }

    #[test]
    fn test_derive_active_tier_never_infers_enforced_from_partial() {
        assert_eq!(
            derive_active_tier(false, false, false, true),
            ContainmentTier::CooperativeOnly
        );
        assert_eq!(
            derive_active_tier(true, false, false, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_active_tier(true, true, false, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_active_tier(true, false, true, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_active_tier(true, true, true, true),
            ContainmentTier::Enforced
        );
    }

    #[test]
    fn test_probe_linux_containment_truthful_active_tier() {
        let report = probe_linux_containment();
        // Slice A never enables enforcement on any platform.
        assert_eq!(report.active_tier, ContainmentTier::CooperativeOnly);

        #[cfg(not(target_os = "linux"))]
        {
            assert!(report.kernel.is_none());
            assert!(report.landlock_abi.is_none());
            assert_eq!(report.landlock, ProbeOutcome::Unsupported);
            assert_eq!(report.user_namespace, ProbeOutcome::Unsupported);
            assert_eq!(report.network_namespace, ProbeOutcome::Unsupported);
            assert!(report.seccomp_mode.is_none());
            assert_eq!(report.seccomp, ProbeOutcome::Unsupported);
            assert_eq!(report.no_new_privs, ProbeOutcome::Unsupported);
            assert_eq!(report.close_range, ProbeOutcome::Unsupported);
        }
    }

    #[test]
    fn test_classify_seccomp_filter_errno() {
        assert!(classify_seccomp_filter_errno(14).is_available()); // EFAULT -> reached filter validation
        assert_eq!(classify_seccomp_filter_errno(38), ProbeOutcome::Unsupported); // ENOSYS
        assert_eq!(classify_seccomp_filter_errno(22), ProbeOutcome::Unsupported); // EINVAL
        assert_eq!(
            classify_seccomp_filter_errno(1),
            ProbeOutcome::PermissionDenied { errno: 1 }
        );
        assert!(matches!(
            classify_seccomp_filter_errno(12),
            ProbeOutcome::ProbeFailed { .. }
        ));
    }

    #[test]
    fn test_classify_netns_child_exit_distinguishes_userns_vs_netns() {
        assert!(classify_netns_child_exit(0).is_available());

        // 1..=60 => CLONE_NEWUSER succeeded, CLONE_NEWNET failed
        assert_eq!(
            classify_netns_child_exit(1),
            ProbeOutcome::PermissionDenied { errno: 1 }
        );
        assert_eq!(classify_netns_child_exit(38), ProbeOutcome::Unsupported);

        // 65..=124 => CLONE_NEWUSER failed first with errno = code - 64
        assert_eq!(
            classify_netns_child_exit(64 + 1),
            ProbeOutcome::PermissionDenied { errno: 1 }
        );
        match classify_netns_child_exit(64 + 38) {
            ProbeOutcome::ProbeFailed { reason } => {
                assert!(reason.contains("CLONE_NEWUSER unsupported"));
                assert!(reason.contains("CLONE_NEWNET could not be tested"));
            }
            other => panic!("Expected ProbeFailed, got {:?}", other),
        }

        // Out-of-range / unexpected exit code
        assert!(matches!(
            classify_netns_child_exit(126),
            ProbeOutcome::ProbeFailed { .. }
        ));
    }

    #[test]
    fn test_classify_close_range_errno_separates_einval_from_enosys() {
        assert_eq!(classify_close_range_errno(38), ProbeOutcome::Unsupported); // ENOSYS
        match classify_close_range_errno(22) {
            // EINVAL -> syscall present, flag rejected; must NOT report Available
            ProbeOutcome::ProbeFailed { reason } => {
                assert!(reason.contains("CLOSE_RANGE_CLOEXEC"));
                assert!(reason.contains("fallback"));
            }
            other => panic!("Expected ProbeFailed for EINVAL, got {:?}", other),
        }
        assert_eq!(
            classify_close_range_errno(1),
            ProbeOutcome::PermissionDenied { errno: 1 }
        );
    }

    #[cfg(target_os = "linux")]
    static LINUX_FD_SNAPSHOT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_probe_preserves_parent_state_and_namespaces() {
        use std::collections::BTreeSet;
        let _fd_guard = LINUX_FD_SNAPSHOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        fn read_ns_ids() -> BTreeSet<(String, String)> {
            let mut out = BTreeSet::new();
            for entry in std::fs::read_dir("/proc/self/ns").expect("read /proc/self/ns") {
                let entry = entry.expect("ns entry");
                let name = entry.file_name().to_string_lossy().to_string();
                let target = std::fs::read_link(entry.path())
                    .expect("readlink ns")
                    .to_string_lossy()
                    .to_string();
                out.insert((name, target));
            }
            out
        }

        fn read_open_fds() -> BTreeSet<String> {
            std::fs::read_dir("/proc/self/fd")
                .expect("read /proc/self/fd")
                .map(|e| {
                    e.expect("fd entry")
                        .file_name()
                        .to_string_lossy()
                        .to_string()
                })
                .collect()
        }

        fn read_seccomp_mode() -> i32 {
            // SAFETY: Read-only query.
            unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }
        }

        let ns_before = read_ns_ids();
        let fds_before = read_open_fds();
        let seccomp_before = read_seccomp_mode();

        let report = probe_linux_containment();
        assert_eq!(report.active_tier, ContainmentTier::CooperativeOnly);
        assert!(report.kernel.is_some());

        let ns_after = read_ns_ids();
        let fds_after = read_open_fds();
        let seccomp_after = read_seccomp_mode();

        assert_eq!(ns_before, ns_after, "parent namespace IDs must not change");
        assert_eq!(
            fds_before, fds_after,
            "parent open file descriptor set must not change"
        );
        assert_eq!(
            seccomp_before, seccomp_after,
            "parent seccomp mode must not change"
        );
        assert_eq!(report.seccomp_mode, Some(seccomp_before));
        eprintln!(
            "Linux probe report: kernel={:?}, landlock={:?}, user_ns={:?}, net_ns={:?}, seccomp_mode={:?}, seccomp={:?}, no_new_privs={:?}, close_range={:?}, active_tier={:?}",
            report.kernel,
            report.landlock,
            report.user_namespace,
            report.network_namespace,
            report.seccomp_mode,
            report.seccomp,
            report.no_new_privs,
            report.close_range,
            report.active_tier
        );
    }

    #[test]
    fn test_landlock_abi_rights_masking() {
        let v1 = landlock_handled_access_fs_for_abi(1);
        assert_ne!(v1 & LANDLOCK_ACCESS_FS_READ_FILE, 0);
        assert_eq!(v1 & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(v1 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(v1 & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);

        let v2 = landlock_handled_access_fs_for_abi(2);
        assert_ne!(v2 & LANDLOCK_ACCESS_FS_REFER, 0);
        assert_eq!(v2 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let v3 = landlock_handled_access_fs_for_abi(3);
        assert_ne!(v3 & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
        assert_eq!(v3 & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);

        let v5 = landlock_handled_access_fs_for_abi(5);
        assert_ne!(v5 & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);

        // Read-only never grants write; read-write never grants device-node creation.
        let ro = landlock_read_only_access_for_abi(5);
        assert_eq!(ro & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        let rw = landlock_read_write_access_for_abi(5);
        assert_eq!(rw & LANDLOCK_ACCESS_FS_MAKE_CHAR, 0);
        assert_eq!(rw & LANDLOCK_ACCESS_FS_MAKE_BLOCK, 0);
        assert_eq!(rw & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
    }

    #[test]
    fn test_landlock_policy_rejects_broad_and_overlapping_roots() {
        let base = std::env::temp_dir().join(format!("sg_ll_pol_{}", std::process::id()));
        let denied = base.join("secret_dir");
        let ws = base.join("workspace");
        let policy_with = |allowed: PathBuf| LandlockPolicy {
            read_write_paths: vec![allowed],
            denied_roots: vec![denied.clone()],
            ..Default::default()
        };

        // Allowed workspace disjoint from denied dir passes
        assert!(policy_with(ws.clone()).validate().is_ok());

        // Relative path rejected
        assert!(policy_with(PathBuf::from("relative/workspace"))
            .validate()
            .is_err());

        // Parent traversal rejected
        assert!(policy_with(ws.join("..").join("secret_dir"))
            .validate()
            .is_err());

        // Ancestor of denied root rejected
        assert!(policy_with(base.clone()).validate().is_err());

        // Exact denied root and child of denied root rejected
        assert!(policy_with(denied.clone()).validate().is_err());
        assert!(policy_with(denied.join("nested")).validate().is_err());

        // $HOME rejected
        if let Some(home) = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
        {
            assert!(policy_with(home).validate().is_err());
        }

        // Filesystem root rejected
        #[cfg(unix)]
        assert!(policy_with(PathBuf::from("/")).validate().is_err());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn test_landlock_non_linux_strict_fails_closed() {
        let ws = std::env::temp_dir().join(format!("sg_ll_nonlinux_{}", std::process::id()));
        let policy = LandlockPolicy {
            read_write_paths: vec![ws],
            denied_roots: Vec::new(),
            strict: true,
            ..Default::default()
        };
        let err = run_confined_with_landlock(Path::new("cmd"), &[], &policy, &[])
            .expect_err("strict non-Linux Landlock must fail closed");
        assert!(err.contains("unavailable"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_landlock_execve_adversarial_boundary_and_fd_hygiene() {
        use std::os::unix::fs::symlink;
        use std::os::unix::io::AsRawFd;
        let _fd_guard = LINUX_FD_SNAPSHOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let base = std::env::temp_dir().join(format!("sg_ll_exec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let ro_dir = base.join("ro_data");
        let secret_dir = base.join("secrets");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::create_dir_all(&secret_dir).unwrap();

        let ro_file = ro_dir.join("public.txt");
        let secret_file = secret_dir.join("vault.enc");
        std::fs::write(&ro_file, b"public").unwrap();
        std::fs::write(&secret_file, b"TOP_SECRET_MARKER").unwrap();

        // Symlink inside workspace pointing to denied secret file
        let escape_link = ws.join("escape_link");
        symlink(&secret_file, &escape_link).unwrap();

        // Pre-open secret file in parent before spawning confined child
        let preopened_secret = std::fs::File::open(&secret_file).unwrap();
        let secret_fd = preopened_secret.as_raw_fd();

        // Clear O_CLOEXEC temporarily to prove close_unlisted_fds_child genuinely closes it!
        unsafe {
            let flags = libc::fcntl(secret_fd, libc::F_GETFD);
            assert!(flags >= 0);
            libc::fcntl(secret_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }

        let policy = LandlockPolicy {
            read_only_paths: vec![PathBuf::from("/usr"), ro_dir.clone()],
            read_write_paths: vec![ws.clone()],
            ipc_socket_paths: Vec::new(),
            denied_roots: vec![secret_dir.clone()],
            min_abi: 1,
            strict: true,
        };

        // 1. Workspace RW succeeds; active_tier must be Partial (never Enforced).
        let ok_script = format!("echo ok > {}/allowed.txt", ws.display());
        let ok_rep =
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", &ok_script], &policy, &[])
                .expect("confined workspace RW exec");
        assert_eq!(ok_rep.exit_code, 0);
        assert_eq!(ok_rep.active_tier, ContainmentTier::Partial);
        assert!(ok_rep.landlock_abi.is_some());
        assert_eq!(
            std::fs::read_to_string(ws.join("allowed.txt"))
                .unwrap()
                .trim(),
            "ok"
        );

        // 2. Read-only dir allows read, denies write (redirect to workspace, never grant /dev).
        let ro_read_script = format!("cat {} > {}/ro_out.txt", ro_file.display(), ws.display());
        let ro_read = run_confined_with_landlock(
            Path::new("/bin/sh"),
            &["-c", &ro_read_script],
            &policy,
            &[],
        )
        .expect("ro read");
        assert_eq!(ro_read.exit_code, 0);
        assert_eq!(
            std::fs::read_to_string(ws.join("ro_out.txt")).unwrap(),
            "public"
        );

        let ro_write_script = format!(
            "echo blocked > {}/denied.txt 2>{}/ro_err.txt",
            ro_dir.display(),
            ws.display()
        );
        let ro_write = run_confined_with_landlock(
            Path::new("/bin/sh"),
            &["-c", &ro_write_script],
            &policy,
            &[],
        )
        .expect("ro write denied");
        assert_ne!(ro_write.exit_code, 0);
        assert!(!ro_dir.join("denied.txt").exists());

        // 3. Direct read of denied secret file fails.
        let secret_script = format!(
            "cat {} >{}/sec_out.txt 2>{}/sec_err.txt",
            secret_file.display(),
            ws.display(),
            ws.display()
        );
        let sec_rep =
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", &secret_script], &policy, &[])
                .expect("secret denied");
        assert_ne!(sec_rep.exit_code, 0);

        // 4. Symlink escape from inside workspace fails.
        let link_script = format!(
            "cat {} >{}/link_out.txt 2>{}/link_err.txt",
            escape_link.display(),
            ws.display(),
            ws.display()
        );
        let link_rep =
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", &link_script], &policy, &[])
                .expect("symlink escape denied");
        assert_ne!(link_rep.exit_code, 0);

        // 5. Pre-opened secret fd in parent is NOT readable by child after FD hygiene.
        let fd_script = format!(
            "cat <&{} >{}/fd_out.txt 2>{}/fd_err.txt",
            secret_fd,
            ws.display(),
            ws.display()
        );
        let fd_rep =
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", &fd_script], &policy, &[])
                .expect("preopened fd blocked");
        assert_ne!(fd_rep.exit_code, 0);
        assert!(
            std::fs::read_to_string(ws.join("fd_out.txt"))
                .unwrap_or_default()
                .is_empty(),
            "pre-opened secret fd must not leak data into child"
        );

        // 6. Parent process remains completely unrestricted!
        assert_eq!(
            std::fs::read_to_string(&secret_file).unwrap(),
            "TOP_SECRET_MARKER"
        );

        // 7. Real child exit code 112 is NOT misclassified as Landlock setup failure (O_CLOEXEC pipe).
        let exit112 =
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", "exit 112"], &policy, &[])
                .expect("exit 112 must succeed as normal child exit");
        assert_eq!(exit112.exit_code, 112);

        // 8. Symlink-as-allowed-root pointing to denied secret_dir is rejected (O_NOFOLLOW).
        let root_sym = base.join("ws_sym_to_secret");
        symlink(&secret_dir, &root_sym).unwrap();
        let sym_policy = LandlockPolicy {
            read_only_paths: policy.read_only_paths.clone(),
            read_write_paths: vec![root_sym],
            denied_roots: vec![secret_dir.clone()],
            strict: true,
            ..Default::default()
        };
        assert!(run_confined_with_landlock(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &sym_policy,
            &[],
        )
        .is_err());

        // 9. High-numbered pre-opened secret fd (>= 100) is closed by gap-based close_range.
        let high_fd = unsafe { libc::fcntl(secret_fd, libc::F_DUPFD, 100) };
        assert!(high_fd >= 100);
        let high_fd_script = format!(
            "cat <&{} >{}/hfd_out.txt 2>{}/hfd_err.txt",
            high_fd,
            ws.display(),
            ws.display()
        );
        let hfd_rep = run_confined_with_landlock(
            Path::new("/bin/sh"),
            &["-c", &high_fd_script],
            &policy,
            &[],
        )
        .expect("high fd blocked");
        assert_ne!(hfd_rep.exit_code, 0);
        assert!(std::fs::read_to_string(ws.join("hfd_out.txt"))
            .unwrap_or_default()
            .is_empty());
        unsafe {
            libc::close(high_fd);
        }

        // 10. Explicitly preserved AF_UNIX broker socketpair survives execve and exchanges data.
        let mut sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) },
            0
        );
        let sock_script = format!("echo PING >&{}", sv[1]);
        let sock_rep = run_confined_with_landlock(
            Path::new("/bin/sh"),
            &["-c", &sock_script],
            &policy,
            &[sv[1]],
        )
        .expect("preserved broker socketpair");
        assert_eq!(sock_rep.exit_code, 0);
        unsafe {
            libc::close(sv[1]);
        }
        let mut ping_buf = [0u8; 16];
        let ping_n = unsafe { libc::read(sv[0], ping_buf.as_mut_ptr() as *mut libc::c_void, 16) };
        unsafe {
            libc::close(sv[0]);
        }
        assert!(ping_n > 0);
        assert!(String::from_utf8_lossy(&ping_buf[..ping_n as usize]).contains("PING"));

        // 11. Explicit sanitized env blocks leaked parent secret env vars.
        std::env::set_var("SG_LEAK_TEST_ENV", "SHOULD_NOT_LEAK");
        let env_script = format!("echo \"$SG_LEAK_TEST_ENV\" > {}/env_out.txt", ws.display());
        let env_rep = run_confined_with_landlock_and_env(
            Path::new("/bin/sh"),
            &["-c", &env_script],
            &policy,
            &[],
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("sanitized env exec");
        std::env::remove_var("SG_LEAK_TEST_ENV");
        assert_eq!(env_rep.exit_code, 0);
        assert!(std::fs::read_to_string(ws.join("env_out.txt"))
            .unwrap()
            .trim()
            .is_empty());

        // 12. Invalid negative / closed preserve_fds fail closed before fork.
        assert!(
            run_confined_with_landlock(Path::new("/bin/sh"), &["-c", "true"], &policy, &[-1],)
                .is_err()
        );

        // 13. Nonexistent executable reports execve stage failure via status pipe.
        let exec_err = run_confined_with_landlock(
            Path::new("/usr/bin/definitely_does_not_exist_sg"),
            &[],
            &policy,
            &[],
        )
        .expect_err("missing executable must report execve failure");
        assert!(exec_err.contains("execve"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_validate_explicit_env_rejects_malformed_and_duplicates() {
        assert!(validate_explicit_env(&[("PATH", "/usr/bin:/bin"), ("HOME", "/tmp")]).is_ok());
        assert!(validate_explicit_env(&[("", "val")]).is_err());
        assert!(validate_explicit_env(&[("A=B", "val")]).is_err());
        assert!(validate_explicit_env(&[("A\0B", "val")]).is_err());
        assert!(validate_explicit_env(&[("A\nB", "val")]).is_err());
        assert!(validate_explicit_env(&[("PATH", "/bin"), ("PATH", "/usr/bin")]).is_err());
        assert!(validate_explicit_env(&[("OK", "bad\0val")]).is_err());
    }

    #[test]
    fn test_decode_child_status_pipe_rejects_truncated_and_read_errors() {
        assert_eq!(decode_child_status_pipe(&[], None).unwrap(), None);
        let mut msg = [0u8; 5];
        msg[0] = 6;
        msg[1..5].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(decode_child_status_pipe(&msg, None).unwrap(), Some((6, 2)));
        for truncated_len in 1..=4 {
            let err = decode_child_status_pipe(&msg[..truncated_len], None)
                .expect_err("truncated status pipe must fail closed");
            assert!(err.contains("Truncated"));
        }
        let io_err = decode_child_status_pipe(&[], Some(5))
            .expect_err("status pipe read error must fail closed");
        assert!(io_err.contains("errno 5"));
    }
}
