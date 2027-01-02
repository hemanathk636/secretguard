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

/// Landlock network access-right bits (ABI v4+, Linux 6.7+, `<linux/landlock.h>`).
///
/// Defense-in-depth only: Landlock TCP rules do **not** restrict UDP, ICMP, or raw sockets
/// and never replace `CLONE_NEWNET` network namespace isolation.
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Computes the handled TCP network rights mask supported by the queried Landlock ABI.
///
/// Returns `0` on ABI `< 4` so callers never pass unsupported rights or struct fields
/// to older kernels.
pub fn landlock_handled_access_net_for_abi(abi: u32) -> u64 {
    if abi >= 4 {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    }
}

/// Formats a single-entry 1:1 Linux user-namespace ID mapping line (`"{id} {id} 1\n"`).
pub fn format_proc_id_map(id: u32) -> String {
    format!("{} {} 1\n", id, id)
}

/// Maps a child status-pipe stage code to a human-readable stage name.
///
/// Generic `EPERM` errors are never assumed to be AppArmor; callers always receive
/// the exact failing stage and raw errno.
pub fn child_stage_name(stage: u8) -> &'static str {
    match stage {
        1 => "PR_SET_DUMPABLE",
        2 => "PR_SET_NO_NEW_PRIVS",
        3 => "landlock_create_ruleset",
        4 => "landlock_add_rule",
        5 => "landlock_restrict_self",
        6 => "execve",
        7 => "unshare_user_ns",
        8 => "write_setgroups",
        9 => "write_uid_map",
        10 => "write_gid_map",
        11 => "unshare_net_ns",
        12 => "broker_socket_cloexec",
        13 => "fd_cleanup",
        14 => "setpgid",
        15 => "PR_SET_PDEATHSIG",
        16 => "setrlimit",
        17 => "seccomp_install",
        _ => "unknown_stage",
    }
}

/// Returns `true` only for `AF_UNIX` (Unix-domain) socket descriptors.
/// Network socket domains (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, etc.) are forbidden.
pub fn is_allowed_inherited_socket_domain(domain: i32) -> bool {
    const AF_UNIX_LINUX: i32 = 1;
    domain == AF_UNIX_LINUX
}

/// Declarative Linux network namespace isolation policy (Slice C).
///
/// # Security Contract
/// - Creates an isolated user + network namespace using the explicit ordered sequence:
///   `PR_SET_NO_NEW_PRIVS(1)` → `unshare(CLONE_NEWUSER)` →
///   `/proc/self/setgroups = "deny"` → `uid_map` → `gid_map` →
///   `PR_SET_DUMPABLE(0)` → `unshare(CLONE_NEWNET)`.
///   (`PR_SET_DUMPABLE(0)` runs after `gid_map` because clearing dumpability switches
///   `/proc/self/*` ownership to global `root:root`, causing `open("/proc/self/setgroups")`
///   to fail with `EACCES` for non-root callers; callers already running with `dumpable == 0`
///   will likewise fail closed at `write_setgroups`.)
/// - Uses the parent's **effective** UID/GID captured before `fork()`.
/// - Keeps loopback (`lo`) **DOWN** (`allow_private_loopback` is intentionally deferred).
/// - On Landlock ABI `v4+`, denies `LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP`
///   as defense-in-depth alongside `CLONE_NEWNET`.
/// - On Linux, user/network namespace isolation always fails closed on error regardless of
///   `strict`; `strict` governs non-Linux parity.
/// - Never silently falls back to host networking on failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIsolationPolicy {
    /// Fail closed when Linux network namespace isolation is unavailable (e.g. non-Linux).
    /// On Linux, namespace creation and ID mapping errors always fail closed. Defaults to `true`.
    pub strict: bool,
    /// Enable Landlock ABI v4+ TCP bind/connect default-deny as defense-in-depth.
    /// Defaults to `true`.
    pub enable_landlock_tcp_deny: bool,
    /// If `true`, fail closed before `fork()` when Landlock ABI is `< 4` (TCP rights unavailable).
    /// Defaults to `false` so kernels with ABI v1–v3 still run under `CLONE_NEWNET` + Landlock FS.
    pub require_landlock_tcp: bool,
}

impl Default for NetworkIsolationPolicy {
    fn default() -> Self {
        Self {
            strict: true,
            enable_landlock_tcp_deny: true,
            require_landlock_tcp: false,
        }
    }
}

impl NetworkIsolationPolicy {
    /// Validates internal consistency of the network isolation policy.
    pub fn validate(&self) -> Result<(), String> {
        if self.require_landlock_tcp && !self.enable_landlock_tcp_deny {
            return Err(
                "Network isolation policy error: require_landlock_tcp=true conflicts with enable_landlock_tcp_deny=false."
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Truthful result of executing a child process under Landlock + network namespace isolation (Slice C).
///
/// `active_tier` remains [`ContainmentTier::Partial`] until seccomp-BPF enforcement (Slice D) is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkExecReport {
    pub exit_code: i32,
    pub landlock_abi: Option<u32>,
    pub landlock_fs_active: bool,
    pub landlock_tcp_active: bool,
    pub user_ns_active: bool,
    pub net_ns_active: bool,
    pub active_tier: ContainmentTier,
}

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

/// Executes `program` with `args` under combined Landlock filesystem enforcement (Slice B)
/// and Linux user + network namespace isolation (Slice C).
///
/// # Security Contract
/// - Validates `landlock_policy`, `net_policy`, `explicit_env`, inherited standard descriptors
///   (`0, 1, 2`), `preserve_fds`, and optional `broker_socket_fd` before `fork()`.
/// - Rejects any inherited network socket (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, etc.)
///   on FDs `0, 1, 2` or in `preserve_fds`.
/// - **Caller responsibility (`AF_UNIX` / `SCM_RIGHTS`):** Callers must never inherit privileged
///   `AF_UNIX` sockets (e.g. Docker, D-Bus, ssh-agent, journald) on FDs `0, 1, 2` or in
///   `preserve_fds`. The broker protocol must never send out-of-namespace file descriptors via
///   `SCM_RIGHTS` over `broker_socket_fd`; syscall-level `SCM_RIGHTS` restriction is planned for
///   Slice D (seccomp-BPF).
/// - If `broker_socket_fd` is `Some(fd)`, verifies it is a dedicated (`fd > 2`) connected
///   `AF_UNIX` `SOCK_STREAM` endpoint and clears `FD_CLOEXEC` only inside the child after FD
///   cleanup (keeping `err_write_fd` `O_CLOEXEC` and never exposing the parent's socket endpoint).
/// - Keeps loopback (`lo`) **DOWN** and never silently falls back to host networking.
/// - On success, reports `active_tier: ContainmentTier::Partial` (seccomp-BPF is Slice D).
pub fn run_confined_with_network(
    program: &Path,
    args: &[&str],
    landlock_policy: &LandlockPolicy,
    net_policy: &NetworkIsolationPolicy,
    preserve_fds: &[i32],
    broker_socket_fd: Option<i32>,
    explicit_env: Option<&[(&str, &str)]>,
) -> Result<NetworkExecReport, String> {
    landlock_policy.validate()?;
    net_policy.validate()?;
    if let Some(env) = explicit_env {
        validate_explicit_env(env)?;
    }

    #[cfg(target_os = "linux")]
    {
        linux_impl::run_confined_with_network(
            program,
            args,
            landlock_policy,
            net_policy,
            preserve_fds,
            broker_socket_fd,
            explicit_env,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (program, args, preserve_fds, broker_socket_fd, explicit_env);
        if net_policy.strict || landlock_policy.strict {
            Err(
                "Security Fail-Closed: Linux network namespace isolation is unavailable on this platform (strict mode)."
                    .to_string(),
            )
        } else {
            Err(
                "Linux network namespace isolation is unavailable on this platform (active_tier=CooperativeOnly)."
                    .to_string(),
            )
        }
    }
}

/// Raw classic BPF instruction matching Linux `<linux/filter.h>` `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Classic BPF constants (stable Linux UAPI, `<linux/bpf_common.h>` & `<linux/seccomp.h>`).
pub const BPF_MAXINSNS: usize = 4096;
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Selected seccomp-BPF profile (Slice D).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompProfile {
    /// Strictest profile for single-shot brokered tools & shell probes.
    /// Denies `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg` (`scm_rights_syscall_blocked = true`).
    MinimalExec,
    /// Compatible with Python/Node.js/Go/Rust runtimes that require `sendmsg`/`recvmsg`.
    /// **Important limitation:** classic BPF cannot inspect `msg_control` pointers due to TOCTOU,
    /// so `scm_rights_syscall_blocked = false`. Broker-side `SCM_RIGHTS` rejection is mandatory.
    AgentRuntime,
    /// Mandatory base escape/injection/privilege/namespace rules plus caller-supplied syscall numbers.
    CustomDenylist(Vec<i64>),
}

/// Action returned by seccomp-BPF when a denied syscall matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeccompDenyAction {
    /// Return `EPERM` (errno 1). Easier to diagnose during development and adversarial tests.
    ErrnoEperm,
    /// Immediately terminate the entire process with `SIGSYS` (`SECCOMP_RET_KILL_PROCESS`).
    KillProcess,
}

impl SeccompDenyAction {
    pub fn to_bpf_ret(self) -> u32 {
        match self {
            SeccompDenyAction::ErrnoEperm => SECCOMP_RET_ERRNO | 1,
            SeccompDenyAction::KillProcess => SECCOMP_RET_KILL_PROCESS,
        }
    }
}

/// Declarative seccomp-BPF enforcement policy (Slice D).
///
/// **Note on `strict`:** Both Linux and non-Linux execution paths always fail closed when
/// seccomp enforcement cannot be installed (never silently downgrading). `strict` is retained
/// for API compatibility and error-message distinction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompPolicy {
    pub profile: SeccompProfile,
    pub action: SeccompDenyAction,
    /// Retained for API compatibility; seccomp failures always fail closed on all platforms.
    pub strict: bool,
}

impl Default for SeccompPolicy {
    fn default() -> Self {
        Self {
            profile: SeccompProfile::MinimalExec,
            action: SeccompDenyAction::ErrnoEperm,
            strict: true,
        }
    }
}

impl SeccompPolicy {
    /// Returns `true` when the selected profile blocks `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`
    /// at the syscall boundary (preventing `SCM_RIGHTS` descriptor passing).
    pub fn blocks_scm_rights_syscalls(&self) -> bool {
        matches!(self.profile, SeccompProfile::MinimalExec)
    }

    pub fn validate(&self) -> Result<(), String> {
        if let SeccompProfile::CustomDenylist(ref nrs) = self.profile {
            if nrs.is_empty() {
                return Err(
                    "Seccomp policy error: CustomDenylist must contain at least one syscall number."
                        .to_string(),
                );
            }
            for &nr in nrs {
                if nr < 0 || nr > u32::MAX as i64 {
                    return Err(format!(
                        "Seccomp policy error: invalid syscall number {} in CustomDenylist.",
                        nr
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Declarative process-hygiene & resource-limit policy (Slice D).
///
/// # Important Lifecycle Caveats
/// - `PR_SET_PDEATHSIG(SIGKILL)` applies to the **direct child only** — it does **not**
///   automatically terminate detached descendants.
/// - On Linux, `PR_SET_PDEATHSIG` tracks the calling **parent thread**, not the parent
///   process; invoking `run_confined_full` from a short-lived worker thread may deliver
///   `SIGKILL` to the child when that thread exits even if the process remains alive.
/// - `new_process_group = true` places the child in its own PGID (`setpgid(0, 0)`), and
///   seccomp blocks `setsid` and `setpgid` so descendants cannot escape the process group.
///   Callers implementing timeouts/cancellation must still signal `-pid` explicitly.
/// - `max_address_space_bytes` (`RLIMIT_AS`) and `max_processes` (`RLIMIT_NPROC`) default to
///   `None` because V8/Go/JVM reserve large virtual address spaces and `RLIMIT_NPROC` is
///   accounted per-UID across the host/container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHygienePolicy {
    pub enable_pdeathsig: bool,
    pub new_process_group: bool,
    pub core_dump_limit_zero: bool,
    pub max_open_files: Option<u64>,
    pub max_cpu_seconds: Option<u64>,
    pub max_address_space_bytes: Option<u64>,
    pub max_file_size_bytes: Option<u64>,
    pub max_processes: Option<u64>,
    /// Fail closed via stage 13 (`fd_cleanup`) if both `SYS_close_range` and `/proc/self/fd`
    /// fail when `RLIMIT_NOFILE > 65536`. Defaults to `true`.
    pub require_strict_fd_cleanup: bool,
}

impl Default for ProcessHygienePolicy {
    fn default() -> Self {
        Self {
            enable_pdeathsig: true,
            new_process_group: true,
            core_dump_limit_zero: true,
            max_open_files: None,
            max_cpu_seconds: None,
            max_address_space_bytes: None,
            max_file_size_bytes: None,
            max_processes: None,
            require_strict_fd_cleanup: true,
        }
    }
}

impl ProcessHygienePolicy {
    /// Rejects zero-valued limits that would immediately break process startup or `execve`.
    pub fn validate(&self) -> Result<(), String> {
        let checks = [
            ("max_open_files", self.max_open_files),
            ("max_cpu_seconds", self.max_cpu_seconds),
            ("max_address_space_bytes", self.max_address_space_bytes),
            ("max_file_size_bytes", self.max_file_size_bytes),
            ("max_processes", self.max_processes),
        ];
        for (name, val) in checks {
            if val == Some(0) {
                return Err(format!(
                    "Process hygiene policy error: {} cannot be 0.",
                    name
                ));
            }
        }
        Ok(())
    }
}

/// Truthful result of executing a child process under full Slice B + C + D containment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullContainmentExecReport {
    pub exit_code: i32,
    pub landlock_abi: Option<u32>,
    pub landlock_fs_active: bool,
    /// Optional defense-in-depth Landlock ABI v4+ TCP rule status (distinct from `net_ns_active`).
    pub landlock_tcp_active: bool,
    pub user_ns_active: bool,
    pub net_ns_active: bool,
    pub seccomp_active: bool,
    pub seccomp_profile: SeccompProfile,
    /// `true` only when `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg` are blocked by seccomp
    /// (`MinimalExec`). `false` for `AgentRuntime` (broker-side `SCM_RIGHTS` rejection required).
    pub scm_rights_syscall_blocked: bool,
    pub pdeathsig_active: bool,
    pub process_group_isolated: bool,
    /// `Some(false)` on normal exit; `None` if killed by signal with empty status pipe.
    /// Without an extra post-exec synchronization pipe, pre- vs post-`execve` signal death
    /// cannot be reliably distinguished — `None` is reported rather than guessing.
    pub pre_exec_signal_death: Option<bool>,
    pub active_tier: ContainmentTier,
}

/// Computes the truthful active [`ContainmentTier`] from every mandatory Slice B + C + D layer.
///
/// Optional Landlock TCP (`landlock_tcp_active`) is intentionally excluded from the mandatory
/// check so it is never confused with `net_ns_active`.
pub fn derive_full_active_tier(
    landlock_fs_active: bool,
    net_ns_active: bool,
    seccomp_active: bool,
    pdeathsig_active: bool,
    pgrp_isolated: bool,
    require_pdeathsig: bool,
    require_pgrp: bool,
) -> ContainmentTier {
    let any_active =
        landlock_fs_active || net_ns_active || seccomp_active || pdeathsig_active || pgrp_isolated;
    if !any_active {
        return ContainmentTier::CooperativeOnly;
    }
    let hygiene_ok = (!require_pdeathsig || pdeathsig_active) && (!require_pgrp || pgrp_isolated);
    if landlock_fs_active && net_ns_active && seccomp_active && hygiene_ok {
        ContainmentTier::Enforced
    } else {
        ContainmentTier::Partial
    }
}

/// Target-architecture syscall numbers used to construct a portable classic BPF program.
/// On Linux this is populated exclusively from `libc::SYS_*` constants.
#[derive(Debug, Clone)]
pub struct SeccompSyscallTable {
    pub audit_arch: u32,
    pub reject_x32: bool,
    pub ioctl: Option<i64>,
    pub prctl: Option<i64>,
    pub clone: Option<i64>,
    pub clone3: Option<i64>,
    pub personality: Option<i64>,
    /// Unconditionally denied syscalls across all profiles.
    pub base_denylist: Vec<i64>,
    /// Additional syscalls denied only in `MinimalExec` (`sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg`).
    pub scm_rights_denylist: Vec<i64>,
}

/// Builds a classic BPF seccomp filter program enforcing (in exact evaluation order):
/// 1. Strict `AUDIT_ARCH` verification (`SECCOMP_RET_KILL_PROCESS` on mismatch).
/// 2. `x32` ABI rejection (`nr >= 0x4000_0000` on `x86_64` → `SECCOMP_RET_KILL_PROCESS`).
/// 3. Combined deduplicated denylist (`base_denylist` + `MinimalExec` `sendmsg`/`recvmsg`/
///    `sendmmsg`/`recvmmsg` or `CustomDenylist`) — evaluated **first** so explicit denials
///    always override argument-aware `SECCOMP_RET_ALLOW` returns below.
/// 4. Argument-aware `ioctl` block for `TIOCSTI` (`0x5412`) and `TIOCLINUX` (`0x541c`).
/// 5. Argument-aware `prctl` block for `PR_SET_PDEATHSIG` (`1`), `PR_SET_DUMPABLE` (`4`),
///    `PR_SET_KEEPCAPS` (`8`), `PR_CAP_AMBIENT` (`47`), and `PR_SET_PTRACER` (`0x59616d61`).
/// 6. Argument-aware `clone` block for any `CLONE_NEW*` namespace flag.
/// 7. Explicit `clone3` → `ENOSYS` (`38`) so runtimes fall back cleanly to filtered `clone`.
/// 8. Argument-aware `personality` block rejecting non-query (`!= 0xffffffff`) values.
/// 9. Default `SECCOMP_RET_ALLOW`.
pub fn build_seccomp_bpf(
    table: &SeccompSyscallTable,
    profile: &SeccompProfile,
    action: SeccompDenyAction,
) -> Result<Vec<SockFilter>, String> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JGE: u16 = 0x30;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
    const JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
    const JMP_JGE_K: u16 = BPF_JMP | BPF_JGE | BPF_K;
    const JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
    const RET_K: u16 = BPF_RET | BPF_K;

    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    const OFFSET_ARG0_LO: u32 = 16;
    const OFFSET_ARG1_LO: u32 = 24;

    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541c;
    const PR_SET_PDEATHSIG: u32 = 1;
    const PR_SET_DUMPABLE: u32 = 4;
    const PR_SET_KEEPCAPS: u32 = 8;
    const PR_CAP_AMBIENT: u32 = 47;
    const PR_SET_PTRACER: u32 = 0x5961_6d61;
    const CLONE_NS_MASK: u32 = 0x0000_0080
        | 0x0002_0000
        | 0x0200_0000
        | 0x0400_0000
        | 0x0800_0000
        | 0x1000_0000
        | 0x2000_0000
        | 0x4000_0000;
    const ENOSYS_ERRNO: u32 = 38;
    const PERSONALITY_QUERY: u32 = 0xffff_ffff;

    let deny_ret = action.to_bpf_ret();
    let enosys_ret = SECCOMP_RET_ERRNO | ENOSYS_ERRNO;
    let mut insns: Vec<SockFilter> = Vec::with_capacity(192);

    // 1. Verify architecture (mismatch => immediate KILL_PROCESS).
    insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_ARCH));
    insns.push(SockFilter::jump(JMP_JEQ_K, table.audit_arch, 1, 0));
    insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number; on x86_64 kill any x32 ABI syscall (nr >= 0x4000_0000).
    insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_NR));
    if table.reject_x32 {
        insns.push(SockFilter::jump(JMP_JGE_K, X32_SYSCALL_BIT, 0, 1));
        insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_KILL_PROCESS));
    }

    // 3. Combined deduplicated denylist (runs FIRST so CustomDenylist and base_denylist
    //    always take precedence over argument-aware SECCOMP_RET_ALLOW returns below).
    let mut deny_nrs: Vec<u32> =
        Vec::with_capacity(table.base_denylist.len() + table.scm_rights_denylist.len() + 8);
    for &nr in &table.base_denylist {
        if nr >= 0 && nr <= u32::MAX as i64 {
            deny_nrs.push(nr as u32);
        }
    }
    match profile {
        SeccompProfile::MinimalExec => {
            for &nr in &table.scm_rights_denylist {
                if nr >= 0 && nr <= u32::MAX as i64 {
                    deny_nrs.push(nr as u32);
                }
            }
        }
        SeccompProfile::AgentRuntime => {}
        SeccompProfile::CustomDenylist(custom) => {
            for &nr in custom {
                if nr < 0 || nr > u32::MAX as i64 {
                    return Err(format!(
                        "Seccomp BPF error: invalid custom syscall number {}.",
                        nr
                    ));
                }
                deny_nrs.push(nr as u32);
            }
        }
    }
    deny_nrs.sort_unstable();
    deny_nrs.dedup();

    for nr in deny_nrs {
        insns.push(SockFilter::jump(JMP_JEQ_K, nr, 0, 1));
        insns.push(SockFilter::stmt(RET_K, deny_ret));
    }

    // 4. ioctl(fd, TIOCSTI | TIOCLINUX, ...) => deny
    if let Some(nr) = table.ioctl {
        if nr >= 0 && nr <= u32::MAX as i64 {
            insns.push(SockFilter::jump(JMP_JEQ_K, nr as u32, 0, 5));
            insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_ARG1_LO));
            insns.push(SockFilter::jump(JMP_JEQ_K, TIOCSTI, 1, 0));
            insns.push(SockFilter::jump(JMP_JEQ_K, TIOCLINUX, 0, 1));
            insns.push(SockFilter::stmt(RET_K, deny_ret));
            insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_ALLOW));
        }
    }

    // 5. prctl(PR_SET_PDEATHSIG | PR_SET_DUMPABLE | PR_SET_KEEPCAPS | PR_CAP_AMBIENT | PR_SET_PTRACER) => deny
    if let Some(nr) = table.prctl {
        if nr >= 0 && nr <= u32::MAX as i64 {
            insns.push(SockFilter::jump(JMP_JEQ_K, nr as u32, 0, 8));
            insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_ARG0_LO));
            insns.push(SockFilter::jump(JMP_JEQ_K, PR_SET_PDEATHSIG, 4, 0));
            insns.push(SockFilter::jump(JMP_JEQ_K, PR_SET_DUMPABLE, 3, 0));
            insns.push(SockFilter::jump(JMP_JEQ_K, PR_SET_KEEPCAPS, 2, 0));
            insns.push(SockFilter::jump(JMP_JEQ_K, PR_CAP_AMBIENT, 1, 0));
            insns.push(SockFilter::jump(JMP_JEQ_K, PR_SET_PTRACER, 0, 1));
            insns.push(SockFilter::stmt(RET_K, deny_ret));
            insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_ALLOW));
        }
    }

    // 6. clone(flags, ...): deny any CLONE_NEW* namespace bit.
    if let Some(nr) = table.clone {
        if nr >= 0 && nr <= u32::MAX as i64 {
            insns.push(SockFilter::jump(JMP_JEQ_K, nr as u32, 0, 4));
            insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_ARG0_LO));
            insns.push(SockFilter::jump(JMP_JSET_K, CLONE_NS_MASK, 0, 1));
            insns.push(SockFilter::stmt(RET_K, deny_ret));
            insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_ALLOW));
        }
    }

    // 7. clone3(...): return ENOSYS so runtimes fall back cleanly to clone() where flags are filtered.
    if let Some(nr) = table.clone3 {
        if nr >= 0 && nr <= u32::MAX as i64 {
            insns.push(SockFilter::jump(JMP_JEQ_K, nr as u32, 0, 1));
            insns.push(SockFilter::stmt(RET_K, enosys_ret));
        }
    }

    // 8. personality(val): allow only 0xffffffff query; deny state mutation.
    if let Some(nr) = table.personality {
        if nr >= 0 && nr <= u32::MAX as i64 {
            insns.push(SockFilter::jump(JMP_JEQ_K, nr as u32, 0, 4));
            insns.push(SockFilter::stmt(LD_W_ABS, OFFSET_ARG0_LO));
            insns.push(SockFilter::jump(JMP_JEQ_K, PERSONALITY_QUERY, 1, 0));
            insns.push(SockFilter::stmt(RET_K, deny_ret));
            insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_ALLOW));
        }
    }

    // 9. Default allow for all remaining non-blocked syscalls.
    insns.push(SockFilter::stmt(RET_K, SECCOMP_RET_ALLOW));

    validate_bpf_program(&insns)?;
    Ok(insns)
}

/// Validates basic structural invariants of a compiled classic BPF program before `fork()`.
pub fn validate_bpf_program(insns: &[SockFilter]) -> Result<(), String> {
    if insns.is_empty() {
        return Err("Seccomp BPF validation error: program is empty.".to_string());
    }
    if insns.len() > BPF_MAXINSNS {
        return Err(format!(
            "Seccomp BPF validation error: program length {} exceeds BPF_MAXINSNS ({}).",
            insns.len(),
            BPF_MAXINSNS
        ));
    }
    let last = insns[insns.len() - 1];
    if last.code != 0x06 || last.k != SECCOMP_RET_ALLOW {
        return Err(
            "Seccomp BPF validation error: program must terminate with SECCOMP_RET_ALLOW."
                .to_string(),
        );
    }
    // Verify forward jump targets stay strictly in bounds (including unconditional BPF_JA).
    for (idx, insn) in insns.iter().enumerate() {
        if (insn.code & 0x07) == 0x05 {
            let next = idx + 1;
            if insn.code == 0x05 {
                match next.checked_add(insn.k as usize) {
                    Some(target) if target < insns.len() => {}
                    _ => {
                        return Err(format!(
                            "Seccomp BPF validation error: BPF_JA jump at index {} targets out of bounds.",
                            idx
                        ));
                    }
                }
            } else if next + (insn.jt as usize) >= insns.len()
                || next + (insn.jf as usize) >= insns.len()
            {
                return Err(format!(
                    "Seccomp BPF validation error: jump at index {} targets out of bounds.",
                    idx
                ));
            }
        }
    }
    Ok(())
}

/// Executes `program` with `args` under full Slice B (Landlock FS + FD hygiene) +
/// Slice C (`CLONE_NEWUSER` + `CLONE_NEWNET` + optional ABI v4+ Landlock TCP deny) +
/// Slice D (seccomp-BPF + process hygiene + resource limits).
///
/// Only reports [`ContainmentTier::Enforced`] when every mandatory layer for the selected
/// policy is actually installed. Existing Slice A–C APIs remain unchanged.
#[allow(clippy::too_many_arguments)]
pub fn run_confined_full(
    program: &Path,
    args: &[&str],
    landlock_policy: &LandlockPolicy,
    net_policy: &NetworkIsolationPolicy,
    seccomp_policy: &SeccompPolicy,
    hygiene_policy: &ProcessHygienePolicy,
    preserve_fds: &[i32],
    broker_socket_fd: Option<i32>,
    explicit_env: Option<&[(&str, &str)]>,
) -> Result<FullContainmentExecReport, String> {
    landlock_policy.validate()?;
    net_policy.validate()?;
    seccomp_policy.validate()?;
    hygiene_policy.validate()?;
    if let Some(env) = explicit_env {
        validate_explicit_env(env)?;
    }

    #[cfg(target_os = "linux")]
    {
        linux_impl::run_confined_full(
            program,
            args,
            landlock_policy,
            net_policy,
            seccomp_policy,
            hygiene_policy,
            preserve_fds,
            broker_socket_fd,
            explicit_env,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (program, args, preserve_fds, broker_socket_fd, explicit_env);
        if seccomp_policy.strict || net_policy.strict || landlock_policy.strict {
            Err(
                "Security Fail-Closed: Full Linux containment (Landlock + netns + seccomp) is unavailable on this platform (strict mode)."
                    .to_string(),
            )
        } else {
            Err(
                "Full Linux containment is unavailable on this platform (active_tier=CooperativeOnly)."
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
                if let Err(errno) = close_unlisted_fds_child_checked(&keep_fds, true) {
                    write_child_error(err_write_fd, 13, errno);
                }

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
            let stage_name = child_stage_name(stage);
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

    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    /// Writes `data` to a `/proc/self/*` control file using only async-signal-safe syscalls.
    unsafe fn write_proc_file_child(path_nul: &[u8], data: &[u8]) -> Result<(), i32> {
        let fd = libc::open(
            path_nul.as_ptr() as *const libc::c_char,
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return Err(*libc::__errno_location());
        }
        let mut written = 0usize;
        while written < data.len() {
            let n = libc::write(
                fd,
                data[written..].as_ptr() as *const libc::c_void,
                data.len() - written,
            );
            if n < 0 {
                let errno = *libc::__errno_location();
                if errno == libc::EINTR {
                    continue;
                }
                libc::close(fd);
                return Err(errno);
            }
            if n == 0 {
                libc::close(fd);
                return Err(libc::EIO);
            }
            written += n as usize;
        }
        if libc::close(fd) != 0 {
            return Err(*libc::__errno_location());
        }
        Ok(())
    }

    fn get_socket_domain(fd: libc::c_int) -> Result<i32, i32> {
        let mut domain: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DOMAIN,
                &mut domain as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            Err(unsafe { *libc::__errno_location() })
        } else {
            Ok(domain)
        }
    }

    fn get_socket_type(fd: libc::c_int) -> Result<i32, i32> {
        let mut sock_type: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                &mut sock_type as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            Err(unsafe { *libc::__errno_location() })
        } else {
            Ok(sock_type)
        }
    }

    /// Rejects any inherited network socket (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, etc.)
    /// attached to standard descriptors `0, 1, 2`. Closed descriptors (`EBADF`) are permitted.
    fn validate_inherited_stdio_fds() -> Result<(), String> {
        for fd in 0..=2 {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } != 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EBADF {
                    continue;
                }
                return Err(format!(
                    "Security Fail-Closed: Cannot inspect standard fd {} (errno {}).",
                    fd, errno
                ));
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK {
                let domain = get_socket_domain(fd).map_err(|errno| {
                    format!(
                        "Security Fail-Closed: Cannot query SO_DOMAIN on standard socket fd {} (errno {}).",
                        fd, errno
                    )
                })?;
                if !is_allowed_inherited_socket_domain(domain) {
                    return Err(format!(
                        "Security Fail-Closed: Inherited network socket on standard fd {} (domain {}) is forbidden.",
                        fd, domain
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates that `fd` is a dedicated (`fd > 2`) connected `AF_UNIX` `SOCK_STREAM` broker socket endpoint.
    fn validate_broker_socket_fd(fd: libc::c_int) -> Result<(), String> {
        if fd <= 2 {
            return Err(format!(
                "Security Fail-Closed: Broker socket fd {} must be a dedicated descriptor (> 2), not stdio.",
                fd
            ));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let errno = unsafe { *libc::__errno_location() };
            return Err(format!(
                "Security Fail-Closed: Broker socket fd {} is not an open descriptor (errno {}).",
                fd, errno
            ));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return Err(format!(
                "Security Fail-Closed: Broker fd {} is not a socket.",
                fd
            ));
        }
        let domain = get_socket_domain(fd).map_err(|errno| {
            format!(
                "Security Fail-Closed: Cannot query SO_DOMAIN on broker fd {} (errno {}).",
                fd, errno
            )
        })?;
        if domain != libc::AF_UNIX {
            return Err(format!(
                "Security Fail-Closed: Broker fd {} must be AF_UNIX (got domain {}).",
                fd, domain
            ));
        }
        let sock_type = get_socket_type(fd).map_err(|errno| {
            format!(
                "Security Fail-Closed: Cannot query SO_TYPE on broker fd {} (errno {}).",
                fd, errno
            )
        })?;
        if sock_type != libc::SOCK_STREAM {
            return Err(format!(
                "Security Fail-Closed: Broker fd {} must be SOCK_STREAM (got type {}).",
                fd, sock_type
            ));
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
        if unsafe {
            libc::getpeername(
                fd,
                &mut addr as *mut libc::sockaddr_un as *mut libc::sockaddr,
                &mut addr_len,
            )
        } != 0
        {
            let errno = unsafe { *libc::__errno_location() };
            return Err(format!(
                "Security Fail-Closed: Broker AF_UNIX socket fd {} is not connected (errno {}).",
                fd, errno
            ));
        }
        Ok(())
    }

    pub fn run_confined_with_network(
        program: &Path,
        args: &[&str],
        landlock_policy: &LandlockPolicy,
        net_policy: &NetworkIsolationPolicy,
        preserve_fds: &[i32],
        broker_socket_fd: Option<i32>,
        explicit_env: Option<&[(&str, &str)]>,
    ) -> Result<NetworkExecReport, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        // 1. Validate inherited standard descriptors (0, 1, 2) against network sockets.
        validate_inherited_stdio_fds()?;

        // 2. Validate preserved FDs and optional broker AF_UNIX socket before fork().
        let mut keep_fds: Vec<i32> = Vec::with_capacity(preserve_fds.len() + 2);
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
                if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK {
                    let domain = get_socket_domain(fd).map_err(|errno| {
                        format!(
                            "Security Fail-Closed: Cannot query SO_DOMAIN on preserved socket fd {} (errno {}).",
                            fd, errno
                        )
                    })?;
                    if !is_allowed_inherited_socket_domain(domain) {
                        return Err(format!(
                            "Security Fail-Closed: Preserved network socket fd {} (domain {}) is forbidden.",
                            fd, domain
                        ));
                    }
                }
                keep_fds.push(fd);
            }
        }
        if let Some(bfd) = broker_socket_fd {
            validate_broker_socket_fd(bfd)?;
            if bfd > 2 {
                keep_fds.push(bfd);
            }
        }

        // 3. Probe Landlock ABI and validate minimum FS & optional TCP requirements.
        let (abi_opt, landlock_outcome) = probe_landlock();
        let abi = match abi_opt {
            Some(a) if a >= landlock_policy.min_abi => a,
            Some(a) if landlock_policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock ABI v{} is below required minimum v{}.",
                    a, landlock_policy.min_abi
                ));
            }
            None if landlock_policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock unavailable ({:?}).",
                    landlock_outcome
                ));
            }
            _ => 0,
        };
        if net_policy.require_landlock_tcp && abi < 4 {
            return Err(format!(
                "Security Fail-Closed: Landlock ABI v{} is below v4 required for TCP deny rules.",
                abi
            ));
        }

        let handled_fs = if abi >= 1 {
            landlock_handled_access_fs_for_abi(abi)
        } else {
            0
        };
        let handled_net = if abi >= 4 && net_policy.enable_landlock_tcp_deny {
            landlock_handled_access_net_for_abi(abi)
        } else {
            0
        };
        let landlock_fs_enabled = abi >= 1;
        let landlock_tcp_enabled = handled_net != 0;

        // 4. Capture parent's effective UID/GID before fork() for 1:1 user-namespace mapping.
        let parent_euid = unsafe { libc::geteuid() };
        let parent_egid = unsafe { libc::getegid() };
        let uid_map = format_proc_id_map(parent_euid);
        let gid_map = format_proc_id_map(parent_egid);
        let uid_map_bytes = uid_map.as_bytes();
        let gid_map_bytes = gid_map.as_bytes();

        // 5. Prepare execve buffers and pin Landlock O_PATH descriptors before fork().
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
        if landlock_fs_enabled {
            let ro_access = landlock_read_only_access_for_abi(abi);
            let rw_access = landlock_read_write_access_for_abi(abi);
            let sock_access = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE)
                & landlock_handled_access_fs_for_abi(abi);
            for p in &landlock_policy.read_only_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    ro_access,
                    true,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &landlock_policy.read_write_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    rw_access,
                    true,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &landlock_policy.ipc_socket_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    sock_access,
                    false,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
        }

        // 6. Atomic O_CLOEXEC status pipe.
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

        // SAFETY: All heap allocations complete before fork(). Child executes only
        // async-signal-safe syscalls before execve/_exit.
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

                // Step 1: Prevent privilege gain.
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 2, *libc::__errno_location());
                }

                // Step 2: Enter unprivileged user namespace and write ID maps before
                // PR_SET_DUMPABLE(0). On Linux, clearing dumpable changes /proc/self/*
                // ownership to root:root, which causes open("/proc/self/setgroups") to
                // fail with EACCES (errno 13) for non-root callers.
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    write_child_error(err_write_fd, 7, *libc::__errno_location());
                }
                // Step 3: Write "deny" to /proc/self/setgroups before gid_map.
                if let Err(errno) = write_proc_file_child(b"/proc/self/setgroups\0", b"deny") {
                    write_child_error(err_write_fd, 8, errno);
                }
                // Step 4: Write 1:1 UID map using parent's effective UID.
                if let Err(errno) = write_proc_file_child(b"/proc/self/uid_map\0", uid_map_bytes) {
                    write_child_error(err_write_fd, 9, errno);
                }
                // Step 5: Write 1:1 GID map using parent's effective GID.
                if let Err(errno) = write_proc_file_child(b"/proc/self/gid_map\0", gid_map_bytes) {
                    write_child_error(err_write_fd, 10, errno);
                }
                // Step 6: Disable core dumps / ptrace attachment before entering netns & execve.
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 1, *libc::__errno_location());
                }
                // Step 7: Enter isolated network namespace (loopback `lo` stays DOWN).
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    write_child_error(err_write_fd, 11, *libc::__errno_location());
                }

                // Step 8: Install Landlock FS (+ ABI v4+ TCP default-deny) ruleset.
                if landlock_fs_enabled {
                    let ruleset_fd = if landlock_tcp_enabled {
                        let attr_v4 = LandlockRulesetAttrV4 {
                            handled_access_fs: handled_fs,
                            handled_access_net: handled_net,
                        };
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            &attr_v4 as *const LandlockRulesetAttrV4,
                            std::mem::size_of::<LandlockRulesetAttrV4>(),
                            0u32,
                        ) as libc::c_int
                    } else {
                        let attr = LandlockRulesetAttr {
                            handled_access_fs: handled_fs,
                        };
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            &attr as *const LandlockRulesetAttr,
                            std::mem::size_of::<LandlockRulesetAttr>(),
                            0u32,
                        ) as libc::c_int
                    };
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

                // Step 9: Close all unlisted descriptors (parent's broker endpoint, secrets, etc.).
                if let Err(errno) = close_unlisted_fds_child_checked(&keep_fds, true) {
                    write_child_error(err_write_fd, 13, errno);
                }

                // Step 10: Clear FD_CLOEXEC on authorized broker socket endpoint only (child FD table).
                // err_write_fd retains O_CLOEXEC so execve closes it atomically on success.
                if let Some(bfd) = broker_socket_fd {
                    let flags = libc::fcntl(bfd, libc::F_GETFD);
                    if flags < 0 {
                        write_child_error(err_write_fd, 12, *libc::__errno_location());
                    }
                    if (flags & libc::FD_CLOEXEC) != 0
                        && libc::fcntl(bfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0
                    {
                        write_child_error(err_write_fd, 12, *libc::__errno_location());
                    }
                }

                // Step 11: Exec confined child image.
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

        // Parent closes write end & pinned descriptors promptly.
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
            let stage_name = child_stage_name(stage);
            return Err(format!(
                "Security Fail-Closed: Network-confined child failed at '{}' (errno {}).",
                stage_name, errno
            ));
        }

        let exit_code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            return Err("Network-confined child terminated abnormally.".to_string());
        };

        Ok(NetworkExecReport {
            exit_code,
            landlock_abi: if landlock_fs_enabled { Some(abi) } else { None },
            landlock_fs_active: landlock_fs_enabled,
            landlock_tcp_active: landlock_tcp_enabled,
            user_ns_active: true,
            net_ns_active: true,
            active_tier: derive_active_tier(landlock_fs_enabled, true, false, true),
        })
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// Populates the target-architecture syscall table purely from `libc::SYS_*` constants.
    fn native_syscall_table() -> Result<SeccompSyscallTable, String> {
        #[cfg(target_arch = "x86_64")]
        let (audit_arch, reject_x32) = (AUDIT_ARCH_X86_64, true);
        #[cfg(target_arch = "aarch64")]
        let (audit_arch, reject_x32) = (AUDIT_ARCH_AARCH64, false);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return Err(
            "Security Fail-Closed: seccomp-BPF syscall table is unsupported on this CPU architecture."
                .to_string(),
        );

        #[allow(unused_mut)]
        let mut base_denylist: Vec<i64> = vec![
            // Process-group / session escape (child already ran setpgid(0, 0) pre-seccomp)
            libc::SYS_setsid,
            libc::SYS_setpgid,
            // Namespace & filesystem mount manipulation
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            // Process inspection / injection
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_kcmp,
            // Privilege-changing syscalls
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_setfsuid,
            libc::SYS_setfsgid,
            libc::SYS_setgroups,
            libc::SYS_capset,
            // Kernel attack surface
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_acct,
            libc::SYS_sethostname,
            libc::SYS_setdomainname,
            libc::SYS_adjtimex,
            libc::SYS_clock_adjtime,
            libc::SYS_clock_settime,
            libc::SYS_settimeofday,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_quotactl,
            libc::SYS_syslog,
            libc::SYS_vhangup,
        ];

        // x86_64-only legacy syscall
        #[cfg(target_arch = "x86_64")]
        base_denylist.push(libc::SYS_uselib);

        // Newer syscalls guarded by libc version availability
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            base_denylist.push(libc::SYS_io_uring_setup);
            base_denylist.push(libc::SYS_io_uring_enter);
            base_denylist.push(libc::SYS_io_uring_register);
            base_denylist.push(libc::SYS_pidfd_getfd);
            base_denylist.push(libc::SYS_mount_setattr);
            base_denylist.push(libc::SYS_open_tree);
            base_denylist.push(libc::SYS_move_mount);
            base_denylist.push(libc::SYS_fsopen);
            base_denylist.push(libc::SYS_fsconfig);
            base_denylist.push(libc::SYS_fsmount);
            base_denylist.push(libc::SYS_fspick);
        }

        let scm_rights_denylist: Vec<i64> = vec![
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
        ];

        Ok(SeccompSyscallTable {
            audit_arch,
            reject_x32,
            ioctl: Some(libc::SYS_ioctl),
            prctl: Some(libc::SYS_prctl),
            clone: Some(libc::SYS_clone),
            clone3: Some(libc::SYS_clone3),
            personality: Some(libc::SYS_personality),
            base_denylist,
            scm_rights_denylist,
        })
    }

    // Linux `struct linux_dirent64` layout (unaligned in byte buffer):
    //   0..8   u64 d_ino
    //   8..16  i64 d_off
    //   16..18 u16 d_reclen
    //   18..19 u8  d_type
    //   19..   char d_name[]  (NUL-terminated)
    // Do NOT use `std::mem::size_of` on a `#[repr(C)]` header struct, which pads to 24 bytes
    // and silently skips entries whose `d_reclen` is 24 (`.`, `..`, and FDs 0..9999).
    const DIRENT64_RECLEN_OFFSET: usize = 16;
    const DIRENT64_NAME_OFFSET: usize = 19;

    /// Validates and slices one `linux_dirent64` record from `buf[pos..]`.
    /// Pure, zero-allocation, async-signal-safe, and fail-closed (`Err(EIO)` on any malformed entry).
    pub(super) fn parse_dirent64_record(buf: &[u8]) -> Result<(usize, &[u8]), i32> {
        if buf.len() < DIRENT64_NAME_OFFSET + 1 {
            return Err(libc::EIO);
        }
        let reclen =
            u16::from_ne_bytes([buf[DIRENT64_RECLEN_OFFSET], buf[DIRENT64_RECLEN_OFFSET + 1]])
                as usize;
        if reclen < DIRENT64_NAME_OFFSET + 1 || reclen > buf.len() {
            return Err(libc::EIO);
        }
        let name_bytes = &buf[DIRENT64_NAME_OFFSET..reclen];
        let mut nul_rel = 0usize;
        while nul_rel < name_bytes.len() && name_bytes[nul_rel] != 0 {
            nul_rel += 1;
        }
        if nul_rel == name_bytes.len() {
            return Err(libc::EIO);
        }
        Ok((reclen, &name_bytes[..nul_rel]))
    }

    /// Shared zero-allocation `/proc/self/fd` directory walk helper using an already-opened `dfd`.
    pub(super) unsafe fn close_via_proc_fd(
        dfd: libc::c_int,
        sorted_keep_fds: &[i32],
    ) -> Result<(), i32> {
        let mut buf = [0u8; 4096];
        loop {
            let nread = libc::syscall(
                libc::SYS_getdents64,
                dfd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            );
            if nread < 0 {
                let errno = *libc::__errno_location();
                if errno == libc::EINTR {
                    continue;
                }
                return Err(errno);
            }
            if nread == 0 {
                break;
            }
            let total = nread as usize;
            let mut pos = 0usize;
            while pos < total {
                let (reclen, name) = parse_dirent64_record(&buf[pos..total])?;
                if let Some(fd) = parse_fd_name_ascii(name) {
                    if fd > 2 && fd != dfd && !sorted_keep_fds.contains(&fd) {
                        libc::close(fd);
                    }
                }
                pos += reclen;
            }
        }
        Ok(())
    }

    /// Closes every open fd > 2 not listed in sorted, deduplicated `sorted_keep_fds`.
    /// Tries gap-based `SYS_close_range(first, last, 0)` first (covers up to `u32::MAX`),
    /// then reuses an opened `/proc/self/fd` descriptor directly (no double-open fallback).
    /// If both `SYS_close_range` and `/proc/self/fd` fail while `RLIMIT_NOFILE > 65536` and
    /// `strict_fd_cleanup` is `true`, returns `Err(ENOSYS)` so the child aborts at stage 13.
    unsafe fn close_unlisted_fds_child_checked(
        sorted_keep_fds: &[i32],
        strict_fd_cleanup: bool,
    ) -> Result<(), i32> {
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
            return Ok(());
        }

        let dir_path = b"/proc/self/fd\0";
        let dfd = libc::open(
            dir_path.as_ptr() as *const libc::c_char,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if dfd < 0 {
            let mut rl: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                if strict_fd_cleanup && rl.rlim_cur > 65536 {
                    return Err(libc::ENOSYS);
                }
                let upper = (rl.rlim_cur as usize).clamp(4096, 65536) as i32;
                for fd in 3..upper {
                    if !sorted_keep_fds.contains(&fd) {
                        libc::close(fd);
                    }
                }
            } else if strict_fd_cleanup {
                return Err(*libc::__errno_location());
            } else {
                for fd in 3..4096 {
                    if !sorted_keep_fds.contains(&fd) {
                        libc::close(fd);
                    }
                }
            }
            return Ok(());
        }
        let walk_res = close_via_proc_fd(dfd, sorted_keep_fds);
        libc::close(dfd);
        if let Err(errno) = walk_res {
            if strict_fd_cleanup {
                return Err(errno);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_confined_full(
        program: &Path,
        args: &[&str],
        landlock_policy: &LandlockPolicy,
        net_policy: &NetworkIsolationPolicy,
        seccomp_policy: &SeccompPolicy,
        hygiene_policy: &ProcessHygienePolicy,
        preserve_fds: &[i32],
        broker_socket_fd: Option<i32>,
        explicit_env: Option<&[(&str, &str)]>,
    ) -> Result<FullContainmentExecReport, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        // 1. Validate inherited standard descriptors (0, 1, 2) against network sockets.
        validate_inherited_stdio_fds()?;

        // 2. Validate preserved FDs and optional dedicated broker AF_UNIX socket before fork().
        let mut keep_fds: Vec<i32> = Vec::with_capacity(preserve_fds.len() + 2);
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
                if (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK {
                    let domain = get_socket_domain(fd).map_err(|errno| {
                        format!(
                            "Security Fail-Closed: Cannot query SO_DOMAIN on preserved socket fd {} (errno {}).",
                            fd, errno
                        )
                    })?;
                    if !is_allowed_inherited_socket_domain(domain) {
                        return Err(format!(
                            "Security Fail-Closed: Preserved network socket fd {} (domain {}) is forbidden.",
                            fd, domain
                        ));
                    }
                }
                keep_fds.push(fd);
            }
        }
        if let Some(bfd) = broker_socket_fd {
            validate_broker_socket_fd(bfd)?;
            keep_fds.push(bfd);
        }

        // 3. Build and validate seccomp-BPF program before fork().
        let syscall_table = native_syscall_table()?;
        let bpf_insns = build_seccomp_bpf(
            &syscall_table,
            &seccomp_policy.profile,
            seccomp_policy.action,
        )?;
        let bpf_prog = SockFprog {
            len: bpf_insns.len() as u16,
            filter: bpf_insns.as_ptr(),
        };

        // 4. Probe Landlock ABI and validate minimum FS & optional TCP requirements.
        let (abi_opt, landlock_outcome) = probe_landlock();
        let abi = match abi_opt {
            Some(a) if a >= landlock_policy.min_abi => a,
            Some(a) if landlock_policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock ABI v{} is below required minimum v{}.",
                    a, landlock_policy.min_abi
                ));
            }
            None if landlock_policy.strict => {
                return Err(format!(
                    "Security Fail-Closed: Landlock unavailable ({:?}).",
                    landlock_outcome
                ));
            }
            _ => 0,
        };
        if net_policy.require_landlock_tcp && abi < 4 {
            return Err(format!(
                "Security Fail-Closed: Landlock ABI v{} is below v4 required for TCP deny rules.",
                abi
            ));
        }

        let handled_fs = if abi >= 1 {
            landlock_handled_access_fs_for_abi(abi)
        } else {
            0
        };
        let handled_net = if abi >= 4 && net_policy.enable_landlock_tcp_deny {
            landlock_handled_access_net_for_abi(abi)
        } else {
            0
        };
        let landlock_fs_enabled = abi >= 1;
        let landlock_tcp_enabled = handled_net != 0;

        // 5. Capture parent PID & effective UID/GID before fork().
        let parent_pid = unsafe { libc::getpid() };
        let parent_euid = unsafe { libc::geteuid() };
        let parent_egid = unsafe { libc::getegid() };
        let uid_map = format_proc_id_map(parent_euid);
        let gid_map = format_proc_id_map(parent_egid);
        let uid_map_bytes = uid_map.as_bytes();
        let gid_map_bytes = gid_map.as_bytes();

        // 6. Prepare execve buffers and pin Landlock O_PATH descriptors before fork().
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
        if landlock_fs_enabled {
            let ro_access = landlock_read_only_access_for_abi(abi);
            let rw_access = landlock_read_write_access_for_abi(abi);
            let sock_access = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE)
                & landlock_handled_access_fs_for_abi(abi);
            for p in &landlock_policy.read_only_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    ro_access,
                    true,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &landlock_policy.read_write_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    rw_access,
                    true,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
            for p in &landlock_policy.ipc_socket_paths {
                pinned_rules.push(open_pinned_path_fd(
                    p,
                    sock_access,
                    false,
                    &landlock_policy.denied_roots,
                    home.as_deref(),
                )?);
            }
        }

        // 7. Atomic O_CLOEXEC status pipe.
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

        // SAFETY: All heap allocations (incl. bpf_insns, argv/env, pinned_rules, keep_fds)
        // complete before fork(). Child performs only async-signal-safe syscalls before execve/_exit.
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

                // Step 1: Process-group isolation (before seccomp blocks setpgid/setsid).
                if hygiene_policy.new_process_group && libc::setpgid(0, 0) != 0 {
                    write_child_error(err_write_fd, 14, *libc::__errno_location());
                }

                // Step 2: Parent-death signal for direct child + race check.
                if hygiene_policy.enable_pdeathsig {
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0,
                        0,
                        0,
                    ) != 0
                    {
                        write_child_error(err_write_fd, 15, *libc::__errno_location());
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(127);
                    }
                }

                // Step 3: Disable core dumps immediately; all other resource limits (NOFILE, CPU,
                // AS, FSIZE, NPROC) are deferred to Step 10b so setup syscalls cannot fail
                // prematurely or skew the fallback FD-closing ceiling.
                if hygiene_policy.core_dump_limit_zero {
                    let rl = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::setrlimit(libc::RLIMIT_CORE, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }

                // Step 4: Prevent privilege gain (required for Landlock & unprivileged seccomp).
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 2, *libc::__errno_location());
                }

                // Step 5: User namespace + setgroups + UID/GID maps BEFORE PR_SET_DUMPABLE(0).
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    write_child_error(err_write_fd, 7, *libc::__errno_location());
                }
                if let Err(errno) = write_proc_file_child(b"/proc/self/setgroups\0", b"deny") {
                    write_child_error(err_write_fd, 8, errno);
                }
                if let Err(errno) = write_proc_file_child(b"/proc/self/uid_map\0", uid_map_bytes) {
                    write_child_error(err_write_fd, 9, errno);
                }
                if let Err(errno) = write_proc_file_child(b"/proc/self/gid_map\0", gid_map_bytes) {
                    write_child_error(err_write_fd, 10, errno);
                }

                // Step 6: Disable core dumps / ptrace attachment.
                if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                    write_child_error(err_write_fd, 1, *libc::__errno_location());
                }

                // Step 7: Enter isolated network namespace (loopback `lo` stays DOWN).
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    write_child_error(err_write_fd, 11, *libc::__errno_location());
                }

                // Step 8: Install Landlock FS (+ ABI v4+ TCP default-deny) ruleset.
                if landlock_fs_enabled {
                    let ruleset_fd = if landlock_tcp_enabled {
                        let attr_v4 = LandlockRulesetAttrV4 {
                            handled_access_fs: handled_fs,
                            handled_access_net: handled_net,
                        };
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            &attr_v4 as *const LandlockRulesetAttrV4,
                            std::mem::size_of::<LandlockRulesetAttrV4>(),
                            0u32,
                        ) as libc::c_int
                    } else {
                        let attr = LandlockRulesetAttr {
                            handled_access_fs: handled_fs,
                        };
                        libc::syscall(
                            libc::SYS_landlock_create_ruleset,
                            &attr as *const LandlockRulesetAttr,
                            std::mem::size_of::<LandlockRulesetAttr>(),
                            0u32,
                        ) as libc::c_int
                    };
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

                // Step 9: Close all unlisted descriptors (strict fail-closed via stage 13).
                if let Err(errno) = close_unlisted_fds_child_checked(
                    &keep_fds,
                    hygiene_policy.require_strict_fd_cleanup,
                ) {
                    write_child_error(err_write_fd, 13, errno);
                }

                // Step 10: Clear FD_CLOEXEC on authorized broker socket endpoint only.
                if let Some(bfd) = broker_socket_fd {
                    let flags = libc::fcntl(bfd, libc::F_GETFD);
                    if flags < 0 {
                        write_child_error(err_write_fd, 12, *libc::__errno_location());
                    }
                    if (flags & libc::FD_CLOEXEC) != 0
                        && libc::fcntl(bfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0
                    {
                        write_child_error(err_write_fd, 12, *libc::__errno_location());
                    }
                }

                // Step 10b: Apply remaining resource limits (NOFILE, CPU, AS, FSIZE, NPROC)
                // after all setup operations, /proc/self/* writes, and FD cleanup complete.
                if let Some(lim) = hygiene_policy.max_open_files {
                    let rl = libc::rlimit {
                        rlim_cur: lim,
                        rlim_max: lim,
                    };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }
                if let Some(lim) = hygiene_policy.max_cpu_seconds {
                    let rl = libc::rlimit {
                        rlim_cur: lim,
                        rlim_max: lim,
                    };
                    if libc::setrlimit(libc::RLIMIT_CPU, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }
                if let Some(lim) = hygiene_policy.max_address_space_bytes {
                    let rl = libc::rlimit {
                        rlim_cur: lim,
                        rlim_max: lim,
                    };
                    if libc::setrlimit(libc::RLIMIT_AS, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }
                if let Some(lim) = hygiene_policy.max_file_size_bytes {
                    let rl = libc::rlimit {
                        rlim_cur: lim,
                        rlim_max: lim,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }
                if let Some(lim) = hygiene_policy.max_processes {
                    let rl = libc::rlimit {
                        rlim_cur: lim,
                        rlim_max: lim,
                    };
                    if libc::setrlimit(libc::RLIMIT_NPROC, &rl) != 0 {
                        write_child_error(err_write_fd, 16, *libc::__errno_location());
                    }
                }

                // Step 11: Install seccomp-BPF filter LAST, immediately before execve.
                if libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &bpf_prog as *const SockFprog,
                    0,
                    0,
                ) != 0
                {
                    write_child_error(err_write_fd, 17, *libc::__errno_location());
                }

                // Step 12: Exec confined child image.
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

        // Parent closes write end & pinned descriptors promptly.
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
            let stage_name = child_stage_name(stage);
            return Err(format!(
                "Security Fail-Closed: Full-confined child failed at '{}' (errno {}).",
                stage_name, errno
            ));
        }

        let (exit_code, pre_exec_signal_death) = if libc::WIFEXITED(status) {
            (libc::WEXITSTATUS(status), Some(false))
        } else if libc::WIFSIGNALED(status) {
            (128 + libc::WTERMSIG(status), None)
        } else {
            return Err("Full-confined child terminated abnormally.".to_string());
        };

        // `pdeathsig`, `new_process_group`, and `require_strict_fd_cleanup` are mandatory
        // baseline hygiene controls for `ContainmentTier::Enforced`. Disabling any of them
        // truthfully downgrades the tier to `Partial` while preserving individual status fields.
        let mut active_tier = derive_full_active_tier(
            landlock_fs_enabled,
            true,
            true,
            hygiene_policy.enable_pdeathsig,
            hygiene_policy.new_process_group,
            true,
            true,
        );
        if active_tier == ContainmentTier::Enforced && !hygiene_policy.require_strict_fd_cleanup {
            active_tier = ContainmentTier::Partial;
        }

        Ok(FullContainmentExecReport {
            exit_code,
            landlock_abi: if landlock_fs_enabled { Some(abi) } else { None },
            landlock_fs_active: landlock_fs_enabled,
            landlock_tcp_active: landlock_tcp_enabled,
            user_ns_active: true,
            net_ns_active: true,
            seccomp_active: true,
            seccomp_profile: seccomp_policy.profile.clone(),
            scm_rights_syscall_blocked: seccomp_policy.blocks_scm_rights_syscalls(),
            pdeathsig_active: hygiene_policy.enable_pdeathsig,
            process_group_isolated: hygiene_policy.new_process_group,
            pre_exec_signal_death,
            active_tier,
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

    /// Returns `true` ONLY when a user-namespace setup error is demonstrably caused by a
    /// host kernel policy restriction (`kernel.apparmor_restrict_unprivileged_userns == 1` or
    /// `kernel.unprivileged_userns_clone == 0`). Never masks unexpected failures or regressions
    /// on hosts where unprivileged user namespaces are allowed.
    #[cfg(target_os = "linux")]
    fn is_confirmed_host_userns_restriction(test_name: &str, err: &str) -> bool {
        let is_userns_policy_err = (err.contains("'unshare_user_ns'")
            || err.contains("'write_setgroups'"))
            && (err.contains("(errno 1)") || err.contains("(errno 13)"));

        let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let apparmor_restrict =
            std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                .ok()
                .map(|s| s.trim().to_string());
        let userns_clone = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .ok()
            .map(|s| s.trim().to_string());
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };

        let host_policy_confirmed =
            apparmor_restrict.as_deref() == Some("1") || userns_clone.as_deref() == Some("0");

        eprintln!(
            "Linux containment diagnostics [{}]: err={:?}, kernel={}, euid={}, egid={}, dumpable={}, apparmor_restrict_unprivileged_userns={:?}, unprivileged_userns_clone={:?}, host_policy_confirmed={}",
            test_name,
            err,
            osrelease,
            euid,
            egid,
            dumpable,
            apparmor_restrict,
            userns_clone,
            host_policy_confirmed
        );

        if is_userns_policy_err && host_policy_confirmed {
            eprintln!(
                "ENV-RESTRICTED SKIP [{}]: host kernel policy restricts unprivileged user namespaces; run on a native Linux host with user namespaces permitted for full enforcement verification.",
                test_name
            );
            true
        } else {
            false
        }
    }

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

        // Clear O_CLOEXEC temporarily to prove close_unlisted_fds_child_checked genuinely closes it!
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

    #[test]
    fn test_landlock_abi_net_rights_masking() {
        assert_eq!(landlock_handled_access_net_for_abi(0), 0);
        assert_eq!(landlock_handled_access_net_for_abi(1), 0);
        assert_eq!(landlock_handled_access_net_for_abi(3), 0);
        let v4 = landlock_handled_access_net_for_abi(4);
        assert_ne!(v4 & LANDLOCK_ACCESS_NET_BIND_TCP, 0);
        assert_ne!(v4 & LANDLOCK_ACCESS_NET_CONNECT_TCP, 0);
        let v5 = landlock_handled_access_net_for_abi(5);
        assert_eq!(v5, v4);
    }

    #[test]
    fn test_format_proc_id_map_and_stage_names() {
        assert_eq!(format_proc_id_map(1000), "1000 1000 1\n");
        assert_eq!(format_proc_id_map(0), "0 0 1\n");

        assert_eq!(child_stage_name(1), "PR_SET_DUMPABLE");
        assert_eq!(child_stage_name(2), "PR_SET_NO_NEW_PRIVS");
        assert_eq!(child_stage_name(6), "execve");
        assert_eq!(child_stage_name(7), "unshare_user_ns");
        assert_eq!(child_stage_name(8), "write_setgroups");
        assert_eq!(child_stage_name(9), "write_uid_map");
        assert_eq!(child_stage_name(10), "write_gid_map");
        assert_eq!(child_stage_name(11), "unshare_net_ns");
        assert_eq!(child_stage_name(12), "broker_socket_cloexec");
        assert_eq!(child_stage_name(255), "unknown_stage");

        assert!(is_allowed_inherited_socket_domain(1)); // AF_UNIX
        assert!(!is_allowed_inherited_socket_domain(2)); // AF_INET
        assert!(!is_allowed_inherited_socket_domain(10)); // AF_INET6
        assert!(!is_allowed_inherited_socket_domain(16)); // AF_NETLINK
        assert!(!is_allowed_inherited_socket_domain(17)); // AF_PACKET
    }

    #[test]
    fn test_network_policy_rejects_contradictory_landlock_tcp_flags() {
        assert!(NetworkIsolationPolicy::default().validate().is_ok());
        let bad = NetworkIsolationPolicy {
            strict: true,
            enable_landlock_tcp_deny: false,
            require_landlock_tcp: true,
        };
        let err = bad
            .validate()
            .expect_err("contradictory Landlock TCP flags must be rejected");
        assert!(err.contains("require_landlock_tcp"));
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn test_network_non_linux_strict_fails_closed() {
        let ws = std::env::temp_dir().join(format!("sg_net_nonlinux_{}", std::process::id()));
        let ll_policy = LandlockPolicy {
            read_write_paths: vec![ws],
            denied_roots: Vec::new(),
            strict: true,
            ..Default::default()
        };
        let net_policy = NetworkIsolationPolicy::default();
        let err = run_confined_with_network(
            Path::new("cmd"),
            &[],
            &ll_policy,
            &net_policy,
            &[],
            None,
            None,
        )
        .expect_err("strict non-Linux network isolation must fail closed");
        assert!(err.contains("unavailable"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_netns_isolated_namespace_and_egress_blocked() {
        let _fd_guard = LINUX_FD_SNAPSHOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let base = std::env::temp_dir().join(format!("sg_netns_exec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let secret_dir = base.join("secrets");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&secret_dir).unwrap();
        std::fs::write(secret_dir.join("token.txt"), b"TOP_SECRET_NETNS").unwrap();

        let parent_net_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        let parent_user_ns = std::fs::read_link("/proc/self/ns/user").unwrap();
        let parent_seccomp = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };

        let ll_policy = LandlockPolicy {
            read_only_paths: vec![PathBuf::from("/usr"), PathBuf::from("/proc")],
            read_write_paths: vec![ws.clone()],
            ipc_socket_paths: Vec::new(),
            denied_roots: vec![secret_dir.clone()],
            min_abi: 1,
            strict: true,
        };
        let net_policy = NetworkIsolationPolicy::default();

        // 1. Child runs in new user_ns + net_ns, subprocess inherits isolated net_ns,
        //    Landlock FS remains enforced, and active_tier stays Partial.
        let ns_script = format!(
            "readlink /proc/self/ns/net > {ws}/child_net.ns; \
             readlink /proc/self/ns/user > {ws}/child_user.ns; \
             /bin/sh -c 'readlink /proc/self/ns/net' > {ws}/sub_net.ns; \
             if cat {sec}/token.txt > {ws}/sec_out.txt 2>{ws}/sec_err.txt; then echo LEAK > {ws}/sec_status.txt; else echo DENIED > {ws}/sec_status.txt; fi",
            ws = ws.display(),
            sec = secret_dir.display()
        );
        let rep = match run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", &ns_script],
            &ll_policy,
            &net_policy,
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        ) {
            Ok(r) => r,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&base);
                if is_confirmed_host_userns_restriction(
                    "test_linux_netns_isolated_namespace_and_egress_blocked",
                    &err,
                ) {
                    return;
                }
                panic!("confined netns exec: {:?}", err);
            }
        };
        assert_eq!(rep.exit_code, 0);
        assert!(rep.user_ns_active);
        assert!(rep.net_ns_active);
        assert!(rep.landlock_fs_active);
        assert_eq!(rep.active_tier, ContainmentTier::Partial);
        if rep.landlock_abi.unwrap_or(0) >= 4 {
            assert!(rep.landlock_tcp_active);
        }

        let child_net_ns = std::fs::read_to_string(ws.join("child_net.ns")).unwrap();
        let child_user_ns = std::fs::read_to_string(ws.join("child_user.ns")).unwrap();
        let sub_net_ns = std::fs::read_to_string(ws.join("sub_net.ns")).unwrap();
        assert_ne!(child_net_ns.trim(), parent_net_ns.to_string_lossy());
        assert_ne!(child_user_ns.trim(), parent_user_ns.to_string_lossy());
        assert_eq!(
            child_net_ns.trim(),
            sub_net_ns.trim(),
            "subprocess must inherit isolated netns"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join("sec_status.txt"))
                .unwrap()
                .trim(),
            "DENIED"
        );

        // 2. Verify IPv4 TCP, IPv6 TCP, UDP/DNS (port 53), raw socket, and lo-DOWN via python3.
        let py_probe = format!(
            r#"
import errno, socket, fcntl, struct, sys

results = []

# lo must be DOWN (IFF_UP = 0x1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    ifreq = fcntl.ioctl(s.fileno(), 0x8913, struct.pack('256s', b'lo'))
    flags = struct.unpack('H', ifreq[16:18])[0]
    results.append(f"lo_up={{bool(flags & 1)}}")
finally:
    s.close()

# IPv4 TCP connect blocked
for label, addr in [("tcp4_loopback", ("127.0.0.1", 1)), ("tcp4_ext", ("192.0.2.1", 443))]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect(addr)
        results.append(f"{{label}}=CONNECTED")
    except OSError as e:
        results.append(f"{{label}}=BLOCKED({{e.errno}})")
    finally:
        s.close()

# IPv6 TCP connect blocked
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect(("::1", 1))
        results.append("tcp6_loopback=CONNECTED")
    except OSError as e:
        results.append(f"tcp6_loopback=BLOCKED({{e.errno}})")
    finally:
        s.close()
except OSError as e:
    results.append(f"tcp6_loopback=BLOCKED_CREATE({{e.errno}})")

# UDP DNS (port 53) sendto blocked
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"dns", ("192.0.2.53", 53))
    results.append("udp_dns=SENT")
except OSError as e:
    results.append(f"udp_dns=BLOCKED({{e.errno}})")
finally:
    s.close()

# Raw socket / ICMP check (either blocked or isolated inside empty netns)
try:
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    try:
        r.sendto(b"\x08\x00\xf7\xff\x00\x00\x00\x00", ("192.0.2.1", 0))
        results.append("raw_icmp=SENT")
    except OSError as e:
        results.append(f"raw_icmp=BLOCKED_SEND({{e.errno}})")
    finally:
        r.close()
except OSError as e:
    results.append(f"raw_icmp=BLOCKED_CREATE({{e.errno}})")

with open({out_path:?}, "w") as f:
    f.write("\n".join(results) + "\n")
"#,
            out_path = ws.join("net_probe.txt").to_string_lossy()
        );
        let py_rep = run_confined_with_network(
            Path::new("/usr/bin/python3"),
            &["-c", &py_probe],
            &ll_policy,
            &net_policy,
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("python3 egress probe under netns");
        assert_eq!(py_rep.exit_code, 0);
        let probe_out = std::fs::read_to_string(ws.join("net_probe.txt")).unwrap();
        assert!(
            probe_out.contains("lo_up=False"),
            "lo must be DOWN: {}",
            probe_out
        );
        assert!(
            probe_out.contains("tcp4_loopback=BLOCKED("),
            "{}",
            probe_out
        );
        assert!(probe_out.contains("tcp4_ext=BLOCKED("), "{}", probe_out);
        assert!(probe_out.contains("tcp6_loopback=BLOCKED"), "{}", probe_out);
        assert!(probe_out.contains("udp_dns=BLOCKED("), "{}", probe_out);
        assert!(probe_out.contains("raw_icmp=BLOCKED"), "{}", probe_out);

        // 3. Parent namespaces & seccomp mode remain unchanged.
        assert_eq!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            parent_net_ns
        );
        assert_eq!(
            std::fs::read_link("/proc/self/ns/user").unwrap(),
            parent_user_ns
        );
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) },
            parent_seccomp
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_netns_stdio_and_broker_socket_fd_security() {
        let _fd_guard = LINUX_FD_SNAPSHOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let base = std::env::temp_dir().join(format!("sg_netns_fd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();

        let ll_policy = LandlockPolicy {
            read_only_paths: vec![PathBuf::from("/usr"), PathBuf::from("/proc")],
            read_write_paths: vec![ws.clone()],
            ipc_socket_paths: Vec::new(),
            denied_roots: Vec::new(),
            min_abi: 1,
            strict: true,
        };
        let net_policy = NetworkIsolationPolicy::default();

        // 1. Authorized AF_UNIX SOCK_STREAM broker socket created with SOCK_CLOEXEC
        //    survives execve, while parent endpoint and unauthorized AF_UNIX socket are closed.
        let mut broker_sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    broker_sv.as_mut_ptr(),
                )
            },
            0
        );
        let mut unauth_sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, unauth_sv.as_mut_ptr())
            },
            0
        );

        let script = format!(
            "echo BROKER_OK >&{bfd}; \
             if echo UNEXPECTED >&{parent_fd} 2>{ws}/p_err.txt; then echo LEAK > {ws}/p_status.txt; else echo CLOSED > {ws}/p_status.txt; fi; \
             if echo UNEXPECTED >&{unauth_fd} 2>{ws}/u_err.txt; then echo LEAK > {ws}/u_status.txt; else echo CLOSED > {ws}/u_status.txt; fi",
            bfd = broker_sv[1],
            parent_fd = broker_sv[0],
            unauth_fd = unauth_sv[1],
            ws = ws.display()
        );
        let rep = match run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", &script],
            &ll_policy,
            &net_policy,
            &[broker_sv[1]],
            Some(broker_sv[1]),
            Some(&[("PATH", "/usr/bin:/bin")]),
        ) {
            Ok(r) => r,
            Err(err) => {
                unsafe {
                    libc::close(broker_sv[0]);
                    libc::close(broker_sv[1]);
                    libc::close(unauth_sv[0]);
                    libc::close(unauth_sv[1]);
                }
                let _ = std::fs::remove_dir_all(&base);
                if is_confirmed_host_userns_restriction(
                    "test_linux_netns_stdio_and_broker_socket_fd_security",
                    &err,
                ) {
                    return;
                }
                panic!("broker socketpair should survive execve: {:?}", err);
            }
        };
        assert_eq!(rep.exit_code, 0);

        // Parent's FD_CLOEXEC flag on broker_sv[1] must remain set (child cleared only its own table entry).
        let parent_flags = unsafe { libc::fcntl(broker_sv[1], libc::F_GETFD) };
        assert!(parent_flags >= 0);
        assert_ne!(
            parent_flags & libc::FD_CLOEXEC,
            0,
            "parent FD_CLOEXEC on broker_sv[1] must remain set"
        );

        // Parent reads message from authorized broker socket.
        unsafe {
            libc::close(broker_sv[1]);
            libc::close(unauth_sv[0]);
            libc::close(unauth_sv[1]);
        }
        let mut buf = [0u8; 32];
        let n = unsafe { libc::read(broker_sv[0], buf.as_mut_ptr() as *mut libc::c_void, 32) };
        unsafe {
            libc::close(broker_sv[0]);
        }
        assert!(n > 0);
        assert!(String::from_utf8_lossy(&buf[..n as usize]).contains("BROKER_OK"));
        assert_eq!(
            std::fs::read_to_string(ws.join("p_status.txt"))
                .unwrap()
                .trim(),
            "CLOSED",
            "parent broker endpoint must be closed in child"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join("u_status.txt"))
                .unwrap()
                .trim(),
            "CLOSED",
            "unauthorized AF_UNIX socket must be closed in child"
        );

        // 2. TCP socket rejected as broker_socket_fd and as preserve_fds.
        let tcp_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(tcp_fd >= 0);
        let broker_tcp_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            Some(tcp_fd),
            None,
        )
        .expect_err("TCP socket must be rejected as broker_socket_fd");
        assert!(broker_tcp_err.contains("AF_UNIX"));

        let preserve_tcp_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[tcp_fd],
            None,
            None,
        )
        .expect_err("TCP socket must be rejected in preserve_fds");
        assert!(preserve_tcp_err.contains("forbidden"));

        // 3. Inherited TCP socket on FD 0 is rejected before fork().
        let saved_stdin = unsafe { libc::dup(0) };
        assert!(saved_stdin >= 0);
        assert_eq!(unsafe { libc::dup2(tcp_fd, 0) }, 0);
        let stdio_tcp_res = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            None,
            None,
        );
        unsafe {
            libc::dup2(saved_stdin, 0);
            libc::close(saved_stdin);
            libc::close(tcp_fd);
        }
        assert!(
            stdio_tcp_res
                .expect_err("TCP socket on FD 0 must be rejected")
                .contains("standard fd 0"),
            "expected rejection on standard fd 0"
        );

        // 4. Inherited UDP socket on FD 1 is rejected before fork().
        let udp_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        assert!(udp_fd >= 0);
        let saved_stdout = unsafe { libc::dup(1) };
        assert!(saved_stdout >= 0);
        assert_eq!(unsafe { libc::dup2(udp_fd, 1) }, 1);
        let stdio_udp_res = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            None,
            None,
        );
        unsafe {
            libc::dup2(saved_stdout, 1);
            libc::close(saved_stdout);
            libc::close(udp_fd);
        }
        assert!(
            stdio_udp_res
                .expect_err("UDP socket on FD 1 must be rejected")
                .contains("standard fd 1"),
            "expected rejection on standard fd 1"
        );

        // 5. Unbound (not connected) AF_UNIX socket, stdio FD, SOCK_DGRAM, and regular file
        //    are all rejected as broker_socket_fd.
        let unbound_unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(unbound_unix >= 0);
        let unbound_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            Some(unbound_unix),
            None,
        )
        .expect_err("unbound AF_UNIX socket must be rejected");
        unsafe {
            libc::close(unbound_unix);
        }
        assert!(unbound_err.contains("not connected"));

        let stdio_broker_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            Some(1),
            None,
        )
        .expect_err("stdio fd must be rejected as broker_socket_fd");
        assert!(stdio_broker_err.contains("dedicated descriptor"));

        let mut dgram_sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, dgram_sv.as_mut_ptr()) },
            0
        );
        let dgram_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            Some(dgram_sv[1]),
            None,
        )
        .expect_err("SOCK_DGRAM AF_UNIX socket must be rejected as broker_socket_fd");
        unsafe {
            libc::close(dgram_sv[0]);
            libc::close(dgram_sv[1]);
        }
        assert!(dgram_err.contains("SOCK_STREAM"));

        let reg_file_path = ws.join("not_a_socket.txt");
        std::fs::write(&reg_file_path, b"x").unwrap();
        let reg_file = std::fs::File::open(&reg_file_path).unwrap();
        use std::os::unix::io::AsRawFd;
        let reg_err = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &[],
            Some(reg_file.as_raw_fd()),
            None,
        )
        .expect_err("regular file must be rejected as broker_socket_fd");
        assert!(reg_err.contains("not a socket"));

        // 5b. AF_INET6 socket rejected on FD 0 and in preserve_fds.
        let tcp6_fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
        if tcp6_fd >= 0 {
            let p6_err = run_confined_with_network(
                Path::new("/bin/sh"),
                &["-c", "true"],
                &ll_policy,
                &net_policy,
                &[tcp6_fd],
                None,
                None,
            )
            .expect_err("AF_INET6 socket must be rejected in preserve_fds");
            assert!(p6_err.contains("forbidden"));

            let saved_in = unsafe { libc::dup(0) };
            assert!(saved_in >= 0);
            assert_eq!(unsafe { libc::dup2(tcp6_fd, 0) }, 0);
            let s6_res = run_confined_with_network(
                Path::new("/bin/sh"),
                &["-c", "true"],
                &ll_policy,
                &net_policy,
                &[],
                None,
                None,
            );
            unsafe {
                libc::dup2(saved_in, 0);
                libc::close(saved_in);
                libc::close(tcp6_fd);
            }
            assert!(s6_res
                .expect_err("AF_INET6 socket on FD 0 must be rejected")
                .contains("standard fd 0"));
        }

        // 6. Sanitized explicit env blocks parent secrets under netns.
        std::env::set_var("SG_NETNS_ENV_LEAK", "NEVER_LEAK");
        let env_script = format!("echo \"$SG_NETNS_ENV_LEAK\" > {}/env.txt", ws.display());
        let env_rep = run_confined_with_network(
            Path::new("/bin/sh"),
            &["-c", &env_script],
            &ll_policy,
            &net_policy,
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("env sanitized exec");
        std::env::remove_var("SG_NETNS_ENV_LEAK");
        assert_eq!(env_rep.exit_code, 0);
        assert!(std::fs::read_to_string(ws.join("env.txt"))
            .unwrap()
            .trim()
            .is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_seccomp_and_hygiene_policy_validation() {
        assert!(SeccompPolicy::default().validate().is_ok());
        assert!(SeccompPolicy::default().blocks_scm_rights_syscalls());
        let agent = SeccompPolicy {
            profile: SeccompProfile::AgentRuntime,
            ..Default::default()
        };
        assert!(!agent.blocks_scm_rights_syscalls());
        assert!(agent.validate().is_ok());

        let empty_custom = SeccompPolicy {
            profile: SeccompProfile::CustomDenylist(Vec::new()),
            ..Default::default()
        };
        assert!(empty_custom.validate().is_err());

        let neg_custom = SeccompPolicy {
            profile: SeccompProfile::CustomDenylist(vec![-1]),
            ..Default::default()
        };
        assert!(neg_custom.validate().is_err());

        assert!(ProcessHygienePolicy::default().validate().is_ok());
        for bad in [
            ProcessHygienePolicy {
                max_open_files: Some(0),
                ..Default::default()
            },
            ProcessHygienePolicy {
                max_cpu_seconds: Some(0),
                ..Default::default()
            },
            ProcessHygienePolicy {
                max_address_space_bytes: Some(0),
                ..Default::default()
            },
            ProcessHygienePolicy {
                max_file_size_bytes: Some(0),
                ..Default::default()
            },
            ProcessHygienePolicy {
                max_processes: Some(0),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn test_seccomp_bpf_builder_and_validator() {
        let table = SeccompSyscallTable {
            audit_arch: AUDIT_ARCH_X86_64,
            reject_x32: true,
            ioctl: Some(16),
            prctl: Some(157),
            clone: Some(56),
            clone3: Some(435),
            personality: Some(135),
            base_denylist: vec![101, 112, 109, 272, 308],
            scm_rights_denylist: vec![46, 47, 307, 299],
        };
        let min_bpf = build_seccomp_bpf(
            &table,
            &SeccompProfile::MinimalExec,
            SeccompDenyAction::ErrnoEperm,
        )
        .expect("MinimalExec BPF valid");
        let agent_bpf = build_seccomp_bpf(
            &table,
            &SeccompProfile::AgentRuntime,
            SeccompDenyAction::ErrnoEperm,
        )
        .expect("AgentRuntime BPF valid");
        assert!(min_bpf.len() <= BPF_MAXINSNS);
        // MinimalExec includes 4 additional sendmsg/recvmsg/sendmmsg/recvmmsg checks (8 insns).
        assert_eq!(min_bpf.len(), agent_bpf.len() + 8);
        assert_eq!(min_bpf.last().unwrap().k, SECCOMP_RET_ALLOW);

        // First instruction loads arch; mismatch kills process.
        assert_eq!(min_bpf[0].k, 4);
        assert_eq!(min_bpf[2].k, SECCOMP_RET_KILL_PROCESS);

        // CustomDenylist overriding ioctl(16), prctl(157), clone(56), personality(135)
        // (with duplicates deduplicated) must emit unconditional deny checks BEFORE the
        // first argument-aware SECCOMP_RET_ALLOW instruction.
        let custom_bpf = build_seccomp_bpf(
            &table,
            &SeccompProfile::CustomDenylist(vec![16, 157, 56, 135, 16, 157]),
            SeccompDenyAction::ErrnoEperm,
        )
        .expect("CustomDenylist BPF valid");
        let first_early_allow = custom_bpf
            .iter()
            .position(|i| i.code == 0x06 && i.k == SECCOMP_RET_ALLOW)
            .expect("must contain SECCOMP_RET_ALLOW");
        for target_nr in [16u32, 157, 56, 135] {
            let hits = custom_bpf[..first_early_allow]
                .windows(2)
                .filter(|w| {
                    w[0].code == (0x05 | 0x10)
                        && w[0].k == target_nr
                        && w[1].code == 0x06
                        && w[1].k == (SECCOMP_RET_ERRNO | 1)
                })
                .count();
            assert_eq!(
                hits, 1,
                "syscall {} must appear exactly once before first early ALLOW",
                target_nr
            );
        }

        // Validator rejects empty, bad-ending, and out-of-bounds BPF_JA programs.
        assert!(validate_bpf_program(&[]).is_err());
        assert!(validate_bpf_program(&[SockFilter::stmt(0x06, SECCOMP_RET_KILL_PROCESS)]).is_err());
        assert!(validate_bpf_program(&[
            SockFilter::stmt(0x05, 5), // BPF_JA out of bounds
            SockFilter::stmt(0x06, SECCOMP_RET_ALLOW),
        ])
        .is_err());
    }

    #[test]
    fn test_derive_full_active_tier_requires_all_mandatory_layers() {
        assert_eq!(
            derive_full_active_tier(false, false, false, false, false, true, true),
            ContainmentTier::CooperativeOnly
        );
        assert_eq!(
            derive_full_active_tier(true, true, false, true, true, true, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_full_active_tier(true, true, true, false, true, true, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_full_active_tier(true, true, true, true, false, true, true),
            ContainmentTier::Partial
        );
        assert_eq!(
            derive_full_active_tier(true, true, true, true, true, true, true),
            ContainmentTier::Enforced
        );
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn test_full_containment_non_linux_strict_fails_closed() {
        let ws = std::env::temp_dir().join(format!("sg_full_nonlinux_{}", std::process::id()));
        let ll_policy = LandlockPolicy {
            read_write_paths: vec![ws],
            denied_roots: Vec::new(),
            strict: true,
            ..Default::default()
        };
        let err = run_confined_full(
            Path::new("cmd"),
            &[],
            &ll_policy,
            &NetworkIsolationPolicy::default(),
            &SeccompPolicy::default(),
            &ProcessHygienePolicy::default(),
            &[],
            None,
            None,
        )
        .expect_err("strict non-Linux full containment must fail closed");
        assert!(err.contains("unavailable"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_full_containment_enforced_and_escape_syscalls_blocked() {
        let _fd_guard = LINUX_FD_SNAPSHOT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let base = std::env::temp_dir().join(format!("sg_full_exec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let secret_dir = base.join("secrets");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&secret_dir).unwrap();
        std::fs::write(secret_dir.join("key.txt"), b"FULL_SECRET").unwrap();

        let parent_seccomp = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        let parent_net_ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        let mut parent_core_rl: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut parent_core_rl) },
            0
        );

        let ll_policy = LandlockPolicy {
            read_only_paths: vec![PathBuf::from("/usr"), PathBuf::from("/proc")],
            read_write_paths: vec![ws.clone()],
            ipc_socket_paths: Vec::new(),
            denied_roots: vec![secret_dir.clone()],
            min_abi: 1,
            strict: true,
        };
        let net_policy = NetworkIsolationPolicy::default();
        let hygiene_policy = ProcessHygienePolicy {
            max_file_size_bytes: Some(16 * 1024 * 1024),
            max_cpu_seconds: Some(30),
            ..Default::default()
        };

        // 1. AgentRuntime: full 3-layer + hygiene enforcement, Python runs cleanly,
        //    escape syscalls blocked, scm_rights_syscall_blocked truthfully false.
        let agent_seccomp = SeccompPolicy {
            profile: SeccompProfile::AgentRuntime,
            action: SeccompDenyAction::ErrnoEperm,
            strict: true,
        };
        let py_probe = format!(
            r#"
import ctypes, errno, fcntl, os, resource, signal, socket

libc = ctypes.CDLL(None, use_errno=True)
lines = []

def check(label, fn):
    ctypes.set_errno(0)
    try:
        rc = fn()
        err = ctypes.get_errno()
        if rc == -1:
            lines.append(f"{{label}}=DENIED({{err}})")
        else:
            lines.append(f"{{label}}=OK({{rc}})")
    except OSError as e:
        lines.append(f"{{label}}=DENIED({{e.errno}})")

# Process-group & session escape blocked
check("setsid", os.setsid)
check("setpgid", lambda: os.setpgid(0, 0))

# prctl hardening checks
check("prctl_dumpable_on", lambda: libc.prctl(4, 1, 0, 0, 0))
check("prctl_pdeathsig_clear", lambda: libc.prctl(1, 0, 0, 0, 0))
check("prctl_ptracer", lambda: libc.prctl(0x59616d61, 0, 0, 0, 0))
check("prctl_keepcaps", lambda: libc.prctl(8, 1, 0, 0, 0))

# Verify PR_GET_PDEATHSIG == SIGKILL
pds = ctypes.c_int(0)
libc.prctl(2, ctypes.byref(pds), 0, 0, 0)
lines.append(f"pdeathsig_val={{pds.value}}")

# Verify RLIMIT_CORE == (0, 0) and child is own PGID leader
lines.append(f"rlimit_core={{resource.getrlimit(resource.RLIMIT_CORE)}}")
lines.append(f"own_pgid={{os.getpgrp() == os.getpid()}}")

# personality query allowed; mutation denied
check("personality_query", lambda: libc.personality(0xffffffff))
check("personality_mutate", lambda: libc.personality(0x0040000))

# ioctl TIOCSTI denied
buf = ctypes.create_string_buffer(b"x")
check("ioctl_tiocsti", lambda: libc.ioctl(0, 0x5412, buf))

# Namespace / ptrace / mount / keyctl / clone3 checks
check("unshare_net", lambda: libc.unshare(0x40000000))
check("ptrace_traceme", lambda: libc.ptrace(0, 0, 0, 0))
check("mount", lambda: libc.mount(b"none", b"/tmp", b"tmpfs", 0, None))
check("keyctl", lambda: libc.syscall(250, 0, 0, 0, 0, 0))
check("clone3", lambda: libc.syscall(435, 0, 0))

# Landlock FS denies secret file
try:
    open({secret:?}, "rb").read()
    lines.append("secret_read=LEAK")
except OSError as e:
    lines.append(f"secret_read=DENIED({{e.errno}})")

# Network namespace blocks UDP DNS
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"dns", ("192.0.2.53", 53))
    lines.append("udp_dns=SENT")
except OSError as e:
    lines.append(f"udp_dns=BLOCKED({{e.errno}})")
finally:
    s.close()

with open({out:?}, "w") as f:
    f.write("\n".join(lines) + "\n")
"#,
            secret = secret_dir.join("key.txt").to_string_lossy(),
            out = ws.join("full_probe.txt").to_string_lossy()
        );
        let agent_rep = match run_confined_full(
            Path::new("/usr/bin/python3"),
            &["-c", &py_probe],
            &ll_policy,
            &net_policy,
            &agent_seccomp,
            &hygiene_policy,
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        ) {
            Ok(r) => r,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&base);
                if is_confirmed_host_userns_restriction(
                    "test_linux_full_containment_enforced_and_escape_syscalls_blocked",
                    &err,
                ) {
                    return;
                }
                panic!("AgentRuntime full containment exec: {:?}", err);
            }
        };
        assert_eq!(agent_rep.exit_code, 0);
        assert_eq!(agent_rep.active_tier, ContainmentTier::Enforced);
        assert!(agent_rep.landlock_fs_active);
        assert!(agent_rep.net_ns_active);
        assert!(agent_rep.seccomp_active);
        assert!(agent_rep.pdeathsig_active);
        assert!(agent_rep.process_group_isolated);
        assert!(!agent_rep.scm_rights_syscall_blocked);
        assert_eq!(agent_rep.pre_exec_signal_death, Some(false));

        let out = std::fs::read_to_string(ws.join("full_probe.txt")).unwrap();
        assert!(out.contains("setsid=DENIED(1)"), "{}", out);
        assert!(out.contains("setpgid=DENIED(1)"), "{}", out);
        assert!(out.contains("prctl_dumpable_on=DENIED(1)"), "{}", out);
        assert!(out.contains("prctl_pdeathsig_clear=DENIED(1)"), "{}", out);
        assert!(out.contains("prctl_ptracer=DENIED(1)"), "{}", out);
        assert!(out.contains("prctl_keepcaps=DENIED(1)"), "{}", out);
        assert!(out.contains("pdeathsig_val=9"), "{}", out);
        assert!(out.contains("rlimit_core=(0, 0)"), "{}", out);
        assert!(out.contains("own_pgid=True"), "{}", out);
        assert!(out.contains("personality_query=OK("), "{}", out);
        assert!(out.contains("personality_mutate=DENIED(1)"), "{}", out);
        assert!(out.contains("ioctl_tiocsti=DENIED(1)"), "{}", out);
        assert!(out.contains("unshare_net=DENIED(1)"), "{}", out);
        assert!(out.contains("ptrace_traceme=DENIED(1)"), "{}", out);
        assert!(out.contains("mount=DENIED(1)"), "{}", out);
        assert!(out.contains("keyctl=DENIED(1)"), "{}", out);
        assert!(out.contains("clone3=DENIED(38)"), "{}", out);
        assert!(out.contains("secret_read=DENIED("), "{}", out);
        assert!(out.contains("udp_dns=BLOCKED("), "{}", out);

        // 2. MinimalExec: blocks sendmsg() on broker_socket_fd (SCM_RIGHTS boundary),
        //    while stream write() on broker_socket_fd succeeds cleanly!
        let mut broker_sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    broker_sv.as_mut_ptr(),
                )
            },
            0
        );
        let min_probe = format!(
            r#"
import errno, os, socket
s = socket.socket(fileno={bfd})
try:
    s.sendmsg([b"x"])
    res = "SENDMSG=ALLOWED"
except OSError as e:
    res = f"SENDMSG=DENIED({{e.errno}})"
os.write({bfd}, b"STREAM_OK\n")
s.detach()
with open({out:?}, "w") as f:
    f.write(res + "\n")
"#,
            bfd = broker_sv[1],
            out = ws.join("min_probe.txt").to_string_lossy()
        );
        let min_rep = run_confined_full(
            Path::new("/usr/bin/python3"),
            &["-c", &min_probe],
            &ll_policy,
            &net_policy,
            &SeccompPolicy::default(),
            &hygiene_policy,
            &[],
            Some(broker_sv[1]),
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("MinimalExec full containment exec");
        assert_eq!(min_rep.exit_code, 0);
        assert_eq!(min_rep.active_tier, ContainmentTier::Enforced);
        assert!(min_rep.scm_rights_syscall_blocked);

        unsafe {
            libc::close(broker_sv[1]);
        }
        let mut buf = [0u8; 32];
        let n = unsafe { libc::read(broker_sv[0], buf.as_mut_ptr() as *mut libc::c_void, 32) };
        unsafe {
            libc::close(broker_sv[0]);
        }
        assert!(n > 0);
        assert!(String::from_utf8_lossy(&buf[..n as usize]).contains("STREAM_OK"));
        assert_eq!(
            std::fs::read_to_string(ws.join("min_probe.txt"))
                .unwrap()
                .trim(),
            "SENDMSG=DENIED(1)"
        );

        // 3. KillProcess action kills child on setsid() with SIGSYS (31).
        let kill_rep = run_confined_full(
            Path::new("/usr/bin/python3"),
            &["-c", "import os; os.setsid()"],
            &ll_policy,
            &net_policy,
            &SeccompPolicy {
                profile: SeccompProfile::MinimalExec,
                action: SeccompDenyAction::KillProcess,
                strict: true,
            },
            &hygiene_policy,
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("KillProcess exec");
        assert_eq!(kill_rep.exit_code, 128 + libc::SIGSYS);
        assert_eq!(kill_rep.pre_exec_signal_death, None);

        // 4. Regression checks from Slice D review:
        //    - RLIMIT_NOFILE=16 applied after setup (must not break /proc or Landlock)
        //    - clone(CLONE_NEWNET), ioctl(TIOCLINUX), prctl(PR_CAP_AMBIENT), and high-32-bit
        //      argument values are all denied
        //    - recvmsg/sendmmsg/recvmmsg blocked under MinimalExec
        let mut rsv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    rsv.as_mut_ptr(),
                )
            },
            0
        );
        let reg_probe = format!(
            r#"
import ctypes, resource, socket

libc = ctypes.CDLL(None, use_errno=True)
lines = []

def check(label, fn):
    ctypes.set_errno(0)
    try:
        rc = fn()
        err = ctypes.get_errno()
        lines.append(f"{{label}}=DENIED({{err}})" if rc == -1 else f"{{label}}=OK({{rc}})")
    except OSError as e:
        lines.append(f"{{label}}=DENIED({{e.errno}})")

lines.append(f"nofile={{resource.getrlimit(resource.RLIMIT_NOFILE)}}")
check("ioctl_tioclinux", lambda: libc.ioctl(0, 0x541c, ctypes.create_string_buffer(b"\x00")))
check("ioctl_tiocsti_hi32", lambda: libc.ioctl(0, (1 << 32) | 0x5412, ctypes.create_string_buffer(b"x")))
check("prctl_cap_ambient", lambda: libc.prctl(47, 0, 0, 0, 0))
check("prctl_dumpable_hi32", lambda: libc.prctl((1 << 32) | 4, 1, 0, 0, 0))
check("clone_newnet", lambda: libc.syscall(56, 0x40000000, 0, 0, 0, 0))

s = socket.socket(fileno={bfd})
check("recvmsg", lambda: s.recvmsg(16))
check("sendmmsg", lambda: libc.syscall(307, {bfd}, 0, 0, 0))
check("recvmmsg", lambda: libc.syscall(299, {bfd}, 0, 0, 0, 0))
s.detach()

with open({out:?}, "w") as f:
    f.write("\n".join(lines) + "\n")
"#,
            bfd = rsv[1],
            out = ws.join("reg_probe.txt").to_string_lossy()
        );
        let reg_rep = run_confined_full(
            Path::new("/usr/bin/python3"),
            &["-c", &reg_probe],
            &ll_policy,
            &net_policy,
            &SeccompPolicy::default(),
            &ProcessHygienePolicy {
                max_open_files: Some(16),
                ..Default::default()
            },
            &[],
            Some(rsv[1]),
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("Slice D regression probe");
        unsafe {
            libc::close(rsv[0]);
            libc::close(rsv[1]);
        }
        assert_eq!(reg_rep.exit_code, 0);
        assert_eq!(reg_rep.active_tier, ContainmentTier::Enforced);
        let reg_out = std::fs::read_to_string(ws.join("reg_probe.txt")).unwrap();
        assert!(reg_out.contains("nofile=(16, 16)"), "{}", reg_out);
        assert!(reg_out.contains("ioctl_tioclinux=DENIED(1)"), "{}", reg_out);
        assert!(
            reg_out.contains("ioctl_tiocsti_hi32=DENIED(1)"),
            "{}",
            reg_out
        );
        assert!(
            reg_out.contains("prctl_cap_ambient=DENIED(1)"),
            "{}",
            reg_out
        );
        assert!(
            reg_out.contains("prctl_dumpable_hi32=DENIED(1)"),
            "{}",
            reg_out
        );
        assert!(reg_out.contains("clone_newnet=DENIED(1)"), "{}", reg_out);
        assert!(reg_out.contains("recvmsg=DENIED(1)"), "{}", reg_out);
        assert!(reg_out.contains("sendmmsg=DENIED(1)"), "{}", reg_out);
        assert!(reg_out.contains("recvmmsg=DENIED(1)"), "{}", reg_out);

        // 4b. Disabling mandatory hygiene (enable_pdeathsig = false) must truthfully report Partial.
        let partial_rep = run_confined_full(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &SeccompPolicy::default(),
            &ProcessHygienePolicy {
                enable_pdeathsig: false,
                ..Default::default()
            },
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("partial hygiene exec");
        assert_eq!(partial_rep.exit_code, 0);
        assert!(!partial_rep.pdeathsig_active);
        assert_eq!(partial_rep.active_tier, ContainmentTier::Partial);

        // 4c. Disabling strict FD cleanup (require_strict_fd_cleanup = false) must report Partial.
        let non_strict_fd_rep = run_confined_full(
            Path::new("/bin/sh"),
            &["-c", "true"],
            &ll_policy,
            &net_policy,
            &SeccompPolicy::default(),
            &ProcessHygienePolicy {
                require_strict_fd_cleanup: false,
                ..Default::default()
            },
            &[],
            None,
            Some(&[("PATH", "/usr/bin:/bin")]),
        )
        .expect("non-strict fd cleanup exec");
        assert_eq!(non_strict_fd_rep.exit_code, 0);
        assert_eq!(non_strict_fd_rep.active_tier, ContainmentTier::Partial);

        // 5. Parent invariance preserved.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) },
            parent_seccomp
        );
        assert_eq!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            parent_net_ns
        );
        let mut after_core_rl: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut after_core_rl) },
            0
        );
        assert_eq!(parent_core_rl.rlim_cur, after_core_rl.rlim_cur);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_close_via_proc_fd_closes_unlisted_and_preserves_keep_fds() {
        // Run inside a disposable forked child so parent descriptors are never disturbed.
        let mut status_pipe = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(status_pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe {
                libc::close(status_pipe[0]);
                // Create two pipes: keep_fd survives; drop_fd must be closed by close_via_proc_fd.
                let mut p_keep = [0 as libc::c_int; 2];
                let mut p_drop = [0 as libc::c_int; 2];
                if libc::pipe2(p_keep.as_mut_ptr(), libc::O_CLOEXEC) != 0
                    || libc::pipe2(p_drop.as_mut_ptr(), libc::O_CLOEXEC) != 0
                {
                    libc::_exit(10);
                }
                let keep_fd = p_keep[0];
                let drop_fd = p_drop[0];
                libc::close(p_keep[1]);
                libc::close(p_drop[1]);

                let dfd = libc::open(
                    c"/proc/self/fd".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                );
                if dfd < 0 {
                    libc::_exit(11);
                }
                let mut keep = [keep_fd, status_pipe[1]];
                keep.sort_unstable();
                let res = linux_impl::close_via_proc_fd(dfd, &keep);
                let dfd_still_open = libc::fcntl(dfd, libc::F_GETFD) != -1;
                libc::close(dfd);

                let keep_still_open = libc::fcntl(keep_fd, libc::F_GETFD) != -1;
                let drop_closed = libc::fcntl(drop_fd, libc::F_GETFD) == -1
                    && *libc::__errno_location() == libc::EBADF;
                let mut code: u8 = 0;
                if res.is_err() {
                    code |= 1;
                }
                if !dfd_still_open {
                    code |= 2;
                }
                if !keep_still_open {
                    code |= 4;
                }
                if !drop_closed {
                    code |= 8;
                }
                let _ = libc::write(status_pipe[1], &code as *const u8 as *const libc::c_void, 1);
                libc::_exit(0);
            }
        }

        unsafe { libc::close(status_pipe[1]) };
        let mut code: u8 = 0xff;
        let n = loop {
            let r =
                unsafe { libc::read(status_pipe[0], &mut code as *mut u8 as *mut libc::c_void, 1) };
            if r < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            break r;
        };
        unsafe { libc::close(status_pipe[0]) };

        let mut wstatus: libc::c_int = 0;
        let wp = unsafe { libc::waitpid(pid, &mut wstatus, 0) };
        assert_eq!(wp, pid);
        assert!(libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0);
        assert_eq!(n, 1, "child must report bitmask");
        assert_eq!(
            code, 0,
            "close_via_proc_fd failed check bitmask (1=err,2=dfd_closed,4=keep_lost,8=drop_leaked): {code:#b}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_parse_dirent64_record_rejects_malformed_and_parses_24_byte_entries() {
        fn make_record(reclen: u16, name: &[u8]) -> Vec<u8> {
            let mut rec = vec![0u8; 24.max(name.len() + 19)];
            rec[16..18].copy_from_slice(&reclen.to_ne_bytes());
            rec[19..19 + name.len()].copy_from_slice(name);
            rec
        }

        // Valid 24-byte entries (`.`, `3`, `9999`) must parse cleanly.
        for name in [b".".as_slice(), b"3".as_slice(), b"9999".as_slice()] {
            let mut rec = make_record(24, name);
            rec[19 + name.len()] = 0;
            let (len, parsed) =
                linux_impl::parse_dirent64_record(&rec).expect("valid 24-byte dirent64");
            assert_eq!(len, 24);
            assert_eq!(parsed, name);
        }

        // Truncated header (< 20 bytes).
        assert_eq!(
            linux_impl::parse_dirent64_record(&[0u8; 19]),
            Err(libc::EIO)
        );
        // reclen == 0.
        assert_eq!(
            linux_impl::parse_dirent64_record(&make_record(0, b"3\0")),
            Err(libc::EIO)
        );
        // reclen < 20.
        assert_eq!(
            linux_impl::parse_dirent64_record(&make_record(19, b"3\0")),
            Err(libc::EIO)
        );
        // reclen exceeds buffer length.
        assert_eq!(
            linux_impl::parse_dirent64_record(&make_record(32, b"3\0")),
            Err(libc::EIO)
        );
        // Missing NUL terminator within record boundary.
        let mut no_nul = vec![b'9'; 24];
        no_nul[16..18].copy_from_slice(&24u16.to_ne_bytes());
        assert_eq!(linux_impl::parse_dirent64_record(&no_nul), Err(libc::EIO));
    }
}
