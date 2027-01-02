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

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_probe_preserves_parent_state_and_namespaces() {
        use std::collections::BTreeSet;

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
}
