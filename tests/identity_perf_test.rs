use secretguard::identity::{
    classify_requester_with_hash, IdentityContext, RequesterType, TrustTier,
};
use secretguard::ipc::{IpcMessage, IpcServer};
use secretguard::vault::TERMINAL_INPUT_LOCK;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::MutexGuard;
use std::time::Instant;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EnvRestore {
    prev_sg_dir: Option<OsString>,
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        match &self.prev_sg_dir {
            Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
            None => std::env::remove_var("SECRETGUARD_DIR"),
        }
    }
}

/// Holds `TERMINAL_INPUT_LOCK` across `SECRETGUARD_DIR` mutation and restoration.
/// Field order guarantees `restore` drops before `_lock` releases `TERMINAL_INPUT_LOCK`.
struct ScopedEnvGuard {
    _restore: EnvRestore,
    _lock: MutexGuard<'static, ()>,
}

impl ScopedEnvGuard {
    fn acquire(sg_dir: &Path) -> Self {
        let lock = TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_sg_dir = std::env::var_os("SECRETGUARD_DIR");
        std::env::set_var("SECRETGUARD_DIR", sg_dir);
        Self {
            _restore: EnvRestore { prev_sg_dir },
            _lock: lock,
        }
    }
}

#[test]
fn test_phase18_3_identity_regression_and_invariants() {
    // 1. Self binary hash is deterministic across calls
    let h1 = IdentityContext::get_current_binary_hash().expect("self binary hash");
    let h2 = IdentityContext::get_current_binary_hash().expect("self binary hash repeat");
    assert_eq!(h1, h2);

    // 2. Self classification preserves TTY / non-TTY and Tier3 rules
    let empty = HashMap::new();
    let (r_tty, t_tty, _) =
        classify_requester_with_hash("secretguard", Some(&h1), &[], true, &empty);
    assert_eq!(r_tty, RequesterType::HumanInteractive);
    assert_eq!(t_tty, TrustTier::Tier3Privileged);

    let (r_pipe, t_pipe, _) =
        classify_requester_with_hash("secretguard", Some(&h1), &[], false, &empty);
    assert_eq!(r_pipe, RequesterType::BuildOrScript);
    assert_eq!(t_pipe, TrustTier::Tier1Restricted);

    // 3. Remote child identity is never cached and terminated child fails closed
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    #[cfg(windows)]
    let mut child_guard = ChildGuard(Some(
        Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn child"),
    ));
    #[cfg(not(windows))]
    let mut child_guard = ChildGuard(Some(
        Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn child"),
    ));

    let child_pid = child_guard.0.as_ref().unwrap().id();
    let live_ident = IdentityContext::from_pid(child_pid).expect("live child identity");
    assert_eq!(live_ident.pid, child_pid);
    assert!(
        matches!(
            live_ident.requester_type,
            RequesterType::UnknownProcess | RequesterType::BuildOrScript
        ),
        "live child must never elevate beyond BuildOrScript/UnknownProcess, got {:?}",
        live_ident.requester_type
    );
    assert!(live_ident.trust_tier <= TrustTier::Tier1Restricted);
    assert!(!live_ident.lineage.is_empty());

    let (clean_r, clean_t, _) = secretguard::identity::classify_requester(
        "sleep",
        &[],
        true,
        &std::collections::HashMap::new(),
    );
    assert_eq!(clean_r, RequesterType::UnknownProcess);
    assert_eq!(clean_t, TrustTier::Tier0Blocked);

    if let Some(mut c) = child_guard.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    assert!(
        IdentityContext::from_pid(child_pid).is_err(),
        "terminated child must never return cached identity"
    );
}

#[test]
fn test_phase18_3_rust_native_identity_latency_measurement() {
    // Warm up once
    let self_hash = IdentityContext::get_current_binary_hash();
    let empty = HashMap::new();

    // 1. Self-hash + classify_requester_with_hash("secretguard", ...)
    let mut self_samples_us = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let res =
            classify_requester_with_hash("secretguard", self_hash.as_deref(), &[], true, &empty);
        std::hint::black_box(res);
        self_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    self_samples_us.sort_by(|a, b| a.total_cmp(b));

    // 2. Remote child IdentityContext::from_pid(child_pid) (includes OS lineage + fresh remote hash)
    #[cfg(windows)]
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
        .spawn()
        .expect("spawn child");
    #[cfg(not(windows))]
    let mut child = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn child");

    let child_pid = child.id();
    let _ = IdentityContext::from_pid(child_pid).expect("warmup from_pid");

    let mut remote_samples_us = Vec::with_capacity(30);
    for _ in 0..30 {
        let t0 = Instant::now();
        let ident = IdentityContext::from_pid(child_pid).expect("from_pid");
        std::hint::black_box(ident.lineage.len());
        remote_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    remote_samples_us.sort_by(|a, b| a.total_cmp(b));

    let _ = child.kill();
    let _ = child.wait();

    println!(
        "[Phase 18.3 Perf] self_hash+classify median={:.2}us p95={:.2}us (n=50)",
        self_samples_us[25], self_samples_us[47]
    );
    println!(
        "[Phase 18.3 Perf] remote from_pid median={:.2}us p95={:.2}us (n=30)",
        remote_samples_us[15], remote_samples_us[28]
    );

    // 3. IPC self-PID authentication handshake latency (isolated SECRETGUARD_DIR)
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let ipc_dir =
        std::env::temp_dir().join(format!("sg_p18_3_ipc_{}_{}", std::process::id(), nanos));
    let _ = std::fs::create_dir_all(&ipc_dir);
    let _dir_guard = TempDirGuard(ipc_dir.clone());
    let _env_guard = ScopedEnvGuard::acquire(&ipc_dir);
    let ipc_server = IpcServer::new();
    let token = ipc_server.expected_token.clone();
    let self_pid = std::process::id();
    let msg = IpcMessage::Authenticate {
        token,
        client_name: "secretguard".to_string(),
        pid: self_pid,
    };
    let _ = ipc_server.handle_message_with_peer(&msg, Some(self_pid));
    let mut ipc_samples_us = Vec::with_capacity(30);
    for _ in 0..30 {
        let t0 = Instant::now();
        let resp = ipc_server.handle_message_with_peer(&msg, Some(self_pid));
        std::hint::black_box(resp);
        ipc_samples_us.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    ipc_samples_us.sort_by(|a, b| a.total_cmp(b));
    println!(
        "[Phase 18.3 Perf] ipc_self_auth median={:.2}us p95={:.2}us (n=30)",
        ipc_samples_us[15], ipc_samples_us[28]
    );
}
