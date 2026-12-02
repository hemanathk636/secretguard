use secretguard::agent_session::{
    AgentIdentity, AgentSessionError, AgentSessionManager, SessionLimits, SessionValidationContext,
    AGENT_SESSION_ID_PREFIX,
};
use secretguard::identity::{IdentityContext, RequesterType, TrustTier};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn synthetic_identity(pid: u32, start_time: Option<u64>, hash: &str) -> AgentIdentity {
    AgentIdentity {
        pid,
        ppid: Some(1),
        executable_name: "synthetic-agent".to_string(),
        executable_path: Some(PathBuf::from("/usr/local/bin/synthetic-agent")),
        binary_hash: Some(hash.to_string()),
        requester_type: RequesterType::AutonomousAgent,
        trust_tier: TrustTier::Tier2StandardAgent,
        working_dir: PathBuf::from("/workspace/project-a"),
        git_repo: Some("org/project-a".to_string()),
        process_start_time: start_time,
    }
}

#[test]
fn test_agent_session_creation_validation_and_redaction() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let ident = AgentIdentity::from_identity_context(&IdentityContext::current());
    let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let s1 = mgr
        .create_session(ident.clone(), ws.clone())
        .expect("create session 1");
    let s2 = mgr
        .create_session(ident.clone(), ws.clone())
        .expect("create session 2");

    assert!(s1.session_id().starts_with(AGENT_SESSION_ID_PREFIX));
    assert_eq!(
        s1.session_id().len(),
        AGENT_SESSION_ID_PREFIX.len() + 64,
        "256-bit CSPRNG hex token expected"
    );
    assert_ne!(s1.session_id(), s2.session_id());

    // Debug output and summary must never expose raw session_id
    let dbg = format!("{:?}", s1);
    assert!(!dbg.contains(s1.session_id()));
    assert!(dbg.contains("[REDACTED]"));
    let summary = s1.summary();
    assert_eq!(summary.pid, ident.pid);
    assert_ne!(summary.session_fingerprint, s1.session_id());
    assert!(!s1.session_id().contains(&summary.session_fingerprint));

    // Validate with live process check for current PID
    let validated = mgr
        .validate_session(
            s1.session_id(),
            &SessionValidationContext {
                observed_peer_pid: Some(ident.pid),
                verify_live_process: true,
                sequence: Some(1),
                expected_workspace: Some(ws),
                ..Default::default()
            },
        )
        .expect("valid session must validate");
    assert_eq!(validated.identity.pid, ident.pid);
    assert_eq!(validated.last_sequence, Some(1));
}

#[test]
fn test_agent_session_idle_and_max_lifetime_expiration() {
    let limits = SessionLimits {
        max_active_sessions: 8,
        idle_ttl: Duration::from_secs(30),
        max_lifetime: Duration::from_secs(100),
        require_sequence: false,
    };
    let mgr = AgentSessionManager::new(limits);
    let t0 = Instant::now();

    let s_idle = mgr
        .create_session_at(
            synthetic_identity(4001, Some(100), "hash-a"),
            PathBuf::from("/workspace/a"),
            t0,
        )
        .expect("create idle test session");

    // Within idle TTL -> valid
    mgr.validate_session_at(
        s_idle.session_id(),
        &SessionValidationContext::default(),
        t0 + Duration::from_secs(20),
    )
    .expect("session within idle TTL must remain valid");

    // Past idle TTL (20 + 31 > 30) -> expired
    let err_idle = mgr
        .validate_session_at(
            s_idle.session_id(),
            &SessionValidationContext::default(),
            t0 + Duration::from_secs(52),
        )
        .expect_err("idle session must expire");
    assert_eq!(err_idle, AgentSessionError::SessionExpired);

    // Absolute max lifetime expires even when kept active
    let s_max = mgr
        .create_session_at(
            synthetic_identity(4002, Some(200), "hash-b"),
            PathBuf::from("/workspace/b"),
            t0,
        )
        .expect("create max lifetime test session");

    for step in [25u64, 50, 75, 95] {
        mgr.validate_session_at(
            s_max.session_id(),
            &SessionValidationContext::default(),
            t0 + Duration::from_secs(step),
        )
        .expect("keepalive before max_lifetime");
    }

    let err_max = mgr
        .validate_session_at(
            s_max.session_id(),
            &SessionValidationContext::default(),
            t0 + Duration::from_secs(100),
        )
        .expect_err("session at max_lifetime must expire");
    assert_eq!(err_max, AgentSessionError::SessionExpired);
}

#[test]
fn test_agent_session_immediate_revocation_and_pid_revocation() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let s1 = mgr
        .create_session(
            synthetic_identity(5001, Some(10), "hash-1"),
            PathBuf::from("/workspace/a"),
        )
        .expect("create s1");
    let s2 = mgr
        .create_session(
            synthetic_identity(5002, Some(20), "hash-2"),
            PathBuf::from("/workspace/a"),
        )
        .expect("create s2");
    let s3 = mgr
        .create_session(
            synthetic_identity(5002, Some(20), "hash-2"),
            PathBuf::from("/workspace/b"),
        )
        .expect("create s3");

    mgr.revoke_session(s1.session_id(), "manual operator revoke")
        .expect("revoke s1");

    let err = mgr
        .validate_session(s1.session_id(), &SessionValidationContext::default())
        .expect_err("revoked session must fail immediately");
    assert_eq!(err, AgentSessionError::SessionRevoked);

    // Revoking all sessions for PID 5002 revokes s2 and s3 immediately
    let revoked_count = mgr.revoke_all_for_pid(5002);
    assert_eq!(revoked_count, 2);
    assert_eq!(mgr.active_session_count(), 0);
    assert_eq!(
        mgr.validate_session(s2.session_id(), &SessionValidationContext::default())
            .unwrap_err(),
        AgentSessionError::SessionRevoked
    );
    assert_eq!(
        mgr.validate_session(s3.session_id(), &SessionValidationContext::default())
            .unwrap_err(),
        AgentSessionError::SessionRevoked
    );
}

#[test]
fn test_agent_session_unknown_and_malformed_ids_rejected() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let ctx = SessionValidationContext::default();

    assert_eq!(
        mgr.validate_session("", &ctx).unwrap_err(),
        AgentSessionError::InvalidSessionId
    );
    assert_eq!(
        mgr.validate_session(&"a".repeat(200), &ctx).unwrap_err(),
        AgentSessionError::InvalidSessionId
    );
    assert_eq!(
        mgr.validate_session("sg_sess_nonexistent_0000", &ctx)
            .unwrap_err(),
        AgentSessionError::UnknownSession
    );
}

#[test]
fn test_agent_session_capacity_limits_and_cleanup() {
    let limits = SessionLimits {
        max_active_sessions: 3,
        idle_ttl: Duration::from_secs(10),
        max_lifetime: Duration::from_secs(60),
        require_sequence: false,
    };
    let mgr = AgentSessionManager::new(limits);
    let t0 = Instant::now();

    for i in 0..3 {
        mgr.create_session_at(
            synthetic_identity(6000 + i, Some(i as u64), "hash"),
            PathBuf::from("/workspace"),
            t0,
        )
        .expect("within capacity");
    }
    assert_eq!(mgr.active_session_count(), 3);

    // 4th active session must fail closed
    let cap_err = mgr
        .create_session_at(
            synthetic_identity(6099, Some(99), "hash"),
            PathBuf::from("/workspace"),
            t0,
        )
        .expect_err("capacity exceeded must fail closed");
    assert_eq!(
        cap_err,
        AgentSessionError::CapacityExceeded { max_active: 3 }
    );

    // Once expired, cleanup_expired reclaims slots and allows new sessions
    let t_expired = t0 + Duration::from_secs(15);
    let reclaimed = mgr.cleanup_expired_at(t_expired);
    assert_eq!(reclaimed, 3);
    assert_eq!(mgr.active_session_count(), 0);

    mgr.create_session_at(
        synthetic_identity(6100, Some(100), "hash"),
        PathBuf::from("/workspace"),
        t_expired,
    )
    .expect("slot reclaimed after expiry");
}

#[test]
fn test_agent_session_pid_and_process_identity_mismatch() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let s = mgr
        .create_session(
            synthetic_identity(777_777, Some(12345), "expected-sha256"),
            PathBuf::from("/workspace/a"),
        )
        .expect("create session");

    // 1. Peer PID mismatch
    let err_pid = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                observed_peer_pid: Some(888_888),
                ..Default::default()
            },
        )
        .expect_err("peer PID mismatch must fail");
    assert!(matches!(err_pid, AgentSessionError::IdentityMismatch(_)));

    // 2. Executable binary hash mismatch
    let err_hash = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                observed_binary_hash: Some("tampered-sha256".to_string()),
                ..Default::default()
            },
        )
        .expect_err("binary hash mismatch must fail");
    assert!(matches!(err_hash, AgentSessionError::IdentityMismatch(_)));

    // 3. Process start timestamp mismatch (PID reuse simulation)
    let err_reuse = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                observed_process_start_time: Some(99999),
                ..Default::default()
            },
        )
        .expect_err("PID reuse start-time mismatch must fail");
    assert!(matches!(err_reuse, AgentSessionError::IdentityMismatch(_)));

    // 4. Live OS process verification for nonexistent/terminated PID fails closed
    let err_live = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                verify_live_process: true,
                ..Default::default()
            },
        )
        .expect_err("nonexistent live PID must fail closed");
    assert!(matches!(err_live, AgentSessionError::IdentityMismatch(_)));
}

#[test]
fn test_agent_session_concurrent_validation_and_revocation() {
    let mgr = Arc::new(AgentSessionManager::new(SessionLimits::default()));
    let s = mgr
        .create_session(
            synthetic_identity(std::process::id(), None, "hash-concurrent"),
            PathBuf::from("/workspace/concurrent"),
        )
        .expect("create session");
    let sid = Arc::new(s.session_id().to_string());

    let barrier = Arc::new(Barrier::new(9));
    let mut handles = Vec::new();

    for _ in 0..8 {
        let mgr_c = Arc::clone(&mgr);
        let sid_c = Arc::clone(&sid);
        let bar_c = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            bar_c.wait();
            for _ in 0..100 {
                match mgr_c.validate_session(&sid_c, &SessionValidationContext::default()) {
                    Ok(_) => {}
                    Err(AgentSessionError::SessionRevoked) => break,
                    Err(other) => {
                        panic!("Unexpected error during concurrent validation: {:?}", other)
                    }
                }
            }
        }));
    }

    let mgr_rev = Arc::clone(&mgr);
    let sid_rev = Arc::clone(&sid);
    let bar_rev = Arc::clone(&barrier);
    let revoker = std::thread::spawn(move || {
        bar_rev.wait();
        std::thread::yield_now();
        mgr_rev
            .revoke_session(&sid_rev, "concurrent revocation")
            .expect("revocation must succeed");
    });

    revoker.join().expect("revoker panicked");
    for h in handles {
        h.join().expect("validator thread panicked");
    }

    assert_eq!(
        mgr.validate_session(&sid, &SessionValidationContext::default())
            .unwrap_err(),
        AgentSessionError::SessionRevoked
    );
}

#[test]
fn test_agent_session_replay_and_cross_session_isolation() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let s1 = mgr
        .create_session(
            synthetic_identity(8101, Some(1), "hash-1"),
            PathBuf::from("/workspace/repo-one"),
        )
        .expect("create s1");
    let s2 = mgr
        .create_session(
            synthetic_identity(8102, Some(2), "hash-2"),
            PathBuf::from("/workspace/repo-two"),
        )
        .expect("create s2");

    // Monotonic sequence enforcement on s1
    mgr.validate_session(
        s1.session_id(),
        &SessionValidationContext {
            sequence: Some(1),
            expected_workspace: Some(PathBuf::from("/workspace/repo-one")),
            ..Default::default()
        },
    )
    .expect("seq 1 allowed");

    let replay_err = mgr
        .validate_session(
            s1.session_id(),
            &SessionValidationContext {
                sequence: Some(1),
                expected_workspace: Some(PathBuf::from("/workspace/repo-one")),
                ..Default::default()
            },
        )
        .expect_err("replayed sequence must fail");
    assert_eq!(replay_err, AgentSessionError::ReplayDetected);

    // Cross-session workspace confusion rejected
    let ws_err = mgr
        .validate_session(
            s1.session_id(),
            &SessionValidationContext {
                sequence: Some(2),
                expected_workspace: Some(PathBuf::from("/workspace/repo-two")),
                ..Default::default()
            },
        )
        .expect_err("cross-session workspace access must fail");
    assert_eq!(ws_err, AgentSessionError::WorkspaceMismatch);

    // s2 remains isolated with its own sequence and workspace
    mgr.validate_session(
        s2.session_id(),
        &SessionValidationContext {
            sequence: Some(1),
            expected_workspace: Some(PathBuf::from("/workspace/repo-two")),
            ..Default::default()
        },
    )
    .expect("s2 sequence is independent from s1");
}

#[test]
fn test_agent_session_mixed_sequence_and_required_sequence_rejected() {
    // 1. Mixed sequenced/unsequenced on a session with require_sequence = false
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let s = mgr
        .create_session(synthetic_identity(9001, Some(1), "hash"), ws.clone())
        .expect("create session");

    mgr.validate_session(
        s.session_id(),
        &SessionValidationContext {
            sequence: Some(1),
            ..Default::default()
        },
    )
    .expect("initial sequenced request succeeds");

    let unseq_err = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                sequence: None,
                ..Default::default()
            },
        )
        .expect_err("omitting sequence after sequenced request must fail");
    assert_eq!(unseq_err, AgentSessionError::ReplayDetected);

    // 2. Strictly required sequence from the very first request
    let strict_mgr = AgentSessionManager::new(SessionLimits {
        require_sequence: true,
        ..Default::default()
    });
    let s_strict = strict_mgr
        .create_session(synthetic_identity(9002, Some(2), "hash"), ws)
        .expect("create strict session");

    let missing_err = strict_mgr
        .validate_session(s_strict.session_id(), &SessionValidationContext::default())
        .expect_err("missing sequence must fail when require_sequence=true");
    assert_eq!(missing_err, AgentSessionError::ReplayDetected);
}

#[test]
fn test_agent_session_workspace_traversal_and_symlink_junction_escape() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let base = std::env::temp_dir().join(format!("sg_ws_escape_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ws_dir = base.join("workspace");
    let outside_dir = base.join("outside_secrets");
    std::fs::create_dir_all(&ws_dir).expect("create ws_dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside_dir");

    // 1. Creating a session with '..' traversal or empty path fails closed
    assert_eq!(
        mgr.create_session(
            synthetic_identity(9100, Some(1), "h"),
            ws_dir.join("..").join("outside_secrets"),
        )
        .unwrap_err(),
        AgentSessionError::WorkspaceMismatch
    );
    assert_eq!(
        mgr.create_session(synthetic_identity(9100, Some(1), "h"), PathBuf::new())
            .unwrap_err(),
        AgentSessionError::WorkspaceMismatch
    );

    let session = mgr
        .create_session(synthetic_identity(9101, Some(2), "h"), ws_dir.clone())
        .expect("create valid workspace session");

    // 2. Nonexistent path with '..' traversal fails closed
    let traversal_err = mgr
        .validate_session(
            session.session_id(),
            &SessionValidationContext {
                expected_workspace: Some(ws_dir.join("nonexistent").join("..").join("..")),
                ..Default::default()
            },
        )
        .expect_err(".. traversal must fail closed");
    assert_eq!(traversal_err, AgentSessionError::WorkspaceMismatch);

    // 3. Valid nonexistent child inside workspace resolves cleanly
    mgr.validate_session(
        session.session_id(),
        &SessionValidationContext {
            expected_workspace: Some(ws_dir.join("new_subdir").join("file.txt")),
            ..Default::default()
        },
    )
    .expect("nonexistent child inside workspace is allowed");

    // 4. Symlink (Unix) or Directory Junction (Windows) pointing outside workspace fails closed
    let escape_link = ws_dir.join("escape_link");
    let link_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, &escape_link).is_ok()
        }
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &escape_link.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    };

    if link_created {
        let link_err = mgr
            .validate_session(
                session.session_id(),
                &SessionValidationContext {
                    expected_workspace: Some(escape_link.clone()),
                    ..Default::default()
                },
            )
            .expect_err("symlink/junction escape must fail closed");
        assert_eq!(link_err, AgentSessionError::WorkspaceMismatch);

        let link_child_err = mgr
            .validate_session(
                session.session_id(),
                &SessionValidationContext {
                    expected_workspace: Some(escape_link.join("nonexistent_child.txt")),
                    ..Default::default()
                },
            )
            .expect_err("nonexistent child under symlink/junction escape must fail closed");
        assert_eq!(link_child_err, AgentSessionError::WorkspaceMismatch);
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_agent_session_tombstone_eviction_still_fails_closed() {
    let limits = SessionLimits {
        max_active_sessions: 2,
        idle_ttl: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(600),
        require_sequence: false,
    };
    let mgr = AgentSessionManager::new(limits);
    let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    // Tombstone cache cap is (max_active_sessions * 4).max(16) = 16.
    // Create and revoke 20 sessions to force tombstone eviction.
    let mut revoked_ids = Vec::with_capacity(20);
    for i in 0..20 {
        let s = mgr
            .create_session(
                synthetic_identity(9200 + i, Some(i as u64), "h"),
                ws.clone(),
            )
            .expect("create session");
        let sid = s.session_id().to_string();
        mgr.revoke_session(&sid, "tombstone test")
            .expect("revoke session");
        revoked_ids.push(sid);
    }

    for (idx, sid) in revoked_ids.iter().enumerate() {
        let err = mgr
            .validate_session(sid, &SessionValidationContext::default())
            .expect_err("evicted or active revoked session must ALWAYS fail closed");
        assert!(
            matches!(
                err,
                AgentSessionError::SessionRevoked | AgentSessionError::UnknownSession
            ),
            "Unexpected error for revoked session {}: {:?}",
            idx,
            err
        );
    }
}

#[test]
fn test_agent_session_sequence_exhaustion_fails_closed() {
    let mgr = AgentSessionManager::new(SessionLimits::default());
    let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let s = mgr
        .create_session(synthetic_identity(9301, Some(1), "hash"), ws)
        .expect("create session");

    // 1. Initial valid sequence 1 succeeds
    mgr.validate_session(
        s.session_id(),
        &SessionValidationContext {
            sequence: Some(1),
            ..Default::default()
        },
    )
    .expect("seq 1 succeeds");

    // 2. Request with sequence u64::MAX is rejected with SequenceExhausted (fails closed)
    let err_max = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                sequence: Some(u64::MAX),
                ..Default::default()
            },
        )
        .expect_err("u64::MAX sequence must fail closed with SequenceExhausted");
    assert_eq!(err_max, AgentSessionError::SequenceExhausted);

    // 3. Rejecting u64::MAX does NOT record u64::MAX into last_sequence (session not bricked)
    // Subsequent sequence 2 still succeeds!
    mgr.validate_session(
        s.session_id(),
        &SessionValidationContext {
            sequence: Some(2),
            ..Default::default()
        },
    )
    .expect("subsequent sequence 2 must succeed after rejected u64::MAX");

    // 4. Replay of sequence 2 fails with ReplayDetected
    let replay_err = mgr
        .validate_session(
            s.session_id(),
            &SessionValidationContext {
                sequence: Some(2),
                ..Default::default()
            },
        )
        .expect_err("replayed sequence 2 must fail");
    assert_eq!(replay_err, AgentSessionError::ReplayDetected);
}

#[test]
fn test_agent_session_broad_root_and_home_dir_rejected() {
    use secretguard::agent_session::validate_trusted_workspace_root;
    use std::path::Path;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    struct HomeEnvGuard {
        home: Option<std::ffi::OsString>,
        userprofile: Option<std::ffi::OsString>,
        homedrive: Option<std::ffi::OsString>,
        homepath: Option<std::ffi::OsString>,
    }
    impl Drop for HomeEnvGuard {
        fn drop(&mut self) {
            match &self.home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match &self.userprofile {
                Some(v) => std::env::set_var("USERPROFILE", v),
                None => std::env::remove_var("USERPROFILE"),
            }
            match &self.homedrive {
                Some(v) => std::env::set_var("HOMEDRIVE", v),
                None => std::env::remove_var("HOMEDRIVE"),
            }
            match &self.homepath {
                Some(v) => std::env::set_var("HOMEPATH", v),
                None => std::env::remove_var("HOMEPATH"),
            }
        }
    }

    let _env_guard = HomeEnvGuard {
        home: std::env::var_os("HOME"),
        userprofile: std::env::var_os("USERPROFILE"),
        homedrive: std::env::var_os("HOMEDRIVE"),
        homepath: std::env::var_os("HOMEPATH"),
    };

    let base = std::env::temp_dir().join(format!("sg_h3_home_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let fake_home = base.join("FakeUserHome");
    let proj_a = fake_home.join("project_a");
    std::fs::create_dir_all(&proj_a).expect("create fake home and project_a");

    std::env::set_var("HOME", &fake_home);
    std::env::set_var("USERPROFILE", &fake_home);
    std::env::remove_var("HOMEDRIVE");
    std::env::remove_var("HOMEPATH");

    let mgr = AgentSessionManager::new(SessionLimits::default());

    // 1. Filesystem / drive / UNC share roots rejected
    #[cfg(not(windows))]
    {
        assert_eq!(
            validate_trusted_workspace_root(Path::new("/")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert_eq!(
            mgr.create_session(synthetic_identity(9401, Some(1), "h"), PathBuf::from("/"))
                .unwrap_err(),
            AgentSessionError::WorkspaceMismatch
        );
    }
    #[cfg(windows)]
    {
        assert_eq!(
            validate_trusted_workspace_root(Path::new(r"C:\")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert_eq!(
            validate_trusted_workspace_root(Path::new(r"\\server\share")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert_eq!(
            mgr.create_session(
                synthetic_identity(9401, Some(1), "h"),
                PathBuf::from(r"C:\")
            )
            .unwrap_err(),
            AgentSessionError::WorkspaceMismatch
        );
    }

    // 2. Synthetic home directory rejected (including case-variant on Windows)
    assert_eq!(
        validate_trusted_workspace_root(&fake_home),
        Err(AgentSessionError::WorkspaceMismatch)
    );
    assert_eq!(
        mgr.create_session(synthetic_identity(9402, Some(1), "h"), fake_home.clone())
            .unwrap_err(),
        AgentSessionError::WorkspaceMismatch
    );
    #[cfg(windows)]
    {
        let lower_home = PathBuf::from(fake_home.to_string_lossy().to_ascii_lowercase());
        assert_eq!(
            validate_trusted_workspace_root(&lower_home),
            Err(AgentSessionError::WorkspaceMismatch)
        );
    }

    // 3. Child project under home IS allowed
    let canon_proj = validate_trusted_workspace_root(&proj_a).expect("child project allowed");
    let sess = mgr
        .create_session(synthetic_identity(9403, Some(1), "h"), proj_a.clone())
        .expect("child project session allowed");
    assert_eq!(sess.workspace_scope, canon_proj);

    // 4. When home env vars are unset, standard home-shape is still rejected fail-closed,
    // while non-home workspaces like /workspace/project-a remain allowed.
    std::env::remove_var("HOME");
    std::env::remove_var("USERPROFILE");
    #[cfg(not(windows))]
    {
        assert_eq!(
            validate_trusted_workspace_root(Path::new("/home/alice")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert!(validate_trusted_workspace_root(Path::new("/workspace/project-a")).is_ok());
    }
    #[cfg(windows)]
    {
        assert_eq!(
            validate_trusted_workspace_root(Path::new(r"C:\Users\alice")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert!(validate_trusted_workspace_root(Path::new(r"C:\work\project-a")).is_ok());
    }

    // 5. Decoy HOME / USERPROFILE pointing to an existing directory must NOT bypass
    // standard home-shape rejection, while legitimate child projects under home remain accepted.
    let decoy_home = base.join("decoy_home");
    std::fs::create_dir_all(&decoy_home).expect("create decoy home");
    #[cfg(not(windows))]
    {
        std::env::set_var("HOME", &decoy_home);
        assert_eq!(
            validate_trusted_workspace_root(Path::new("/home/alice")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert!(validate_trusted_workspace_root(Path::new("/home/alice/project-a")).is_ok());
    }
    #[cfg(windows)]
    {
        std::env::set_var("USERPROFILE", &decoy_home);
        assert_eq!(
            validate_trusted_workspace_root(Path::new(r"C:\Users\alice")),
            Err(AgentSessionError::WorkspaceMismatch)
        );
        assert!(validate_trusted_workspace_root(Path::new(r"C:\Users\alice\project-a")).is_ok());
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_post_auth_ipc_requires_peer_pid_and_rejects_mismatch() {
    use secretguard::ipc::{IpcMessage, IpcServer};
    use secretguard::tool_auth::ToolAction;

    let base = std::env::temp_dir().join(format!("sg_ipc_peer_pid_{}", std::process::id()));
    let ws = base.join("ws");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&ws).expect("create ws");
    std::env::set_var("SECRETGUARD_DIR", &base);

    let server = IpcServer::try_new_with_workspace(SessionLimits::default(), Some(ws.clone()))
        .expect("create server");
    let current_pid = std::process::id();
    let other_pid = current_pid.saturating_add(100_001);

    let auth_res = server.handle_message_with_peer(
        &IpcMessage::Authenticate {
            token: server.expected_token.clone(),
            client_name: "test-agent".to_string(),
            pid: current_pid,
        },
        Some(current_pid),
    );
    let session_id = match auth_res {
        IpcMessage::AuthenticateResponse {
            authenticated: true,
            session_id,
            ..
        } => session_id,
        other => panic!("Expected authenticated session, got {:?}", other),
    };

    let post_auth_msgs = vec![
        IpcMessage::AuthorizeRequest {
            session_id: session_id.clone(),
            credential_name: "GITHUB_TOKEN".to_string(),
            operation: "GET".to_string(),
            target_resource: "https://api.github.com/user".to_string(),
            sequence: None,
        },
        IpcMessage::DelegatedCallRequest {
            session_id: session_id.clone(),
            credential_name: "GITHUB_TOKEN".to_string(),
            operation: "GET".to_string(),
            target_resource: "https://api.github.com/user".to_string(),
            sequence: None,
        },
        IpcMessage::ToolAuthorizeRequest {
            session_id: session_id.clone(),
            sequence: 1,
            action: ToolAction::FileRead {
                path: ws.join("app.rs"),
            },
        },
    ];

    for msg in &post_auth_msgs {
        // Missing peer PID (None) must fail closed
        match server.handle_message_with_peer(msg, None) {
            IpcMessage::Error { code, .. } => assert_eq!(code, -32001),
            other => panic!("Missing peer PID must fail closed, got {:?}", other),
        }

        // Mismatched peer PID must fail closed
        match server.handle_message_with_peer(msg, Some(other_pid)) {
            IpcMessage::Error { code, .. } => {
                assert!(code == -32001 || code == -32002, "unexpected code {}", code);
            }
            other => panic!("Mismatched peer PID must fail closed, got {:?}", other),
        }
    }

    // Valid peer PID succeeds on ToolAuthorizeRequest (denying by default policy, not peer error)
    match server.handle_message_with_peer(&post_auth_msgs[2], Some(current_pid)) {
        IpcMessage::ToolAuthorizeResponse { .. } => {}
        other => panic!(
            "Expected ToolAuthorizeResponse for valid peer PID, got {:?}",
            other
        ),
    }

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn test_windows_case_variant_workspace_containment() {
    let base = std::env::temp_dir().join(format!("sg_win_case_ws_{}", std::process::id()));
    let ws = base.join("MixedCaseProj");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&ws).expect("create ws");

    let mgr = AgentSessionManager::new(SessionLimits::default());
    let current_pid = std::process::id();
    let ident = secretguard::identity::IdentityContext::from_pid(current_pid).expect("ident");
    let agent_ident = AgentIdentity::from_identity_context(&ident);
    let session = mgr
        .create_session(agent_ident, ws.clone())
        .expect("create session");

    let upper_ws = PathBuf::from(ws.to_string_lossy().to_uppercase());
    let lower_ws = PathBuf::from(ws.to_string_lossy().to_lowercase());

    mgr.validate_session(
        session.session_id(),
        &SessionValidationContext {
            observed_peer_pid: Some(current_pid),
            verify_live_process: true,
            sequence: Some(1),
            expected_workspace: Some(upper_ws),
            ..Default::default()
        },
    )
    .expect("uppercase Windows workspace path must match bound workspace");

    mgr.validate_session(
        session.session_id(),
        &SessionValidationContext {
            observed_peer_pid: Some(current_pid),
            verify_live_process: true,
            sequence: Some(2),
            expected_workspace: Some(lower_ws),
            ..Default::default()
        },
    )
    .expect("lowercase Windows workspace path must match bound workspace");

    let _ = std::fs::remove_dir_all(&base);
}
