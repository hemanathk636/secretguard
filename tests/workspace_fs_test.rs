use secretguard::workspace_fs::{WorkspaceObject, WorkspaceOpenError, WorkspaceRoot};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{}_{}", prefix, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp root");
    dir
}

#[test]
fn test_workspace_fs_rejects_escape_and_parent_traversal() {
    let root_base = make_temp_dir("sg_wsfs_escape");
    let ws = root_base.join("proj");
    let outside = root_base.join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "OUTSIDE_SECRET").unwrap();

    let pinned = WorkspaceRoot::pin(&ws).expect("pin workspace");

    let err_parent = pinned
        .open_target(std::path::Path::new("../outside/secret.txt"))
        .err()
        .expect(".. traversal must be rejected");
    assert!(matches!(err_parent, WorkspaceOpenError::WorkspaceEscape(_)));

    let err_outside = pinned
        .open_target(&outside.join("secret.txt"))
        .err()
        .expect("outside path must be rejected");
    assert!(matches!(
        err_outside,
        WorkspaceOpenError::WorkspaceEscape(_)
    ));

    let err_child_dotdot = pinned
        .root_dir()
        .open_child(std::ffi::OsStr::new(".."))
        .err()
        .expect("open_child('..') must be rejected");
    assert!(matches!(
        err_child_dotdot,
        WorkspaceOpenError::WorkspaceEscape(_)
    ));

    let _ = fs::remove_dir_all(&root_base);
}

#[cfg(unix)]
#[test]
fn test_unix_workspace_fs_preserves_0644_and_rejects_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let root_base = make_temp_dir("sg_wsfs_unix");
    let ws = root_base.join("proj");
    let sub = ws.join("sub");
    let outside = root_base.join("outside");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let normal_file = sub.join("app.rs");
    fs::write(&normal_file, "let ok = 1;\n").unwrap();
    fs::set_permissions(&normal_file, fs::Permissions::from_mode(0o644)).unwrap();

    let outside_secret = outside.join("secret.txt");
    fs::write(&outside_secret, "TOP_SECRET_OUTSIDE\n").unwrap();

    let leaf_link = ws.join("leaf_link.txt");
    symlink(&outside_secret, &leaf_link).unwrap();

    let parent_link = ws.join("dir_link");
    symlink(&outside, &parent_link).unwrap();

    let pinned = WorkspaceRoot::pin(&ws).expect("pin workspace");

    // 1. Ordinary 0644 file remains readable and permissions remain 0644 (never chmod 0600)
    match pinned.open_target(&normal_file).expect("open 0644 file") {
        WorkspaceObject::File(mut wf) => {
            let bytes = wf
                .read_to_bytes_bounded(1024)
                .expect("read")
                .expect("within limit");
            assert_eq!(bytes, b"let ok = 1;\n");
        }
        WorkspaceObject::Dir(_) => panic!("expected file"),
    }
    let mode_after = fs::metadata(&normal_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode_after, 0o644,
        "workspace_fs must not mutate permissions"
    );

    // 2. Symlink leaf rejection
    let err_leaf = pinned
        .open_target(&leaf_link)
        .err()
        .expect("symlink leaf must be rejected");
    assert!(matches!(err_leaf, WorkspaceOpenError::SymlinkOrReparse(_)));

    // 3. Symlinked parent rejection
    let err_parent = pinned
        .open_target(&parent_link.join("secret.txt"))
        .err()
        .expect("symlinked parent must be rejected");
    assert!(matches!(
        err_parent,
        WorkspaceOpenError::SymlinkOrReparse(_)
    ));

    // 4. Directory listing + open_child containment
    let names = pinned.root_dir().list_child_names().expect("list root");
    assert!(names.iter().any(|n| n == "sub"));
    assert!(matches!(
        pinned
            .root_dir()
            .open_child(std::ffi::OsStr::new("leaf_link.txt")),
        Err(WorkspaceOpenError::SymlinkOrReparse(_))
    ));
    assert!(matches!(
        pinned
            .root_dir()
            .open_child(std::ffi::OsStr::new("dir_link")),
        Err(WorkspaceOpenError::SymlinkOrReparse(_))
    ));

    let _ = fs::remove_dir_all(&root_base);
}

#[cfg(unix)]
#[test]
fn test_unix_concurrent_symlink_swap_race_never_reads_outside_secret() {
    use std::os::unix::fs::symlink;

    let root_base = make_temp_dir("sg_wsfs_unix_race");
    let ws = root_base.join("proj");
    let outside = root_base.join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_secret = outside.join("secret.txt");
    fs::write(&outside_secret, "OUTSIDE_CANARY_NEVER_READ").unwrap();

    let race_file = ws.join("race.txt");
    fs::write(&race_file, "SAFE_LOCAL_CONTENT").unwrap();

    let race_dir = ws.join("racedir");
    fs::create_dir_all(&race_dir).unwrap();
    fs::write(race_dir.join("inner.txt"), "SAFE_INNER").unwrap();

    let pinned = Arc::new(WorkspaceRoot::pin(&ws).expect("pin"));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(3));

    // Mutator 1: repeatedly swap race.txt between regular file and symlink -> outside_secret
    let stop1 = Arc::clone(&stop);
    let b1 = Arc::clone(&barrier);
    let rf1 = race_file.clone();
    let os1 = outside_secret.clone();
    let t1 = thread::spawn(move || {
        b1.wait();
        while !stop1.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::remove_file(&rf1);
            let _ = symlink(&os1, &rf1);
            let _ = fs::remove_file(&rf1);
            let _ = fs::write(&rf1, "SAFE_LOCAL_CONTENT");
        }
    });

    // Mutator 2: repeatedly swap racedir between real dir and symlink -> outside
    let stop2 = Arc::clone(&stop);
    let b2 = Arc::clone(&barrier);
    let rd2 = race_dir.clone();
    let out2 = outside.clone();
    let t2 = thread::spawn(move || {
        b2.wait();
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::remove_dir_all(&rd2);
            let _ = symlink(&out2, &rd2);
            let _ = fs::remove_file(&rd2);
            let _ = fs::create_dir_all(&rd2);
            let _ = fs::write(rd2.join("inner.txt"), "SAFE_INNER");
        }
    });

    barrier.wait();
    for _ in 0..300 {
        if let Ok(WorkspaceObject::File(mut wf)) = pinned.open_target(&race_file) {
            if let Ok(Some(bytes)) = wf.read_to_bytes_bounded(4096) {
                let s = String::from_utf8_lossy(&bytes);
                assert!(
                    !s.contains("OUTSIDE_CANARY_NEVER_READ"),
                    "TOCTOU symlink swap leaked outside secret!"
                );
            }
        }
        if let Ok(WorkspaceObject::Dir(d)) = pinned.open_target(&race_dir) {
            if let Ok(WorkspaceObject::File(mut wf)) =
                d.open_child(std::ffi::OsStr::new("secret.txt"))
            {
                if let Ok(Some(bytes)) = wf.read_to_bytes_bounded(4096) {
                    let s = String::from_utf8_lossy(&bytes);
                    assert!(
                        !s.contains("OUTSIDE_CANARY_NEVER_READ"),
                        "Directory symlink swap leaked outside secret!"
                    );
                }
            }
        }
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = t1.join();
    let _ = t2.join();
    let _ = fs::remove_dir_all(&root_base);
}

#[cfg(windows)]
#[test]
fn test_windows_workspace_fs_rejects_junctions_locks_parents_and_reads_ordinary_files() {
    let root_base = make_temp_dir("sg_wsfs_win");
    let ws = root_base.join("proj");
    let sub = ws.join("sub");
    let outside = root_base.join("outside");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let normal_file = sub.join("app.rs");
    fs::write(&normal_file, "let win_ok = 1;\n").unwrap();
    fs::write(outside.join("secret.txt"), "OUTSIDE_WIN_SECRET").unwrap();

    let junction_dir = ws.join("escape_junction");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_dir.to_string_lossy(),
            &outside.to_string_lossy(),
        ])
        .status()
        .expect("run mklink");
    assert!(status.success(), "mklink /J must succeed");

    let pinned = WorkspaceRoot::pin(&ws).expect("pin workspace");

    // 1. Ordinary developer ACL file is readable via verified handle
    match pinned.open_target(&normal_file).expect("open normal file") {
        WorkspaceObject::File(mut wf) => {
            let bytes = wf
                .read_to_bytes_bounded(1024)
                .expect("read")
                .expect("within limit");
            assert_eq!(bytes, b"let win_ok = 1;\n");
        }
        WorkspaceObject::Dir(_) => panic!("expected file"),
    }

    // 2. Junction leaf and junction parent are rejected as reparse points
    let err_j = pinned
        .open_target(&junction_dir)
        .err()
        .expect("junction dir must be rejected");
    assert!(matches!(err_j, WorkspaceOpenError::SymlinkOrReparse(_)));

    let err_j_child = pinned
        .open_target(&junction_dir.join("secret.txt"))
        .err()
        .expect("junction parent must be rejected");
    assert!(matches!(
        err_j_child,
        WorkspaceOpenError::SymlinkOrReparse(_)
    ));

    // 3. Anchored parent directory cannot be renamed/replaced while WorkspaceDir handle is held
    let sub_dir = match pinned.open_target(&sub).expect("open sub dir") {
        WorkspaceObject::Dir(d) => d,
        WorkspaceObject::File(_) => panic!("expected dir"),
    };
    let rename_attempt = fs::rename(&sub, ws.join("sub_renamed"));
    assert!(
        rename_attempt.is_err(),
        "Anchored WorkspaceDir must block concurrent parent rename/replacement on Windows"
    );
    drop(sub_dir);

    // 4. Concurrent mutation race stress test on Windows: swapping a file with a junction
    // to an outside directory must never leak outside contents.
    let race_target = ws.join("race_win_target");
    fs::write(&race_target, "SAFE_WIN_LOCAL").unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(2));
    let stop_m = Arc::clone(&stop);
    let b_m = Arc::clone(&barrier);
    let rt_m = race_target.clone();
    let out_m = outside.clone();
    let mutator = thread::spawn(move || {
        b_m.wait();
        while !stop_m.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = fs::remove_file(&rt_m);
            let _ = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &rt_m.to_string_lossy(),
                    &out_m.to_string_lossy(),
                ])
                .output();
            let _ = fs::remove_dir(&rt_m);
            let _ = fs::write(&rt_m, "SAFE_WIN_LOCAL");
        }
    });

    barrier.wait();
    for _ in 0..80 {
        if let Ok(WorkspaceObject::File(mut wf)) = pinned.open_target(&race_target) {
            if let Ok(Some(bytes)) = wf.read_to_bytes_bounded(4096) {
                let s = String::from_utf8_lossy(&bytes);
                assert!(
                    !s.contains("OUTSIDE_WIN_SECRET"),
                    "Windows reparse swap leaked outside secret!"
                );
            }
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = mutator.join();

    let _ = fs::remove_dir_all(&root_base);
}

#[test]
fn test_workspace_fs_list_child_names_bounded() {
    let base = std::env::temp_dir().join(format!("sg_wsfs_bounded_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    for i in 0..5 {
        fs::write(base.join(format!("f{}.txt", i)), "ok").unwrap();
    }

    let pinned = WorkspaceRoot::pin(&base).unwrap();
    let (capped, trunc) = pinned.root_dir().list_child_names_bounded(3).unwrap();
    assert_eq!(capped.len(), 3);
    assert!(trunc, "Expected truncation when entries exceed bound");

    let (exact, not_trunc) = pinned.root_dir().list_child_names_bounded(5).unwrap();
    assert_eq!(exact.len(), 5);
    assert!(!not_trunc, "Did not expect truncation at exact entry count");

    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn test_windows_workspace_fs_rejects_device_names_trailing_chars_and_nul() {
    let base = std::env::temp_dir().join(format!("sg_wsfs_win_names_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let pinned = WorkspaceRoot::pin(&base).unwrap();
    let root = pinned.root_dir();

    for bad in [
        "NUL",
        "NUL   .txt",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "COM0",
        "LPT0",
        "COM¹",
        "con.txt",
        "COM1",
        "LPT9.log",
        "file.",
        "file ",
        "foo:bar",
        "bad\0name",
    ] {
        let err = match root.open_child(std::ffi::OsStr::new(bad)) {
            Ok(_) => panic!("Expected '{}' to be rejected", bad),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                WorkspaceOpenError::WorkspaceEscape(_) | WorkspaceOpenError::UnsupportedType(_)
            ),
            "Unexpected error variant for '{}': {:?}",
            bad,
            err
        );
    }

    let _ = fs::remove_dir_all(&base);
}
