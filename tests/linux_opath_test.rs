#[cfg(target_os = "linux")]
#[test]
fn test_linux_opath_execute_only_ancestor_traversal_and_symlink_rejection() {
    use secretguard::vault::{create_secure_file_exclusive, open_secure_file_for_read};
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};

    let base = std::env::temp_dir().join(format!("sg_linux_opath_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let exec_only_anc = base.join("exec_only_anc");
    let store = exec_only_anc.join("store");
    fs::create_dir_all(&store).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    // Execute-only ancestor (0o711 / 0o111) denies O_RDONLY listing, exercising O_PATH fallback.
    fs::set_permissions(&exec_only_anc, fs::Permissions::from_mode(0o711)).unwrap();

    let target = store.join("secret.dat");
    let mut created = create_secure_file_exclusive(&target, 0o600)
        .expect("O_PATH ancestor fallback must allow exclusive creation");
    created.write_all(b"opath-verified").unwrap();
    drop(created);

    let mut opened = open_secure_file_for_read(&target)
        .expect("O_PATH ancestor fallback must allow secure read")
        .expect("target file must exist");
    let mut buf = Vec::new();
    opened.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"opath-verified");
    drop(opened);

    // Hostile symlink at intermediate ancestor must be rejected (do not assume ELOOP-only).
    let sym_anc = base.join("sym_anc");
    symlink(&store, &sym_anc).unwrap();
    assert!(
        create_secure_file_exclusive(&sym_anc.join("evil.dat"), 0o600).is_err(),
        "symlink ancestor must fail closed on exclusive create"
    );
    assert!(
        open_secure_file_for_read(&sym_anc.join("secret.dat")).is_err(),
        "symlink ancestor must fail closed on secure read"
    );

    // Hostile symlink at target file must be rejected.
    let sym_target = store.join("sym_target");
    symlink(&target, &sym_target).unwrap();
    assert!(
        open_secure_file_for_read(&sym_target).is_err(),
        "symlink target must fail closed on secure read"
    );

    // Directory substitution with insecure permissions (0o777 without sticky bit) must be rejected.
    fs::set_permissions(&store, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        open_secure_file_for_read(&target).is_err(),
        "insecure 0o777 storage directory must fail fstat validation"
    );

    let _ = fs::set_permissions(&store, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&exec_only_anc, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&base);
}
