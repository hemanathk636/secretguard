use secretguard::vault::{
    decrypt_vault_payload_v4, derive_vault_key, encrypt_vault_payload, load_vault, save_vault,
    VaultStore, VaultV4Header, VAULT_V4_ARGON2_M_COST_KIB, VAULT_V4_ARGON2_P_COST,
    VAULT_V4_ARGON2_T_COST, VAULT_V4_FLAG_ARGON2ID, VAULT_V4_FLAG_NO_PASSPHRASE,
    VAULT_V4_HEADER_LEN, VAULT_V4_MAGIC,
};
use std::fs;
use std::sync::Mutex;

static VAULT_V4_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn test_vault_v4_argon2id_roundtrip_wrong_passphrase_and_salt_uniqueness() {
    let _lock = VAULT_V4_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let temp_dir = std::env::temp_dir().join(format!("sg_v4_argon2_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    std::env::set_var("SECRETGUARD_DIR", &temp_dir);

    let mut store = VaultStore::default();
    store
        .secrets
        .insert("API_KEY".to_string(), "sk_test_v4_secret".to_string());

    // 1. Save with passphrase -> writes v4 header with Argon2id flag & explicit profile
    save_vault(&store, Some("correct-horse-battery")).expect("save v4 passphrase vault");
    let raw1 = fs::read(temp_dir.join("vault.enc")).expect("read v4 vault");
    assert!(raw1.starts_with(VAULT_V4_MAGIC));
    let hdr1 = VaultV4Header::parse_and_validate(&raw1).expect("valid v4 header");
    assert_eq!(hdr1.flags, VAULT_V4_FLAG_ARGON2ID);
    assert_eq!(hdr1.m_cost_kib, VAULT_V4_ARGON2_M_COST_KIB);
    assert_eq!(hdr1.t_cost, VAULT_V4_ARGON2_T_COST);
    assert_eq!(hdr1.p_cost, VAULT_V4_ARGON2_P_COST);

    // 2. Load with correct passphrase succeeds; wrong or None passphrase fails closed
    let loaded = load_vault(Some("correct-horse-battery")).expect("load v4 with right pass");
    assert_eq!(
        loaded.secrets.get("API_KEY").map(String::as_str),
        Some("sk_test_v4_secret")
    );
    assert!(load_vault(Some("wrong-passphrase")).is_err());
    assert!(load_vault(None).is_err());

    // 3. Re-saving produces a fresh random 16-byte salt and 12-byte nonce
    save_vault(&store, Some("correct-horse-battery")).expect("resave v4 vault");
    let raw2 = fs::read(temp_dir.join("vault.enc")).expect("read resaved v4 vault");
    let hdr2 = VaultV4Header::parse_and_validate(&raw2).expect("valid v4 header 2");
    assert_ne!(
        hdr1.salt, hdr2.salt,
        "Argon2id salt must be unique per save"
    );
    assert_ne!(
        &raw1[VAULT_V4_HEADER_LEN..VAULT_V4_HEADER_LEN + 12],
        &raw2[VAULT_V4_HEADER_LEN..VAULT_V4_HEADER_LEN + 12],
        "AES-GCM nonce must be unique per save"
    );

    // 4. No-passphrase v4 mode (Flags == 0x00) rejects supplied passphrase
    save_vault(&store, None).expect("save v4 no-passphrase vault");
    let raw_nopass = fs::read(temp_dir.join("vault.enc")).expect("read v4 no-pass vault");
    let hdr_nopass = VaultV4Header::parse_and_validate(&raw_nopass).expect("valid no-pass hdr");
    assert_eq!(hdr_nopass.flags, VAULT_V4_FLAG_NO_PASSPHRASE);
    assert_eq!(hdr_nopass.m_cost_kib, 0);
    assert!(load_vault(None).is_ok());
    assert!(load_vault(Some("unexpected-pass")).is_err());

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_vault_v4_aad_tampering_and_kdf_bounds_rejection() {
    let _lock = VAULT_V4_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let temp_dir = std::env::temp_dir().join(format!("sg_v4_aad_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    std::env::set_var("SECRETGUARD_DIR", &temp_dir);

    let mut store = VaultStore::default();
    store.secrets.insert("K".to_string(), "V".to_string());
    save_vault(&store, Some("pass123")).expect("save v4");
    let valid = fs::read(temp_dir.join("vault.enc")).unwrap();

    // 1. Flipping a salt byte in the header must fail GCM AAD authentication
    let mut tampered_salt = valid.clone();
    tampered_salt[12] ^= 0xFF;
    assert!(decrypt_vault_payload_v4(&tampered_salt, Some("pass123")).is_err());

    // 2. Flipping flags to 0x00 must be rejected (and fail AAD)
    let mut tampered_flags = valid.clone();
    tampered_flags[9] = 0x00;
    assert!(VaultV4Header::parse_and_validate(&tampered_flags).is_err());

    // 3. Excessive/crafted KDF parameters must be rejected BEFORE Argon2 allocation
    let mut crafted_mem = valid.clone();
    crafted_mem[26..30].copy_from_slice(&(1024u32 * 1024 * 2).to_le_bytes()); // 2 GiB
    let err_mem = VaultV4Header::parse_and_validate(&crafted_mem).unwrap_err();
    assert!(err_mem.contains("rejecting before allocation"));

    let mut crafted_t = valid.clone();
    crafted_t[30..34].copy_from_slice(&99u32.to_le_bytes());
    assert!(VaultV4Header::parse_and_validate(&crafted_t).is_err());

    let mut crafted_p = valid.clone();
    crafted_p[34..38].copy_from_slice(&16u32.to_le_bytes());
    assert!(VaultV4Header::parse_and_validate(&crafted_p).is_err());

    // 4. Unsupported version & truncated header must fail closed
    let mut bad_ver = valid.clone();
    bad_ver[8] = 99;
    assert!(VaultV4Header::parse_and_validate(&bad_ver).is_err());

    let mut truncated = VAULT_V4_MAGIC.to_vec();
    truncated.extend_from_slice(&[4, 1, 0, 0]);
    assert!(VaultV4Header::parse_and_validate(&truncated).is_err());

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_vault_v3_compatibility_and_crash_safe_v4_migration() {
    let _lock = VAULT_V4_TEST_MUTEX
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let temp_dir = std::env::temp_dir().join(format!("sg_v3_mig_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();
    std::env::set_var("SECRETGUARD_DIR", &temp_dir);

    // 1. Seed a legacy v3 vault directly using derive_vault_key + encrypt_vault_payload
    let mut legacy_store = VaultStore::default();
    legacy_store
        .secrets
        .insert("LEGACY_KEY".to_string(), "legacy_secret_value".to_string());
    let v3_key = derive_vault_key(Some("legacy-pass")).expect("derive v3 key");
    let v3_bytes = encrypt_vault_payload(&serde_json::to_vec(&legacy_store).unwrap(), &v3_key)
        .expect("encrypt v3 payload");
    assert!(!v3_bytes.starts_with(VAULT_V4_MAGIC));
    let vault_path = temp_dir.join("vault.enc");
    fs::write(&vault_path, &v3_bytes).expect("write legacy v3 vault");

    // 2. load_vault reads v3 cleanly and does NOT mutate vault.enc on read
    let loaded_v3 = load_vault(Some("legacy-pass")).expect("load legacy v3 vault");
    assert_eq!(
        loaded_v3.secrets.get("LEGACY_KEY").map(String::as_str),
        Some("legacy_secret_value")
    );
    let after_read = fs::read(&vault_path).unwrap();
    assert_eq!(
        after_read, v3_bytes,
        "load_vault must NOT rewrite v3 on read"
    );

    // 3. save_vault upgrades v3 -> v4 atomically
    save_vault(&loaded_v3, Some("legacy-pass")).expect("upgrade v3 to v4 on save");
    let upgraded_raw = fs::read(&vault_path).unwrap();
    assert!(upgraded_raw.starts_with(VAULT_V4_MAGIC));
    let loaded_v4 = load_vault(Some("legacy-pass")).expect("load upgraded v4 vault");
    assert_eq!(
        loaded_v4.secrets.get("LEGACY_KEY").map(String::as_str),
        Some("legacy_secret_value")
    );

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = fs::remove_dir_all(&temp_dir);
}
