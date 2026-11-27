use secretguard::config::SecretGuardConfig;
use secretguard::SecretGuardEngine;

#[test]
fn test_config_template_generation() {
    let temp_dir = std::env::temp_dir().join(format!(
        "sg_cfg_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let cfg_path = temp_dir.join("secretguard.toml");

    assert!(SecretGuardConfig::generate_template(&cfg_path).is_ok());
    let content = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(content.contains("entropy_threshold"));
    assert!(content.contains("whitelist"));
    assert!(content.contains("[[custom_patterns]]"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_whitelist_suppression() {
    let engine = SecretGuardEngine::new();
    // Test that engine honors clean developer commands
    let clean = "git status && npm run build";
    let res = engine.scan_and_sanitize(clean);
    assert!(!res.has_secret);
}

#[test]
fn test_whitelist_p5_01_regression_suite() {
    let whitelisted = ["AKIA", "SAFE_WHITELIST_01"].concat();
    let real_oai = ["sk-proj-", "RealSecretToken", "12345678901234567890"].concat();
    let real_gh = ["ghp_", "1234567890abcdef", "1234567890abcdef1234"].concat();
    let engine =
        SecretGuardEngine::new().with_whitelist(vec![whitelisted.clone(), "SAFE_SUB".to_string()]);

    // TEST A: Whole-buffer bypass — whitelisted string on line 1, synthetic credential on line 2
    let multi_line = format!("SAFE_KEY={}\nOPENAI_API_KEY={}\n", whitelisted, real_oai);
    let res_a = engine.scan_and_sanitize(&multi_line);
    assert!(
        res_a.has_secret,
        "whitelisted token on line 1 must not suppress secret on line 2"
    );
    assert!(res_a.matched_rules.iter().any(|r| r.contains("OpenAI")));

    // TEST B: Whitelisted content alone is exempted
    let only_whitelisted = format!("SAFE_KEY={}\n", whitelisted);
    let res_b = engine.scan_and_sanitize(&only_whitelisted);
    assert!(
        !res_b.has_secret,
        "whitelisted token alone should remain exempted: {:?}",
        res_b.matched_rules
    );
    assert_eq!(res_b.sanitized_text, only_whitelisted);

    // TEST C: Whitelisted substring inside another token must NOT exempt the larger credential
    let larger_token = ["sk-proj-", "SAFE_SUB", "RealSecret12345678901234"].concat();
    let res_c = engine.scan_and_sanitize(&format!("OPENAI_API_KEY={}\n", larger_token));
    assert!(
        res_c.has_secret,
        "whitelist substring must not exempt larger credential"
    );
    assert!(!res_c.sanitized_text.contains(&larger_token));

    // TEST D & E: Multiple findings + redaction (non-whitelisted secrets redacted, whitelisted preserved)
    let multi_secret = format!(
        "SAFE_KEY={}\nOPENAI_API_KEY={}\nGH_TOKEN={}\n",
        whitelisted, real_oai, real_gh
    );
    let res_d = engine.scan_and_sanitize(&multi_secret);
    assert!(res_d.has_secret);
    assert!(res_d.matched_rules.len() >= 2);
    assert!(res_d.sanitized_text.contains(&whitelisted));
    assert!(!res_d.sanitized_text.contains(&real_oai));
    assert!(!res_d.sanitized_text.contains(&real_gh));
    assert!(res_d.sanitized_text.contains("[REDACTED]"));
}
