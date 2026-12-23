mod common;

use secretguard::scanner::{execute_scan, parse_size_arg, ScanOptions};
use secretguard::verifier::KeyVerifier;
use secretguard::{Confidence, SecretGuardEngine};
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sg_scanner_remediation_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_full_value_redaction_zero_partial_leakage() {
    let engine = SecretGuardEngine::new();

    let openai = common::synth_openai_key();
    let aws = format!("AKIA{}", "9X8Y7Z6W5V4U3T2S");
    let gh = common::synth_github_token();
    let pass = common::synth_entropy_pass();

    let cases = [
        (format!("OPENAI_API_KEY={}", openai), &openai[..4]),
        (format!(r#"{{"aws_key": "{}"}}"#, aws), &aws[..4]),
        (format!("token: '{}'", gh), &gh[..4]),
        (format!(r#"password = "{}""#, pass), &pass[..3]),
        (
            format!("password: \"{}\"", ["A9#kL", "\\\"m2$", "pQ8wZ10"].concat()),
            "A9#",
        ),
        (format!("ключ_password=\"{}\"", pass), &pass[..3]),
    ];

    for (line, leaked_prefix) in cases {
        let res = engine.scan_and_sanitize(&line);
        assert!(res.has_secret, "Expected detection for: {}", line);
        assert!(
            res.sanitized_text.contains("[REDACTED]"),
            "Expected [REDACTED] in: {}",
            res.sanitized_text
        );
        assert!(
            !res.sanitized_text.contains(leaked_prefix),
            "Partial secret prefix '{}' leaked in '{}'",
            leaked_prefix,
            res.sanitized_text
        );
    }

    // Verifier must also not leak prefix/suffix characters
    let v = KeyVerifier::verify_key(&openai);
    assert_eq!(v.masked_key, "[REDACTED]");
}

#[test]
fn test_contextual_false_positives_suppressed_and_true_positives_caught() {
    let engine = SecretGuardEngine::new();

    let false_positives = [
        ["password: ", "meeting.password,"].concat(),
        ["plainToken: ", "req.body.plainToken,"].concat(),
        "progressToken: ProgressNotification,".to_string(),
        "nextPageToken = res.nextPageToken;".to_string(),
        ["const WEBHOOK_SECRET = ", "process.env.WEBHOOK_SECRET;"].concat(),
        ["auth_ctx.jwt_token = ", "jwtService.sign(payload);"].concat(),
        r#"apiKey: "YOUR_API_KEY_HERE""#.to_string(),
        "secret: ${APP_CLIENT_SECRET}".to_string(),
        "token: <insert-token-here>".to_string(),
        "password: xxxxxxxxxxxxxxxx".to_string(),
    ];

    for fp in &false_positives {
        let res = engine.scan_and_sanitize(fp);
        assert!(
            !res.has_secret,
            "False positive on '{}': rules={:?}, sanitized='{}'",
            fp, res.matched_rules, res.sanitized_text
        );
    }

    // Genuine credentials in Markdown and minified JS must still be detected
    let md_line = format!("Example leak in docs: `AKIA{}`", "1234567890ABCDEF");
    let md_res = engine.scan_and_sanitize(&md_line);
    assert!(md_res.has_secret);
    assert_eq!(md_res.findings[0].confidence, Confidence::High);
    assert_eq!(md_res.findings[0].rule_id, "SG001");

    // PKCS#8 header (no RSA/EC prefix)
    let pkcs8 = common::synth_pkcs8_header();
    assert!(engine.scan_and_sanitize(&pkcs8).has_secret);
}

#[test]
fn test_scanner_grouping_minified_large_binary_and_utf16() {
    let dir = temp_dir("suite");

    // 1. Multiple occurrences in same file grouped, distinct secrets on same line preserved
    let k1 = format!("AKIA{}", "1111222233334444");
    let k2 = format!("AKIA{}", "5555666677778888");
    fs::write(
        dir.join("keys.env"),
        format!("K1={} K2={}\nK3={}\n", k1, k2, k1),
    )
    .unwrap();

    // 2. Minified JS file with huge line + genuine secret
    let filler = "var a=1;".repeat(600);
    let min_secret = format!("sk-proj-{}", "ZyXwVuTsRqPoNmLkJiHgFeDcBa98765432");
    fs::write(
        dir.join("app.min.js"),
        format!("{};const k='{}';{}\n", filler, min_secret, filler),
    )
    .unwrap();

    // 3. Binary file with NUL bytes
    fs::write(
        dir.join("blob.dat"),
        b"\x00\x01\x02AKIA1111222233334444\x00",
    )
    .unwrap();

    // 4. Large file above custom threshold
    fs::write(dir.join("huge.txt"), "a".repeat(12 * 1024)).unwrap();

    // 5. UTF-16 LE BOM file with secret
    let utf16_str = format!(
        "SECRET_KEY=ghp_{}\n",
        "abcdef1234567890abcdef1234567890abcd"
    );
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for u in utf16_str.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(dir.join("win.env"), utf16_bytes).unwrap();

    let engine = SecretGuardEngine::new();
    let opts = ScanOptions {
        target: dir.clone(),
        max_file_size: parse_size_arg("10KB").unwrap(),
        verbose: true,
        ..Default::default()
    };

    let report = execute_scan(&engine, &opts).unwrap();
    assert!(!report.clean);
    assert_eq!(report.stats.binary_files_skipped, 1);
    assert_eq!(report.stats.large_files_skipped, 1);
    // keys.env has 3 unique AWS key occurrences across 2 lines -> 1 group with occurrences == 3
    let keys_group = report
        .groups
        .iter()
        .find(|g| g.file.ends_with("keys.env") && g.rule_id == "SG001")
        .expect("keys.env SG001 group");
    assert_eq!(keys_group.occurrences, 3);
    assert_eq!(keys_group.lines, vec![1, 2]);
    // Minified snippet is bounded and does not leak secret
    let min_group = report
        .groups
        .iter()
        .find(|g| g.file.ends_with("app.min.js"))
        .expect("app.min.js group");
    assert!(min_group.sample_redacted.len() <= 160);
    assert!(!min_group.sample_redacted.contains("ZyXw"));
    // UTF-16 file detected
    assert!(report.groups.iter().any(|g| g.file.ends_with("win.env")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_scanner_exclude_and_include_controls() {
    let dir = temp_dir("controls");
    fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
    fs::write(
        dir.join("node_modules/pkg/leak.js"),
        format!("const a = 'AKIA{}';\n", "AAAABBBBCCCCDDDD"),
    )
    .unwrap();
    fs::write(
        dir.join("ignored.log"),
        format!("AKIA{}\n", "EEEEFFFF11112222"),
    )
    .unwrap();

    let engine = SecretGuardEngine::new();
    let opts = ScanOptions {
        target: dir.clone(),
        excludes: vec!["*.log".to_string()],
        includes: vec!["node_modules".to_string()],
        ..Default::default()
    };
    let report = execute_scan(&engine, &opts).unwrap();
    assert!(report
        .groups
        .iter()
        .any(|g| g.file.contains("node_modules")));
    assert!(!report
        .groups
        .iter()
        .any(|g| g.file.ends_with("ignored.log")));
    assert_eq!(report.stats.files_ignored, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_adversarial_edge_cases_and_encodings() {
    let engine = SecretGuardEngine::new();

    // 1. Bracket property access must not false-positive
    for fp in [
        "const t = window.localStorage['AUTH_TOKEN'];",
        "const w = process.env['WEBHOOK_SECRET'];",
    ] {
        let res = engine.scan_and_sanitize(fp);
        assert!(!res.has_secret, "False positive on '{}'", fp);
    }

    // 2. secret_key / private_key assignment must be detected and fully redacted
    let sk = format!(r#"secret_key = "{}""#, "X9#kLm!2$pQ8wZ10_live");
    let sk_res = engine.scan_and_sanitize(&sk);
    assert!(sk_res.has_secret);
    assert!(!sk_res.sanitized_text.contains("X9#"));
    assert!(sk_res.sanitized_text.contains("[REDACTED]"));

    // 3. DB URI containing '@' inside password must not leak suffix after first '@'
    let db_pass_at = common::synth_db_pass_with_at();
    let db_uri = format!("DATABASE_URL={}", common::synth_db_uri(&db_pass_at));
    let db_res = engine.scan_and_sanitize(&db_uri);
    assert!(db_res.has_secret);
    assert!(!db_res.sanitized_text.contains("ssword123!"));
    assert!(!db_res.sanitized_text.contains("admin"));

    // 4. Multiple distinct secrets on a single line must all be redacted
    let multi = format!(
        "AWS=AKIA{} OPENAI={} PASS={}",
        "1234567890ABCDEF",
        common::synth_openai_key(),
        common::synth_entropy_pass()
    );
    let multi_res = engine.scan_and_sanitize(&multi);
    assert!(multi_res.has_secret);
    assert!(!multi_res.sanitized_text.contains("AKIA"));
    assert!(!multi_res.sanitized_text.contains("sk-proj"));
    assert!(!multi_res.sanitized_text.contains("X9#"));

    // 5. Single-file large-file cap + UTF-16 BE + UTF-8 BOM + hidden file
    let dir = temp_dir("adversarial");
    let big_file = dir.join("single_big.txt");
    fs::write(&big_file, "x".repeat(4096)).unwrap();
    let single_report = execute_scan(
        &engine,
        &ScanOptions {
            target: big_file,
            max_file_size: 1024,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(single_report.stats.large_files_skipped, 1);
    assert_eq!(single_report.stats.files_scanned, 0);

    // UTF-16 BE BOM + hidden file
    let be_str = format!("TOKEN=ghp_{}\n", "1234567890abcdef1234567890abcdef1234");
    let mut be_bytes = vec![0xFEu8, 0xFFu8];
    for u in be_str.encode_utf16() {
        be_bytes.extend_from_slice(&u.to_be_bytes());
    }
    fs::write(dir.join(".hidden_be.env"), be_bytes).unwrap();

    // UTF-8 BOM
    let mut u8_bom = vec![0xEFu8, 0xBBu8, 0xBFu8];
    u8_bom.extend_from_slice(format!("AWS=AKIA{}\n", "9999888877776666").as_bytes());
    fs::write(dir.join(".utf8_bom.env"), u8_bom).unwrap();

    let dir_report = execute_scan(
        &engine,
        &ScanOptions {
            target: dir.clone(),
            max_file_size: 1024,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(dir_report.stats.large_files_skipped, 1);
    assert!(dir_report
        .groups
        .iter()
        .any(|g| g.file.ends_with(".hidden_be.env")));
    assert!(dir_report
        .groups
        .iter()
        .any(|g| g.file.ends_with(".utf8_bom.env")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_nul_byte_and_bomless_utf16_adversarial_bypass_remediation() {
    let engine = SecretGuardEngine::new();
    let dir = temp_dir("nul_bypass_remediation");
    let openai = common::synth_openai_key();

    // 1 & 2. NUL byte before synthetic secret within first 4096 bytes
    let mut nul_prefix = vec![0x00u8];
    nul_prefix.extend_from_slice(format!("OPENAI_API_KEY={}\n", openai).as_bytes());
    fs::write(dir.join("nul_prefix.env"), &nul_prefix).unwrap();

    // 3. Secret placed after >4096 NUL bytes (NUL-padding bypass attempt)
    let mut nul_padded = vec![0x00u8; 5000];
    nul_padded.extend_from_slice(format!("\nOPENAI_API_KEY={}\n", openai).as_bytes());
    fs::write(dir.join("nul_padded.env"), &nul_padded).unwrap();

    // 3b. NUL bytes embedded inside/between characters of the secret value
    let split_mid = openai.len() / 2;
    let mut nul_inside = Vec::new();
    nul_inside.extend_from_slice(b"OPENAI_API_KEY=");
    nul_inside.extend_from_slice(&openai.as_bytes()[..4]);
    nul_inside.push(0x00);
    nul_inside.extend_from_slice(&openai.as_bytes()[4..split_mid]);
    nul_inside.push(0x00);
    nul_inside.extend_from_slice(&openai.as_bytes()[split_mid..]);
    nul_inside.push(b'\n');
    fs::write(dir.join("nul_inside.env"), &nul_inside).unwrap();

    // 4. BOM-less UTF-16LE containing synthetic secret
    let le_str = format!("OPENAI_API_KEY={}\n", openai);
    let mut bomless_le = Vec::new();
    for u in le_str.encode_utf16() {
        bomless_le.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(dir.join("bomless_le.env"), &bomless_le).unwrap();

    // 5. BOM-less UTF-16BE containing synthetic secret
    let mut bomless_be = Vec::new();
    for u in le_str.encode_utf16() {
        bomless_be.extend_from_slice(&u.to_be_bytes());
    }
    fs::write(dir.join("bomless_be.env"), &bomless_be).unwrap();

    // 6. UTF-16LE BOM
    let mut bom_le = vec![0xFFu8, 0xFEu8];
    bom_le.extend_from_slice(&bomless_le);
    fs::write(dir.join("bom_le.env"), &bom_le).unwrap();

    // 7. Genuine binary blob (random-like control bytes + invalid UTF-8) must remain skipped
    let mut genuine_bin = Vec::with_capacity(8192);
    for i in 0..8192usize {
        genuine_bin.push(((i * 37 + 13) % 256) as u8);
    }
    fs::write(dir.join("blob.dat"), &genuine_bin).unwrap();

    // Verify decode_buffer_text does not allocate a String for genuine binary data
    let (is_bin, bin_text) = secretguard::scanner::decode_buffer_text(&genuine_bin);
    assert!(is_bin);
    assert!(bin_text.is_empty());

    let report = execute_scan(
        &engine,
        &ScanOptions {
            target: dir.clone(),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.stats.binary_files_skipped, 1);
    for expected in [
        "nul_prefix.env",
        "nul_padded.env",
        "nul_inside.env",
        "bomless_le.env",
        "bomless_be.env",
        "bom_le.env",
    ] {
        assert!(
            report.groups.iter().any(|g| g.file.ends_with(expected)),
            "Expected secret finding in '{}' after NUL/UTF-16 remediation",
            expected
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_invisible_unicode_p5_02_evasion_and_mapped_redaction() {
    let openai = common::synth_openai_key();
    let aws = format!("AKIA{}", "9X8Y7Z6W5V4U3T2S");
    let gh = common::synth_github_token();
    let whitelisted = ["AKIA", "SAFE_WHITELIST_02"].concat();

    let engine = SecretGuardEngine::new().with_whitelist(vec![whitelisted.clone()]);

    // A: OpenAI with U+200B ZERO WIDTH SPACE
    let oai_zwsp = format!(
        "OPENAI_API_KEY={}\u{200B}{}!\n",
        &openai[..10],
        &openai[10..]
    );
    let res_a = engine.scan_and_sanitize(&oai_zwsp);
    assert!(res_a.has_secret);
    assert_eq!(res_a.sanitized_text, "OPENAI_API_KEY=[REDACTED]!\n");

    // B: AWS with U+200C ZERO WIDTH NON-JOINER
    let aws_zwnj = format!("AWS={}\u{200C}{} # keep\n", &aws[..6], &aws[6..]);
    let res_b = engine.scan_and_sanitize(&aws_zwnj);
    assert!(res_b.has_secret);
    assert_eq!(res_b.sanitized_text, "AWS=[REDACTED] # keep\n");

    // C: GitHub token with U+200D ZERO WIDTH JOINER
    let gh_zwj = format!("GH={}\u{200D}{}\n", &gh[..8], &gh[8..]);
    let res_c = engine.scan_and_sanitize(&gh_zwj);
    assert!(res_c.has_secret);
    assert_eq!(res_c.sanitized_text, "GH=[REDACTED]\n");

    // D: U+FEFF inside token
    let feff = format!("K={}\u{FEFF}{}\n", &openai[..8], &openai[8..]);
    let res_d = engine.scan_and_sanitize(&feff);
    assert!(res_d.has_secret);
    assert_eq!(res_d.sanitized_text, "K=[REDACTED]\n");

    // E: U+00AD SOFT HYPHEN inside token
    let shy = format!("K={}\u{00AD}{}\n", &aws[..5], &aws[5..]);
    let res_e = engine.scan_and_sanitize(&shy);
    assert!(res_e.has_secret);
    assert_eq!(res_e.sanitized_text, "K=[REDACTED]\n");

    // F & G & H & I & J: Multiple invisible chars in one token, multiple credentials,
    // legitimate Unicode preserved, exact redaction, and whitelist preserved without bypassing others
    let obf_oai = format!(
        "{}\u{200B}{}\u{200C}{}\u{00AD}{}",
        &openai[..4],
        &openai[4..12],
        &openai[12..20],
        &openai[20..],
    );
    let obf_aws = format!("{}\u{200D}{}", &aws[..6], &aws[6..]);
    let complex = format!(
        "label=\"café 日本語 🚀 ключ\"\nSAFE={}\nA={}\nB={}\n",
        whitelisted, obf_oai, obf_aws,
    );
    let res_complex = engine.scan_and_sanitize(&complex);
    assert!(res_complex.has_secret);
    assert!(res_complex.sanitized_text.contains("café 日本語 🚀 ключ"));
    assert!(res_complex.sanitized_text.contains(&whitelisted));
    assert!(!res_complex.sanitized_text.contains(&openai[12..20]));
    assert!(!res_complex.sanitized_text.contains(&aws[6..]));
    assert!(!res_complex.synthetic_text.contains(&obf_oai));
    assert!(!res_complex.synthetic_text.contains(&obf_aws));
    assert_eq!(
        res_complex.sanitized_text,
        format!(
            "label=\"café 日本語 🚀 ключ\"\nSAFE={}\nA=[REDACTED]\nB=[REDACTED]\n",
            whitelisted
        )
    );

    // K: Clean legitimate Unicode containing ZWJ family emoji and ZWNJ Persian script
    let clean_zwj = "team=\"👨\u{200D}👩\u{200D}👧\u{200D}👦\" note=\"می\u{200C}خواهم\"\n";
    let res_clean_zwj = engine.scan_and_sanitize(clean_zwj);
    assert!(!res_clean_zwj.has_secret);
    assert_eq!(res_clean_zwj.sanitized_text, clean_zwj);

    // L: Invisible characters immediately before and after a synthetic credential
    let boundary_obf = format!("\u{200B}{}\u{200B}{}\u{200C}", &openai[..8], &openai[8..]);
    let res_boundary = engine.scan_and_sanitize(&boundary_obf);
    assert!(res_boundary.has_secret);
    assert_eq!(res_boundary.sanitized_text, "\u{200B}[REDACTED]\u{200C}");
    assert!(!res_boundary.synthetic_text.contains(&openai[8..]));
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn test_combined_tier1_tier2_tier3_invisible_unicode_and_whitelist_redaction() {
    let whitelisted = ["wl_", "exact_", "safe_", "token_", "998877"].concat();
    let engine = SecretGuardEngine::new().with_whitelist(vec![whitelisted.clone()]);

    let tier1_raw = common::synth_openai_key();
    let tier1_obf = format!(
        "{}\u{200B}{}\u{00AD}{}",
        &tier1_raw[..6],
        &tier1_raw[6..16],
        &tier1_raw[16..]
    );

    let tier2_raw = common::synth_entropy_pass();
    let tier2_obf = format!("{}\u{200C}{}", &tier2_raw[..5], &tier2_raw[5..]);

    let tier3_raw = common::synth_github_token();
    let tier3_inner_obf = format!("{}\u{200D}{}", &tier3_raw[..8], &tier3_raw[8..]);
    let tier3_b64 = encode_b64(tier3_inner_obf.as_bytes());

    let multiline = format!(
        "SAFE={}\nT1={}\npassword = \"{}\"\necho {} | base64 -d\n",
        whitelisted, tier1_obf, tier2_obf, tier3_b64
    );

    let res = engine.scan_and_sanitize(&multiline);
    assert!(res.has_secret);
    assert!(
        res.matched_rules.iter().any(|r| r.contains("OpenAI")),
        "expected Tier 1 match in {:?}",
        res.matched_rules
    );
    assert!(
        res.matched_rules
            .iter()
            .any(|r| r.contains("Contextual Entropy")),
        "expected Tier 2 match in {:?}",
        res.matched_rules
    );
    assert!(
        res.matched_rules.iter().any(|r| r.contains("Encoded")),
        "expected Tier 3 match in {:?}",
        res.matched_rules
    );

    let expected_prefix = format!(
        "SAFE={}\nT1=[REDACTED]\npassword = \"[REDACTED]\"\necho [REDACTED_ENCODED_SECRET]",
        whitelisted
    );
    assert!(
        res.sanitized_text.starts_with(&expected_prefix),
        "unexpected sanitized_text: {}",
        res.sanitized_text
    );
    assert!(!res.sanitized_text.contains(&tier3_b64[..16]));
    assert!(!res.sanitized_text.contains(&tier1_raw[6..16]));
    assert!(!res.sanitized_text.contains(&tier2_raw[5..]));
    assert!(!res.sanitized_text.contains(&tier3_b64));
    assert!(!res.synthetic_text.contains(&tier1_obf));
    assert!(!res.synthetic_text.contains(&tier2_obf));
    assert!(!res.synthetic_text.contains(&tier3_b64));
}

#[test]
fn test_sg_p5_06_ansi_osc_c1_dcs_malformed_tiers_and_exact_redaction() {
    let whitelisted = ["wl_", "ansi_", "safe_", "778899"].concat();
    let engine = SecretGuardEngine::new().with_whitelist(vec![whitelisted.clone()]);

    let openai = common::synth_openai_key();
    let aws = format!("AKIA{}", "9X8Y7Z6W5V4U3T2S");
    let pass = common::synth_entropy_pass();

    // 1. OSC 8 (BEL and ST) + OSC 52
    let osc8_bel = format!(
        "K=\x1b]8;;https://example.com\x07{}{}\x1b]8;;\x07",
        &openai[..8],
        &openai[8..]
    );
    let res_osc8_bel = engine.scan_and_sanitize(&osc8_bel);
    assert!(res_osc8_bel.has_secret);
    assert!(!res_osc8_bel.sanitized_text.contains(&openai[8..]));

    let osc8_st = format!(
        "K={}\x1b]8;;https://example.com\x1b\\{}\x1b]8;;\x1b\\",
        &openai[..8],
        &openai[8..]
    );
    let res_osc8_st = engine.scan_and_sanitize(&osc8_st);
    assert!(res_osc8_st.has_secret);
    assert!(!res_osc8_st.sanitized_text.contains(&openai[8..]));

    let osc52 = format!("K={}\x1b]52;c;AAAA\x07{}", &openai[..8], &openai[8..]);
    let res_osc52 = engine.scan_and_sanitize(&osc52);
    assert!(res_osc52.has_secret);
    assert!(!res_osc52.sanitized_text.contains(&openai[8..]));

    // 2. C1 CSI (\u{009B}) and C1 OSC (\u{009D}...\u{009C})
    let c1_csi = format!("K={}\u{009B}31m{}\u{009B}0m", &openai[..8], &openai[8..]);
    let res_c1_csi = engine.scan_and_sanitize(&c1_csi);
    assert!(res_c1_csi.has_secret);
    assert_eq!(res_c1_csi.sanitized_text, "K=[REDACTED]\u{009B}0m");

    let c1_osc = format!("K={}\u{009D}8;;\u{009C}{}", &openai[..8], &openai[8..]);
    let res_c1_osc = engine.scan_and_sanitize(&c1_osc);
    assert!(res_c1_osc.has_secret);
    assert_eq!(res_c1_osc.sanitized_text, "K=[REDACTED]");

    // 3. DCS, SOS, PM, APC
    for (intro, name) in [
        ("\x1bP1$q\x1b\\", "DCS"),
        ("\x1bXignored\x1b\\", "SOS"),
        ("\x1b^private\x1b\\", "PM"),
        ("\x1b_app\x1b\\", "APC"),
    ] {
        let input = format!("K={}{}{}", &aws[..4], intro, &aws[4..]);
        let res = engine.scan_and_sanitize(&input);
        assert!(res.has_secret, "{} must not evade detection", name);
        assert_eq!(res.sanitized_text, "K=[REDACTED]");
    }

    // 4. 2-byte and 3-byte ESC sequences
    let esc2 = format!("K={}\x1bM{}", &aws[..4], &aws[4..]);
    assert_eq!(
        engine.scan_and_sanitize(&esc2).sanitized_text,
        "K=[REDACTED]"
    );
    let esc3 = format!("K={}\x1b(B{}", &aws[..4], &aws[4..]);
    assert_eq!(
        engine.scan_and_sanitize(&esc3).sanitized_text,
        "K=[REDACTED]"
    );

    // 5. Malformed / incomplete CSI and OSC must NOT swallow subsequent lines/credentials
    let malformed_csi = format!("broken=\x1b[31\nSAFE=ok\nK={}\n", aws);
    let res_mal_csi = engine.scan_and_sanitize(&malformed_csi);
    assert!(res_mal_csi.has_secret);
    assert_eq!(
        res_mal_csi.sanitized_text,
        "broken=\x1b[31\nSAFE=ok\nK=[REDACTED]\n"
    );

    let malformed_osc = format!("broken=\x1b]8;;unterminated\nK={}\n", aws);
    let res_mal_osc = engine.scan_and_sanitize(&malformed_osc);
    assert!(res_mal_osc.has_secret);
    assert_eq!(
        res_mal_osc.sanitized_text,
        "broken=\x1b]8;;unterminated\nK=[REDACTED]\n"
    );

    // 6. Contextual password (Tier 2) with ANSI inserted inside value
    let tier2_ansi = format!("password = \"{}\x1b[31m{}\"", &pass[..5], &pass[5..]);
    let res_t2 = engine.scan_and_sanitize(&tier2_ansi);
    assert!(res_t2.has_secret);
    assert_eq!(res_t2.sanitized_text, "password = \"[REDACTED]\"");

    // 7. Base64 (Tier 3) with ANSI inserted inside the encoded token
    let b64_openai = encode_b64(openai.as_bytes());
    let tier3_ansi = format!(
        "echo {}\x1b[31m{} | base64 -d",
        &b64_openai[..12],
        &b64_openai[12..]
    );
    let res_t3 = engine.scan_and_sanitize(&tier3_ansi);
    assert!(res_t3.has_secret);
    assert!(res_t3
        .matched_rules
        .iter()
        .any(|r| r.contains("Encoded (OpenAI API Key)")));
    assert!(!res_t3.sanitized_text.contains(&b64_openai[12..]));
    assert!(res_t3.sanitized_text.contains("[REDACTED_ENCODED_SECRET]"));

    // 8. Multiple credentials matching the same rule + ANSI + invisible Unicode + whitelist + preserved lines
    let multi = format!(
        "note=café 日本語 🚀\r\nSAFE={}\r\nK1={}\r\nK2={}\x1b[31m\u{200B}{}\u{200D}\x1b]8;;\x07{}\r\nend=true\r\n",
        whitelisted,
        openai,
        &openai[..6],
        &openai[6..16],
        &openai[16..],
    );
    let res_multi = engine.scan_and_sanitize(&multi);
    assert!(res_multi.has_secret);
    assert_eq!(
        res_multi.sanitized_text,
        format!(
            "note=café 日本語 🚀\r\nSAFE={}\r\nK1=[REDACTED]\r\nK2=[REDACTED]\r\nend=true\r\n",
            whitelisted
        )
    );

    // 9. Genuine binary data remains classified as binary
    let binary_blob: Vec<u8> = vec![
        0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0x03, 0x04, 0x05, 0x06, 0xFF, 0xFE, 0x00,
        0x19, 0x18, 0x17,
    ];
    let (is_bin, _) = secretguard::scanner::decode_buffer_text(&binary_blob);
    assert!(
        is_bin,
        "genuine binary blob must still be classified as binary"
    );
}

#[test]
fn test_sg_p5_06_secondary_nul_plus_ansi_not_misclassified_as_binary() {
    let openai = common::synth_openai_key();
    let engine = SecretGuardEngine::new();

    // >10% NUL bytes + >5% recognized ANSI sequences + embedded synthetic OpenAI credential
    let mut payload = vec![0u8; 80];
    for _ in 0..35 {
        payload.extend_from_slice(b"\x1b[31m\x1b[0m");
    }
    let body = format!("OPENAI_API_KEY={}\nSAFE=true\n", openai);
    payload.extend_from_slice(body.as_bytes());

    let (is_binary, text) = secretguard::scanner::decode_buffer_text(&payload);
    assert!(
        !is_binary,
        "NUL-padded + ANSI-heavy text must not be misclassified as binary"
    );
    let res = engine.scan_and_sanitize(&text);
    assert!(
        res.has_secret,
        "embedded synthetic credential must be detected"
    );
    assert!(res.sanitized_text.contains("[REDACTED]"));
    assert!(!res.sanitized_text.contains(&openai[8..]));

    // Genuine binary data with NUL and unrelated control bytes must remain binary
    let mut genuine_bin = vec![0u8; 60];
    genuine_bin.extend_from_slice(&[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x7F, 0xFF, 0xFE, b't', b'e', b's', b't',
    ]);
    let (is_bin, _) = secretguard::scanner::decode_buffer_text(&genuine_bin);
    assert!(
        is_bin,
        "genuine binary data with NUL and unrelated control bytes must remain binary"
    );
}

#[test]
fn test_cli_inline_and_env_password_detection_without_flag_false_positives() {
    let engine = SecretGuardEngine::new();

    let mysql_pw = ["Sup3r", "S3cret!"].concat();
    let mysql_cmd = format!("mysql -u admin -p{} mydb", mysql_pw);
    let mysql_res = engine.scan_and_sanitize(&mysql_cmd);
    assert!(
        mysql_res.has_secret,
        "mysql -p inline password must be detected"
    );
    assert!(!mysql_res.sanitized_text.contains(&mysql_pw));

    let quoted_space_pw = ["my pass!", "123"].concat();
    let mysql_quoted_cmd = format!("{} -u admin -p\"{}\" mydb", "mysql", quoted_space_pw);
    let mysql_quoted_res = engine.scan_and_sanitize(&mysql_quoted_cmd);
    assert!(
        mysql_quoted_res.has_secret,
        "mysql -p quoted password with space and ! must be detected"
    );
    assert!(!mysql_quoted_res.sanitized_text.contains(&quoted_space_pw));

    let db_pw = ["hunter2", "horse"].concat();
    let env_cmd = format!("{}={} ./migrate", "DB_PASSWORD", db_pw);
    let env_res = engine.scan_and_sanitize(&env_cmd);
    assert!(
        env_res.has_secret,
        "DB_PASSWORD assignment must be detected"
    );
    assert!(!env_res.sanitized_text.contains(&db_pw));

    let env_quoted_cmd = format!("{}=\"{}\" ./migrate", "DB_PASSWORD", quoted_space_pw);
    let env_quoted_res = engine.scan_and_sanitize(&env_quoted_cmd);
    assert!(
        env_quoted_res.has_secret,
        "quoted DB_PASSWORD with space and ! must be detected"
    );
    assert!(!env_quoted_res.sanitized_text.contains(&quoted_space_pw));

    // Passwords containing '$' (unquoted, double-quoted, and single-quoted) must be redacted completely with no suffix leaked
    let dollar_pw = ["Sup3rS$", "ecretTail"].concat();
    let dollar_env = format!("{}={} ./migrate", "DB_PASSWORD", dollar_pw);
    let dollar_env_res = engine.scan_and_sanitize(&dollar_env);
    assert!(dollar_env_res.has_secret);
    assert!(!dollar_env_res.sanitized_text.contains("ecretTail"));
    assert_eq!(dollar_env_res.sanitized_text, "[REDACTED] ./migrate");

    let mysql_dollar_pw = ["Abcd$", "xyz99"].concat();
    let mysql_dollar_cmd = format!("mysql -u a -p{} db", mysql_dollar_pw);
    let mysql_dollar_res = engine.scan_and_sanitize(&mysql_dollar_cmd);
    assert!(mysql_dollar_res.has_secret);
    assert!(!mysql_dollar_res.sanitized_text.contains("xyz99"));
    assert_eq!(mysql_dollar_res.sanitized_text, "[REDACTED] db");

    let sq_pw = ["pa$$word-", "long-1"].concat();
    let sq_env = format!("{}='{}' ./migrate", "DB_PASSWORD", sq_pw);
    let sq_env_res = engine.scan_and_sanitize(&sq_env);
    assert!(sq_env_res.has_secret);
    assert!(!sq_env_res.sanitized_text.contains("long-1"));

    let mysql_sq_pw = ["My$ecret", "99"].concat();
    let mysql_sq_cmd = format!("mysql -u a -p'{}' db", mysql_sq_pw);
    let mysql_sq_res = engine.scan_and_sanitize(&mysql_sq_cmd);
    assert!(mysql_sq_res.has_secret);
    assert!(!mysql_sq_res.sanitized_text.contains("99"));

    // Password containing '-p' followed by placeholder must not bypass redaction
    let tricky_pw = ["Sup3r-p", "changeme"].concat();
    let tricky_cmd = format!("mysql -u admin -p{} mydb", tricky_pw);
    let tricky_res = engine.scan_and_sanitize(&tricky_cmd);
    assert!(tricky_res.has_secret);
    assert!(!tricky_res.sanitized_text.contains("Sup3r"));

    // Escaped quote inside double-quoted password must redact the full password
    let esc_pw = ["abcdef\\\"", "ghijkl"].concat();
    let esc_env = format!("{}=\"{}\" ./migrate", "DB_PASSWORD", esc_pw);
    let esc_res = engine.scan_and_sanitize(&esc_env);
    assert!(esc_res.has_secret);
    assert!(!esc_res.sanitized_text.contains("ghijkl"));

    // Single-quoted '${VAR}' does not expand in shell and must be flagged
    let sq_var_env = format!("{}='${{MY_SECRET}}' ./migrate", "DB_PASSWORD");
    assert!(engine.scan_and_sanitize(&sq_var_env).has_secret);

    // Uppercase '-P3306' (MySQL port flag) must not be flagged as a password
    assert!(
        !engine
            .scan_and_sanitize("mysql -h db -P3306 mydb")
            .has_secret
    );

    // Escaped space & POSIX single-quote concatenation must redact the full password
    let esc_space_pw = ["Kiwi88\\ ", "Mango99"].concat();
    let esc_space_cmd = format!("{}={} ./m", "DB_PASSWORD", esc_space_pw);
    let esc_space_res = engine.scan_and_sanitize(&esc_space_cmd);
    assert!(esc_space_res.has_secret);
    assert!(!esc_space_res.sanitized_text.contains("Mango99"));
    assert_eq!(esc_space_res.sanitized_text, "[REDACTED] ./m");

    let posix_sq_pw = ["'Kiwi88'", "\\''", "Mango99'"].concat();
    let posix_sq_cmd = format!("{}={} ./m", "DB_PASSWORD", posix_sq_pw);
    let posix_sq_res = engine.scan_and_sanitize(&posix_sq_cmd);
    assert!(posix_sq_res.has_secret);
    assert!(!posix_sq_res.sanitized_text.contains("Mango99"));
    assert_eq!(posix_sq_res.sanitized_text, "[REDACTED] ./m");

    // Additional CLI password and Bearer token formats
    for cmd in [
        format!(
            "mysql -u admin --password={} mydb",
            ["MySqlFlag", "Pass99"].concat()
        ),
        format!(
            "{}={} ./psql",
            "PGPASSWORD",
            ["PgPass99", "Secret"].concat()
        ),
        format!("{}={} mysql", "MYSQL_PWD", ["MyPwd99", "Secret"].concat()),
        format!(
            "curl -u admin:{} https://api.example.com",
            ["CurlPass99", "Secret"].concat()
        ),
        format!(
            "sshpass -p {} ssh user@host",
            ["SshPass99", "Secret"].concat()
        ),
        format!(
            "docker login -u admin -p {}",
            ["DockerPass99", "Secret"].concat()
        ),
        format!(
            "curl -H \"Authorization: Bearer {}\" https://api.example.com",
            ["fake-bearer-", "tok-9988"].concat()
        ),
    ] {
        let r = engine.scan_and_sanitize(&cmd);
        assert!(r.has_secret, "expected secret detection for: {cmd}");
        assert!(r.sanitized_text.contains("[REDACTED]"));
    }
    assert!(
        !engine
            .scan_and_sanitize("curl -u admin https://api.example.com")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("Authorization: Bearer your_token_here")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("docker login -u admin --password-stdin")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("mysql --user=admin --password=$MYSQL_PWD mydb")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize(
                "curl -H \"Accept: application/json\" -u admin:$PASS https://api.example.com"
            )
            .has_secret
    );

    // Interactive prompt flag (-p without inline password), $VAR / ${VAR}, and placeholders must not false-flag
    assert!(!engine.scan_and_sanitize("mysql -u root -p mydb").has_secret);
    assert!(
        !engine
            .scan_and_sanitize("mysql -u root -p$MYSQL_PWD mydb")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("DB_PASSWORD=$MY_SECRET ./migrate")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("DB_PASSWORD=${MY_SECRET} ./migrate")
            .has_secret
    );
    assert!(!engine.scan_and_sanitize("DB_PASSWORD=changeme").has_secret);
    assert!(
        !engine
            .scan_and_sanitize("DB_PASSWORD=your_password_here")
            .has_secret
    );
    assert!(
        !engine
            .scan_and_sanitize("DB_PASSWORD=placeholder123")
            .has_secret
    );
}

#[test]
fn test_audit_history_masks_secrets_by_default_and_doctor_is_honest() {
    let dir = temp_dir("audit_history_mask");
    let hist_path = dir.join(".bash_history");
    let secret = ["sk-proj-", "MaskAuditHistory99887766554433221100"].concat();
    fs::write(&hist_path, format!("export OPENAI_API_KEY={}\n", secret)).unwrap();

    let bin = env!("CARGO_BIN_EXE_secretguard");
    let audit_out = std::process::Command::new(bin)
        .args(["audit", "history", &hist_path.to_string_lossy()])
        .output()
        .expect("run secretguard audit history");
    assert!(audit_out.status.success());
    let audit_stdout = String::from_utf8_lossy(&audit_out.stdout);
    assert!(
        audit_stdout.contains("Redacted:"),
        "audit history must show redacted preview: {audit_stdout}"
    );
    assert!(
        !audit_stdout.contains("Original:"),
        "audit history must not print Original: line by default: {audit_stdout}"
    );
    assert!(
        !audit_stdout.contains(&secret),
        "audit history must never print raw secret on stdout"
    );

    let clean_home = dir.join("clean_home");
    fs::create_dir_all(&clean_home).unwrap();
    let doctor_out = std::process::Command::new(bin)
        .arg("doctor")
        .env("HOME", &clean_home)
        .env("USERPROFILE", &clean_home)
        .output()
        .expect("run secretguard doctor");
    assert!(doctor_out.status.success());
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        !doctor_stdout.contains("100% operational"),
        "doctor must not claim 100% operational when no hook is installed: {doctor_stdout}"
    );
    assert!(
        !doctor_stdout.contains("Loaded"),
        "doctor must not claim hook is Loaded: {doctor_stdout}"
    );
    assert!(
        doctor_stdout.contains("NO interactive shell hook is configured"),
        "doctor must report missing shell hook plainly: {doctor_stdout}"
    );

    // Hook configured in ~/.bashrc -> doctor reports Configured only (never Loaded)
    fs::write(
        clean_home.join(".bashrc"),
        "eval \"$(secretguard hook bash)\"\n",
    )
    .unwrap();
    let doctor_cfg_only = std::process::Command::new(bin)
        .arg("doctor")
        .env("HOME", &clean_home)
        .env("USERPROFILE", &clean_home)
        .output()
        .expect("run secretguard doctor config-only");
    assert!(doctor_cfg_only.status.success());
    let doctor_cfg_stdout = String::from_utf8_lossy(&doctor_cfg_only.stdout);
    assert!(
        doctor_cfg_stdout.contains("Configured in ~/.bashrc"),
        "doctor must report Configured in ~/.bashrc: {doctor_cfg_stdout}"
    );
    assert!(
        !doctor_cfg_stdout.contains("Loaded"),
        "doctor must never claim hook is Loaded from config or env: {doctor_cfg_stdout}"
    );

    // clean-history writes restricted backup (0600 on Unix), warns about raw secrets, and scrubs history
    let clean_hist = dir.join(".clean_test_history");
    let esc_pw = ["Kiwi88\\ ", "Mango99"].concat();
    let posix_pw = ["'Kiwi88'", "\\''", "Mango99'"].concat();
    fs::write(
        &clean_hist,
        format!(
            "{}={} ./m\n{}={} ./m\n",
            "DB_PASSWORD", esc_pw, "DB_PASSWORD", posix_pw
        ),
    )
    .unwrap();

    let mut clean_child = std::process::Command::new(bin)
        .args(["audit", "clean-history", &clean_hist.to_string_lossy()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn clean-history");
    {
        use std::io::Write;
        clean_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"y\n")
            .unwrap();
    }
    let clean_out = clean_child.wait_with_output().expect("wait clean-history");
    assert!(clean_out.status.success());
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(clean_stdout.contains("0600 permissions on Unix"));
    assert!(clean_stdout.contains("STILL CONTAINS your raw unmasked secrets"));
    assert!(!clean_stdout.contains("Mango99"));

    let cleaned_contents = fs::read_to_string(&clean_hist).unwrap();
    assert!(!cleaned_contents.contains("Mango99"));
    assert!(!cleaned_contents.contains("Kiwi88"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("backup."))
            .collect();
        assert_eq!(backups.len(), 1);
        let mode = fs::metadata(backups[0].path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = fs::remove_dir_all(&dir);
}
