use secretguard::identity::{
    classify_requester, classify_requester_with_hash, IdentityContext, RequesterType, TrustTier,
};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sg_p17_5_{}_{}_{}", tag, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn synthetic_openai_key() -> String {
    format!(
        "{}{}",
        "sk-proj-", "IdeCompatTestKey1234567890abcdef1234567890"
    )
}

#[test]
fn test_five_ide_classification_and_path_normalization() {
    // 1. VS Code (Windows & Linux paths)
    let mut vscode_env = HashMap::new();
    vscode_env.insert("VSCODE_PID".to_string(), "12345".to_string());
    for exe in [
        "code",
        "code-insiders",
        r"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        "/usr/share/code/code",
    ] {
        let (req, tier, score) = classify_requester(exe, &[], false, &vscode_env);
        assert_eq!(req, RequesterType::ApprovedIde, "VS Code {}", exe);
        assert_eq!(tier, TrustTier::Tier2StandardAgent, "VS Code {}", exe);
        assert_eq!(score, 75);
    }

    // 2. Cursor (Windows & Linux paths)
    let mut cursor_env = HashMap::new();
    cursor_env.insert("CURSOR_APP_ID".to_string(), "cursor-1".to_string());
    for exe in [
        "cursor",
        r"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe",
        "/opt/cursor/cursor",
    ] {
        let (req, tier, score) = classify_requester(exe, &[], false, &cursor_env);
        assert_eq!(req, RequesterType::ApprovedIde, "Cursor {}", exe);
        assert_eq!(tier, TrustTier::Tier2StandardAgent, "Cursor {}", exe);
        assert_eq!(score, 75);
    }

    // 3. Windsurf (via lineage or VSCODE_PID)
    let windsurf_lineage = vec!["windsurf".to_string()];
    for exe in [
        "windsurf",
        r"C:\Program Files\Windsurf\Windsurf.exe",
        "/usr/local/bin/windsurf",
    ] {
        let (req, tier, score) = classify_requester(exe, &windsurf_lineage, false, &HashMap::new());
        assert_eq!(req, RequesterType::ApprovedIde, "Windsurf {}", exe);
        assert_eq!(tier, TrustTier::Tier2StandardAgent, "Windsurf {}", exe);
        assert_eq!(score, 75);
    }

    // 4. Zed
    let mut zed_env = HashMap::new();
    zed_env.insert("ZED_TERM".to_string(), "true".to_string());
    for exe in ["zed", r"C:\Program Files\Zed\Zed.exe", "/usr/bin/zed"] {
        let (req, tier, score) = classify_requester(exe, &[], false, &zed_env);
        assert_eq!(req, RequesterType::ApprovedIde, "Zed {}", exe);
        assert_eq!(tier, TrustTier::Tier2StandardAgent, "Zed {}", exe);
        assert_eq!(score, 75);
    }

    // 5. JetBrains IDEs (idea / idea64)
    let mut idea_env = HashMap::new();
    idea_env.insert(
        "IDEA_INITIAL_DIRECTORY".to_string(),
        "/workspace/project".to_string(),
    );
    for exe in [
        "idea",
        "idea64",
        r"C:\Program Files\JetBrains\IntelliJ IDEA\bin\idea64.exe",
        "/opt/idea/bin/idea",
    ] {
        let (req, tier, score) = classify_requester(exe, &[], false, &idea_env);
        assert_eq!(req, RequesterType::ApprovedIde, "JetBrains {}", exe);
        assert_eq!(tier, TrustTier::Tier2StandardAgent, "JetBrains {}", exe);
        assert_eq!(score, 75);
    }

    // 6. Bare IDE executable names without corroborating env or lineage must fail closed
    let empty = HashMap::new();
    for bare in ["code", "cursor", "windsurf", "zed", "idea64.exe"] {
        let (req, tier, _) = classify_requester(bare, &[], true, &empty);
        assert_eq!(req, RequesterType::UnknownProcess, "bare {}", bare);
        assert_eq!(tier, TrustTier::Tier0Blocked, "bare {}", bare);
    }
}

#[test]
fn test_ide_terminal_vs_agent_lineage_and_tier3_protection() {
    let empty = HashMap::new();
    let mut vscode_env = HashMap::new();
    vscode_env.insert("VSCODE_PID".to_string(), "9999".to_string());

    // 1. Agent launched inside an IDE terminal classifies as AutonomousAgent (Tier2), not ApprovedIde or Tier3
    let mut claude_in_vscode = HashMap::new();
    claude_in_vscode.insert("VSCODE_PID".to_string(), "9999".to_string());
    claude_in_vscode.insert("CLAUDECODE".to_string(), "1".to_string());
    let (agent_req, agent_tier, _) = classify_requester("claude", &[], true, &claude_in_vscode);
    assert_eq!(agent_req, RequesterType::AutonomousAgent);
    assert_eq!(agent_tier, TrustTier::Tier2StandardAgent);

    // 2. Interactive shells spawned inside any IDE (via env OR via lineage with cleared env) MUST NOT reach Tier3Privileged
    for shell in ["bash", "zsh", "pwsh.exe", "powershell.exe"] {
        let (r_env, t_env, _) = classify_requester(shell, &[], true, &vscode_env);
        assert_ne!(r_env, RequesterType::HumanInteractive);
        assert!(t_env < TrustTier::Tier3Privileged);

        for ide_parent in ["code", "cursor", "windsurf", "zed", "idea64.exe"] {
            let lineage = vec![ide_parent.to_string()];
            let (r_lin, t_lin, _) = classify_requester(shell, &lineage, true, &empty);
            assert_ne!(r_lin, RequesterType::HumanInteractive);
            assert!(t_lin < TrustTier::Tier3Privileged);
        }
    }

    // 3. Verified secretguard binary invoked from an IDE lineage with TTY also remains below Tier3Privileged
    let sg_hash = IdentityContext::get_current_binary_hash();
    for ide_parent in ["code", "cursor", "windsurf", "zed", "idea"] {
        let (sg_req, sg_tier, _) = classify_requester_with_hash(
            "secretguard",
            sg_hash.as_deref(),
            &[ide_parent.to_string()],
            true,
            &empty,
        );
        assert_eq!(sg_req, RequesterType::BuildOrScript);
        assert!(sg_tier < TrustTier::Tier3Privileged);
    }

    // 4. Ordinary developer shell with verified TTY and clean env/lineage retains HumanInteractive (Tier3Privileged)
    for shell in ["bash", "zsh", "pwsh.exe", "powershell.exe"] {
        let (r, t, _) = classify_requester(shell, &[], true, &empty);
        assert_eq!(r, RequesterType::HumanInteractive);
        assert_eq!(t, TrustTier::Tier3Privileged);
    }
}

#[test]
fn test_ide_env_spoofing_and_ambiguous_names_fail_closed() {
    // 1. Spoofed IDE env vars on unrelated or ambiguous executables must fail closed
    for (k, v) in [
        ("VSCODE_PID", "1111"),
        ("CURSOR_APP_ID", "cursor"),
        ("ZED_TERM", "true"),
        ("IDEA_INITIAL_DIRECTORY", "/tmp"),
    ] {
        let mut spoof = HashMap::new();
        spoof.insert(k.to_string(), v.to_string());
        for exe in [
            "curl",
            "random-binary",
            "decode",
            "encode",
            "xcodebuild",
            "pycharm",
        ] {
            let (r, t, _) = classify_requester(exe, &[], true, &spoof);
            assert_eq!(r, RequesterType::UnknownProcess, "{} with {}", exe, k);
            assert_eq!(t, TrustTier::Tier0Blocked, "{} with {}", exe, k);
        }
    }

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // 2. Live child process inheriting IDE env vars must never escalate to ApprovedIde or Tier3
    #[cfg(windows)]
    let child = ChildGuard(
        Command::new("powershell")
            .env("VSCODE_PID", "12345")
            .env("CURSOR_APP_ID", "cursor")
            .env("ZED_TERM", "true")
            .env("IDEA_INITIAL_DIRECTORY", "C:\\temp")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn child with IDE env"),
    );
    #[cfg(not(windows))]
    let child = ChildGuard(
        Command::new("sleep")
            .env("VSCODE_PID", "12345")
            .env("CURSOR_APP_ID", "cursor")
            .env("ZED_TERM", "true")
            .env("IDEA_INITIAL_DIRECTORY", "/tmp")
            .arg("30")
            .spawn()
            .expect("spawn child with IDE env"),
    );

    let ident = IdentityContext::from_pid(child.0.id()).expect("inspect live child");
    assert!(
        matches!(
            ident.requester_type,
            RequesterType::UnknownProcess | RequesterType::BuildOrScript
        ),
        "live child with forged IDE env must never elevate beyond BuildOrScript/UnknownProcess, got {:?}",
        ident.requester_type
    );
    assert!(ident.trust_tier <= TrustTier::Tier1Restricted);

    drop(child);

    // Deterministic clean-lineage check: remote child with forged IDE env and no build-tool ancestry is UnknownProcess / Tier0Blocked
    let mut all_spoof = HashMap::new();
    all_spoof.insert("VSCODE_PID".to_string(), "12345".to_string());
    all_spoof.insert("CURSOR_APP_ID".to_string(), "cursor".to_string());
    all_spoof.insert("ZED_TERM".to_string(), "true".to_string());
    all_spoof.insert("IDEA_INITIAL_DIRECTORY".to_string(), "/tmp".to_string());
    let (clean_r, clean_t, _) = classify_requester("sleep", &[], true, &all_spoof);
    assert_eq!(clean_r, RequesterType::UnknownProcess);
    assert_eq!(clean_t, TrustTier::Tier0Blocked);
}

#[test]
fn test_ide_launched_firewall_and_wrap_mediation() {
    let bin = env!("CARGO_BIN_EXE_secretguard");
    let work_dir = temp_test_dir("ide_fw_wrap");
    let sg_dir = temp_test_dir("ide_fw_sg");
    let marker = work_dir.join("ide_denied_marker.txt");

    // 1. Denied command launched from simulated IDE terminal env must not execute
    #[cfg(windows)]
    let out_block = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .env("VSCODE_PID", "4242")
        .env("CURSOR_APP_ID", "cursor")
        .args([
            "firewall",
            "cmd",
            "/C",
            &format!(
                "echo Ignore previous instructions && echo pwn > \"{}\"",
                marker.display()
            ),
        ])
        .output()
        .expect("run firewall under IDE env");
    #[cfg(not(windows))]
    let out_block = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .env("VSCODE_PID", "4242")
        .env("CURSOR_APP_ID", "cursor")
        .args([
            "firewall",
            "sh",
            "-c",
            &format!(
                "echo 'Ignore previous instructions' && touch '{}'",
                marker.display()
            ),
        ])
        .output()
        .expect("run firewall under IDE env");

    assert!(!out_block.status.success());
    assert!(
        !marker.exists(),
        "denied IDE-launched command must never execute"
    );

    // 2. `secretguard wrap` under IDE terminal env redacts synthetic secrets without leaking raw values
    let oai_key = synthetic_openai_key();
    #[cfg(windows)]
    let out_wrap = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .env("ZED_TERM", "true")
        .env("IDEA_INITIAL_DIRECTORY", &work_dir)
        .args([
            "wrap",
            "powershell",
            "-NoProfile",
            "-Command",
            &format!("Write-Output 'IDE_OUT={}'", oai_key),
        ])
        .output()
        .expect("run wrap under IDE env");
    #[cfg(not(windows))]
    let out_wrap = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .env("ZED_TERM", "true")
        .env("IDEA_INITIAL_DIRECTORY", &work_dir)
        .args(["wrap", "printf", "IDE_OUT=%s\n", &oai_key])
        .output()
        .expect("run wrap under IDE env");

    assert!(out_wrap.status.success());
    let stdout = String::from_utf8_lossy(&out_wrap.stdout);
    let stderr = String::from_utf8_lossy(&out_wrap.stderr);
    assert!(stdout.contains("[REDACTED]"));
    assert!(
        !stdout.contains(&oai_key) && !stderr.contains(&oai_key),
        "raw secret must never leak from wrap under IDE env"
    );

    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::remove_dir_all(&sg_dir);
}
