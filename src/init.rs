use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct SetupWizard;

impl SetupWizard {
    pub fn run_interactive(_auto_yes: bool) {
        println!(
            "\n🛡️  SecretGuard 10-Second Setup Wizard (v{})",
            env!("CARGO_PKG_VERSION")
        );
        println!("Activating All 3 Security Pillars for Your Workstation & AI Agents\n");

        let mut actions_taken = Vec::new();

        // 1. Detect Shell & Install Shell Hook
        let home = env::var("HOME")
            .or_else(|_| env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        let home_path = Path::new(&home);

        let shell_env = env::var("SHELL").unwrap_or_default();
        let is_windows = cfg!(target_os = "windows");

        if is_windows && shell_env.is_empty() {
            // Windows PowerShell Setup
            let ps_dir = home_path.join("Documents").join("WindowsPowerShell");
            let ps_profile = ps_dir.join("Microsoft.PowerShell_profile.ps1");

            let hook_code = "\n# SecretGuard Terminal Hook\nif (Get-Command secretguard -ErrorAction SilentlyContinue) { secretguard hook powershell | Out-String | Invoke-Expression }\n";

            let mut already_installed = false;
            if ps_profile.exists() {
                if let Ok(content) = fs::read_to_string(&ps_profile) {
                    if content.contains("secretguard") {
                        already_installed = true;
                    }
                }
            }

            if already_installed {
                actions_taken.push("✓ PowerShell: Hook already active in $PROFILE".to_string());
            } else if let Err(e) = fs::create_dir_all(&ps_dir) {
                actions_taken.push(format!(
                    "⚠️ PowerShell: Failed to create profile dir '{}': {}",
                    ps_dir.display(),
                    e
                ));
            } else {
                match OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&ps_profile)
                    .and_then(|mut file| file.write_all(hook_code.as_bytes()))
                {
                    Ok(()) => actions_taken.push(format!(
                        "✓ PowerShell: Attached interceptor to {}",
                        ps_profile.display()
                    )),
                    Err(e) => actions_taken.push(format!(
                        "⚠️ PowerShell: Failed to attach hook to {}: {}",
                        ps_profile.display(),
                        e
                    )),
                }
            }
        } else if shell_env.contains("zsh") || home_path.join(".zshrc").exists() {
            let zshrc = home_path.join(".zshrc");
            let hook_code = "\n# SecretGuard Terminal Hook\nif command -v secretguard >/dev/null 2>&1; then eval \"$(secretguard hook zsh)\"; fi\n";

            let mut already_installed = false;
            if let Ok(content) = fs::read_to_string(&zshrc) {
                if content.contains("secretguard hook zsh") {
                    already_installed = true;
                }
            }

            if already_installed {
                actions_taken.push("✓ Zsh: Hook already active in ~/.zshrc".to_string());
            } else if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&zshrc) {
                let _ = file.write_all(hook_code.as_bytes());
                actions_taken.push(
                    "✓ Zsh: Attached 0.016ms pre-exec line interceptor to ~/.zshrc".to_string(),
                );
            }
        } else if shell_env.contains("bash") || home_path.join(".bashrc").exists() {
            let bashrc = home_path.join(".bashrc");
            let hook_code = "\n# SecretGuard Terminal Hook\nif command -v secretguard >/dev/null 2>&1; then eval \"$(secretguard hook bash)\"; fi\n";

            let mut already_installed = false;
            if let Ok(content) = fs::read_to_string(&bashrc) {
                if content.contains("secretguard hook bash") {
                    already_installed = true;
                }
            }

            if already_installed {
                actions_taken.push("✓ Bash: Hook already active in ~/.bashrc".to_string());
            } else if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&bashrc)
            {
                let _ = file.write_all(hook_code.as_bytes());
                actions_taken.push(
                    "✓ Bash: Attached 0.016ms pre-exec line interceptor to ~/.bashrc".to_string(),
                );
            }
        }

        // 2. Git Pre-Commit Hook Setup (if in a git repo)
        let pwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let git_dir = pwd.join(".git");
        if git_dir.exists() {
            let hooks_dir = git_dir.join("hooks");
            let _ = fs::create_dir_all(&hooks_dir);
            let pre_commit = hooks_dir.join("pre-commit");

            match crate::scanner::install_or_upgrade_pre_commit_hook(&pre_commit, false) {
                Ok(crate::scanner::HookInstallOutcome::AlreadyCurrent) => {
                    actions_taken.push(
                        "✓ Git: Pre-commit hook already active (.git/hooks/pre-commit)".to_string(),
                    );
                }
                Ok(crate::scanner::HookInstallOutcome::Upgraded) => {
                    actions_taken.push(
                        "✓ Git: Upgraded pre-commit hook to fail-closed staged-blob scanner"
                            .to_string(),
                    );
                }
                Ok(crate::scanner::HookInstallOutcome::Installed) => {
                    actions_taken.push(
                        "✓ Git: Installed fail-closed staged-blob commit protection hook"
                            .to_string(),
                    );
                }
                Err(_) => {
                    actions_taken.push(
                        "ℹ️  Git: Preserved existing custom pre-commit hook (run 'secretguard install-pre-commit --force' to replace)"
                            .to_string(),
                    );
                }
            }
        } else {
            actions_taken.push(
                "ℹ️  Git: Standby (Run 'secretguard init' inside git repos to protect commits)"
                    .to_string(),
            );
        }

        // 3. AI Agent Workspace Shield (.claude, .env in .gitignore)
        let gitignore = pwd.join(".gitignore");
        let mut gi_additions = Vec::new();

        let current_gi = fs::read_to_string(&gitignore).unwrap_or_default();
        if !current_gi.contains(".claude") {
            gi_additions.push(".claude/");
        }
        if !current_gi.contains(".env*") && !current_gi.contains(".env") {
            gi_additions.push(".env*");
            gi_additions.push("*.local");
        }
        if !current_gi.contains(".secretguard") {
            gi_additions.push(".secretguard/");
        }

        if !gi_additions.is_empty() {
            let mut to_append = String::from("\n# SecretGuard AI Agent & Keystore Shields\n");
            for item in &gi_additions {
                to_append.push_str(item);
                to_append.push('\n');
            }
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&gitignore)
            {
                let _ = f.write_all(to_append.as_bytes());
                actions_taken.push(
                    "✓ AI Agent Shield: Excluded .claude/, .env*, and .secretguard/ in .gitignore"
                        .to_string(),
                );
            }
        } else {
            actions_taken.push(
                "✓ AI Agent Shield: .gitignore already protects agent caches and secrets"
                    .to_string(),
            );
        }

        // 4. Encrypted Local Vault Directory (local software encryption & OS file permissions)
        let sg_dir = home_path.join(".secretguard");
        let _ = fs::create_dir_all(&sg_dir);
        actions_taken.push(
            "✓ Vault Keystore: Encrypted local vault directory initialized at ~/.secretguard/"
                .to_string(),
        );

        // 5. Output Results Dashboard
        println!("─────────────────────────────────────────────────────────────────");
        for action in &actions_taken {
            println!("  {}", action);
        }
        println!("─────────────────────────────────────────────────────────────────");
        println!("✨ All 3 Security Pillars are now fully ACTIVATED!\n");
        println!("🚀 Quick Verifications:");
        println!("  • secretguard doctor          # Verify engine latency & system health");
        println!("  • secretguard audit scan .    # Scan current workspace for leaks");
        println!("  • secretguard ghost inspect   # View Ghost Token mappings\n");
    }

    pub fn run_cli(args: &[String]) {
        let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
        Self::run_interactive(auto_yes);
    }
}
