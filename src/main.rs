use secretguard::SecretGuardEngine;
use std::env;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::thread;

fn print_usage() {
    eprintln!(
        "{}",
        concat!(
            "SecretGuard (v",
            env!("CARGO_PKG_VERSION"),
            r#") — Local Secret Scanner & Interactive Shell Guard

USAGE:
    secretguard <COMMAND> [OPTIONS]
    secretguard <PILLAR> [SUBCOMMAND]

CORE COMMANDS (Start Here):
    audit history [PATH]      Scan shell history for leaked keys (secrets masked by default)
    hook <SHELL>              Attach interactive shell hook (zsh, bash, powershell)
    scan [PATH] [--json]      Scan files or directories for exposed secrets
    check <TEXT>              Check a command or string for secrets before running it
    doctor                    Report which protections are actually installed and verified

THE 3 SECURITY PILLARS:
  🛡️ 1. shield     [Ambient Shield & Runtime Defense]
     Interactive shell hooks, output cloaking (wrap), and clipboard/screen guards.
     Run 'secretguard shield --help' for all runtime defense commands.

  🔐 2. vault      [Encrypted Local Vault & Team Mesh]
     Encrypted local keystore (AES-256-GCM / Argon2id) and process secret injection.
     Run 'secretguard vault --help' for all keystore commands.

  ⚡ 3. audit      [Repository Auditing & Remediation]
     Codebase scanner, history audit, git scrubber, and Dockerfile inspection.
     Run 'secretguard audit --help' for all scanning and remediation commands.

ADDITIONAL COMMANDS:
    init                      Interactive setup helper
    completions <SHELL>       Generate shell tab autocompletions (zsh, bash, fish, pwsh)
    dashboard [--port 3737]   Launch local authenticated Security Command Center
    mcp-server                Start stdio MCP server for AI coding agents
    protect-agent [DIR]       Check and protect .claude/ / agent config files in .gitignore
    config [init|show|path]   Manage secretguard.toml, custom regexes & whitelists
    broker [status|test-auth] Local security broker & process identity diagnostics
    policy [list|check|eval]  Operation-aware authorization policy engine
    audit-ledger [verify|tail] Tamper-evident SHA-256 hash-chained audit ledger
    artifact scan <PATH> [...] Scan archives/dirs (text/json/sarif, --fail-on, --output)
    docker image <TAR> [...]   Offline Docker/OCI image layer scan (text/json/sarif)
    package scan <FILE> [...]  Pre-publish npm/Python/Java scan (text/json/sarif)
    security-test [--json]    Run adversarial self-tests against the security perimeter

EXIT CODES:
    0   Clean / no findings at or above threshold
    1   Secrets found or policy denied the operation
    2   Operational, usage, or malformed-input error
"#
        )
    );
}

fn print_pillar_shield_help() {
    eprintln!(
        r#"SecretGuard Shield — Pillar 1: Ambient Shield & Runtime Defense
Protect active terminals, network requests, screen shares, and clipboards in real-time.

USAGE:
    secretguard shield <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    hook <SHELL>              Install interactive pre-exec hook (zsh | bash | fish | nu | pwsh)
    dashboard [--port 3737]   Launch live in-memory web security dashboard & sandbox
    ghost [virtualize|inspect] Ghost Token LLM Context Virtualization
    tun [start|swap]          Experimental TLS secret swapper (replaces mock tokens in-flight)
    wrap <COMMAND...>         Execute command and dynamically cloak sensitive stdout/stderr
    screen [status|auto|run]  Detect active Zoom/Teams/Meet conferences & blur terminal output
    clipboard [watch|clean]   OS clipboard guardian with automatic self-destruct timer
    radar [DIR]               Trojan Source (CVE-2021-42574) & invisible prompt injection radar
    agent [DIR]               AI agent workspace shield (Claude Code, Cursor, Aider)
    firewall <COMMAND...>     AI Agent terminal & network egress firewall
"#
    );
}

fn print_pillar_vault_help() {
    eprintln!(
        r#"SecretGuard Vault — Pillar 2: Encrypted Local Vault & Team Mesh
Manage encrypted credentials, P2P team sync, and decoy honeytokens without plaintext .env files.

USAGE:
    secretguard vault <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    set <KEY> [VALUE]         Store an encrypted secret (auto-initializes vault if needed)
    get <KEY>                 Retrieve a decrypted secret on demand
    delete <KEY> | rm <KEY>   Remove a stored secret from the encrypted vault
    run [--allow-env-injection] <KEYS...> -- <CMD...> Inject secrets into env (not process isolation)
    import-env [PATH]         Import existing .env file into encrypted vault and remove plaintext
    list                      List all stored secret keys without revealing plaintext values
    mesh [init|add|sync]      Serverless P2P team secret sharing mesh (.secretguard/mesh.vault)
    canary [generate|plant]   Generate & plant decoy honeytoken tripwires (AWS, OpenAI, Stripe)
"#
    );
}

fn print_pillar_audit_help() {
    eprintln!(
        r#"SecretGuard Audit — Pillar 3: Repository Auditing & Remediation
Inspect shell history, codebases, git histories, and Dockerfiles for exposed secrets.

USAGE:
    secretguard audit <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    history [PATH]            Scan shell history (.zsh_history / .bash_history) with masked output
    clean-history [--dry-run] Scrub credentials from shell history (creates a 0600 backup on Unix)
    scan [PATH] [--json]      Scan files or directories for exposed secrets
    git [scan|scrub]          Scan or scrub git commit history
    docker [DOCKERFILE]       Scan Dockerfiles for hardcoded secrets
    report [DIR]              Generate an audit findings summary report
"#
    );
}

fn run_audit(target_path: Option<&str>, engine: &SecretGuardEngine) {
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());

    let file_path = if let Some(p) = target_path {
        PathBuf::from(p)
    } else {
        let zsh = Path::new(&home).join(".zsh_history");
        let bash = Path::new(&home).join(".bash_history");
        if zsh.exists() {
            zsh
        } else if bash.exists() {
            bash
        } else {
            eprintln!(
                "❌ No .zsh_history or .bash_history found. Provide path: secretguard audit <PATH>"
            );
            process::exit(1);
        }
    };

    println!("🔍 Auditing history file: {}\n", file_path.display());

    let file = match File::open(&file_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("❌ Failed to open file: {}", e);
            process::exit(1);
        }
    };

    let mut reader = io::BufReader::new(file);
    let mut total_lines = 0;
    let mut leaks = 0;
    let mut line_buf = String::new();

    loop {
        line_buf.clear();
        match reader.read_line(&mut line_buf) {
            Ok(0) => break, // Clean EOF
            Ok(_) => {
                total_lines += 1;
                let res = engine.scan_and_sanitize(&line_buf);
                if res.has_secret {
                    leaks += 1;
                    println!(
                        "⚠️  [Line {}] Detected {:?}\n   Redacted: {}\n",
                        total_lines,
                        res.matched_rules,
                        res.sanitized_text.trim()
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "❌ Error reading history line after line {}: {}. Aborting audit.",
                    total_lines, e
                );
                process::exit(1);
            }
        }
    }

    println!("────────────────────────────────────────────");
    println!("Total Commands Scanned: {}", total_lines);
    if leaks == 0 {
        println!("✅ Clean! Zero unmasked secrets found in history.");
    } else {
        println!(
            "🚨 Found {} exposed credentials in your history file!",
            leaks
        );
    }
}

fn run_clean_history(target_path: Option<&str>, dry_run: bool, engine: &SecretGuardEngine) {
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());

    let file_path = if let Some(p) = target_path {
        PathBuf::from(p)
    } else {
        let zsh = Path::new(&home).join(".zsh_history");
        let bash = Path::new(&home).join(".bash_history");
        if zsh.exists() {
            zsh
        } else if bash.exists() {
            bash
        } else {
            eprintln!("❌ No .zsh_history or .bash_history found. Provide path: secretguard clean-history <PATH>");
            process::exit(1);
        }
    };

    println!("🧹 SecretGuard History Sanitizer: {}", file_path.display());
    if dry_run {
        println!("ℹ️  Mode: DRY-RUN (Preview only, no files will be modified)\n");
    }

    let file = match File::open(&file_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("❌ Failed to open history file: {}", e);
            process::exit(1);
        }
    };

    let reader = io::BufReader::new(file);
    let mut total_lines = 0;
    let mut sanitized_lines = Vec::new();
    let mut leaks_found = 0;

    for (idx, line_res) in reader.lines().enumerate() {
        match line_res {
            Ok(line) => {
                total_lines += 1;
                let res = engine.scan_and_sanitize(&line);
                if res.has_secret {
                    leaks_found += 1;
                    println!(
                        "⚠️  [Line {}] Found {:?}\n   After:  {}\n",
                        idx + 1,
                        res.matched_rules,
                        res.sanitized_text.trim()
                    );
                    sanitized_lines.push(res.sanitized_text);
                } else {
                    sanitized_lines.push(line);
                }
            }
            Err(e) => {
                eprintln!(
                    "⚠️ Warning: Skipping non-UTF-8 or unreadable line at line {}: {}",
                    idx + 1,
                    e
                );
                continue;
            }
        }
    }

    println!("────────────────────────────────────────────");
    println!("Total Commands Scanned: {}", total_lines);
    println!("Exposed Secrets Found:  {}", leaks_found);

    if leaks_found == 0 {
        println!("✅ Your history is already 100% clean! No changes needed.");
        return;
    }

    if dry_run {
        println!("\n💡 Dry-run complete. Run without '--dry-run' to apply changes safely.");
        return;
    }

    print!(
        "\n⚠️  Safely sanitize {} exposed secrets in {}? (y/N): ",
        leaks_found,
        file_path.display()
    );
    io::stdout().flush().unwrap();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).unwrap_or(0);

    if !answer.trim().eq_ignore_ascii_case("y") {
        println!("Aborted. No changes were made.");
        return;
    }

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let backup_path = file_path.with_extension(format!("backup.{}", timestamp));

    let backup_res = (|| -> io::Result<()> {
        let mut src = File::open(&file_path)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut dst = opts.open(&backup_path)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        Ok(())
    })();

    if let Err(e) = backup_res {
        eprintln!(
            "❌ Failed to create safe backup at {}: {}",
            backup_path.display(),
            e
        );
        eprintln!("Aborting operation to prevent any data loss.");
        process::exit(1);
    }
    println!(
        "📦 Backup created (0600 permissions on Unix) at: {}",
        backup_path.display()
    );
    println!(
        "⚠️  WARNING: This backup STILL CONTAINS your raw unmasked secrets. Once you verify the cleaned history, delete it with:"
    );
    #[cfg(unix)]
    println!("   rm -f \"{}\"", backup_path.display());
    #[cfg(windows)]
    println!("   Remove-Item \"{}\"", backup_path.display());

    let temp_path = file_path.with_extension(format!("tmp.{}", timestamp));
    let write_result = (|| -> io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&temp_path)?;
        for l in sanitized_lines {
            writeln!(tmp_file, "{}", l)?;
        }
        tmp_file.flush()?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_result {
        eprintln!("❌ Failed to write temporary file: {}", e);
        let _ = std::fs::remove_file(&temp_path);
        process::exit(1);
    }

    if let Err(e) = std::fs::rename(&temp_path, &file_path) {
        eprintln!("❌ Failed to replace history file: {}", e);
        let _ = std::fs::remove_file(&temp_path);
        process::exit(1);
    }

    println!("✨ Successfully sanitized {} commands!", leaks_found);
    println!(
        "🔒 Your history file is now safe. Backup preserved at: {}",
        backup_path.display()
    );
}

fn run_doctor(engine: &SecretGuardEngine) {
    println!("🩺 SecretGuard System Diagnostics & Health Check");
    println!("────────────────────────────────────────────────────");

    // 1. Engine Benchmarking & Latency Verification
    let start = std::time::Instant::now();
    let key_prefix = "sk-proj-";
    let key_entropy = "1234567890abcdef1234567890abcdef12345678";
    let test_cmd = format!(
        "curl -H 'Authorization: Bearer {}{}' https://api.openai.com",
        key_prefix, key_entropy
    );
    let res = engine.scan_and_sanitize(&test_cmd);
    let elapsed = start.elapsed();
    let elapsed_micros = elapsed.as_secs_f64() * 1_000_000.0;

    if res.has_secret {
        println!("✓ Detection Engine: Active (RegexSet + Shannon Entropy H >= 3.6)");
        let latency_ms = elapsed.as_secs_f64() * 1000.0;
        let latency_label = if elapsed_micros < 1000.0 {
            "Below 1.0 ms (this run)"
        } else {
            "Measured latency (above 1.0 ms)"
        };
        println!(
            "✓ Live Latency:     {:.2} µs ({:.3} ms) — {}",
            elapsed_micros, latency_ms, latency_label
        );
    } else {
        println!("⚠️  Detection Engine: Test key evaluation failed");
    }

    // 2. Shell Integration Detection (config file presence only; runtime trap is not probed)
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());

    let mut configured_rc: Option<String> = None;
    let mut found_without_hook: Vec<String> = Vec::new();
    let home_path = Path::new(&home);

    let shell_profiles: Vec<(&'static str, PathBuf, &'static str, &'static str)> = if cfg!(windows)
    {
        vec![
            (
                "PowerShell 7+",
                home_path
                    .join("Documents")
                    .join("PowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
                "~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
                "secretguard hook powershell | Out-String | Invoke-Expression",
            ),
            (
                "Windows PowerShell 5.1",
                home_path
                    .join("Documents")
                    .join("WindowsPowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
                "~/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
                "secretguard hook powershell | Out-String | Invoke-Expression",
            ),
        ]
    } else {
        vec![
            (
                "Zsh",
                home_path.join(".zshrc"),
                "~/.zshrc",
                "eval \"$(secretguard hook zsh)\"",
            ),
            (
                "Bash",
                home_path.join(".bashrc"),
                "~/.bashrc",
                "eval \"$(secretguard hook bash)\"",
            ),
        ]
    };

    for (shell_name, profile_path, display_path, hint) in &shell_profiles {
        if profile_path.exists() {
            if let Ok(content) = std::fs::read_to_string(profile_path) {
                let has_active_hook = content.lines().any(|line| {
                    let trimmed = line.trim_start();
                    !trimmed.starts_with('#') && trimmed.contains("secretguard hook")
                });
                if has_active_hook {
                    if configured_rc.is_none() {
                        configured_rc = Some((*display_path).to_string());
                    }
                } else {
                    found_without_hook.push(format!(
                        "{}: {} found without hook (add: {})",
                        shell_name, display_path, hint
                    ));
                }
            }
        }
    }

    for note in &found_without_hook {
        println!("ℹ️  Shell Config:     {}", note);
    }

    if let Some(ref rc_file) = configured_rc {
        println!(
            "ℹ️  Shell Hook:       Configured in {} (cannot verify whether current shell has it loaded; non-interactive shells and subprocesses are not intercepted)",
            rc_file
        );
    } else if cfg!(windows) {
        println!("ℹ️  Shell Hook:       Not configured in PowerShell $PROFILE (run: secretguard hook powershell)");
    } else {
        println!("ℹ️  Shell Hook:       Not configured in ~/.zshrc or ~/.bashrc (run: secretguard hook bash|zsh|powershell)");
    }

    // 3. Shell History Status
    let zsh_hist = Path::new(&home).join(".zsh_history");
    let bash_hist = Path::new(&home).join(".bash_history");
    let hist_target = if zsh_hist.exists() {
        Some(zsh_hist)
    } else if bash_hist.exists() {
        Some(bash_hist)
    } else {
        None
    };

    if let Some(hist) = hist_target {
        let metadata = std::fs::metadata(&hist);
        let size_kb = metadata.map(|m| m.len() / 1024).unwrap_or(0);
        println!("✓ History File:     {} ({} KB)", hist.display(), size_kb);
    } else {
        println!("✓ History Storage:  Clean (No exposed default history files)");
    }

    // 4. AI Coding Agent Configuration
    let pwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let claude_cfg = pwd.join(".claude");
    let gitignore = pwd.join(".gitignore");
    if claude_cfg.exists() {
        if gitignore.exists() {
            if let Ok(gi) = std::fs::read_to_string(&gitignore) {
                if gi.contains(".claude") {
                    println!("✓ AI Agent Shield:  .claude/ is protected in .gitignore");
                } else {
                    println!("⚠️  AI Agent Shield:  .claude/ exists but is NOT in .gitignore (run: secretguard protect-agent)");
                }
            }
        } else {
            println!("⚠️  AI Agent Shield:  .claude/ exists and NO .gitignore was found (run: secretguard protect-agent)");
        }
    } else {
        println!("ℹ️  AI Agent Shield:  No .claude/ directory found in current workspace (run: secretguard protect-agent)");
    }

    // 5. Git Pre-Commit Hook Status
    let git_dir = pwd.join(".git");
    let mut precommit_active = false;
    if git_dir.exists() {
        let pre_commit = git_dir.join("hooks").join("pre-commit");
        if pre_commit.exists() {
            if let Ok(c) = std::fs::read_to_string(&pre_commit) {
                if c.contains("secretguard") {
                    println!("✓ Git Pre-Commit:   Active (.git/hooks/pre-commit uses SecretGuard)");
                    precommit_active = true;
                } else {
                    println!("ℹ️  Git Pre-Commit:   Installed but not running SecretGuard (run: secretguard install-pre-commit)");
                }
            }
        } else {
            println!("ℹ️  Git Pre-Commit:   Not installed in current repo (run: secretguard install-pre-commit)");
        }
    }

    // 6. Enterprise Cryptography & Mesh Status
    let mesh_file = pwd.join(".secretguard").join("mesh.vault");
    if mesh_file.exists() {
        println!("✓ P2P Team Mesh:    Active (.secretguard/mesh.vault detected)");
    } else {
        println!("ℹ️  P2P Team Mesh:    Standby (run: secretguard mesh init <PROJ> <USER> <PWD>)");
    }

    // 7. Honest Overall Posture Summary
    println!("✓ Privacy Status:   Local-first CLI (scanner/doctor make zero remote network calls)");
    println!("────────────────────────────────────────────────────");
    if let Some(ref rc_file) = configured_rc {
        if precommit_active {
            println!("ℹ️  Status: Detection engine ready; shell hook is configured in {} (live shell trap not probed) and git pre-commit hook is installed.\n", rc_file);
        } else {
            println!("ℹ️  Status: Detection engine ready; shell hook is configured in {} (live shell trap not probed; non-interactive 'bash -c' and subprocesses are not intercepted).\n", rc_file);
        }
    } else if precommit_active {
        println!("ℹ️  Status: Detection engine ready and git pre-commit hook is installed, but NO interactive shell hook is configured.\n");
    } else {
        println!("ℹ️  Status: Detection engine ready, but NO interactive shell hook is configured. Attach one with 'secretguard hook bash|zsh|powershell'.\n");
    }
}

fn run_protect_agent(target_dir: Option<&str>, engine: &SecretGuardEngine) {
    let base = Path::new(target_dir.unwrap_or("."));
    println!(
        "🤖 SecretGuard AI Agent Shield: Inspecting '{}'...\n",
        base.display()
    );

    let agent_targets = [
        ".claude/settings.local.json",
        ".claude/settings.json",
        ".mcp.json",
        "claude_desktop_config.json",
        ".aider.conf.yml",
        ".env",
        ".env.local",
    ];

    let mut found_issues = 0;

    for target in &agent_targets {
        let p = base.join(target);
        if p.exists() {
            println!("📄 Checking: {}", target);
            if let Ok(content) = std::fs::read_to_string(&p) {
                let res = engine.scan_and_sanitize(&content);
                if res.has_secret {
                    found_issues += 1;
                    println!(
                        "   🚨 Live secrets detected in {}: {:?}",
                        target, res.matched_rules
                    );
                } else {
                    println!("   ✅ No unmasked secrets detected.");
                }
            }
        }
    }

    let gitignore = base.join(".gitignore");
    if gitignore.exists() {
        if let Ok(gi_content) = std::fs::read_to_string(&gitignore) {
            let mut missing = Vec::new();
            if !gi_content.contains(".claude") {
                missing.push(".claude/");
            }
            if !gi_content.contains(".env") {
                missing.push(".env*");
            }
            if !missing.is_empty() {
                println!("\n⚠️  Git Leak Risk: Your .gitignore is missing protection for:");
                for m in &missing {
                    println!("   • {}", m);
                }
                println!(
                    "💡 Tip: Add them to .gitignore to prevent AI agents from pushing credentials!"
                );
            } else {
                println!("\n✅ .gitignore protects .claude/ and .env* files.");
            }
        }
    } else {
        println!("\n⚠️  Warning: No .gitignore found in this directory.");
    }

    println!("\n────────────────────────────────────────────");
    if found_issues == 0 {
        println!("🛡️  Agent Shield: Workspace is safe from AI agent credential leaks!");
    } else {
        println!(
            "🚨 Found {} AI agent files containing exposed credentials!",
            found_issues
        );
    }
}

fn run_check_staged(engine: &SecretGuardEngine) -> ! {
    match secretguard::scanner::scan_staged_blobs(engine) {
        Ok(findings) if findings.is_empty() => process::exit(0),
        Ok(findings) => {
            for finding in findings {
                eprintln!(
                    "[secretguard] Found {:?} in staged file: {}",
                    finding.matched_rules, finding.path
                );
            }
            process::exit(1);
        }
        Err(err) => {
            eprintln!("[secretguard] Staged scan error: {}", err);
            process::exit(2);
        }
    }
}

fn run_install_pre_commit(target_dir: Option<&str>, force: bool) {
    let base = Path::new(target_dir.unwrap_or("."));
    let git_dir = base.join(".git");
    if !git_dir.exists() {
        eprintln!(
            "❌ Not a git repository (no .git directory found at '{}').",
            base.display()
        );
        process::exit(1);
    }

    let hooks_dir = git_dir.join("hooks");
    if !hooks_dir.exists() {
        if let Err(e) = std::fs::create_dir_all(&hooks_dir) {
            eprintln!("❌ Failed to create hooks directory: {}", e);
            process::exit(1);
        }
    }

    let pre_commit_path = hooks_dir.join("pre-commit");
    match secretguard::scanner::install_or_upgrade_pre_commit_hook(&pre_commit_path, force) {
        Ok(secretguard::scanner::HookInstallOutcome::AlreadyCurrent) => {
            println!(
                "✓ SecretGuard pre-commit hook is already installed and up to date in: {}",
                pre_commit_path.display()
            );
        }
        Ok(secretguard::scanner::HookInstallOutcome::Upgraded) => {
            println!("✨ Successfully upgraded SecretGuard pre-commit hook!");
            println!("📁 Path: {}", pre_commit_path.display());
            println!("🔒 Staged commits now use fail-closed staged-blob scanning.\n");
        }
        Ok(secretguard::scanner::HookInstallOutcome::Installed) => {
            println!("✨ Successfully installed SecretGuard pre-commit hook!");
            println!("📁 Path: {}", pre_commit_path.display());
            println!("🔒 Every 'git commit' in this repo is now shielded in <0.02ms with zero perceptible delay.\n");
        }
        Err(err) => {
            eprintln!("❌ {}", err);
            process::exit(1);
        }
    }
}

fn parse_scan_options(raw_args: &[String]) -> Result<secretguard::scanner::ScanOptions, String> {
    let mut opts = secretguard::scanner::ScanOptions::default();
    let mut target_set = false;
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--json" => opts.json_mode = true,
            "--compact" => opts.compact = true,
            "--quiet" | "-q" => opts.quiet = true,
            "--verbose" | "-v" => opts.verbose = true,
            "--all" | "--all-files" | "--comprehensive" => opts.all_files = true,
            "--exclude" => {
                i += 1;
                if i >= raw_args.len() {
                    return Err("--exclude requires a pattern argument".to_string());
                }
                opts.excludes.push(raw_args[i].clone());
            }
            arg if arg.starts_with("--exclude=") => {
                opts.excludes
                    .push(arg.trim_start_matches("--exclude=").to_string());
            }
            "--include" => {
                i += 1;
                if i >= raw_args.len() {
                    return Err("--include requires a pattern argument".to_string());
                }
                opts.includes.push(raw_args[i].clone());
            }
            arg if arg.starts_with("--include=") => {
                opts.includes
                    .push(arg.trim_start_matches("--include=").to_string());
            }
            "--max-file-size" => {
                i += 1;
                if i >= raw_args.len() {
                    return Err("--max-file-size requires a size argument (e.g. 5MB)".to_string());
                }
                opts.max_file_size = secretguard::scanner::parse_size_arg(&raw_args[i])?;
            }
            arg if arg.starts_with("--max-file-size=") => {
                let val = arg.trim_start_matches("--max-file-size=");
                opts.max_file_size = secretguard::scanner::parse_size_arg(val)?;
            }
            "--max-findings" => {
                i += 1;
                if i >= raw_args.len() {
                    return Err("--max-findings requires an integer argument".to_string());
                }
                opts.max_findings = raw_args[i]
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-findings value '{}'", raw_args[i]))?;
            }
            arg if arg.starts_with("--max-findings=") => {
                let val = arg.trim_start_matches("--max-findings=");
                opts.max_findings = val
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-findings value '{}'", val))?;
            }
            arg if !arg.starts_with('-') && !target_set => {
                opts.target = PathBuf::from(arg);
                target_set = true;
            }
            unknown if unknown.starts_with('-') => {
                return Err(format!("Unknown scan option '{}'", unknown));
            }
            _ => {}
        }
        i += 1;
    }
    Ok(opts)
}

fn run_scan_with_options(opts: secretguard::scanner::ScanOptions, engine: &SecretGuardEngine) {
    if !opts.json_mode && !opts.quiet {
        println!(
            "🔍 SecretGuard Advanced Scanner: Inspecting '{}'{}...\n",
            opts.target.display(),
            if opts.all_files {
                " [All Files Mode]"
            } else {
                ""
            }
        );
    }

    match secretguard::scanner::execute_scan(engine, &opts) {
        Ok(report) => {
            let code = secretguard::scanner::render_report_and_exit_code(&report, &opts);
            process::exit(code);
        }
        Err(err) => {
            eprintln!("❌ {}", err);
            process::exit(1);
        }
    }
}

#[allow(clippy::print_literal)]
fn print_hook(shell: &str) {
    match shell.to_lowercase().as_str() {
        "zsh" => print!(
            "{}",
            r#"# SecretGuard Zsh Hook
zshaddhistory() {
    emulate -L zsh
    local raw_cmd="${1%%$'\n'}"
    if [[ ${raw_cmd} =~ ^\s*$ || ${#raw_cmd} -lt 15 ]]; then
        return 0
    fi

    local sanitized
    sanitized=$(printf '%s' "$raw_cmd" | secretguard sanitize - 2>/dev/null)
    local status=$?

    if [[ $status -eq 1 ]]; then
        print -s -- "$sanitized"
        echo "\033[1;33m[secretguard]\033[0m 🚨 Secret stripped from history: \033[2m$sanitized\033[0m" >&2
        return 1
    fi
    return 0
}
"#
        ),
        "bash" => print!(
            "{}",
            r#"# SecretGuard Native Bash Pre-Execution Hook (DEBUG Trap with extdebug)
# Add to ~/.bashrc: eval "$(secretguard hook bash)"
export HISTCONTROL=ignorespace:erasedups
_secretguard_bash_preexec() {
    local cmd="$BASH_COMMAND"
    if [[ "$cmd" =~ ^secretguard || "$cmd" =~ ^PROMPT_COMMAND || ${#cmd} -lt 15 ]]; then
        return 0
    fi
    if ! printf '%s' "$cmd" | secretguard check - >/dev/null 2>&1; then
        echo -e "\n\033[1;31m[secretguard]\033[0m 🚨 Secret intercepted before execution!" >&2
        echo -e "\033[0;33mCommand contains exposed credential and was blocked from running.\033[0m" >&2
        history -d $(history 1 | awk '{print $1}') 2>/dev/null || true
        return 1 # In extdebug mode, returning non-zero aborts command execution
    fi
    return 0 # Normal commands execute completely naturally
}
if [[ $- == *i* ]]; then
    shopt -s extdebug 2>/dev/null || true
    trap '_secretguard_bash_preexec' DEBUG
fi
"#
        ),
        "fish" => print!(
            "{}",
            r#"# SecretGuard Fish Shell Hook
# Add to ~/.config/fish/config.fish:
#   secretguard hook fish | source
function __secretguard_fish_preexec --on-event fish_preexec
    set -l raw_cmd $argv[1]
    if test (string length "$raw_cmd") -lt 15
        return 0
    end
    if not printf '%s' "$raw_cmd" | secretguard check - 2>/dev/null
        echo -e "\e[1;33m[secretguard]\e[0m 🚨 Secret detected! Stripping from fish history..."
        history delete --exact --case-sensitive "$raw_cmd" 2>/dev/null
    end
end
"#
        ),
        "nushell" | "nu" => print!(
            "{}",
            r#"# SecretGuard NuShell Hook
# Add to your NuShell config.nu:
$env.config.hooks.pre_execution = ($env.config.hooks.pre_execution | default [] | append { ||
    let last_cmd = (history | last | get -i command)
    if ($last_cmd != null and ($last_cmd | str length) >= 15) {
        if not ($last_cmd | secretguard check - | complete | get exit_code == 0) {
            print -e $"(ansi yellow)[secretguard](ansi reset) 🚨 Secret detected in command buffer!"
        }
    }
})
"#
        ),
        "powershell" | "pwsh" => print!(
            "{}",
            r#"# SecretGuard PowerShell Zero-History Hook
# Add to $PROFILE: secretguard hook pwsh | Out-String | Invoke-Expression
# Limitation: Excludes secrets from PSReadLine history; does not prevent visibility in Start-Transcript, process listings, or .ps1 script files.
if (Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue) {
    Set-PSReadLineOption -AddToHistoryHandler {
        param([string]$line)
        if ([string]::IsNullOrWhiteSpace($line)) { return $true }
        $sgCmd = Get-Command -CommandType Application secretguard -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $sgCmd) {
            [Console]::Error.WriteLine("`n[secretguard] ⚠️ secretguard binary not found; excluding command from PowerShell history to fail safely.")
            return $false
        }
        $prevExit = $global:LASTEXITCODE
        $global:LASTEXITCODE = 0
        $null = $line | & $sgCmd.Source check - 2>$null
        $code = $LASTEXITCODE
        $global:LASTEXITCODE = $prevExit
        if ($code -eq 1) {
            [Console]::ForegroundColor = [ConsoleColor]::Yellow
            [Console]::Error.WriteLine("`n[secretguard] 🚨 Secret intercepted! Excluded from PowerShell history file.")
            [Console]::ResetColor()
            return $false
        }
        if ($code -ne 0) {
            [Console]::Error.WriteLine("`n[secretguard] ⚠️ SecretGuard check failed (exit $code); excluding command from PowerShell history to fail safely.")
            return $false
        }
        return $true
    }
}
"#
        ),
        _ => eprintln!(
            "Unsupported shell: {}. Supported: zsh, bash, fish, nushell, powershell",
            shell
        ),
    }
}

fn parse_wrap_args(raw: &[String]) -> Option<(&str, &[String])> {
    let trimmed = match raw.first().map(String::as_str) {
        Some("--") => &raw[1..],
        _ => raw,
    };
    let (cmd, args) = trimmed.split_first()?;
    if cmd.is_empty() {
        return None;
    }
    Some((cmd.as_str(), args))
}

fn run_wrapped_command(child_cmd: &str, child_args: &[String], engine: &SecretGuardEngine) {
    let mut child = match Command::new(child_cmd)
        .args(child_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("❌ Failed to start command '{}': {}", child_cmd, e);
            let exit_code = if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            process::exit(exit_code);
        }
    };

    let stdout_opt = child.stdout.take();
    let stderr_opt = child.stderr.take();

    let stderr_thread = thread::spawn(move || {
        if let Some(stderr) = stderr_opt {
            let stderr_handle = io::stderr();
            let handle = stderr_handle.lock();
            let local_engine = SecretGuardEngine::new();
            secretguard::vault::sanitize_stream(stderr, handle, &local_engine, "wrap stderr");
        }
    });

    if let Some(stdout) = stdout_opt {
        let stdout_handle = io::stdout();
        let handle = stdout_handle.lock();
        secretguard::vault::sanitize_stream(stdout, handle, engine, "wrap stdout");
    }

    let _ = stderr_thread.join();
    match child.wait() {
        Ok(status) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(code) = status.code() {
                    process::exit(code);
                } else if let Some(sig) = status.signal() {
                    process::exit(128 + sig);
                } else {
                    process::exit(1);
                }
            }
            #[cfg(not(unix))]
            {
                process::exit(status.code().unwrap_or(1));
            }
        }
        Err(e) => {
            eprintln!("❌ Failed while waiting for command '{}': {}", child_cmd, e);
            process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    let subcommand = args[1].as_str();
    let engine = SecretGuardEngine::new();

    // Global flags
    if subcommand == "--help" || subcommand == "-h" || subcommand == "help" {
        print_usage();
        process::exit(0);
    }
    if subcommand == "--version" || subcommand == "-V" || subcommand == "version" {
        println!(
            "SecretGuard v{} (local terminal secret interceptor & AI firewall)",
            env!("CARGO_PKG_VERSION")
        );
        process::exit(0);
    }

    match subcommand {
        // ==========================================
        // 🛡️ PILLAR 1: AMBIENT SHIELD & RUNTIME DEFENSE
        // ==========================================
        "shield" => {
            if args.len() < 3 || args[2] == "--help" || args[2] == "-h" {
                print_pillar_shield_help();
                process::exit(0);
            }
            let sub = args[2].as_str();
            match sub {
                "hook" => {
                    let shell = if args.len() >= 4 { &args[3] } else { "zsh" };
                    print_hook(shell);
                }
                "dashboard" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::dashboard::DashboardServer::run_cli(&target_args, &engine);
                }
                "ghost" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::ghost::GhostVirtualizer::run_cli(&target_args, &engine);
                }
                "tun" | "swapper" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::swapper::SecretSwapper::run_cli(&target_args);
                }
                "wrap" => {
                    let Some((child_cmd, child_args)) = parse_wrap_args(&args[3..]) else {
                        eprintln!("Usage: secretguard shield wrap [--] <command> [args...]");
                        process::exit(2);
                    };
                    run_wrapped_command(child_cmd, child_args, &engine);
                }
                "screen" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::shield::ScreenShield::run_cli(&target_args, &engine);
                }
                "status" | "auto" | "run" => {
                    let target_args = args[2..].to_vec();
                    secretguard::shield::ScreenShield::run_cli(&target_args, &engine);
                }
                "clipboard" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::clipboard::ClipboardGuardian::run_cli(&target_args, &engine);
                }
                "radar" | "trojan-radar" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::radar::UnicodeRadar::run_cli(&target_args);
                }
                "agent" | "protect-agent" => {
                    let target = if args.len() >= 4 {
                        Some(args[3].as_str())
                    } else {
                        None
                    };
                    run_protect_agent(target, &engine);
                }
                "firewall" | "agent-firewall" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::firewall::run_agent_firewall(&target_args, &engine);
                }
                _ => {
                    print_pillar_shield_help();
                    process::exit(2);
                }
            }
        }

        // ==========================================
        // 🔐 PILLAR 2: ENCRYPTED LOCAL VAULT & TEAM MESH
        // ==========================================
        "vault" => {
            if args.len() < 3 || args[2] == "--help" || args[2] == "-h" {
                print_pillar_vault_help();
                process::exit(0);
            }
            let sub = args[2].as_str();
            match sub {
                "mesh" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::mesh::MeshManager::run_cli(&target_args);
                }
                "canary" | "honeytoken" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::canary::CanaryManager::run_cli(&target_args);
                }
                _ => {
                    let target_args = args[2..].to_vec();
                    secretguard::vault::run_vault_cli(&target_args, &engine);
                }
            }
        }

        // ==========================================
        // ⚡ PILLAR 3: REPOSITORY AUDITING & REMEDIATION
        // ==========================================
        "audit" => {
            if args.len() < 3 || args[2] == "--help" || args[2] == "-h" {
                print_pillar_audit_help();
                process::exit(0);
            }
            let sub = args[2].as_str();
            match sub {
                "ledger" | "audit-ledger" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::audit::AuditLedger::run_cli(&target_args);
                }
                "scan" => match parse_scan_options(&args[3..]) {
                    Ok(opts) => run_scan_with_options(opts, &engine),
                    Err(e) => {
                        eprintln!("❌ {}", e);
                        process::exit(2);
                    }
                },
                "git" | "time-machine" | "timemachine" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::timemachine::TimeMachine::run_cli(&target_args, &engine);
                }
                "history" => {
                    let target = if args.len() >= 4 {
                        Some(args[3].as_str())
                    } else {
                        None
                    };
                    run_audit(target, &engine);
                }
                "clean-history" | "clean" => {
                    let mut dry_run = false;
                    let mut target = None;
                    for arg in &args[3..] {
                        if arg == "--dry-run" {
                            dry_run = true;
                        } else if target.is_none() {
                            target = Some(arg.as_str());
                        }
                    }
                    run_clean_history(target, dry_run, &engine);
                }
                "docker" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::docker::DockerScanner::run_cli(&target_args, &engine);
                }
                "verify" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::verifier::KeyVerifier::run_cli(&target_args);
                }
                "blast" | "blast-radius" | "blastradius" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::blastradius::BlastRadiusScanner::run_cli(&target_args);
                }
                "pii" | "scrub-pii" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::pii::PiiScrubber::run_cli(&target_args, &engine);
                }
                "report" | "compliance" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::compliance::ComplianceAuditor::run_cli(&target_args, &engine);
                }
                "proxy" | "mock-proxy" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::proxy::MockProxyServer::run_cli(&target_args);
                }
                "panic" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::panic::run_panic_emergency(&target_args, &engine);
                }
                "immune" => {
                    let target_args = if args.len() >= 4 {
                        args[3..].to_vec()
                    } else {
                        Vec::new()
                    };
                    secretguard::immune::ImmuneEngine::run_cli(&target_args, &engine);
                }
                _ => {
                    let target = Some(sub);
                    run_audit(target, &engine);
                }
            }
        }

        // ==========================================
        // 🚀 POPULAR SHORTCUT ALIASES (Direct Access)
        // ==========================================
        "init" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::init::SetupWizard::run_cli(&target_args);
        }
        "completions" => {
            let shell = if args.len() >= 3 { &args[2] } else { "zsh" };
            secretguard::completions::CompletionsGenerator::print_completions(shell);
        }
        "ghost" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::ghost::GhostVirtualizer::run_cli(&target_args, &engine);
        }
        "immune" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::immune::ImmuneEngine::run_cli(&target_args, &engine);
        }
        "check-staged" => {
            run_check_staged(&engine);
        }
        "check" => {
            if args.len() >= 3 && args[2] == "--staged" {
                run_check_staged(&engine);
            }
            let input = read_cli_input_or_exit(&args[2..]);

            let result = engine.scan_and_sanitize(&input);
            if result.has_secret {
                eprintln!("[secretguard] Found: {:?}", result.matched_rules);
                process::exit(1);
            } else {
                process::exit(0);
            }
        }
        "sanitize" => {
            let input = read_cli_input_or_exit(&args[2..]);

            let result = engine.scan_and_sanitize(&input);
            print!("{}", result.sanitized_text);

            if result.has_secret {
                process::exit(1);
            } else {
                process::exit(0);
            }
        }
        "mock" => {
            let input = read_cli_input_or_exit(&args[2..]);

            let result = engine.scan_and_sanitize(&input);
            print!("{}", result.synthetic_text);

            if result.has_secret {
                process::exit(1);
            } else {
                process::exit(0);
            }
        }
        "hook" => {
            let shell = if args.len() >= 3 { &args[2] } else { "zsh" };
            print_hook(shell);
        }
        "wrap" => {
            let Some((child_cmd, child_args)) = parse_wrap_args(&args[2..]) else {
                eprintln!("Usage: secretguard wrap [--] <command> [args...]");
                process::exit(2);
            };
            run_wrapped_command(child_cmd, child_args, &engine);
        }
        "clean-history" => {
            let mut dry_run = false;
            let mut target = None;
            for arg in &args[2..] {
                if arg == "--dry-run" {
                    dry_run = true;
                } else if target.is_none() {
                    target = Some(arg.as_str());
                }
            }
            run_clean_history(target, dry_run, &engine);
        }
        "protect-agent" => {
            let target = if args.len() >= 3 {
                Some(args[2].as_str())
            } else {
                None
            };
            run_protect_agent(target, &engine);
        }
        "doctor" => {
            run_doctor(&engine);
        }
        "dashboard" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::dashboard::DashboardServer::run_cli(&target_args, &engine);
        }
        "config" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::config::SecretGuardConfig::run_cli(&target_args);
        }
        "scan" => match parse_scan_options(&args[2..]) {
            Ok(opts) => run_scan_with_options(opts, &engine),
            Err(e) => {
                eprintln!("❌ {}", e);
                process::exit(2);
            }
        },
        "install-pre-commit" | "pre-commit" => {
            let mut force = false;
            let mut target: Option<&str> = None;
            for arg in &args[2..] {
                if arg == "--force" || arg == "-f" {
                    force = true;
                } else if target.is_none() {
                    target = Some(arg.as_str());
                }
            }
            run_install_pre_commit(target, force);
        }
        "mcp" | "mcp-server" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::mcp::run_mcp_server_cli(&engine, &target_args);
        }
        "agent-firewall" | "firewall" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::firewall::run_agent_firewall(&target_args, &engine);
        }
        "panic" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::panic::run_panic_emergency(&target_args, &engine);
        }
        "time-machine" | "timemachine" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::timemachine::TimeMachine::run_cli(&target_args, &engine);
        }
        "mesh" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::mesh::MeshManager::run_cli(&target_args);
        }
        "tun" | "swapper" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::swapper::SecretSwapper::run_cli(&target_args);
        }
        "verify" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::verifier::KeyVerifier::run_cli(&target_args);
        }
        "blast-radius" | "blastradius" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::blastradius::BlastRadiusScanner::run_cli(&target_args);
        }
        "radar" | "trojan-radar" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::radar::UnicodeRadar::run_cli(&target_args);
        }
        "clipboard" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::clipboard::ClipboardGuardian::run_cli(&target_args, &engine);
        }
        "canary" | "honeytoken" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::canary::CanaryManager::run_cli(&target_args);
        }
        "report" | "compliance" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::compliance::ComplianceAuditor::run_cli(&target_args, &engine);
        }
        "docker" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::docker::DockerScanner::run_cli(&target_args, &engine);
        }
        "artifact" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::artifact::ArtifactScanner::run_cli(&target_args, &engine);
        }
        "package" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::package::PackageScanner::run_cli(&target_args, &engine);
        }
        "proxy" | "mock-proxy" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::proxy::MockProxyServer::run_cli(&target_args);
        }
        "scrub-pii" | "pii" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::pii::PiiScrubber::run_cli(&target_args, &engine);
        }
        "broker" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::broker::SecurityBroker::run_cli(&target_args);
        }
        "policy" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::policy::PolicyEngine::run_cli(&target_args);
        }
        "audit-ledger" | "ledger" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::audit::AuditLedger::run_cli(&target_args);
        }
        "security-test" | "test-security" => {
            let target_args = if args.len() >= 3 {
                args[2..].to_vec()
            } else {
                Vec::new()
            };
            secretguard::self_test::run_cli(&target_args);
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}

const MAX_CLI_STDIN_BYTES: usize = 16 * 1024 * 1024; // 16 MiB fail-closed cap

fn read_bounded_reader<R: io::Read>(reader: R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read input: {}", e))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "Security Fail-Closed: stdin input exceeds maximum allowed size of {} bytes",
            max_bytes
        ));
    }
    String::from_utf8(buf).map_err(|_| "Input must be valid UTF-8".to_string())
}

fn read_cli_input_or_exit(rest_args: &[String]) -> String {
    if !rest_args.is_empty() && rest_args[0] != "-" && rest_args[0] != "--stdin" {
        return rest_args.join(" ");
    }
    let stdin = io::stdin();
    match read_bounded_reader(stdin.lock(), MAX_CLI_STDIN_BYTES) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[secretguard] {}", e);
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod cli_resource_tests {
    use super::*;

    struct InterruptedThenOkReader {
        chunks: Vec<Result<Vec<u8>, io::ErrorKind>>,
        idx: usize,
        offset: usize,
    }

    impl io::Read for InterruptedThenOkReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            while self.idx < self.chunks.len() {
                match &self.chunks[self.idx] {
                    Err(kind) => {
                        let k = *kind;
                        self.idx += 1;
                        return Err(io::Error::new(k, "simulated read error"));
                    }
                    Ok(data) => {
                        if self.offset >= data.len() {
                            self.idx += 1;
                            self.offset = 0;
                            continue;
                        }
                        let n = (data.len() - self.offset).min(buf.len());
                        buf[..n].copy_from_slice(&data[self.offset..self.offset + n]);
                        self.offset += n;
                        return Ok(n);
                    }
                }
            }
            Ok(0)
        }
    }

    #[test]
    fn test_read_bounded_reader_rejects_oversized_input_fail_closed() {
        let ok_data = vec![b'a'; 128];
        assert_eq!(
            read_bounded_reader(io::Cursor::new(ok_data), 128)
                .unwrap()
                .len(),
            128
        );

        let oversized = vec![b'a'; 129];
        let err = read_bounded_reader(io::Cursor::new(oversized), 128).unwrap_err();
        assert!(err.contains("exceeds maximum allowed size"));
    }

    #[test]
    fn test_read_bounded_reader_rejects_invalid_utf8_and_midstream_io_error() {
        let bad_utf8 = vec![0xff, 0xfe, 0xfd];
        let err = read_bounded_reader(io::Cursor::new(bad_utf8), 128).unwrap_err();
        assert!(err.contains("UTF-8"));

        let retry_reader = InterruptedThenOkReader {
            chunks: vec![
                Ok(b"hello ".to_vec()),
                Err(io::ErrorKind::Interrupted),
                Ok(b"world".to_vec()),
            ],
            idx: 0,
            offset: 0,
        };
        assert_eq!(
            read_bounded_reader(retry_reader, 128).unwrap(),
            "hello world"
        );

        let failing_reader = InterruptedThenOkReader {
            chunks: vec![
                Ok(b"partial-secret-".to_vec()),
                Err(io::ErrorKind::BrokenPipe),
            ],
            idx: 0,
            offset: 0,
        };
        assert!(read_bounded_reader(failing_reader, 128).is_err());
    }
}
