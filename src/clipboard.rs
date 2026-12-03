use crate::SecretGuardEngine;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const CLIPBOARD_CMD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024; // 1 MiB cap

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClipboardStatus {
    pub monitored: bool,
    pub secrets_intercepted: usize,
    pub last_cleared: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardCmdError {
    NotFound(String),
    Timeout(String),
    TooLarge { max_bytes: usize },
    Failed(String),
}

impl std::fmt::Display for ClipboardCmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipboardCmdError::NotFound(p) => write!(f, "Clipboard utility '{}' not found", p),
            ClipboardCmdError::Timeout(p) => write!(f, "Clipboard utility '{}' timed out", p),
            ClipboardCmdError::TooLarge { max_bytes } => {
                write!(f, "Clipboard payload exceeded {} bytes limit", max_bytes)
            }
            ClipboardCmdError::Failed(msg) => write!(f, "{}", msg),
        }
    }
}

pub fn run_clipboard_command_bounded(
    prog: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, ClipboardCmdError> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ClipboardCmdError::NotFound(prog.to_string())
        } else {
            ClipboardCmdError::Failed(format!("Failed to spawn '{}': {}", prog, e))
        }
    })?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| ClipboardCmdError::Failed("Missing child stdout".to_string()))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| ClipboardCmdError::Failed("Missing child stderr".to_string()))?;

    let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel(1);
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = (&mut stdout_pipe)
            .take((max_bytes.saturating_add(1)) as u64)
            .read_to_end(&mut buf)
            .map(|_| buf);
        let _ = stdout_tx.send(res);
    });
    let (stderr_tx, stderr_rx) = std::sync::mpsc::sync_channel(1);
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr_pipe).take(4096).read_to_end(&mut buf);
        let _ = stderr_tx.send(buf);
    });

    #[cfg(unix)]
    let child_pid = child.id();
    let kill_process_group = || {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(child_pid as libc::pid_t), libc::SIGKILL);
        }
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_group();
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ClipboardCmdError::Timeout(prog.to_string()));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                kill_process_group();
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(ClipboardCmdError::Failed(format!(
                    "Failed waiting for '{}': {}",
                    prog, e
                )));
            }
        }
    };

    // Enforce the same overall deadline on pipe reading so a forked descendant that
    // inherited stdout/stderr cannot block thread joining after the parent exits.
    let remaining_stdout = deadline.saturating_duration_since(Instant::now());
    let stdout_bytes = match stdout_rx.recv_timeout(remaining_stdout) {
        Ok(res) => {
            let _ = stdout_handle.join();
            res.map_err(|e| ClipboardCmdError::Failed(format!("Clipboard read error: {}", e)))?
        }
        Err(_) => {
            kill_process_group();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(ClipboardCmdError::Timeout(prog.to_string()));
        }
    };

    let remaining_stderr = deadline.saturating_duration_since(Instant::now());
    let stderr_bytes = match stderr_rx.recv_timeout(remaining_stderr) {
        Ok(buf) => {
            let _ = stderr_handle.join();
            buf
        }
        Err(_) => {
            kill_process_group();
            let _ = stderr_handle.join();
            return Err(ClipboardCmdError::Timeout(prog.to_string()));
        }
    };

    if stdout_bytes.len() > max_bytes {
        return Err(ClipboardCmdError::TooLarge { max_bytes });
    }

    if !status.success() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(ClipboardCmdError::Failed(if err_msg.is_empty() {
            format!("'{}' exited with status {}", prog, status)
        } else {
            format!("'{}' failed: {}", prog, err_msg)
        }));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).trim().to_string())
}

#[derive(Default)]
pub struct ClipboardGuardian;

impl ClipboardGuardian {
    pub fn new() -> Self {
        Self
    }

    /// Simulates inspecting clipboard text and wiping if high-risk secret is detected
    pub fn sanitize_clipboard_payload(text: &str, engine: &SecretGuardEngine) -> (bool, String) {
        let res = engine.scan_and_sanitize(text);
        if res.has_secret {
            (true, res.sanitized_text)
        } else {
            (false, text.to_string())
        }
    }

    /// Read text from OS clipboard with explicit error reporting when unavailable.
    #[cfg(target_os = "windows")]
    pub fn try_get_system_clipboard() -> Result<Option<String>, String> {
        let text = run_clipboard_command_bounded(
            "powershell",
            &["-NoProfile", "-Command", "Get-Clipboard"],
            CLIPBOARD_CMD_TIMEOUT,
            MAX_CLIPBOARD_BYTES,
        )
        .map_err(|e| e.to_string())?;
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(text))
        }
    }

    #[cfg(target_os = "macos")]
    pub fn try_get_system_clipboard() -> Result<Option<String>, String> {
        let text = run_clipboard_command_bounded(
            "pbpaste",
            &[],
            CLIPBOARD_CMD_TIMEOUT,
            MAX_CLIPBOARD_BYTES,
        )
        .map_err(|e| e.to_string())?;
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(text))
        }
    }

    #[cfg(target_os = "linux")]
    pub fn try_get_system_clipboard() -> Result<Option<String>, String> {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let candidates: Vec<(&str, &[&str])> = if has_wayland && !has_x11 {
            vec![
                ("wl-paste", &["--no-newline"]),
                ("xclip", &["-o", "-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--output"]),
            ]
        } else if has_x11 && !has_wayland {
            vec![
                ("xclip", &["-o", "-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--output"]),
                ("wl-paste", &["--no-newline"]),
            ]
        } else {
            vec![
                ("wl-paste", &["--no-newline"]),
                ("xclip", &["-o", "-selection", "clipboard"]),
                ("xsel", &["--clipboard", "--output"]),
            ]
        };

        let mut not_found_count = 0usize;
        let mut last_err = String::new();
        for (prog, args) in &candidates {
            match run_clipboard_command_bounded(
                prog,
                args,
                CLIPBOARD_CMD_TIMEOUT,
                MAX_CLIPBOARD_BYTES,
            ) {
                Ok(text) => {
                    if text.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(text));
                }
                Err(ClipboardCmdError::NotFound(_)) => {
                    not_found_count += 1;
                }
                Err(ClipboardCmdError::Failed(msg))
                    if *prog == "wl-paste" && msg.contains("Nothing is copied") =>
                {
                    return Ok(None);
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        if not_found_count == candidates.len() {
            Err(
                "No supported Linux clipboard utility found (install wl-clipboard, xclip, or xsel)"
                    .to_string(),
            )
        } else if !last_err.is_empty() {
            Err(last_err)
        } else {
            Err("Unable to read Linux system clipboard".to_string())
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    pub fn try_get_system_clipboard() -> Result<Option<String>, String> {
        Err("Clipboard inspection is unsupported on this OS".to_string())
    }

    /// Read text from OS clipboard
    pub fn get_system_clipboard() -> Option<String> {
        Self::try_get_system_clipboard().ok().flatten()
    }

    /// Clear OS clipboard with explicit error reporting when unavailable.
    #[cfg(target_os = "windows")]
    pub fn try_clear_system_clipboard() -> Result<(), String> {
        run_clipboard_command_bounded(
            "powershell",
            &["-NoProfile", "-Command", "Set-Clipboard -Value ''"],
            CLIPBOARD_CMD_TIMEOUT,
            4096,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    #[cfg(target_os = "macos")]
    pub fn try_clear_system_clipboard() -> Result<(), String> {
        run_clipboard_command_bounded("pbcopy", &[], CLIPBOARD_CMD_TIMEOUT, 4096)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[cfg(target_os = "linux")]
    pub fn try_clear_system_clipboard() -> Result<(), String> {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        // Prefer non-forking clear tools (`wl-copy --clear`, `xsel --clipboard --clear`) before `xclip -i`
        let candidates: Vec<(&str, &[&str])> = if has_wayland && !has_x11 {
            vec![
                ("wl-copy", &["--clear"]),
                ("xsel", &["--clipboard", "--clear"]),
                ("xclip", &["-i", "-selection", "clipboard"]),
            ]
        } else if has_x11 && !has_wayland {
            vec![
                ("xsel", &["--clipboard", "--clear"]),
                ("xclip", &["-i", "-selection", "clipboard"]),
                ("wl-copy", &["--clear"]),
            ]
        } else {
            vec![
                ("wl-copy", &["--clear"]),
                ("xsel", &["--clipboard", "--clear"]),
                ("xclip", &["-i", "-selection", "clipboard"]),
            ]
        };

        let mut not_found_count = 0usize;
        let mut last_err = String::new();
        for (prog, args) in &candidates {
            match run_clipboard_command_bounded(prog, args, CLIPBOARD_CMD_TIMEOUT, 4096) {
                Ok(_) => return Ok(()),
                Err(ClipboardCmdError::NotFound(_)) => {
                    not_found_count += 1;
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        if not_found_count == candidates.len() {
            Err(
                "No supported Linux clipboard utility found (install wl-clipboard, xclip, or xsel)"
                    .to_string(),
            )
        } else if !last_err.is_empty() {
            Err(last_err)
        } else {
            Err("Unable to clear Linux system clipboard".to_string())
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    pub fn try_clear_system_clipboard() -> Result<(), String> {
        Err("Clipboard clearing is unsupported on this OS".to_string())
    }

    /// Clear OS clipboard
    pub fn clear_system_clipboard() {
        let _ = Self::try_clear_system_clipboard();
    }

    /// CLI Handler for `secretguard clipboard`
    pub fn run_cli(args: &[String], engine: &SecretGuardEngine) {
        if !args.is_empty() && (args[0] == "--help" || args[0] == "-h") {
            eprintln!(
                r#"secretguard clipboard - OS Clipboard Privacy Guardian

USAGE:
    secretguard clipboard watch [--timeout 30]   Monitors OS clipboard and wipes secrets after N seconds
    secretguard clipboard clean                  Instantly scans and purges any secret currently on clipboard
"#
            );
            return;
        }

        let subcommand = if !args.is_empty() {
            args[0].as_str()
        } else {
            "clean"
        };

        match subcommand {
            "clean" => {
                println!("📋 Inspecting OS clipboard...");
                match Self::try_get_system_clipboard() {
                    Ok(Some(text)) => {
                        let (detected, sanitized) = Self::sanitize_clipboard_payload(&text, engine);
                        if detected {
                            if let Err(e) = Self::try_clear_system_clipboard() {
                                eprintln!(
                                    "🚨 Exposed secret detected on clipboard, but failed to clear clipboard: {}",
                                    e
                                );
                                std::process::exit(1);
                            }
                            println!("🚨 Exposed secret detected on clipboard!");
                            println!(
                                "🧹 Clipboard wiped cleanly. Sanitized value was: \x1b[33m{}\x1b[0m",
                                sanitized
                            );
                        } else {
                            println!("✅ OS clipboard is clean. Zero secrets exposed.");
                        }
                    }
                    Ok(None) => {
                        println!("ℹ️ Clipboard is empty.");
                    }
                    Err(e) => {
                        eprintln!("❌ Unable to access OS clipboard: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            "watch" => {
                let timeout_secs: u64 = if args.len() >= 3 && args[1] == "--timeout" {
                    args[2].parse().unwrap_or(30)
                } else {
                    30
                };

                println!(
                    "🛡️ Clipboard Privacy Guardian running (Self-destruct timer: {}s)...",
                    timeout_secs
                );
                println!("Press Ctrl+C to stop.");

                let mut last_seen = String::new();
                loop {
                    match Self::try_get_system_clipboard() {
                        Ok(Some(text)) => {
                            if text != last_seen && !text.is_empty() {
                                last_seen = text.clone();
                                let (has_secret, _) =
                                    Self::sanitize_clipboard_payload(&text, engine);
                                if has_secret {
                                    println!(
                                        "🚨 Secret copied to clipboard! Starting {}s countdown before purge...",
                                        timeout_secs
                                    );
                                    thread::sleep(Duration::from_secs(timeout_secs));
                                    if let Err(e) = Self::try_clear_system_clipboard() {
                                        eprintln!("❌ Failed to purge clipboard: {}", e);
                                    } else {
                                        println!(
                                            "🧹 Clipboard auto-purged by SecretGuard Guardian."
                                        );
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!("❌ Unable to access OS clipboard: {}", e);
                            std::process::exit(1);
                        }
                    }
                    thread::sleep(Duration::from_millis(500));
                }
            }
            _ => {
                eprintln!(
                    "Unknown subcommand: {}. Use 'clean' or 'watch'.",
                    subcommand
                );
                std::process::exit(2);
            }
        }
    }
}
