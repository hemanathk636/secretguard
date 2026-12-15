use secretguard::clipboard::ClipboardGuardian;
use secretguard::SecretGuardEngine;

#[test]
fn test_clipboard_payload_sanitizer() {
    let engine = SecretGuardEngine::new();

    let safe_text = "npm install express";
    let (is_leak, sanitized) = ClipboardGuardian::sanitize_clipboard_payload(safe_text, &engine);
    assert!(!is_leak);
    assert_eq!(sanitized, safe_text);

    let exposed_token = format!(
        "export OPENAI_API_KEY={}{}",
        "sk-proj-", "1234567890abcdef1234567890abcdef1234567890"
    );
    let (detected, scrubbed) =
        ClipboardGuardian::sanitize_clipboard_payload(&exposed_token, &engine);
    assert!(detected);
    assert!(scrubbed.contains("[REDACTED]"));
    assert!(!scrubbed.contains("1234567890abcdef"));
}

#[test]
fn test_clipboard_bounded_command_missing_timeout_and_size_limit() {
    use secretguard::clipboard::{run_clipboard_command_bounded, ClipboardCmdError};
    use std::time::Duration;

    // 1. Missing binary returns NotFound
    let err_missing = run_clipboard_command_bounded(
        "secretguard_nonexistent_clipboard_tool_xyz",
        &[],
        Duration::from_millis(200),
        1024,
    )
    .unwrap_err();
    assert!(matches!(err_missing, ClipboardCmdError::NotFound(_)));

    // 2. Hanging child process is terminated at timeout
    #[cfg(windows)]
    let timeout_res = run_clipboard_command_bounded(
        "powershell",
        &["-NoProfile", "-Command", "Start-Sleep -Seconds 5"],
        Duration::from_millis(150),
        1024,
    );
    #[cfg(not(windows))]
    let timeout_res =
        run_clipboard_command_bounded("sleep", &["5"], Duration::from_millis(150), 1024);
    assert!(matches!(timeout_res, Err(ClipboardCmdError::Timeout(_))));

    // 3. Oversized stdout is rejected at max_bytes
    #[cfg(windows)]
    let large_res = run_clipboard_command_bounded(
        "powershell",
        &["-NoProfile", "-Command", "'A' * 2048"],
        Duration::from_secs(2),
        512,
    );
    #[cfg(not(windows))]
    let large_res =
        run_clipboard_command_bounded("printf", &["%02048d", "0"], Duration::from_secs(2), 512);
    assert!(matches!(
        large_res,
        Err(ClipboardCmdError::TooLarge { max_bytes: 512 })
    ));
}

#[test]
fn test_clipboard_prompt_completion_and_unix_process_group_cleanup() {
    use secretguard::clipboard::run_clipboard_command_bounded;
    #[cfg(unix)]
    use secretguard::clipboard::ClipboardCmdError;
    use std::time::{Duration, Instant};

    // 1. Prompt completion well below the 2-second timeout
    let start = Instant::now();
    #[cfg(windows)]
    let ok = {
        let comspec =
            std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string());
        run_clipboard_command_bounded(
            &comspec,
            &["/C", "echo", "clean-clipboard"],
            Duration::from_secs(2),
            4096,
        )
    };
    #[cfg(not(windows))]
    let ok =
        run_clipboard_command_bounded("printf", &["clean-clipboard"], Duration::from_secs(2), 4096);
    assert!(
        ok.is_ok(),
        "prompt clipboard command must succeed: {:?}",
        ok
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "prompt command should finish quickly without hitting 2s timeout"
    );

    // 2. Unix descendant process-group cleanup on timeout (no surviving forked child holding pipes)
    #[cfg(unix)]
    {
        let start_to = Instant::now();
        let res = run_clipboard_command_bounded(
            "sh",
            &["-c", "sleep 30 & wait"],
            Duration::from_millis(150),
            1024,
        );
        assert!(matches!(res, Err(ClipboardCmdError::Timeout(_))));
        assert!(
            start_to.elapsed() < Duration::from_secs(1),
            "process-group kill must reap child + descendant promptly without hanging"
        );
    }
}

#[test]
fn test_clipboard_fork_and_parent_exit_with_surviving_pipe_descendant() {
    #[cfg(unix)]
    {
        use secretguard::clipboard::{run_clipboard_command_bounded, ClipboardCmdError};
        use std::time::{Duration, Instant};

        // Parent forks a background descendant that inherits stdout/stderr and exits 0 immediately.
        // Without deadline-bounded pipe reading + process-group kill, joining reader threads would hang for 30s.
        let start = Instant::now();
        let res = run_clipboard_command_bounded(
            "sh",
            &["-c", "sleep 30 & exit 0"],
            Duration::from_millis(150),
            1024,
        );
        assert!(matches!(res, Err(ClipboardCmdError::Timeout(_))));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "must enforce bounded deadline and reap forked descendant even after parent exits 0"
        );
    }
}
