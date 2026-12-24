use std::io::Write;
use std::process::{Command, Stdio};

fn sg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_secretguard")
}

fn echo_cmd(msg: &str) -> (&'static str, Vec<String>) {
    if cfg!(windows) {
        ("cmd", vec!["/C".into(), format!("echo {}", msg)])
    } else {
        ("sh", vec!["-c".into(), format!("echo '{}'", msg)])
    }
}

fn exit_code_cmd(code: i32) -> (&'static str, Vec<String>) {
    if cfg!(windows) {
        ("cmd", vec!["/C".into(), format!("exit {}", code)])
    } else {
        ("sh", vec!["-c".into(), format!("exit {}", code)])
    }
}

#[test]
fn test_wrap_strips_double_dash_and_redacts_output() {
    let fake_key = format!("{}{}", "sk-proj-", "FakeCliRelTest99887766554433221100");
    let (cmd, args) = echo_cmd(&format!("OUT:{}", fake_key));

    let out = Command::new(sg_bin())
        .arg("wrap")
        .arg("--")
        .arg(cmd)
        .args(&args)
        .output()
        .expect("failed to execute secretguard wrap --");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("FakeCliRelTest99887766554433221100"),
        "secret leaked in stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("[REDACTED]"),
        "expected [REDACTED] in stdout: {}",
        stdout
    );
    assert!(
        !stderr.contains("panicked at"),
        "unexpected panic: {}",
        stderr
    );
}

#[test]
fn test_shield_wrap_strips_double_dash_and_redacts_output() {
    let fake_key = format!("{}{}", "sk-proj-", "FakeShieldWrap99887766554433221100");
    let (cmd, args) = echo_cmd(&format!("OUT:{}", fake_key));

    let out = Command::new(sg_bin())
        .args(["shield", "wrap", "--"])
        .arg(cmd)
        .args(&args)
        .output()
        .expect("failed to execute secretguard shield wrap --");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("FakeShieldWrap99887766554433221100"),
        "secret leaked in stdout: {}",
        stdout
    );
    assert!(
        stdout.contains("[REDACTED]"),
        "expected [REDACTED] in stdout: {}",
        stdout
    );
    assert!(
        !stderr.contains("panicked at"),
        "unexpected panic: {}",
        stderr
    );
}

#[test]
fn test_wrap_missing_command_exits_2() {
    for argv in [
        vec!["wrap"],
        vec!["wrap", "--"],
        vec!["shield", "wrap"],
        vec!["shield", "wrap", "--"],
    ] {
        let out = Command::new(sg_bin())
            .args(&argv)
            .output()
            .expect("failed to run secretguard");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "argv={:?} stderr={}",
            argv,
            stderr
        );
        assert!(
            stderr.contains("Usage:"),
            "argv={:?} stderr={}",
            argv,
            stderr
        );
        assert!(
            !stderr.contains("panicked at"),
            "argv={:?} stderr={}",
            argv,
            stderr
        );
    }
}

#[test]
fn test_wrap_invalid_command_exits_gracefully_without_panic() {
    let missing_bin = "secretguard_nonexistent_cmd_xyz_987654";
    for argv in [
        vec!["wrap", missing_bin],
        vec!["wrap", "--", missing_bin],
        vec!["shield", "wrap", "--", missing_bin],
    ] {
        let out = Command::new(sg_bin())
            .args(&argv)
            .output()
            .expect("failed to run secretguard");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(127),
            "argv={:?} stderr={}",
            argv,
            stderr
        );
        assert!(
            !stderr.contains("panicked at"),
            "unexpected panic for {:?}: {}",
            argv,
            stderr
        );
        assert!(
            stderr.contains("Failed to start command"),
            "argv={:?} stderr={}",
            argv,
            stderr
        );
    }
}

#[test]
fn test_wrap_preserves_child_exit_code() {
    let (cmd, args) = exit_code_cmd(7);
    let out = Command::new(sg_bin())
        .args(["wrap", "--"])
        .arg(cmd)
        .args(&args)
        .output()
        .expect("failed to run secretguard wrap");

    assert_eq!(
        out.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("{}_{}_{:x}", prefix, std::process::id(), nanos));
        std::fs::create_dir_all(&path).expect("failed to create temp test directory");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_mcp_server_alias_starts_real_jsonrpc_stdio() {
    let temp_home = TempDirGuard::new("sg_cli_mcp_test");
    let sg_dir = temp_home.0.join(".secretguard");
    std::fs::create_dir_all(&sg_dir).expect("failed to create isolated SECRETGUARD_DIR");

    let mut child = Command::new(sg_bin())
        .arg("mcp-server")
        .env("SECRETGUARD_DIR", &sg_dir)
        .env("HOME", &temp_home.0)
        .env("USERPROFILE", &temp_home.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn secretguard mcp-server");

    let requests = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli-rel-test\",\"version\":\"1.0\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
    );

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(requests.as_bytes())
            .expect("failed to write JSON-RPC requests");
    }

    let out = child
        .wait_with_output()
        .expect("failed to wait for mcp-server");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "mcp-server failed: status={:?} stderr={}",
        out.status,
        stderr
    );
    assert!(
        !stderr.contains("USAGE:"),
        "mcp-server fell back to usage help: {}",
        stderr
    );
    assert!(
        stdout.contains("\"jsonrpc\":\"2.0\""),
        "expected JSON-RPC response, got: {}",
        stdout
    );
    assert!(
        stdout.contains("\"id\":1"),
        "expected initialize response id=1, got: {}",
        stdout
    );
    assert!(
        stdout.contains("serverInfo"),
        "expected serverInfo in initialize response, got: {}",
        stdout
    );
    assert!(
        stdout.contains("\"id\":2"),
        "expected tools/list response id=2, got: {}",
        stdout
    );
    assert!(
        stdout.contains("\"tools\""),
        "expected tools array in tools/list response, got: {}",
        stdout
    );
}

#[test]
fn test_vault_help_matches_supported_subcommands() {
    let out = Command::new(sg_bin())
        .args(["vault", "--help"])
        .output()
        .expect("failed to run secretguard vault --help");

    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("\n    init "),
        "vault --help must not advertise unsupported init: {}",
        stderr
    );
    assert!(
        stderr.contains("delete <KEY> | rm <KEY>"),
        "vault --help should list delete|rm: {}",
        stderr
    );
    assert!(
        stderr.contains("set <KEY> [VALUE]"),
        "vault --help should list set: {}",
        stderr
    );
    assert!(
        stderr.contains("list"),
        "vault --help should list list: {}",
        stderr
    );

    let init_out = Command::new(sg_bin())
        .args(["vault", "init"])
        .output()
        .expect("failed to run secretguard vault init");
    assert_eq!(init_out.status.code(), Some(2));
}

#[test]
fn test_wrap_redacts_stderr_non_utf8_and_multiline_pem() {
    let fake_key = format!("{}{}", "sk-proj-", "WrapStreamStdErr99887766554433221100");
    let pem_header = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let pem_footer = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let out = if cfg!(windows) {
        let ps_script = format!(
            "$s=[Console]::OpenStandardOutput(); $b=[byte[]](0xFF,0xFE); $s.Write($b,0,2); \
             $t=\"OUT:{0}`n{1}`nMIIEowIBAAKCAQEA`n{2}`n\"; \
             $tb=[Text.Encoding]::UTF8.GetBytes($t); $s.Write($tb,0,$tb.Length); $s.Flush(); \
             [Console]::Error.WriteLine(\"ERR:{0}\")",
            fake_key, pem_header, pem_footer
        );
        Command::new(sg_bin())
            .args([
                "wrap",
                "--",
                "powershell",
                "-NoProfile",
                "-Command",
                &ps_script,
            ])
            .output()
            .expect("failed to run secretguard wrap stream test on windows")
    } else {
        let script = format!(
            "printf '\\377\\376OUT:%s\\n%s\\nMIIEowIBAAKCAQEA\\n%s\\n' '{}' '{}' '{}'; printf 'ERR:%s\\n' '{}' >&2",
            fake_key, pem_header, pem_footer, fake_key
        );
        Command::new(sg_bin())
            .args(["wrap", "--", "sh", "-c", &script])
            .output()
            .expect("failed to run secretguard wrap stream test on unix")
    };

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("WrapStreamStdErr99887766554433221100"),
        "stdout leaked secret: {}",
        stdout
    );
    assert!(
        !stderr.contains("WrapStreamStdErr99887766554433221100"),
        "stderr leaked secret: {}",
        stderr
    );
    assert!(
        stdout.contains("[REDACTED]"),
        "stdout missing redaction: {}",
        stdout
    );
    assert!(
        stderr.contains("[REDACTED]"),
        "stderr missing redaction: {}",
        stderr
    );
    assert!(
        !stdout.contains("MIIEowIBAAKCAQEA"),
        "multiline PEM body leaked: {}",
        stdout
    );
}

#[test]
fn test_wrap_redacts_giant_newline_free_output_bounded_chunks() {
    let fake_key = format!("{}{}", "sk-proj-", "GiantLineNoNewline9876543210abcdef12");
    let out = if cfg!(windows) {
        let ps_script = format!(
            "$p='A'*40000; [Console]::Out.Write($p + ' ' + '{}' + ' ' + $p)",
            fake_key
        );
        Command::new(sg_bin())
            .args([
                "wrap",
                "--",
                "powershell",
                "-NoProfile",
                "-Command",
                &ps_script,
            ])
            .output()
            .expect("failed to run giant newline-free wrap test on windows")
    } else {
        let script = format!(
            "python3 -c \"import sys; p='A'*40000; sys.stdout.write(p+' '+'{}'+' '+p)\"",
            fake_key
        );
        Command::new(sg_bin())
            .args(["wrap", "--", "sh", "-c", &script])
            .output()
            .expect("failed to run giant newline-free wrap test on unix")
    };

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("GiantLineNoNewline9876543210abcdef12"),
        "secret leaked in giant newline-free output"
    );
    assert!(
        stdout.contains("[REDACTED]"),
        "expected [REDACTED] in giant newline-free output"
    );
}

#[test]
fn test_vault_no_args_usage_mentions_allow_env_injection() {
    let out = Command::new(sg_bin())
        .arg("vault")
        .output()
        .expect("failed to run secretguard vault with no args");

    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--allow-env-injection"),
        "vault no-args usage missing --allow-env-injection: {}",
        stderr
    );
    assert!(
        stderr.contains("not process isolation"),
        "vault no-args usage should clarify environment injection vs process isolation: {}",
        stderr
    );
}

#[test]
fn test_sanitize_stream_skips_flush_final_after_write_error() {
    struct FailingWriter {
        write_calls: usize,
    }
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            self.write_calls += 1;
            Err(std::io::Error::other("simulated fatal sink error"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let engine = secretguard::SecretGuardEngine::new();
    let payload = vec![b'A'; 20_000];
    let mut writer = FailingWriter { write_calls: 0 };
    secretguard::vault::sanitize_stream(
        std::io::Cursor::new(payload),
        &mut writer,
        &engine,
        "test",
    );
    assert_eq!(
        writer.write_calls, 1,
        "flush_final must not write again after a fatal write error"
    );
}
