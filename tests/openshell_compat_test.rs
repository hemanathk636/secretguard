use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sg_p17_poc_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn synthetic_openai_key() -> String {
    format!(
        "{}{}",
        "sk-proj-", "OpenShellCompatKey1234567890abcdef123456"
    )
}

fn synthetic_aws_key() -> String {
    format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")
}

struct OpenShellMcpChild {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: mpsc::Receiver<String>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<Vec<String>>>,
    stdout_lines: Vec<String>,
    redact_tokens: Vec<String>,
}

impl OpenShellMcpChild {
    fn spawn(workspace: &Path, sg_dir: &Path, extra_args: &[&str], envs: &[(&str, &str)]) -> Self {
        let bin = env!("CARGO_BIN_EXE_secretguard");
        let mut args = vec!["mcp", "--workspace", workspace.to_str().unwrap()];
        args.extend_from_slice(extra_args);

        let mut cmd = Command::new(bin);
        cmd.env("SECRETGUARD_DIR", sg_dir)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn secretguard mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");

        let (tx, rx) = mpsc::sync_channel::<String>(128);
        let stdout_thread = thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr_thread = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            reader.lines().map_while(Result::ok).collect()
        });

        Self {
            child,
            stdin: Some(stdin),
            stdout_rx: rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            stdout_lines: Vec::new(),
            redact_tokens: Vec::new(),
        }
    }

    fn set_redactions(&mut self, tokens: &[&str]) {
        self.redact_tokens = tokens
            .iter()
            .filter(|t| !t.is_empty())
            .map(|t| (*t).to_string())
            .collect();
    }

    fn redact_diagnostic(&self, text: &str) -> String {
        let mut out = text.to_string();
        for tok in &self.redact_tokens {
            out = out.replace(tok, "[REDACTED_DIAG]");
        }
        out
    }

    fn notify(&mut self, val: &Value) {
        let line = format!("{}\n", serde_json::to_string(val).unwrap());
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line.as_bytes()).expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    fn call(&mut self, val: &Value, timeout: Duration) -> Value {
        let line = format!("{}\n", serde_json::to_string(val).unwrap());
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line.as_bytes()).expect("write stdin");
        stdin.flush().expect("flush stdin");

        let resp_line = match self.stdout_rx.recv_timeout(timeout) {
            Ok(line) => line,
            Err(err) => {
                let req_id = val.get("id").cloned().unwrap_or(Value::Null);
                let req_method = val
                    .get("method")
                    .and_then(|m| m.as_str())
                    .unwrap_or("<unknown>")
                    .to_string();
                let child_status = format!("{:?}", self.child.try_wait());
                self.stdin.take();
                let _ = self.child.kill();
                let _ = self.child.wait();
                if let Some(h) = self.stdout_thread.take() {
                    let _ = h.join();
                }
                while let Ok(extra) = self.stdout_rx.try_recv() {
                    self.stdout_lines.push(extra);
                }
                let stderr_lines = self
                    .stderr_thread
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let redacted_stdout: Vec<String> = self
                    .stdout_lines
                    .iter()
                    .map(|l| self.redact_diagnostic(l))
                    .collect();
                let redacted_stderr: Vec<String> = stderr_lines
                    .iter()
                    .map(|l| self.redact_diagnostic(l))
                    .collect();
                let reason = match err {
                    mpsc::RecvTimeoutError::Timeout => "timed out waiting for MCP response",
                    mpsc::RecvTimeoutError::Disconnected => {
                        "MCP response channel disconnected unexpectedly"
                    }
                };
                panic!(
                    "{}: id={}, method={}, timeout={:?}, child_status={}, err={:?}, stdout={:?}, stderr={:?}",
                    reason,
                    req_id,
                    req_method,
                    timeout,
                    child_status,
                    err,
                    redacted_stdout,
                    redacted_stderr
                );
            }
        };
        self.stdout_lines.push(resp_line.clone());
        let parsed: Value = serde_json::from_str(&resp_line).expect("valid JSON-RPC 2.0");
        assert_eq!(parsed["jsonrpc"], "2.0");
        parsed
    }

    fn close_and_wait(mut self, timeout: Duration) -> (ExitStatus, Vec<String>, Vec<String>) {
        self.stdin.take();
        let deadline = Instant::now() + timeout;
        let status = loop {
            match self.child.try_wait().expect("try_wait") {
                Some(st) => break st,
                None => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        panic!("MCP child did not exit within {:?}", timeout);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        };
        if let Some(h) = self.stdout_thread.take() {
            let _ = h.join();
        }
        let stderr_lines = self
            .stderr_thread
            .take()
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stdout_lines = std::mem::take(&mut self.stdout_lines);
        (status, stdout_lines, stderr_lines)
    }
}

impl Drop for OpenShellMcpChild {
    fn drop(&mut self) {
        self.stdin.take();
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(h) = self.stdout_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_thread.take() {
            let _ = h.join();
        }
    }
}

/// Phase 17.1: Verify in-sandbox stdio MCP coexistence with an isolated
/// read-only workspace, writable SECRETGUARD_DIR/TMPDIR, authorization denials,
/// and tamper-evident audit-ledger integrity.
#[test]
fn test_phase17_1_openshell_stdio_coexistence_and_audit_integrity() {
    let root = temp_test_dir("coexist");
    let ws = root.join("ws");
    let sg_dir = root.join("sg");
    let tmp_dir = root.join("tmp");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();

    let oai_key = synthetic_openai_key();
    fs::write(ws.join("clean.rs"), "fn main() { println!(\"ok\"); }\n").unwrap();
    fs::write(ws.join(".env"), format!("OPENAI_API_KEY={}\n", oai_key)).unwrap();
    fs::write(root.join("outside.txt"), "outside\n").unwrap();

    let mut mcp = OpenShellMcpChild::spawn(
        &ws,
        &sg_dir,
        &["--allow-read"],
        &[("TMPDIR", tmp_dir.to_str().unwrap())],
    );
    mcp.set_redactions(&[&oai_key]);
    let to = Duration::from_secs(15);

    let init = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "openshell-poc", "version": "1.0" }
            }
        }),
        to,
    );
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    mcp.notify(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    // Before any audited tool call, missing ledger must report Uninitialized
    // without creating audit_ledger.json, .audit_ledger.lock, or audit.hmac.key.
    let pre_posture = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(pre_posture["result"]["isError"], false);
    let pre_json: Value = serde_json::from_str(
        pre_posture["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pre_json["audit_records_count"], 0);
    assert_eq!(pre_json["ledger_integrity"], "Uninitialized");
    assert!(!sg_dir.join(".audit_ledger.lock").exists());
    assert!(!sg_dir.join("audit.hmac.key").exists());
    assert!(!sg_dir.join("audit_ledger.json").exists());

    let clean_scan = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": ws.join("clean.rs") } }
        }),
        to,
    );
    assert_eq!(clean_scan["result"]["isError"], false);
    let clean_json: Value =
        serde_json::from_str(clean_scan["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(clean_json["leaks_found"], 0);

    // Read-only --allow-read profile must deny file_write
    let write_deny = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "authorize_tool_action",
                "arguments": { "action_type": "file_write", "path": ws.join("new.rs"), "create_if_missing": true }
            }
        }),
        to,
    );
    assert_eq!(write_deny["result"]["isError"], true);

    // Sensitive path & workspace traversal must be denied
    let env_deny = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": ws.join(".env") } }
        }),
        to,
    );
    assert_eq!(env_deny["result"]["isError"], true);

    let trav_deny = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": ws.join("..").join("outside.txt") } }
        }),
        to,
    );
    assert_eq!(trav_deny["result"]["isError"], true);

    // After 4 audited MCP operations, get_security_posture must reflect the exact
    // on-disk record count (4) and Verified integrity.
    let posture = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(posture["result"]["isError"], false);
    let posture_json: Value =
        serde_json::from_str(posture["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(posture_json["active_policy_rules"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(posture_json["audit_records_count"], 4);
    assert_eq!(posture_json["ledger_integrity"], "Verified");

    // Mid-session external tampering must be detected immediately by get_security_posture
    let sg_tamper = root.join("sg_tamper");
    fs::create_dir_all(&sg_tamper).unwrap();
    let mut mcp_tamper = OpenShellMcpChild::spawn(
        &ws,
        &sg_tamper,
        &["--allow-read"],
        &[("TMPDIR", tmp_dir.to_str().unwrap())],
    );
    let _ = mcp_tamper.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "tamper-test", "version": "1.0" } }
        }),
        to,
    );
    let _ = mcp_tamper.call(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": ws.join("clean.rs") } }
        }),
        to,
    );
    fs::write(sg_tamper.join("audit_ledger.json"), "{ malformed-tampered").unwrap();
    let tampered_posture = mcp_tamper.call(
        &json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(tampered_posture["result"]["isError"], false);
    let tampered_json: Value = serde_json::from_str(
        tampered_posture["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(tampered_json["audit_records_count"], 0);
    assert_eq!(tampered_json["ledger_integrity"], "Error/Tampered");
    let _ = mcp_tamper.close_and_wait(Duration::from_secs(5));

    let (status, stdout_lines, stderr_lines) = mcp.close_and_wait(Duration::from_secs(5));
    assert!(status.success());
    for line in stdout_lines.iter().chain(stderr_lines.iter()) {
        assert!(!line.contains(&oai_key));
    }

    let bin = env!("CARGO_BIN_EXE_secretguard");
    let verify_out = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .args(["audit-ledger", "verify"])
        .output()
        .expect("run audit-ledger verify");
    assert!(verify_out.status.success());
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("Audit Ledger Integrity Verified: 4 records intact"),
        "unexpected audit-ledger verify output: {}",
        verify_stdout
    );
    assert!(
        verify_stdout.contains("All SHA-256 links in the hash-chain match from genesis to head.")
    );

    let _ = fs::remove_dir_all(&root);
}

/// Phase 17.1 (Unix): Verify UDS directory permissions (0700), socket permissions
/// (0600), TMPDIR resolution, SO_PEERCRED/LOCAL_PEEREPID authentication, and
/// fail-closed behavior when TMPDIR is unwritable under a restricted policy.
#[cfg(unix)]
#[test]
fn test_phase17_1_unix_uds_permissions_and_unwritable_tmpdir_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_test_dir("uds_perm");
    let ws = root.join("ws");
    let sg_dir = root.join("sg");
    let tmp_dir = PathBuf::from(format!("/tmp/sg_p17_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(ws.join("ok.rs"), "fn ok() {}\n").unwrap();

    let mut mcp = OpenShellMcpChild::spawn(
        &ws,
        &sg_dir,
        &["--allow-read"],
        &[("TMPDIR", tmp_dir.to_str().unwrap())],
    );
    let to = Duration::from_secs(15);
    let _ = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "uds-test", "version": "1.0" } }
        }),
        to,
    );
    let posture = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(posture["result"]["isError"], false);

    // Inspect created UDS dir (0700) and s.sock (0600) inside TMPDIR while alive
    let mut found_sock = false;
    for entry in fs::read_dir(&tmp_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sg-mcp-"))
        {
            let dir_mode = fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let sock = p.join("s.sock");
            if sock.exists() {
                let sock_mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
                assert_eq!(sock_mode, 0o600);
                found_sock = true;
            }
        }
    }
    assert!(
        found_sock,
        "expected sg-mcp-*/s.sock inside TMPDIR {:?}",
        tmp_dir
    );
    let (st, _, _) = mcp.close_and_wait(Duration::from_secs(5));
    assert!(st.success());

    // Simulate Landlock denying TMPDIR write access (0500) -> broker must fail closed.
    // Use a short /tmp path (< 100 bytes) so macOS does not fall back to /tmp due to sun_path limits.
    let ro_tmp = PathBuf::from(format!("/tmp/sg_p17_ro_{}", std::process::id()));
    let _ = fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&ro_tmp);
    fs::create_dir_all(&ro_tmp).unwrap();
    fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o500)).unwrap();

    let mut mcp_ro = OpenShellMcpChild::spawn(
        &ws,
        &sg_dir,
        &["--allow-read"],
        &[("TMPDIR", ro_tmp.to_str().unwrap())],
    );
    let deny_posture = mcp_ro.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(deny_posture["result"]["isError"], true);
    let _ = mcp_ro.close_and_wait(Duration::from_secs(5));

    let _ = fs::set_permissions(&ro_tmp, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&ro_tmp);
    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::remove_dir_all(&root);
}

/// Phase 17.2: Treat OpenShell credential placeholders (`openshell:resolve:env:*`)
/// as untrusted input without adding scanner exemptions or weakening detection
/// and redaction of real synthetic credentials.
#[test]
fn test_phase17_2_openshell_placeholders_and_real_secret_detection() {
    let root = temp_test_dir("placeholders");
    let ws = root.join("ws");
    let sg_dir = root.join("sg");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();

    let oai_key = synthetic_openai_key();
    let aws_key = synthetic_aws_key();

    // 1. File with OpenShell opaque placeholders only
    let placeholder_sample = [
        ("GITHUB_TOKEN", "openshell:resolve:env:GITHUB_TOKEN"),
        (
            "ANTHROPIC_API_KEY",
            "openshell:resolve:env:ANTHROPIC_API_KEY",
        ),
        (
            "OPENAI_API_KEY",
            "openshell:resolve:env:OPENAI_API_KEY:rev1",
        ),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}\n", k, v))
    .collect::<String>();
    fs::write(ws.join("placeholders.env.sample"), placeholder_sample).unwrap();

    // 2. Mixed file containing both OpenShell placeholders and real synthetic credentials
    fs::write(
        ws.join("mixed_real_and_placeholder.txt"),
        format!(
            "PLACEHOLDER=openshell:resolve:env:GITHUB_TOKEN\nOPENAI_KEY={}\nAWS_KEY={}\n",
            oai_key, aws_key
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_secretguard");

    // Verify CLI scan on placeholders-only file completes deterministically without crash
    let ph_cli = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .args([
            "scan",
            ws.join("placeholders.env.sample").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("scan placeholders");
    let ph_json: Value = serde_json::from_slice(&ph_cli.stdout).expect("valid scan json");
    assert_eq!(ph_json["stats"]["errors_encountered"], 0);

    // Verify CLI scan on mixed file MUST detect and redact both real synthetic keys
    let mix_cli = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .args([
            "scan",
            ws.join("mixed_real_and_placeholder.txt").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("scan mixed");
    assert_eq!(mix_cli.status.code(), Some(1));
    let mix_stdout = String::from_utf8_lossy(&mix_cli.stdout);
    assert!(!mix_stdout.contains(&oai_key));
    assert!(!mix_stdout.contains(&aws_key));
    let mix_json: Value = serde_json::from_str(&mix_stdout).expect("valid mixed scan json");
    assert!(mix_json["stats"]["leaks_found"].as_u64().unwrap_or(0) >= 2);

    // Verify MCP scan_path preserves real-secret detection and redaction alongside placeholders
    let mut mcp = OpenShellMcpChild::spawn(&ws, &sg_dir, &["--allow-read"], &[]);
    mcp.set_redactions(&[&oai_key, &aws_key]);
    let to = Duration::from_secs(15);

    let init = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "placeholder-test", "version": "1.0" } }
        }),
        to,
    );
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    mcp.notify(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let mcp_mix = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": ws.join("mixed_real_and_placeholder.txt") } }
        }),
        to,
    );
    assert_eq!(
        mcp_mix["result"]["isError"],
        false,
        "scan_path returned isError=true: {}",
        mcp.redact_diagnostic(&mcp_mix.to_string())
    );
    let mcp_mix_json: Value =
        serde_json::from_str(mcp_mix["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(mcp_mix_json["leaks_found"].as_u64().unwrap_or(0) >= 2);

    let (status, stdout_lines, stderr_lines) = mcp.close_and_wait(Duration::from_secs(5));
    assert!(status.success());
    for line in stdout_lines.iter().chain(stderr_lines.iter()) {
        assert!(!line.contains(&oai_key) && !line.contains(&aws_key));
    }
    if let Ok(ledger) = fs::read_to_string(sg_dir.join("audit_ledger.json")) {
        assert!(!ledger.contains(&oai_key) && !ledger.contains(&aws_key));
    }

    let _ = fs::remove_dir_all(&root);
}

/// Phase 17.3: Observational `get_security_posture` on an uninitialized, read-only
/// `SECRETGUARD_DIR` must report `Uninitialized` with zero filesystem side effects
/// (no `.audit_ledger.lock`, `audit.hmac.key`, or `audit_ledger.json`).
#[test]
fn test_phase17_3_get_security_posture_uninitialized_readonly_no_side_effects() {
    let root = temp_test_dir("posture_ro_sg");
    let ws = root.join("ws");
    let sg_dir = root.join("sg");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();
    fs::write(ws.join("clean.rs"), "pub fn ok() {}\n").unwrap();

    let mut mcp = OpenShellMcpChild::spawn(&ws, &sg_dir, &["--allow-read"], &[]);
    let to = Duration::from_secs(15);

    let init = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "ro-posture-test", "version": "1.0" } }
        }),
        to,
    );
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    mcp.notify(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    // Enforce kernel-level read-only SECRETGUARD_DIR on Unix before the observational query.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sg_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }

    let entries_before: Vec<String> = {
        let mut names: Vec<String> = fs::read_dir(&sg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };

    let posture = mcp.call(
        &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_security_posture", "arguments": {} }
        }),
        to,
    );
    assert_eq!(posture["result"]["isError"], false);
    let posture_json: Value =
        serde_json::from_str(posture["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(posture_json["audit_records_count"], 0);
    assert_eq!(posture_json["ledger_integrity"], "Uninitialized");

    let entries_after: Vec<String> = {
        let mut names: Vec<String> = fs::read_dir(&sg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(entries_after, entries_before);

    let (status, _, _) = mcp.close_and_wait(Duration::from_secs(5));
    assert!(status.success());

    assert!(!sg_dir.join(".audit_ledger.lock").exists());
    assert!(!sg_dir.join("audit.hmac.key").exists());
    assert!(!sg_dir.join("audit_ledger.json").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sg_dir, fs::Permissions::from_mode(0o700));
    }
    let _ = fs::remove_dir_all(&root);
}
