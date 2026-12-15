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
        "sg_mcp_e2e_{}_{}_{}",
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
        "sk-proj-", "McpSubprocessKey1234567890abcdef1234567890"
    )
}

struct McpSubprocess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: mpsc::Receiver<String>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<Vec<String>>>,
    all_stdout_lines: Vec<String>,
}

impl McpSubprocess {
    fn spawn(workspace: &Path, sg_dir: &Path, extra_args: &[&str]) -> Self {
        let bin = env!("CARGO_BIN_EXE_secretguard");
        let mut args = vec!["mcp", "--workspace", workspace.to_str().unwrap()];
        args.extend_from_slice(extra_args);

        let mut child = Command::new(bin)
            .env("SECRETGUARD_DIR", sg_dir)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn secretguard mcp subprocess");

        let stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");
        let stderr = child.stderr.take().expect("child stderr");

        let (stdout_tx, stdout_rx) = mpsc::sync_channel::<String>(128);
        let stdout_thread = thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if stdout_tx.send(line).is_err() {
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
            stdout_rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            all_stdout_lines: Vec::new(),
        }
    }

    fn send_raw(&mut self, data: &str) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(data.as_bytes()).expect("write to stdin");
        stdin.flush().expect("flush stdin");
    }

    fn send_json(&mut self, val: &Value) {
        let line = format!("{}\n", serde_json::to_string(val).unwrap());
        self.send_raw(&line);
    }

    fn recv_json(&mut self, timeout: Duration) -> Value {
        let line = self
            .stdout_rx
            .recv_timeout(timeout)
            .expect("timed out waiting for MCP JSON-RPC response on stdout");
        self.all_stdout_lines.push(line.clone());
        let parsed: Value =
            serde_json::from_str(&line).expect("stdout line must be valid JSON-RPC 2.0");
        assert_eq!(
            parsed["jsonrpc"], "2.0",
            "invalid jsonrpc version: {}",
            line
        );
        parsed
    }

    fn close_stdin_and_wait(mut self, timeout: Duration) -> (ExitStatus, Vec<String>, Vec<String>) {
        self.stdin.take();
        let deadline = Instant::now() + timeout;
        let status = loop {
            match self.child.try_wait().expect("try_wait child") {
                Some(st) => break st,
                None => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        panic!(
                            "secretguard mcp subprocess did not exit within {:?}",
                            timeout
                        );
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
        let stdout_lines = std::mem::take(&mut self.all_stdout_lines);
        (status, stdout_lines, stderr_lines)
    }
}

impl Drop for McpSubprocess {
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

#[test]
fn test_mcp_subprocess_lifecycle_all_tools_and_stdout_purity() {
    let root = temp_test_dir("lifecycle");
    let ws = root.join("workspace");
    let sg_dir = root.join("sg_state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();

    let oai_key = synthetic_openai_key();
    fs::write(ws.join("readme.txt"), "hello world\n").unwrap();
    fs::write(ws.join(".env"), format!("OPENAI_API_KEY={}\n", oai_key)).unwrap();
    fs::write(ws.join("leaked.txt"), format!("TOKEN={}\n", oai_key)).unwrap();
    fs::write(root.join("outside.txt"), "top-secret-outside\n").unwrap();

    let mut proc = McpSubprocess::spawn(&ws, &sg_dir, &["--allow-read", "--allow-write"]);
    let to = Duration::from_secs(5);

    // 1. Initialize
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "e2e-test-client", "version": "1.0" }
        }
    }));
    let init_resp = proc.recv_json(to);
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "secretguard-security-gateway"
    );

    // 2. Notification (must not emit any stdout response)
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    // 3. Ping
    proc.send_json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}));
    let ping_resp = proc.recv_json(to);
    assert_eq!(ping_resp["id"], 2);
    assert!(ping_resp["error"].is_null());

    // 4. tools/list
    proc.send_json(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}));
    let list_resp = proc.recv_json(to);
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "authorize_tool_action",
        "get_security_posture",
        "scan_path",
        "eval_firewall_policy",
    ] {
        assert!(names.contains(&expected), "missing tool {}", expected);
    }

    // 5. authenticate_client (must succeed without exposing raw bearer session ID)
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "authenticate_client", "arguments": {} }
    }));
    let auth_resp = proc.recv_json(to);
    assert_eq!(auth_resp["result"]["isError"], false);
    let auth_text = auth_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(auth_text.contains("Session Fingerprint:"));
    assert!(!auth_text.contains("sg_sess_"));

    // 6. get_security_posture
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "get_security_posture", "arguments": {} }
    }));
    let posture_resp = proc.recv_json(to);
    assert_eq!(posture_resp["result"]["isError"], false);

    // 7. authorize_tool_action: allowed read, denied .env, denied traversal, allowed write
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "authorize_tool_action",
            "arguments": { "action_type": "file_read", "path": ws.join("readme.txt") }
        }
    }));
    let read_ok = proc.recv_json(to);
    assert_eq!(read_ok["result"]["isError"], false);
    assert!(read_ok["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("allow-workspace-file-read"));

    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "authorize_tool_action",
            "arguments": { "action_type": "file_read", "path": ws.join(".env") }
        }
    }));
    let read_env = proc.recv_json(to);
    assert_eq!(read_env["result"]["isError"], true);
    assert!(read_env["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-sensitive-path"));

    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "authorize_tool_action",
            "arguments": { "action_type": "file_read", "path": ws.join("..").join("outside.txt") }
        }
    }));
    let read_escape = proc.recv_json(to);
    assert_eq!(read_escape["result"]["isError"], true);

    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "authorize_tool_action",
            "arguments": { "action_type": "file_write", "path": ws.join("new.txt"), "create_if_missing": true }
        }
    }));
    let write_ok = proc.recv_json(to);
    assert_eq!(write_ok["result"]["isError"], false);

    // 8. scan_path: detects runtime synthetic secret without leaking raw value
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "scan_path",
            "arguments": { "path": "leaked.txt" }
        }
    }));
    let scan_resp = proc.recv_json(to);
    assert_eq!(scan_resp["result"]["isError"], false);
    let scan_text = scan_resp["result"]["content"][0]["text"].as_str().unwrap();
    let scan_json: Value = serde_json::from_str(scan_text).unwrap();
    assert!(scan_json["leaks_found"].as_u64().unwrap_or(0) >= 1);

    // 9. eval_firewall_policy: safe vs blocked
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "eval_firewall_policy",
            "arguments": { "command": "git status" }
        }
    }));
    let fw_ok = proc.recv_json(to);
    assert_eq!(fw_ok["result"]["isError"], false);

    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": {
            "name": "eval_firewall_policy",
            "arguments": { "command": "rm -rf /" }
        }
    }));
    let fw_block = proc.recv_json(to);
    assert_eq!(fw_block["result"]["isError"], true);

    let (status, stdout_lines, stderr_lines) = proc.close_stdin_and_wait(Duration::from_secs(3));
    assert!(status.success(), "mcp server should exit 0 on EOF");

    for line in &stdout_lines {
        assert!(!line.contains(&oai_key), "raw secret leaked on stdout");
    }
    for line in &stderr_lines {
        assert!(!line.contains(&oai_key), "raw secret leaked on stderr");
    }
    if let Ok(ledger) = fs::read_to_string(sg_dir.join("audit_ledger.json")) {
        assert!(
            !ledger.contains(&oai_key),
            "raw secret leaked in audit_ledger.json"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_mcp_subprocess_malformed_unknown_default_deny_and_truncated_eof() {
    let root = temp_test_dir("errors");
    let ws = root.join("workspace");
    let sg_dir = root.join("sg_state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();
    fs::write(ws.join("public.txt"), "safe").unwrap();
    fs::write(root.join("outside.txt"), "secret-outside").unwrap();

    // Spawn with default-deny (no --allow-read / --allow-write)
    let mut proc = McpSubprocess::spawn(&ws, &sg_dir, &[]);
    let to = Duration::from_secs(5);

    // 1. Malformed JSON -> -32700 Parse error
    proc.send_raw("{ malformed json\n");
    let parse_err = proc.recv_json(to);
    assert_eq!(parse_err["error"]["code"], -32700);

    // 2. Unknown method -> -32601 Method not found
    proc.send_json(&json!({"jsonrpc": "2.0", "id": 20, "method": "unknown/method"}));
    let method_err = proc.recv_json(to);
    assert_eq!(method_err["id"], 20);
    assert_eq!(method_err["error"]["code"], -32601);

    // 3. Unknown tool -> error result
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": { "name": "nonexistent_tool", "arguments": {} }
    }));
    let tool_err = proc.recv_json(to);
    assert_eq!(tool_err["id"], 21);
    assert_eq!(tool_err["result"]["isError"], true);

    // 4. Default-deny blocks file_read even on safe workspace file
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {
            "name": "authorize_tool_action",
            "arguments": { "action_type": "file_read", "path": ws.join("public.txt") }
        }
    }));
    let deny_default = proc.recv_json(to);
    assert_eq!(deny_default["result"]["isError"], true);
    assert!(deny_default["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-default-file-read"));

    // 5. scan_path traversal and missing path fail closed
    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 23,
        "method": "tools/call",
        "params": { "name": "scan_path", "arguments": { "path": "../outside.txt" } }
    }));
    let scan_escape = proc.recv_json(to);
    assert_eq!(scan_escape["result"]["isError"], true);

    proc.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/call",
        "params": { "name": "scan_path", "arguments": {} }
    }));
    let scan_missing = proc.recv_json(to);
    assert_eq!(scan_missing["result"]["isError"], true);

    // 6. Truncated frame without newline followed by EOF must exit cleanly without hanging
    proc.send_raw("{\"jsonrpc\":\"2.0\",\"id\":25,\"method\":\"ping\"");
    let (status, _, _) = proc.close_stdin_and_wait(Duration::from_secs(3));
    assert!(status.success(), "truncated frame at EOF must exit cleanly");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_mcp_subprocess_oversized_64kib_frame_terminates_fail_closed() {
    let root = temp_test_dir("oversized");
    let ws = root.join("workspace");
    let sg_dir = root.join("sg_state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sg_dir).unwrap();

    let mut proc = McpSubprocess::spawn(&ws, &sg_dir, &[]);
    let to = Duration::from_secs(5);

    proc.send_json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}));
    let ping = proc.recv_json(to);
    assert_eq!(ping["id"], 1);

    // Send > 65536 bytes without newline or with trailing newline
    let huge = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
        "A".repeat(70_000)
    );
    proc.send_raw(&huge);

    let err_resp = proc.recv_json(to);
    assert_eq!(err_resp["error"]["code"], -32600);
    assert!(err_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("65536"));

    // Server must terminate immediately on oversized frame (even before stdin EOF)
    let (status, _, _) = proc.close_stdin_and_wait(Duration::from_secs(3));
    assert!(status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_mcp_subprocess_invalid_cli_and_broad_workspace_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_secretguard");
    let sg_dir = temp_test_dir("bad_cli_sg");

    let out_flag = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .args(["mcp", "--invalid-flag"])
        .output()
        .expect("run mcp with invalid flag");
    assert!(!out_flag.status.success());
    assert!(String::from_utf8_lossy(&out_flag.stderr).contains("Unsupported MCP flag"));

    #[cfg(windows)]
    let broad_root = "C:\\";
    #[cfg(not(windows))]
    let broad_root = "/";

    let out_root = Command::new(bin)
        .env("SECRETGUARD_DIR", &sg_dir)
        .args(["mcp", "--workspace", broad_root])
        .output()
        .expect("run mcp with broad root workspace");
    assert!(!out_root.status.success());

    let _ = fs::remove_dir_all(&sg_dir);
}
