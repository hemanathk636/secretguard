use secretguard::SecretGuardEngine;

#[test]
fn test_mcp_engine_redaction() {
    let engine = SecretGuardEngine::new();
    let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let sample = format!("export AWS_ACCESS_KEY_ID={}", aws_key);
    let res = engine.scan_and_sanitize(&sample);

    assert!(res.has_secret);
    assert!(!res.sanitized_text.contains(&aws_key));
    assert!(res.sanitized_text.contains("[REDACTED]"));
}

#[test]
fn test_mcp_clean_input() {
    let engine = SecretGuardEngine::new();
    let sample = "git status && cargo build --release";
    let res = engine.scan_and_sanitize(sample);

    assert!(!res.has_secret);
    assert_eq!(res.sanitized_text, sample);
    assert_eq!(res.synthetic_text, sample);
}

#[test]
fn test_synthetic_mock_generation() {
    let engine = SecretGuardEngine::new();

    // Test AWS key length & prefix preservation
    let aws = ["export AWS=AKIA", "IOSFODNN7EXAMPLE"].concat();
    let res = engine.scan_and_sanitize(&aws);
    assert!(res.has_secret);
    assert!(res.synthetic_text.contains("AKIAFAKE"));
    assert_eq!(res.synthetic_text.len(), aws.len());

    // Test OpenAI Project Key preservation
    let openai = [
        "OPENAI_API_KEY=sk-",
        "proj-123456789012345678901234567890123456789012345678",
    ]
    .concat();
    let res_ai = engine.scan_and_sanitize(&openai);
    assert!(res_ai.has_secret);
    assert!(res_ai
        .synthetic_text
        .starts_with(&["OPENAI_API_KEY=", "sk-proj-TESTDUMMYMOCK"].concat()));
    assert_eq!(res_ai.synthetic_text.len(), openai.len());

    // Test GitHub Token preservation
    let gh = ["GITHUB_TOKEN=ghp_", "1234567890abcdef1234567890abcdef1234"].concat();
    let res_gh = engine.scan_and_sanitize(&gh);
    assert!(res_gh.has_secret);
    assert!(res_gh
        .synthetic_text
        .starts_with("GITHUB_TOKEN=ghp_TESTDUMMYMOCK"));
    assert_eq!(res_gh.synthetic_text.len(), gh.len());
}

#[test]
fn test_mcp_security_gateway_inspection() {
    let engine = SecretGuardEngine::new();

    // 1. Safe tool call arguments
    let safe_args = r#"{"repo": "myorg/project", "action": "list_issues"}"#;
    let res_safe = engine.scan_and_sanitize(safe_args);
    assert!(!res_safe.has_secret);

    // 2. Sensitive tool call leaking OpenAI key
    let openai_key = [
        "sk-",
        "proj-123456789012345678901234567890123456789012345678",
    ]
    .concat();
    let leaking_args = format!(r#"{{"prompt": "hello", "api_key": "{}"}}"#, openai_key);
    let res_leak = engine.scan_and_sanitize(&leaking_args);
    assert!(res_leak.has_secret);
    assert!(!res_leak.sanitized_text.contains(&openai_key));
}

static MCP_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct IsolatedSecretGuardDir {
    path: std::path::PathBuf,
}

impl IsolatedSecretGuardDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{}_{}", prefix, std::process::id()));
        let dir = secretguard::vault::resolve_canonical_security_path(&dir).unwrap_or(dir);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create isolated SECRETGUARD_DIR");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        std::env::set_var("SECRETGUARD_DIR", &dir);
        Self { path: dir }
    }
}

impl Drop for IsolatedSecretGuardDir {
    fn drop(&mut self) {
        std::env::remove_var("SECRETGUARD_DIR");
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_authenticated_ipc_and_lifecycle_integration() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::ipc::{IpcMessage, IpcServer};
    use secretguard::lifecycle::LifecycleManager;

    let test_dir = std::env::temp_dir().join(format!("sg_ipc_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::create_dir_all(&test_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let server = IpcServer::new();
    let auth_token = IpcServer::get_or_create_token().expect("derive token");

    // Authenticate
    let auth_msg = IpcMessage::Authenticate {
        token: auth_token,
        client_name: "claude-code".to_string(),
        pid: std::process::id(),
    };

    let auth_resp = server.handle_message_with_peer(&auth_msg, Some(std::process::id()));
    let session_id = match auth_resp {
        IpcMessage::AuthenticateResponse {
            authenticated,
            session_id,
            ..
        } => {
            assert!(authenticated);
            session_id
        }
        _ => panic!("Expected AuthenticateResponse"),
    };

    // Authorize operation on caller's repository
    let caller_repo = secretguard::identity::IdentityContext::from_pid(std::process::id())
        .ok()
        .and_then(|id| id.git_repo)
        .unwrap_or_else(|| "org/repo".to_string());
    let target_url = format!("https://api.github.com/repos/{}/pulls", caller_repo);
    let auth_op = IpcMessage::AuthorizeRequest {
        session_id,
        credential_name: "GITHUB_TOKEN".to_string(),
        operation: "GET".to_string(),
        target_resource: target_url,
        sequence: None,
    };
    let op_resp = server.handle_message_with_peer(&auth_op, Some(std::process::id()));
    match op_resp {
        IpcMessage::AuthorizeResponse {
            allowed, decision, ..
        } => {
            assert!(allowed);
            assert_eq!(decision, "AllowDelegated");
        }
        _ => panic!("Expected AuthorizeResponse"),
    }

    // Verify Lifecycle tracking
    let mut lm = LifecycleManager::new();
    let mock_gh_pat = ["ghp_", "mocktest1234567890abcdef"].concat();
    lm.register("GITHUB_TOKEN", "GitHub PAT", &mock_gh_pat);
    assert!(lm.record_usage("GITHUB_TOKEN"));
    lm.quarantine_credential("GITHUB_TOKEN", "Exposed in log");
    assert!(!lm.record_usage("GITHUB_TOKEN"));

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_unauthenticated_ipc_and_invalid_tokens_rejected() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::ipc::{IpcMessage, IpcServer};

    let test_dir = std::env::temp_dir().join(format!("sg_ipc_reject_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::create_dir_all(&test_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let server = IpcServer::new();

    // 1. Invalid token submitted during authentication
    let bad_auth = IpcMessage::Authenticate {
        token: ["invalid_spoofed_", "token_value_9999"].concat(),
        client_name: "rogue-agent".to_string(),
        pid: 99999,
    };
    let bad_resp = server.handle_message(&bad_auth);
    match bad_resp {
        IpcMessage::AuthenticateResponse {
            authenticated,
            session_id,
            message,
        } => {
            assert!(
                !authenticated,
                "Authentication with invalid token must fail"
            );
            assert!(session_id.is_empty());
            assert!(message.contains("Invalid IPC authentication token"));
        }
        _ => panic!("Expected AuthenticateResponse"),
    }

    // 2. Unauthenticated caller attempting an operation with fake session ID
    let op_msg = IpcMessage::AuthorizeRequest {
        session_id: "fake_unauthenticated_session_999".to_string(),
        credential_name: "AWS_ACCESS_KEY_ID".to_string(),
        operation: "GET".to_string(),
        target_resource: "https://s3.amazonaws.com".to_string(),
        sequence: None,
    };
    let unauth_resp = server.handle_message_with_peer(&op_msg, Some(std::process::id()));
    match unauth_resp {
        IpcMessage::Error { code, message } => {
            assert_eq!(
                code, -32001,
                "Unauthenticated calls must return standard error code -32001"
            );
            assert!(message.contains("Session expired or invalid"));
        }
        _ => panic!("Expected Error response for unauthenticated operation"),
    }

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_mcp_bounded_line_exact_64kib_accepted() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _dir = IsolatedSecretGuardDir::new("sg_mcp_exact64k");
    use secretguard::mcp::{read_bounded_mcp_line, run_mcp_server_with_io, MAX_MCP_LINE_BYTES};
    use std::io::Cursor;

    let prefix = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":""#;
    let suffix = r#""}}"#;
    let pad_len = MAX_MCP_LINE_BYTES - prefix.len() - suffix.len();
    let exact_line = format!("{}{}{}", prefix, "a".repeat(pad_len), suffix);
    assert_eq!(exact_line.len(), MAX_MCP_LINE_BYTES);

    let mut payload = exact_line.as_bytes().to_vec();
    payload.push(b'\n');

    let mut reader = Cursor::new(payload.as_slice());
    let read_res = read_bounded_mcp_line(&mut reader, MAX_MCP_LINE_BYTES)
        .expect("exact 64 KiB line must succeed")
        .expect("must return Some(line)");
    assert_eq!(read_res.len(), MAX_MCP_LINE_BYTES);
    assert!(read_bounded_mcp_line(&mut reader, MAX_MCP_LINE_BYTES)
        .expect("EOF must succeed")
        .is_none());

    let engine = SecretGuardEngine::new();
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(payload), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8 output");
    let resp: serde_json::Value =
        serde_json::from_str(out_str.trim()).expect("valid JSON-RPC response");
    assert_eq!(resp["id"], 1);
    assert!(resp["error"].is_null());
    assert_eq!(resp["result"], serde_json::json!({}));
}

#[test]
fn test_mcp_bounded_line_oversized_terminates_session() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _dir = IsolatedSecretGuardDir::new("sg_mcp_oversize_term");
    use secretguard::mcp::{run_mcp_server_with_io, MAX_MCP_LINE_BYTES};
    use std::io::Cursor;

    let mut input = Vec::new();
    // 1. Just over the 64 KiB boundary (65,537 bytes)
    input.extend(std::iter::repeat_n(b'x', MAX_MCP_LINE_BYTES + 1));
    input.push(b'\n');
    // 2. Subsequent valid JSON-RPC request must not be processed once session terminates
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#);
    input.push(b'\n');

    let engine = SecretGuardEngine::new();
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(input), &mut out);

    let out_str = String::from_utf8(out).expect("valid utf8 output");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "Expected exactly 1 error response before fail-closed termination, got: {:?}",
        lines
    );

    let resp: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON error");
    assert!(resp["id"].is_null());
    assert_eq!(resp["error"]["code"], -32600);
}

#[test]
fn test_mcp_oversized_no_newline_open_stream_does_not_block() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _dir = IsolatedSecretGuardDir::new("sg_mcp_open_stream");
    use secretguard::mcp::{run_mcp_server_with_io, MAX_MCP_LINE_BYTES};
    use std::io::{self, BufReader, Read};
    use std::sync::mpsc;
    use std::time::Duration;

    struct ChannelReader {
        rx: mpsc::Receiver<Vec<u8>>,
        current: Vec<u8>,
        pos: usize,
    }

    impl Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            while self.pos >= self.current.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.current = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let n = (self.current.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    // Send > 64 KiB WITHOUT any trailing '\n' and keep `tx` open (no EOF)
    tx.send(vec![b'a'; MAX_MCP_LINE_BYTES + 1])
        .expect("send oversized chunk");

    let (done_tx, done_rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let engine = SecretGuardEngine::new();
        let reader = BufReader::new(ChannelReader {
            rx,
            current: Vec::new(),
            pos: 0,
        });
        let mut out = Vec::new();
        run_mcp_server_with_io(&engine, reader, &mut out);
        let _ = done_tx.send(out);
    });

    // Must terminate and respond BEFORE `tx` is dropped (proving no wait for '\n' or EOF)
    let out = done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("MCP server must not block indefinitely on unterminated oversized input");
    drop(tx);

    let out_str = String::from_utf8(out).expect("valid utf8 output");
    let resp: serde_json::Value =
        serde_json::from_str(out_str.trim()).expect("valid JSON-RPC error response");
    assert!(resp["id"].is_null());
    assert_eq!(resp["error"]["code"], -32600);
}

#[test]
fn test_mcp_bounded_line_invalid_utf8_and_malformed_json() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _dir = IsolatedSecretGuardDir::new("sg_mcp_bad_utf8");
    use secretguard::mcp::run_mcp_server_with_io;
    use std::io::Cursor;

    let mut input = Vec::new();
    input.extend_from_slice(b"\xff\xfe\xfd\n");
    input.extend_from_slice(b"{not valid json\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
    input.push(b'\n');

    let engine = SecretGuardEngine::new();
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(input), &mut out);

    let out_str = String::from_utf8(out).expect("valid utf8 output");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3);

    let utf8_err: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON");
    assert_eq!(utf8_err["error"]["code"], -32700);

    let parse_err: serde_json::Value = serde_json::from_str(lines[1]).expect("valid JSON");
    assert_eq!(parse_err["error"]["code"], -32700);

    let ok_resp: serde_json::Value = serde_json::from_str(lines[2]).expect("valid JSON");
    assert_eq!(ok_resp["id"], 7);
    assert_eq!(ok_resp["result"], serde_json::json!({}));
}

#[test]
fn test_mcp_bounded_line_incomplete_eof_handling() {
    use secretguard::mcp::{read_bounded_mcp_line, McpReadError, MAX_MCP_LINE_BYTES};
    use std::io::Cursor;

    // Empty input -> clean EOF
    let mut empty_reader = Cursor::new(Vec::<u8>::new());
    assert!(read_bounded_mcp_line(&mut empty_reader, MAX_MCP_LINE_BYTES)
        .expect("empty EOF")
        .is_none());

    // Valid incomplete final line without trailing newline
    let mut partial_ok = Cursor::new(br#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#.to_vec());
    let line = read_bounded_mcp_line(&mut partial_ok, MAX_MCP_LINE_BYTES)
        .expect("partial valid line at EOF")
        .expect("Some(line)");
    assert!(line.contains("\"ping\""));
    assert!(read_bounded_mcp_line(&mut partial_ok, MAX_MCP_LINE_BYTES)
        .expect("EOF after partial")
        .is_none());

    // Oversized incomplete final line without trailing newline
    let oversized_eof = vec![b'z'; MAX_MCP_LINE_BYTES + 10];
    let mut oversized_reader = Cursor::new(oversized_eof);
    let err = read_bounded_mcp_line(&mut oversized_reader, MAX_MCP_LINE_BYTES)
        .expect_err("oversized EOF line must fail");
    assert!(matches!(err, McpReadError::LineTooLarge { .. }));
    assert!(
        read_bounded_mcp_line(&mut oversized_reader, MAX_MCP_LINE_BYTES)
            .expect("EOF after oversized")
            .is_none()
    );
}

#[test]
fn test_mcp_authenticate_client_never_exposes_raw_session_id() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::mcp::run_mcp_server_with_io;
    use std::io::Cursor;

    let test_dir = std::env::temp_dir().join(format!("sg_mcp_fp_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"authenticate_client","arguments":{}}}
"#;
    let engine = SecretGuardEngine::new();
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(req.as_slice()), &mut out);

    let out_str = String::from_utf8(out).expect("valid utf8");
    let resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    assert_eq!(resp["result"]["isError"], false);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        text.contains("Session Fingerprint:"),
        "Expected non-secret fingerprint in response, got: {}",
        text
    );
    assert!(
        !text.contains("sess_"),
        "Raw bearer session_id must NEVER be exposed in MCP response: {}",
        text
    );

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_mcp_tool_arguments_cannot_override_bound_session() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::mcp::run_mcp_server_with_io;
    use std::io::Cursor;

    let test_dir =
        std::env::temp_dir().join(format!("sg_mcp_override_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"authorize_operation","arguments":{"session_id":"sess_attacker_override_9999","credential_name":"GITHUB_TOKEN","operation":"GET","target_resource":"https://api.github.com/user"}}}
"#;
    let engine = SecretGuardEngine::new();
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(req.as_slice()), &mut out);

    let out_str = String::from_utf8(out).expect("valid utf8");
    let resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        !text.contains("-32001"),
        "authorize_operation must use the bound gateway session rather than the attacker-supplied session_id, got: {}",
        text
    );
    assert!(!text.contains("sess_attacker_override_9999"));

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_mcp_authorize_tool_action_dispatch_and_security() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::mcp::run_mcp_server_with_io;
    use std::io::Cursor;

    let test_dir = std::env::temp_dir().join(format!("sg_mcp_tool_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let engine = SecretGuardEngine::new();

    // 1. tools/list includes authorize_tool_action
    let list_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}
"#;
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(list_req.as_slice()), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8");
    let list_resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("authorize_tool_action")),
        "authorize_tool_action must be listed in tools/list"
    );

    // 2. tools/call: file_read on sensitive path (.env) denied fail-closed
    let env_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env"}}}
"#;
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(env_req.as_slice()), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8");
    let env_resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    assert_eq!(env_resp["result"]["isError"], true);
    let text = env_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        text.contains("deny-sensitive-path"),
        "Sensitive file read must be denied with deny-sensitive-path: {}",
        text
    );
    assert!(!text.contains("sess_"), "Raw session ID must not be leaked");

    // 3. tools/call: network_egress to cloud metadata endpoint denied (SSRF)
    let meta_req = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"network_egress","url":"http://169.254.169.254/latest/meta-data"}}}
"#;
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(meta_req.as_slice()), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8");
    let meta_resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    assert_eq!(meta_resp["result"]["isError"], true);
    let text = meta_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        text.contains("SSRF") && text.contains("deny-ssrf"),
        "Metadata SSRF must be denied: {}",
        text
    );

    // 4. tools/call: shell_exec with sensitive argument denied
    let sh_req = br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"shell_exec","program":"sh","args":["-c","cat .env"]}}}
"#;
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(sh_req.as_slice()), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8");
    let sh_resp: serde_json::Value = serde_json::from_str(out_str.trim()).expect("valid JSON");
    assert_eq!(sh_resp["result"]["isError"], true);
    let text = sh_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        text.contains("deny-shell-interpreter") || text.contains("deny-sensitive-path"),
        "Shell execution referencing prohibited shell/sensitive path must be denied: {}",
        text
    );

    // 5. tools/call: client-supplied sequence argument is ignored (SEC-F3-01)
    // Client sends two requests with sequence: 100. Because client sequence is ignored and
    // server generates strictly increasing monotonic sequences (1, 2...), the session is NOT bricked
    // and both requests are evaluated cleanly without sequence collision or replay error.
    let seq_stream = br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":100}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":100}}}
"#;
    let mut out = Vec::new();
    run_mcp_server_with_io(&engine, Cursor::new(seq_stream.as_slice()), &mut out);
    let out_str = String::from_utf8(out).expect("valid utf8");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2, "Expected two JSON-RPC responses");
    let resp2: serde_json::Value = serde_json::from_str(lines[1]).expect("valid JSON");
    let text2 = resp2["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    assert!(
        text2.contains("deny-sensitive-path"),
        "Both requests must evaluate cleanly under server-managed monotonic sequences: {}",
        text2
    );
    assert!(
        !text2.contains("replay detected") && !text2.contains("ReplayDetected"),
        "Client duplicate sequence must not cause replay failure on server: {}",
        text2
    );

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_mcp_sequence_integrity_client_sequence_ignored_and_no_dos() {
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use std::io::Cursor;
    use std::sync::Arc;

    let test_dir = std::env::temp_dir().join(format!("sg_mcp_seq_dos_test_{}", std::process::id()));
    let test_dir =
        secretguard::vault::resolve_canonical_security_path(&test_dir).unwrap_or(test_dir);
    let _ = std::fs::remove_dir_all(&test_dir);
    std::fs::create_dir_all(&test_dir).expect("create temp dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &test_dir);

    let engine = SecretGuardEngine::new();
    let state = McpGatewayState::new();

    // 1. Client provides sequence u64::MAX (18446744073709551615).
    // In SEC-F3-01, this would have permanently bricked the session.
    // Now, client-supplied sequence is completely ignored and server sequence (1) is assigned.
    let malicious_max_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":18446744073709551615}}}
"#;
    let mut out1 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(malicious_max_req.as_slice()),
        &mut out1,
        &state,
    );
    let out1_str = String::from_utf8(out1).expect("valid utf8");
    let resp1: serde_json::Value = serde_json::from_str(out1_str.trim()).expect("valid JSON");
    let text1 = resp1["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        text1.contains("deny-sensitive-path"),
        "Must evaluate policy, not brick session: {}",
        text1
    );

    // 2. Client provides sequence 0. Ignored; server sequence (2) is assigned.
    let zero_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":0}}}
"#;
    let mut out2 = Vec::new();
    run_mcp_server_with_state(&engine, Cursor::new(zero_req.as_slice()), &mut out2, &state);
    let out2_str = String::from_utf8(out2).expect("valid utf8");
    let resp2: serde_json::Value = serde_json::from_str(out2_str.trim()).expect("valid JSON");
    let text2 = resp2["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        text2.contains("deny-sensitive-path"),
        "Sequence 0 must be ignored and request evaluated: {}",
        text2
    );

    // 3. Client provides duplicate sequence (e.g. sequence 42 sent twice).
    // Ignored; server advances sequence (3, 4). Neither request triggers ReplayDetected.
    let dup_stream = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":42}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":42}}}
"#;
    let mut out3 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(dup_stream.as_slice()),
        &mut out3,
        &state,
    );
    let out3_str = String::from_utf8(out3).expect("valid utf8");
    let lines: Vec<&str> = out3_str.lines().collect();
    assert_eq!(lines.len(), 2);
    for (i, line) in lines.iter().enumerate() {
        let r: serde_json::Value = serde_json::from_str(line).expect("valid JSON");
        let t = r["result"]["content"][0]["text"].as_str().expect("text");
        assert!(
            t.contains("deny-sensitive-path"),
            "Duplicate sequence client argument {} was ignored: {}",
            i,
            t
        );
        assert!(!t.contains("replay detected") && !t.contains("ReplayDetected"));
    }

    // 4. Client provides out-of-order sequence (e.g. 999999 then 1). Ignored; server advances sequence (5, 6).
    let ooo_stream = br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":999999}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env","sequence":1}}}
"#;
    let mut out4 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(ooo_stream.as_slice()),
        &mut out4,
        &state,
    );
    let out4_str = String::from_utf8(out4).expect("valid utf8");
    let lines_ooo: Vec<&str> = out4_str.lines().collect();
    assert_eq!(lines_ooo.len(), 2);
    for (i, line) in lines_ooo.iter().enumerate() {
        let r: serde_json::Value = serde_json::from_str(line).expect("valid JSON");
        let t = r["result"]["content"][0]["text"].as_str().expect("text");
        assert!(
            t.contains("deny-sensitive-path"),
            "Out-of-order sequence client argument {} was ignored: {}",
            i,
            t
        );
    }

    // 5. Subsequent legitimate authorization request still works (session is healthy, not bricked).
    let legit_req = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env"}}}
"#;
    let mut out5 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(legit_req.as_slice()),
        &mut out5,
        &state,
    );
    let out5_str = String::from_utf8(out5).expect("valid utf8");
    let resp5: serde_json::Value = serde_json::from_str(out5_str.trim()).expect("valid JSON");
    let text5 = resp5["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        text5.contains("deny-sensitive-path"),
        "Session must remain completely functional: {}",
        text5
    );

    // 6. Sequence exhaustion fails closed.
    // If state.sequence reaches capacity (u64::MAX - 1), next_sequence fails closed.
    state
        .sequence
        .store(u64::MAX - 1, std::sync::atomic::Ordering::SeqCst);
    assert!(
        state.next_sequence().is_err(),
        "next_sequence must fail closed at u64::MAX - 1"
    );

    let exhaust_req = br#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"authorize_tool_action","arguments":{"action_type":"file_read","path":".env"}}}
"#;
    let mut out6 = Vec::new();
    run_mcp_server_with_state(
        &engine,
        Cursor::new(exhaust_req.as_slice()),
        &mut out6,
        &state,
    );
    let out6_str = String::from_utf8(out6).expect("valid utf8");
    let resp6: serde_json::Value = serde_json::from_str(out6_str.trim()).expect("valid JSON");
    assert_eq!(resp6["result"]["isError"], true);
    let text6 = resp6["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        text6.contains("sequence capacity exhausted"),
        "Must fail closed with sequence exhaustion: {}",
        text6
    );

    // 7. Concurrent MCP requests do not create sequence validation races.
    let fresh_state = Arc::new(McpGatewayState::new());
    let mut handles = Vec::new();
    for _ in 0..16 {
        let st = Arc::clone(&fresh_state);
        handles.push(std::thread::spawn(move || {
            st.next_sequence()
                .expect("concurrent next_sequence succeeds")
        }));
    }
    let mut seqs = Vec::new();
    for h in handles {
        seqs.push(h.join().expect("thread succeeds"));
    }
    seqs.sort_unstable();
    let original_len = seqs.len();
    seqs.dedup();
    assert_eq!(
        seqs.len(),
        original_len,
        "All concurrent sequences must be strictly unique"
    );
    assert_eq!(seqs.first(), Some(&1));
    assert_eq!(seqs.last(), Some(&16));

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&test_dir);
}

#[test]
fn test_mcp_explicit_workspace_binding_and_sibling_isolation() {
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use std::io::Cursor;
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let base = std::env::temp_dir().join(format!("sg_mcp_h3_iso_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let proj_a = base.join("project_a");
    let proj_b = base.join("project_b");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("create sg_dir");
    std::fs::create_dir_all(proj_a.join("src")).expect("create proj_a");
    std::fs::create_dir_all(&proj_b).expect("create proj_b");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }

    std::fs::write(proj_a.join("src").join("lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");
    std::fs::write(proj_a.join(".env"), "API_KEY=sk_test_123\n").expect("write .env");
    std::fs::write(proj_a.join("explicit_deny.txt"), "blocked\n").expect("write explicit deny");
    std::fs::write(proj_b.join("secret.txt"), "sibling-data\n").expect("write sibling");

    std::env::set_var("SECRETGUARD_DIR", &sg_dir);
    std::env::remove_var("SECRETGUARD_WORKSPACE");

    let engine = SecretGuardEngine::new();
    let state = McpGatewayState::try_new_with_workspace(Some(proj_a.clone()))
        .expect("explicit project_a workspace must initialize");
    let fp = state
        .current_session_fingerprint
        .as_deref()
        .expect("verified session fingerprint")
        .to_string();

    state.broker_server.tool_auth.set_session_capability(
        &fp,
        secretguard::tool_auth::SessionCapability {
            allow_file_read: true,
            allow_file_write: true,
            allowed_shell_programs: vec!["cargo".to_string()],
            ..Default::default()
        },
    );
    {
        let mut pol = state
            .broker_server
            .tool_auth
            .policy()
            .write()
            .expect("write policy");
        pol.explicit_deny_paths = vec![proj_a.join("explicit_deny.txt")];
    }

    let call_tool = |id: u64, args: serde_json::Value| -> serde_json::Value {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "authorize_tool_action",
                "arguments": args
            }
        });
        let line = format!("{}\n", req);
        let mut out = Vec::new();
        run_mcp_server_with_state(&engine, Cursor::new(line.into_bytes()), &mut out, &state);
        let out_str = String::from_utf8(out).expect("utf8");
        serde_json::from_str(out_str.trim()).expect("json")
    };

    // 1. Inside bound workspace (with untrusted client workspace override attempt) -> Allowed
    let r_ok = call_tool(
        1,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj_a.join("src").join("lib.rs").to_string_lossy(),
            "workspace": proj_b.to_string_lossy(),
            "expected_workspace": proj_b.to_string_lossy(),
        }),
    );
    assert!(r_ok["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("allow-workspace-file-read"));

    // 2. Sibling project read/write -> Denied (deny-workspace-escape)
    let r_sib_read = call_tool(
        2,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj_b.join("secret.txt").to_string_lossy(),
        }),
    );
    assert!(r_sib_read["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-workspace-escape"));

    let r_sib_write = call_tool(
        3,
        serde_json::json!({
            "action_type": "file_write",
            "path": proj_b.join("out.txt").to_string_lossy(),
            "create_if_missing": true,
        }),
    );
    assert!(r_sib_write["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-workspace-escape"));

    // 3. Shell working_dir in sibling project -> Denied (deny-shell-workspace-escape)
    let r_shell = call_tool(
        4,
        serde_json::json!({
            "action_type": "shell_exec",
            "program": "cargo",
            "args": ["--version"],
            "working_dir": proj_b.to_string_lossy(),
        }),
    );
    assert!(r_shell["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-shell-workspace-escape"));

    // 4. Traversal to sibling -> Denied (deny-path-traversal)
    let r_trav = call_tool(
        5,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj_a.join("..").join("project_b").join("secret.txt").to_string_lossy(),
        }),
    );
    assert!(r_trav["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-path-traversal"));

    // 5. Nonexistent child inside vs outside workspace
    let r_new_in = call_tool(
        6,
        serde_json::json!({
            "action_type": "file_write",
            "path": proj_a.join("new_sub").join("file.txt").to_string_lossy(),
            "create_if_missing": true,
        }),
    );
    assert!(r_new_in["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("allow-workspace-file-write"));

    let r_new_out = call_tool(
        7,
        serde_json::json!({
            "action_type": "file_write",
            "path": proj_b.join("new_sub").join("file.txt").to_string_lossy(),
            "create_if_missing": true,
        }),
    );
    assert!(r_new_out["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-workspace-escape"));

    // 6. Sensitive path & explicit deny path inside workspace still take precedence
    let r_env = call_tool(
        8,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj_a.join(".env").to_string_lossy(),
        }),
    );
    assert!(r_env["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-sensitive-path"));

    let r_exp = call_tool(
        9,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj_a.join("explicit_deny.txt").to_string_lossy(),
        }),
    );
    assert!(r_exp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny-explicit-path"));

    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_rejects_broad_roots_explicit_env_and_inherited_cwd() {
    use secretguard::mcp::McpGatewayState;
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvCwdGuard {
        orig_cwd: std::path::PathBuf,
        sg_dir: Option<std::ffi::OsString>,
        sg_ws: Option<std::ffi::OsString>,
        home: Option<std::ffi::OsString>,
        userprofile: Option<std::ffi::OsString>,
    }
    impl Drop for EnvCwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.orig_cwd);
            match &self.sg_dir {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            match &self.sg_ws {
                Some(v) => std::env::set_var("SECRETGUARD_WORKSPACE", v),
                None => std::env::remove_var("SECRETGUARD_WORKSPACE"),
            }
            match &self.home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match &self.userprofile {
                Some(v) => std::env::set_var("USERPROFILE", v),
                None => std::env::remove_var("USERPROFILE"),
            }
        }
    }

    let _restore = EnvCwdGuard {
        orig_cwd: std::env::current_dir().expect("orig cwd"),
        sg_dir: std::env::var_os("SECRETGUARD_DIR"),
        sg_ws: std::env::var_os("SECRETGUARD_WORKSPACE"),
        home: std::env::var_os("HOME"),
        userprofile: std::env::var_os("USERPROFILE"),
    };

    let base = std::env::temp_dir().join(format!("sg_mcp_h3_broad_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let fake_home = base.join("FakeHome");
    let proj_a = fake_home.join("proj_a");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("create sg_dir");
    std::fs::create_dir_all(&proj_a).expect("create proj_a");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }

    std::env::set_var("SECRETGUARD_DIR", &sg_dir);
    std::env::set_var("HOME", &fake_home);
    std::env::set_var("USERPROFILE", &fake_home);
    std::env::remove_var("SECRETGUARD_WORKSPACE");

    #[cfg(not(windows))]
    let fs_root = std::path::PathBuf::from("/");
    #[cfg(windows)]
    let fs_root = std::path::PathBuf::from(r"C:\");

    // 1. Explicit filesystem root rejected
    assert!(McpGatewayState::try_new_with_workspace(Some(fs_root.clone())).is_err());

    // 2. Explicit home directory rejected
    assert!(McpGatewayState::try_new_with_workspace(Some(fake_home.clone())).is_err());

    // 3. SECRETGUARD_WORKSPACE set to empty, fs_root, or fake_home rejected fail-closed
    std::env::set_var("SECRETGUARD_WORKSPACE", "");
    assert!(McpGatewayState::try_new_with_workspace(None).is_err());
    std::env::set_var("SECRETGUARD_WORKSPACE", &fs_root);
    assert!(McpGatewayState::try_new_with_workspace(None).is_err());
    std::env::set_var("SECRETGUARD_WORKSPACE", &fake_home);
    assert!(McpGatewayState::try_new_with_workspace(None).is_err());

    // 4. SECRETGUARD_WORKSPACE set to valid child project succeeds
    std::env::set_var("SECRETGUARD_WORKSPACE", &proj_a);
    let ok_state = McpGatewayState::try_new_with_workspace(None).expect("valid env workspace");
    assert!(ok_state.current_session_id.is_some());
    std::env::remove_var("SECRETGUARD_WORKSPACE");

    // 5. Inherited CWD = fake_home -> session creation fails closed
    std::env::set_current_dir(&fake_home).expect("chdir fake_home");
    let home_cwd_state = McpGatewayState::new();
    assert!(
        home_cwd_state.current_session_id.is_none(),
        "inherited home-dir CWD must fail closed"
    );

    // 6. Inherited CWD = filesystem root -> session creation fails closed
    std::env::set_current_dir(&fs_root).expect("chdir fs_root");
    let root_cwd_state = McpGatewayState::new();
    assert!(
        root_cwd_state.current_session_id.is_none(),
        "inherited filesystem-root CWD must fail closed"
    );

    drop(_restore);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_cli_arg_parsing_and_env_capability_fail_closed() {
    use secretguard::mcp::{parse_mcp_cli_args, McpCliConfig, McpGatewayState};
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    // Valid CLI args
    let parsed = parse_mcp_cli_args(&[
        "--workspace".to_string(),
        "/tmp/ws".to_string(),
        "--allow-read".to_string(),
    ])
    .expect("valid cli args");
    assert_eq!(
        parsed,
        McpCliConfig {
            workspace: Some(std::path::PathBuf::from("/tmp/ws")),
            allow_read: true,
            allow_write: false,
        }
    );

    let parsed_eq = parse_mcp_cli_args(&[
        "--workspace=/tmp/ws2".to_string(),
        "--allow-read".to_string(),
        "--allow-write".to_string(),
    ])
    .expect("valid --workspace= form");
    assert_eq!(
        parsed_eq,
        McpCliConfig {
            workspace: Some(std::path::PathBuf::from("/tmp/ws2")),
            allow_read: true,
            allow_write: true,
        }
    );

    // Invalid CLI args fail closed
    assert!(parse_mcp_cli_args(&["--unknown-flag".to_string()]).is_err());
    assert!(parse_mcp_cli_args(&["--workspace".to_string()]).is_err());
    assert!(parse_mcp_cli_args(&["--workspace".to_string(), "".to_string()]).is_err());
    assert!(parse_mcp_cli_args(&["--workspace=".to_string()]).is_err());
    assert!(parse_mcp_cli_args(&[
        "--workspace".to_string(),
        "a".to_string(),
        "--workspace".to_string(),
        "b".to_string()
    ])
    .is_err());

    // Invalid env bool values fail closed
    struct CapEnvGuard {
        sg_dir: Option<std::ffi::OsString>,
        r: Option<std::ffi::OsString>,
        w: Option<std::ffi::OsString>,
    }
    impl Drop for CapEnvGuard {
        fn drop(&mut self) {
            match &self.sg_dir {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            match &self.r {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ"),
            }
            match &self.w {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE"),
            }
        }
    }
    let _restore = CapEnvGuard {
        sg_dir: std::env::var_os("SECRETGUARD_DIR"),
        r: std::env::var_os("SECRETGUARD_MCP_ALLOW_READ"),
        w: std::env::var_os("SECRETGUARD_MCP_ALLOW_WRITE"),
    };

    let base = std::env::temp_dir().join(format!("sg_mcp_p10_cfg_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let ws = base.join("ws");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("sg_dir");
    std::fs::create_dir_all(&ws).expect("ws");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &sg_dir);

    for bad in ["yes", "", "2", "allow", "on"] {
        std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", bad);
        std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE");
        assert!(
            McpGatewayState::try_new_with_workspace(Some(ws.clone())).is_err(),
            "invalid READ={:?} must fail closed",
            bad
        );
        std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ");
        std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", bad);
        assert!(
            McpGatewayState::try_new_with_workspace(Some(ws.clone())).is_err(),
            "invalid WRITE={:?} must fail closed",
            bad
        );
    }

    drop(_restore);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_capability_profiles_default_deny_readonly_readwrite_and_precedence() {
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use std::io::Cursor;
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvGuard {
        sg_dir: Option<std::ffi::OsString>,
        r: Option<std::ffi::OsString>,
        w: Option<std::ffi::OsString>,
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.sg_dir {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            match &self.r {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ"),
            }
            match &self.w {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE"),
            }
        }
    }
    let _restore = EnvGuard {
        sg_dir: std::env::var_os("SECRETGUARD_DIR"),
        r: std::env::var_os("SECRETGUARD_MCP_ALLOW_READ"),
        w: std::env::var_os("SECRETGUARD_MCP_ALLOW_WRITE"),
    };

    let base = std::env::temp_dir().join(format!("sg_mcp_p10_caps_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let proj = base.join("proj");
    let outside = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("sg_dir");
    std::fs::create_dir_all(proj.join("src")).expect("proj");
    std::fs::create_dir_all(&outside).expect("outside");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }

    let safe_file = proj.join("src").join("main.rs");
    let write_file = proj.join("out.txt");
    let env_file = proj.join(".env");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&safe_file, "fn main() {}\n").expect("write main.rs");
    std::fs::write(&env_file, "KEY=123\n").expect("write .env");
    std::fs::write(&outside_file, "outside\n").expect("write outside");

    // Symlink / junction escape inside workspace pointing outside
    let escape_link = proj.join("escape_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &escape_link).expect("symlink");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &escape_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .expect("mklink");
        assert!(status.success(), "mklink /J must succeed");
    }

    std::env::set_var("SECRETGUARD_DIR", &sg_dir);
    let engine = SecretGuardEngine::new();

    let call = |state: &McpGatewayState, id: u64, args: serde_json::Value| -> String {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "authorize_tool_action",
                "arguments": args
            }
        });
        let line = format!("{}\n", req);
        let mut out = Vec::new();
        run_mcp_server_with_state(&engine, Cursor::new(line.into_bytes()), &mut out, state);
        let out_str = String::from_utf8(out).expect("utf8");
        let v: serde_json::Value = serde_json::from_str(out_str.trim()).expect("json");
        v["result"]["content"][0]["text"]
            .as_str()
            .expect("text")
            .to_string()
    };

    // 1. Default deny (no env/flags): read & write denied, client override ignored
    std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ");
    std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE");
    let s_default = McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("default");
    assert!(call(
        &s_default,
        1,
        serde_json::json!({
            "action_type": "file_read",
            "path": safe_file.to_string_lossy(),
            "allow_read": true,
            "allow_write": true,
        })
    )
    .contains("deny-default-file-read"));
    assert!(call(
        &s_default,
        2,
        serde_json::json!({
            "action_type": "file_write",
            "path": write_file.to_string_lossy(),
            "create_if_missing": true,
        })
    )
    .contains("deny-default-file-write"));

    // 2. Read-only profile (SECRETGUARD_MCP_ALLOW_READ=1)
    std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", "1");
    std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", "0");
    let s_ro = McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("read-only");
    assert!(call(
        &s_ro,
        1,
        serde_json::json!({
            "action_type": "file_read",
            "path": safe_file.to_string_lossy(),
        })
    )
    .contains("allow-workspace-file-read"));
    assert!(call(
        &s_ro,
        2,
        serde_json::json!({
            "action_type": "file_write",
            "path": write_file.to_string_lossy(),
            "create_if_missing": true,
            "allow_write": true,
        })
    )
    .contains("deny-default-file-write"));
    assert!(call(
        &s_ro,
        3,
        serde_json::json!({
            "action_type": "file_read",
            "path": env_file.to_string_lossy(),
        })
    )
    .contains("deny-sensitive-path"));

    // 3. Read/write profile (SECRETGUARD_MCP_ALLOW_READ=true, SECRETGUARD_MCP_ALLOW_WRITE=true)
    std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", "true");
    std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", "true");
    let s_rw = McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("read-write");
    assert!(call(
        &s_rw,
        1,
        serde_json::json!({
            "action_type": "file_read",
            "path": safe_file.to_string_lossy(),
        })
    )
    .contains("allow-workspace-file-read"));
    assert!(call(
        &s_rw,
        2,
        serde_json::json!({
            "action_type": "file_write",
            "path": write_file.to_string_lossy(),
            "create_if_missing": true,
        })
    )
    .contains("allow-workspace-file-write"));
    // Sensitive, outside, traversal, symlink/junction, shell, network, unknown still denied
    assert!(call(
        &s_rw,
        3,
        serde_json::json!({
            "action_type": "file_write",
            "path": env_file.to_string_lossy(),
        })
    )
    .contains("deny-sensitive-path"));
    assert!(call(
        &s_rw,
        4,
        serde_json::json!({
            "action_type": "file_read",
            "path": outside_file.to_string_lossy(),
        })
    )
    .contains("deny-workspace-escape"));
    assert!(call(
        &s_rw,
        5,
        serde_json::json!({
            "action_type": "file_read",
            "path": proj.join("..").join("outside").join("secret.txt").to_string_lossy(),
        })
    )
    .contains("deny-path-traversal"));
    assert!(call(
        &s_rw,
        6,
        serde_json::json!({
            "action_type": "file_read",
            "path": escape_link.join("secret.txt").to_string_lossy(),
        })
    )
    .contains("deny-workspace-escape"));
    assert!(call(
        &s_rw,
        7,
        serde_json::json!({
            "action_type": "shell_exec",
            "program": "cargo",
            "args": ["--version"],
        })
    )
    .contains("deny-default-shell"));
    assert!(call(
        &s_rw,
        8,
        serde_json::json!({
            "action_type": "network_egress",
            "url": "https://api.github.com/repos/org/repo",
        })
    )
    .contains("deny-default-network"));
    assert!(call(
        &s_rw,
        9,
        serde_json::json!({
            "action_type": "custom_unknown_tool",
        })
    )
    .contains("deny-unknown-action"));

    // 4. Audit ledger recorded decisions
    let ledger = secretguard::audit::AuditLedger::load(Some(
        &secretguard::audit::AuditLedger::get_default_path(),
    ))
    .expect("audit ledger");
    assert!(ledger.records.len() >= 14);

    drop(_restore);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_scan_path_authorization_and_containment() {
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use std::io::Cursor;
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvGuard {
        sg_dir: Option<std::ffi::OsString>,
        r: Option<std::ffi::OsString>,
        w: Option<std::ffi::OsString>,
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.sg_dir {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            match &self.r {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ"),
            }
            match &self.w {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_WRITE", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE"),
            }
        }
    }
    let _restore = EnvGuard {
        sg_dir: std::env::var_os("SECRETGUARD_DIR"),
        r: std::env::var_os("SECRETGUARD_MCP_ALLOW_READ"),
        w: std::env::var_os("SECRETGUARD_MCP_ALLOW_WRITE"),
    };

    let base = std::env::temp_dir().join(format!("sg_mcp_scan_auth_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let proj = base.join("proj");
    let outside = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("sg_dir");
    std::fs::create_dir_all(proj.join("src")).expect("proj");
    std::fs::create_dir_all(proj.join(".ssh")).expect("ssh");
    std::fs::create_dir_all(&outside).expect("outside");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }

    let synth_tok = format!("{}_{}", "ghp", "0123456789abcdef0123456789abcdef0123");
    let app_file = proj.join("src").join("app.rs");
    let env_file = proj.join(".env");
    let ssh_file = proj.join(".ssh").join("id_rsa");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&app_file, format!("let t = \"{}\";\n", synth_tok)).expect("write app");
    std::fs::write(&env_file, format!("SECRET={}\n", synth_tok)).expect("write .env");
    std::fs::write(&ssh_file, format!("KEY={}\n", synth_tok)).expect("write id_rsa");
    std::fs::write(&outside_file, format!("OUT={}\n", synth_tok)).expect("write outside");

    let escape_link = proj.join("escape_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &escape_link).expect("symlink");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &escape_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .expect("mklink");
        assert!(status.success(), "mklink /J must succeed");
    }

    std::env::set_var("SECRETGUARD_DIR", &sg_dir);
    let engine = SecretGuardEngine::new();

    let call_scan =
        |state: &McpGatewayState, id: u64, path: &std::path::Path| -> serde_json::Value {
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "scan_path",
                    "arguments": { "path": path.to_string_lossy() }
                }
            });
            let line = format!("{}\n", req);
            let mut out = Vec::new();
            run_mcp_server_with_state(&engine, Cursor::new(line.into_bytes()), &mut out, state);
            let out_str = String::from_utf8(out).expect("utf8");
            let v: serde_json::Value = serde_json::from_str(out_str.trim()).expect("json");
            v["result"].clone()
        };

    // 1. Unauthenticated invocation fails closed
    let unauth_state = McpGatewayState {
        broker_server: std::sync::Arc::new(secretguard::ipc::IpcServer::new()),
        broker_port: 0,
        current_session_id: None,
        current_session_fingerprint: None,
        sequence: std::sync::atomic::AtomicU64::new(0),
    };
    let r_unauth = call_scan(&unauth_state, 1, &app_file);
    assert_eq!(r_unauth["isError"], true);
    assert!(r_unauth["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("unauthenticated"));

    // 2. Default deny-all denies scan_path on valid workspace file
    std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ");
    std::env::remove_var("SECRETGUARD_MCP_ALLOW_WRITE");
    let deny_state = McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("deny");
    let r_deny = call_scan(&deny_state, 2, &app_file);
    assert_eq!(r_deny["isError"], true);
    assert!(r_deny["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("denied"));

    // 3. Read-enabled workspace: allows app.rs, denies .env/.ssh/outside/traversal/escape_link
    std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", "1");
    let ro_state = McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("ro");

    let r_app = call_scan(&ro_state, 3, &app_file);
    assert_eq!(r_app["isError"], false);
    let app_txt = r_app["content"][0]["text"].as_str().unwrap();
    assert!(app_txt.contains("\"leaks_found\": 1"));
    assert!(!app_txt.contains(&synth_tok));

    for (idx, blocked) in [
        &env_file,
        &ssh_file,
        &outside_file,
        &proj.join("..").join("outside").join("secret.txt"),
        &escape_link.join("secret.txt"),
        &escape_link,
    ]
    .iter()
    .enumerate()
    {
        let r_blk = call_scan(&ro_state, (10 + idx) as u64, blocked);
        assert_eq!(r_blk["isError"], true, "must deny {:?}", blocked);
    }

    // 4. Directory recursion scans app.rs but never reads/leaks .env, .ssh, or escape_link
    let r_dir = call_scan(&ro_state, 20, &proj);
    assert_eq!(r_dir["isError"], false);
    let dir_txt = r_dir["content"][0]["text"].as_str().unwrap();
    assert!(dir_txt.contains("\"leaks_found\": 1"));
    assert!(dir_txt.contains("app.rs"));
    assert!(!dir_txt.contains(".env"));
    assert!(!dir_txt.contains("id_rsa"));
    assert!(!dir_txt.contains("secret.txt"));

    // 5. Audit failure fails closed without reading file
    std::fs::write(
        secretguard::audit::AuditLedger::get_default_path(),
        "corrupted-json-line\n",
    )
    .expect("corrupt ledger");
    let r_audit_fail = call_scan(&ro_state, 21, &app_file);
    assert_eq!(r_audit_fail["isError"], true);

    drop(_restore);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_eval_firewall_policy_auth_atomic_audit_and_sanitization() {
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use std::io::Cursor;
    let _guard = MCP_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    struct EnvGuard(Option<std::ffi::OsString>);
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
        }
    }
    let _restore = EnvGuard(std::env::var_os("SECRETGUARD_DIR"));

    let base = std::env::temp_dir().join(format!("sg_mcp_fw_auth_{}", std::process::id()));
    let sg_dir = base.join(".secretguard");
    let proj = base.join("proj");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&sg_dir).expect("sg_dir");
    std::fs::create_dir_all(&proj).expect("proj");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sg_dir, std::fs::Permissions::from_mode(0o700));
    }
    std::env::set_var("SECRETGUARD_DIR", &sg_dir);

    let engine = SecretGuardEngine::new();
    let call_fw = |state: &McpGatewayState, id: u64, cmd: &str| -> serde_json::Value {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "eval_firewall_policy",
                "arguments": { "command": cmd }
            }
        });
        let line = format!("{}\n", req);
        let mut out = Vec::new();
        run_mcp_server_with_state(&engine, Cursor::new(line.into_bytes()), &mut out, state);
        let out_str = String::from_utf8(out).expect("utf8");
        let v: serde_json::Value = serde_json::from_str(out_str.trim()).expect("json");
        v["result"].clone()
    };

    // 1. Unauthenticated invocation fails closed
    let unauth_state = McpGatewayState {
        broker_server: std::sync::Arc::new(secretguard::ipc::IpcServer::new()),
        broker_port: 0,
        current_session_id: None,
        current_session_fingerprint: None,
        sequence: std::sync::atomic::AtomicU64::new(0),
    };
    let r_unauth = call_fw(&unauth_state, 1, "cargo test");
    assert_eq!(r_unauth["isError"], true);

    // 2. Authenticated evaluation + command sanitization in atomic audit
    let state = std::sync::Arc::new(
        McpGatewayState::try_new_with_workspace(Some(proj.clone())).expect("state"),
    );
    let r_ok = call_fw(&state, 2, "cargo test");
    assert_eq!(r_ok["isError"], false);
    assert!(r_ok["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("\"audit_sequence\": 1"));

    let secret_marker = ["sk_live_", "SENSITIVE_ARG_99999"].concat();
    let r_block = call_fw(&state, 3, &format!("rm -rf / --token={}", secret_marker));
    assert_eq!(r_block["isError"], true);

    let ledger = secretguard::audit::AuditLedger::load(Some(
        &secretguard::audit::AuditLedger::get_default_path(),
    ))
    .expect("load ledger");
    assert_eq!(ledger.records.len(), 2);
    assert!(ledger.verify_integrity().is_ok());
    assert!(ledger.records[1].target_resource.contains("prog=rm"));
    assert!(!ledger.records[1].target_resource.contains(&secret_marker));

    // 3. Concurrent atomic audit writes across 4 independent MCP sessions
    let mut handles = Vec::new();
    for t in 0..4u64 {
        let p = proj.clone();
        handles.push(std::thread::spawn(move || {
            let eng = SecretGuardEngine::new();
            let st = McpGatewayState::try_new_with_workspace(Some(p)).expect("thread state");
            for j in 0..3u64 {
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": t * 10 + j,
                    "method": "tools/call",
                    "params": {
                        "name": "eval_firewall_policy",
                        "arguments": { "command": "cargo check" }
                    }
                });
                let line = format!("{}\n", req);
                let mut out = Vec::new();
                run_mcp_server_with_state(&eng, Cursor::new(line.into_bytes()), &mut out, &st);
                let out_str = String::from_utf8(out).expect("utf8");
                let v: serde_json::Value = serde_json::from_str(out_str.trim()).expect("json");
                assert_eq!(v["result"]["isError"], false);
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    let ledger_after = secretguard::audit::AuditLedger::load(Some(
        &secretguard::audit::AuditLedger::get_default_path(),
    ))
    .expect("load concurrent ledger");
    assert_eq!(ledger_after.records.len(), 14);
    assert!(ledger_after.verify_integrity().is_ok());

    // 4. Audit persistence failure fails closed
    std::fs::write(
        secretguard::audit::AuditLedger::get_default_path(),
        "corrupted-json-line\n",
    )
    .expect("corrupt ledger");
    let r_audit_fail = call_fw(&state, 99, "cargo test");
    assert_eq!(r_audit_fail["isError"], true);
    assert!(r_audit_fail["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Mandatory audit recording failed"));

    // 5. Revoked session fails closed
    let sid = state.current_session_id.as_deref().expect("sid");
    state
        .broker_server
        .agent_sessions
        .revoke_session(sid, "revoked in test")
        .expect("revoke");
    let r_revoked = call_fw(&state, 100, "cargo test");
    assert_eq!(r_revoked["isError"], true);
    assert!(r_revoked["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("revoked"));

    drop(_restore);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_mcp_scan_path_relative_path_when_cwd_differs_from_workspace() {
    use secretguard::mcp::{run_mcp_server_with_state, McpGatewayState};
    use serde_json::Value;

    let base = std::env::temp_dir().join(format!("sg_mcp_rel_cwd_{}", std::process::id()));
    let ws = base.join("workspace");
    let public_dir = ws.join("public");
    let secret_dir = ws.join("secret");
    let outside_dir = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&public_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::env::set_var("SECRETGUARD_DIR", &base);

    let synth_pat = ["ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"].concat();
    std::fs::write(public_dir.join("ok.rs"), "let safe = 1;\n").unwrap();
    std::fs::write(
        secret_dir.join("denied.rs"),
        format!("let k = \"{}\";\n", synth_pat),
    )
    .unwrap();
    std::fs::write(ws.join(".env"), format!("TOKEN={}\n", synth_pat)).unwrap();
    std::fs::write(outside_dir.join("outside.txt"), "OUTSIDE_SECRET").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, ws.join("escape_link")).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &ws.join("escape_link").to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .expect("mklink");
        assert!(status.success(), "mklink /J must succeed");
    }

    let state = McpGatewayState::try_new_with_config(
        Some(ws.clone()),
        Some(secretguard::tool_auth::SessionCapability {
            allow_file_read: true,
            ..Default::default()
        }),
    )
    .expect("create read-enabled MCP state");

    // Add workspace/secret as an explicit deny path
    {
        let mut pol = state.broker_server.tool_auth.policy().write().unwrap();
        pol.explicit_deny_paths.push(secret_dir.clone());
    }

    // Move process current_dir inside workspace/public (so CWD != workspace root)
    struct CwdRestore(std::path::PathBuf);
    impl Drop for CwdRestore {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }
    let _cwd_guard = CwdRestore(std::env::current_dir().unwrap());
    std::env::set_current_dir(&public_dir).unwrap();

    let call_scan = |id: i64, p: &str| -> Value {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "scan_path", "arguments": { "path": p } }
        });
        let engine = SecretGuardEngine::new();
        let mut out = Vec::new();
        run_mcp_server_with_state(
            &engine,
            std::io::Cursor::new(format!("{}\n", req)),
            &mut out,
            &state,
        );
        let resp: Value = serde_json::from_slice(&out).expect("parse JSON-RPC");
        resp["result"].clone()
    };

    // 1. Valid workspace-relative file succeeds even though CWD is workspace/public
    let r_ok = call_scan(1, "public/ok.rs");
    assert_eq!(
        r_ok["isError"], false,
        "public/ok.rs must be allowed: {:?}",
        r_ok
    );

    // 2. Explicitly denied workspace-relative path is denied (no CWD mismatch bypass)
    let r_denied = call_scan(2, "secret/denied.rs");
    assert_eq!(r_denied["isError"], true, "secret/denied.rs must be denied");

    // 3. Sensitive relative path (.env) is denied
    let r_env = call_scan(3, ".env");
    assert_eq!(r_env["isError"], true, ".env must be denied");

    // 4. Parent traversal / outside-workspace path is denied
    let r_trav = call_scan(4, "../outside/outside.txt");
    assert_eq!(r_trav["isError"], true, "traversal must be denied");

    // 5. Symlink/junction relative path is denied
    let r_link = call_scan(5, "escape_link/outside.txt");
    assert_eq!(r_link["isError"], true, "symlink/junction must be denied");

    drop(_cwd_guard);
    std::env::remove_var("SECRETGUARD_DIR");
    let _ = std::fs::remove_dir_all(&base);
}
