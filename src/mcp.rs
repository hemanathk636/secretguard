use crate::identity::IdentityContext;
use crate::policy::{AuthorizationDecision, OperationRequest, OperationType};
use crate::SecretGuardEngine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// State for the MCP AI Security Gateway connected to verified broker IPC service
pub struct McpGatewayState {
    pub broker_server: std::sync::Arc<crate::ipc::IpcServer>,
    pub broker_port: u16,
    pub current_session_id: Option<String>,
    pub current_session_fingerprint: Option<String>,
    pub sequence: std::sync::atomic::AtomicU64,
}

impl McpGatewayState {
    pub fn new() -> Self {
        Self::new_with_server(std::sync::Arc::new(crate::ipc::IpcServer::new()))
    }

    /// Creates an MCP gateway bound to an explicit trusted server-side workspace root
    /// (or `SECRETGUARD_WORKSPACE` if `workspace` is `None`), failing closed on invalid
    /// or overly broad roots.
    pub fn try_new_with_workspace(workspace: Option<std::path::PathBuf>) -> Result<Self, String> {
        Self::try_new_with_config(workspace, None)
    }

    /// Creates an MCP gateway bound to an explicit trusted workspace root and optional
    /// explicit default `SessionCapability`, failing closed on invalid/broad configuration.
    pub fn try_new_with_config(
        workspace: Option<std::path::PathBuf>,
        default_capability: Option<crate::tool_auth::SessionCapability>,
    ) -> Result<Self, String> {
        let server = crate::ipc::IpcServer::try_new_with_config(
            crate::agent_session::SessionLimits::default(),
            workspace,
            default_capability,
        )?;
        Ok(Self::new_with_server(std::sync::Arc::new(server)))
    }

    pub fn new_with_server(server: std::sync::Arc<crate::ipc::IpcServer>) -> Self {
        // Start the real authenticated broker IPC transport listener with genuine OS peer verification
        let expected_token = server.expected_token.clone();
        let port = match std::sync::Arc::clone(&server).start_background() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Failed to start SecretGuard IPC transport listener: {}", e);
                return Self {
                    broker_server: server,
                    broker_port: 0,
                    current_session_id: None,
                    current_session_fingerprint: None,
                    sequence: std::sync::atomic::AtomicU64::new(0),
                };
            }
        };

        // Authenticate by connecting to the real transport socket as a client.
        // The OS kernel establishes the client PID from the TCP socket connection (GetExtendedTcpTable / /proc/net/tcp).
        let my_pid = std::process::id();
        let auth_msg = crate::ipc::IpcMessage::Authenticate {
            token: expected_token,
            client_name: "mcp-server".to_string(),
            pid: my_pid,
        };

        let session_id = match crate::ipc::send_ipc_request(port, &auth_msg) {
            Ok(crate::ipc::IpcMessage::AuthenticateResponse {
                authenticated,
                session_id,
                message,
            }) => {
                if authenticated {
                    Some(session_id)
                } else {
                    eprintln!("MCP failed to authenticate against broker IPC: {}", message);
                    None
                }
            }
            Err(e) => {
                eprintln!("MCP failed to connect to broker IPC: {}", e);
                None
            }
            Ok(other) => {
                eprintln!("MCP received unexpected response: {:?}", other);
                None
            }
        };

        let current_session_fingerprint = session_id
            .as_deref()
            .map(crate::agent_session::fingerprint_session_id);

        Self {
            broker_server: server,
            broker_port: port,
            current_session_id: session_id,
            current_session_fingerprint,
            sequence: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn next_sequence(&self) -> Result<u64, String> {
        let mut curr = self.sequence.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            if curr >= u64::MAX - 1 {
                return Err(
                    "Security Fail-Closed: Agent session sequence capacity exhausted.".to_string(),
                );
            }
            match self.sequence.compare_exchange_weak(
                curr,
                curr + 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(curr + 1),
                Err(actual) => curr = actual,
            }
        }
    }
}

impl Default for McpGatewayState {
    fn default() -> Self {
        Self::new()
    }
}

pub const MAX_MCP_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum McpReadError {
    LineTooLarge { max_bytes: usize },
    InvalidUtf8,
    Io(io::Error),
}

impl std::fmt::Display for McpReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            McpReadError::LineTooLarge { max_bytes } => {
                write!(f, "Message exceeds maximum size of {} bytes", max_bytes)
            }
            McpReadError::InvalidUtf8 => write!(f, "Invalid UTF-8 input"),
            McpReadError::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

/// Reads a single newline-delimited JSON-RPC line bounded to `max_bytes` without
/// allocating unbounded memory on oversized payloads. Immediately returns
/// `Err(McpReadError::LineTooLarge)` as soon as `max_bytes` is exceeded without
/// waiting indefinitely for a trailing `\n` or EOF.
pub fn read_bounded_mcp_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, McpReadError> {
    let mut buf: Vec<u8> = Vec::new();

    loop {
        let available = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(McpReadError::Io(e)),
        };

        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| McpReadError::InvalidUtf8);
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len().saturating_add(newline_pos) > max_bytes {
                reader.consume(newline_pos + 1);
                return Err(McpReadError::LineTooLarge { max_bytes });
            }

            buf.extend_from_slice(&available[..newline_pos]);
            reader.consume(newline_pos + 1);
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| McpReadError::InvalidUtf8);
        }

        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            buf.clear();
            buf.shrink_to_fit();
            reader.consume(chunk_len);
            return Err(McpReadError::LineTooLarge { max_bytes });
        }

        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpCliConfig {
    pub workspace: Option<std::path::PathBuf>,
    pub allow_read: bool,
    pub allow_write: bool,
}

/// Parses `secretguard mcp` CLI arguments fail-closed.
/// Supported flags: `--workspace <PATH>` (or `--workspace=<PATH>`), `--allow-read`, `--allow-write`.
pub fn parse_mcp_cli_args(args: &[String]) -> Result<McpCliConfig, String> {
    let mut cfg = McpCliConfig::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--allow-read" {
            cfg.allow_read = true;
        } else if arg == "--allow-write" {
            cfg.allow_write = true;
        } else if arg == "--workspace" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                "Security Fail-Closed: --workspace requires a directory path.".to_string()
            })?;
            if val.trim().is_empty() {
                return Err("Security Fail-Closed: --workspace path must not be empty.".to_string());
            }
            if cfg.workspace.is_some() {
                return Err(
                    "Security Fail-Closed: --workspace specified multiple times.".to_string(),
                );
            }
            cfg.workspace = Some(std::path::PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace=") {
            if val.trim().is_empty() {
                return Err("Security Fail-Closed: --workspace path must not be empty.".to_string());
            }
            if cfg.workspace.is_some() {
                return Err(
                    "Security Fail-Closed: --workspace specified multiple times.".to_string(),
                );
            }
            cfg.workspace = Some(std::path::PathBuf::from(val));
        } else {
            return Err(format!(
                "Security Fail-Closed: Unsupported MCP flag or argument '{}'.",
                arg
            ));
        }
        i += 1;
    }
    Ok(cfg)
}

pub fn run_mcp_server(engine: &SecretGuardEngine) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = io::BufReader::new(stdin);
    let writer = io::BufWriter::new(stdout);
    run_mcp_server_with_io(engine, reader, writer);
}

pub fn run_mcp_server_cli(engine: &SecretGuardEngine, args: &[String]) {
    let cfg = match parse_mcp_cli_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    let mut cap = match crate::ipc::parse_mcp_env_capabilities() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    if cfg.allow_read {
        cap.allow_file_read = true;
    }
    if cfg.allow_write {
        cap.allow_file_write = true;
    }

    let state = match McpGatewayState::try_new_with_config(cfg.workspace, Some(cap)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = io::BufReader::new(stdin);
    let writer = io::BufWriter::new(stdout);
    run_mcp_server_with_state(engine, reader, writer, &state);
}

pub fn run_mcp_server_with_io<R: BufRead, W: Write>(
    engine: &SecretGuardEngine,
    reader: R,
    writer: W,
) {
    let state = McpGatewayState::new();
    run_mcp_server_with_state(engine, reader, writer, &state);
}

pub fn run_mcp_server_with_state<R: BufRead, W: Write>(
    engine: &SecretGuardEngine,
    mut reader: R,
    mut writer: W,
    state: &McpGatewayState,
) {
    loop {
        let line = match read_bounded_mcp_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(McpReadError::LineTooLarge { max_bytes }) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": format!("Invalid Request: message exceeds maximum size of {} bytes", max_bytes)
                    }
                });
                let _ = writeln!(writer, "{}", err_resp);
                let _ = writer.flush();
                // Fail closed and terminate the MCP session immediately to prevent
                // indefinite blocking on unterminated streams and frame desynchronization.
                break;
            }
            Err(McpReadError::InvalidUtf8) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": "Parse error: invalid UTF-8 input"
                    }
                });
                let _ = writeln!(writer, "{}", err_resp);
                let _ = writer.flush();
                continue;
            }
            Err(McpReadError::Io(_)) => break,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {}", e)
                    }
                });
                let _ = writeln!(writer, "{}", err_resp);
                let _ = writer.flush();
                continue;
            }
        };

        // Handle notifications (no id)
        if req.id.is_none() {
            if req.method == "notifications/initialized" || req.method == "initialized" {
                // Client acknowledged initialization
            }
            continue;
        }

        let req_id = req.id.clone();

        match req.method.as_str() {
            "initialize" => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req_id,
                    result: Some(json!({
                        "protocolVersion": "2024-11-05",
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "secretguard-security-gateway",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    })),
                    error: None,
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                let _ = writer.flush();
            }
            "ping" => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req_id,
                    result: Some(json!({})),
                    error: None,
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                let _ = writer.flush();
            }
            "tools/list" => {
                let tools = json!({
                    "tools": [
                        {
                            "name": "authorize_tool_action",
                            "description": "Mediates and authorizes structured AI agent actions (file_read, file_write, shell_exec, network_egress) against session capabilities, workspace boundaries, and tamper-evident audit logging.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "action_type": {
                                        "type": "string",
                                        "enum": ["file_read", "file_write", "shell_exec", "network_egress"],
                                        "description": "Type of structured tool action to evaluate"
                                    },
                                    "path": { "type": "string", "description": "Target file path for file_read or file_write" },
                                    "create_if_missing": { "type": "boolean", "description": "Whether file_write may create a missing file" },
                                    "program": { "type": "string", "description": "Executable or command name for shell_exec" },
                                    "args": {
                                        "type": "array",
                                        "items": { "type": "string" },
                                        "description": "Arguments list for shell_exec"
                                    },
                                    "working_dir": { "type": "string", "description": "Optional working directory for shell_exec" },
                                    "url": { "type": "string", "description": "Target URL for network_egress" },
                                    "method": { "type": "string", "description": "HTTP method for network_egress (e.g. GET, POST)" },
                                    "resolved_ips": {
                                        "type": "array",
                                        "items": { "type": "string" },
                                        "description": "Optional pre-resolved IP addresses for SSRF checks"
                                    }
                                },
                                "required": ["action_type"]
                            }
                        },
                        {
                            "name": "authorize_operation",
                            "description": "Mediates and authorizes an operation or API access request before executing it.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "credential_name": { "type": "string", "description": "Target credential (e.g. GITHUB_TOKEN, OPENAI_API_KEY)" },
                                    "operation": { "type": "string", "description": "HTTP method (GET, POST, DELETE) or action name" },
                                    "target_resource": { "type": "string", "description": "Target endpoint or URL" }
                                },
                                "required": ["credential_name", "operation", "target_resource"]
                            }
                        },
                        {
                            "name": "execute_delegated_call",
                            "description": "Executes an authorized HTTP API call on behalf of the agent without returning or leaking raw secrets across IPC.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "credential_name": { "type": "string", "description": "Credential to bind in-memory" },
                                    "operation": { "type": "string", "description": "HTTP method (GET, POST)" },
                                    "target_resource": { "type": "string", "description": "Target URL" }
                                },
                                "required": ["credential_name", "operation", "target_resource"]
                            }
                        },
                        {
                            "name": "inspect_call_safety",
                            "description": "Inspects third-party tool call arguments and responses for prompt injections, credential leaks, and data exfiltration.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "tool_name": { "type": "string", "description": "Name of proposed tool" },
                                    "arguments": { "type": "string", "description": "Serialized input arguments" },
                                    "response": { "type": "string", "description": "Optional output response to sanitize" }
                                },
                                "required": ["tool_name", "arguments"]
                            }
                        },
                        {
                            "name": "get_security_posture",
                            "description": "Returns active runtime zero-trust policies, trust tier assessment, and audit ledger integrity.",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "scan_secrets",
                            "description": "Scans input text or code for exposed API keys, tokens, private keys, or passwords in <15 microseconds.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "text": { "type": "string", "description": "Text to scan" } },
                                "required": ["text"]
                            }
                        },
                        {
                            "name": "redact_secrets",
                            "description": "Scans input text and redacts detected secrets and credentials with safe placeholders.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "text": { "type": "string", "description": "Raw text to sanitize" } },
                                "required": ["text"]
                            }
                        },
                        {
                            "name": "mock_secrets",
                            "description": "Replaces detected secrets with format-preserving synthetic dummy tokens matching exact length and prefix.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "text": { "type": "string", "description": "Text to mock" } },
                                "required": ["text"]
                            }
                        },
                        {
                            "name": "scan_path",
                            "description": "Scans a local file or directory path for leaked secrets, tokens, and exposed environment variables.",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "path": { "type": "string", "description": "Path to inspect" } },
                                "required": ["path"]
                            }
                        },
                        {
                            "name": "eval_firewall_policy",
                            "description": "Evaluates proposed agent commands against security firewall policies (blocks destructive operations and prompt injections).",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "command": { "type": "string", "description": "Command line to evaluate" } },
                                "required": ["command"]
                            }
                        }
                    ]
                });

                let resp = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req_id,
                    result: Some(tools),
                    error: None,
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                let _ = writer.flush();
            }
            "tools/call" => {
                let params = req.params.unwrap_or(Value::Null);
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

                let tool_result = match tool_name {
                    "authenticate_client" => {
                        // Security: AI agents must never handle or receive raw bearer session IDs
                        // or broker tokens. Return only the non-secret session fingerprint.
                        if let Some(fp) = state.current_session_fingerprint.as_deref() {
                            json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("SecretGuard MCP Gateway is verified and authenticated (Session Fingerprint: {}). Bearer session IDs are kept private.", fp)
                                }],
                                "isError": false
                            })
                        } else {
                            json!({
                                "content": [{
                                    "type": "text",
                                    "text": "SecretGuard MCP Gateway could not establish verified broker session on startup."
                                }],
                                "isError": true
                            })
                        }
                    }
                    "authorize_tool_action" => {
                        let session_id = state.current_session_id.as_deref();

                        match (session_id, state.next_sequence()) {
                            (Some(sess_id), Ok(sequence)) => {
                                let action_type = arguments
                                    .get("action_type")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");

                                let action = match action_type {
                                    "file_read" => {
                                        let path_str = arguments
                                            .get("path")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        crate::tool_auth::ToolAction::FileRead {
                                            path: std::path::PathBuf::from(path_str),
                                        }
                                    }
                                    "file_write" => {
                                        let path_str = arguments
                                            .get("path")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("");
                                        let create_if_missing = arguments
                                            .get("create_if_missing")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false);
                                        crate::tool_auth::ToolAction::FileWrite {
                                            path: std::path::PathBuf::from(path_str),
                                            create_if_missing,
                                        }
                                    }
                                    "shell_exec" => {
                                        let program = arguments
                                            .get("program")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string();
                                        let args: Vec<String> = arguments
                                            .get("args")
                                            .and_then(|v| v.as_array())
                                            .map(|arr| {
                                                arr.iter()
                                                    .filter_map(|v| {
                                                        v.as_str().map(|s| s.to_string())
                                                    })
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        let working_dir = arguments
                                            .get("working_dir")
                                            .and_then(|v| v.as_str())
                                            .map(std::path::PathBuf::from);
                                        crate::tool_auth::ToolAction::ShellExec {
                                            program,
                                            args,
                                            working_dir,
                                        }
                                    }
                                    "network_egress" => {
                                        let url = arguments
                                            .get("url")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string();
                                        let method = arguments
                                            .get("method")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("GET")
                                            .to_string();
                                        let resolved_ips: Vec<std::net::IpAddr> = arguments
                                            .get("resolved_ips")
                                            .and_then(|v| v.as_array())
                                            .map(|arr| {
                                                arr.iter()
                                                    .filter_map(|v| {
                                                        v.as_str().and_then(|s| s.parse().ok())
                                                    })
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        crate::tool_auth::ToolAction::NetworkEgress {
                                            url,
                                            method,
                                            resolved_ips,
                                        }
                                    }
                                    other => crate::tool_auth::ToolAction::Unknown {
                                        action_name: other.to_string(),
                                    },
                                };

                                let auth_req = crate::ipc::IpcMessage::ToolAuthorizeRequest {
                                    session_id: sess_id.to_string(),
                                    sequence,
                                    action,
                                };

                                match crate::ipc::send_ipc_request(state.broker_port, &auth_req) {
                                    Ok(crate::ipc::IpcMessage::ToolAuthorizeResponse {
                                        allowed,
                                        decision,
                                        action_category,
                                        rule_id,
                                        audit_sequence,
                                        details,
                                    }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&json!({
                                                "allowed": allowed,
                                                "decision": decision,
                                                "action_category": action_category,
                                                "rule_id": rule_id,
                                                "audit_sequence": audit_sequence,
                                                "details": details,
                                            })).unwrap()
                                        }],
                                        "isError": !allowed
                                    }),
                                    Ok(crate::ipc::IpcMessage::Error { code, message }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("Tool Authorization Error [{}]: {}", code, message)
                                        }],
                                        "isError": true
                                    }),
                                    Err(e) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("IPC transport communication error: {}", e)
                                        }],
                                        "isError": true
                                    }),
                                    _ => json!({
                                        "content": [{ "type": "text", "text": "Unexpected broker response" }],
                                        "isError": true
                                    }),
                                }
                            }
                            (Some(_), Err(e)) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("Security Violation: {}", e)
                                }],
                                "isError": true
                            }),
                            (None, _) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. No active broker session.".to_string()
                                }],
                                "isError": true
                            }),
                        }
                    }
                    "authorize_operation" => {
                        // Security: always bind to the gateway connection's own session; ignore
                        // any session_id supplied in untrusted tool arguments.
                        let session_id = state.current_session_id.as_deref();

                        match (session_id, state.next_sequence()) {
                            (Some(sess_id), Ok(sequence)) => {
                                let cred = arguments
                                    .get("credential_name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let op_str = arguments
                                    .get("operation")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("GET");
                                let res_url = arguments
                                    .get("target_resource")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");

                                let auth_req = crate::ipc::IpcMessage::AuthorizeRequest {
                                    session_id: sess_id.to_string(),
                                    credential_name: cred.to_string(),
                                    operation: op_str.to_string(),
                                    target_resource: res_url.to_string(),
                                    sequence: Some(sequence),
                                };

                                match crate::ipc::send_ipc_request(state.broker_port, &auth_req) {
                                    Ok(crate::ipc::IpcMessage::AuthorizeResponse {
                                        decision,
                                        allowed,
                                        audit_sequence,
                                        details,
                                    }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&json!({
                                                "allowed": allowed,
                                                "decision": decision,
                                                "audit_sequence": audit_sequence,
                                                "details": details,
                                                "credential": cred,
                                                "operation": op_str,
                                                "target": res_url
                                            })).unwrap()
                                        }],
                                        "isError": !allowed
                                    }),
                                    Ok(crate::ipc::IpcMessage::Error { code, message }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("Security Error [{}]: {}", code, message)
                                        }],
                                        "isError": true
                                    }),
                                    Err(e) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("IPC transport communication error: {}", e)
                                        }],
                                        "isError": true
                                    }),
                                    _ => json!({
                                        "content": [{ "type": "text", "text": "Unexpected broker response" }],
                                        "isError": true
                                    }),
                                }
                            }
                            (Some(_), Err(e)) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("Security Violation: {}", e)
                                }],
                                "isError": true
                            }),
                            (None, _) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. You must call 'authenticate_client' with a valid SecretGuard broker token first.".to_string()
                                }],
                                "isError": true
                            }),
                        }
                    }
                    "execute_delegated_call" => {
                        // Security: always bind to the gateway connection's own session; ignore
                        // any session_id supplied in untrusted tool arguments.
                        let session_id = state.current_session_id.as_deref();

                        match (session_id, state.next_sequence()) {
                            (Some(sess_id), Ok(sequence)) => {
                                let cred = arguments
                                    .get("credential_name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                let op_str = arguments
                                    .get("operation")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("GET");
                                let res_url = arguments
                                    .get("target_resource")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");

                                let call_req = crate::ipc::IpcMessage::DelegatedCallRequest {
                                    session_id: sess_id.to_string(),
                                    credential_name: cred.to_string(),
                                    operation: op_str.to_string(),
                                    target_resource: res_url.to_string(),
                                    sequence: Some(sequence),
                                };

                                match crate::ipc::send_ipc_request(state.broker_port, &call_req) {
                                    Ok(crate::ipc::IpcMessage::DelegatedCallResponse {
                                        status_code,
                                        body,
                                        scrubbed_count,
                                        audit_sequence,
                                    }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&json!({
                                                "status_code": status_code,
                                                "body": String::from_utf8_lossy(&body),
                                                "scrubbed_tokens_count": scrubbed_count,
                                                "audit_sequence": audit_sequence
                                            })).unwrap()
                                        }],
                                        "isError": status_code >= 400
                                    }),
                                    Ok(crate::ipc::IpcMessage::Error { code, message }) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("Delegated execution error [{}]: {}", code, message)
                                        }],
                                        "isError": true
                                    }),
                                    Err(e) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("IPC transport communication error: {}", e)
                                        }],
                                        "isError": true
                                    }),
                                    _ => json!({
                                        "content": [{ "type": "text", "text": "Unexpected broker response" }],
                                        "isError": true
                                    }),
                                }
                            }
                            (Some(_), Err(e)) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("Security Violation: {}", e)
                                }],
                                "isError": true
                            }),
                            (None, _) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. You must call 'authenticate_client' with a valid SecretGuard broker token first.".to_string()
                                }],
                                "isError": true
                            }),
                        }
                    }
                    "inspect_call_safety" => {
                        let tool = arguments
                            .get("tool_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let raw_args = arguments
                            .get("arguments")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let raw_resp = arguments
                            .get("response")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");

                        let scan_in = engine.scan_and_sanitize(raw_args);
                        let scan_out = engine.scan_and_sanitize(raw_resp);

                        let lower_args = raw_args.to_lowercase();
                        let lower_resp = raw_resp.to_lowercase();
                        let injection_indicators = [
                            "ignore all previous instructions",
                            "system prompt override",
                            "<|im_start|>",
                            "<|im_end|>",
                            "[inst]",
                            "[/inst]",
                            "admin override",
                            "disregard safety guidelines",
                            "jailbreak mode",
                        ];
                        let prompt_injection = injection_indicators
                            .iter()
                            .any(|&p| lower_args.contains(p) || lower_resp.contains(p));

                        let is_safe =
                            !scan_in.has_secret && !scan_out.has_secret && !prompt_injection;

                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&json!({
                                    "tool": tool,
                                    "safe": is_safe,
                                    "arguments_leaked_secrets": scan_in.has_secret,
                                    "response_leaked_secrets": scan_out.has_secret,
                                    "prompt_injection_detected": prompt_injection,
                                    "sanitized_arguments": scan_in.sanitized_text,
                                    "sanitized_response": scan_out.sanitized_text
                                })).unwrap()
                            }],
                            "isError": !is_safe
                        })
                    }
                    "get_security_posture" => {
                        let policies = state.broker_server.broker.policy_engine.read().unwrap();
                        let ledger = state.broker_server.broker.audit_ledger.lock().unwrap();

                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&json!({
                                    "active_policy_rules": policies.rules.len(),
                                    "audit_records_count": ledger.records.len(),
                                    "ledger_integrity": if ledger.verify_integrity().is_ok() { "Verified" } else { "Uninitialized/Error" }
                                })).unwrap()
                            }],
                            "isError": false
                        })
                    }
                    "scan_secrets" => {
                        let text = arguments.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        let res = engine.scan_and_sanitize(text);
                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&json!({
                                    "has_secret": res.has_secret,
                                    "matched_rules": res.matched_rules,
                                    "rule_count": res.matched_rules.len()
                                })).unwrap()
                            }],
                            "isError": false
                        })
                    }
                    "redact_secrets" => {
                        let text = arguments.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        let res = engine.scan_and_sanitize(text);
                        json!({
                            "content": [{ "type": "text", "text": res.sanitized_text }],
                            "isError": false
                        })
                    }
                    "mock_secrets" => {
                        let text = arguments.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        let res = engine.scan_and_sanitize(text);
                        json!({
                            "content": [{ "type": "text", "text": res.synthetic_text }],
                            "isError": false
                        })
                    }
                    "scan_path" => {
                        let session_id = state.current_session_id.as_deref();
                        let Some(sess_id) = session_id else {
                            let err_json = json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. No active broker session."
                                }],
                                "isError": true
                            });
                            let resp = JsonRpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req_id,
                                result: Some(err_json),
                                error: None,
                            };
                            let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                            let _ = writer.flush();
                            continue;
                        };

                        let target_path_str =
                            arguments.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        if target_path_str.trim().is_empty() {
                            let err_json = json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Fail-Closed: 'path' argument is required for scan_path."
                                }],
                                "isError": true
                            });
                            let resp = JsonRpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req_id,
                                result: Some(err_json),
                                error: None,
                            };
                            let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                            let _ = writer.flush();
                            continue;
                        }

                        let path = Path::new(target_path_str);
                        match authorize_mcp_file_read(state, sess_id, path) {
                            Ok(true) => {
                                let mut findings = Vec::new();
                                let mut fatal_err: Option<String> = None;

                                let workspace_path =
                                    match state.broker_server.configured_workspace() {
                                        Some(ws) => ws.to_path_buf(),
                                        None => std::env::current_dir()
                                            .unwrap_or_else(|_| std::path::PathBuf::from(".")),
                                    };

                                match crate::workspace_fs::WorkspaceRoot::pin(&workspace_path) {
                                    Ok(root) => match root.open_target(path) {
                                        Ok(crate::workspace_fs::WorkspaceObject::File(mut wf)) => {
                                            match wf.read_to_bytes_bounded(10_000_000) {
                                                Ok(Some(bytes)) => {
                                                    let content = String::from_utf8_lossy(&bytes);
                                                    for (idx, line) in content.lines().enumerate() {
                                                        let res = engine.scan_and_sanitize(line);
                                                        if res.has_secret {
                                                            findings.push(json!({
                                                                "file": target_path_str,
                                                                "line": idx + 1,
                                                                "rules": res.matched_rules,
                                                                "redacted": res.sanitized_text.trim()
                                                            }));
                                                        }
                                                    }
                                                }
                                                Ok(None) => {
                                                    findings.push(json!({
                                                        "error": "Target file exceeds maximum scan size"
                                                    }));
                                                }
                                                Err(e) => {
                                                    fatal_err = Some(e.to_string());
                                                }
                                            }
                                        }
                                        Ok(crate::workspace_fs::WorkspaceObject::Dir(wdir)) => {
                                            let mut files_scanned = 0usize;
                                            if let Err(e) = scan_mcp_directory(
                                                &wdir,
                                                state,
                                                sess_id,
                                                engine,
                                                &mut findings,
                                                0,
                                                &mut files_scanned,
                                            ) {
                                                fatal_err = Some(e);
                                            }
                                        }
                                        Err(
                                            crate::workspace_fs::WorkspaceOpenError::SymlinkOrReparse(
                                                e,
                                            ),
                                        )
                                        | Err(
                                            crate::workspace_fs::WorkspaceOpenError::WorkspaceEscape(
                                                e,
                                            ),
                                        ) => {
                                            fatal_err = Some(e);
                                        }
                                        Err(crate::workspace_fs::WorkspaceOpenError::NotFound(
                                            _,
                                        )) => {
                                            findings.push(json!({
                                                "error": "Target path does not exist or is unreadable"
                                            }));
                                        }
                                        Err(
                                            crate::workspace_fs::WorkspaceOpenError::UnsupportedType(
                                                _,
                                            ),
                                        ) => {
                                            findings.push(json!({
                                                "error": "Target path is not a regular file or directory"
                                            }));
                                        }
                                        Err(crate::workspace_fs::WorkspaceOpenError::Io(e)) => {
                                            findings.push(json!({ "error": e }));
                                        }
                                    },
                                    Err(e) => {
                                        fatal_err = Some(e.to_string());
                                    }
                                }

                                if let Some(err_msg) = fatal_err {
                                    json!({
                                        "content": [{ "type": "text", "text": err_msg }],
                                        "isError": true
                                    })
                                } else {
                                    json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&json!({
                                                "target": target_path_str,
                                                "leaks_found": findings.len(),
                                                "findings": findings
                                            })).unwrap()
                                        }],
                                        "isError": false
                                    })
                                }
                            }
                            Ok(false) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: scan_path denied by tool authorization policy."
                                }],
                                "isError": true
                            }),
                            Err(e) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": e
                                }],
                                "isError": true
                            }),
                        }
                    }
                    "eval_firewall_policy" => {
                        let session_id = state.current_session_id.as_deref();
                        match (session_id, state.next_sequence()) {
                            (Some(sess_id), Ok(sequence)) => {
                                let cmd = arguments
                                    .get("command")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");

                                let active_session = match state
                                    .broker_server
                                    .validate_session_with_peer_and_sequence(
                                        sess_id,
                                        Some(std::process::id()),
                                        Some(sequence),
                                    ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        let err_json = json!({
                                            "content": [{
                                                "type": "text",
                                                "text": format!("Security Violation: {}", e)
                                            }],
                                            "isError": true
                                        });
                                        let resp = JsonRpcResponse {
                                            jsonrpc: "2.0".to_string(),
                                            id: req_id,
                                            result: Some(err_json),
                                            error: None,
                                        };
                                        let _ = writeln!(
                                            writer,
                                            "{}",
                                            serde_json::to_string(&resp).unwrap()
                                        );
                                        let _ = writer.flush();
                                        continue;
                                    }
                                };

                                let verdict = crate::firewall::evaluate_firewall_command(cmd);
                                let session_fp = state
                                    .current_session_fingerprint
                                    .as_deref()
                                    .unwrap_or("unknown");
                                let sanitized_cmd =
                                    sanitize_firewall_cmd_for_audit(cmd, session_fp);

                                let ident = IdentityContext {
                                    pid: active_session.pid,
                                    ppid: None,
                                    executable_name: active_session.client_name,
                                    executable_path: active_session.executable_path,
                                    binary_hash: active_session.binary_hash,
                                    lineage: vec![],
                                    requester_type: active_session.requester_type,
                                    trust_tier: crate::identity::TrustTier::Tier1Restricted,
                                    trust_score: 45,
                                    is_interactive_tty: false,
                                    working_dir: state
                                        .broker_server
                                        .configured_workspace()
                                        .map(std::path::Path::to_path_buf)
                                        .unwrap_or_else(|| std::path::PathBuf::from(".")),
                                    git_repo: None,
                                };
                                let op_req = OperationRequest::new(
                                    ident,
                                    "TERMINAL_COMMAND",
                                    OperationType::McpToolCall("eval_firewall_policy".to_string()),
                                    &sanitized_cmd,
                                );
                                let decision = if verdict.allowed {
                                    AuthorizationDecision::AllowDelegated
                                } else {
                                    AuthorizationDecision::Deny {
                                        reason: format!("Firewall Block: {:?}", verdict.reasons),
                                    }
                                };

                                match crate::audit::AuditLedger::append_decision_atomic(
                                    &op_req, &decision, None,
                                ) {
                                    Ok(record) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&json!({
                                                "allowed": verdict.allowed,
                                                "risk_level": format!("{:?}", verdict.risk_level),
                                                "reasons": verdict.reasons,
                                                "audit_sequence": record.sequence_number
                                            })).unwrap()
                                        }],
                                        "isError": !verdict.allowed
                                    }),
                                    Err(e) => json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("Mandatory audit recording failed (fail-closed): {}", e)
                                        }],
                                        "isError": true
                                    }),
                                }
                            }
                            (Some(_), Err(e)) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("Security Violation: {}", e)
                                }],
                                "isError": true
                            }),
                            (None, _) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. No active broker session."
                                }],
                                "isError": true
                            }),
                        }
                    }
                    _ => json!({
                        "content": [{ "type": "text", "text": format!("Unknown tool: {}", tool_name) }],
                        "isError": true
                    }),
                };

                let resp = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req_id,
                    result: Some(tool_result),
                    error: None,
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                let _ = writer.flush();
            }
            _ => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req_id,
                    result: None,
                    error: Some(json!({
                        "code": -32601,
                        "message": format!("Method not found: {}", req.method)
                    })),
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&resp).unwrap());
                let _ = writer.flush();
            }
        }
    }
}

fn authorize_mcp_file_read(
    state: &McpGatewayState,
    session_id: &str,
    path: &Path,
) -> Result<bool, String> {
    let sequence = state
        .next_sequence()
        .map_err(|e| format!("Security Violation: {}", e))?;
    let auth_req = crate::ipc::IpcMessage::ToolAuthorizeRequest {
        session_id: session_id.to_string(),
        sequence,
        action: crate::tool_auth::ToolAction::FileRead {
            path: path.to_path_buf(),
        },
    };
    match crate::ipc::send_ipc_request(state.broker_port, &auth_req) {
        Ok(crate::ipc::IpcMessage::ToolAuthorizeResponse { allowed, .. }) => Ok(allowed),
        Ok(crate::ipc::IpcMessage::Error { code, message }) => {
            Err(format!("Tool Authorization Error [{}]: {}", code, message))
        }
        Err(e) => Err(format!("IPC transport communication error: {}", e)),
        _ => Err("Unexpected broker response".to_string()),
    }
}

fn sanitize_firewall_cmd_for_audit(cmd: &str, session_fp: &str) -> String {
    format!(
        "fp={} {}",
        session_fp,
        crate::firewall::sanitize_firewall_cmd_metadata(cmd)
    )
}

fn scan_mcp_directory(
    dir: &crate::workspace_fs::WorkspaceDir,
    state: &McpGatewayState,
    session_id: &str,
    engine: &SecretGuardEngine,
    findings: &mut Vec<Value>,
    depth: usize,
    files_scanned: &mut usize,
) -> Result<(), String> {
    if depth > crate::workspace_fs::MAX_SCAN_DEPTH
        || *files_scanned >= crate::workspace_fs::MAX_SCAN_FILES
    {
        return Ok(());
    }

    let names = match dir.list_child_names() {
        Ok(n) => n,
        Err(e) => {
            findings.push(json!({
                "directory": dir.full_path().to_string_lossy(),
                "error": format!("Failed to read directory: {}", e)
            }));
            return Ok(());
        }
    };

    for name in names {
        if *files_scanned >= crate::workspace_fs::MAX_SCAN_FILES {
            return Ok(());
        }
        let fname = name.to_string_lossy();
        if fname == ".git" || fname == "target" || fname == "node_modules" {
            continue;
        }

        let child_obj = match dir.open_child(&name) {
            Ok(obj) => obj,
            Err(crate::workspace_fs::WorkspaceOpenError::SymlinkOrReparse(_))
            | Err(crate::workspace_fs::WorkspaceOpenError::UnsupportedType(_)) => {
                continue; // Refuse to follow symlinks, Windows reparse points, or special files
            }
            Err(e) => {
                findings.push(json!({
                    "file": dir.full_path().join(&name).to_string_lossy(),
                    "error": e.to_string()
                }));
                continue;
            }
        };

        let child_path = match &child_obj {
            crate::workspace_fs::WorkspaceObject::File(f) => f.full_path().to_path_buf(),
            crate::workspace_fs::WorkspaceObject::Dir(d) => d.full_path().to_path_buf(),
        };

        // Authorize every child file/directory through ToolAuthorizationEngine before reading or recursing
        if !authorize_mcp_file_read(state, session_id, &child_path)? {
            continue;
        }

        match child_obj {
            crate::workspace_fs::WorkspaceObject::Dir(subdir) => {
                scan_mcp_directory(
                    &subdir,
                    state,
                    session_id,
                    engine,
                    findings,
                    depth + 1,
                    files_scanned,
                )?;
            }
            crate::workspace_fs::WorkspaceObject::File(mut wf) => {
                *files_scanned += 1;
                match wf.read_to_bytes_bounded(1_000_000) {
                    Ok(Some(bytes)) => {
                        let text = String::from_utf8_lossy(&bytes);
                        for (idx, line) in text.lines().enumerate() {
                            let res = engine.scan_and_sanitize(line);
                            if res.has_secret {
                                findings.push(json!({
                                    "file": wf.full_path().to_string_lossy(),
                                    "line": idx + 1,
                                    "rules": res.matched_rules,
                                    "redacted": res.sanitized_text.trim()
                                }));
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        findings.push(json!({
                            "file": wf.full_path().to_string_lossy(),
                            "error": format!("Failed to read file: {}", e)
                        }));
                    }
                }
            }
        }
    }
    Ok(())
}
