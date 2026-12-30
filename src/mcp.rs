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
    pub broker_transport: crate::ipc::IpcTransport,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    _uds_socket_guard: Option<std::sync::Arc<crate::ipc::UdsGatewaySocket>>,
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

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (broker_transport, uds_guard) = match std::sync::Arc::clone(&server)
            .start_uds_background()
        {
            Ok(guard) => {
                let transport = crate::ipc::IpcTransport::Uds(guard.socket_path().to_path_buf());
                (transport, Some(std::sync::Arc::new(guard)))
            }
            Err(e) => {
                eprintln!(
                    "Failed to start SecretGuard UDS IPC transport listener: {}",
                    e
                );
                return Self {
                    broker_server: server,
                    broker_transport: crate::ipc::IpcTransport::Disabled,
                    _uds_socket_guard: None,
                    current_session_id: None,
                    current_session_fingerprint: None,
                    sequence: std::sync::atomic::AtomicU64::new(0),
                };
            }
        };

        #[cfg(windows)]
        let broker_transport = match std::sync::Arc::clone(&server).start_background() {
            Ok(p) => crate::ipc::IpcTransport::Tcp(p),
            Err(e) => {
                eprintln!("Failed to start SecretGuard IPC transport listener: {}", e);
                return Self {
                    broker_server: server,
                    broker_transport: crate::ipc::IpcTransport::Disabled,
                    current_session_id: None,
                    current_session_fingerprint: None,
                    sequence: std::sync::atomic::AtomicU64::new(0),
                };
            }
        };

        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let broker_transport = {
            eprintln!("SecretGuard MCP IPC transport is unsupported on this OS without OS-verified peer credentials");
            return Self {
                broker_server: server,
                broker_transport: crate::ipc::IpcTransport::Disabled,
                current_session_id: None,
                current_session_fingerprint: None,
                sequence: std::sync::atomic::AtomicU64::new(0),
            };
        };

        // Authenticate by connecting to the real transport socket as a client.
        // The OS kernel establishes the client PID (UDS SO_PEERCRED/LOCAL_PEEREPID on Unix, GetExtendedTcpTable on Windows).
        let my_pid = std::process::id();
        let auth_msg = crate::ipc::IpcMessage::Authenticate {
            token: expected_token,
            client_name: "mcp-server".to_string(),
            pid: my_pid,
        };

        let session_id = match crate::ipc::send_ipc_auth_handshake(&broker_transport, &auth_msg) {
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
            broker_transport,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            _uds_socket_guard: uds_guard,
            current_session_id: session_id,
            current_session_fingerprint,
            sequence: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Creates an unauthenticated `McpGatewayState` with a disabled IPC transport for testing fail-closed paths.
    pub fn unauthenticated_for_test(server: std::sync::Arc<crate::ipc::IpcServer>) -> Self {
        Self {
            broker_server: server,
            broker_transport: crate::ipc::IpcTransport::Disabled,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            _uds_socket_guard: None,
            current_session_id: None,
            current_session_fingerprint: None,
            sequence: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Allocates the next monotonic request sequence number.
    ///
    /// Sequential processing assumption: `run_mcp_server_with_state` processes stdio
    /// JSON-RPC requests sequentially on a single loop, so allocated sequence numbers
    /// arrive in order at `AgentSessionManager::validate_session_at`. If concurrent
    /// request handling is ever introduced on a shared `McpGatewayState`, sequence
    /// allocation and validation must be synchronized together to avoid out-of-order
    /// `ReplayDetected` rejections.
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

/// Runs the MCP JSON-RPC stdio server loop sequentially against `state`.
///
/// Requests are handled one-by-one in arrival order, preserving monotonic
/// `McpGatewayState::next_sequence` ordering for session replay protection.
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

                                match crate::ipc::send_ipc_request_transport(
                                    &state.broker_transport,
                                    &auth_req,
                                ) {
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

                                match crate::ipc::send_ipc_request_transport(
                                    &state.broker_transport,
                                    &auth_req,
                                ) {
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

                                match crate::ipc::send_ipc_request_transport(
                                    &state.broker_transport,
                                    &call_req,
                                ) {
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
                        match (state.current_session_id.as_deref(), state.next_sequence()) {
                            (Some(sess_id), Ok(sequence)) => {
                                if let Err(e) =
                                    state.broker_server.validate_session_with_peer_and_sequence(
                                        sess_id,
                                        Some(std::process::id()),
                                        Some(sequence),
                                    )
                                {
                                    json!({
                                        "content": [{
                                            "type": "text",
                                            "text": format!("Security Violation: {}", e)
                                        }],
                                        "isError": true
                                    })
                                } else {
                                    let policy_res =
                                        state.broker_server.broker.policy_engine.read();
                                    match policy_res {
                                        Ok(policies) => {
                                            let audit_path = state
                                                .broker_server
                                                .tool_auth
                                                .audit_path()
                                                .map(std::path::Path::to_path_buf)
                                                .unwrap_or_else(
                                                    crate::audit::AuditLedger::get_default_path,
                                                );
                                            let (audit_records_count, ledger_integrity) =
                                                match crate::audit::AuditLedger::probe_and_load_readonly(
                                                    Some(&audit_path),
                                                ) {
                                                    crate::audit::AuditReadonlyLoad::Loaded(
                                                        ledger,
                                                    ) => (ledger.records.len(), "Verified"),
                                                    crate::audit::AuditReadonlyLoad::NotInitialized => {
                                                        (0, "Uninitialized")
                                                    }
                                                    crate::audit::AuditReadonlyLoad::PathUnreadable
                                                    | crate::audit::AuditReadonlyLoad::LoadError {
                                                        ..
                                                    } => (0, "Error/Tampered"),
                                                };
                                            let text = serde_json::to_string_pretty(&json!({
                                                "active_policy_rules": policies.rules.len(),
                                                "audit_records_count": audit_records_count,
                                                "ledger_integrity": ledger_integrity
                                            }))
                                            .unwrap_or_else(|_| "{}".to_string());
                                            json!({
                                                "content": [{
                                                    "type": "text",
                                                    "text": text
                                                }],
                                                "isError": false
                                            })
                                        }
                                        _ => json!({
                                            "content": [{
                                                "type": "text",
                                                "text": "Security Fail-Closed: internal security posture lock poisoned."
                                            }],
                                            "isError": true
                                        }),
                                    }
                                }
                            }
                            (None, _) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": "Security Violation: MCP client is unauthenticated. No active broker session."
                                }],
                                "isError": true
                            }),
                            (Some(_), Err(e)) => json!({
                                "content": [{
                                    "type": "text",
                                    "text": format!("Security Violation: {}", e)
                                }],
                                "isError": true
                            }),
                        }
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
                                let mut warnings = Vec::new();
                                let mut scan_truncated = false;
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
                                                    scan_mcp_text_contents(
                                                        target_path_str,
                                                        &content,
                                                        engine,
                                                        &mut findings,
                                                    );
                                                }
                                                Ok(None) => {
                                                    scan_truncated = true;
                                                    warnings.push(json!({
                                                        "warning": "Target file exceeds maximum scan size"
                                                    }));
                                                }
                                                Err(e) => {
                                                    fatal_err = Some(e.to_string());
                                                }
                                            }
                                        }
                                        Ok(crate::workspace_fs::WorkspaceObject::Dir(wdir)) => {
                                            let mut budget = McpScanBudget::default();
                                            if let Err(e) = scan_mcp_directory(
                                                &wdir,
                                                state,
                                                sess_id,
                                                engine,
                                                &mut findings,
                                                0,
                                                &mut budget,
                                            ) {
                                                fatal_err = Some(e);
                                            } else if budget.truncated {
                                                scan_truncated = true;
                                                warnings.push(json!({
                                                    "warning": format!(
                                                        "Workspace scan limit reached (max_files={}, max_dirs={}, max_dir_entries={}, max_depth={}); results truncated",
                                                        crate::workspace_fs::MAX_SCAN_FILES,
                                                        crate::workspace_fs::MAX_SCAN_DIRS,
                                                        crate::workspace_fs::MAX_DIR_ENTRIES,
                                                        crate::workspace_fs::MAX_SCAN_DEPTH
                                                    )
                                                }));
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
                                    let leaks_found = findings
                                        .iter()
                                        .filter(|f| f.get("rules").is_some())
                                        .count();
                                    let mut payload = json!({
                                        "target": target_path_str,
                                        "leaks_found": leaks_found,
                                        "truncated": scan_truncated,
                                        "findings": findings
                                    });
                                    if !warnings.is_empty() {
                                        payload["warnings"] = Value::Array(warnings);
                                    }
                                    json!({
                                        "content": [{
                                            "type": "text",
                                            "text": serde_json::to_string_pretty(&payload)
                                                .unwrap_or_else(|_| "{}".to_string())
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
                                let op_req = OperationRequest::with_diagnostic_resource(
                                    ident,
                                    "TERMINAL_COMMAND",
                                    OperationType::McpToolCall("eval_firewall_policy".to_string()),
                                    &sanitized_cmd,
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
                                    &op_req,
                                    &decision,
                                    state.broker_server.tool_auth.audit_path(),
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
    match crate::ipc::send_ipc_request_transport(&state.broker_transport, &auth_req) {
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

#[derive(Default)]
struct McpScanBudget {
    files_scanned: usize,
    dirs_visited: usize,
    truncated: bool,
}

#[derive(Clone, Copy)]
struct McpScanLimits {
    max_depth: usize,
    max_files: usize,
    max_dirs: usize,
    max_dir_entries: usize,
}

impl Default for McpScanLimits {
    fn default() -> Self {
        Self {
            max_depth: crate::workspace_fs::MAX_SCAN_DEPTH,
            max_files: crate::workspace_fs::MAX_SCAN_FILES,
            max_dirs: crate::workspace_fs::MAX_SCAN_DIRS,
            max_dir_entries: crate::workspace_fs::MAX_DIR_ENTRIES,
        }
    }
}

fn scan_mcp_directory(
    dir: &crate::workspace_fs::WorkspaceDir,
    state: &McpGatewayState,
    session_id: &str,
    engine: &SecretGuardEngine,
    findings: &mut Vec<Value>,
    depth: usize,
    budget: &mut McpScanBudget,
) -> Result<(), String> {
    scan_mcp_directory_with_limits(
        dir,
        state,
        session_id,
        engine,
        findings,
        depth,
        budget,
        McpScanLimits::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_mcp_directory_with_limits(
    dir: &crate::workspace_fs::WorkspaceDir,
    state: &McpGatewayState,
    session_id: &str,
    engine: &SecretGuardEngine,
    findings: &mut Vec<Value>,
    depth: usize,
    budget: &mut McpScanBudget,
    limits: McpScanLimits,
) -> Result<(), String> {
    if depth > limits.max_depth
        || budget.files_scanned >= limits.max_files
        || budget.dirs_visited >= limits.max_dirs
    {
        budget.truncated = true;
        return Ok(());
    }
    budget.dirs_visited += 1;

    let (names, dir_truncated) = match dir.list_child_names_bounded(limits.max_dir_entries) {
        Ok(res) => res,
        Err(e) => {
            findings.push(json!({
                "directory": dir.full_path().to_string_lossy(),
                "error": format!("Failed to read directory: {}", e)
            }));
            return Ok(());
        }
    };
    if dir_truncated {
        budget.truncated = true;
    }

    for name in names {
        if budget.files_scanned >= limits.max_files || budget.dirs_visited >= limits.max_dirs {
            budget.truncated = true;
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
            crate::workspace_fs::WorkspaceObject::Dir(d) => {
                if depth + 1 > limits.max_depth {
                    budget.truncated = true;
                    continue;
                }
                d.full_path().to_path_buf()
            }
        };

        // Authorize every child file/directory through ToolAuthorizationEngine before reading or recursing
        if !authorize_mcp_file_read(state, session_id, &child_path)? {
            continue;
        }

        match child_obj {
            crate::workspace_fs::WorkspaceObject::Dir(subdir) => {
                scan_mcp_directory_with_limits(
                    &subdir,
                    state,
                    session_id,
                    engine,
                    findings,
                    depth + 1,
                    budget,
                    limits,
                )?;
            }
            crate::workspace_fs::WorkspaceObject::File(mut wf) => {
                match wf.read_to_bytes_bounded(1_000_000) {
                    Ok(Some(bytes)) => {
                        budget.files_scanned += 1;
                        let text = String::from_utf8_lossy(&bytes);
                        let file_str = wf.full_path().to_string_lossy();
                        scan_mcp_text_contents(&file_str, &text, engine, findings);
                    }
                    Ok(None) => {
                        budget.truncated = true;
                    }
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

fn scan_mcp_text_contents(
    file_display: &str,
    text: &str,
    engine: &SecretGuardEngine,
    findings: &mut Vec<Value>,
) {
    let pem_blocks = crate::scanner::find_multiline_pem_blocks(text);
    for &(pem_start, _) in &pem_blocks {
        let line_no = 1 + text[..pem_start].bytes().filter(|&b| b == b'\n').count();
        findings.push(json!({
            "file": file_display,
            "line": line_no,
            "rules": ["Private Key Block"],
            "redacted": "[REDACTED]"
        }));
    }

    let base_ptr = text.as_ptr() as usize;
    for (idx, line) in text.lines().enumerate() {
        let line_start = line.as_ptr() as usize - base_ptr;
        let effective_line = crate::scanner::mask_line_pem_overlaps(line, line_start, &pem_blocks);
        if effective_line.trim().is_empty() {
            continue;
        }
        let res = engine.scan_and_sanitize(&effective_line);
        if res.has_secret {
            findings.push(json!({
                "file": file_display,
                "line": idx + 1,
                "rules": res.matched_rules,
                "redacted": res.sanitized_text.trim()
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RAII guard isolating `SECRETGUARD_DIR` and `SECRETGUARD_MCP_ALLOW_READ` per test
    /// and restoring prior values + cleaning up the temporary directory on drop (including panics).
    struct McpTestEnvGuard {
        prev_dir: Option<std::ffi::OsString>,
        prev_allow_read: Option<std::ffi::OsString>,
        base: std::path::PathBuf,
    }

    impl McpTestEnvGuard {
        fn new(label: &str, allow_read: Option<&str>) -> (Self, std::path::PathBuf) {
            static MCP_TEST_SEQ: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(1);
            let seq = MCP_TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "sg_mcp_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            let ws = base.join("ws");
            let sg_dir = base.join(".secretguard");
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&ws).expect("create test workspace");
            std::fs::create_dir_all(&sg_dir).expect("create test sg_dir");

            let prev_dir = std::env::var_os("SECRETGUARD_DIR");
            let prev_allow_read = std::env::var_os("SECRETGUARD_MCP_ALLOW_READ");
            std::env::set_var("SECRETGUARD_DIR", &sg_dir);
            match allow_read {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ"),
            }

            (
                Self {
                    prev_dir,
                    prev_allow_read,
                    base,
                },
                ws,
            )
        }
    }

    impl Drop for McpTestEnvGuard {
        fn drop(&mut self) {
            match &self.prev_dir {
                Some(v) => std::env::set_var("SECRETGUARD_DIR", v),
                None => std::env::remove_var("SECRETGUARD_DIR"),
            }
            match &self.prev_allow_read {
                Some(v) => std::env::set_var("SECRETGUARD_MCP_ALLOW_READ", v),
                None => std::env::remove_var("SECRETGUARD_MCP_ALLOW_READ"),
            }
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn test_scan_mcp_directory_enforces_dir_count_and_entry_limits() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_env_guard, ws) = McpTestEnvGuard::new("dir_limit", Some("1"));
        for i in 0..5 {
            std::fs::create_dir_all(ws.join(format!("d{}", i))).unwrap();
        }

        let state = McpGatewayState::try_new_with_workspace(Some(ws.clone())).unwrap();
        let sess_id = state
            .current_session_id
            .clone()
            .expect("verified session id");
        let fp = state
            .current_session_fingerprint
            .clone()
            .expect("verified session fingerprint");
        let cap = crate::tool_auth::SessionCapability {
            allow_file_read: true,
            ..Default::default()
        };
        state
            .broker_server
            .tool_auth
            .set_session_capability(&fp, cap);

        let pinned = crate::workspace_fs::WorkspaceRoot::pin(&ws).unwrap();
        let engine = SecretGuardEngine::new();
        let mut findings = Vec::new();
        let mut budget = McpScanBudget::default();

        scan_mcp_directory_with_limits(
            &pinned.root_dir(),
            &state,
            &sess_id,
            &engine,
            &mut findings,
            0,
            &mut budget,
            McpScanLimits {
                max_depth: 8,
                max_files: 100,
                max_dirs: 2,
                max_dir_entries: 100,
            },
        )
        .expect("bounded scan");

        assert_eq!(budget.dirs_visited, 2);
        assert!(budget.truncated);
    }

    #[test]
    fn test_scan_mcp_text_contents_detects_multiline_pem_and_redacts() {
        let engine = SecretGuardEngine::new();
        let begin_key = ["-----", "BEGIN RSA PRIVATE KEY-----"].concat();
        let end_key = ["-----", "END RSA PRIVATE KEY-----"].concat();
        let content = format!(
            "# header comment\n{}\nMIIEowIBAAKCAQEA123456\n{}\n",
            begin_key, end_key
        );
        let mut findings = Vec::new();
        scan_mcp_text_contents("key.pem", &content, &engine, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["line"], 2);
        assert_eq!(findings[0]["redacted"], "[REDACTED]");
        assert_eq!(findings[0]["rules"][0], "Private Key Block");
    }

    #[test]
    fn test_get_security_posture_requires_authenticated_session() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_env_guard, ws) = McpTestEnvGuard::new("posture_auth", None);

        let mut state = McpGatewayState::try_new_with_workspace(Some(ws)).unwrap();
        state.current_session_id = None;

        let req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_security_posture","arguments":{}}}"#;
        let mut input = std::io::Cursor::new(format!("{}\n", std::str::from_utf8(req).unwrap()));
        let mut output = Vec::new();
        let engine = SecretGuardEngine::new();
        run_mcp_server_with_state(&engine, &mut input, &mut output, &state);

        let resp_str = String::from_utf8(output).unwrap();
        let resp: Value = serde_json::from_str(resp_str.trim()).unwrap();
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("unauthenticated"));
    }

    #[test]
    fn test_scan_mcp_text_contents_preserves_same_line_secret_with_pem_boundary() {
        let engine = SecretGuardEngine::new();
        let begin_key = ["-----", "BEGIN RSA PRIVATE KEY-----"].concat();
        let end_key = ["-----", "END RSA PRIVATE KEY-----"].concat();
        let aws_key = ["AKIA", "9X8W7V6U5T4S3R2Q"].concat();
        let content = format!(
            "KEY={} {}\nMIIEowIBAAKCAQEA\n{}\n",
            aws_key, begin_key, end_key
        );
        let mut findings = Vec::new();
        scan_mcp_text_contents("mixed.txt", &content, &engine, &mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0]["rules"][0], "Private Key Block");
        assert!(findings[1]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str() == Some("AWS Access Key")));
    }

    #[test]
    fn test_get_security_posture_rejects_revoked_session() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_env_guard, ws) = McpTestEnvGuard::new("posture_rev", None);

        let state = McpGatewayState::try_new_with_workspace(Some(ws)).unwrap();
        let sess_id = state.current_session_id.as_deref().unwrap().to_string();
        state
            .broker_server
            .tool_auth
            .sessions()
            .revoke_session(&sess_id, "test revocation")
            .unwrap();

        let req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_security_posture","arguments":{}}}"#;
        let mut input = std::io::Cursor::new(format!("{}\n", std::str::from_utf8(req).unwrap()));
        let mut output = Vec::new();
        let engine = SecretGuardEngine::new();
        run_mcp_server_with_state(&engine, &mut input, &mut output, &state);

        let resp_str = String::from_utf8(output).unwrap();
        let resp: Value = serde_json::from_str(resp_str.trim()).unwrap();
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.to_lowercase().contains("revoked"));
    }

    #[test]
    fn test_scan_path_truncation_exposes_top_level_flag_and_accurate_leaks_found() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_env_guard, ws) = McpTestEnvGuard::new("trunc_flag", Some("1"));
        // Create an 11 MB clean file (> 10 MB scan_path limit) to trigger truncation
        std::fs::write(ws.join("huge.bin"), vec![b'a'; 11 * 1024 * 1024]).unwrap();

        let state = McpGatewayState::try_new_with_workspace(Some(ws)).unwrap();
        let fp = state.current_session_fingerprint.as_deref().unwrap();
        state.broker_server.tool_auth.set_session_capability(
            fp,
            crate::tool_auth::SessionCapability {
                allow_file_read: true,
                ..Default::default()
            },
        );

        let req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_path","arguments":{"path":"huge.bin"}}}"#;
        let mut input = std::io::Cursor::new(format!("{}\n", std::str::from_utf8(req).unwrap()));
        let mut output = Vec::new();
        let engine = SecretGuardEngine::new();
        run_mcp_server_with_state(&engine, &mut input, &mut output, &state);

        let resp_str = String::from_utf8(output).unwrap();
        let resp: Value = serde_json::from_str(resp_str.trim()).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let body: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["leaks_found"], 0);
        assert_eq!(body["truncated"], true);
        assert!(!body["warnings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_scan_mcp_directory_stops_before_authorizing_beyond_max_depth() {
        let _lock = crate::vault::TERMINAL_INPUT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_env_guard, ws) = McpTestEnvGuard::new("depth_auth", Some("1"));
        std::fs::create_dir_all(ws.join("sub").join("deep")).unwrap();

        let state = McpGatewayState::try_new_with_workspace(Some(ws.clone())).unwrap();
        let sess_id = state.current_session_id.clone().unwrap();
        let fp = state.current_session_fingerprint.clone().unwrap();
        state.broker_server.tool_auth.set_session_capability(
            &fp,
            crate::tool_auth::SessionCapability {
                allow_file_read: true,
                ..Default::default()
            },
        );

        let pinned = crate::workspace_fs::WorkspaceRoot::pin(&ws).unwrap();
        let engine = SecretGuardEngine::new();
        let mut findings = Vec::new();
        let mut budget = McpScanBudget::default();

        scan_mcp_directory_with_limits(
            &pinned.root_dir(),
            &state,
            &sess_id,
            &engine,
            &mut findings,
            0,
            &mut budget,
            McpScanLimits {
                max_depth: 0,
                max_files: 100,
                max_dirs: 100,
                max_dir_entries: 100,
            },
        )
        .expect("depth-bounded scan");

        assert_eq!(budget.dirs_visited, 1);
        assert!(budget.truncated);
        let ledger =
            crate::audit::AuditLedger::load(Some(&crate::audit::AuditLedger::get_default_path()))
                .unwrap();
        assert_eq!(
            ledger.records.len(),
            0,
            "subdir beyond max_depth must not be authorized"
        );
    }
}
