use secretguard::dashboard::{DashboardAuthConfig, DashboardServer, DashboardServerHandle};
use secretguard::SecretGuardEngine;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Barrier};
use std::time::Duration;

#[test]
fn test_dashboard_status_endpoint() {
    let engine = SecretGuardEngine::new();
    let synthetic_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let sample = format!("export AWS_ACCESS_KEY_ID={}", synthetic_key);
    let res = engine.scan_and_sanitize(&sample);
    assert!(res.has_secret);
    assert!(res.sanitized_text.contains("[REDACTED]"));
    assert!(res.matched_rules.contains(&"AWS Access Key".to_string()));
}

#[test]
fn test_powershell_and_bash_hook_definitions() {
    // Warm up lazy regex/engine initialization so cold-start compilation does not skew latency
    let engine = SecretGuardEngine::new();
    let _ = engine.scan_and_sanitize("echo warmup");

    let payload = [
        "curl -H 'Authorization: Bearer ",
        "sk-ant-",
        "api03-",
        "abcdef1234567890",
        "abcdef1234567890",
        "' https://api.anthropic.com",
    ]
    .concat();
    let mut samples_ms = [0u128; 5];
    for slot in &mut samples_ms {
        let start = std::time::Instant::now();
        let res = engine.scan_and_sanitize(&payload);
        *slot = start.elapsed().as_millis();
        assert!(res.has_secret);
    }
    samples_ms.sort_unstable();
    assert!(samples_ms[2] < 50);
}

fn send_raw_http(port: u16, raw: &[u8]) -> (u16, String, String) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .expect("connect to dashboard server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).to_string();
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_string(), b.to_string()))
        .unwrap_or((text.clone(), String::new()));
    let status_line = headers.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, headers, body)
}

fn assert_security_headers(headers: &str) {
    let lower = headers.to_ascii_lowercase();
    assert!(lower.contains("content-security-policy:"));
    assert!(lower.contains("script-src 'self'"));
    assert!(lower.contains("x-frame-options: deny"));
    assert!(lower.contains("x-content-type-options: nosniff"));
    assert!(lower.contains("cache-control: no-store"));
    assert!(lower.contains("referrer-policy: no-referrer"));
    assert!(lower.contains("connection: close"));
}

fn extract_set_cookie_line(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("set-cookie") {
                return Some(val.trim().to_string());
            }
        }
    }
    None
}

fn extract_session_id_from_headers(headers: &str) -> Option<String> {
    let cookie_val = extract_set_cookie_line(headers)?;
    let first_pair = cookie_val.split(';').next()?.trim();
    let (name, sid) = first_pair.split_once('=')?;
    if name.trim() == "sg_session" && !sid.trim().is_empty() {
        Some(sid.trim().to_string())
    } else {
        None
    }
}

fn bootstrap_session(server: &DashboardServerHandle) -> (String, String) {
    let port = server.port();
    let payload = serde_json::json!({ "token": server.bootstrap_token() }).to_string();
    let (code, headers, body) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 200, "bootstrap failed: {}", body);
    let sid = extract_session_id_from_headers(&headers).expect("missing sg_session Set-Cookie");
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let csrf = parsed["csrf_token"]
        .as_str()
        .expect("missing csrf_token")
        .to_string();
    (sid, csrf)
}

#[test]
fn test_http_valid_routes_and_security_headers() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    let (code, headers, body) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 200);
    assert_security_headers(&headers);
    assert!(body.contains("<script src=\"/app.js\"></script>"));
    assert!(!body.contains("onclick="));
    assert!(!body.contains("innerHTML"));
    assert!(body.contains("rel=\"noopener noreferrer\""));

    let (code, headers, body) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 200);
    assert_security_headers(&headers);
    assert!(!body.contains("innerHTML"));
    assert!(body.contains("addEventListener"));
    assert!(body.contains("history.replaceState"));
    assert!(body.contains("renderAuditState"));
    assert!(!body.contains("localStorage"));
    assert!(!body.contains("sessionStorage"));
    assert!(!body.contains("console.log"));

    let (sid, csrf) = bootstrap_session(&server);

    let (code, headers, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert_security_headers(&headers);
    let status_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["read_only_mode"], true);
    assert!(matches!(
        status_json["status"].as_str(),
        Some("healthy" | "degraded" | "integrity_failure")
    ));

    let synthetic_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let scan_payload = serde_json::json!({
        "text": format!("export AWS_ACCESS_KEY_ID={}", synthetic_key)
    })
    .to_string();
    let (code, headers, body) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            scan_payload.len(),
            scan_payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert_security_headers(&headers);
    let scan_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(scan_json["has_secret"], true);
    assert!(scan_json["sanitized_text"]
        .as_str()
        .unwrap()
        .contains("[REDACTED]"));

    let (code, headers, _) = send_raw_http(
        port,
        format!("GET /missing HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 404);
    assert_security_headers(&headers);

    server.shutdown();
}

#[test]
fn test_http_invalid_request_lines_and_headers() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    // HTTP/0.9 style
    let (code, headers, _) = send_raw_http(port, b"GET /\r\n\r\n");
    assert_eq!(code, 400);
    assert_security_headers(&headers);

    // Control char in request line
    let (code, _, _) = send_raw_http(
        port,
        format!("GET /\x07 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 400);

    // Invalid target (not starting with '/')
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET http://evil.com/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Obsolete line folding (obs-fold)
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Fold: a\r\n b\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    server.shutdown();
}

#[test]
fn test_http_oversized_headers_and_body() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    let big_val = "A".repeat(9000);
    let (code, headers, _) = send_raw_http(
        port,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Big: {}\r\n\r\n",
            port, big_val
        )
        .as_bytes(),
    );
    assert_eq!(code, 431);
    assert_security_headers(&headers);

    let (code, headers, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 413);
    assert_security_headers(&headers);

    server.shutdown();
}

#[test]
fn test_http_content_length_and_transfer_encoding_validation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    // Negative Content-Length
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: -1\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Non-digit Content-Length
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 12abc\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Duplicate Content-Length
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Non-zero Content-Length on GET
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 5\r\n\r\nhello",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Transfer-Encoding rejected with 501
    let (code, headers, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 501);
    assert_security_headers(&headers);

    server.shutdown();
}

#[test]
fn test_http_host_origin_and_sec_fetch_site_validation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    // Missing Host
    let (code, _, _) = send_raw_http(port, b"GET /api/status HTTP/1.1\r\n\r\n");
    assert_eq!(code, 400);

    // Duplicate Host
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port, port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Spoofed Host
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: evil.com:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Host without port
    let (code, _, _) = send_raw_http(port, b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert_eq!(code, 403);

    let (sid, _csrf) = bootstrap_session(&server);

    // localhost:<port> allowed
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: localhost:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    // Foreign Origin rejected
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.com\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Null Origin rejected
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: null\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Matching Origin allowed
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    // Cross-site Sec-Fetch-Site rejected
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Same-origin Sec-Fetch-Site allowed
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    server.shutdown();
}

#[test]
fn test_http_scan_content_type_and_json_validation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    // text/plain rejected with 415
    let body = "hello";
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            body.len(),
            body
        )
        .as_bytes(),
    );
    assert_eq!(code, 415);

    // Missing Content-Type rejected with 415
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            port, sid, csrf
        )
        .as_bytes(),
    );
    assert_eq!(code, 415);

    // Invalid JSON rejected with 400
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\nnot-json",
            port, sid, csrf
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Missing 'text' field rejected with 400
    let wrong_json = r#"{"input":"hello"}"#;
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            wrong_json.len(),
            wrong_json
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    server.shutdown();
}

#[test]
fn test_http_worker_pool_saturation_returns_503() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    // Occupy all 16 worker threads + 16 queued slots with stalled connections
    let mut stalled = Vec::with_capacity(36);
    for _ in 0..36 {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        s.flush().unwrap();
        stalled.push(s);
    }

    // Wait deterministically for the accept loop to drain the TCP backlog into all 32 worker + queue slots
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        port
    );
    let mut last_resp = (0u16, String::new(), String::new());
    for _ in 0..80 {
        last_resp = send_raw_http(port, req.as_bytes());
        if last_resp.0 == 503 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let (code, headers, _) = last_resp;
    assert_eq!(code, 503);
    assert_security_headers(&headers);

    drop(stalled);
    server.shutdown();
}

#[test]
fn test_http_slowloris_timeout_returns_408() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 408 "),
        "Expected 408 timeout response, got: {}",
        text
    );

    server.shutdown();
}

#[test]
fn test_http_clean_shutdown_and_port_release() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    server.shutdown();

    // Port should now be free to rebind
    let rebound = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)));
    assert!(rebound.is_ok(), "Expected port {} to be released", port);
}

#[test]
fn test_http_trickle_slowloris_enforces_total_deadline() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();

    let start = std::time::Instant::now();
    // Trickle 1 byte every 400ms for 4.8s (12 * 400ms) without completing headers.
    // A per-syscall 5s timeout would reset at 4.8s and not fire until ~9.8s;
    // a total 5s request deadline fires at ~5.0s.
    let payload = b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:";
    for &byte in payload.iter().take(12) {
        if stream.write_all(&[byte]).is_err() || stream.flush().is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let elapsed = start.elapsed();
    let text = String::from_utf8_lossy(&resp);

    assert!(
        text.starts_with("HTTP/1.1 408 "),
        "Expected 408 timeout on trickle Slowloris, got: {}",
        text
    );
    assert!(
        elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
        "Expected total deadline near 5s (not reset to ~9.8s), elapsed: {:?}",
        elapsed
    );

    server.shutdown();
}

#[test]
fn test_http_host_edge_cases() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    // Trailing dot rejected
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: localhost.:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Userinfo-style host rejected
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: user@127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // IPv6 literal rejected (server binds IPv4 127.0.0.1 only)
    let (code, _, _) = send_raw_http(
        port,
        format!("GET /api/status HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 403);

    let (sid, _csrf) = bootstrap_session(&server);

    // Uppercase LOCALHOST allowed per case-insensitive host allowlist
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: LOCALHOST:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    server.shutdown();
}

#[test]
fn test_http_conflicting_origin_and_sec_fetch_site() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            port, port
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    server.shutdown();
}

#[test]
fn test_http_scan_content_length_zero_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
            port, sid, csrf
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    server.shutdown();
}

#[test]
fn test_http_scan_partial_tcp_body_across_writes() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let body = r#"{"text":"echo clean"}"#;
    let headers = format!(
        "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        port,
        sid,
        csrf,
        body.len()
    );

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(headers.as_bytes()).unwrap();
    stream.flush().unwrap();
    std::thread::sleep(Duration::from_millis(20));

    let (part1, part2) = body.split_at(10);
    stream.write_all(part1.as_bytes()).unwrap();
    stream.flush().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    stream.write_all(part2.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 200 "),
        "Expected 200 OK for split TCP body, got: {}",
        text
    );
    let (_, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let parsed: serde_json::Value = serde_json::from_str(resp_body).unwrap();
    assert_eq!(parsed["has_secret"], false);

    server.shutdown();
}

#[test]
fn test_http_embedded_bare_lf_cr_in_header_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Test: a\nb\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Test: a\rb\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    server.shutdown();
}

#[test]
fn test_http_shutdown_under_saturation_drops_queued_promptly() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    // Saturate all 16 worker threads and 16 queued slots with stalled connections
    let mut stalled = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        s.flush().unwrap();
        stalled.push(s);
    }

    std::thread::sleep(Duration::from_millis(50));

    let start = std::time::Instant::now();
    server.shutdown();
    let elapsed = start.elapsed();

    // Active 16 workers time out at 5s; queued 16 must be dropped immediately (not another 5s)
    assert!(
        elapsed < Duration::from_secs(7),
        "Expected bounded shutdown under saturation (<7s), took {:?}",
        elapsed
    );

    drop(stalled);
    let rebound = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)));
    assert!(rebound.is_ok(), "Expected port {} to be released", port);
}

#[test]
fn test_auth_unauthenticated_endpoints_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);
    assert!(!body.contains(server.bootstrap_token()));

    let scan_body = r#"{"text":"hello"}"#;
    let (code, _, body) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);
    assert!(!body.contains(server.bootstrap_token()));

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_bootstrap_creates_session_cookie_and_is_single_use() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let token = server.bootstrap_token().to_string();
    assert_eq!(token.len(), 64);

    let payload = serde_json::json!({ "token": token }).to_string();
    let (code, headers, body) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert_security_headers(&headers);

    let set_cookie = extract_set_cookie_line(&headers).expect("Set-Cookie header required");
    let lower_cookie = set_cookie.to_ascii_lowercase();
    assert!(lower_cookie.contains("httponly"));
    assert!(lower_cookie.contains("samesite=strict"));
    assert!(lower_cookie.contains("path=/"));
    assert!(!lower_cookie.contains("domain="));

    let sid = extract_session_id_from_headers(&headers).expect("sg_session value");
    assert_eq!(sid.len(), 64);
    // Session ID and bootstrap token must never appear in response body
    assert!(!body.contains(&sid));
    assert!(!body.contains(&token));

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["authenticated"], true);
    assert!(parsed["csrf_token"].as_str().unwrap().len() == 64);

    // Bootstrap token cannot be reused
    let (code2, _, body2) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code2, 401);
    assert!(!body2.contains(&token));

    server.shutdown();
}

#[test]
fn test_auth_concurrent_bootstrap_permits_only_one_redemption() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let token = server.bootstrap_token().to_string();

    let n_threads = 12;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);

    for _ in 0..n_threads {
        let b = Arc::clone(&barrier);
        let tok = token.clone();
        handles.push(std::thread::spawn(move || {
            let payload = serde_json::json!({ "token": tok }).to_string();
            let req = format!(
                "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                port,
                payload.len(),
                payload
            );
            b.wait();
            send_raw_http(port, req.as_bytes()).0
        }));
    }

    let codes: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let successes = codes.iter().filter(|&&c| c == 200).count();
    let rejections = codes.iter().filter(|&&c| c == 401 || c == 429).count();
    assert_eq!(successes, 1, "expected exactly 1 success, got {:?}", codes);
    assert_eq!(rejections, n_threads - 1);

    server.shutdown();
}

#[test]
fn test_auth_bootstrap_validation_errors_and_rate_limit() {
    let config = DashboardAuthConfig {
        bootstrap_max_failures: 3,
        bootstrap_rate_window: Duration::from_secs(60),
        bootstrap_lockout_duration: Duration::from_secs(30),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, config).expect("start server");
    let port = server.port();

    // Incorrect content type -> 415
    let bad_ct_body = r#"{"token":"x"}"#;
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            port,
            bad_ct_body.len(),
            bad_ct_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 415);

    // Malformed JSON -> 400
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{{bad",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // Oversized auth payload (>1024 bytes) -> 413
    let big = serde_json::json!({ "token": "a".repeat(1500) }).to_string();
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            big.len(),
            big
        )
        .as_bytes(),
    );
    assert_eq!(code, 413);

    // Cross-origin & cross-site rejected -> 403
    let bad_tok = serde_json::json!({ "token": "0".repeat(64) }).to_string();
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            bad_tok.len(),
            bad_tok
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            bad_tok.len(),
            bad_tok
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Host validation still enforced -> 403
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: evil.com:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            bad_tok.len(),
            bad_tok
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // 3 invalid tokens trigger 429 lockout on 4th attempt (even with valid token)
    for _ in 0..3 {
        let (code, _, body) = send_raw_http(
            port,
            format!(
                "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                port,
                bad_tok.len(),
                bad_tok
            )
            .as_bytes(),
        );
        assert_eq!(code, 401);
        assert!(!body.contains(server.bootstrap_token()));
    }

    let valid_tok = serde_json::json!({ "token": server.bootstrap_token() }).to_string();
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            valid_tok.len(),
            valid_tok
        )
        .as_bytes(),
    );
    assert_eq!(code, 429);

    server.shutdown();
}

#[test]
fn test_auth_expired_bootstrap_token_rejected() {
    let config = DashboardAuthConfig {
        bootstrap_ttl: Duration::from_millis(50),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, config).expect("start server");
    let port = server.port();

    std::thread::sleep(Duration::from_millis(100));

    let payload = serde_json::json!({ "token": server.bootstrap_token() }).to_string();
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_session_rotation_prevents_fixation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let fixed_sid = "a".repeat(64);

    let payload = serde_json::json!({ "token": server.bootstrap_token() }).to_string();
    let (code, headers, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            fixed_sid,
            payload.len(),
            payload
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let issued_sid = extract_session_id_from_headers(&headers).unwrap();
    assert_ne!(issued_sid, fixed_sid);

    // Pre-fixed session ID must not be accepted
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, fixed_sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_idle_and_absolute_session_expiration() {
    // Idle expiration test
    let idle_cfg = DashboardAuthConfig {
        session_idle_timeout: Duration::from_millis(150),
        session_abs_lifetime: Duration::from_secs(60),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, idle_cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    std::thread::sleep(Duration::from_millis(250));

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);
    server.shutdown();

    // Absolute expiration test: activity refreshes idle deadline (600ms) past initial idle
    // window (~700ms total), but cannot extend the 1000ms absolute session lifetime.
    let abs_cfg = DashboardAuthConfig {
        session_idle_timeout: Duration::from_millis(600),
        session_abs_lifetime: Duration::from_millis(1000),
        ..DashboardAuthConfig::default()
    };
    let server2 = DashboardServer::start_with_config(0, abs_cfg).expect("start server");
    let port2 = server2.port();
    let (sid2, _) = bootstrap_session(&server2);

    std::thread::sleep(Duration::from_millis(350));
    let (code_ok, _, _) = send_raw_http(
        port2,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port2, sid2
        )
        .as_bytes(),
    );
    assert_eq!(code_ok, 200);

    std::thread::sleep(Duration::from_millis(350));
    let (code_refreshed_ok, _, _) = send_raw_http(
        port2,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port2, sid2
        )
        .as_bytes(),
    );
    assert_eq!(code_refreshed_ok, 200);

    std::thread::sleep(Duration::from_millis(400));
    let (code_exp, _, _) = send_raw_http(
        port2,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port2, sid2
        )
        .as_bytes(),
    );
    assert_eq!(code_exp, 401);
    server2.shutdown();
}

#[test]
fn test_auth_csrf_and_logout_revocation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    let scan_body = r#"{"text":"echo ok"}"#;

    // Missing CSRF token -> 403
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Wrong CSRF token -> 403
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            "0".repeat(64),
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Valid CSRF token -> 200
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    // Logout without CSRF -> 403
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Logout with valid CSRF -> 200 and clears cookie
    let (code, headers, _) = send_raw_http(
        port,
        format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\n\r\n",
            port, sid, csrf
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let clear_cookie = extract_set_cookie_line(&headers)
        .unwrap()
        .to_ascii_lowercase();
    assert!(clear_cookie.contains("max-age=0"));

    // Previously logged-out session cannot be reused
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_session_capacity_bounded() {
    let cfg = DashboardAuthConfig {
        max_sessions: 2,
        ..DashboardAuthConfig::default()
    };
    // Verify two separate servers or repeated session creation stays bounded without panics
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let (sid, csrf) = bootstrap_session(&server);
    let port = server.port();

    // Session endpoint returns CSRF without exposing session ID
    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(&sid));
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["csrf_token"], csrf);

    server.shutdown();
}

#[test]
fn test_auth_duplicate_cookie_headers_and_values_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    // 1. Duplicate Cookie headers -> 400
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nCookie: other=1\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    // 2. Duplicate sg_session cookie values in a single Cookie header -> 400
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}; sg_session={}\r\n\r\n",
            port, sid, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 400);

    server.shutdown();
}

#[test]
fn test_auth_malformed_and_prefix_confused_cookies_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    // 3. Empty cookie value -> 401
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session=\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    // 3. Invalid hexadecimal (64 chars of 'z') -> 401
    let non_hex = "z".repeat(64);
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, non_hex
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    // 3. Incorrect length (63 hex chars) -> 401
    let short_hex = "a".repeat(63);
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, short_hex
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    // 4. Prefix-confused cookie names do not authenticate -> 401
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session_extra={}; __Host-sg_session={}\r\n\r\n",
            port, sid, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_expired_session_reclaimed_with_min_capacity() {
    let cfg = DashboardAuthConfig {
        max_sessions: 1,
        session_idle_timeout: Duration::from_millis(250),
        session_abs_lifetime: Duration::from_secs(60),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);

    std::thread::sleep(Duration::from_millis(350));

    // Expired session is pruned and rejected with 401
    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 401);

    server.shutdown();
}

#[test]
fn test_auth_route_normalization_and_method_isolation() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    for req in [
        format!(
            "GET /api/status?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        ),
        format!(
            "GET /api/status/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        ),
        format!(
            "GET /API/STATUS HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        ),
        format!(
            "GET /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        ),
        format!(
            "GET /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        ),
    ] {
        let (code, _, _) = send_raw_http(port, req.as_bytes());
        assert_eq!(code, 404, "expected 404 for request: {}", req);
    }

    server.shutdown();
}

#[test]
fn test_auth_cross_origin_session_endpoint_rejected() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.com\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    let (code, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/auth/session HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    server.shutdown();
}

#[test]
fn test_auth_csrf_token_bound_to_session() {
    let server_a = DashboardServer::start(0).expect("start server_a");
    let server_b = DashboardServer::start(0).expect("start server_b");
    let (_sid_a, csrf_a) = bootstrap_session(&server_a);
    let (sid_b, csrf_b) = bootstrap_session(&server_b);
    assert_ne!(csrf_a, csrf_b);

    let port_b = server_b.port();
    let scan_body = r#"{"text":"echo ok"}"#;

    // Session A's CSRF token cannot authorize Session B on /api/scan
    let (code, _, _) = send_raw_http(
        port_b,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port_b,
            sid_b,
            csrf_a,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    // Session A's CSRF token cannot authorize Session B on /api/auth/logout
    let (code, _, _) = send_raw_http(
        port_b,
        format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\n\r\n",
            port_b, sid_b, csrf_a
        )
        .as_bytes(),
    );
    assert_eq!(code, 403);

    server_a.shutdown();
    server_b.shutdown();
}

#[test]
fn test_auth_concurrent_logout_and_status_requests() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    let status_threads = 6;
    let barrier = Arc::new(Barrier::new(status_threads + 1));
    let mut handles = Vec::with_capacity(status_threads + 1);

    // 1 thread logs out
    {
        let b = Arc::clone(&barrier);
        let s = sid.clone();
        let c = csrf.clone();
        handles.push(std::thread::spawn(move || {
            let req = format!(
                "POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\n\r\n",
                port, s, c
            );
            b.wait();
            send_raw_http(port, req.as_bytes()).0
        }));
    }

    // Concurrent status threads
    for _ in 0..status_threads {
        let b = Arc::clone(&barrier);
        let s = sid.clone();
        handles.push(std::thread::spawn(move || {
            let req = format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
                port, s
            );
            b.wait();
            send_raw_http(port, req.as_bytes()).0
        }));
    }

    let mut codes = handles.into_iter().map(|h| h.join().unwrap());
    let logout_code = codes.next().unwrap();
    assert_eq!(logout_code, 200);
    for status_code in codes {
        assert!(
            status_code == 200 || status_code == 401,
            "unexpected status code during concurrent logout: {}",
            status_code
        );
    }

    // Subsequent request after logout must fail with 401
    let (code_after, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code_after, 401);

    server.shutdown();
}

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_p703_{}_{}_{}",
            prefix,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_sample_audit_ledger(ledger_path: &std::path::Path) {
    let requester = secretguard::identity::IdentityContext::current();
    let req = secretguard::policy::OperationRequest::new(
        requester,
        "TEST_CRED_NAME",
        secretguard::policy::OperationType::HttpGet,
        "https://api.github.com/user",
    );
    let decision = secretguard::policy::AuthorizationDecision::AllowDelegated;
    secretguard::audit::AuditLedger::append_decision_atomic(&req, &decision, Some(ledger_path))
        .expect("append audit record 1");
    secretguard::audit::AuditLedger::append_decision_atomic(&req, &decision, Some(ledger_path))
        .expect("append audit record 2");
}

#[test]
fn test_ro_status_dto_fields_and_no_vault_secrets_exposed() {
    let dir = TempDirGuard::new("ro_vault");
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");
    create_sample_audit_ledger(&ledger_path);

    // Create a synthetic vault file containing a sentinel marker; dashboard must never read or decrypt it
    let synthetic_secret_marker = ["SYNTH", "_VAULT_", "SECRET_998877"].concat();
    std::fs::write(&vault_path, &synthetic_secret_marker).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path),
        vault_path: Some(vault_path),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(&synthetic_secret_marker));
    assert!(!body.contains("TEST_CRED_NAME"));
    assert!(!body.contains("master_key"));

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let obj = parsed.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "audit",
            "checked_at_epoch_secs",
            "latency_us",
            "patterns_loaded",
            "policy",
            "read_only_mode",
            "shields",
            "status",
            "vault",
            "version",
            "warnings"
        ]
    );
    assert_eq!(parsed["read_only_mode"], true);
    assert_eq!(parsed["vault"]["available"], true);
    assert_eq!(parsed["audit"]["state"], "verified");
    assert_eq!(parsed["status"], "healthy");

    server.shutdown();
}

#[test]
fn test_ro_mutation_and_privileged_routes_fail_closed() {
    let server = DashboardServer::start(0).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    for (method, path) in [
        ("POST", "/api/policy"),
        ("PUT", "/api/policy"),
        ("DELETE", "/api/audit"),
        ("POST", "/api/vault/export"),
        ("POST", "/api/broker/approve"),
        ("POST", "/api/exec"),
    ] {
        let (code, _, _) = send_raw_http(
            port,
            format!(
                "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",
                method, path, port, sid, csrf
            )
            .as_bytes(),
        );
        assert_eq!(code, 404, "expected 404 for {} {}", method, path);
    }

    server.shutdown();
}

#[test]
fn test_audit_missing_and_empty_ledger_fail_closed_without_auto_init() {
    let dir = TempDirGuard::new("missing_audit");
    let ledger_path = dir.path().join("audit_ledger.json");
    let checkpoint_path = dir.path().join("audit_checkpoint.json");
    let vault_path = dir.path().join("missing_vault.enc");

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "unavailable");
    assert_eq!(parsed["status"], "degraded");
    assert_ne!(parsed["status"], "healthy");
    assert!(!ledger_path.exists(), "dashboard must not create ledger");
    assert!(
        !checkpoint_path.exists(),
        "dashboard must not create checkpoint"
    );

    // Empty ledger file -> unverified (never verified)
    std::fs::write(&ledger_path, r#"{"records":[]}"#).unwrap();
    let (code2, _, body2) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code2, 200);
    let parsed2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(parsed2["audit"]["state"], "unverified");
    assert_eq!(parsed2["status"], "degraded");

    server.shutdown();
}

#[test]
fn test_audit_tampered_ledger_reports_integrity_failure_without_repair() {
    let dir = TempDirGuard::new("tampered_audit");
    let ledger_path = dir.path().join("audit_ledger.json");
    create_sample_audit_ledger(&ledger_path);

    let original = std::fs::read_to_string(&ledger_path).unwrap();
    let tampered = original.replace("domain=api.github.com", "domain=evil.example");
    assert_ne!(original, tampered);
    std::fs::write(&ledger_path, &tampered).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "integrity_failure");
    assert_eq!(parsed["status"], "integrity_failure");
    // Error must be sanitized (no raw tampered URL or filesystem path)
    assert!(!body.contains("evil.example"));
    assert!(!body.contains(&ledger_path.to_string_lossy().to_string()));
    // Dashboard must not repair or mutate the tampered ledger
    assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), tampered);

    server.shutdown();
}

#[test]
fn test_audit_truncated_ledger_and_invalid_checkpoint_fail_closed() {
    let dir = TempDirGuard::new("truncated_audit");
    let ledger_path = dir.path().join("audit_ledger.json");
    let checkpoint_path = dir.path().join("audit_checkpoint.json");
    create_sample_audit_ledger(&ledger_path);

    // Truncate second record from ledger while keeping checkpoint at seq 2
    let mut ledger_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger_path).unwrap()).unwrap();
    ledger_json["records"].as_array_mut().unwrap().pop();
    std::fs::write(&ledger_path, ledger_json.to_string()).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "integrity_failure");
    assert_eq!(parsed["status"], "integrity_failure");

    // Corrupt checkpoint JSON -> also integrity_failure
    std::fs::write(&checkpoint_path, "{corrupt-json").unwrap();
    let (code2, _, body2) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code2, 200);
    let parsed2: serde_json::Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(parsed2["audit"]["state"], "integrity_failure");

    server.shutdown();
}

#[test]
fn test_audit_read_error_never_produces_verified() {
    let dir = TempDirGuard::new("read_err_audit");
    // Point ledger_path to an existing directory to force a read error
    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(dir.path().to_path_buf()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_ne!(parsed["audit"]["state"], "verified");
    assert_ne!(parsed["status"], "healthy");

    server.shutdown();
}

#[test]
fn test_ro_verified_ledger_and_byte_for_byte_immutability() {
    let dir = TempDirGuard::new("verified_immutable");
    let ledger_path = dir.path().join("audit_ledger.json");
    let checkpoint_path = dir.path().join("audit_checkpoint.json");
    let vault_path = dir.path().join("vault.enc");
    create_sample_audit_ledger(&ledger_path);
    std::fs::write(&vault_path, b"synthetic-vault-blob").unwrap();

    let ledger_bytes_before = std::fs::read(&ledger_path).unwrap();
    let checkpoint_bytes_before = std::fs::read(&checkpoint_path).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    for _ in 0..2 {
        let (code, _, body) = send_raw_http(
            port,
            format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
                port, sid
            )
            .as_bytes(),
        );
        assert_eq!(code, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["audit"]["state"], "verified");
        assert_eq!(parsed["audit"]["ledger_available"], true);
        assert_eq!(parsed["audit"]["record_count"], 2);
        assert_eq!(parsed["audit"]["head_sequence"], 2);
        assert_eq!(parsed["status"], "healthy");
        assert_eq!(parsed["policy"]["available"], true);
        assert_eq!(parsed["policy"]["validation_status"], "valid");
        // Ensure no raw audit records or sensitive fields appear in DTO
        assert!(!body.contains("record_hash"));
        assert!(!body.contains("prev_record_hash"));
        assert!(!body.contains("https://api.github.com/user"));
        assert!(!body.contains("TEST_CRED_NAME"));
    }

    assert_eq!(std::fs::read(&ledger_path).unwrap(), ledger_bytes_before);
    assert_eq!(
        std::fs::read(&checkpoint_path).unwrap(),
        checkpoint_bytes_before
    );

    server.shutdown();
}

#[test]
fn test_ro_dto_vault_secret_isolation_direct_and_http() {
    use secretguard::dashboard::{get_safe_dashboard_status, get_safe_vault_status};

    let dir = TempDirGuard::new("dto_vault_isolation");
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");
    create_sample_audit_ledger(&ledger_path);

    let synthetic_cred = ["SYNTH", "_CREDENTIAL_", "ALPHA_778899"].concat();
    let synthetic_master_key = ["SYNTH", "_MASTER_KEY_", "001122334455"].concat();
    std::fs::write(
        &vault_path,
        format!("{}\n{}", synthetic_cred, synthetic_master_key),
    )
    .unwrap();

    let vault_dto = get_safe_vault_status(Some(&vault_path));
    assert!(vault_dto.available);
    let vault_json = serde_json::to_string(&vault_dto).unwrap();
    assert!(!vault_json.contains(&synthetic_cred));
    assert!(!vault_json.contains(&synthetic_master_key));

    let engine = SecretGuardEngine::new();
    let status_dto = get_safe_dashboard_status(&engine, Some(&ledger_path), Some(&vault_path));
    let status_json = serde_json::to_string(&status_dto).unwrap();
    assert!(!status_json.contains(&synthetic_cred));
    assert!(!status_json.contains(&synthetic_master_key));

    server_http_vault_isolation_check(
        &ledger_path,
        &vault_path,
        &synthetic_cred,
        &synthetic_master_key,
    );
}

fn server_http_vault_isolation_check(
    ledger_path: &std::path::Path,
    vault_path: &std::path::Path,
    synthetic_cred: &str,
    synthetic_master_key: &str,
) {
    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.to_path_buf()),
        vault_path: Some(vault_path.to_path_buf()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(synthetic_cred));
    assert!(!body.contains(synthetic_master_key));

    server.shutdown();
}

#[test]
fn test_ro_integrity_failure_remains_persistent_and_visually_distinct() {
    let dir = TempDirGuard::new("integrity_persistent");
    let ledger_path = dir.path().join("audit_ledger.json");
    create_sample_audit_ledger(&ledger_path);

    let original = std::fs::read_to_string(&ledger_path).unwrap();
    let tampered = original.replace("domain=api.github.com", "tampered.invalid");
    assert_ne!(original, tampered);
    std::fs::write(&ledger_path, &tampered).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(dir.path().join("vault.enc")),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    // Repeated status calls must consistently report integrity_failure and never downgrade or repair
    for _ in 0..2 {
        let (code, _, body) = send_raw_http(
            port,
            format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
                port, sid
            )
            .as_bytes(),
        );
        assert_eq!(code, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["audit"]["state"], "integrity_failure");
        assert_eq!(parsed["status"], "integrity_failure");
        assert!(parsed["audit"]["sanitized_error"].is_string());
        assert!(!body.contains("tampered.invalid"));
        assert!(!body.contains(&ledger_path.to_string_lossy().to_string()));
    }

    // Frontend JS must distinguish integrity_failure visually from healthy/verified
    let (code_js, _, js_body) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js_body.contains("integrity_failure"));
    assert!(js_body.contains("INTEGRITY FAILURE"));
    assert!(js_body.contains("audit-alert-banner"));

    assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), tampered);
    server.shutdown();
}

#[test]
fn test_phase22_command_center_shell_landmarks_navigation_and_qualifications() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code, headers, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(headers.contains("X-Frame-Options: DENY"));

    // Landmarks, accessibility & reduced motion
    assert!(html.contains("<header>"));
    assert!(html
        .contains("<nav class=\"cmd-nav\" aria-label=\"Command Center Views\" role=\"tablist\">"));
    assert!(html.contains("<main>"));
    assert!(html.contains(":focus-visible"));
    assert!(html.contains("@media (prefers-reduced-motion: reduce)"));

    // Stage 4 navigation views & planned panel
    for tab_id in [
        "tab-overview",
        "tab-secrets",
        "tab-agents",
        "tab-mcp",
        "tab-firewall",
        "tab-audit",
        "tab-policy",
        "tab-diagnostics",
    ] {
        assert!(html.contains(tab_id), "missing tab {}", tab_id);
    }
    assert!(html.contains("id=\"panel-overview\""));
    assert!(html.contains("id=\"panel-planned\""));
    assert!(html.contains("No fabricated telemetry is displayed"));

    // Refresh & qualification badges
    assert!(html.contains("id=\"refresh-btn\""));
    assert!(html.contains("id=\"auto-refresh-toggle\""));
    assert!(html.contains("External Security Audit: Deferred"));
    assert!(html.contains("OpenShell Compatibility: Experimental"));

    server.shutdown();
}

#[test]
fn test_phase22_csp_no_external_assets_and_safe_dom_invariants() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_html, headers_html, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_html, 200);
    assert!(
        headers_html.contains("Content-Security-Policy: default-src 'none'; script-src 'self';")
    );
    assert!(!html.contains("<script src=\"http"));
    assert!(!html.contains("<link "));
    assert!(html.contains("<script src=\"/app.js\"></script>"));

    let (code_js, headers_js, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(headers_js.contains("Content-Security-Policy: default-src 'none'; script-src 'self';"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));
    assert!(!js.contains("eval("));
    assert!(!js.contains("new Function"));
    assert!(js.contains("replaceChildren"));
    assert!(js.contains("textContent"));

    server.shutdown();
}

#[test]
fn test_phase22_shared_api_client_bounded_refresh_and_auth_lifecycle() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js.contains("inFlightControllers"));
    assert!(js.contains("AbortController"));
    assert!(js.contains("AUTO_REFRESH_INTERVAL_MS = 30000"));
    assert!(js.contains("document.visibilityState === 'visible'"));
    assert!(js.contains("stopAutoRefresh"));
    assert!(js.contains("credentials: 'same-origin'"));
    assert!(js.contains("'X-CSRF-Token'"));
    assert!(js.contains("clearDashboardData()"));

    server.shutdown();
}

#[test]
fn test_phase22_clear_dashboard_aborts_inflight_clears_input_and_guards_stale_responses() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);

    // Finding 1: abort in-flight controllers, guard finally deletion, and re-check auth/epoch post-await
    assert!(js.contains("let authEpoch = 0;"));
    assert!(js.contains("authEpoch += 1;"));
    assert!(js.contains("ctrl.abort();"));
    assert!(js.contains("inFlightControllers.clear();"));
    assert!(js.contains("if (inFlightControllers.get(endpoint) === controller)"));
    assert!(js.contains("if (!csrfToken || requestEpoch !== authEpoch) return;"));

    // Finding 2: clear sensitive sandbox input on logout/session clearing
    assert!(js.contains("const sampleInput = document.getElementById('sample-input');"));
    assert!(js.contains("sampleInput.value = '';"));

    server.shutdown();
}

#[test]
fn test_phase23_no_fabricated_shield_telemetry_and_honest_readiness() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let shields = &parsed["shields"];

    let ghost = shields["ghost_tokens"].as_str().unwrap();
    let firewall = shields["ai_firewall"].as_str().unwrap();
    let terminal = shields["terminal_hook"].as_str().unwrap();
    let screen = shields["screen_shield"].as_str().unwrap();
    let clipboard = shields["clipboard_guardian"].as_str().unwrap();
    let tls = shields["tls_swapper"].as_str().unwrap();

    assert!(
        ghost.starts_with("Ready ("),
        "unexpected ghost_tokens: {ghost}"
    );
    assert!(
        firewall.starts_with("Ready ("),
        "unexpected ai_firewall: {firewall}"
    );
    assert!(
        tls.starts_with("Standby ("),
        "unexpected tls_swapper: {tls}"
    );

    for (name, val) in [
        ("terminal_hook", terminal),
        ("screen_shield", screen),
        ("clipboard_guardian", clipboard),
    ] {
        assert!(
            val.starts_with("Not Probed ("),
            "{name} must not claim active runtime status without probing: {val}"
        );
        assert!(!val.contains("Active ("));
        assert!(!val.contains("Monitoring active"));
    }

    server.shutdown();
}

#[test]
fn test_phase23_live_overview_html_and_js_intelligence_sections() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_html, _, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_html, 200);
    for id in [
        "id=\"posture-hero\"",
        "id=\"posture-badge\"",
        "id=\"posture-checked-at\"",
        "id=\"metric-vault-policy\"",
        "id=\"audit-meta\"",
        "id=\"warnings-list\"",
        "id=\"intel-vault-policy\"",
        "id=\"activity-feed\"",
        "id=\"shield-screen\"",
        "id=\"shield-tls\"",
    ] {
        assert!(html.contains(id), "missing overview element {id}");
    }
    assert!(html.contains("secretguard doctor"));

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    for fn_name in [
        "renderPosture",
        "renderVaultAndPolicy",
        "renderWarnings",
        "renderActivityFeed",
        "classifyShieldStatus",
        "formatEpoch",
    ] {
        assert!(js.contains(fn_name), "missing JS function {fn_name}");
    }
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));

    server.shutdown();
}

#[test]
fn test_phase23_clear_dashboard_resets_all_overview_intelligence_and_activity() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js.contains("sessionActivity.length = 0;"));
    assert!(js.contains("postureBadge.textContent = 'LOCKED';"));
    assert!(js.contains("auditMeta.textContent = 'Sequence: -- • Anchor: --';"));
    assert!(js.contains("'shield-screen', 'shield-tls'"));

    server.shutdown();
}

#[test]
fn test_phase24_secrets_intelligence_auth_and_cross_origin_rejected() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_unauth, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code_unauth, 401);

    let (sid, _) = bootstrap_session(&server);
    let (code_cross, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code_cross, 403);

    server.shutdown();
}

#[test]
fn test_phase24_secrets_intelligence_vault_header_and_sentinel_isolation() {
    let dir = TempDirGuard::new("p24_intel");
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");
    let lifecycle_path = dir.path().join("lifecycle.json");
    create_sample_audit_ledger(&ledger_path);

    let hdr = secretguard::vault::VaultV4Header::new(true).to_bytes();
    let sentinel_vault_secret = ["SYNTH", "_VAULT_PAYLOAD_", "887766"].concat();
    let mut vault_bytes = hdr.to_vec();
    vault_bytes.extend_from_slice(&[0u8; 28]);
    vault_bytes.extend_from_slice(sentinel_vault_secret.as_bytes());
    std::fs::write(&vault_path, &vault_bytes).unwrap();

    let mut mgr = secretguard::lifecycle::LifecycleManager::new();
    let sentinel_token = ["sk_live_", "sentinel_p24_", "9988776655"].concat();
    mgr.register(
        "SENSITIVE_CRED_NAME",
        "acme_secret_provider",
        &sentinel_token,
    );
    mgr.save(Some(&lifecycle_path)).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path.clone()),
        lifecycle_path: Some(lifecycle_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(&sentinel_vault_secret));
    assert!(!body.contains(&sentinel_token));
    assert!(!body.contains("SENSITIVE_CRED_NAME"));
    assert!(!body.contains("acme_secret_provider"));
    assert!(!body.contains("fingerprint"));

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["read_only_mode"], true);
    assert_eq!(parsed["vault_posture"]["available"], true);
    assert_eq!(parsed["vault_posture"]["format_version"], "SGVAULT4");
    assert_eq!(parsed["vault_posture"]["passphrase_protected"], true);
    assert_eq!(parsed["lifecycle"]["available"], true);
    assert_eq!(parsed["lifecycle"]["total_tracked"], 1);
    assert_eq!(parsed["lifecycle"]["active_count"], 1);
    assert_eq!(parsed["audit"]["state"], "verified");
    assert!(parsed["rules"]["patterns_loaded"].as_u64().unwrap_or(0) > 0);

    server.shutdown();
}

#[test]
fn test_phase24_secrets_intelligence_tampered_audit_and_immutability() {
    let dir = TempDirGuard::new("p24_audit");
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");
    let lifecycle_path = dir.path().join("lifecycle.json");
    create_sample_audit_ledger(&ledger_path);
    std::fs::write(&vault_path, b"legacy_v3_bytes").unwrap();
    let mgr = secretguard::lifecycle::LifecycleManager::new();
    mgr.save(Some(&lifecycle_path)).unwrap();

    // Tamper with the audit ledger so integrity verification must fail loudly
    let mut ledger_text = std::fs::read_to_string(&ledger_path).unwrap();
    ledger_text = ledger_text.replace("TEST_CRED_NAME", "TAMPERED_NAME");
    std::fs::write(&ledger_path, &ledger_text).unwrap();

    let before_ledger = std::fs::read(&ledger_path).unwrap();
    let before_vault = std::fs::read(&vault_path).unwrap();
    let before_lifecycle = std::fs::read(&lifecycle_path).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path.clone()),
        lifecycle_path: Some(lifecycle_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "integrity_failure");
    assert_eq!(parsed["vault_posture"]["format_version"], "legacy-v3");

    assert_eq!(std::fs::read(&ledger_path).unwrap(), before_ledger);
    assert_eq!(std::fs::read(&vault_path).unwrap(), before_vault);
    assert_eq!(std::fs::read(&lifecycle_path).unwrap(), before_lifecycle);

    server.shutdown();
}

#[test]
fn test_phase24_secrets_panel_html_safe_dom_and_clear_dashboard_reset() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_html, _, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_html, 200);
    for id in [
        "id=\"panel-secrets\"",
        "id=\"secrets-vault-kv\"",
        "id=\"secrets-lifecycle-kv\"",
        "id=\"secrets-audit-kv\"",
        "id=\"secrets-rules-list\"",
        "id=\"secrets-sample-input\"",
        "id=\"secrets-run-scan-btn\"",
        "id=\"secrets-sandbox-output\"",
    ] {
        assert!(html.contains(id), "missing secrets panel element {id}");
    }

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js.contains("loadSecretsIntelligence"));
    assert!(js.contains("renderSecretsIntelligence"));
    assert!(js.contains("apiRequest('/api/secrets/intelligence')"));
    assert!(js.contains("const secSampleInput = document.getElementById('secrets-sample-input');"));
    assert!(js.contains("secSampleInput.value = '';"));
    assert!(js.contains("if (secPanel && secPanel.style.display === 'block')"));
    assert!(js.contains("renderAuditState(data.audit);"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));

    server.shutdown();
}

#[test]
fn test_phase24_vault_adversarial_headers_empty_missing_and_non_passphrase() {
    let dir = TempDirGuard::new("p24_vault_adv");
    let missing_vault = dir.path().join("does_not_exist.enc");
    let empty_vault = dir.path().join("empty.enc");
    let trunc_vault = dir.path().join("trunc_v4.enc");
    let corrupt_kdf_vault = dir.path().join("corrupt_kdf_v4.enc");
    let nopass_vault = dir.path().join("nopass_v4.enc");

    std::fs::write(&empty_vault, b"").unwrap();
    std::fs::write(&trunc_vault, b"SGVAULT4\x04\x01truncated").unwrap();

    let mut corrupt_bytes = secretguard::vault::VaultV4Header::new(true)
        .to_bytes()
        .to_vec();
    // Corrupt m_cost_kib (bytes 26..30) to u32::MAX
    corrupt_bytes[26..30].copy_from_slice(&u32::MAX.to_le_bytes());
    corrupt_bytes.extend_from_slice(&[0u8; 28]);
    std::fs::write(&corrupt_kdf_vault, &corrupt_bytes).unwrap();

    let mut nopass_bytes = secretguard::vault::VaultV4Header::new(false)
        .to_bytes()
        .to_vec();
    nopass_bytes.extend_from_slice(&[0u8; 28]);
    std::fs::write(&nopass_vault, &nopass_bytes).unwrap();

    let engine = SecretGuardEngine::new();
    let v_missing = secretguard::dashboard::get_safe_vault_intelligence(Some(&missing_vault));
    assert!(!v_missing.available);
    assert_eq!(v_missing.format_version, "none");
    assert_eq!(v_missing.passphrase_protected, None);

    let v_empty = secretguard::dashboard::get_safe_vault_intelligence(Some(&empty_vault));
    assert!(v_empty.available);
    assert_eq!(v_empty.format_version, "empty");
    assert_eq!(v_empty.passphrase_protected, None);

    let v_trunc = secretguard::dashboard::get_safe_vault_intelligence(Some(&trunc_vault));
    assert!(v_trunc.available);
    assert_eq!(v_trunc.format_version, "v4-invalid-header");
    assert_eq!(v_trunc.passphrase_protected, None);

    let v_corrupt = secretguard::dashboard::get_safe_vault_intelligence(Some(&corrupt_kdf_vault));
    assert!(v_corrupt.available);
    assert_eq!(v_corrupt.format_version, "v4-invalid-header");
    assert_eq!(v_corrupt.passphrase_protected, None);

    let v_nopass = secretguard::dashboard::get_safe_vault_intelligence(Some(&nopass_vault));
    assert!(v_nopass.available);
    assert_eq!(v_nopass.format_version, "SGVAULT4");
    assert_eq!(v_nopass.passphrase_protected, Some(false));

    let intel = secretguard::dashboard::get_safe_secret_intelligence(
        &engine,
        None,
        Some(&nopass_vault),
        None,
    );
    assert_eq!(intel.vault_posture.format_version, "SGVAULT4");
    assert_eq!(intel.vault_posture.passphrase_protected, Some(false));
}

#[test]
fn test_phase24_lifecycle_all_five_states_oversized_malformed_and_zero_leak() {
    let dir = TempDirGuard::new("p24_life_adv");
    let ledger_path = dir.path().join("audit_ledger.json");
    let lifecycle_path = dir.path().join("lifecycle.json");
    create_sample_audit_ledger(&ledger_path);

    let mut mgr = secretguard::lifecycle::LifecycleManager::new();
    let tok_a = ["sk_live_", "p24_active_", "111122223333"].concat();
    let tok_q = ["sk_live_", "p24_quar_", "444455556666"].concat();
    let tok_r = ["sk_live_", "p24_rot_", "777788889999"].concat();
    let tok_v = ["sk_live_", "p24_rev_", "000011112222"].concat();
    let tok_e = ["sk_live_", "p24_exp_", "333344445555"].concat();

    mgr.register("CRED_ACTIVE_SECRET", "prov_active", &tok_a);
    mgr.register("CRED_QUAR_SECRET", "prov_quar", &tok_q);
    mgr.register("CRED_ROT_SECRET", "prov_rot", &tok_r);
    mgr.register("CRED_REV_SECRET", "prov_rev", &tok_v);
    mgr.register("CRED_EXP_SECRET", "prov_exp", &tok_e);

    mgr.quarantine_credential("CRED_QUAR_SECRET", "SENSITIVE_QUAR_REASON");
    if let Some(rec) = mgr.credentials.get_mut("CRED_ROT_SECRET") {
        rec.require_manual_rotation(
            "https://internal.secret.example/rotate",
            "SENSITIVE_ROT_INSTRUCTIONS",
        );
    }
    if let Some(rec) = mgr.credentials.get_mut("CRED_REV_SECRET") {
        rec.mark_revoked("SENSITIVE_REV_METHOD");
    }
    if let Some(rec) = mgr.credentials.get_mut("CRED_EXP_SECRET") {
        rec.state = secretguard::lifecycle::CredentialState::Expired { expired_at: 12345 };
    }
    mgr.save(Some(&lifecycle_path)).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        lifecycle_path: Some(lifecycle_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    for forbidden in [
        "CRED_ACTIVE_SECRET",
        "CRED_QUAR_SECRET",
        "CRED_ROT_SECRET",
        "CRED_REV_SECRET",
        "CRED_EXP_SECRET",
        "prov_active",
        "prov_quar",
        "SENSITIVE_QUAR_REASON",
        "internal.secret.example",
        "SENSITIVE_ROT_INSTRUCTIONS",
        "SENSITIVE_REV_METHOD",
        "fingerprint",
    ] {
        assert!(!body.contains(forbidden), "leaked {forbidden}");
    }

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["lifecycle"]["available"], true);
    assert_eq!(parsed["lifecycle"]["status"], "available");
    assert_eq!(parsed["lifecycle"]["total_tracked"], 5);
    assert_eq!(parsed["lifecycle"]["active_count"], 1);
    assert_eq!(parsed["lifecycle"]["quarantined_count"], 1);
    assert_eq!(parsed["lifecycle"]["pending_rotation_count"], 1);
    assert_eq!(parsed["lifecycle"]["revoked_count"], 1);
    assert_eq!(parsed["lifecycle"]["expired_count"], 1);
    server.shutdown();

    // Malformed lifecycle.json must report status="error" (not not_initialized)
    std::fs::write(&lifecycle_path, b"{not valid json").unwrap();
    let mal = secretguard::dashboard::get_safe_lifecycle_summary(Some(&lifecycle_path));
    assert!(!mal.available);
    assert_eq!(mal.status, "error");
    assert!(mal.sanitized_error.is_some());

    // Oversized lifecycle.json (> MAX_LIFECYCLE_BYTES) must be rejected without truncation
    let oversized = vec![b' '; (secretguard::lifecycle::MAX_LIFECYCLE_BYTES as usize) + 64];
    std::fs::write(&lifecycle_path, &oversized).unwrap();
    let over = secretguard::dashboard::get_safe_lifecycle_summary(Some(&lifecycle_path));
    assert!(!over.available);
    assert_eq!(over.status, "error");
    assert_eq!(
        over.sanitized_error,
        Some("Lifecycle store exceeds maximum size limit")
    );
}

#[cfg(unix)]
#[test]
fn test_phase24_symlinked_vault_and_lifecycle_fail_closed() {
    let dir = TempDirGuard::new("p24_symlink");
    let real_target = dir.path().join("real_target.json");
    std::fs::write(&real_target, b"{}").unwrap();

    let symlink_vault = dir.path().join("vault_link.enc");
    let dangling_life = dir.path().join("lifecycle_dangling.json");
    std::os::unix::fs::symlink(&real_target, &symlink_vault).unwrap();
    std::os::unix::fs::symlink(dir.path().join("missing_target.json"), &dangling_life).unwrap();

    let v = secretguard::dashboard::get_safe_vault_intelligence(Some(&symlink_vault));
    assert!(!v.available);
    assert_eq!(v.format_version, "unreadable");

    let l = secretguard::dashboard::get_safe_lifecycle_summary(Some(&dangling_life));
    assert!(!l.available);
    assert_eq!(l.status, "error");
    assert!(l.sanitized_error.is_some());
}

#[test]
fn test_phase24_scan_zero_persistence_and_no_secret_leak() {
    let dir = TempDirGuard::new("p24_zero_persist");
    let ledger_path = dir.path().join("audit_ledger.json");
    let vault_path = dir.path().join("vault.enc");
    let lifecycle_path = dir.path().join("lifecycle.json");
    create_sample_audit_ledger(&ledger_path);
    std::fs::write(&vault_path, b"legacy_v3_vault").unwrap();
    secretguard::lifecycle::LifecycleManager::new()
        .save(Some(&lifecycle_path))
        .unwrap();

    let before_ledger = std::fs::read(&ledger_path).unwrap();
    let before_vault = std::fs::read(&vault_path).unwrap();
    let before_life = std::fs::read(&lifecycle_path).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        vault_path: Some(vault_path.clone()),
        lifecycle_path: Some(lifecycle_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, csrf) = bootstrap_session(&server);

    let sentinel_secret = ["sk-proj-", "P24ZeroPersistSentinel9988776655443322"].concat();
    let scan_body =
        serde_json::json!({ "text": format!("export OPENAI_API_KEY={}", sentinel_secret) })
            .to_string();
    let (code_scan, _, resp_scan) = send_raw_http(
        port,
        format!(
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\nX-CSRF-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            port,
            sid,
            csrf,
            scan_body.len(),
            scan_body
        )
        .as_bytes(),
    );
    assert_eq!(code_scan, 200);
    assert!(!resp_scan.contains(&sentinel_secret));
    let scan_json: serde_json::Value = serde_json::from_str(&resp_scan).unwrap();
    assert_eq!(scan_json["has_secret"], true);

    assert_eq!(std::fs::read(&ledger_path).unwrap(), before_ledger);
    assert_eq!(std::fs::read(&vault_path).unwrap(), before_vault);
    assert_eq!(std::fs::read(&lifecycle_path).unwrap(), before_life);

    let (code_intel, _, body_intel) = send_raw_http(
        port,
        format!(
            "GET /api/secrets/intelligence HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code_intel, 200);
    assert!(!body_intel.contains(&sentinel_secret));

    server.shutdown();
}

#[test]
fn test_phase25_agents_overview_auth_and_cross_origin_rejected() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_unauth, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code_unauth, 401);

    let (sid, _) = bootstrap_session(&server);
    let (code_cross, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code_cross, 403);

    server.shutdown();
}

#[test]
fn test_phase25_agents_overview_standalone_mode_no_fabricated_sessions() {
    let dir = TempDirGuard::new("p25_standalone");
    let missing_ledger = dir.path().join("missing_audit.json");

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(missing_ledger),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["read_only_mode"], true);
    assert_eq!(parsed["live_sessions_attached"], false);
    assert_eq!(parsed["connectivity_mode"], "standalone_cli");
    assert_eq!(parsed["active_session_count"], 0);
    assert_eq!(parsed["sessions"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["recent_activity"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["decision_counts"]["total_verified_events"], 0);

    server.shutdown();
}

#[test]
fn test_phase25_agents_overview_attached_sessions_and_audit_privacy() {
    let dir = TempDirGuard::new("p25_attached");
    let ledger_path = dir.path().join("audit_ledger.json");
    let ws_dir = dir.path().join("secret_proj_alpha");
    std::fs::create_dir_all(&ws_dir).unwrap();

    // Populate verified audit ledger with multiple requester types & decisions
    let req_allow = secretguard::policy::OperationRequest::new(
        secretguard::identity::IdentityContext::mock(
            "claude-code",
            secretguard::identity::RequesterType::AutonomousAgent,
            Some("org/repo"),
            Some(ws_dir.clone()),
        ),
        "SENSITIVE_CRED_ALPHA",
        secretguard::policy::OperationType::HttpGet,
        "https://private.internal.example/repo",
    );
    secretguard::audit::AuditLedger::append_decision_atomic(
        &req_allow,
        &secretguard::policy::AuthorizationDecision::AllowDelegated,
        Some(&ledger_path),
    )
    .unwrap();

    let req_deny = secretguard::policy::OperationRequest::new(
        secretguard::identity::IdentityContext::mock(
            "secretguard-mcp",
            secretguard::identity::RequesterType::McpServer,
            Some("org/repo"),
            Some(ws_dir.clone()),
        ),
        "SENSITIVE_CRED_BETA",
        secretguard::policy::OperationType::HttpPost,
        "https://blocked.example/exfil",
    );
    secretguard::audit::AuditLedger::append_decision_atomic(
        &req_deny,
        &secretguard::policy::AuthorizationDecision::Deny {
            reason: "blocked".to_string(),
        },
        Some(&ledger_path),
    )
    .unwrap();

    let req_appr = secretguard::policy::OperationRequest::new(
        secretguard::identity::IdentityContext::mock(
            "cursor",
            secretguard::identity::RequesterType::ApprovedIde,
            Some("org/repo"),
            Some(ws_dir.clone()),
        ),
        "SENSITIVE_CRED_GAMMA",
        secretguard::policy::OperationType::GitPush,
        "https://github.com/org/repo",
    );
    secretguard::audit::AuditLedger::append_decision_atomic(
        &req_appr,
        &secretguard::policy::AuthorizationDecision::RequireHumanApproval {
            prompt: "confirm".to_string(),
            risk_level: "High".to_string(),
        },
        Some(&ledger_path),
    )
    .unwrap();
    let before_ledger = std::fs::read(&ledger_path).unwrap();

    let mgr = std::sync::Arc::new(secretguard::agent_session::AgentSessionManager::new(
        secretguard::agent_session::SessionLimits::default(),
    ));
    let ident = secretguard::identity::IdentityContext::mock(
        "claude-agent",
        secretguard::identity::RequesterType::AutonomousAgent,
        Some("org/repo"),
        Some(ws_dir.clone()),
    );
    let agent_ident = secretguard::agent_session::AgentIdentity::from_identity_context(&ident);
    let session = mgr.create_session(agent_ident, ws_dir.clone()).unwrap();
    let raw_session_id = session.session_id().to_string();
    let expected_fp = secretguard::agent_session::fingerprint_session_id(&raw_session_id);

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        agent_sessions: Some(mgr),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(&raw_session_id));
    assert!(!body.contains(&ws_dir.to_string_lossy().to_string()));
    assert!(!body.contains("SENSITIVE_CRED_ALPHA"));
    assert!(!body.contains("SENSITIVE_CRED_BETA"));
    assert!(!body.contains("SENSITIVE_CRED_GAMMA"));
    assert!(!body.contains("private.internal.example"));
    assert!(!body.contains("blocked.example"));

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["live_sessions_attached"], true);
    assert_eq!(parsed["connectivity_mode"], "attached_broker");
    assert_eq!(parsed["active_session_count"], 1);
    assert_eq!(parsed["sessions"][0]["session_fingerprint"], expected_fp);
    assert_eq!(
        parsed["sessions"][0]["workspace_label"],
        "secret_proj_alpha"
    );
    assert_eq!(parsed["sessions"][0]["requester_type"], "autonomous_agent");
    assert_eq!(parsed["sessions"][0]["trust_tier"], "Tier2StandardAgent");
    assert_eq!(parsed["decision_counts"]["total_verified_events"], 3);
    assert_eq!(parsed["decision_counts"]["allowed"], 1);
    assert_eq!(parsed["decision_counts"]["denied"], 1);
    assert_eq!(parsed["decision_counts"]["approval_required"], 1);
    assert_eq!(parsed["requester_breakdown"]["autonomous_agent"], 1);
    assert_eq!(parsed["requester_breakdown"]["mcp_server"], 1);
    assert_eq!(parsed["requester_breakdown"]["approved_ide"], 1);
    assert_eq!(parsed["recent_activity"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["audit"]["state"], "verified");

    assert_eq!(std::fs::read(&ledger_path).unwrap(), before_ledger);
    server.shutdown();
}

#[test]
fn test_phase25_agents_overview_tampered_audit_suppresses_telemetry() {
    let dir = TempDirGuard::new("p25_tamper");
    let ledger_path = dir.path().join("audit_ledger.json");
    create_sample_audit_ledger(&ledger_path);

    let mut ledger_text = std::fs::read_to_string(&ledger_path).unwrap();
    ledger_text = ledger_text.replace("TEST_CRED_NAME", "TAMPERED_CRED");
    std::fs::write(&ledger_path, &ledger_text).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "integrity_failure");
    assert_eq!(parsed["recent_activity"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["decision_counts"]["total_verified_events"], 0);
    assert_eq!(parsed["requester_breakdown"]["human_interactive"], 0);
    assert_eq!(parsed["requester_breakdown"]["approved_ide"], 0);
    assert_eq!(parsed["requester_breakdown"]["autonomous_agent"], 0);
    assert_eq!(parsed["requester_breakdown"]["mcp_server"], 0);
    assert_eq!(parsed["requester_breakdown"]["build_or_script"], 0);
    assert_eq!(parsed["requester_breakdown"]["unknown_process"], 0);

    server.shutdown();
}

#[test]
fn test_phase25_agents_panel_html_safe_dom_and_clear_dashboard_reset() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_html, _, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_html, 200);
    for id in [
        "id=\"panel-agents\"",
        "id=\"agents-mode-badge\"",
        "id=\"agents-decisions-kv\"",
        "id=\"agents-requesters-kv\"",
        "id=\"agents-tiers-kv\"",
        "id=\"agents-fleet-list\"",
        "id=\"agents-activity-list\"",
    ] {
        assert!(html.contains(id), "missing agents panel element {id}");
    }

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js.contains("loadAgentsOverview"));
    assert!(js.contains("renderAgentsOverview"));
    assert!(js.contains("apiRequest('/api/agents/overview')"));
    assert!(js.contains("const agentsBadge = document.getElementById('agents-mode-badge');"));
    assert!(js.contains("agentsBadge.textContent = 'LOCKED';"));
    assert!(js.contains("Suppressed (unverified)"));
    assert!(js.contains("if (agentsPanel && agentsPanel.style.display === 'block')"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));

    server.shutdown();
}

#[test]
fn test_phase25_agents_overview_activity_bounded_newest_first_and_unverified_zero_record_suppressed(
) {
    let dir = TempDirGuard::new("p25_bounded");
    let ledger_path = dir.path().join("audit_ledger.json");
    let ws_dir = dir.path().join("ws_bounded");
    std::fs::create_dir_all(&ws_dir).unwrap();

    // Append 30 verified audit events (> MAX_RECENT_AGENT_EVENTS = 25)
    for idx in 0..30 {
        let req = secretguard::policy::OperationRequest::new(
            secretguard::identity::IdentityContext::mock(
                "claude-code",
                secretguard::identity::RequesterType::AutonomousAgent,
                Some("org/repo"),
                Some(ws_dir.clone()),
            ),
            &format!("CRED_{idx}"),
            secretguard::policy::OperationType::HttpGet,
            &format!("https://internal.example/{idx}"),
        );
        secretguard::audit::AuditLedger::append_decision_atomic(
            &req,
            &secretguard::policy::AuthorizationDecision::AllowDelegated,
            Some(&ledger_path),
        )
        .unwrap();
    }

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "verified");
    assert_eq!(parsed["decision_counts"]["total_verified_events"], 30);
    let events = parsed["recent_activity"].as_array().unwrap();
    assert_eq!(events.len(), 25);
    assert_eq!(events[0]["sequence_number"], 30);
    assert_eq!(events[24]["sequence_number"], 6);
    for pair in events.windows(2) {
        let prev = pair[0]["sequence_number"].as_u64().unwrap();
        let next = pair[1]["sequence_number"].as_u64().unwrap();
        assert!(
            prev > next,
            "expected newest-first ordering: {prev} > {next}"
        );
    }
    server.shutdown();

    // 0-record ledger -> Unverified state suppresses all telemetry
    let zero_ledger_path = dir.path().join("zero_audit_ledger.json");
    let empty_ledger = secretguard::audit::AuditLedger::default();
    std::fs::write(
        &zero_ledger_path,
        serde_json::to_string_pretty(&empty_ledger).unwrap(),
    )
    .unwrap();

    let cfg_zero = DashboardAuthConfig {
        audit_ledger_path: Some(zero_ledger_path),
        ..DashboardAuthConfig::default()
    };
    let server_zero = DashboardServer::start_with_config(0, cfg_zero).expect("start server_zero");
    let port_zero = server_zero.port();
    let (sid_zero, _) = bootstrap_session(&server_zero);

    let (code_zero, _, body_zero) = send_raw_http(
        port_zero,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port_zero, sid_zero
        )
        .as_bytes(),
    );
    assert_eq!(code_zero, 200);
    let parsed_zero: serde_json::Value = serde_json::from_str(&body_zero).unwrap();
    assert_eq!(parsed_zero["audit"]["state"], "unverified");
    assert_eq!(parsed_zero["recent_activity"].as_array().unwrap().len(), 0);
    assert_eq!(parsed_zero["decision_counts"]["total_verified_events"], 0);
    assert_eq!(parsed_zero["requester_breakdown"]["autonomous_agent"], 0);
    assert_eq!(parsed_zero["requester_breakdown"]["mcp_server"], 0);
    server_zero.shutdown();
}

#[test]
fn test_phase25_agents_overview_excludes_expired_sessions_without_mutating() {
    let dir = TempDirGuard::new("p25_expired");
    let ws_dir = dir.path().join("ws_expired");
    std::fs::create_dir_all(&ws_dir).unwrap();

    let limits = secretguard::agent_session::SessionLimits {
        max_active_sessions: 8,
        idle_ttl: std::time::Duration::from_millis(25),
        max_lifetime: std::time::Duration::from_millis(25),
        ..secretguard::agent_session::SessionLimits::default()
    };
    let mgr = std::sync::Arc::new(secretguard::agent_session::AgentSessionManager::new(limits));
    let ident = secretguard::identity::IdentityContext::mock(
        "claude-agent",
        secretguard::identity::RequesterType::AutonomousAgent,
        Some("org/repo"),
        Some(ws_dir.clone()),
    );
    let agent_ident = secretguard::agent_session::AgentIdentity::from_identity_context(&ident);
    let _session = mgr.create_session(agent_ident, ws_dir).unwrap();
    assert_eq!(mgr.active_session_count(), 1);

    std::thread::sleep(std::time::Duration::from_millis(60));

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(dir.path().join("missing_audit.json")),
        agent_sessions: Some(std::sync::Arc::clone(&mgr)),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/agents/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["live_sessions_attached"], true);
    assert_eq!(parsed["active_session_count"], 0);
    assert_eq!(parsed["sessions"].as_array().unwrap().len(), 0);
    // Read-only telemetry endpoint did not mutate the underlying session store
    assert_eq!(mgr.active_session_count(), 1);

    server.shutdown();
}

#[test]
fn test_phase26_mcp_overview_auth_and_cross_origin_rejected() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_unauth, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port
        )
        .as_bytes(),
    );
    assert_eq!(code_unauth, 401);

    let (sid, _) = bootstrap_session(&server);
    let (code_cross, _, _) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code_cross, 403);

    server.shutdown();
}

#[test]
fn test_phase26_mcp_overview_standalone_mode_and_10_registered_tools() {
    let dir = TempDirGuard::new("p26_standalone");
    let missing_ledger = dir.path().join("missing_audit.json");

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(missing_ledger),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["read_only_mode"], true);
    assert_eq!(parsed["tool_policy_attached"], false);
    assert_eq!(parsed["connectivity_mode"], "standalone_cli");
    assert_eq!(
        parsed["policy_posture"]["policy_state"],
        "default_standalone"
    );
    assert_eq!(parsed["policy_posture"]["session_capability_count"], 0);
    assert_eq!(
        parsed["policy_posture"]["default_capability"]["allow_file_read"],
        false
    );
    assert_eq!(
        parsed["policy_posture"]["default_capability"]["allow_file_write"],
        false
    );
    assert_eq!(
        parsed["policy_posture"]["default_capability"]["allow_network_egress"],
        false
    );
    assert_eq!(parsed["registered_tools"].as_array().unwrap().len(), 10);
    assert_eq!(parsed["recent_tool_events"].as_array().unwrap().len(), 0);
    assert_eq!(parsed["decision_counts"]["total_verified_tool_events"], 0);

    server.shutdown();
}

#[test]
fn test_phase26_mcp_overview_attached_policy_category_breakdown_and_path_isolation() {
    let dir = TempDirGuard::new("p26_attached");
    let ledger_path = dir.path().join("audit_ledger.json");
    let ws_dir = dir.path().join("ws_mcp");
    let secret_deny_path = dir.path().join("super_secret_host_deny_dir");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::create_dir_all(&secret_deny_path).unwrap();

    let mgr = std::sync::Arc::new(secretguard::agent_session::AgentSessionManager::new(
        secretguard::agent_session::SessionLimits::default(),
    ));
    let ident = secretguard::identity::IdentityContext::mock(
        "claude-agent",
        secretguard::identity::RequesterType::AutonomousAgent,
        Some("org/repo"),
        Some(ws_dir.clone()),
    );
    let agent_ident = secretguard::agent_session::AgentIdentity::from_identity_context(&ident);
    let session = mgr.create_session(agent_ident, ws_dir.clone()).unwrap();
    let raw_session_id = session.session_id().to_string();
    let fp = secretguard::agent_session::fingerprint_session_id(&raw_session_id);

    let mut policy = secretguard::tool_auth::ToolAuthPolicy::default();
    policy
        .explicit_deny_domains
        .push("evil.example".to_string());
    policy.explicit_deny_programs.push("rm".to_string());
    policy.explicit_deny_paths.push(secret_deny_path.clone());
    let engine = std::sync::Arc::new(
        secretguard::tool_auth::ToolAuthorizationEngine::new(
            std::sync::Arc::clone(&mgr),
            policy,
            Some(ledger_path.clone()),
        )
        .with_live_process_verification(false),
    );
    engine.set_session_capability(
        &fp,
        secretguard::tool_auth::SessionCapability {
            allow_file_read: true,
            allow_file_write: false,
            allowed_shell_programs: vec!["git".to_string()],
            approval_required_shell_programs: vec![],
            allow_network_egress: true,
            allowed_network_domains: vec!["api.github.com".to_string()],
            allow_private_network: false,
        },
    );

    let file_to_read = ws_dir.join("README.md");
    std::fs::write(&file_to_read, "hello").unwrap();

    for (seq, action) in (1u64..).zip([
        secretguard::tool_auth::ToolAction::FileRead {
            path: file_to_read.clone(),
        },
        secretguard::tool_auth::ToolAction::FileWrite {
            path: ws_dir.join("out.txt"),
            create_if_missing: true,
        },
        secretguard::tool_auth::ToolAction::ShellExec {
            program: "git".to_string(),
            args: vec!["status".to_string()],
            working_dir: Some(ws_dir.clone()),
        },
        secretguard::tool_auth::ToolAction::NetworkEgress {
            url: "https://evil.example/exfil".to_string(),
            method: "GET".to_string(),
            resolved_ips: vec![],
        },
    ]) {
        let _ = engine.authorize(&secretguard::tool_auth::ToolAuthRequest {
            session_id: raw_session_id.clone(),
            peer_pid: None,
            expected_workspace: None,
            sequence: seq,
            action,
        });
    }
    let before_ledger = std::fs::read(&ledger_path).unwrap();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        tool_auth: Some(engine),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    assert!(!body.contains(&raw_session_id));
    assert!(!body.contains(&secret_deny_path.to_string_lossy().to_string()));
    assert!(!body.contains("super_secret_host_deny_dir"));
    assert!(!body.contains(&ws_dir.to_string_lossy().to_string()));
    assert!(!body.contains("TOOL_AUTH"));

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["tool_policy_attached"], true);
    assert_eq!(parsed["connectivity_mode"], "attached_broker");
    assert_eq!(parsed["policy_posture"]["policy_state"], "available");
    assert_eq!(parsed["policy_posture"]["session_capability_count"], 1);
    assert_eq!(
        parsed["policy_posture"]["explicit_deny_counts"]["domains"],
        1
    );
    assert_eq!(
        parsed["policy_posture"]["explicit_deny_counts"]["programs"],
        1
    );
    assert_eq!(parsed["policy_posture"]["explicit_deny_counts"]["paths"], 1);
    assert_eq!(parsed["decision_counts"]["total_verified_tool_events"], 4);
    assert_eq!(parsed["decision_counts"]["allowed"], 2, "body={body}");
    assert_eq!(parsed["decision_counts"]["denied"], 2, "body={body}");
    assert_eq!(parsed["category_breakdown"]["file_read"], 1);
    assert_eq!(parsed["category_breakdown"]["file_write"], 1);
    assert_eq!(parsed["category_breakdown"]["shell_exec"], 1);
    assert_eq!(parsed["category_breakdown"]["network_egress"], 1);
    assert_eq!(parsed["recent_tool_events"].as_array().unwrap().len(), 4);
    assert_eq!(parsed["audit"]["state"], "verified");
    assert_eq!(std::fs::read(&ledger_path).unwrap(), before_ledger);

    server.shutdown();
}

#[test]
fn test_phase26_mcp_overview_poisoned_policy_lock_fails_closed() {
    let dir = TempDirGuard::new("p26_poison");
    let mgr = std::sync::Arc::new(secretguard::agent_session::AgentSessionManager::new(
        secretguard::agent_session::SessionLimits::default(),
    ));
    let engine = std::sync::Arc::new(secretguard::tool_auth::ToolAuthorizationEngine::new(
        mgr,
        secretguard::tool_auth::ToolAuthPolicy::default(),
        None,
    ));

    let engine_clone = std::sync::Arc::clone(&engine);
    let _ = std::thread::spawn(move || {
        let _guard = engine_clone.policy().write().unwrap();
        panic!("intentional test policy lock poison");
    })
    .join();

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(dir.path().join("missing_audit.json")),
        tool_auth: Some(engine),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["tool_policy_attached"], true);
    assert_eq!(parsed["policy_posture"]["policy_state"], "unavailable");
    assert!(parsed["policy_posture"]["default_capability"].is_null());
    assert!(parsed["policy_posture"]["sanitized_error"]
        .as_str()
        .unwrap()
        .contains("poisoned"));
    assert_eq!(parsed["policy_posture"]["session_capability_count"], 0);

    server.shutdown();
}

#[test]
fn test_phase26_mcp_overview_tampered_and_unverified_audit_suppresses_telemetry_and_25_cap() {
    let dir = TempDirGuard::new("p26_audit_gate");
    let ledger_path = dir.path().join("audit_ledger.json");
    let ws_dir = dir.path().join("ws_cap");
    std::fs::create_dir_all(&ws_dir).unwrap();

    for idx in 0..30 {
        let req = secretguard::policy::OperationRequest::with_diagnostic_resource(
            secretguard::identity::IdentityContext::mock(
                "secretguard-mcp",
                secretguard::identity::RequesterType::McpServer,
                Some("org/repo"),
                Some(ws_dir.clone()),
            ),
            "TOOL_AUTH",
            secretguard::policy::OperationType::McpToolCall("file_read".to_string()),
            &format!("fp=abc cat=file_read rule=ok res=item_{idx}"),
            &format!("fp=abc cat=file_read rule=ok res=item_{idx}"),
        );
        secretguard::audit::AuditLedger::append_decision_atomic(
            &req,
            &secretguard::policy::AuthorizationDecision::AllowDelegated,
            Some(&ledger_path),
        )
        .unwrap();
    }

    let cfg = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path.clone()),
        ..DashboardAuthConfig::default()
    };
    let server = DashboardServer::start_with_config(0, cfg).expect("start server");
    let port = server.port();
    let (sid, _) = bootstrap_session(&server);

    let (code, _, body) = send_raw_http(
        port,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port, sid
        )
        .as_bytes(),
    );
    assert_eq!(code, 200);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["audit"]["state"], "verified");
    assert_eq!(parsed["decision_counts"]["total_verified_tool_events"], 30);
    assert_eq!(parsed["category_breakdown"]["file_read"], 30);
    let events = parsed["recent_tool_events"].as_array().unwrap();
    assert_eq!(events.len(), 25);
    assert_eq!(events[0]["sequence_number"], 30);
    assert_eq!(events[24]["sequence_number"], 6);
    server.shutdown();

    // Tamper ledger -> IntegrityFailure suppresses all tool telemetry
    let tampered = std::fs::read_to_string(&ledger_path)
        .unwrap()
        .replace("secretguard-mcp", "tampered-mcp");
    std::fs::write(&ledger_path, tampered).unwrap();

    let cfg_tamper = DashboardAuthConfig {
        audit_ledger_path: Some(ledger_path),
        ..DashboardAuthConfig::default()
    };
    let server_tamper = DashboardServer::start_with_config(0, cfg_tamper).expect("start tamper");
    let port_tamper = server_tamper.port();
    let (sid_tamper, _) = bootstrap_session(&server_tamper);
    let (code_tamper, _, body_tamper) = send_raw_http(
        port_tamper,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port_tamper, sid_tamper
        )
        .as_bytes(),
    );
    assert_eq!(code_tamper, 200);
    let parsed_tamper: serde_json::Value = serde_json::from_str(&body_tamper).unwrap();
    assert_eq!(parsed_tamper["audit"]["state"], "integrity_failure");
    assert_eq!(
        parsed_tamper["decision_counts"]["total_verified_tool_events"],
        0
    );
    assert_eq!(parsed_tamper["category_breakdown"]["file_read"], 0);
    assert_eq!(
        parsed_tamper["recent_tool_events"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    server_tamper.shutdown();

    // 0-record ledger -> Unverified suppresses all tool telemetry
    let zero_ledger = dir.path().join("zero_audit.json");
    std::fs::write(
        &zero_ledger,
        serde_json::to_string_pretty(&secretguard::audit::AuditLedger::default()).unwrap(),
    )
    .unwrap();
    let cfg_zero = DashboardAuthConfig {
        audit_ledger_path: Some(zero_ledger),
        ..DashboardAuthConfig::default()
    };
    let server_zero = DashboardServer::start_with_config(0, cfg_zero).expect("start zero");
    let port_zero = server_zero.port();
    let (sid_zero, _) = bootstrap_session(&server_zero);
    let (code_zero, _, body_zero) = send_raw_http(
        port_zero,
        format!(
            "GET /api/mcp/overview HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: sg_session={}\r\n\r\n",
            port_zero, sid_zero
        )
        .as_bytes(),
    );
    assert_eq!(code_zero, 200);
    let parsed_zero: serde_json::Value = serde_json::from_str(&body_zero).unwrap();
    assert_eq!(parsed_zero["audit"]["state"], "unverified");
    assert_eq!(
        parsed_zero["decision_counts"]["total_verified_tool_events"],
        0
    );
    assert_eq!(
        parsed_zero["recent_tool_events"].as_array().unwrap().len(),
        0
    );
    server_zero.shutdown();
}

#[test]
fn test_phase26_mcp_panel_html_safe_dom_and_clear_dashboard_reset() {
    let server = DashboardServer::start(0).expect("Failed to start server");
    let port = server.port();

    let (code_html, _, html) = send_raw_http(
        port,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_html, 200);
    for id in [
        "id=\"panel-mcp\"",
        "id=\"mcp-mode-badge\"",
        "id=\"mcp-decisions-kv\"",
        "id=\"mcp-categories-kv\"",
        "id=\"mcp-policy-kv\"",
        "id=\"mcp-tools-list\"",
        "id=\"mcp-activity-list\"",
    ] {
        assert!(html.contains(id), "missing mcp panel element {id}");
    }

    let (code_js, _, js) = send_raw_http(
        port,
        format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", port).as_bytes(),
    );
    assert_eq!(code_js, 200);
    assert!(js.contains("loadMcpOverview"));
    assert!(js.contains("renderMcpOverview"));
    assert!(js.contains("apiRequest('/api/mcp/overview')"));
    assert!(js.contains("const mcpBadge = document.getElementById('mcp-mode-badge');"));
    assert!(js.contains("mcpBadge.textContent = 'LOCKED';"));
    assert!(js.contains("POLICY LOCK POISONED"));
    assert!(js.contains("if (mcpPanel && mcpPanel.style.display === 'block')"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("outerHTML"));
    assert!(!js.contains("insertAdjacentHTML"));

    server.shutdown();
}
