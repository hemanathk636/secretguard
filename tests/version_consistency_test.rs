use secretguard::dashboard::{get_safe_dashboard_status, DashboardServer};
use secretguard::SecretGuardEngine;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sg_ver_test_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn isolated_command(home_dir: &Path, sg_dir: &Path, work_dir: &Path) -> Command {
    let bin = env!("CARGO_BIN_EXE_secretguard");
    let mut cmd = Command::new(bin);
    cmd.env("SECRETGUARD_DIR", sg_dir)
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("APPDATA", home_dir)
        .env("LOCALAPPDATA", home_dir)
        .current_dir(work_dir);
    cmd
}

fn wait_child_with_timeout(mut child: Child, timeout: Duration) -> Output {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("poll child status") {
            Some(_) => return child.wait_with_output().expect("collect child output"),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("child process did not exit within {:?}", timeout);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

#[test]
fn cli_version_and_aliases_match_cargo_pkg_version() {
    let expected = concat!("SecretGuard v", env!("CARGO_PKG_VERSION"), " ");
    let root = TempDirGuard::new("aliases");
    let home = root.path().join("home");
    let sg = root.path().join("sg");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&sg).expect("create sg");

    for flag in ["--version", "-V", "version"] {
        let output = isolated_command(&home, &sg, root.path())
            .arg(flag)
            .output()
            .expect("run secretguard version flag");
        assert!(output.status.success(), "{} exited non-zero", flag);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(expected),
            "flag {} expected stdout to contain {:?}, got: {:?}",
            flag,
            expected,
            stdout
        );
    }
}

#[test]
fn cli_help_banner_matches_cargo_pkg_version() {
    let expected = concat!("SecretGuard (v", env!("CARGO_PKG_VERSION"), ")");
    let root = TempDirGuard::new("help");
    let home = root.path().join("home");
    let sg = root.path().join("sg");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&sg).expect("create sg");

    let output = isolated_command(&home, &sg, root.path())
        .arg("--help")
        .output()
        .expect("run secretguard --help");
    assert!(output.status.success(), "--help exited non-zero");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains(expected),
        "expected help banner to contain {:?}, got: {:?}",
        expected,
        combined
    );
}

#[test]
fn subcommand_banners_match_cargo_pkg_version() {
    let root = TempDirGuard::new("banners");
    let home = root.path().join("home");
    let sg = root.path().join("sg");
    let work = root.path().join("work");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(&sg).expect("create sg");
    fs::create_dir_all(&work).expect("create work");

    let fw_out = isolated_command(&home, &sg, &work)
        .arg("agent-firewall")
        .output()
        .expect("run agent-firewall");
    let fw_text = format!(
        "{}{}",
        String::from_utf8_lossy(&fw_out.stdout),
        String::from_utf8_lossy(&fw_out.stderr)
    );
    let fw_expected = concat!(
        "SecretGuard AI Agent Firewall (v",
        env!("CARGO_PKG_VERSION"),
        ")"
    );
    assert!(
        fw_text.contains(fw_expected),
        "expected firewall banner {:?}, got: {:?}",
        fw_expected,
        fw_text
    );

    let init_out = isolated_command(&home, &sg, &work)
        .arg("init")
        .stdin(Stdio::null())
        .output()
        .expect("run init");
    let init_text = format!(
        "{}{}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_expected = concat!(
        "SecretGuard 10-Second Setup Wizard (v",
        env!("CARGO_PKG_VERSION"),
        ")"
    );
    assert!(
        init_text.contains(init_expected),
        "expected init banner {:?}, got: {:?}",
        init_expected,
        init_text
    );
}

#[test]
fn dashboard_html_footer_and_status_dto_match_cargo_pkg_version() {
    let engine = SecretGuardEngine::new();
    let status = get_safe_dashboard_status(&engine, None, None);
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));

    let server = DashboardServer::start(0).expect("start dashboard server");
    let port = server.port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to dashboard");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let req = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    stream.write_all(req.as_bytes()).expect("write HTTP GET");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read HTTP response");
    drop(stream);
    drop(server);

    let expected_footer = concat!("SecretGuard (v", env!("CARGO_PKG_VERSION"), ")");
    assert!(
        response.contains(expected_footer),
        "expected dashboard HTML footer to contain {:?}",
        expected_footer
    );
}

#[test]
fn mcp_server_info_version_matches_cargo_pkg_version() {
    let root = TempDirGuard::new("mcp");
    let ws = root.path().join("ws");
    let sg_dir = root.path().join("sg");
    let home_dir = root.path().join("home");
    fs::create_dir_all(&ws).expect("create workspace");
    fs::create_dir_all(&sg_dir).expect("create sg dir");
    fs::create_dir_all(&home_dir).expect("create home dir");

    let mut child = isolated_command(&home_dir, &sg_dir, &ws)
        .args([
            "mcp",
            "--workspace",
            ws.to_str().expect("utf8 workspace path"),
            "--allow-read",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn secretguard mcp");

    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"version_test","version":"1.0"}}}}}}"#
        )
        .expect("write initialize");
        stdin.flush().expect("flush stdin");
    }
    drop(child.stdin.take());

    let output = wait_child_with_timeout(child, Duration::from_secs(10));
    assert!(
        output.status.success(),
        "mcp exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().expect("mcp response line");
    let parsed: Value = serde_json::from_str(first_line).expect("valid JSON-RPC response");
    let version = parsed["result"]["serverInfo"]["version"]
        .as_str()
        .expect("serverInfo.version string");
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
}
