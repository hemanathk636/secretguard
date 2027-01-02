#!/usr/bin/env python3
"""
Phase 19.5 & 19.6 Installer & Action Hardening Security Tests.

Executes `install.ps1` end-to-end under PowerShell against a local HTTP test server
and mocked CLI shims (`gh.cmd`, `minisign.cmd`, `cargo.cmd`) to prove fail-closed
dual-layer verification (BOTH GitHub OIDC SLSA provenance AND Minisign signature
over SHA256SUMS are mandatory with zero single-layer downgrade paths), and verifies
`install.sh` / `scripts/setup_action_binary.sh` hardening contracts.
"""

import functools
import hashlib
import http.server
import io
import json
import os
import platform
import re
import shutil
import socketserver
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL_PS1 = os.path.join(REPO_ROOT, "install.ps1")
INSTALL_SH = os.path.join(REPO_ROOT, "install.sh")
SETUP_ACTION_SH = os.path.join(REPO_ROOT, "scripts", "setup_action_binary.sh")

ARCHIVE_NAME = "secretguard-x86_64-pc-windows-msvc.zip"
DUMMY_PUBKEY = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


class _LocalReleaseServer:
    def __init__(self, directory: str):
        handler = functools.partial(_QuietHandler, directory=directory)
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()


def _build_windows_zip_fixture(tag_dir: str, inner_name: str = "secretguard.exe") -> str:
    os.makedirs(tag_dir, exist_ok=True)
    zip_path = os.path.join(tag_dir, ARCHIVE_NAME)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(inner_name, b"MZ-synthetic-secretguard-test-binary")
    with open(zip_path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(zip_path + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {ARCHIVE_NAME}\n")
    with open(os.path.join(tag_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {ARCHIVE_NAME}\n")
    with open(os.path.join(tag_dir, "SHA256SUMS.minisig"), "w", encoding="utf-8", newline="\n") as f:
        f.write("untrusted comment: mock\nAAAA\ntrusted comment: mock\nBBBB\n")
    return digest


def _write_cmd_shim(bin_dir: str, name: str, body: str) -> None:
    with open(os.path.join(bin_dir, f"{name}.cmd"), "w", encoding="utf-8") as f:
        f.write("@echo off\r\n" + body.replace("\n", "\r\n"))


@unittest.skipUnless(sys.platform.startswith("win") and shutil.which("powershell.exe"), "Windows PowerShell required")
class TestInstallPs1Security(unittest.TestCase):
    def _run_ps1(
        self,
        serve_dir: str,
        mock_bin: str,
        install_dir: str,
        extra_env: dict[str, str] | None = None,
        pinned_pubkey: str | None = None,
    ) -> subprocess.CompletedProcess:
        with _LocalReleaseServer(serve_dir) as base_url:
            env = os.environ.copy()
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            ps_dir = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0")
            env["PATH"] = f"{mock_bin};{sys_root}\\System32;{ps_dir}"
            env["PSModulePath"] = os.path.join(ps_dir, "Modules")
            env["SECRETGUARD_INSTALL_DIR"] = install_dir
            env["SECRETGUARD_RELEASE_BASE_URL"] = base_url
            env["SECRETGUARD_RELEASE_API_URL"] = f"{base_url}/latest.json"
            env["SECRETGUARD_SKIP_PATH_UPDATE"] = "1"
            for k in ("SECRETGUARD_VERSION", "SECRETGUARD_MINISIGN_PUBKEY"):
                env.pop(k, None)
            if extra_env:
                env.update(extra_env)

            with tempfile.TemporaryDirectory() as script_tmp:
                script_path = INSTALL_PS1
                if pinned_pubkey is not None:
                    with open(INSTALL_PS1, "r", encoding="utf-8") as f:
                        src = f.read()
                    patched, count = re.subn(
                        r'^\$PinnedMinisignPubkey\s*=\s*"[^"]*"',
                        f'$PinnedMinisignPubkey = "{pinned_pubkey}"',
                        src,
                        count=1,
                        flags=re.MULTILINE,
                    )
                    self.assertEqual(count, 1, "Failed to patch $PinnedMinisignPubkey")
                    script_path = os.path.join(script_tmp, "install_pinned.ps1")
                    with open(script_path, "w", encoding="utf-8", newline="\n") as f:
                        f.write(patched)

                return subprocess.run(
                    [
                        os.path.join(ps_dir, "powershell.exe"),
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        script_path,
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                )

    def test_valid_dual_layer_install_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_windows_zip_fixture(os.path.join(serve, "v1.2.3"))
            with open(os.path.join(serve, "latest.json"), "w", encoding="utf-8") as f:
                json.dump({"tag_name": "v1.2.3"}, f)
            _write_cmd_shim(mock_bin, "gh", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "cargo", f'echo called > "{tmp}\\cargo_called"\nexit /b 0\n')

            proc = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertEqual(proc.returncode, 0, (proc.stderr or "") + (proc.stdout or ""))
            self.assertTrue(os.path.isfile(os.path.join(inst_dir, "secretguard.exe")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))

    def test_no_single_layer_downgrade_when_pubkey_or_tool_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_windows_zip_fixture(os.path.join(serve, "v1.2.3"))

            # 1a. Unconfigured install.ps1 MUST fail closed even if SECRETGUARD_MINISIGN_PUBKEY is set
            _write_cmd_shim(mock_bin, "gh", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "cargo", f'echo called > "{tmp}\\cargo_called"\nexit /b 0\n')
            proc1 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3", "SECRETGUARD_MINISIGN_PUBKEY": DUMMY_PUBKEY},
                pinned_pubkey="",
            )
            self.assertNotEqual(proc1.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))

            # 1b. Pinned installer MUST reject SECRETGUARD_MINISIGN_PUBKEY env override
            proc1b = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3", "SECRETGUARD_MINISIGN_PUBKEY": DUMMY_PUBKEY},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc1b.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))

            # 2. Missing minisign CLI must fail even if gh succeeds and pubkey is pinned
            os.remove(os.path.join(mock_bin, "minisign.cmd"))
            proc2 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc2.returncode, 0)

            # 3. Missing gh CLI must fail even if minisign succeeds and pubkey is pinned
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            os.remove(os.path.join(mock_bin, "gh.cmd"))
            proc3 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc3.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))

    def test_fails_closed_on_api_failure_and_invalid_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_windows_zip_fixture(os.path.join(serve, "v1.0.0"))
            _write_cmd_shim(mock_bin, "gh", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")

            # Missing latest.json must not fall back to v1.0.0
            proc1 = self._run_ps1(
                serve, mock_bin, inst_dir, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc1.returncode, 0)

            # Case-sensitive / multi-line / invalid tag formats must fail closed
            for bad_tag in ("V1.0.0", "v1.0.0\n", "v1.0.0\nevil", "main", "v1.0.0;calc", "v1.0.0.1", "v1.0.0+meta", "v1.0.0 rc1"):
                proc_tag = self._run_ps1(
                    serve,
                    mock_bin,
                    inst_dir,
                    extra_env={"SECRETGUARD_VERSION": bad_tag},
                    pinned_pubkey=DUMMY_PUBKEY,
                )
                self.assertNotEqual(proc_tag.returncode, 0, f"Tag {bad_tag!r} should be rejected")
                self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))

            # Multi-hyphen prerelease tag matching release.yml grammar (e.g. v1.0.0-rc-1) must succeed
            _build_windows_zip_fixture(os.path.join(serve, "v1.0.0-rc-1"))
            proc_rc = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.0.0-rc-1"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertEqual(proc_rc.returncode, 0, (proc_rc.stderr or "") + (proc_rc.stdout or ""))
            self.assertTrue(os.path.isfile(os.path.join(inst_dir, "secretguard.exe")))

    def test_fails_closed_on_404_without_cargo_install_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(serve)
            os.makedirs(mock_bin)
            _write_cmd_shim(mock_bin, "gh", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "cargo", f'echo called > "{tmp}\\cargo_called"\nexit /b 0\n')

            proc = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))

    def test_fails_closed_on_checksum_gh_or_minisign_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            tag_dir = os.path.join(serve, "v1.2.3")
            digest = _build_windows_zip_fixture(tag_dir)

            # 1. gh fails even when minisign succeeds -> fail closed
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            _write_cmd_shim(mock_bin, "gh", "exit /b 1\n")
            proc1 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc1.returncode, 0)

            # 2. minisign fails even when gh succeeds -> fail closed
            _write_cmd_shim(mock_bin, "minisign", "exit /b 1\n")
            _write_cmd_shim(mock_bin, "gh", "exit /b 0\n")
            proc2 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc2.returncode, 0)

            # 3. Duplicate SHA256SUMS entry -> fail closed
            _write_cmd_shim(mock_bin, "minisign", "exit /b 0\n")
            with open(os.path.join(tag_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write(f"{digest}  {ARCHIVE_NAME}\n{digest}  {ARCHIVE_NAME}\n")
            proc3 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc3.returncode, 0)

            # 4. Nested/unexpected binary layout inside zip -> fail closed
            with open(os.path.join(tag_dir, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write(f"{digest}  {ARCHIVE_NAME}\n")
            _build_windows_zip_fixture(tag_dir, inner_name="nested/secretguard.exe")
            proc4 = self._run_ps1(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc4.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard.exe")))


def _unix_tarball_name() -> str:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    if sys_name == "linux":
        target = "aarch64-unknown-linux-gnu" if mach in ("aarch64", "arm64") else "x86_64-unknown-linux-gnu"
    elif sys_name == "darwin":
        target = "aarch64-apple-darwin" if mach in ("aarch64", "arm64") else "x86_64-apple-darwin"
    else:
        target = f"{mach}-{sys_name}"
    return f"secretguard-{target}.tar.gz"


def _build_unix_tar_fixture(tag_dir: str, archive_name: str) -> str:
    os.makedirs(tag_dir, exist_ok=True)
    tar_path = os.path.join(tag_dir, archive_name)
    payload = b"#!/usr/bin/env bash\necho synthetic-secretguard\n"
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo(name="secretguard")
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    with open(tar_path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(tar_path + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {archive_name}\n")
    with open(os.path.join(tag_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {archive_name}\n")
    with open(os.path.join(tag_dir, "SHA256SUMS.minisig"), "w", encoding="utf-8", newline="\n") as f:
        f.write("untrusted comment: mock\nAAAA\ntrusted comment: mock\nBBBB\n")
    return digest


def _write_sh_shim(bin_dir: str, name: str, body: str) -> None:
    path = os.path.join(bin_dir, name)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("#!/usr/bin/env bash\n" + body)
    os.chmod(path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
class TestInstallShSecurity(unittest.TestCase):
    """Control-flow and fail-closed E2E tests for install.sh using disposable test pubkey & mocked shims."""

    def _run_sh(
        self,
        serve_dir: str,
        mock_bin: str,
        install_dir: str,
        extra_env: dict[str, str] | None = None,
        pinned_pubkey: str | None = None,
    ) -> subprocess.CompletedProcess:
        with _LocalReleaseServer(serve_dir) as base_url, tempfile.TemporaryDirectory() as run_tmp:
            clean_bin = os.path.join(run_tmp, "clean_bin")
            fake_home = os.path.join(run_tmp, "home")
            os.makedirs(clean_bin, exist_ok=True)
            os.makedirs(fake_home, exist_ok=True)
            os.makedirs(install_dir, exist_ok=True)

            # Isolate PATH to mock_bin + required POSIX tools so host gh/minisign never leak into missing-tool tests.
            for tool in (
                "bash", "curl", "tar", "gzip", "gunzip", "sha256sum", "shasum", "grep",
                "awk", "sed", "tr", "mktemp", "chmod", "mv", "uname", "rm", "mkdir", "cat", "head",
            ):
                found = shutil.which(tool)
                if found:
                    dst = os.path.join(clean_bin, tool)
                    if not os.path.exists(dst):
                        os.symlink(found, dst)

            env = {
                "PATH": f"{mock_bin}:{clean_bin}",
                "HOME": fake_home,
                "TMPDIR": run_tmp,
                "INSTALL_DIR": install_dir,
                "SECRETGUARD_RELEASE_BASE_URL": base_url,
                "SECRETGUARD_RELEASE_API_URL": f"{base_url}/latest.json",
            }
            if extra_env:
                env.update(extra_env)

            script_path = INSTALL_SH
            if pinned_pubkey is not None:
                with open(INSTALL_SH, "r", encoding="utf-8") as f:
                    src = f.read()
                patched, count = re.subn(
                    r'^PINNED_MINISIGN_PUBKEY="[^"]*"',
                    f'PINNED_MINISIGN_PUBKEY="{pinned_pubkey}"',
                    src,
                    count=1,
                    flags=re.MULTILINE,
                )
                self.assertEqual(count, 1, "Failed to patch PINNED_MINISIGN_PUBKEY")
                script_path = os.path.join(run_tmp, "install_pinned.sh")
                with open(script_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(patched)

            return subprocess.run(
                ["bash", script_path],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )

    def test_valid_dual_layer_install_succeeds(self):
        archive = _unix_tarball_name()
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_unix_tar_fixture(os.path.join(serve, "v1.2.3"), archive)
            with open(os.path.join(serve, "latest.json"), "w", encoding="utf-8") as f:
                json.dump({"tag_name": "v1.2.3"}, f)
            _write_sh_shim(mock_bin, "gh", "exit 0\n")
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")
            _write_sh_shim(mock_bin, "cargo", f'touch "{tmp}/cargo_called"\nexit 0\n')

            proc = self._run_sh(serve, mock_bin, inst_dir, pinned_pubkey=DUMMY_PUBKEY)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            installed = os.path.join(inst_dir, "secretguard")
            self.assertTrue(os.path.isfile(installed))
            self.assertTrue(os.access(installed, os.X_OK))
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))

    def test_unconfigured_env_override_and_missing_tools_fail_closed(self):
        archive = _unix_tarball_name()
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_unix_tar_fixture(os.path.join(serve, "v1.2.3"), archive)
            _write_sh_shim(mock_bin, "gh", "exit 0\n")
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")
            _write_sh_shim(mock_bin, "cargo", f'touch "{tmp}/cargo_called"\nexit 0\n')

            # Unconfigured install.sh fails closed even when SECRETGUARD_MINISIGN_PUBKEY is set
            proc1 = self._run_sh(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3", "SECRETGUARD_MINISIGN_PUBKEY": DUMMY_PUBKEY},
                pinned_pubkey="",
            )
            self.assertNotEqual(proc1.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))

            # Pinned install.sh rejects SECRETGUARD_MINISIGN_PUBKEY override
            proc1b = self._run_sh(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.2.3", "SECRETGUARD_MINISIGN_PUBKEY": DUMMY_PUBKEY},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertNotEqual(proc1b.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))

            # Missing minisign fails closed
            os.remove(os.path.join(mock_bin, "minisign"))
            proc2 = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))

            # Missing gh fails closed
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")
            os.remove(os.path.join(mock_bin, "gh"))
            proc3 = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc3.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))

    def test_fails_closed_on_api_invalid_tags_and_supports_prerelease(self):
        archive = _unix_tarball_name()
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            _build_unix_tar_fixture(os.path.join(serve, "v1.0.0"), archive)
            _write_sh_shim(mock_bin, "gh", "exit 0\n")
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")

            # Missing latest.json must not fall back to v1.0.0
            proc1 = self._run_sh(serve, mock_bin, inst_dir, pinned_pubkey=DUMMY_PUBKEY)
            self.assertNotEqual(proc1.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))

            for bad_tag in ("V1.0.0", "v1.0.0\n", "v1.0.0\nevil", "v1.0.0\r", "main", "v1.0.0;calc", "v1.0.0.1", "v1.0.0+meta", "v1.0.0 rc1"):
                proc_tag = self._run_sh(
                    serve,
                    mock_bin,
                    inst_dir,
                    extra_env={"SECRETGUARD_VERSION": bad_tag},
                    pinned_pubkey=DUMMY_PUBKEY,
                )
                self.assertNotEqual(proc_tag.returncode, 0, f"Tag {bad_tag!r} should be rejected")
                self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))

            _build_unix_tar_fixture(os.path.join(serve, "v1.0.0-rc-1"), archive)
            proc_rc = self._run_sh(
                serve,
                mock_bin,
                inst_dir,
                extra_env={"SECRETGUARD_VERSION": "v1.0.0-rc-1"},
                pinned_pubkey=DUMMY_PUBKEY,
            )
            self.assertEqual(proc_rc.returncode, 0, (proc_rc.stderr or "") + (proc_rc.stdout or ""))
            self.assertTrue(os.path.isfile(os.path.join(inst_dir, "secretguard")))

    def test_fails_closed_on_404_checksum_gh_or_minisign_failures(self):
        archive = _unix_tarball_name()
        with tempfile.TemporaryDirectory() as tmp:
            serve = os.path.join(tmp, "srv")
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            tag_dir = os.path.join(serve, "v1.2.3")
            digest = _build_unix_tar_fixture(tag_dir, archive)
            _write_sh_shim(mock_bin, "cargo", f'touch "{tmp}/cargo_called"\nexit 0\n')

            # 1. 404 -> fail closed, no cargo fallback
            _write_sh_shim(mock_bin, "gh", "exit 0\n")
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")
            proc_404 = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v9.9.9"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc_404.returncode, 0)

            # 2. Checksum mismatch -> fail closed
            sha_path = os.path.join(tag_dir, f"{archive}.sha256")
            with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"{'0' * 64}  {archive}\n")
            proc_cs = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc_cs.returncode, 0)
            with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(f"{digest}  {archive}\n")

            # 3. gh fails while minisign succeeds -> fail closed
            _write_sh_shim(mock_bin, "gh", "exit 1\n")
            proc_gh = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc_gh.returncode, 0)

            # 4. minisign fails while gh succeeds -> fail closed
            _write_sh_shim(mock_bin, "gh", "exit 0\n")
            _write_sh_shim(mock_bin, "minisign", "exit 1\n")
            proc_ms = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc_ms.returncode, 0)

            # 5. Duplicate SHA256SUMS entry -> fail closed
            _write_sh_shim(mock_bin, "minisign", "exit 0\n")
            with open(os.path.join(tag_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as f:
                f.write(f"{digest}  {archive}\n{digest}  {archive}\n")
            proc_dup = self._run_sh(
                serve, mock_bin, inst_dir, extra_env={"SECRETGUARD_VERSION": "v1.2.3"}, pinned_pubkey=DUMMY_PUBKEY
            )
            self.assertNotEqual(proc_dup.returncode, 0)

            self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "cargo_called")))


    def test_rejects_unsupported_linux_arm64_before_download(self):
        for arch in ("aarch64", "arm64"):
            with tempfile.TemporaryDirectory() as tmp:
                serve = os.path.join(tmp, "srv")
                mock_bin = os.path.join(tmp, "bin")
                inst_dir = os.path.join(tmp, "inst")
                os.makedirs(serve)
                os.makedirs(mock_bin)
                marker = os.path.join(tmp, "curl_called")
                _write_sh_shim(
                    mock_bin,
                    "uname",
                    f'if [ "$1" = "-s" ]; then echo Linux; else echo {arch}; fi\n',
                )
                _write_sh_shim(mock_bin, "curl", f'echo called > "{marker}"\nexit 1\n')
                proc = self._run_sh(
                    serve,
                    mock_bin,
                    inst_dir,
                    extra_env={"SECRETGUARD_VERSION": "v1.0.3"},
                    pinned_pubkey=DUMMY_PUBKEY,
                )
                self.assertNotEqual(proc.returncode, 0, f"Linux {arch} should fail closed")
                self.assertIn(f"Unsupported platform: Linux {arch}", proc.stderr or "")
                self.assertFalse(
                    os.path.exists(marker),
                    f"curl must not run for unsupported Linux {arch}",
                )
                self.assertFalse(os.path.exists(os.path.join(inst_dir, "secretguard")))


class TestUnixScriptHardeningContracts(unittest.TestCase):
    def test_install_sh_enforces_dual_layer_and_no_fallbacks(self):
        with open(INSTALL_SH, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn('LATEST_TAG="v1.0.0"', content)
        self.assertNotIn("cargo install", content)
        self.assertNotIn("AUTHENTICITY_VERIFIED", content)
        self.assertRegex(content, r'(?m)^PINNED_MINISIGN_PUBKEY="RW[A-Za-z0-9+/=]+"$')
        self.assertIn("environment override is prohibited", content)
        self.assertIn('-P "$PINNED_MINISIGN_PUBKEY"', content)
        self.assertIn("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$", content)
        self.assertIn("*$'\\n'*|*$'", content)
        self.assertIn("SHA256SUMS.minisig", content)
        self.assertIn("MATCHED_SUM_COUNT", content)
        self.assertIn("ARCHIVE_RE=", content)
        self.assertIn("gh attestation verify", content)
        self.assertIn("--deny-self-hosted-runners", content)

    def test_setup_action_binary_has_no_404_source_fallback(self):
        with open(SETUP_ACTION_SH, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn('if [ "$HTTP_CODE" = "404" ]', content)
        self.assertNotIn("falling back to source build", content)
        self.assertIn("TARBALL_RE=", content)
        self.assertIn("gh attestation verify", content)

    def test_stage1a_install_sh_ux_contracts(self):
        with open(INSTALL_SH, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("--no-hook", content)
        self.assertIn("SECRETGUARD_SKIP_HOOK", content)
        self.assertIn("MISSING_PREREQS", content)
        self.assertIn("BROKEN_PREREQS", content)
        self.assertIn("Unknown option", content)
        self.assertIn("Non-interactive environment detected", content)
        self.assertIn("Refusing to modify symlinked shell config", content)
        self.assertIn('INSTALL_DIR=\\"\\$HOME/.local/bin\\"', content)

    def test_stage1a_install_ps1_ux_and_exact_path_matching(self):
        with open(INSTALL_PS1, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("$MissingPrereqs", content)
        self.assertIn("$BrokenPrereqs", content)
        self.assertIn("Local\\SecretGuardPathUpdate", content)
        self.assertIn("DoNotExpandEnvironmentNames", content)
        self.assertIn("ExpandEnvironmentVariables", content)
        self.assertIn("SECRETGUARD_SKIP_PATH_UPDATE -ne \"1\"", content)
        self.assertIn("Move-Item -Path $StageExe -Destination $ExePath -Force", content)
        self.assertNotIn('-notlike "*$InstallDir*"', content)
        self.assertIn("$ExistingEntries -notcontains $NormTarget", content)
        self.assertIn("ToLowerInvariant()", content)


@unittest.skipUnless(sys.platform.startswith("win") and shutil.which("powershell.exe"), "Windows PowerShell required")
class TestInstallPs1Stage1ABehavior(unittest.TestCase):
    def test_powershell_parser_clean(self):
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"$err = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{INSTALL_PS1}', [ref]$null, [ref]$err); if ($err.Count -gt 0) {{ $err | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_missing_both_and_broken_tool_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            mock_bin = os.path.join(tmp, "bin")
            inst_dir = os.path.join(tmp, "inst")
            os.makedirs(mock_bin)
            env = os.environ.copy()
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            ps_dir = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0")
            env["PATH"] = f"{mock_bin};{sys_root}\\System32;{ps_dir}"
            env["PSModulePath"] = os.path.join(ps_dir, "Modules")
            env["SECRETGUARD_INSTALL_DIR"] = inst_dir
            env["SECRETGUARD_SKIP_PATH_UPDATE"] = "1"
            for k in ("SECRETGUARD_VERSION", "SECRETGUARD_MINISIGN_PUBKEY"):
                env.pop(k, None)

            # Both missing -> single error naming both minisign and gh
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", INSTALL_PS1],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0)
            out = (proc.stderr or "") + (proc.stdout or "")
            self.assertIn("minisign", out)
            self.assertIn("gh", out)

            # Broken minisign shim -> reports not executable/usable
            _write_cmd_shim(mock_bin, "minisign", "exit 1\n")
            _write_cmd_shim(mock_bin, "gh", "exit 0\n")
            proc2 = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", INSTALL_PS1],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc2.returncode, 0)
            out2 = (proc2.stderr or "") + (proc2.stdout or "")
            self.assertIn("not executable/usable", out2)
            self.assertIn("minisign", out2)

    def test_exact_path_normalization_logic_isolated(self):
        script = r"""
$ErrorActionPreference = "Stop"
function Test-HasEntry([string]$UserPath, [string]$InstallDir) {
    $NormTarget = [Environment]::ExpandEnvironmentVariables($InstallDir).Trim().Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    $ExistingEntries = @()
    if (-not [string]::IsNullOrEmpty($UserPath)) {
        $ExistingEntries = @(
            $UserPath -split ';' |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).Trim().Replace('/', '\').TrimEnd('\').ToLowerInvariant() }
        )
    }
    return ($ExistingEntries -contains $NormTarget)
}
$target = "$env:USERPROFILE\.secretguard\bin"
if (Test-HasEntry "C:\Users\other\.secretguard\bin2;;" $target) { throw "prefix collision matched" }
if (-not (Test-HasEntry "%USERPROFILE%/.secretguard/bin/;;" $target)) { throw "expanded slash/trailing match failed" }
if (-not (Test-HasEntry ($target.ToUpper() + "\") $target)) { throw "case/trailing match failed" }
Write-Output "PATH_NORM_OK"
"""
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("PATH_NORM_OK", proc.stdout)


@unittest.skipUnless(not sys.platform.startswith("win") and shutil.which("bash"), "POSIX bash required")
class TestInstallShStage1ABehavior(unittest.TestCase):
    def test_help_and_unknown_flag_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean_sh = os.path.join(tmp, "install.sh")
            with open(INSTALL_SH, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n")
            with open(clean_sh, "wb") as f:
                f.write(data)
            os.chmod(clean_sh, 0o755)

            p_help = subprocess.run(["bash", clean_sh, "--help"], capture_output=True, text=True, timeout=10)
            self.assertEqual(p_help.returncode, 0)
            self.assertIn("--no-hook", p_help.stdout)

            p_bad = subprocess.run(["bash", clean_sh, "--no-hooks"], capture_output=True, text=True, timeout=10)
            self.assertEqual(p_bad.returncode, 2)
            self.assertIn("Unknown option", p_bad.stderr)

    def test_missing_both_broken_tool_and_nonexistent_user_dir_no_hook(self):
        archive = _unix_tarball_name()
        with tempfile.TemporaryDirectory() as tmp:
            clean_sh = os.path.join(tmp, "install.sh")
            with open(INSTALL_SH, "r", encoding="utf-8") as f:
                src = f.read().replace("\r\n", "\n")
            patched = re.sub(
                r'^PINNED_MINISIGN_PUBKEY="[^"]*"',
                f'PINNED_MINISIGN_PUBKEY="{DUMMY_PUBKEY}"',
                src,
                count=1,
                flags=re.MULTILINE,
            )
            with open(clean_sh, "w", encoding="utf-8", newline="\n") as f:
                f.write(patched)
            os.chmod(clean_sh, 0o755)

            empty_bin = os.path.join(tmp, "empty_bin")
            os.makedirs(empty_bin)
            # Symlink minimal core utils needed by install.sh, omitting minisign & gh
            for tool in ("bash", "uname", "tr", "dirname", "basename", "grep", "sed", "head", "awk", "mktemp", "rm", "curl", "tar", "gzip", "mkdir", "chmod", "mv", "sha256sum", "shasum", "tail", "wc"):
                found = shutil.which(tool)
                if found:
                    dst = os.path.join(empty_bin, tool)
                    if not os.path.exists(dst):
                        os.symlink(found, dst)

            fake_home = os.path.join(tmp, "home")
            os.makedirs(fake_home)
            inst_dir = os.path.join(fake_home, ".local", "bin")
            serve = os.path.join(tmp, "srv")
            _build_unix_tar_fixture(os.path.join(serve, "v1.2.3"), archive)
            with open(os.path.join(serve, "latest.json"), "w", encoding="utf-8") as f:
                json.dump({"tag_name": "v1.2.3"}, f)

            with _LocalReleaseServer(serve) as base_url:
                base_env = {
                    "PATH": empty_bin,
                    "HOME": fake_home,
                    "SHELL": "/bin/bash",
                    "INSTALL_DIR": inst_dir,
                    "SECRETGUARD_RELEASE_BASE_URL": base_url,
                    "SECRETGUARD_RELEASE_API_URL": f"{base_url}/latest.json",
                }
                # Missing both minisign and gh
                p_miss = subprocess.run(["bash", clean_sh], env=base_env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(p_miss.returncode, 0)
                self.assertIn("minisign", p_miss.stderr)
                self.assertIn("gh", p_miss.stderr)

                # Broken minisign
                _write_sh_shim(empty_bin, "minisign", "exit 1\n")
                _write_sh_shim(empty_bin, "gh", "exit 0\n")
                p_brk = subprocess.run(["bash", clean_sh], env=base_env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(p_brk.returncode, 0)
                self.assertIn("not executable/usable", p_brk.stderr)

                # Valid shims + nonexistent ~/.local/bin + --no-hook + non-interactive
                _write_sh_shim(empty_bin, "minisign", "exit 0\n")
                p_ok = subprocess.run(["bash", clean_sh, "--no-hook"], env=base_env, capture_output=True, text=True, timeout=20)
                self.assertEqual(p_ok.returncode, 0, p_ok.stderr + p_ok.stdout)
                self.assertTrue(os.path.isfile(os.path.join(inst_dir, "secretguard")))
                self.assertFalse(os.path.exists(os.path.join(fake_home, ".bashrc")))
                self.assertFalse(os.path.exists(os.path.join(fake_home, ".zshrc")))

                # SECRETGUARD_SKIP_HOOK=1 also leaves rc untouched
                env_skip = dict(base_env)
                env_skip["SECRETGUARD_SKIP_HOOK"] = "1"
                p_skip = subprocess.run(["bash", clean_sh], env=env_skip, capture_output=True, text=True, timeout=20)
                self.assertEqual(p_skip.returncode, 0, p_skip.stderr + p_skip.stdout)
                self.assertFalse(os.path.exists(os.path.join(fake_home, ".bashrc")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
