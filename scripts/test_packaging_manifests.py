#!/usr/bin/env python3
"""Offline validator for SecretGuard package-manager manifests (Stage 1B).

Zero external dependencies (Python standard library only). Verifies:
- Version and license parity against Cargo.toml
- Exact published release URLs and SHA-256 digests across Homebrew, Scoop, and WinGet
- Homebrew Linux ARM64 guard (prevents downloading x86_64 binary on aarch64)
- Scoop autoupdate hash URL references SHA256SUMS (not a nonexistent .sha256 sidecar)
- WinGet manifest schema metadata, required keys, and uppercase SHA-256
- Explicit trust notices (SHA-256 only vs dual-layer Minisign + OIDC SLSA) in every channel
- No claims of unpublished Linux ARM64 or Windows ARM64 prebuilt binaries
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CARGO_TOML = REPO_ROOT / "Cargo.toml"
HOMEBREW_FORMULA = REPO_ROOT / "Formula" / "secretguard.rb"
SCOOP_MANIFEST = REPO_ROOT / "packaging" / "scoop" / "secretguard.json"
WINGET_DIR = (
    REPO_ROOT
    / "packaging"
    / "winget"
    / "manifests"
    / "h"
    / "hemanathk636"
    / "SecretGuard"
    / "1.0.3"
)
WINGET_VERSION = WINGET_DIR / "hemanathk636.SecretGuard.yaml"
WINGET_LOCALE = WINGET_DIR / "hemanathk636.SecretGuard.locale.en-US.yaml"
WINGET_INSTALLER = WINGET_DIR / "hemanathk636.SecretGuard.installer.yaml"
PACKAGING_README = REPO_ROOT / "packaging" / "README.md"

EXPECTED_RELEASE_DIGESTS = {
    "secretguard-aarch64-apple-darwin.tar.gz": (
        "681f66d1af98528e919c73a70858ff77bbb6e9361b63a7dbb0c13234c8828af1"
    ),
    "secretguard-x86_64-apple-darwin.tar.gz": (
        "98774194ec37aa5e8f34460e351a198af1c3996a4ad0eb2f7d8c22582c27853d"
    ),
    "secretguard-x86_64-unknown-linux-gnu.tar.gz": (
        "a1e2d259e56517ab4de9d8bc294ca02483e99b26eef10871cccb4848cf450dbb"
    ),
    "secretguard-x86_64-pc-windows-msvc.zip": (
        "aa232d136c4008f8271c90222e87c1aed705792066a5451d27b2cff8d41c4cee"
    ),
}

RELEASE_BASE = "https://github.com/hemanathk636/secretguard/releases/download/v1.0.3"


def _parse_cargo_metadata() -> tuple[str, str]:
    text = CARGO_TOML.read_text(encoding="utf-8")
    in_package = False
    version = None
    license_expr = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("["):
            in_package = line == "[package]"
            continue
        if not in_package:
            continue
        m_ver = re.match(r'^version\s*=\s*"([^"]+)"$', line)
        if m_ver:
            version = m_ver.group(1)
        m_lic = re.match(r'^license\s*=\s*"([^"]+)"$', line)
        if m_lic:
            license_expr = m_lic.group(1)
    assert version is not None, "version not found in Cargo.toml [package]"
    assert license_expr is not None, "license not found in Cargo.toml [package]"
    return version, license_expr


def _parse_simple_yaml(path: pathlib.Path) -> dict[str, str]:
    """Extract top-level scalar and folded (`>-`) string fields without PyYAML."""
    result: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line or line.startswith("#") or line.startswith(" ") or line.startswith("-"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z0-9_]+):\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if val in (">-", ">", "|", "|-"):
            folded: list[str] = []
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                if lines[i].strip():
                    folded.append(lines[i].strip())
                i += 1
            result[key] = " ".join(folded)
            continue
        result[key] = val
        i += 1
    return result


class TestPackagingManifests(unittest.TestCase):
    def setUp(self) -> None:
        self.cargo_version, self.cargo_license = _parse_cargo_metadata()

    def test_homebrew_formula(self) -> None:
        text = HOMEBREW_FORMULA.read_text(encoding="utf-8")
        self.assertIn(f'version "{self.cargo_version}"', text)
        self.assertIn('license any_of: ["MIT", "Apache-2.0"]', text)

        for asset in (
            "secretguard-aarch64-apple-darwin.tar.gz",
            "secretguard-x86_64-apple-darwin.tar.gz",
            "secretguard-x86_64-unknown-linux-gnu.tar.gz",
        ):
            self.assertIn(f'url "{RELEASE_BASE}/{asset}"', text)
            self.assertIn(f'sha256 "{EXPECTED_RELEASE_DIGESTS[asset]}"', text)

        m_linux = re.search(r"on_linux do(.*?)\n  end", text, re.S)
        self.assertIsNotNone(m_linux, "on_linux block missing in Homebrew formula")
        assert m_linux is not None
        linux_block = m_linux.group(1)
        self.assertIn("if Hardware::CPU.intel?", linux_block)
        self.assertIn("secretguard-x86_64-unknown-linux-gnu.tar.gz", linux_block)
        self.assertIn("else", linux_block)
        self.assertIn("odie ", linux_block)

        m_caveats = re.search(r"def caveats(.*?)\n  end", text, re.S)
        self.assertIsNotNone(m_caveats, "def caveats block missing in Homebrew formula")
        assert m_caveats is not None
        caveats_block = m_caveats.group(1)
        self.assertIn("SHA-256", caveats_block)
        self.assertIn("offline Minisign", caveats_block)
        self.assertIn("SLSA", caveats_block)
        self.assertIn("install.sh", caveats_block)

    def test_scoop_manifest(self) -> None:
        data = json.loads(SCOOP_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], self.cargo_version)
        self.assertEqual(data["license"], self.cargo_license)
        self.assertEqual(data["bin"], "secretguard.exe")

        win_asset = "secretguard-x86_64-pc-windows-msvc.zip"
        arch_64 = data["architecture"]["64bit"]
        self.assertEqual(arch_64["url"], f"{RELEASE_BASE}/{win_asset}")
        self.assertEqual(arch_64["hash"], EXPECTED_RELEASE_DIGESTS[win_asset])
        self.assertEqual(arch_64["hash"], arch_64["hash"].lower())
        self.assertNotIn("arm64", data["architecture"])

        self.assertIn("github", data["checkver"])
        autoupdate_hash = data["autoupdate"]["architecture"]["64bit"]["hash"]
        self.assertIn("SHA256SUMS", autoupdate_hash["url"])
        self.assertNotIn("$url.sha256", autoupdate_hash["url"])
        hash_re = re.compile(autoupdate_hash["regex"])
        expected_win = EXPECTED_RELEASE_DIGESTS[win_asset]
        self.assertEqual(
            hash_re.search(f"{expected_win}  {win_asset}").group(1), expected_win
        )
        self.assertEqual(
            hash_re.search(f"{expected_win} *{win_asset}").group(1), expected_win
        )
        self.assertIsNone(hash_re.search(f"{expected_win}  evil-{win_asset}"))
        self.assertIsNone(hash_re.search(f"{expected_win}  {win_asset}.minisig"))

        notes = " ".join(data["notes"])
        self.assertIn("SHA-256", notes)
        self.assertIn("offline Minisign", notes)
        self.assertIn("SLSA", notes)
        self.assertIn("install.ps1", notes)

    def test_winget_manifests(self) -> None:
        version_doc = _parse_simple_yaml(WINGET_VERSION)
        self.assertEqual(version_doc["PackageIdentifier"], "hemanathk636.SecretGuard")
        self.assertEqual(version_doc["PackageVersion"], self.cargo_version)
        self.assertEqual(version_doc["DefaultLocale"], "en-US")
        self.assertEqual(version_doc["ManifestType"], "version")
        self.assertEqual(version_doc["ManifestVersion"], "1.6.0")

        locale_doc = _parse_simple_yaml(WINGET_LOCALE)
        self.assertEqual(locale_doc["PackageIdentifier"], "hemanathk636.SecretGuard")
        self.assertEqual(locale_doc["PackageVersion"], self.cargo_version)
        self.assertEqual(locale_doc["PackageLocale"], "en-US")
        self.assertEqual(locale_doc["License"], self.cargo_license)
        self.assertEqual(locale_doc["ManifestType"], "defaultLocale")
        self.assertEqual(locale_doc["ManifestVersion"], "1.6.0")

        notes = locale_doc["InstallationNotes"]
        self.assertIn("SHA-256", notes)
        self.assertIn("Minisign", notes)
        self.assertIn("SLSA", notes)
        self.assertIn("install.ps1", notes)

        installer_text = WINGET_INSTALLER.read_text(encoding="utf-8")
        installer_doc = _parse_simple_yaml(WINGET_INSTALLER)
        self.assertEqual(installer_doc["PackageIdentifier"], "hemanathk636.SecretGuard")
        self.assertEqual(installer_doc["PackageVersion"], self.cargo_version)
        self.assertEqual(installer_doc["InstallerType"], "zip")
        self.assertEqual(installer_doc["NestedInstallerType"], "portable")
        self.assertEqual(installer_doc["ManifestType"], "installer")
        self.assertEqual(installer_doc["ManifestVersion"], "1.6.0")

        win_asset = "secretguard-x86_64-pc-windows-msvc.zip"
        expected_sha_upper = EXPECTED_RELEASE_DIGESTS[win_asset].upper()
        self.assertIn("RelativeFilePath: secretguard.exe", installer_text)
        self.assertIn("PortableCommandAlias: secretguard", installer_text)
        self.assertIn("Architecture: x64", installer_text)
        self.assertNotIn("Architecture: arm64", installer_text)
        self.assertIn(f"InstallerUrl: {RELEASE_BASE}/{win_asset}", installer_text)
        self.assertIn(f"InstallerSha256: {expected_sha_upper}", installer_text)

    def test_cross_manifest_windows_digest_and_no_unpublished_arm64(self) -> None:
        scoop = json.loads(SCOOP_MANIFEST.read_text(encoding="utf-8"))
        scoop_hash = scoop["architecture"]["64bit"]["hash"]
        installer_text = WINGET_INSTALLER.read_text(encoding="utf-8")
        m = re.search(r"InstallerSha256:\s*([A-F0-9]{64})", installer_text)
        self.assertIsNotNone(m, "WinGet InstallerSha256 must be 64 uppercase hex chars")
        assert m is not None
        self.assertEqual(scoop_hash.upper(), m.group(1))

        for path in (HOMEBREW_FORMULA, SCOOP_MANIFEST, WINGET_INSTALLER):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("aarch64-unknown-linux-gnu", text)
            self.assertNotIn("aarch64-pc-windows-msvc", text)

    def test_packaging_readme_documents_trust_matrix_and_digests(self) -> None:
        text = PACKAGING_README.read_text(encoding="utf-8")
        self.assertIn("SHA-256", text)
        self.assertIn("Minisign", text)
        self.assertIn("SLSA", text)
        self.assertIn("Not yet submitted externally", text)
        for asset, digest in EXPECTED_RELEASE_DIGESTS.items():
            self.assertIn(asset, text)
            self.assertIn(digest, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
