#!/usr/bin/env python3
"""
SecretGuard Phase 19.2 Release Evidence Generator & Fail-Closed Verifier.

SBOM Format Decision (CycloneDX 1.5 JSON vs. SPDX):
  SecretGuard selects CycloneDX 1.5 JSON (`secretguard-<tag>.cdx.json`) generated
  directly from the locked `Cargo.lock` graph using Python's standard `tomllib`:
  1. Zero-additional-cost and zero external binary downloads at release time.
  2. Native `purl`, SHA-256 crate checksums from `Cargo.lock`, dependency edges, and
     `metadata.component.properties` binding `secretguard:source_commit` and
     `secretguard:release_tag`.
  3. Broad ecosystem compatibility (GitHub Dependency Graph, Trivy, Grype, OSV-Scanner).

Non-Circular Hash DAG:
  Layer 1: 6 target archives + SBOM (`secretguard-<tag>.cdx.json`)
  Layer 2: `release-manifest.json` (hashes Layer 1; explicitly excludes itself & `SHA256SUMS`)
  Layer 3: `SHA256SUMS` (hashes Layer 1 + Layer 2; explicitly excludes itself)
  Layer 4: GitHub OIDC SLSA provenance attestations over Layer 1, Layer 2, and Layer 3
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import uuid

EXPECTED_ARTIFACTS: tuple[tuple[str, str, str, str], ...] = (
    ("secretguard-aarch64-apple-darwin.tar.gz", "aarch64-apple-darwin", "macos", "aarch64"),
    ("secretguard-x86_64-apple-darwin.tar.gz", "x86_64-apple-darwin", "macos", "x86_64"),
    ("secretguard-x86_64-unknown-linux-gnu.tar.gz", "x86_64-unknown-linux-gnu", "linux", "x86_64"),
    ("secretguard-aarch64-unknown-linux-gnu.tar.gz", "aarch64-unknown-linux-gnu", "linux", "aarch64"),
    ("secretguard-x86_64-pc-windows-msvc.zip", "x86_64-pc-windows-msvc", "windows", "x86_64"),
    ("secretguard-aarch64-pc-windows-msvc.zip", "aarch64-pc-windows-msvc", "windows", "aarch64"),
)

MANIFEST_FILENAME = "release-manifest.json"
CHECKSUMS_FILENAME = "SHA256SUMS"
MINISIG_FILENAME = "SHA256SUMS.minisig"
DEFAULT_TRUST_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "release_trust.json"
)
EXPECTED_REPO = "hemanathk636/secretguard"
EXPECTED_SIGNER_WORKFLOW = "hemanathk636/secretguard/.github/workflows/release.yml"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\Z")
SHA256SUMS_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")

SECURITY_REPORT_FILES: tuple[str, ...] = (
    "test-results.json",
    "network-report.json",
    "dependency-audit.json",
    "release-verification.json",
)
VALID_EVIDENCE_STATUSES: frozenset[str] = frozenset(
    {"PASS", "FAIL", "SKIPPED", "NOT_TESTED", "NOT_APPLICABLE"}
)
REQUIRED_TEST_RESULT_FIELDS: tuple[str, ...] = (
    "test_id",
    "category",
    "version",
    "commit",
    "environment",
    "expected",
    "actual",
    "status",
    "timestamp",
    "evidence_hash",
)
REPORT_SECRET_RE = re.compile(
    r"(?:\b(?:(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[bp]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|PMAK-[A-Za-z0-9-]{20,})\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)


def sha256_file(path: str) -> str:
    """Compute lowercase SHA-256 hex digest of a regular file."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Evidence target file not found: {path}")
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(f"Evidence target must be a regular file: {path}")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _validate_release_identity(release_version: str, release_tag: str, source_commit: str) -> None:
    if not release_version or not isinstance(release_version, str):
        raise ValueError("release_version must be a non-empty string")
    if not SEMVER_TAG_RE.match(release_tag):
        raise ValueError(f"Invalid release_tag format: {release_tag!r}")
    if release_tag != f"v{release_version}" and not release_tag.startswith(f"v{release_version}-"):
        raise ValueError(
            f"release_tag {release_tag!r} does not match release_version {release_version!r}"
        )
    if not HEX40_RE.match(source_commit):
        raise ValueError(f"Invalid source_commit (expected 40-char lowercase hex): {source_commit!r}")


def sbom_filename_for_tag(release_tag: str) -> str:
    return f"secretguard-{release_tag}.cdx.json"


def load_locked_packages(cargo_lock_path: str) -> tuple[int, list[dict]]:
    """Parse Cargo.lock and return (lock_version, packages)."""
    if not os.path.isfile(cargo_lock_path):
        raise FileNotFoundError(f"Cargo.lock not found: {cargo_lock_path}")
    with open(cargo_lock_path, "rb") as f:
        data = tomllib.load(f)
    packages = data.get("package")
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"Cargo.lock contains no [[package]] entries: {cargo_lock_path}")
    lock_version = int(data.get("version", 0))
    return lock_version, packages


def _pkg_bom_ref(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def _dep_name(dep_spec: str) -> str:
    return dep_spec.split()[0]


def generate_cyclonedx_sbom(
    cargo_lock_path: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
    out_path: str,
    toolchain: str = "1.100.0",
) -> str:
    """Generate a deterministic CycloneDX 1.5 JSON SBOM bound to version and commit."""
    _validate_release_identity(release_version, release_tag, source_commit)
    lock_version, packages = load_locked_packages(cargo_lock_path)

    pkg_versions: dict[str, list[str]] = {}
    for pkg in packages:
        pkg_versions.setdefault(pkg["name"], []).append(pkg["version"])

    components: list[dict] = []
    dependencies: list[dict] = []

    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        name = pkg["name"]
        version = pkg["version"]
        bom_ref = _pkg_bom_ref(name, version)

        dep_refs: list[str] = []
        for dep_spec in sorted(pkg.get("dependencies", [])):
            parts = dep_spec.split()
            d_name = parts[0]
            if len(parts) >= 2:
                d_ver = parts[1]
            else:
                versions = pkg_versions.get(d_name, [])
                d_ver = versions[0] if len(versions) == 1 else ""
            if d_ver:
                dep_refs.append(_pkg_bom_ref(d_name, d_ver))
        dependencies.append({"ref": bom_ref, "dependsOn": sorted(set(dep_refs))})

        if name == "secretguard" and version == release_version:
            continue

        comp: dict = {
            "bom-ref": bom_ref,
            "name": name,
            "purl": bom_ref,
            "type": "library",
            "version": version,
        }
        checksum = pkg.get("checksum")
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksum.lower()}]
        components.append(comp)

    serial_seed = f"https://github.com/{EXPECTED_REPO}/releases/tag/{release_tag}#{source_commit}"
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "components": components,
        "dependencies": dependencies,
        "metadata": {
            "component": {
                "bom-ref": _pkg_bom_ref("secretguard", release_version),
                "name": "secretguard",
                "properties": [
                    {"name": "secretguard:cargo_lock_version", "value": str(lock_version)},
                    {"name": "secretguard:release_tag", "value": release_tag},
                    {"name": "secretguard:rust_toolchain", "value": toolchain},
                    {"name": "secretguard:source_commit", "value": source_commit},
                ],
                "purl": _pkg_bom_ref("secretguard", release_version),
                "type": "application",
                "version": release_version,
            },
            "tools": {
                "components": [
                    {
                        "bom-ref": "tool:secretguard-release-evidence@1.0",
                        "name": "secretguard-release-evidence",
                        "publisher": "SecretGuard",
                        "type": "application",
                        "version": "1.0",
                    }
                ]
            },
        },
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)}",
        "specVersion": "1.5",
        "version": 1,
    }

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(bom, f, indent=2, sort_keys=True)
        f.write("\n")
    return sha256_file(out_path)


def generate_release_manifest(
    assets_dir: str,
    sbom_filename: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
    toolchain: str = "1.100.0",
) -> str:
    """Generate canonical release-manifest.json without circular self-hashes."""
    _validate_release_identity(release_version, release_tag, source_commit)
    if sbom_filename in {MANIFEST_FILENAME, CHECKSUMS_FILENAME}:
        raise ValueError(f"SBOM filename cannot be circular control file: {sbom_filename}")

    sbom_path = os.path.join(assets_dir, sbom_filename)
    sbom_sha = sha256_file(sbom_path)

    artifacts: list[dict] = []
    for filename, target, os_name, arch in sorted(EXPECTED_ARTIFACTS, key=lambda item: item[0]):
        path = os.path.join(assets_dir, filename)
        digest = sha256_file(path)
        size_bytes = os.path.getsize(path)
        if size_bytes == 0:
            raise ValueError(f"Release artifact is empty (0 bytes): {path}")
        artifacts.append(
            {
                "arch": arch,
                "filename": filename,
                "os": os_name,
                "sha256": digest,
                "size_bytes": size_bytes,
                "target": target,
            }
        )

    manifest = {
        "artifacts": artifacts,
        "exclusions": [MANIFEST_FILENAME, CHECKSUMS_FILENAME],
        "project": "secretguard",
        "release_tag": release_tag,
        "release_version": release_version,
        "sbom": {
            "filename": sbom_filename,
            "format": "CycloneDX-1.5",
            "sha256": sbom_sha,
        },
        "schema_version": "1.0",
        "source_commit": source_commit,
        "toolchain": toolchain,
    }

    manifest_path = os.path.join(assets_dir, MANIFEST_FILENAME)
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    return sha256_file(manifest_path)


def generate_sha256sums(assets_dir: str, sbom_filename: str) -> str:
    """Generate SHA256SUMS covering archives, SBOM, and manifest (never itself)."""
    if sbom_filename in {MANIFEST_FILENAME, CHECKSUMS_FILENAME}:
        raise ValueError(f"Invalid SBOM filename for SHA256SUMS: {sbom_filename}")

    targets = sorted(
        [item[0] for item in EXPECTED_ARTIFACTS] + [sbom_filename, MANIFEST_FILENAME]
    )
    lines: list[str] = []
    for filename in targets:
        digest = sha256_file(os.path.join(assets_dir, filename))
        lines.append(f"{digest}  {filename}\n")

    sums_path = os.path.join(assets_dir, CHECKSUMS_FILENAME)
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)
    return sha256_file(sums_path)


def _prop_map(component: dict) -> dict[str, str]:
    props = component.get("properties")
    if not isinstance(props, list):
        raise ValueError("SBOM metadata.component.properties must be a list")
    out: dict[str, str] = {}
    for entry in props:
        if isinstance(entry, dict) and "name" in entry and "value" in entry:
            out[str(entry["name"])] = str(entry["value"])
    return out


def _validate_safe_single_filename(name: object, label: str, assets_dir: str) -> str:
    """Reject empty, absolute, traversal, or multi-segment filenames before opening."""
    if not isinstance(name, str) or not name:
        raise ValueError(f"Invalid or empty {label}: {name!r}")
    if os.path.isabs(name) or "/" in name or "\\" in name or ".." in name:
        raise ValueError(f"Unsafe path traversal or separator in {label}: {name!r}")
    base_dir = os.path.realpath(assets_dir)
    resolved = os.path.realpath(os.path.join(base_dir, name))
    if os.path.dirname(resolved) != base_dir or os.path.basename(resolved) != name:
        raise ValueError(f"Resolved {label} escapes assets directory: {name!r}")
    return resolved


def decode_minisign_pubkey(pubkey_b64: str) -> tuple[bytes, bytes]:
    """Decode a Minisign Ed25519 public key into (8-byte key_id, 32-byte raw_pubkey)."""
    if not isinstance(pubkey_b64, str) or not pubkey_b64.strip():
        raise ValueError("Minisign public key is empty or non-string")
    try:
        raw = base64.b64decode(pubkey_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 Minisign public key: {exc}") from exc
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise ValueError("Invalid Minisign public key format (expected 42-byte 'Ed' key)")
    return raw[2:10], raw[10:42]


def load_production_minisign_pubkey(trust_config_path: str | None = None) -> str:
    """Load and validate the pinned production Minisign public key; fail closed if unconfigured."""
    cfg_path = trust_config_path or DEFAULT_TRUST_CONFIG_PATH
    if not os.path.isfile(cfg_path):
        raise FileNotFoundError(
            f"Production trust configuration not found ({cfg_path}); failing closed."
        )
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if cfg.get("status") != "CONFIGURED":
        raise ValueError(
            f"Production Minisign public key is not configured (status={cfg.get('status')!r} in {cfg_path}); failing closed."
        )
    pubkey = cfg.get("minisign_public_key")
    if not isinstance(pubkey, str) or not pubkey.strip():
        raise ValueError(f"Missing minisign_public_key in {cfg_path}; failing closed.")
    key_id_bytes, _ = decode_minisign_pubkey(pubkey)
    expected_key_id = key_id_bytes[::-1].hex().upper()
    cfg_key_id = cfg.get("key_id")
    if not isinstance(cfg_key_id, str) or cfg_key_id.upper() != expected_key_id:
        raise ValueError(
            f"Trust config key_id mismatch ({cfg_key_id!r} != {expected_key_id!r}); failing closed."
        )
    return pubkey.strip()


def _extract_single_installer_pin(script_path: str, pattern: str, label: str) -> str:
    if not os.path.isfile(script_path):
        raise FileNotFoundError(f"Installer script not found ({script_path}); failing closed.")
    with open(script_path, "r", encoding="utf-8") as f:
        text = f.read()
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 {label} definition in {script_path} (found {len(matches)}); failing closed."
        )
    return matches[0].strip()


def verify_installer_trust(
    trust_config_path: str | None = None,
    install_sh_path: str | None = None,
    install_ps1_path: str | None = None,
) -> str | None:
    """Verify exact Minisign trust-root parity across release_trust.json, install.sh, and install.ps1."""
    cfg_path = trust_config_path or DEFAULT_TRUST_CONFIG_PATH
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sh_path = install_sh_path or os.path.join(repo_root, "install.sh")
    ps1_path = install_ps1_path or os.path.join(repo_root, "install.ps1")

    if not os.path.isfile(cfg_path):
        raise FileNotFoundError(f"Production trust configuration not found ({cfg_path}); failing closed.")
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    sh_pin = _extract_single_installer_pin(
        sh_path, r'^PINNED_MINISIGN_PUBKEY="([^"]*)"$', "PINNED_MINISIGN_PUBKEY"
    )
    ps1_pin = _extract_single_installer_pin(
        ps1_path, r'^\$PinnedMinisignPubkey\s*=\s*"([^"]*)"$', "$PinnedMinisignPubkey"
    )

    status = cfg.get("status")
    if status == "UNCONFIGURED_AWAITING_OFFLINE_KEY":
        if cfg.get("minisign_public_key") is not None or cfg.get("key_id") is not None:
            raise ValueError(
                f"Unconfigured trust root {cfg_path} must have null minisign_public_key and key_id; failing closed."
            )
        if sh_pin or ps1_pin:
            raise ValueError(
                "Installer scripts embed a non-empty Minisign public key while release_trust.json is unconfigured; failing closed."
            )
        return None

    if status == "CONFIGURED":
        pubkey = load_production_minisign_pubkey(cfg_path)
        if sh_pin != pubkey:
            raise ValueError(
                f"install.sh PINNED_MINISIGN_PUBKEY ({sh_pin!r}) does not match {cfg_path} ({pubkey!r}); failing closed."
            )
        if ps1_pin != pubkey:
            raise ValueError(
                f"install.ps1 $PinnedMinisignPubkey ({ps1_pin!r}) does not match {cfg_path} ({pubkey!r}); failing closed."
            )
        return pubkey

    raise ValueError(f"Unsupported trust config status {status!r} in {cfg_path}; failing closed.")


def verify_minisign_signature(file_path: str, sig_path: str, pubkey_b64: str) -> None:
    """Verify a detached .minisig file against file_path and pubkey_b64 (fail closed)."""
    key_id, raw_pub = decode_minisign_pubkey(pubkey_b64)
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Signed file not found: {file_path}")
    if not os.path.isfile(sig_path):
        raise FileNotFoundError(f"Minisign signature not found: {sig_path}")

    with open(sig_path, "r", encoding="utf-8") as f:
        lines = [line.rstrip("\r\n") for line in f.readlines()]
    if len(lines) < 4:
        raise ValueError(f"Malformed Minisign signature (expected 4 lines, got {len(lines)})")
    if not lines[0].startswith("untrusted comment: "):
        raise ValueError("Malformed Minisign untrusted comment header")
    if not lines[2].startswith("trusted comment: "):
        raise ValueError("Malformed Minisign trusted comment header")

    try:
        sig_block = base64.b64decode(lines[1].strip(), validate=True)
        global_sig = base64.b64decode(lines[3].strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Malformed base64 in Minisign signature: {exc}") from exc

    if len(sig_block) != 74 or len(global_sig) != 64:
        raise ValueError("Invalid Minisign signature block length")
    alg = sig_block[:2]
    if alg not in (b"ED", b"Ed"):
        raise ValueError(f"Unsupported Minisign signature algorithm: {alg!r}")
    if sig_block[2:10] != key_id:
        raise ValueError("Minisign signature key ID does not match pinned public key")

    file_sig = sig_block[10:74]
    with open(file_path, "rb") as f:
        file_bytes = f.read()
    digest_or_msg = (
        hashlib.blake2b(file_bytes, digest_size=64).digest() if alg == b"ED" else file_bytes
    )
    trusted_comment_bytes = lines[2][len("trusted comment: "):].encode("utf-8")

    verified = False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub.verify(file_sig, digest_or_msg)
        pub.verify(global_sig, file_sig + trusted_comment_bytes)
        verified = True
    except ImportError:
        pass
    except Exception as exc:
        raise ValueError(f"Minisign cryptographic signature verification failed: {exc}") from exc

    minisign_bin = shutil.which("minisign")
    if minisign_bin:
        proc = subprocess.run(
            [minisign_bin, "-Vm", file_path, "-x", sig_path, "-P", pubkey_b64.strip()],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"minisign CLI verification failed: {(proc.stderr or proc.stdout).strip()}"
            )
        verified = True

    if not verified:
        raise RuntimeError(
            "Neither Python 'cryptography' nor 'minisign' CLI is available to verify signature; failing closed."
        )


def expected_release_asset_set(release_tag: str, include_minisig: bool = False) -> set[str]:
    """Return the exact expected GitHub Release asset set (15 files, or 16 with SHA256SUMS.minisig)."""
    archives = [item[0] for item in EXPECTED_ARTIFACTS]
    sidecars = [f"{name}.sha256" for name in archives]
    items = archives + sidecars + [sbom_filename_for_tag(release_tag), MANIFEST_FILENAME, CHECKSUMS_FILENAME]
    if include_minisig:
        items.append(MINISIG_FILENAME)
    return set(items)


def verify_exact_release_assets(
    assets_dir: str, release_tag: str, include_minisig: bool = False
) -> list[str]:
    """Verify assets_dir contains the exact expected files and no dirs, symlinks, or extras."""
    if not os.path.isdir(assets_dir):
        raise FileNotFoundError(f"Assets directory not found: {assets_dir}")
    expected = expected_release_asset_set(release_tag, include_minisig=include_minisig)
    actual: list[str] = []
    for entry in sorted(os.listdir(assets_dir)):
        full = os.path.join(assets_dir, entry)
        if os.path.islink(full):
            raise ValueError(f"Unexpected symlink in release assets: {entry!r}")
        if os.path.isdir(full):
            raise ValueError(f"Unexpected directory in release assets: {entry!r}")
        if not os.path.isfile(full):
            raise ValueError(f"Unexpected non-regular file in release assets: {entry!r}")
        actual.append(entry)

    actual_set = set(actual)
    missing = sorted(expected - actual_set)
    unexpected = sorted(actual_set - expected)
    if missing or unexpected:
        raise ValueError(
            f"Release asset set mismatch (missing={missing}, unexpected={unexpected})"
        )
    return actual


def verify_release_evidence(
    assets_dir: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
    cargo_lock_path: str | None = None,
    provenance_records: list[dict] | None = None,
    require_exact_assets: bool = False,
    require_minisig: bool = False,
    minisign_pubkey: str | None = None,
    trust_config_path: str | None = None,
) -> dict:
    """Fail-closed validation of SBOM, release-manifest.json, SHA256SUMS, Minisign, and provenance."""
    _validate_release_identity(release_version, release_tag, source_commit)
    resolved_pubkey: str | None = None
    if require_minisig:
        resolved_pubkey = (
            minisign_pubkey
            if minisign_pubkey is not None
            else load_production_minisign_pubkey(trust_config_path)
        )
        decode_minisign_pubkey(resolved_pubkey)
    if require_exact_assets:
        verify_exact_release_assets(assets_dir, release_tag, include_minisig=require_minisig)

    manifest_path = os.path.join(assets_dir, MANIFEST_FILENAME)
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Missing required manifest: {manifest_path}")
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if manifest.get("schema_version") != "1.0" or manifest.get("project") != "secretguard":
        raise ValueError("Invalid manifest schema_version or project")
    if manifest.get("release_version") != release_version:
        raise ValueError(
            f"Manifest release_version mismatch: {manifest.get('release_version')!r} != {release_version!r}"
        )
    if manifest.get("release_tag") != release_tag:
        raise ValueError(
            f"Manifest release_tag mismatch: {manifest.get('release_tag')!r} != {release_tag!r}"
        )
    if manifest.get("source_commit") != source_commit:
        raise ValueError(
            f"Manifest source_commit mismatch: {manifest.get('source_commit')!r} != {source_commit!r}"
        )

    sbom_meta = manifest.get("sbom")
    if not isinstance(sbom_meta, dict):
        raise ValueError("Manifest missing sbom object")
    sbom_filename = sbom_meta.get("filename")
    if sbom_filename in {MANIFEST_FILENAME, CHECKSUMS_FILENAME}:
        raise ValueError(f"Invalid or circular manifest sbom filename: {sbom_filename!r}")
    sbom_path = _validate_safe_single_filename(sbom_filename, "manifest sbom.filename", assets_dir)
    expected_sbom_name = sbom_filename_for_tag(release_tag)
    if sbom_filename != expected_sbom_name:
        raise ValueError(
            f"Manifest sbom.filename mismatch: {sbom_filename!r} != {expected_sbom_name!r}"
        )
    sbom_expected_sha = sbom_meta.get("sha256", "")
    if not HEX64_RE.match(sbom_expected_sha):
        raise ValueError(f"Malformed manifest sbom sha256: {sbom_expected_sha!r}")

    sbom_actual_sha = sha256_file(sbom_path)
    if sbom_actual_sha != sbom_expected_sha:
        raise ValueError(
            f"SBOM SHA-256 mismatch: manifest={sbom_expected_sha}, actual={sbom_actual_sha}"
        )

    with open(sbom_path, "r", encoding="utf-8") as f:
        sbom = json.load(f)

    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise ValueError("Invalid SBOM format/specVersion (expected CycloneDX 1.5)")
    tools_obj = sbom.get("metadata", {}).get("tools")
    if not isinstance(tools_obj, dict) or not isinstance(tools_obj.get("components"), list) or not tools_obj["components"]:
        raise ValueError("Invalid SBOM metadata.tools structure (expected CycloneDX 1.5 components object)")
    root_comp = sbom.get("metadata", {}).get("component", {})
    if root_comp.get("name") != "secretguard":
        raise ValueError(f"Unexpected SBOM root component name: {root_comp.get('name')!r}")
    if root_comp.get("version") != release_version:
        raise ValueError(
            f"SBOM version mismatch: {root_comp.get('version')!r} != {release_version!r}"
        )
    props = _prop_map(root_comp)
    if props.get("secretguard:source_commit") != source_commit:
        raise ValueError(
            f"SBOM source_commit mismatch: {props.get('secretguard:source_commit')!r} != {source_commit!r}"
        )
    if props.get("secretguard:release_tag") != release_tag:
        raise ValueError(
            f"SBOM release_tag mismatch: {props.get('secretguard:release_tag')!r} != {release_tag!r}"
        )
    sbom_components = sbom.get("components")
    if not isinstance(sbom_components, list) or not sbom_components:
        raise ValueError("SBOM components list must be non-empty")

    if cargo_lock_path is not None:
        _, locked_pkgs = load_locked_packages(cargo_lock_path)
        comp_index = {(c.get("name"), c.get("version")): c for c in sbom_components}
        for pkg in locked_pkgs:
            if pkg["name"] == "secretguard" and pkg["version"] == release_version:
                continue
            key = (pkg["name"], pkg["version"])
            if key not in comp_index:
                raise ValueError(f"SBOM missing locked Cargo.lock dependency: {key}")
            if "checksum" in pkg:
                hashes = {h.get("alg"): h.get("content") for h in comp_index[key].get("hashes", [])}
                if hashes.get("SHA-256") != pkg["checksum"].lower():
                    raise ValueError(f"SBOM checksum mismatch for dependency {key}")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("Manifest artifacts must be a list")
    expected_map = {item[0]: item for item in EXPECTED_ARTIFACTS}
    seen_artifacts: dict[str, str] = {}
    for entry in artifacts:
        if not isinstance(entry, dict):
            raise ValueError("Manifest artifact entry must be an object")
        fname = entry.get("filename", "")
        if fname in {MANIFEST_FILENAME, CHECKSUMS_FILENAME, sbom_filename}:
            raise ValueError(f"Circular or misplaced file in manifest artifacts: {fname!r}")
        if fname not in expected_map:
            raise ValueError(f"Unexpected artifact in manifest: {fname!r}")
        if fname in seen_artifacts:
            raise ValueError(f"Duplicate artifact in manifest: {fname!r}")
        _, exp_target, exp_os, exp_arch = expected_map[fname]
        if (
            entry.get("target") != exp_target
            or entry.get("os") != exp_os
            or entry.get("arch") != exp_arch
        ):
            raise ValueError(f"Manifest metadata mismatch for {fname}")
        exp_sha = entry.get("sha256", "")
        if not HEX64_RE.match(exp_sha):
            raise ValueError(f"Malformed artifact sha256 in manifest for {fname}: {exp_sha!r}")
        actual_path = os.path.join(assets_dir, fname)
        actual_sha = sha256_file(actual_path)
        actual_size = os.path.getsize(actual_path)
        if actual_size == 0:
            raise ValueError(f"Artifact is empty (0 bytes): {fname}")
        if actual_sha != exp_sha or entry.get("size_bytes") != actual_size:
            raise ValueError(f"Artifact digest/size mismatch for {fname}")
        seen_artifacts[fname] = actual_sha

    if set(seen_artifacts.keys()) != set(expected_map.keys()):
        missing = sorted(set(expected_map.keys()) - set(seen_artifacts.keys()))
        raise ValueError(f"Manifest missing expected artifacts: {missing}")

    manifest_actual_sha = sha256_file(manifest_path)

    sums_path = os.path.join(assets_dir, CHECKSUMS_FILENAME)
    if not os.path.isfile(sums_path):
        raise FileNotFoundError(f"Missing required {CHECKSUMS_FILENAME}: {sums_path}")
    with open(sums_path, "r", encoding="utf-8") as f:
        raw_lines = [line.rstrip("\n") for line in f]

    expected_sums_hashes: dict[str, str] = {
        **seen_artifacts,
        sbom_filename: sbom_actual_sha,
        MANIFEST_FILENAME: manifest_actual_sha,
    }
    parsed_sums: dict[str, str] = {}
    for line in raw_lines:
        m = SHA256SUMS_LINE_RE.match(line)
        if not m:
            raise ValueError(f"Malformed line in {CHECKSUMS_FILENAME}: {line!r}")
        digest, fname = m.group(1), m.group(2)
        if fname == CHECKSUMS_FILENAME:
            raise ValueError(f"Circular self-entry {CHECKSUMS_FILENAME} is forbidden in {CHECKSUMS_FILENAME}")
        if fname in parsed_sums:
            raise ValueError(f"Duplicate entry in {CHECKSUMS_FILENAME}: {fname!r}")
        if fname not in expected_sums_hashes:
            raise ValueError(f"Unexpected entry in {CHECKSUMS_FILENAME}: {fname!r}")
        if digest != expected_sums_hashes[fname]:
            raise ValueError(
                f"{CHECKSUMS_FILENAME} mismatch for {fname}: sums={digest}, expected={expected_sums_hashes[fname]}"
            )
        parsed_sums[fname] = digest

    if set(parsed_sums.keys()) != set(expected_sums_hashes.keys()):
        missing = sorted(set(expected_sums_hashes.keys()) - set(parsed_sums.keys()))
        raise ValueError(f"{CHECKSUMS_FILENAME} missing entries: {missing}")

    sums_actual_sha = sha256_file(sums_path)

    if require_minisig:
        assert resolved_pubkey is not None
        minisig_path = _validate_safe_single_filename(
            MINISIG_FILENAME, "Minisign signature", assets_dir
        )
        verify_minisign_signature(sums_path, minisig_path, resolved_pubkey)

    if provenance_records is not None:
        required_subjects = {
            **expected_sums_hashes,
            CHECKSUMS_FILENAME: sums_actual_sha,
        }
        prov_by_subject: dict[str, dict] = {}
        for rec in provenance_records:
            subj = rec.get("subject", "")
            prov_by_subject[subj] = rec
        for subj, exp_digest in required_subjects.items():
            if subj not in prov_by_subject:
                raise ValueError(f"Missing SLSA provenance for {subj}")
            rec = prov_by_subject[subj]
            if rec.get("repository") != EXPECTED_REPO:
                raise ValueError(f"Provenance repository mismatch for {subj}: {rec.get('repository')!r}")
            if rec.get("signer_workflow") != EXPECTED_SIGNER_WORKFLOW:
                raise ValueError(f"Provenance workflow mismatch for {subj}: {rec.get('signer_workflow')!r}")
            if rec.get("source_commit") != source_commit:
                raise ValueError(f"Provenance source_commit mismatch for {subj}: {rec.get('source_commit')!r}")
            if rec.get("source_ref") != f"refs/tags/{release_tag}":
                raise ValueError(f"Provenance source_ref mismatch for {subj}: {rec.get('source_ref')!r}")
            if rec.get("digest") != exp_digest:
                raise ValueError(f"Provenance digest mismatch for {subj}: {rec.get('digest')!r} != {exp_digest!r}")

    return {
        "manifest_sha256": manifest_actual_sha,
        "sbom_filename": sbom_filename,
        "sbom_sha256": sbom_actual_sha,
        "sums_sha256": sums_actual_sha,
    }


def _canonical_json_bytes(obj: dict) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _assert_no_secret_tokens(text: str, label: str) -> None:
    if REPORT_SECRET_RE.search(text):
        raise ValueError(f"Security report '{label}' appears to contain a raw credential token")


def _compute_record_hash(record: dict) -> str:
    payload = {k: v for k, v in record.items() if k != "evidence_hash"}
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _validate_test_result_record(
    rec: dict, release_version: str, source_commit: str, idx: int
) -> None:
    if not isinstance(rec, dict):
        raise ValueError(f"test-results entry[{idx}] must be an object")
    for field in REQUIRED_TEST_RESULT_FIELDS:
        if field not in rec or not isinstance(rec[field], str) or not rec[field].strip():
            raise ValueError(f"test-results entry[{idx}] missing/invalid string field '{field}'")
    if rec["status"] not in VALID_EVIDENCE_STATUSES:
        raise ValueError(
            f"test-results entry[{idx}] invalid status {rec['status']!r}"
        )
    if rec["version"] != release_version:
        raise ValueError(
            f"test-results entry[{idx}] version mismatch: {rec['version']!r} != {release_version!r}"
        )
    if rec["commit"] != source_commit:
        raise ValueError(
            f"test-results entry[{idx}] commit mismatch: {rec['commit']!r} != {source_commit!r}"
        )
    if not HEX64_RE.match(rec["evidence_hash"]):
        raise ValueError(f"test-results entry[{idx}] malformed evidence_hash")
    expected_hash = _compute_record_hash(rec)
    if rec["evidence_hash"] != expected_hash:
        raise ValueError(f"test-results entry[{idx}] evidence_hash mismatch")


def _default_report_envelope(
    filename: str, release_version: str, release_tag: str, source_commit: str, timestamp: str
) -> dict:
    return {
        "schema_version": "1.0",
        "report_type": filename.removesuffix(".json"),
        "version": release_version,
        "tag": release_tag,
        "commit": source_commit,
        "status": "NOT_TESTED",
        "generated_by": "scripts/release_evidence.py",
        "independent_audit": False,
        "timestamp": timestamp,
        "notes": "No input evidence supplied; never converted to PASS.",
        "entries": [],
    }


def _load_and_bind_report(
    input_path: str | None,
    filename: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
    timestamp: str,
) -> dict:
    if input_path is None:
        return _default_report_envelope(
            filename, release_version, release_tag, source_commit, timestamp
        )
    if not os.path.isfile(input_path) or os.path.islink(input_path):
        raise FileNotFoundError(f"Input report file missing or non-regular: {input_path}")
    with open(input_path, "r", encoding="utf-8") as f:
        raw_text = f.read()
    _assert_no_secret_tokens(raw_text, filename)
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"Input report '{filename}' root must be a JSON object")
    if data.get("version") != release_version or data.get("commit") != source_commit:
        raise ValueError(
            f"Input report '{filename}' version/commit mismatch against {release_version}@{source_commit}"
        )
    if data.get("tag") not in (None, release_tag):
        raise ValueError(f"Input report '{filename}' tag mismatch against {release_tag!r}")
    status = data.get("status")
    if status not in VALID_EVIDENCE_STATUSES:
        raise ValueError(f"Input report '{filename}' invalid status {status!r}")
    if data.get("independent_audit", False) is not False:
        raise ValueError(
            f"Input report '{filename}' must set independent_audit to false (no independent audit completed)"
        )
    data.setdefault("schema_version", "1.0")
    if data.get("schema_version") != "1.0":
        raise ValueError(f"Input report '{filename}' unsupported schema_version: {data.get('schema_version')!r}")
    expected_type = filename.removesuffix(".json")
    data.setdefault("report_type", expected_type)
    if data.get("report_type") != expected_type:
        raise ValueError(f"Input report '{filename}' report_type mismatch: {data.get('report_type')!r}")
    data.setdefault("tag", release_tag)
    data.setdefault("generated_by", "scripts/release_evidence.py")
    data.setdefault("independent_audit", False)
    data.setdefault("timestamp", timestamp)
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError(f"Input report '{filename}' entries must be a list")
    if filename == "test-results.json":
        for idx, rec in enumerate(entries):
            if isinstance(rec, dict) and "evidence_hash" not in rec:
                rec["evidence_hash"] = _compute_record_hash(rec)
            _validate_test_result_record(rec, release_version, source_commit, idx)
        if status == "PASS" and any(e.get("status") == "FAIL" for e in entries):
            raise ValueError(
                "test-results.json cannot have top-level status 'PASS' when entries contain 'FAIL'"
            )
    return data


def generate_security_reports(
    reports_dir: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
    results_json: str | None = None,
    network_json: str | None = None,
    audit_json: str | None = None,
    verification_json: str | None = None,
    timestamp: str = "UNSPECIFIED",
) -> dict[str, str]:
    """Generate structured future-release security reports and non-circular SHA256SUMS."""
    _validate_release_identity(release_version, release_tag, source_commit)
    if os.path.islink(reports_dir):
        raise ValueError(f"Security reports directory must not be a symlink: {reports_dir}")
    os.makedirs(reports_dir, exist_ok=True)
    if os.path.islink(reports_dir) or not os.path.isdir(reports_dir):
        raise ValueError(f"Security reports directory must be a real directory: {reports_dir}")
    inputs = {
        "test-results.json": results_json,
        "network-report.json": network_json,
        "dependency-audit.json": audit_json,
        "release-verification.json": verification_json,
    }
    hashes: dict[str, str] = {}
    for fname in SECURITY_REPORT_FILES:
        doc = _load_and_bind_report(
            inputs[fname], fname, release_version, release_tag, source_commit, timestamp
        )
        encoded = _canonical_json_bytes(doc)
        _assert_no_secret_tokens(encoded.decode("utf-8"), fname)
        out_path = os.path.join(reports_dir, fname)
        if os.path.islink(out_path):
            raise ValueError(f"Refusing to overwrite symlinked report path: {out_path}")
        with open(out_path, "wb") as f:
            f.write(encoded)
        hashes[fname] = hashlib.sha256(encoded).hexdigest()

    sums_lines = [f"{hashes[fname]}  {fname}" for fname in sorted(SECURITY_REPORT_FILES)]
    sums_path = os.path.join(reports_dir, CHECKSUMS_FILENAME)
    if os.path.islink(sums_path):
        raise ValueError(f"Refusing to overwrite symlinked checksum path: {sums_path}")
    with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(sums_lines) + "\n")
    hashes[CHECKSUMS_FILENAME] = sha256_file(sums_path)
    return hashes


def verify_security_reports(
    reports_dir: str,
    release_version: str,
    release_tag: str,
    source_commit: str,
) -> dict[str, str]:
    """Verify structured security reports directory fail-closed."""
    _validate_release_identity(release_version, release_tag, source_commit)
    if not os.path.isdir(reports_dir) or os.path.islink(reports_dir):
        raise FileNotFoundError(f"Security reports directory missing or symlink: {reports_dir}")

    expected_set = set(SECURITY_REPORT_FILES) | {CHECKSUMS_FILENAME}
    actual_entries = set(os.listdir(reports_dir))
    if actual_entries != expected_set:
        raise ValueError(
            f"Security reports directory entry mismatch: expected {sorted(expected_set)}, got {sorted(actual_entries)}"
        )

    actual_hashes: dict[str, str] = {}
    for fname in SECURITY_REPORT_FILES:
        fpath = os.path.join(reports_dir, fname)
        if os.path.islink(fpath) or not os.path.isfile(fpath):
            raise ValueError(f"Security report must be a regular file: {fname}")
        with open(fpath, "r", encoding="utf-8") as f:
            raw_text = f.read()
        _assert_no_secret_tokens(raw_text, fname)
        doc = json.loads(raw_text)
        if not isinstance(doc, dict):
            raise ValueError(f"Security report '{fname}' must be a JSON object")
        if doc.get("schema_version") != "1.0":
            raise ValueError(f"Security report '{fname}' unsupported schema_version: {doc.get('schema_version')!r}")
        if doc.get("report_type") != fname.removesuffix(".json"):
            raise ValueError(f"Security report '{fname}' report_type mismatch: {doc.get('report_type')!r}")
        if doc.get("independent_audit") is not False:
            raise ValueError(f"Security report '{fname}' must have independent_audit set to false")
        if doc.get("version") != release_version or doc.get("commit") != source_commit:
            raise ValueError(f"Security report '{fname}' version/commit mismatch")
        if doc.get("tag") != release_tag:
            raise ValueError(f"Security report '{fname}' tag mismatch")
        if doc.get("status") not in VALID_EVIDENCE_STATUSES:
            raise ValueError(f"Security report '{fname}' invalid status: {doc.get('status')!r}")
        if fname == "test-results.json":
            entries = doc.get("entries", [])
            if not isinstance(entries, list):
                raise ValueError("test-results.json entries must be a list")
            for idx, rec in enumerate(entries):
                _validate_test_result_record(rec, release_version, source_commit, idx)
            if doc.get("status") == "PASS" and any(e.get("status") == "FAIL" for e in entries):
                raise ValueError(
                    "test-results.json cannot have top-level status 'PASS' when entries contain 'FAIL'"
                )
        actual_hashes[fname] = sha256_file(fpath)

    sums_path = os.path.join(reports_dir, CHECKSUMS_FILENAME)
    if os.path.islink(sums_path) or not os.path.isfile(sums_path):
        raise ValueError(f"Security reports {CHECKSUMS_FILENAME} must be a regular file")
    sums_sha = sha256_file(sums_path)
    with open(sums_path, "r", encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f]
    parsed: dict[str, str] = {}
    for line in lines:
        m = SHA256SUMS_LINE_RE.match(line)
        if not m:
            raise ValueError(f"Malformed line in security reports {CHECKSUMS_FILENAME}: {line!r}")
        digest, fname = m.group(1), m.group(2)
        if fname == CHECKSUMS_FILENAME:
            raise ValueError("Circular self-entry forbidden in security reports SHA256SUMS")
        if fname in parsed:
            raise ValueError(f"Duplicate entry in security reports SHA256SUMS: {fname!r}")
        if fname not in actual_hashes:
            raise ValueError(f"Unexpected entry in security reports SHA256SUMS: {fname!r}")
        if digest != actual_hashes[fname]:
            raise ValueError(f"SHA256SUMS digest mismatch for {fname}")
        parsed[fname] = digest
    if set(parsed.keys()) != set(SECURITY_REPORT_FILES):
        raise ValueError("Security reports SHA256SUMS missing required entries")

    return {**actual_hashes, CHECKSUMS_FILENAME: sums_sha}


def main() -> int:
    parser = argparse.ArgumentParser(description="SecretGuard Release Evidence Generator & Verifier")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Generate SBOM, manifest, and SHA256SUMS")
    mode.add_argument("--verify", action="store_true", help="Verify SBOM, manifest, and SHA256SUMS")
    mode.add_argument(
        "--generate-security-reports",
        action="store_true",
        help="Generate structured security-reports/releases/<version>/ bundle (future releases)",
    )
    mode.add_argument(
        "--verify-security-reports",
        action="store_true",
        help="Verify structured security-reports/releases/<version>/ bundle fail-closed",
    )
    mode.add_argument(
        "--check-trust-config",
        action="store_true",
        help="Validate production Minisign trust config and print public key",
    )
    mode.add_argument(
        "--verify-installer-trust",
        action="store_true",
        help="Verify trust-root parity across release_trust.json, install.sh, and install.ps1",
    )
    parser.add_argument("--assets-dir", required=False)
    parser.add_argument("--reports-dir", required=False)
    parser.add_argument("--results-json", required=False, default=None)
    parser.add_argument("--network-json", required=False, default=None)
    parser.add_argument("--audit-json", required=False, default=None)
    parser.add_argument("--verification-json", required=False, default=None)
    parser.add_argument("--timestamp", required=False, default="UNSPECIFIED")
    parser.add_argument("--cargo-lock", required=False, default=None)
    parser.add_argument("--version", required=False, dest="release_version")
    parser.add_argument("--tag", required=False, dest="release_tag")
    parser.add_argument("--commit", required=False, dest="source_commit")
    parser.add_argument("--toolchain", default="1.100.0")
    parser.add_argument(
        "--require-exact-assets",
        action="store_true",
        help="Fail if assets_dir contains missing, extra, symlink, or directory entries",
    )
    parser.add_argument(
        "--require-minisig",
        action="store_true",
        help="Require valid SHA256SUMS.minisig verified against pinned production Minisign public key",
    )
    parser.add_argument("--trust-config", required=False, default=None)
    parser.add_argument("--install-sh", required=False, default=None)
    parser.add_argument("--install-ps1", required=False, default=None)
    args = parser.parse_args()

    if args.check_trust_config:
        pubkey = load_production_minisign_pubkey(args.trust_config)
        print(pubkey)
        return 0

    if args.verify_installer_trust:
        pubkey = verify_installer_trust(
            args.trust_config, args.install_sh, args.install_ps1
        )
        print(pubkey if pubkey is not None else "UNCONFIGURED_AWAITING_OFFLINE_KEY")
        return 0

    if args.generate_security_reports or args.verify_security_reports:
        for req_flag, val in (
            ("--reports-dir", args.reports_dir),
            ("--version", args.release_version),
            ("--tag", args.release_tag),
            ("--commit", args.source_commit),
        ):
            if not val:
                parser.error(f"{req_flag} is required with --generate/--verify-security-reports")
        if args.generate_security_reports:
            hashes = generate_security_reports(
                args.reports_dir,
                args.release_version,
                args.release_tag,
                args.source_commit,
                results_json=args.results_json,
                network_json=args.network_json,
                audit_json=args.audit_json,
                verification_json=args.verification_json,
                timestamp=args.timestamp,
            )
            print(f"SECURITY REPORTS GENERATED: {json.dumps(hashes, sort_keys=True)}")
            return 0
        hashes = verify_security_reports(
            args.reports_dir,
            args.release_version,
            args.release_tag,
            args.source_commit,
        )
        print(f"SECURITY REPORTS VERIFIED: {json.dumps(hashes, sort_keys=True)}")
        return 0

    for req_flag, val in (
        ("--assets-dir", args.assets_dir),
        ("--version", args.release_version),
        ("--tag", args.release_tag),
        ("--commit", args.source_commit),
    ):
        if not val:
            parser.error(f"{req_flag} is required with --generate/--verify")

    sbom_name = sbom_filename_for_tag(args.release_tag)
    if args.generate:
        if not args.cargo_lock:
            parser.error("--cargo-lock is required with --generate")
        sbom_path = os.path.join(args.assets_dir, sbom_name)
        sbom_sha = generate_cyclonedx_sbom(
            args.cargo_lock,
            args.release_version,
            args.release_tag,
            args.source_commit,
            sbom_path,
            toolchain=args.toolchain,
        )
        manifest_sha = generate_release_manifest(
            args.assets_dir,
            sbom_name,
            args.release_version,
            args.release_tag,
            args.source_commit,
            toolchain=args.toolchain,
        )
        sums_sha = generate_sha256sums(args.assets_dir, sbom_name)
        print(f"SBOM ({sbom_name}): {sbom_sha}")
        print(f"MANIFEST ({MANIFEST_FILENAME}): {manifest_sha}")
        print(f"SHA256SUMS: {sums_sha}")
        return 0

    summary = verify_release_evidence(
        args.assets_dir,
        args.release_version,
        args.release_tag,
        args.source_commit,
        cargo_lock_path=args.cargo_lock,
        require_exact_assets=args.require_exact_assets,
        require_minisig=args.require_minisig,
        trust_config_path=args.trust_config,
    )
    print(f"EVIDENCE VERIFIED: {json.dumps(summary, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
