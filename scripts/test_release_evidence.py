#!/usr/bin/env python3
"""
Phase 19.2 Release Evidence & Negative Security Tests for `scripts/release_evidence.py`.

Covers positive generation/verification against the real `Cargo.lock` and all
mandatory negative tests:
1. Missing SBOM.
2. Invalid SBOM (bad JSON, wrong format, empty components).
3. Incorrect source commit (manifest & SBOM).
4. Incorrect release version (manifest & SBOM).
5. Missing artifact.
6. Modified artifact with stale checksum.
7. Manifest / SHA256SUMS mismatch & circular self-reference rejection.
8. Provenance referring to a different source commit, workflow, or artifact digest.
9. Missing or malformed evidence.
"""

import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import release_evidence as re_mod

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL_CARGO_LOCK = os.path.join(REPO_ROOT, "Cargo.lock")
TEST_VERSION = "1.0.0"
TEST_TAG = "v1.0.0"
TEST_COMMIT = "0b1c4a5fbab8b2de395ddb80650d467d1f15949e"
ALT_COMMIT = "118e2d75819a70a73fef42cf860b9720fe038a63"


def _create_dummy_assets(assets_dir: str) -> None:
    os.makedirs(assets_dir, exist_ok=True)
    for fname, target, _, _ in re_mod.EXPECTED_ARTIFACTS:
        with open(os.path.join(assets_dir, fname), "wb") as f:
            f.write(f"binary-archive-payload-{target}".encode("utf-8"))


def _generate_all(assets_dir: str) -> str:
    _create_dummy_assets(assets_dir)
    sbom_name = re_mod.sbom_filename_for_tag(TEST_TAG)
    re_mod.generate_cyclonedx_sbom(
        REAL_CARGO_LOCK,
        TEST_VERSION,
        TEST_TAG,
        TEST_COMMIT,
        os.path.join(assets_dir, sbom_name),
    )
    re_mod.generate_release_manifest(
        assets_dir, sbom_name, TEST_VERSION, TEST_TAG, TEST_COMMIT
    )
    re_mod.generate_sha256sums(assets_dir, sbom_name)
    return sbom_name


def _valid_provenance(assets_dir: str, sbom_name: str) -> list[dict]:
    subjects = [item[0] for item in re_mod.EXPECTED_ARTIFACTS] + [
        sbom_name,
        re_mod.MANIFEST_FILENAME,
        re_mod.CHECKSUMS_FILENAME,
    ]
    return [
        {
            "subject": s,
            "repository": re_mod.EXPECTED_REPO,
            "signer_workflow": re_mod.EXPECTED_SIGNER_WORKFLOW,
            "source_commit": TEST_COMMIT,
            "source_ref": f"refs/tags/{TEST_TAG}",
            "digest": re_mod.sha256_file(os.path.join(assets_dir, s)),
        }
        for s in subjects
    ]


class TestReleaseEvidenceSecurity(unittest.TestCase):
    def test_valid_evidence_chain_and_determinism(self):
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            sbom1 = _generate_all(tmp1)
            _generate_all(tmp2)
            prov = _valid_provenance(tmp1, sbom1)
            summary = re_mod.verify_release_evidence(
                tmp1,
                TEST_VERSION,
                TEST_TAG,
                TEST_COMMIT,
                cargo_lock_path=REAL_CARGO_LOCK,
                provenance_records=prov,
            )
            self.assertEqual(summary["sbom_filename"], sbom1)
            for fname in (sbom1, re_mod.MANIFEST_FILENAME, re_mod.CHECKSUMS_FILENAME):
                self.assertEqual(
                    re_mod.sha256_file(os.path.join(tmp1, fname)),
                    re_mod.sha256_file(os.path.join(tmp2, fname)),
                )

    def test_rejects_missing_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbom_name = _generate_all(tmp)
            os.remove(os.path.join(tmp, sbom_name))
            with self.assertRaises(FileNotFoundError):
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)

    def test_rejects_invalid_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbom_name = _generate_all(tmp)
            sbom_path = os.path.join(tmp, sbom_name)
            with open(sbom_path, "w", encoding="utf-8") as f:
                f.write("{not-valid-json")
            # Re-hash into manifest/sums to isolate SBOM schema validation
            re_mod.generate_release_manifest(tmp, sbom_name, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            re_mod.generate_sha256sums(tmp, sbom_name)
            with self.assertRaises(json.JSONDecodeError):
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)

            with open(sbom_path, "w", encoding="utf-8") as f:
                json.dump({"bomFormat": "SPDX", "specVersion": "2.3"}, f)
            re_mod.generate_release_manifest(tmp, sbom_name, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            re_mod.generate_sha256sums(tmp, sbom_name)
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("CycloneDX", str(ctx.exception))

    def test_rejects_incorrect_source_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, ALT_COMMIT)
            self.assertIn("source_commit mismatch", str(ctx.exception))

    def test_rejects_incorrect_release_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, "9.9.9", "v9.9.9", TEST_COMMIT)
            self.assertIn("release_version mismatch", str(ctx.exception))

    def test_rejects_missing_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            os.remove(os.path.join(tmp, re_mod.EXPECTED_ARTIFACTS[0][0]))
            with self.assertRaises(FileNotFoundError):
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)

    def test_rejects_modified_artifact_with_stale_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            target_path = os.path.join(tmp, re_mod.EXPECTED_ARTIFACTS[2][0])
            with open(target_path, "ab") as f:
                f.write(b"-tampered")
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("digest/size mismatch", str(ctx.exception))

    def test_rejects_manifest_sha256sums_mismatch_and_circular_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            sums_path = os.path.join(tmp, re_mod.CHECKSUMS_FILENAME)
            with open(sums_path, "r", encoding="utf-8") as f:
                content = f.read()
            # Corrupt one checksum in SHA256SUMS
            lines = content.splitlines(keepends=True)
            lines[0] = ("0" * 64) + lines[0][64:]
            with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
                f.writelines(lines)
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("SHA256SUMS mismatch", str(ctx.exception))

            # Circular self-entry in SHA256SUMS
            with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content + f"{'a' * 64}  {re_mod.CHECKSUMS_FILENAME}\n")
            with self.assertRaises(ValueError) as circ_ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("Circular", str(circ_ctx.exception))

    def test_rejects_provenance_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbom_name = _generate_all(tmp)
            # Wrong source_commit in provenance
            bad_commit_prov = _valid_provenance(tmp, sbom_name)
            bad_commit_prov[0]["source_commit"] = ALT_COMMIT
            with self.assertRaises(ValueError) as ctx1:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, provenance_records=bad_commit_prov
                )
            self.assertIn("Provenance source_commit mismatch", str(ctx1.exception))

            # Wrong digest in provenance
            bad_digest_prov = _valid_provenance(tmp, sbom_name)
            bad_digest_prov[1]["digest"] = "f" * 64
            with self.assertRaises(ValueError) as ctx2:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, provenance_records=bad_digest_prov
                )
            self.assertIn("Provenance digest mismatch", str(ctx2.exception))

    def test_rejects_missing_or_malformed_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            manifest_path = os.path.join(tmp, re_mod.MANIFEST_FILENAME)
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
            manifest["sbom"]["sha256"] = "not-a-sha256"
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f)
            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("Malformed manifest sbom sha256", str(ctx.exception))

            os.remove(manifest_path)
            with self.assertRaises(FileNotFoundError):
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)

    def test_rejects_cargo_lock_dependency_parity_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbom_name = _generate_all(tmp)
            sbom_path = os.path.join(tmp, sbom_name)
            with open(sbom_path, "r", encoding="utf-8") as f:
                sbom = json.load(f)
            sbom["components"].pop()
            with open(sbom_path, "w", encoding="utf-8") as f:
                json.dump(sbom, f)
            re_mod.generate_release_manifest(tmp, sbom_name, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            re_mod.generate_sha256sums(tmp, sbom_name)

            with self.assertRaises(ValueError) as ctx:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, cargo_lock_path=REAL_CARGO_LOCK
                )
            self.assertIn("missing locked Cargo.lock dependency", str(ctx.exception))

    def test_rejects_unexpected_and_duplicate_manifest_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            manifest_path = os.path.join(tmp, re_mod.MANIFEST_FILENAME)
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

            # Unexpected artifact
            unexpected = dict(manifest)
            unexpected["artifacts"] = list(manifest["artifacts"]) + [
                {
                    "arch": "x86_64",
                    "filename": "secretguard-rogue.tar.gz",
                    "os": "linux",
                    "sha256": "0" * 64,
                    "size_bytes": 10,
                    "target": "x86_64-unknown-linux-gnu",
                }
            ]
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(unexpected, f)
            with self.assertRaises(ValueError) as ctx1:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("Unexpected artifact", str(ctx1.exception))

            # Duplicate artifact
            dup = dict(manifest)
            dup["artifacts"] = list(manifest["artifacts"]) + [manifest["artifacts"][0]]
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(dup, f)
            with self.assertRaises(ValueError) as ctx2:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("Duplicate artifact", str(ctx2.exception))

    def test_rejects_sbom_filename_traversal_and_tag_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            manifest_path = os.path.join(tmp, re_mod.MANIFEST_FILENAME)
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)

            for bad_name in ("../evil.cdx.json", "/etc/passwd", "sub/evil.cdx.json", "..\\evil.cdx.json"):
                tampered = dict(manifest)
                tampered["sbom"] = dict(manifest["sbom"], filename=bad_name)
                with open(manifest_path, "w", encoding="utf-8") as f:
                    json.dump(tampered, f)
                with self.assertRaises(ValueError) as ctx:
                    re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
                self.assertIn("Unsafe path traversal", str(ctx.exception))

            wrong_tag_name = dict(manifest)
            wrong_tag_name["sbom"] = dict(manifest["sbom"], filename="secretguard-v9.9.9.cdx.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(wrong_tag_name, f)
            with self.assertRaises(ValueError) as ctx2:
                re_mod.verify_release_evidence(tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertIn("sbom.filename mismatch", str(ctx2.exception))

            # Strict end-of-string SemVer tag matching must reject trailing/embedded newlines
            self.assertIsNotNone(re_mod.SEMVER_TAG_RE.match("v1.0.0"))
            self.assertIsNotNone(re_mod.SEMVER_TAG_RE.match("v1.0.0-rc-1"))
            for nl_tag in ("v1.0.0\n", "v1.0.0-rc-1\n", "v1.0.0\nevil"):
                self.assertIsNone(re_mod.SEMVER_TAG_RE.match(nl_tag))
                with self.assertRaises(ValueError):
                    re_mod.verify_release_evidence(tmp, "1.0.0", nl_tag, TEST_COMMIT)

    def test_rejects_provenance_repository_and_workflow_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            sbom_name = _generate_all(tmp)

            bad_repo = _valid_provenance(tmp, sbom_name)
            bad_repo[0]["repository"] = "attacker/secretguard"
            with self.assertRaises(ValueError) as ctx1:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, provenance_records=bad_repo
                )
            self.assertIn("Provenance repository mismatch", str(ctx1.exception))

            bad_wf = _valid_provenance(tmp, sbom_name)
            bad_wf[0]["signer_workflow"] = "hemanathk636/secretguard/.github/workflows/ci.yml"
            with self.assertRaises(ValueError) as ctx2:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, provenance_records=bad_wf
                )
            self.assertIn("Provenance workflow mismatch", str(ctx2.exception))

    def test_exact_release_asset_set_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            # Add the 6 .sha256 sidecars to form the exact 15-file release set
            for fname, _, _, _ in re_mod.EXPECTED_ARTIFACTS:
                digest = re_mod.sha256_file(os.path.join(tmp, fname))
                with open(os.path.join(tmp, f"{fname}.sha256"), "w", encoding="utf-8") as f:
                    f.write(f"{digest}  {fname}\n")

            summary = re_mod.verify_release_evidence(
                tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, require_exact_assets=True
            )
            self.assertIn("manifest_sha256", summary)

            # Extra unexpected file must fail closed
            extra_path = os.path.join(tmp, "rogue-unsigned.bin")
            with open(extra_path, "wb") as f:
                f.write(b"rogue")
            with self.assertRaises(ValueError) as ctx_extra:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, require_exact_assets=True
                )
            self.assertIn("unexpected=['rogue-unsigned.bin']", str(ctx_extra.exception))
            os.remove(extra_path)

            # Unexpected directory must fail closed
            extra_dir = os.path.join(tmp, "nested_dir")
            os.makedirs(extra_dir)
            with self.assertRaises(ValueError) as ctx_dir:
                re_mod.verify_release_evidence(
                    tmp, TEST_VERSION, TEST_TAG, TEST_COMMIT, require_exact_assets=True
                )
            self.assertIn("Unexpected directory", str(ctx_dir.exception))

    @staticmethod
    def _generate_disposable_minisign_keypair() -> tuple[Ed25519PrivateKey, bytes, str, str]:
        priv = Ed25519PrivateKey.generate()
        raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        key_id = hashlib.sha256(raw_pub).digest()[:8]
        pub_b64 = base64.b64encode(b"Ed" + key_id + raw_pub).decode("ascii")
        key_id_hex = key_id[::-1].hex().upper()
        return priv, key_id, pub_b64, key_id_hex

    @staticmethod
    def _sign_minisign_disposable(
        priv: Ed25519PrivateKey, key_id: bytes, file_path: str, sig_path: str
    ) -> None:
        with open(file_path, "rb") as f:
            digest = hashlib.blake2b(f.read(), digest_size=64).digest()
        file_sig = priv.sign(digest)
        sig_block = base64.b64encode(b"ED" + key_id + file_sig).decode("ascii")
        trusted_comment = f"timestamp:1700000000\tfile:{os.path.basename(file_path)}"
        global_sig = base64.b64encode(
            priv.sign(file_sig + trusted_comment.encode("utf-8"))
        ).decode("ascii")
        with open(sig_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("untrusted comment: disposable test key\n")
            f.write(f"{sig_block}\n")
            f.write(f"trusted comment: {trusted_comment}\n")
            f.write(f"{global_sig}\n")

    @staticmethod
    def _add_sidecars(assets_dir: str) -> None:
        for fname, _, _, _ in re_mod.EXPECTED_ARTIFACTS:
            digest = re_mod.sha256_file(os.path.join(assets_dir, fname))
            with open(os.path.join(assets_dir, f"{fname}.sha256"), "w", encoding="utf-8") as f:
                f.write(f"{digest}  {fname}\n")

    def test_unconfigured_production_trust_config_fails_closed(self):
        self.assertEqual(
            re_mod.load_production_minisign_pubkey(),
            "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z",
        )

        with tempfile.TemporaryDirectory() as tmp:
            unconfigured_cfg = os.path.join(tmp, "unconfigured_trust.json")
            with open(unconfigured_cfg, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "schema_version": "1.0",
                        "status": "UNCONFIGURED_AWAITING_OFFLINE_KEY",
                        "minisign_public_key": None,
                        "key_id": None,
                    },
                    f,
                )

            with self.assertRaises(ValueError) as ctx:
                re_mod.load_production_minisign_pubkey(unconfigured_cfg)
            self.assertIn("UNCONFIGURED_AWAITING_OFFLINE_KEY", str(ctx.exception))

            _generate_all(tmp)
            self._add_sidecars(tmp)
            with self.assertRaises(ValueError) as ctx2:
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    require_exact_assets=True,
                    require_minisig=True,
                    trust_config_path=unconfigured_cfg,
                )
            self.assertIn("not configured", str(ctx2.exception))

    def test_valid_16_file_release_and_minisign_negative_cases(self):
        priv, key_id, pub_b64, key_id_hex = self._generate_disposable_minisign_keypair()
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            self._add_sidecars(tmp)
            sums_path = os.path.join(tmp, re_mod.CHECKSUMS_FILENAME)
            sig_path = os.path.join(tmp, re_mod.MINISIG_FILENAME)

            # Missing SHA256SUMS.minisig must fail closed
            with self.assertRaises(ValueError) as ctx_missing:
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    require_exact_assets=True,
                    require_minisig=True,
                    minisign_pubkey=pub_b64,
                )
            self.assertIn("SHA256SUMS.minisig", str(ctx_missing.exception))

            # Sign SHA256SUMS with disposable key -> valid 16-file release passes
            self._sign_minisign_disposable(priv, key_id, sums_path, sig_path)
            with tempfile.TemporaryDirectory() as cfg_dir:
                trust_cfg = os.path.join(cfg_dir, "trust.json")
                with open(trust_cfg, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "schema_version": "1.0",
                            "status": "CONFIGURED",
                            "minisign_public_key": pub_b64,
                            "key_id": key_id_hex,
                        },
                        f,
                    )
                summary = re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    cargo_lock_path=REAL_CARGO_LOCK,
                    require_exact_assets=True,
                    require_minisig=True,
                    trust_config_path=trust_cfg,
                )
                self.assertIn("sums_sha256", summary)

            # Wrong public key must fail closed
            _, _, other_pub, _ = self._generate_disposable_minisign_keypair()
            with self.assertRaises(ValueError) as ctx_wrong_key:
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    require_minisig=True,
                    minisign_pubkey=other_pub,
                )
            self.assertIn("key ID", str(ctx_wrong_key.exception))

            # Tampered trusted comment must fail closed
            with open(sig_path, "r", encoding="utf-8") as f:
                sig_lines = f.readlines()
            tampered_comment = list(sig_lines)
            tampered_comment[2] = "trusted comment: timestamp:9999999999\tfile:evil\n"
            with open(sig_path, "w", encoding="utf-8", newline="\n") as f:
                f.writelines(tampered_comment)
            with self.assertRaises(ValueError) as ctx_comment:
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    require_minisig=True,
                    minisign_pubkey=pub_b64,
                )
            self.assertIn("verification failed", str(ctx_comment.exception))

            # Restore valid signature, then tamper SHA256SUMS -> must fail closed
            with open(sig_path, "w", encoding="utf-8", newline="\n") as f:
                f.writelines(sig_lines)
            with open(sums_path, "a", encoding="utf-8", newline="\n") as f:
                f.write(f"{'0' * 64}  extra.bin\n")
            with self.assertRaises(ValueError):
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    require_minisig=True,
                    minisign_pubkey=pub_b64,
                )

    def test_verify_installer_trust_parity_and_drift_rejection(self):
        # 1. Real repository must pass configured parity check
        self.assertEqual(
            re_mod.verify_installer_trust(),
            "RWR9nJa5GRNW+h85gEWR3JAF0aIYjrHLdirLg71W1gQkUIzylgYdEF3Z",
        )

        with tempfile.TemporaryDirectory() as tmp:
            _, _, pub_b64, key_id_hex = self._generate_disposable_minisign_keypair()
            _, _, other_pub, _ = self._generate_disposable_minisign_keypair()
            if not hasattr(re_mod, "verify_installer_trust"):
                self.fail("verify_installer_trust missing")

            trust_path = os.path.join(tmp, "release_trust.json")
            sh_path = os.path.join(tmp, "install.sh")
            ps1_path = os.path.join(tmp, "install.ps1")

            # 2. CONFIGURED trust root with matching pins in both installers passes
            with open(trust_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "schema_version": "1.0",
                        "status": "CONFIGURED",
                        "minisign_public_key": pub_b64,
                        "key_id": key_id_hex,
                    },
                    f,
                )
            with open(sh_path, "w", encoding="utf-8") as f:
                f.write(f'PINNED_MINISIGN_PUBKEY="{pub_b64}"\n')
            with open(ps1_path, "w", encoding="utf-8") as f:
                f.write(f'$PinnedMinisignPubkey = "{pub_b64}"\n')
            self.assertEqual(
                re_mod.verify_installer_trust(trust_path, sh_path, ps1_path),
                pub_b64,
            )

            # 3. Drift in install.sh must fail closed
            with open(sh_path, "w", encoding="utf-8") as f:
                f.write(f'PINNED_MINISIGN_PUBKEY="{other_pub}"\n')
            with self.assertRaises(ValueError):
                re_mod.verify_installer_trust(trust_path, sh_path, ps1_path)

            # 4. Drift in install.ps1 must fail closed
            with open(sh_path, "w", encoding="utf-8") as f:
                f.write(f'PINNED_MINISIGN_PUBKEY="{pub_b64}"\n')
            with open(ps1_path, "w", encoding="utf-8") as f:
                f.write(f'$PinnedMinisignPubkey = "{other_pub}"\n')
            with self.assertRaises(ValueError):
                re_mod.verify_installer_trust(trust_path, sh_path, ps1_path)

            # 5. Non-empty installer pin while UNCONFIGURED_AWAITING_OFFLINE_KEY must fail closed
            with open(trust_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "schema_version": "1.0",
                        "status": "UNCONFIGURED_AWAITING_OFFLINE_KEY",
                        "minisign_public_key": None,
                        "key_id": None,
                    },
                    f,
                )
            with open(ps1_path, "w", encoding="utf-8") as f:
                f.write(f'$PinnedMinisignPubkey = "{pub_b64}"\n')
            with self.assertRaises(ValueError):
                re_mod.verify_installer_trust(trust_path, sh_path, ps1_path)


class TestStructuredSecurityReports(unittest.TestCase):
    def test_defaults_record_not_tested_and_are_deterministic(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            h1 = re_mod.generate_security_reports(
                d1, TEST_VERSION, TEST_TAG, TEST_COMMIT, timestamp="2027-01-02T00:00:00Z"
            )
            h2 = re_mod.generate_security_reports(
                d2, TEST_VERSION, TEST_TAG, TEST_COMMIT, timestamp="2027-01-02T00:00:00Z"
            )
            self.assertEqual(h1, h2)
            verified = re_mod.verify_security_reports(d1, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            self.assertEqual(verified, h1)
            for fname in re_mod.SECURITY_REPORT_FILES:
                with open(os.path.join(d1, fname), "r", encoding="utf-8") as f:
                    doc = json.load(f)
                self.assertEqual(doc["status"], "NOT_TESTED")
                self.assertFalse(doc["independent_audit"])

    def test_supplied_test_results_hash_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            in_path = os.path.join(src, "results.json")
            with open(in_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "PASS",
                        "entries": [
                            {
                                "test_id": "SV-001",
                                "category": "detection",
                                "version": TEST_VERSION,
                                "commit": TEST_COMMIT,
                                "environment": "ubuntu-latest",
                                "expected": "detect synthetic key",
                                "actual": "detected and redacted",
                                "status": "PASS",
                                "timestamp": "2027-01-02T00:00:00Z",
                            }
                        ],
                    },
                    f,
                )
            re_mod.generate_security_reports(
                out,
                TEST_VERSION,
                TEST_TAG,
                TEST_COMMIT,
                results_json=in_path,
                timestamp="2027-01-02T00:00:00Z",
            )
            re_mod.verify_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)

            # Tamper record actual text without updating evidence_hash -> fail closed
            res_path = os.path.join(out, "test-results.json")
            with open(res_path, "r", encoding="utf-8") as f:
                doc = json.load(f)
            doc["entries"][0]["actual"] = "tampered"
            with open(res_path, "w", encoding="utf-8") as f:
                json.dump(doc, f)
            with self.assertRaises(ValueError):
                re_mod.verify_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)

    def test_rejects_secret_token_and_stale_commit_and_invalid_status(self):
        synth_tok = "AKIA" + "9X8W7V6U5T4S3R2Q"
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            # 1. Secret token leak
            leak_path = os.path.join(src, "leak.json")
            with open(leak_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "FAIL",
                        "notes": synth_tok,
                        "entries": [],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, results_json=leak_path
                )

            # 2. Stale commit
            stale_path = os.path.join(src, "stale.json")
            with open(stale_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": ALT_COMMIT,
                        "status": "PASS",
                        "entries": [],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, network_json=stale_path
                )

            # 3. Invalid status
            bad_status = os.path.join(src, "bad.json")
            with open(bad_status, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "MAYBE_PASS",
                        "entries": [],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, audit_json=bad_status
                )

    def test_rejects_circular_sha256sums_and_extra_file(self):
        with tempfile.TemporaryDirectory() as out:
            re_mod.generate_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            sums_path = os.path.join(out, re_mod.CHECKSUMS_FILENAME)
            with open(sums_path, "a", encoding="utf-8") as f:
                f.write(f"{'0' * 64}  {re_mod.CHECKSUMS_FILENAME}\n")
            with self.assertRaises(ValueError):
                re_mod.verify_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)

        with tempfile.TemporaryDirectory() as out:
            re_mod.generate_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)
            with open(os.path.join(out, "extra.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            with self.assertRaises(ValueError):
                re_mod.verify_security_reports(out, TEST_VERSION, TEST_TAG, TEST_COMMIT)

    def test_rejects_independent_audit_true_and_contradictory_pass_with_fail_entry(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            # 1. independent_audit: true must be rejected
            ind_path = os.path.join(src, "ind.json")
            with open(ind_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "PASS",
                        "independent_audit": True,
                        "entries": [],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, results_json=ind_path
                )

            # 2. Top-level PASS with FAIL entry must be rejected
            contra_path = os.path.join(src, "contra.json")
            with open(contra_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "PASS",
                        "entries": [
                            {
                                "test_id": "SV-011",
                                "category": "auth",
                                "version": TEST_VERSION,
                                "commit": TEST_COMMIT,
                                "environment": "ubuntu-latest",
                                "expected": "deny unauthorized",
                                "actual": "allowed",
                                "status": "FAIL",
                                "timestamp": "2027-01-02T00:00:00Z",
                            }
                        ],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, results_json=contra_path
                )

            # 3. PEM private key header must be rejected
            pem_header = "-----BEGIN " + "PRIVATE KEY-----"
            pem_path = os.path.join(src, "pem.json")
            with open(pem_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "version": TEST_VERSION,
                        "tag": TEST_TAG,
                        "commit": TEST_COMMIT,
                        "status": "FAIL",
                        "notes": pem_header,
                        "entries": [],
                    },
                    f,
                )
            with self.assertRaises(ValueError):
                re_mod.generate_security_reports(
                    out, TEST_VERSION, TEST_TAG, TEST_COMMIT, audit_json=pem_path
                )


class TestSixTargetArm64Contract(unittest.TestCase):
    EXPECTED_TARGETS = (
        ("secretguard-aarch64-apple-darwin.tar.gz", "aarch64-apple-darwin", "macos", "aarch64"),
        ("secretguard-x86_64-apple-darwin.tar.gz", "x86_64-apple-darwin", "macos", "x86_64"),
        ("secretguard-x86_64-unknown-linux-gnu.tar.gz", "x86_64-unknown-linux-gnu", "linux", "x86_64"),
        ("secretguard-aarch64-unknown-linux-gnu.tar.gz", "aarch64-unknown-linux-gnu", "linux", "aarch64"),
        ("secretguard-x86_64-pc-windows-msvc.zip", "x86_64-pc-windows-msvc", "windows", "x86_64"),
        ("secretguard-aarch64-pc-windows-msvc.zip", "aarch64-pc-windows-msvc", "windows", "aarch64"),
    )

    def test_expected_artifacts_six_targets_exact_mapping(self):
        self.assertEqual(len(re_mod.EXPECTED_ARTIFACTS), 6)
        self.assertEqual(set(re_mod.EXPECTED_ARTIFACTS), set(self.EXPECTED_TARGETS))
        # Ensure unique archive names and unique target triples.
        self.assertEqual(len({a[0] for a in re_mod.EXPECTED_ARTIFACTS}), 6)
        self.assertEqual(len({a[1] for a in re_mod.EXPECTED_ARTIFACTS}), 6)

    def test_incomplete_four_target_and_missing_arm64_releases_rejected(self):
        cases = (
            ("secretguard-aarch64-unknown-linux-gnu.tar.gz",),
            ("secretguard-aarch64-pc-windows-msvc.zip",),
            (
                "secretguard-aarch64-unknown-linux-gnu.tar.gz",
                "secretguard-aarch64-pc-windows-msvc.zip",
            ),
        )
        for missing_names in cases:
            with tempfile.TemporaryDirectory() as tmp:
                _generate_all(tmp)
                for fname, _, _, _ in re_mod.EXPECTED_ARTIFACTS:
                    with open(os.path.join(tmp, f"{fname}.sha256"), "w", encoding="utf-8") as f:
                        f.write(f"{re_mod.sha256_file(os.path.join(tmp, fname))}  {fname}\n")
                for missing_name in missing_names:
                    os.remove(os.path.join(tmp, missing_name))
                    os.remove(os.path.join(tmp, f"{missing_name}.sha256"))
                with self.assertRaises(ValueError):
                    re_mod.verify_release_evidence(
                        tmp,
                        TEST_VERSION,
                        TEST_TAG,
                        TEST_COMMIT,
                        cargo_lock_path=REAL_CARGO_LOCK,
                        require_exact_assets=True,
                    )

    def test_unexpected_extra_archive_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            _generate_all(tmp)
            for fname, _, _, _ in re_mod.EXPECTED_ARTIFACTS:
                with open(os.path.join(tmp, f"{fname}.sha256"), "w", encoding="utf-8") as f:
                    f.write(f"{re_mod.sha256_file(os.path.join(tmp, fname))}  {fname}\n")
            with open(os.path.join(tmp, "secretguard-riscv64-unknown-linux-gnu.tar.gz"), "wb") as f:
                f.write(b"unexpected")
            with self.assertRaises(ValueError):
                re_mod.verify_release_evidence(
                    tmp,
                    TEST_VERSION,
                    TEST_TAG,
                    TEST_COMMIT,
                    cargo_lock_path=REAL_CARGO_LOCK,
                    require_exact_assets=True,
                )

    def test_release_workflow_declares_six_targets_native_arm64_and_preserves_trust_chain(self):
        wf_path = os.path.join(REPO_ROOT, ".github", "workflows", "release.yml")
        with open(wf_path, "r", encoding="utf-8") as f:
            wf = f.read()
        self.assertIn("os: ubuntu-24.04-arm", wf)
        self.assertIn("os: windows-11-arm", wf)
        self.assertIn("target: aarch64-unknown-linux-gnu", wf)
        self.assertIn("target: aarch64-pc-windows-msvc", wf)
        self.assertIn("name: release-aarch64-unknown-linux-gnu", wf)
        self.assertIn("name: release-aarch64-pc-windows-msvc", wf)
        self.assertIn("exact 16-file asset set", wf)
        self.assertNotIn("exact 12-file asset set", wf)
        self.assertEqual(wf.count("--deny-self-hosted-runners"), 7)
        self.assertEqual(wf.count("minisign -Vm SHA256SUMS"), 2)
        for archive, _, _, _ in self.EXPECTED_TARGETS:
            expected_count = 8 if archive == "secretguard-x86_64-unknown-linux-gnu.tar.gz" else 7
            self.assertEqual(
                wf.count(archive), expected_count, f"{archive} count drifted in release.yml"
            )

    def test_installers_do_not_prematurely_enable_unpublished_arm64(self):
        install_sh = os.path.join(REPO_ROOT, "install.sh")
        install_ps1 = os.path.join(REPO_ROOT, "install.ps1")
        with open(install_sh, "r", encoding="utf-8") as f:
            sh = f.read()
        with open(install_ps1, "r", encoding="utf-8") as f:
            ps1 = f.read()
        self.assertNotIn('TARGET="aarch64-unknown-linux-gnu"', sh)
        self.assertIn("no aarch64-unknown-linux-gnu release binary is currently published", sh)
        self.assertNotIn("secretguard-aarch64-pc-windows-msvc.zip", ps1)
        self.assertIn("Windows ARM64 is not currently published", ps1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
