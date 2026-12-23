#!/usr/bin/env python3
"""Fail-closed tests for the public release verification and checksum manifests."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("release-asset-manifest.py")
spec = importlib.util.spec_from_file_location("release_asset_manifest", SCRIPT)
manifest_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manifest_mod)


class ReleaseAssetManifestTests(unittest.TestCase):
    def _write_bundle(self, root: Path) -> dict[str, str]:
        binary = b"\x7fELF-aperod-public-release"
        (root / manifest_mod.BINARY_ASSET).write_bytes(binary)
        (root / manifest_mod.BUILDINFO_ASSET).write_text(
            "aperod-node-linux-amd64: go1.26.12\n", encoding="utf-8"
        )
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{"name": "fixture-dependency"}],
            "metadata": {
                "component": {
                    "hashes": [{
                        "alg": "SHA-256",
                        "content": hashlib.sha256(binary).hexdigest(),
                    }]
                }
            },
        }
        (root / manifest_mod.SBOM_ASSET).write_text(
            json.dumps(sbom), encoding="utf-8"
        )
        return manifest_mod.write_verification_manifest(root)["assets"]

    @staticmethod
    def _write_sums(root: Path) -> None:
        lines = []
        for name in sorted(manifest_mod.CHECKSUM_ASSETS):
            digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}")
        (root / manifest_mod.CHECKSUM_ASSET).write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )

    def _valid_bundle(self, root: Path) -> dict[str, str]:
        hashes = self._write_bundle(root)
        self._write_sums(root)
        return hashes

    def test_writer_records_binary_buildinfo_and_sbom_hashes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            returned = self._write_bundle(root)
            saved = json.loads((root / manifest_mod.VERIFICATION_ASSET).read_text())
            self.assertEqual(saved["schema_version"], 1)
            self.assertEqual(set(saved["assets"]), manifest_mod.REQUIRED_ASSETS)
            for name in manifest_mod.REQUIRED_ASSETS:
                actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
                self.assertEqual(saved["assets"][name], actual)
                self.assertEqual(returned[name], actual)
            self.assertEqual(
                {path.name for path in root.iterdir()},
                manifest_mod.REQUIRED_ASSETS | {manifest_mod.VERIFICATION_ASSET},
            )

    def test_valid_asset_manifest_and_checksums_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            self.assertEqual(
                manifest_mod.verify_release_asset_manifest(root)["schema_version"], 1
            )

    def test_missing_binary_fails_closed_during_write_and_verify(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / manifest_mod.BUILDINFO_ASSET).write_text("fixture\n", encoding="utf-8")
            (root / manifest_mod.SBOM_ASSET).write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Required release asset is missing"):
                manifest_mod.write_verification_manifest(root)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            self._write_sums(root)
            (root / manifest_mod.BINARY_ASSET).unlink()
            with self.assertRaisesRegex(RuntimeError, "Required release asset is missing"):
                manifest_mod.verify_release_asset_manifest(root)

    def test_incomplete_verification_manifest_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            verification = json.loads((root / manifest_mod.VERIFICATION_ASSET).read_text())
            del verification["assets"][manifest_mod.BINARY_ASSET]
            (root / manifest_mod.VERIFICATION_ASSET).write_text(
                json.dumps(verification), encoding="utf-8"
            )
            self._write_sums(root)
            with self.assertRaisesRegex(RuntimeError, "asset manifest is incomplete"):
                manifest_mod.verify_release_asset_manifest(root)

    def test_changed_asset_hash_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            verification = json.loads((root / manifest_mod.VERIFICATION_ASSET).read_text())
            verification["assets"][manifest_mod.BUILDINFO_ASSET] = "0" * 64
            (root / manifest_mod.VERIFICATION_ASSET).write_text(
                json.dumps(verification), encoding="utf-8"
            )
            self._write_sums(root)
            with self.assertRaisesRegex(RuntimeError, "verification.json digest mismatch"):
                manifest_mod.verify_release_asset_manifest(root)

    def test_incomplete_sha256sums_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            self._write_sums(root)
            sums = (root / manifest_mod.CHECKSUM_ASSET).read_text().splitlines()
            (root / manifest_mod.CHECKSUM_ASSET).write_text(
                "\n".join(line for line in sums if not line.endswith(manifest_mod.VERIFICATION_ASSET)) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "SHA256SUMS is incomplete"):
                manifest_mod.verify_release_asset_manifest(root)

    def test_symlinked_asset_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._valid_bundle(root)
            binary_path = root / manifest_mod.BINARY_ASSET
            binary_path.unlink()
            binary_path.symlink_to(root / manifest_mod.BUILDINFO_ASSET)
            with self.assertRaisesRegex(RuntimeError, "unsafe or unreadable"):
                manifest_mod.verify_release_asset_manifest(root)

    def test_duplicate_and_malformed_checksum_entries_fail(self):
        digest = "a" * 64
        with self.assertRaisesRegex(RuntimeError, "duplicate entry"):
            manifest_mod.parse_sha256sums(
                f"{digest}  {manifest_mod.BINARY_ASSET}\n"
                f"{digest}  {manifest_mod.BINARY_ASSET}\n"
            )
        with self.assertRaisesRegex(RuntimeError, "malformed entry"):
            manifest_mod.parse_sha256sums(f"{digest}  ../unsafe\n")


if __name__ == "__main__":
    unittest.main()
