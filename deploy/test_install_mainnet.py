"""Installer policy tests; not a signed-bundle or native service rehearsal."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mainnet_installer", Path(__file__).with_name("install-mainnet.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class MainnetInstallerTests(unittest.TestCase):
    def test_loopback_endpoint_validation(self):
        for address in ("127.0.0.1:8545", "[::1]:8545"):
            self.assertEqual(installer.endpoint(address), address)
        for address in ("0.0.0.0:8545", "localhost:8545", "127.0.0.1:0",
                        "127.0.0.1:65536", "127.0.0.1:08545", "127.0.0.1:+8545",
                        "127.0.0.1:８５４５", "127.0.0.1:8545/path"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                installer.endpoint(address)

    def test_initial_service_is_restricted_and_has_shutdown_budget(self):
        text = installer.service_text()
        for required in ("User=aperod\n", "Group=aperod\n", "ProtectSystem=strict\n",
                         "ProtectHome=yes\n", "NoNewPrivileges=yes\n", "PrivateTmp=yes\n",
                         "PrivateDevices=yes\n", "ProtectKernelTunables=yes\n",
                         "ProtectKernelModules=yes\n", "ProtectControlGroups=yes\n",
                         "ProtectClock=yes\n", "RestrictSUIDSGID=yes\n",
                         "RestrictRealtime=yes\n", "LockPersonality=yes\n",
                         "CapabilityBoundingSet=\n", "AmbientCapabilities=\n",
                         "ReadWritePaths=/var/lib/aperod/state/mainnet\n",
                         "TimeoutStopSec=900\n", "UMask=0077\n",
                         "MemoryMax=7G\n", "MemorySwapMax=0\n",
                         "UnsetEnvironment=APEROD_DATA_DIR APEROD_LOG_LEVEL APEROD_P2P_ADDR APEROD_VALIDATOR_KEY APEROD_REWARD_ADDRESS\n",
                         "WorkingDirectory=/var/lib/aperod\n",
                         "--config /var/lib/aperod/config/runtime-node.yaml\n"):
            self.assertIn(required, text)
        self.assertNotIn("ExecStartPre=", text)
        self.assertNotIn("EnvironmentFile=", text)

    def test_general_deploy_node_service_is_hardened(self):
        deploy = Path(__file__).parents[2] / "deploy" / "deploy.sh"
        text = deploy.read_text()
        start = text.index("cat > /etc/systemd/system/aperod-node.service <<SVC")
        end = text.index("\nSVC\n", start)
        unit = text[start:end]
        for required in (
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "PrivateDevices=true",
            "ProtectHome=yes",
            "ProtectSystem=strict",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "RestrictSUIDSGID=yes",
            "RestrictRealtime=yes",
            "LockPersonality=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "ReadWritePaths=${DATA_DIR} ${LOG_DIR}",
            "MemoryMax=7G",
            "MemorySwapMax=0",
            "LimitNOFILE=65536",
        ):
            with self.subTest(required=required):
                self.assertIn(required, unit)
        self.assertNotIn("ProtectSystem=full", unit)

    def test_memory_measurement_is_fail_closed(self):
        for text, accepted in (
            ("MemTotal: 8388608 kB\nMemAvailable: 7864320 kB\n", True),
            ("MemTotal: 4194304 kB\nMemAvailable: 3670016 kB\n", False),
            ("MemTotal: 8388608 kB\nMemAvailable: 1048576 kB\n", False),
            ("MemTotal: 8388608 kB\n", False),
            ("MemTotal: 8388608 MB\nMemAvailable: 7864320 kB\n", False),
        ):
            with self.subTest(text=text), patch.object(Path, "read_text", return_value=text):
                if accepted:
                    installer.memory_capacity()
                else:
                    with self.assertRaises(ValueError):
                        installer.memory_capacity()

    def test_json_profile_rejects_signing_or_copied_credentials(self):
        safe = {"network": "mainnet", "data_dir": "state/mainnet",
                "consensus": {"non_validator": True},
                "api": {"enabled": True, "listen_addr": "127.0.0.1:8545", "key": ""}}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "node.yaml"
            path.write_text(json.dumps(safe))
            self.assertEqual(installer.installation_profile(path, "127.0.0.1:8545"), safe)
            for section, key, value in (
                ("consensus", "non_validator", False),
                ("consensus", "non_validator", 1),
                ("consensus", "validator_key", "/producer/key"),
                ("consensus", "reward_address", "copied reward"),
                ("api", "key", "copied API key"),
                ("api", "listen_addr", "0.0.0.0:8545"),
            ):
                changed = json.loads(json.dumps(safe))
                changed[section][key] = value
                path.write_text(json.dumps(changed))
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    installer.installation_profile(path, "127.0.0.1:8545")
            path.write_text('{"network":"mainnet","network":"mainnet"}')
            with self.assertRaises(ValueError):
                installer.installation_profile(path, "127.0.0.1:8545")
            path.write_text("network: mainnet\n")
            with self.assertRaises(ValueError):
                installer.installation_profile(path, "127.0.0.1:8545")

    def test_existing_paths_are_preserved_even_if_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "existing"
            destination.symlink_to(root / "absent")
            with patch.object(installer, "DESTINATION", destination), \
                 patch.object(installer, "command") as command, self.assertRaises(ValueError):
                installer.fresh_host()
            command.assert_not_called()
            self.assertTrue(destination.is_symlink())

    def test_existing_override_is_refused(self):
        with patch.object(installer.os.path, "lexists", return_value=False), \
             patch.object(installer, "command", return_value=b"LoadState=not-found\nMainPID=0\nDropInPaths=/etc/unit.d/override.conf\n"), \
             self.assertRaises(ValueError):
            installer.fresh_host()

    def test_writes_never_overwrite_an_existing_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "receipt"
            installer.exclusive_write(target, b"original", 0o600)
            with self.assertRaises(FileExistsError):
                installer.exclusive_write(target, b"replacement", 0o600)
            self.assertEqual(target.read_bytes(), b"original")

    def test_tree_hardlinks_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "original").write_bytes(b"immutable input")
            os.link(root / "original", root / "linked")
            # Owner checking is tested separately; exercise the actual inode
            # topology here without requiring the unit test runner to be root.
            with patch.object(installer, "protected_path", side_effect=lambda p, directory=False: p.lstat()), \
                 self.assertRaises(ValueError):
                installer.protected_tree(root)

    def test_protected_path_rejects_symlink_and_mutable_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "file"
            original.write_bytes(b"test")
            original.chmod(0o666)
            linked = root / "alias"
            linked.symlink_to(original)
            for path in (linked, original):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    installer.protected_path(path)

    def test_check_only_cannot_install_or_start(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            (payload / "bin").mkdir(parents=True)
            (payload / "config").mkdir()
            (payload / "config/node.yaml").write_text(json.dumps({
                "network": "mainnet", "data_dir": "state/mainnet",
                "consensus": {"non_validator": True},
                "api": {"enabled": True, "listen_addr": "127.0.0.1:8545", "key": ""},
            }))
            for name in ("aperod-node", "aperod"):
                path = payload / "bin" / name
                path.write_bytes(b"fixture, not executable Mainnet software")
                path.chmod(0o500)
            manifest = root / "manifest.json"
            manifest.write_text("{}")
            verifier = root / "independent-verifier"
            verifier.write_bytes(b"fixture, not a cryptographic verifier")
            verifier.chmod(0o500)
            arguments = [
                "--payload", str(payload), "--manifest", str(manifest),
                "--verifier", str(verifier), "--source-commit", "a" * 40,
                "--verifier-sha256", installer.digest(verifier),
                "--node-sha256", installer.digest(payload / "bin/aperod-node"),
                "--cli-sha256", installer.digest(payload / "bin/aperod"),
                "--authority-fork-sha256", "b" * 64, "--avm-activation-height", "1850000",
            ]
            with patch.object(installer.os, "geteuid", return_value=0), \
                 patch.object(installer, "protected_path", side_effect=lambda p, directory=False: p.lstat()), \
                 patch.object(installer, "fresh_host"), \
                 patch.object(installer, "memory_capacity"), \
                 patch.object(installer.shutil, "disk_usage", return_value=SimpleNamespace(free=128 * 1024**3)), \
                 patch.object(installer, "command", return_value=b"") as command, \
                 patch.object(installer.shutil, "copytree") as copytree, \
                 patch.object(installer, "exclusive_write") as write, \
                 patch("builtins.print") as output:
                installer.main(arguments)
            copytree.assert_not_called()
            write.assert_not_called()
            self.assertEqual(command.call_count, 1)
            verify = command.call_args.args[0]
            self.assertIn("release-preflight", verify)
            self.assertIn("--validator-install-profile", verify)
            self.assertIn("--validator-install-api-listen", verify)
            report = json.loads(output.call_args.args[0])
            self.assertFalse(report["installation_performed"])
            self.assertFalse(report["validator_admission_verified"])
            self.assertFalse(report["rewards_verified"])
            with patch.object(installer.os, "geteuid", return_value=0), self.assertRaises(ValueError):
                installer.main(arguments + ["--start"])

    def test_failed_verifier_cannot_create_installation(self):
        # Any failed verifier result is an exception; no fallback acceptance.
        class Failed:
            returncode = 1
        with patch.object(installer.subprocess, "run", return_value=Failed()), self.assertRaises(ValueError):
            installer.command(["independent-verifier"])


if __name__ == "__main__":
    unittest.main()
