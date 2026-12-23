#!/usr/bin/env python3
"""Unit tests for deterministic CycloneDX 1.5 Go SBOM generation."""
import importlib.util
import json
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parent / "generate-go-sbom.py"
spec = importlib.util.spec_from_file_location("generate_go_sbom", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class GenerateGoSbomTest(unittest.TestCase):
    SAMPLE_STREAM = (
        '{"Path":"github.com/aperod/aperod","Main":true}\n'
        '{"Path":"golang.org/x/net","Version":"v0.64.0"}\n'
        '{"Path":"filippo.io/edwards25519","Version":"v1.1.1"}\n'
        '{"Path":"github.com/golang/snappy","Version":"v0.0.0-20180518054509-2e65f85255db","Indirect":true}\n'
    )

    def test_parses_and_builds_deterministic_cyclonedx_15(self):
        modules = mod.parse_go_list_modules(self.SAMPLE_STREAM)
        digest = "a" * 64
        sbom1 = mod.build_cyclonedx_sbom(
            modules,
            binary_name="aperod-node-linux-amd64",
            binary_sha256=digest,
            go_version="go1.26.12",
            release_version="v0.1.2",
        )
        sbom2 = mod.build_cyclonedx_sbom(
            list(reversed(modules)),
            binary_name="aperod-node-linux-amd64",
            binary_sha256=digest,
            go_version="go1.26.12",
            release_version="v0.1.2",
        )
        self.assertEqual(json.dumps(sbom1), json.dumps(sbom2))
        self.assertEqual(sbom1["bomFormat"], "CycloneDX")
        self.assertEqual(sbom1["specVersion"], "1.5")
        self.assertEqual(sbom1["metadata"]["component"]["hashes"][0]["content"], digest)
        names = [c["name"] for c in sbom1["components"]]
        self.assertEqual(
            names,
            [
                "filippo.io/edwards25519",
                "github.com/golang/snappy",
                "golang.org/x/net",
            ],
        )
        self.assertEqual(
            sbom1["components"][2]["purl"],
            "pkg:golang/golang.org/x/net@v0.64.0",
        )
        self.assertEqual(
            sbom1["components"][1]["properties"],
            [{"name": "go:indirect", "value": "true"}],
        )

    def test_fails_closed_on_empty_modules_or_bad_digest(self):
        with self.assertRaises(ValueError):
            mod.build_cyclonedx_sbom(
                [],
                binary_name="aperod-node",
                binary_sha256="a" * 64,
                go_version="go1.26.12",
                release_version="v0.1.2",
            )
        modules = mod.parse_go_list_modules(self.SAMPLE_STREAM)
        with self.assertRaises(ValueError):
            mod.build_cyclonedx_sbom(
                modules,
                binary_name="aperod-node",
                binary_sha256="short",
                go_version="go1.26.12",
                release_version="v0.1.2",
            )


if __name__ == "__main__":
    unittest.main()
