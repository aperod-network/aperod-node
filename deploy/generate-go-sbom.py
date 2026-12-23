#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM for a Go module and built binary."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_go_list_modules(raw: str) -> list[dict]:
    """Parse concatenated JSON objects emitted by `go list -m -json all`."""
    decoder = json.JSONDecoder()
    modules = []
    idx = 0
    n = len(raw)
    while idx < n:
        while idx < n and raw[idx].isspace():
            idx += 1
        if idx >= n:
            break
        obj, end = decoder.raw_decode(raw, idx)
        if not isinstance(obj, dict) or not obj.get("Path"):
            raise ValueError("Invalid Go module JSON entry")
        modules.append(obj)
        idx = end
    return modules


def build_purl(mod_path: str, version: str) -> str:
    encoded_path = quote(mod_path, safe="/")
    encoded_ver = quote(version, safe="")
    return f"pkg:golang/{encoded_path}@{encoded_ver}"


def build_cyclonedx_sbom(
    modules: list[dict],
    *,
    binary_name: str,
    binary_sha256: str,
    go_version: str,
    release_version: str,
) -> dict:
    if not modules:
        raise ValueError("No Go modules found; refusing to emit empty SBOM")
    if len(binary_sha256) != 64:
        raise ValueError("binary_sha256 must be a 64-char hex digest")

    main_mod = next((m for m in modules if m.get("Main")), modules[0])
    main_path = main_mod["Path"]
    main_ver = release_version or main_mod.get("Version") or "0.0.0-devel"

    components = []
    seen = set()
    for mod in sorted(modules, key=lambda m: (m.get("Path", ""), m.get("Version", ""))):
        if mod.get("Main"):
            continue
        effective = mod.get("Replace") or mod
        path = effective.get("Path", "")
        version = effective.get("Version", "")
        if not path or not version:
            continue
        key = (path, version)
        if key in seen:
            continue
        seen.add(key)
        comp = {
            "type": "library",
            "bom-ref": build_purl(path, version),
            "name": path,
            "version": version,
            "purl": build_purl(path, version),
            "scope": "required",
        }
        if mod.get("Indirect"):
            comp["properties"] = [{"name": "go:indirect", "value": "true"}]
        components.append(comp)

    if not components:
        raise ValueError("SBOM contains zero external dependency components")

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": build_purl(main_path, main_ver),
                "name": binary_name,
                "version": main_ver,
                "purl": build_purl(main_path, main_ver),
                "hashes": [{"alg": "SHA-256", "content": binary_sha256}],
                "properties": [
                    {"name": "go:module", "value": main_path},
                    {"name": "go:toolchain", "value": go_version},
                ],
            }
        },
        "components": components,
        "dependencies": [
            {
                "ref": build_purl(main_path, main_ver),
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module-dir", type=Path, required=True, help="Go module directory (contains go.mod)")
    parser.add_argument("--binary", type=Path, required=True, help="Built executable to bind via SHA-256")
    parser.add_argument("--output", type=Path, required=True, help="Output CycloneDX JSON path")
    parser.add_argument("--release-version", default="", help="Optional release tag/version (e.g. v0.1.2)")
    args = parser.parse_args()

    if not (args.module_dir / "go.mod").is_file():
        raise SystemExit(f"go.mod not found in {args.module_dir}")
    if not args.binary.is_file():
        raise SystemExit(f"binary not found: {args.binary}")

    raw_mods = subprocess.check_output(
        ["go", "list", "-m", "-json", "all"],
        cwd=args.module_dir,
        text=True,
    )
    go_ver = subprocess.check_output(
        ["go", "env", "GOVERSION"],
        cwd=args.module_dir,
        text=True,
    ).strip()

    modules = parse_go_list_modules(raw_mods)
    sbom = build_cyclonedx_sbom(
        modules,
        binary_name=args.binary.name,
        binary_sha256=sha256_file(args.binary),
        go_version=go_ver,
        release_version=args.release_version,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"SBOM written: {args.output} ({len(sbom['components'])} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
