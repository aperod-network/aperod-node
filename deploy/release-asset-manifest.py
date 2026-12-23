#!/usr/bin/env python3
"""Write and verify hashes for the public node release metadata bundle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

BINARY_ASSET = "aperod-node-linux-amd64"
BUILDINFO_ASSET = "BUILDINFO.txt"
SBOM_ASSET = "sbom.cdx.json"
VERIFICATION_ASSET = "verification.json"
CHECKSUM_ASSET = "SHA256SUMS"
REQUIRED_ASSETS = frozenset({BINARY_ASSET, BUILDINFO_ASSET, SBOM_ASSET})
CHECKSUM_ASSETS = REQUIRED_ASSETS | {VERIFICATION_ASSET}
SHA256_RE = re.compile(r"[0-9a-f]{64}")
SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]*)$")
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_SHA256SUMS_BYTES = 1024 * 1024


def _validate_directory(directory: Path) -> Path:
    directory = Path(directory)
    try:
        mode = directory.lstat().st_mode
    except OSError:
        raise RuntimeError("Release directory is missing or unsafe") from None
    if not stat.S_ISDIR(mode):
        raise RuntimeError("Release directory is missing or unsafe")
    return directory


def _open_regular_asset(directory: Path, name: str):
    directory = _validate_directory(directory)
    if name not in REQUIRED_ASSETS | {VERIFICATION_ASSET, CHECKSUM_ASSET}:
        raise RuntimeError("Unapproved release asset name")
    path = directory / name
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise RuntimeError(f"Required release asset is missing: {name}") from None
    except OSError:
        raise RuntimeError(f"Release asset is unsafe or unreadable: {name}") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RuntimeError(f"Release asset is unsafe or unreadable: {name}")
    return os.fdopen(fd, "rb")


def _read_asset(directory: Path, name: str, max_bytes: int) -> bytes:
    with _open_regular_asset(directory, name) as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise RuntimeError(f"Release asset exceeds the allowed size: {name}")
    return raw


def _hash_assets(directory: Path, names) -> dict[str, str]:
    hashes = {}
    for name in sorted(names):
        digest = hashlib.sha256()
        with _open_regular_asset(directory, name) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        hashes[name] = digest.hexdigest()
    return hashes


def _write_json_atomically(path: Path, data: dict) -> None:
    fd, temp_name = tempfile.mkstemp(
        prefix=".verification-", suffix=".tmp", dir=path.parent
    )
    temp_path = Path(temp_name)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as stream:
            encoded = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(path.parent, dir_flags)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise RuntimeError("Could not safely write verification.json") from None


def write_verification_manifest(directory: Path) -> dict:
    """Record the exact hashes of the public workflow's required non-manifest assets."""
    directory = _validate_directory(directory)
    output_path = directory / VERIFICATION_ASSET
    try:
        existing_mode = output_path.lstat().st_mode
    except FileNotFoundError:
        existing_mode = None
    except OSError:
        raise RuntimeError("verification.json is unsafe") from None
    if existing_mode is not None and not stat.S_ISREG(existing_mode):
        raise RuntimeError("verification.json is unsafe")

    manifest = {
        "schema_version": 1,
        "assets": _hash_assets(directory, REQUIRED_ASSETS),
    }
    _write_json_atomically(output_path, manifest)
    return manifest


def parse_sha256sums(raw: str) -> dict[str, str]:
    entries = {}
    for line in raw.splitlines():
        if not line:
            continue
        match = SHA256SUM_LINE_RE.fullmatch(line)
        if not match:
            raise RuntimeError("SHA256SUMS contains a malformed entry")
        digest, name = match.groups()
        if name in entries:
            raise RuntimeError(f"SHA256SUMS contains a duplicate entry: {name}")
        entries[name] = digest.lower()
    if not entries:
        raise RuntimeError("SHA256SUMS is empty")
    return entries


def _load_json(directory: Path, name: str) -> dict:
    try:
        raw = _read_asset(directory, name, MAX_JSON_BYTES)
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError(f"{name} is not valid UTF-8 JSON") from None
    if not isinstance(value, dict):
        raise RuntimeError(f"{name} must contain a JSON object")
    return value


def verify_release_asset_manifest(directory: Path) -> dict:
    """Fail closed on missing files, incomplete hashes, or a mismatched checksum list."""
    directory = _validate_directory(directory)
    hashes = _hash_assets(directory, REQUIRED_ASSETS | {VERIFICATION_ASSET})

    verification = _load_json(directory, VERIFICATION_ASSET)
    if set(verification) != {"schema_version", "assets"} or verification.get("schema_version") != 1:
        raise RuntimeError("verification.json has an unsupported or incomplete schema")
    asset_hashes = verification.get("assets")
    if not isinstance(asset_hashes, dict) or set(asset_hashes) != REQUIRED_ASSETS:
        raise RuntimeError("verification.json asset manifest is incomplete or contains unexpected assets")
    for name in sorted(REQUIRED_ASSETS):
        digest = asset_hashes[name]
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise RuntimeError(f"verification.json has an invalid SHA-256 digest for {name}")
        if digest != hashes[name]:
            raise RuntimeError(f"verification.json digest mismatch for {name}")

    sbom = _load_json(directory, SBOM_ASSET)
    if (sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5"
            or not isinstance(sbom.get("components"), list) or not sbom["components"]):
        raise RuntimeError("CycloneDX SBOM is invalid or has no dependency components")
    metadata = sbom.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    component_hashes = component.get("hashes") if isinstance(component, dict) else None
    binary_digests = [
        item.get("content")
        for item in component_hashes if isinstance(item, dict)
        and item.get("alg") == "SHA-256" and isinstance(item.get("content"), str)
    ] if isinstance(component_hashes, list) else []
    if (len(binary_digests) != 1 or not SHA256_RE.fullmatch(binary_digests[0])
            or binary_digests[0] != hashes[BINARY_ASSET]):
        raise RuntimeError("CycloneDX SBOM binary digest does not match the release binary")

    try:
        sums_raw = _read_asset(directory, CHECKSUM_ASSET, MAX_SHA256SUMS_BYTES)
        sums = parse_sha256sums(sums_raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise RuntimeError("SHA256SUMS is not valid UTF-8") from None
    if set(sums) != CHECKSUM_ASSETS:
        raise RuntimeError("SHA256SUMS is incomplete or contains unexpected assets")
    for name in sorted(CHECKSUM_ASSETS):
        if sums[name] != hashes[name]:
            raise RuntimeError(f"SHA256SUMS digest mismatch for {name}")
    return verification


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("dist-release"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write verification.json after building assets")
    mode.add_argument("--verify", action="store_true", help="Validate verification.json and SHA256SUMS")
    args = parser.parse_args()
    try:
        if args.write:
            manifest = write_verification_manifest(args.directory)
            print(f"Recorded {len(manifest['assets'])} release asset hashes.")
        else:
            verify_release_asset_manifest(args.directory)
            print("Release asset manifest verified.")
    except RuntimeError as error:
        parser.exit(1, f"Refused: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
