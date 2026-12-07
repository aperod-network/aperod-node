#!/usr/bin/env python3
"""Install an independently authenticated Mainnet bundle as a non-signing node.

This tool does not download a release, activate a fork, lock collateral, enable
validator signing, or prove rewards. All trust pins must come from an
independently verified release announcement, not from the downloaded payload.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys

DESTINATION = Path("/var/lib/aperod")
UNIT = Path("/etc/systemd/system/aperod-node.service")
LINKS = {name: Path("/usr/local/bin") / name for name in ("aperod-node", "aperod")}
RESERVE_BYTES = 8 * 1024**3
MEMORY_BUDGET = 7 * 1024**3
OS_MEMORY_RESERVE = 512 * 1024**2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def protected_path(path, directory=False):
    require(path.is_absolute() and path.resolve() == path, "Use absolute paths without symlinks")
    info = path.lstat()
    require(info.st_uid == 0 and not info.st_mode & 0o022, "Input must be root-owned and not group/other-writable")
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),
            "Input must be a regular file or the expected directory")
    for parent in path.parents:
        p = parent.lstat()
        require(p.st_uid == 0 and (not p.st_mode & 0o022 or p.st_mode & stat.S_ISVTX),
                "Input has an unsafe parent directory")
    return info


def endpoint(text):
    host, separator, port = text.rpartition(":")
    require(separator and port.isascii() and port.isdecimal() and str(int(port)) == port,
            "API requires a canonical literal-loopback endpoint")
    host = host.removeprefix("[").removesuffix("]")
    require(ipaddress.ip_address(host).is_loopback and 1 <= int(port) <= 65535,
            "API must remain on loopback")
    return text


def memory_capacity():
    measured = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, separator, value = line.partition(":")
        if separator and key in ("MemTotal", "MemAvailable"):
            fields = value.split()
            require(len(fields) == 2 and fields[1] == "kB", "Unsupported memory measurement")
            measured[key] = int(fields[0]) * 1024
    require(measured.get("MemTotal", 0) >= MEMORY_BUDGET + OS_MEMORY_RESERVE
            and measured.get("MemAvailable", 0) >= MEMORY_BUDGET,
            "Insufficient measured RAM for the selected 7 GiB node budget and OS reserve")


def installation_profile(path, api_listen):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate profile field")
            result[key] = value
        return result
    # JSON is a YAML subset accepted by the native loader. Require that subset
    # for this installer so no additional YAML parser or textual rewriting is
    # needed when adding the new host's own local API credential.
    require(path.stat().st_size <= 1024**2, "Installation profile is oversized")
    try:
        profile = json.loads(path.read_text(), object_pairs_hook=unique_pairs)
    except (json.JSONDecodeError, UnicodeError) as error:
        raise ValueError("This installer requires config/node.yaml in JSON-compatible YAML syntax") from error
    require(isinstance(profile, dict), "Invalid installation profile")
    consensus, api = profile.get("consensus"), profile.get("api")
    require(isinstance(consensus, dict) and isinstance(api, dict), "Missing installation profile sections")
    require(profile.get("network") == "mainnet" and profile.get("data_dir") == "state/mainnet"
            and consensus.get("non_validator") is True, "Installation must explicitly disable signing on Mainnet")
    require(not any(consensus.get(name) for name in ("validator_key", "view_key", "reward_address")),
            "Installation cannot copy producer credentials or a reward destination")
    require(api.get("enabled") is True and api.get("listen_addr") == api_listen and not api.get("key"),
            "Installation requires the pinned loopback API without a copied credential")
    return profile


def protected_tree(root):
    """Reject links and mutable inputs before invoking the offline verifier."""
    protected_path(root, directory=True)
    total = 0
    files = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            protected_path(Path(current) / name, directory=True)
        for name in names:
            info = protected_path(Path(current) / name)
            require(info.st_nlink == 1, "Hard-linked payload files are not supported")
            total += info.st_size
            files += 1
            require(files <= 30000, "Release exceeds the bounded file count")
    require(files > 0 and 0 < total <= 64 * 1024**3, "Invalid release size")
    return total


def service_text():
    return """[Unit]
Description=Aperod Mainnet node (initial non-signing installation)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=aperod
Group=aperod
WorkingDirectory=/var/lib/aperod
ExecStart=/var/lib/aperod/bin/aperod-node --config /var/lib/aperod/config/runtime-node.yaml
Restart=on-failure
RestartSec=30
TimeoutStopSec=900
KillSignal=SIGTERM
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=/var/lib/aperod/state/mainnet
UnsetEnvironment=APEROD_DATA_DIR APEROD_LOG_LEVEL APEROD_P2P_ADDR APEROD_VALIDATOR_KEY APEROD_REWARD_ADDRESS
MemoryMax=7G
MemorySwapMax=0
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""


def command(argv, timeout=60, cwd=None):
    # Subprocess output can contain operational data. Keep it private on the
    # operator's server rather than echoing arbitrary bundled-tool output.
    result = subprocess.run(argv, capture_output=True, timeout=timeout, check=False, cwd=cwd)
    require(result.returncode == 0, "Required verification or installation command failed")
    return result.stdout


def exclusive_write(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def fresh_host():
    for path in (DESTINATION, UNIT, Path("/etc/aperod"), *LINKS.values()):
        require(not os.path.lexists(path), "Existing Aperod installation/configuration must not be overwritten")
    # Include distro units and unit drop-ins, not only /etc's main unit file.
    raw = command(["systemctl", "show", "aperod-node.service", "-p", "LoadState",
                   "-p", "MainPID", "-p", "DropInPaths"])
    rows = dict(line.split("=", 1) for line in raw.decode().splitlines() if "=" in line)
    require(rows.get("LoadState") == "not-found" and rows.get("MainPID") == "0"
            and not rows.get("DropInPaths"), "An existing node service or override was found")
    try:
        pwd.getpwnam("aperod")
    except KeyError:
        pass
    else:
        raise ValueError("Existing aperod account requires a reviewed update, not a fresh install")
    for process in Path("/proc").iterdir():
        if process.name.isdecimal():
            try:
                require((process / "comm").read_text().strip() not in ("aperod-node", "aperod"),
                        "An Aperod process is already running")
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("payload", "manifest", "verifier", "source-commit", "verifier-sha256",
                 "node-sha256", "cli-sha256", "authority-fork-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--avm-activation-height", required=True, type=int)
    parser.add_argument("--api-listen", default="127.0.0.1:8545")
    parser.add_argument("--install", action="store_true", help="create a fresh installation, initially stopped")
    parser.add_argument("--start", action="store_true", help="start only the verified non-signing installation")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    require(os.geteuid() == 0, "Run as root")
    require(not args.start or args.install, "--start requires --install")
    require(re.fullmatch(r"[0-9a-f]{40}", args.source_commit), "Provide a full reviewed source commit")
    for name in ("verifier_sha256", "node_sha256", "cli_sha256", "authority_fork_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", getattr(args, name)), "Invalid independently supplied SHA-256")
    require(0 < args.avm_activation_height < 2**64, "Invalid AVM activation height")
    endpoint(args.api_listen)
    payload, manifest, verifier = map(Path, (args.payload, args.manifest, args.verifier))
    for path in (manifest, verifier):
        protected_path(path)
        require(not path.is_relative_to(payload), "Manifest and independent verifier must be outside the payload")
    require(digest(verifier) == args.verifier_sha256 and os.access(verifier, os.X_OK),
            "Independent verifier checksum or executable permission mismatch")
    total = protected_tree(payload)
    profile = installation_profile(payload / "config/node.yaml", args.api_listen)
    for name, expected in (("aperod-node", args.node_sha256), ("aperod", args.cli_sha256)):
        binary = payload / "bin" / name
        protected_path(binary)
        require(os.access(binary, os.X_OK) and digest(binary) == expected, "Pinned binary mismatch")
    fresh_host()
    memory_capacity()
    require(shutil.disk_usage(DESTINATION.parent).free >= total + RESERVE_BYTES,
            "Insufficient space for the installed copy and disk reserve")
    verify_args = [
        str(verifier), "release-preflight", "--payload", str(payload),
        "--manifest", str(manifest), "--source-commit", args.source_commit,
        "--authority-fork-sha256", args.authority_fork_sha256,
        "--avm-activation-height", str(args.avm_activation_height),
        "--validator-install-profile", "--validator-install-api-listen", args.api_listen,
    ]
    command(verify_args, timeout=1800)
    report = {"release_preflight_passed": True, "source_commit": args.source_commit,
              "payload_bytes": total, "installation_performed": False,
              "signing_enabled": False, "validator_admission_verified": False,
              "rewards_verified": False}
    if not args.install:
        print(json.dumps(report))
        return
    fresh_host()
    # Preserve the verified source. Never open it as the running node's state.
    shutil.copytree(payload, DESTINATION, symlinks=False)
    copied_args = list(verify_args)
    copied_args[copied_args.index("--payload") + 1] = str(DESTINATION)
    command(copied_args, timeout=1800)
    command(["useradd", "--system", "--user-group", "--home-dir", "/nonexistent",
             "--shell", "/usr/sbin/nologin", "aperod"])
    account = pwd.getpwnam("aperod")
    state = DESTINATION / "state" / "mainnet"
    for root, dirs, files in os.walk(DESTINATION):
        path = Path(root)
        os.chmod(path, 0o755)
        for name in files:
            member = path / name
            os.chmod(member, 0o555 if member.parent == DESTINATION / "bin" else 0o444)
    for root, dirs, files in os.walk(state):
        os.chown(root, account.pw_uid, account.pw_gid)
        os.chmod(root, 0o700)
        for name in files:
            member = Path(root) / name
            os.chown(member, account.pw_uid, account.pw_gid)
            os.chmod(member, 0o600)
    profile["api"]["key"] = secrets.token_hex(32)
    runtime = DESTINATION / "config/runtime-node.yaml"
    exclusive_write(runtime, (json.dumps(profile, indent=2) + "\n").encode(), 0o600)
    os.chown(runtime, 0, account.pw_gid)
    os.chmod(runtime, 0o640)
    command(["runuser", "-u", "aperod", "--", str(DESTINATION / "bin/aperod-node"),
             "--config", str(runtime), "--validate-config"], cwd=DESTINATION)
    exclusive_write(UNIT, service_text().encode(), 0o644)
    for name, target in LINKS.items():
        os.symlink(str(DESTINATION / "bin" / name), target)
    command(["systemctl", "daemon-reload"])
    report["installation_performed"] = True
    report["service_started"] = False
    report["local_api_credential_generated"] = True
    report["runtime_config_sha256"] = digest(runtime)
    if args.start:
        command(["systemctl", "start", "aperod-node.service"], timeout=60)
        report["service_started"] = True
    # Deliberately do not enable at boot or claim readiness after systemctl start.
    report["boot_enabled"] = False
    print(json.dumps(report))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"result": "refused_or_incomplete", "rewards_verified": False,
                          "reason": str(error) if isinstance(error, ValueError) else type(error).__name__,
                          "inspect_partial_installation_before_retry": True}), file=sys.stderr)
        sys.exit(1)
