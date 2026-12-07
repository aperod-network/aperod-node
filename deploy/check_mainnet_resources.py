#!/usr/bin/env python3
"""Read-only capacity check for the selected Mainnet installation envelope.

Passing this check does NOT authenticate a release, install a node, prove
synchronization, admit a validator, or verify any reward. The memory envelope
is a deployment safety budget, not a measured universal hardware minimum.
"""
import argparse
import json
import os
from pathlib import Path

MIB = 1024 ** 2
GIB = 1024 ** 3
MEMORY_BUDGET = 7 * GIB
OS_MEMORY_RESERVE = 512 * MIB
DISK_RESERVE = 8 * GIB


def assess(memory, available_disk, payload_bytes, copies=1):
    """Evaluate supplied measurements without changing the host."""
    if not isinstance(payload_bytes, int) or isinstance(payload_bytes, bool) or payload_bytes <= 0:
        raise ValueError("provide the actual positive unpacked payload size")
    if not isinstance(copies, int) or isinstance(copies, bool) or not 1 <= copies <= 3:
        raise ValueError("staging copies must be from 1 to 3")
    required_disk = payload_bytes * copies + DISK_RESERVE
    reasons = []
    unknown = []
    total = memory.get("MemTotal")
    available = memory.get("MemAvailable")
    for name, value in (("MemTotal", total), ("MemAvailable", available), ("available_disk", available_disk)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            unknown.append(name)
    if total is not None and "MemTotal" not in unknown and total < MEMORY_BUDGET + OS_MEMORY_RESERVE:
        reasons.append("physical_memory_below_selected_envelope")
    if available is not None and "MemAvailable" not in unknown and available < MEMORY_BUDGET:
        reasons.append("available_memory_below_selected_envelope")
    if "available_disk" not in unknown and available_disk < required_disk:
        reasons.append("disk_cannot_hold_staging_copy_and_reserve")
    return {
        "operation": "read_only_resource_check",
        "status": "resources_unknown" if unknown else "resources_insufficient" if reasons else "within_selected_resource_envelope",
        "measurements": {"memory_bytes": memory, "available_disk_bytes": available_disk},
        "selected_envelope": {
            "memory_budget_bytes": MEMORY_BUDGET,
            "os_memory_reserve_bytes": OS_MEMORY_RESERVE,
            "unpacked_payload_bytes": payload_bytes,
            "additional_staging_copies": copies,
            "required_free_disk_bytes": required_disk,
            "disk_reserve_bytes": DISK_RESERVE,
            "universal_hardware_minimum_verified": False,
        },
        "insufficient": reasons,
        "unavailable_measurements": unknown,
        "installation_performed": False,
        "synchronization_verified": False,
        "validator_admission_verified": False,
        "rewards_verified": False,
    }


def read_memory():
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, separator, raw = line.partition(":")
        if separator and name in ("MemTotal", "MemAvailable"):
            fields = raw.split()
            if len(fields) != 2 or fields[1] != "kB":
                raise ValueError("unsupported memory measurement units")
            memory[name] = int(fields[0]) * 1024
    return memory


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--required-payload-bytes", required=True, type=int,
                        help="measured unpacked authenticated release size, not archive size")
    parser.add_argument("--target-parent", default="/var/lib",
                        help="existing directory on the intended installation filesystem")
    parser.add_argument("--additional-staging-copies", type=int, default=1,
                        help="copies not already included in current filesystem usage")
    args = parser.parse_args(argv)
    target = Path(args.target_parent)
    if not target.is_dir():
        parser.error("target parent must already exist; this command creates no directories")
    try:
        filesystem = os.statvfs(target)
        report = assess(read_memory(), filesystem.f_bavail * filesystem.f_frsize,
                        args.required_payload_bytes, args.additional_staging_copies)
    except (OSError, ValueError):
        print(json.dumps({"operation": "read_only_resource_check", "status": "measurement_failed",
                          "installation_performed": False}))
        return 2
    report["target_parent"] = str(target.resolve())
    print(json.dumps(report))
    return 0 if report["status"] == "within_selected_resource_envelope" else 2


if __name__ == "__main__":
    raise SystemExit(main())
