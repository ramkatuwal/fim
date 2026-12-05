#!/usr/bin/env python3
"""Read-only P02 scale capacity preflight. It never connects to or writes a database."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import sys
from pathlib import Path

GIB = 1024**3

# Planning coefficients, intentionally conservative and not a substitute for calibration.
TIERS = {
    "strands-1m": {"rows": 1_000_000, "row_bytes": 800, "index_factor": 0.50, "wal_factor": 0.50, "temp_factor": 0.25, "restore_factor": 1.50, "ram_gib": 8},
    "strands-10m": {"rows": 10_000_000, "row_bytes": 800, "index_factor": 0.50, "wal_factor": 0.50, "temp_factor": 0.25, "restore_factor": 1.50, "ram_gib": 24},
    "geometry-5m": {"rows": 5_000_000, "row_bytes": 1_200, "index_factor": 0.75, "wal_factor": 0.50, "temp_factor": 0.25, "restore_factor": 1.50, "ram_gib": 24},
    "claims-50m": {"rows": 50_000_000, "row_bytes": 700, "index_factor": 0.75, "wal_factor": 0.50, "temp_factor": 0.25, "restore_factor": 1.50, "ram_gib": 48},
}


def memory_info() -> dict[str, int | None]:
    values: dict[str, int | None] = {"total_bytes": None, "available_bytes": None}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, raw = line.split(":", 1)
            if key in {"MemTotal", "MemAvailable"}:
                values[{"MemTotal": "total_bytes", "MemAvailable": "available_bytes"}[key]] = int(raw.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    cgroup = Path("/sys/fs/cgroup/memory.max")
    try:
        raw_limit = cgroup.read_text().strip()
        if raw_limit != "max":
            values["cgroup_limit_bytes"] = int(raw_limit)
    except (OSError, ValueError):
        values["cgroup_limit_bytes"] = None
    return values


def estimate(spec: dict[str, int | float]) -> dict[str, int]:
    raw = int(spec["rows"]) * int(spec["row_bytes"])
    indexes = int(raw * float(spec["index_factor"]))
    wal = int(raw * float(spec["wal_factor"]))
    temp = int(raw * float(spec["temp_factor"]))
    restore = int((raw + indexes) * float(spec["restore_factor"]))
    return {"data_bytes": raw, "index_bytes": indexes, "wal_bytes": wal,
            "temp_bytes": temp, "restore_scratch_bytes": restore,
            "peak_scratch_bytes": raw + indexes + wal + temp + restore}


def apply_calibration(path: str | None) -> tuple[dict[str, dict[str, int | float]], dict[str, str] | None]:
    tiers = {name: dict(spec) for name, spec in TIERS.items()}
    if path is None:
        return tiers, None
    calibration_path = Path(path).resolve()
    allowed_root = (Path(__file__).resolve().parent.parent / "artifacts" / "p02-benchmarks").resolve()
    if not calibration_path.is_relative_to(allowed_root):
        raise ValueError("calibration evidence must be under artifacts/p02-benchmarks/")
    payload = calibration_path.read_bytes()
    evidence_sha256 = hashlib.sha256(payload).hexdigest()
    sidecar = calibration_path.with_suffix(calibration_path.suffix + ".sha256")
    sidecar_parts = sidecar.read_text().split() if sidecar.is_file() else []
    if not sidecar_parts or sidecar_parts[0] != evidence_sha256:
        raise ValueError("calibration evidence sidecar is missing or does not match")
    evidence = json.loads(payload)
    if evidence.get("schemaVersion") != 1 or evidence.get("status") != "CALIBRATED":
        raise ValueError("calibration evidence is not a schemaVersion 1 CALIBRATED record")
    if set(evidence.get("coverage", [])) != {"strands", "geometry", "claim_joint"}:
        raise ValueError("calibration evidence must cover strands, geometry, and claim_joint")
    proofs = evidence.get("evidence", {})
    for key in ("generatorManifestSha256", "writeSampleSha256", "ioEvidenceSha256", "recoveryReportSha256", "hostMonitorSha256"):
        if not isinstance(proofs.get(key), str) or len(proofs[key]) != 64:
            raise ValueError(f"calibration evidence is missing a valid {key}")
    mapping = {"strands-1m": "strands", "strands-10m": "strands",
               "geometry-5m": "geometry", "claims-50m": "claim_joint"}
    source_coefficients = evidence.get("coefficients", {})
    for tier_name, family in mapping.items():
        measured = source_coefficients.get(family, {})
        for name in ("row_bytes", "index_factor", "wal_factor", "temp_factor", "restore_factor", "ram_gib"):
            value = measured.get(name)
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"calibration evidence has an invalid {family}.{name}")
            # Calibration may only increase conservative estimator coefficients.
            tiers[tier_name][name] = max(tiers[tier_name][name], value)
    return tiers, {"path": str(calibration_path), "sha256": evidence_sha256,
                   "run_id": str(evidence.get("runId", "")), "status": evidence["status"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default="/opt/FIM", help="filesystem to measure (read-only)")
    parser.add_argument("--tier", choices=["all", *TIERS], default="all")
    parser.add_argument("--reserve-gib", type=float, default=20.0,
                        help="minimum unallocated disk reserve after estimated peak use")
    parser.add_argument("--calibration-evidence", help="verified calibration report under artifacts/p02-benchmarks")
    args = parser.parse_args()

    path = Path(args.path).resolve()
    usage = shutil.disk_usage(path)
    if args.tier == "all":
        # The combined profile uses the largest strand tier, geometry tier, and claims tier.
        selected = {name: TIERS[name] for name in ("strands-10m", "geometry-5m", "claims-50m")}
    elif args.tier == "claims-50m":
        selected = {name: TIERS[name] for name in ("strands-10m", "claims-50m")}
    else:
        selected = {args.tier: TIERS[args.tier]}
    try:
        calibrated_specs, calibration_info = apply_calibration(args.calibration_evidence)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as error:
        parser.error(f"invalid calibration evidence: {error}")
    selected = {name: calibrated_specs[name] for name in selected}
    tiers = {name: {**spec, **estimate(spec)} for name, spec in selected.items()}
    peak = sum(item["peak_scratch_bytes"] for item in tiers.values())
    minimum_free = peak + int(args.reserve_gib * GIB)
    mem = memory_info()
    required_ram = max(int(item["ram_gib"]) for item in tiers.values()) * GIB
    available_ram = mem.get("available_bytes") or 0
    cgroup_limit = mem.get("cgroup_limit_bytes")
    observed_ram = min(available_ram, cgroup_limit) if cgroup_limit else available_ram
    result = {
        "mode": "read-only-preflight; no database connection and no data generation",
        "path": str(path),
        "filesystem": {"total_bytes": usage.total, "used_bytes": usage.used,
                       "available_bytes": usage.free},
        "memory": mem,
        "tiers": tiers,
        "selected_tiers_combined_peak_bytes": peak,
        "required_free_bytes_including_reserve": minimum_free,
        "required_memory_bytes": required_ram,
        "calibration_evidence": calibration_info,
        "calibration_scope": ("storage row-width/index/WAL/temp/restore coefficients; RAM retains existing conservative profile floors"
                              if calibration_info is not None else "uncalibrated planning coefficients"),
        "disk_pass": usage.free >= minimum_free,
        "memory_pass": observed_ram >= required_ram,
        "estimates_are_calibrated": calibration_info is not None,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["disk_pass"] and result["memory_pass"] else 2


if __name__ == "__main__":
    sys.exit(main())
