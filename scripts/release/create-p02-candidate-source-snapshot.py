#!/usr/bin/env python3
"""Create a deterministic P02 engineering-source snapshot with path decisions."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pathlib
import stat
import subprocess
import tarfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROTECTED = {"deploy/worker-activation.env", "deploy/worker-release.env"}
ROOT_SOURCE = {
    ".dockerignore", ".env.example", ".github", ".gitignore", ".npmrc", "AGENTS.md",
    "biome.json", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "tsconfig.base.json",
}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.STDOUT)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_file_hash(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def classify(path: str) -> tuple[str, str]:
    if path in PROTECTED:
        return "EXCLUDE", "protected host configuration; metadata only; contents not read or hashed"
    if path == "docs/phases/phase-02/P02-CONSOLIDATED-ACCEPTANCE-READINESS-001.md":
        return "EXCLUDE", "generated final-readiness report; distributed separately as evidence, not an image build input"
    if path.endswith(".pyc") or "/__pycache__/" in path or path.startswith("__pycache__/"):
        return "EXCLUDE", "generated Python bytecode; not source input"
    if path.startswith(".github/"):
        return "INCLUDE", "approved CI workflow/build verification input"
    first = path.split("/", 1)[0]
    if first in {"apps", "db", "packages"}:
        return "INCLUDE", "approved P02 application, domain schema, migration, or contract source"
    if first == "scripts":
        return "INCLUDE", "build, migration, verification, packaging, test, or benchmark tooling"
    if first == "tests":
        return "INCLUDE", "candidate verification source"
    if first in {"docs", "recovery-review"}:
        return "INCLUDE", "governance, architecture, acceptance, or historical review reference; not by itself an approval"
    if first == "deploy":
        return "INCLUDE", "candidate deployment/control source; protected environment files are excluded separately"
    if first in {"Containerfile", "Containerfile.dockerignore", "Containerfile.e2e", "Containerfile.test",
                 "Containerfile.test.dockerignore", "docker-compose.yml", "docker-compose.integration.yml"}:
        return "INCLUDE", "image/build/development test context definition"
    if path.startswith("Containerfile.p00-") or path.startswith("docker-compose.p00-"):
        return "INCLUDE", "P00-only security-acceptance test context used in candidate source verification"
    if path in ROOT_SOURCE:
        return "INCLUDE", "repository build, package, lint, workspace, or governance input"
    return "REVIEW", "no approved source-snapshot classification rule matches this path"


def status_snapshot() -> dict[str, Any]:
    return {
        "branch": git("branch", "--show-current").decode().strip(),
        "head": git("rev-parse", "HEAD").decode().strip(),
        "headTree": git("rev-parse", "HEAD^{tree}").decode().strip(),
        "sourceDateEpoch": int(git("show", "-s", "--format=%ct", "HEAD").decode().strip()),
        "statusPorcelainSha256": sha(git("status", "--porcelain=v1", "-z", "--untracked-files=all")),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    output_dir = pathlib.Path(args.output_dir).resolve()
    if output_dir == ROOT or ROOT in output_dir.parents:
        raise SystemExit("output directory must be outside the checkout")
    output_dir.mkdir(parents=True, exist_ok=True)

    before = status_snapshot()
    tracked = {p for p in git("ls-files", "-z").decode().split("\0") if p}
    untracked = {p for p in git("ls-files", "--others", "--exclude-standard", "-z").decode().split("\0") if p}
    inventory = sorted(tracked | untracked)
    decisions: list[dict[str, Any]] = []
    included: list[tuple[str, pathlib.Path, os.stat_result, str, str]] = []
    review: list[str] = []
    for rel in inventory:
        path = ROOT / rel
        entry_stat = os.lstat(path)
        decision, reason = classify(rel)
        record: dict[str, Any] = {
            "path": rel,
            "decision": decision,
            "reason": reason,
            "gitStatus": "tracked" if rel in tracked else "untracked",
            "mode": oct(stat.S_IMODE(entry_stat.st_mode)),
            "type": "symlink" if stat.S_ISLNK(entry_stat.st_mode) else "regular" if stat.S_ISREG(entry_stat.st_mode) else "unsupported",
            "sha256": None,
            "symlinkTarget": None,
        }
        if rel in PROTECTED:
            record["size"] = entry_stat.st_size
            decisions.append(record)
            continue
        if decision == "REVIEW":
            review.append(rel)
            decisions.append(record)
            continue
        if decision == "EXCLUDE":
            decisions.append(record)
            continue
        if stat.S_ISLNK(entry_stat.st_mode):
            target = os.readlink(path)
            resolved = (path.parent / target).resolve()
            if os.path.commonpath([str(ROOT), str(resolved)]) != str(ROOT):
                raise SystemExit(f"source symlink escapes checkout: {rel}")
            record["symlinkTarget"] = target
            record["sha256"] = sha(target.encode())
            included.append((rel, path, entry_stat, target, record["sha256"]))
        elif stat.S_ISREG(entry_stat.st_mode):
            record["sha256"] = safe_file_hash(path)
            included.append((rel, path, entry_stat, "", record["sha256"]))
        else:
            record["decision"] = "REVIEW"
            record["reason"] = "unsupported filesystem entry"
            review.append(rel)
        decisions.append(record)

    if review:
        raise SystemExit("unresolved REVIEW source paths: " + ", ".join(review))

    archive_path = output_dir / "p02-engineering-source-snapshot.tar"
    with tarfile.open(archive_path, "w", format=tarfile.PAX_FORMAT) as archive:
        for rel, path, entry_stat, target, expected_hash in included:
            info = tarfile.TarInfo(rel)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = stat.S_IMODE(entry_stat.st_mode)
            if target:
                if os.readlink(path) != target or sha(target.encode()) != expected_hash:
                    raise SystemExit(f"source symlink changed while snapshotting: {rel}")
                info.type = tarfile.SYMTYPE
                info.linkname = target
                archive.addfile(info)
            else:
                contents = path.read_bytes()
                if sha(contents) != expected_hash:
                    raise SystemExit(f"source file changed while snapshotting: {rel}")
                info.size = len(contents)
                archive.addfile(info, io.BytesIO(contents))

    after = status_snapshot()
    if before != after:
        raise SystemExit("checkout changed while source snapshot was being captured")
    manifest = {
        "schema": "fibermap-p02-source-input-decisions/v1",
        "identityClass": "UNSIGNED ENGINEERING CANDIDATE; NOT A FORMAL SOURCE FREEZE",
        "releaseEligible": False,
        "source": before,
        "sourceInventoryCount": len(inventory),
        "includeCount": len(included),
        "excludeCount": sum(1 for item in decisions if item["decision"] == "EXCLUDE"),
        "reviewCount": 0,
        "ignoredInputPolicy": "Git-ignored content (including node_modules, dist, local secrets and generated artifacts) is not enumerated or included; runtime dependencies are resolved from pnpm-lock.yaml in the recorded isolated build.",
        "decisions": decisions,
        "snapshot": {
            "path": archive_path.name,
            "sha256": safe_file_hash(archive_path),
            "size": archive_path.stat().st_size,
        },
    }
    manifest_path = output_dir / "p02-engineering-source-manifest.json"
    manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    manifest_path.write_bytes(manifest_bytes)
    print(json.dumps({
        "snapshot": str(archive_path),
        "snapshotSha256": manifest["snapshot"]["sha256"],
        "manifest": str(manifest_path),
        "manifestSha256": sha(manifest_bytes),
        "sourceInventoryCount": len(inventory),
        "included": len(included),
        "excluded": manifest["excludeCount"],
        "review": 0,
        "checkoutUnchanged": before == after,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
