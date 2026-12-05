#!/usr/bin/env python3
"""Build an unsigned P02 engineering image only from a fixed source snapshot."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import tarfile
import uuid


def run(command: list[str], env: dict[str, str]) -> str:
    return subprocess.check_output(command, env=env, text=True, stderr=subprocess.STDOUT).strip()


def digest(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_source_snapshot(source_root: pathlib.Path, manifest: dict, archive_path: pathlib.Path) -> None:
    expected = {
        item["path"]: item
        for item in manifest.get("decisions", [])
        if item.get("decision") == "INCLUDE"
    }
    for relative in expected:
        parts = pathlib.PurePosixPath(relative).parts
        if pathlib.PurePosixPath(relative).is_absolute() or ".." in parts or "." in parts:
            raise SystemExit(f"unsafe source path in manifest: {relative}")
    protected = {"deploy/worker-activation.env", "deploy/worker-release.env"}
    for path in protected:
        item = next((entry for entry in manifest.get("decisions", []) if entry.get("path") == path), None)
        if not item or item.get("decision") != "EXCLUDE" or item.get("sha256") is not None:
            raise SystemExit(f"protected source exclusion proof is invalid: {path}")

    with tarfile.open(archive_path, "r:*") as archive:
        members = {member.name: member for member in archive.getmembers()}
        if set(members) & protected:
            raise SystemExit("source archive contains a protected deployment configuration path")
        if set(members) != set(expected):
            raise SystemExit("source archive paths do not match the source decision manifest")
        for relative, item in expected.items():
            member = members[relative]
            expected_mode = int(item["mode"], 8)
            if stat.S_IMODE(member.mode) != expected_mode:
                raise SystemExit(f"source archive mode differs from manifest: {relative}")
            if item.get("type") == "symlink":
                if not member.issym() or member.linkname != item.get("symlinkTarget"):
                    raise SystemExit(f"source archive symlink differs from manifest: {relative}")
                if pathlib.PurePosixPath(member.linkname).is_absolute():
                    raise SystemExit(f"source archive symlink is absolute: {relative}")
                actual_hash = hashlib.sha256(member.linkname.encode()).hexdigest()
            elif item.get("type") == "regular":
                if not member.isfile():
                    raise SystemExit(f"source archive file type differs from manifest: {relative}")
                actual_hash = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
            else:
                raise SystemExit(f"unsupported source manifest entry: {relative}")
            if actual_hash != item.get("sha256"):
                raise SystemExit(f"source archive file hash differs from manifest: {relative}")

    if source_root.is_symlink() or not source_root.is_dir():
        raise SystemExit("extracted source root is not a regular directory")
    actual_paths: set[str] = set()
    for current, directories, filenames in os.walk(source_root, topdown=True, followlinks=False):
        current_path = pathlib.Path(current)
        for name in list(directories):
            path = current_path / name
            if path.is_symlink():
                directories.remove(name)
                filenames.append(name)
        for name in filenames:
            actual_paths.add((current_path / name).relative_to(source_root).as_posix())
    if actual_paths != set(expected):
        raise SystemExit("extracted source root paths do not match the source decision manifest")

    for relative, item in expected.items():
        path = source_root / pathlib.PurePosixPath(relative)
        metadata = path.lstat()
        if stat.S_IMODE(metadata.st_mode) != int(item["mode"], 8):
            raise SystemExit(f"extracted source mode differs from manifest: {relative}")
        if item.get("type") == "symlink":
            if not path.is_symlink() or os.readlink(path) != item.get("symlinkTarget"):
                raise SystemExit(f"extracted source symlink differs from manifest: {relative}")
            resolved = (path.parent / os.readlink(path)).resolve()
            if os.path.commonpath([str(source_root), str(resolved)]) != str(source_root):
                raise SystemExit(f"extracted source symlink escapes the source root: {relative}")
            data = os.readlink(path).encode()
        else:
            if not stat.S_ISREG(metadata.st_mode):
                raise SystemExit(f"extracted source type differs from manifest: {relative}")
            data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != item.get("sha256"):
            raise SystemExit(f"extracted source file hash differs from manifest: {relative}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--source-manifest", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--builder", required=True)
    args = parser.parse_args()

    source_root = pathlib.Path(args.source_root).resolve()
    manifest_path = pathlib.Path(args.source_manifest).resolve()
    output_dir = pathlib.Path(args.output_dir).resolve()
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema") != "fibermap-p02-source-input-decisions/v1" or manifest.get("reviewCount") != 0:
        raise SystemExit("source manifest schema/review decisions are not acceptable for candidate build")
    if manifest.get("identityClass") != "UNSIGNED ENGINEERING CANDIDATE; NOT A FORMAL SOURCE FREEZE":
        raise SystemExit("refusing source identity not explicitly classified as engineering-only")
    archive_path = manifest_path.parent / manifest["snapshot"]["path"]
    if digest(archive_path) != manifest["snapshot"]["sha256"]:
        raise SystemExit("source snapshot archive digest differs from the manifest")
    verify_source_snapshot(source_root, manifest, archive_path)
    if source_root == pathlib.Path("/") or not (source_root / "Containerfile").is_file():
        raise SystemExit("isolated source root is invalid")
    if not (source_root / "db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql").is_file():
        raise SystemExit("isolated candidate source lacks migration 042")
    source_date_epoch = manifest.get("source", {}).get("sourceDateEpoch")
    if not isinstance(source_date_epoch, int) or source_date_epoch < 0:
        raise SystemExit("source manifest does not contain a valid reproducible-build epoch")

    output_dir.mkdir(parents=True, exist_ok=True)
    invocation = str(uuid.uuid4())
    tag = f"fibermap:p02-g3-eng-{invocation[:12]}"
    docker_config = os.environ.get("DOCKER_CONFIG", str(pathlib.Path.home() / ".docker"))
    command_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(pathlib.Path.home()),
        "DOCKER_CONFIG": docker_config,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    context = run(["docker", "context", "show"], command_env)
    clean_env = {
        **command_env,
        "DOCKER_CONTEXT": context,
    }
    client_server = run(["docker", "version", "--format", "{{.Client.Version}}|{{.Server.Version}}"], clean_env)
    builder = run(["docker", "buildx", "inspect", args.builder, "--bootstrap"], clean_env)
    buildx_version = run(["docker", "buildx", "version"], clean_env)
    driver_match = re.search(r"^Driver:\s*(.+)$", builder, re.MULTILINE)
    driver_image_match = re.search(r'\bimage="([^"]+)"', builder)
    if not driver_match:
        raise SystemExit("buildx inspection does not identify the builder driver")
    if driver_match.group(1) == "docker-container" and not driver_image_match:
        raise SystemExit("container builder image is not recorded in buildx inspection")
    output_image = output_dir / "candidate-image.docker.tar"
    metadata_path = output_dir / "buildx-metadata.json"
    log_path = output_dir / "candidate-image-build.log"
    command = [
        "docker", "buildx", "build", "--builder", args.builder,
        "--progress=plain", "--no-cache",
        "--platform", "linux/amd64", "--file", str(source_root / "Containerfile"),
        "--tag", tag,
        "--build-arg", f"FIM_SOURCE_MANIFEST_SHA256={digest(manifest_path)}",
        "--build-arg", f"SOURCE_DATE_EPOCH={source_date_epoch}",
        "--provenance=false", "--sbom=false", "--metadata-file", str(metadata_path),
        "--output", f"type=docker,name={tag},dest={output_image},rewrite-timestamp=true",
        str(source_root),
    ]
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with log_path.open("wb") as log:
        completed = subprocess.run(command, cwd=source_root, env=clean_env, stdout=log, stderr=subprocess.STDOUT)
    finished = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if completed.returncode != 0:
        raise SystemExit(f"candidate build failed with exit {completed.returncode}; preserve {log_path}")
    load_command = ["docker", "image", "load", "--input", str(output_image)]
    subprocess.run(load_command, cwd=source_root, env=clean_env, check=True)
    metadata = json.loads(metadata_path.read_text())
    image_config_id = run(
        ["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
        clean_env,
    )
    expected_config_digest = metadata.get("containerimage.config.digest")
    if image_config_id != expected_config_digest:
        raise SystemExit("loaded Docker archive config digest differs from build metadata")
    record = {
        "schema": "fibermap-p02-engineering-build-record/v1",
        "status": "UNSIGNED_ENGINEERING_CANDIDATE_NOT_A_RELEASE",
        "invocationId": invocation,
        "startedOn": started,
        "finishedOn": finished,
        "source": {
            "sourceArchiveSha256": manifest["snapshot"]["sha256"],
            "sourceManifestSha256": digest(manifest_path),
            "sourceRoot": str(source_root),
            "gitHead": manifest["source"]["head"],
            "gitTree": manifest["source"]["headTree"],
            "worktreeClean": False,
            "migration042Included": True,
            "sourceDateEpoch": source_date_epoch,
        },
        "builder": {
            "dockerClientServerVersions": client_server,
            "buildxVersion": buildx_version,
            "buildxInspect": builder,
            "driver": driver_match.group(1),
            "builderName": args.builder,
            "builderImage": driver_image_match.group(1) if driver_image_match else None,
            "dockerContext": clean_env["DOCKER_CONTEXT"],
        },
        "build": {
            "platform": "linux/amd64",
            "tag": tag,
            "command": command,
            "dockerLoadCommand": load_command,
            "containerImageConfigDigest": image_config_id,
            "sourceDateEpoch": source_date_epoch,
            "environmentPolicy": "clean allowlist: PATH, HOME, DOCKER_CONFIG, DOCKER_CONTEXT, LANG, LC_ALL; fixed source-date epoch; no inherited build args or proxy variables",
            "baseImage": "node:24.22.3-trixie-slim@sha256:60587baa7c895cf438d44f691e4ac8248b36c13b26be77332f874bebb3a64201",
            "lockfileSha256": digest(source_root / "pnpm-lock.yaml"),
            "containerfileSha256": digest(source_root / "Containerfile"),
            "containerfileDockerignoreSha256": digest(source_root / "Containerfile.dockerignore"),
            "buildLog": log_path.name,
            "buildLogSha256": digest(log_path),
            "buildxMetadata": metadata_path.name,
            "buildxMetadataSha256": digest(metadata_path),
            "dockerArchive": output_image.name,
            "dockerArchiveSha256": digest(output_image),
        },
        "releaseEligible": False,
        "signed": False,
    }
    record_path = output_dir / "build-record.json"
    record_path.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    print(json.dumps({
        "result": "PASS_ENGINEERING_CANDIDATE_BUILT",
        "invocationId": invocation,
        "imageArchive": str(output_image),
        "imageArchiveSha256": record["build"]["dockerArchiveSha256"],
        "record": str(record_path),
        "recordSha256": digest(record_path),
        "tag": tag,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
