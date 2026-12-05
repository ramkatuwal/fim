"""Shared fixed Docker/Compose invocation context for helper and systemd wrapper."""

from __future__ import annotations

import re
import json
import grp
import os
import stat
from pathlib import Path
from typing import Sequence


DOCKER = "/usr/bin/docker"
DOCKER_ENDPOINT = "unix:///run/docker.sock"
DOCKER_SOCKET = Path("/run/docker.sock")
DOCKER_IDENTITY_FILE = Path("/etc/fibermap/docker-daemon.json")
DOCKER_CONFIG_DIR = Path("/etc/fibermap/docker-cli")
COMPOSE_PROJECT = "fibermap"
COMPOSE_PROFILE = "delivery-worker"
MIGRATION_PROFILE = "migration"

COMPOSE_ENV_KEYS = frozenset(
    {
        "POSTGRES_ADMIN_PASSWORD",
        "FIM_MIGRATOR_PASSWORD",
        "FIM_API_PASSWORD",
        "FIM_WORKER_PASSWORD",
        "KEYCLOAK_DB_PASSWORD",
        "FIM_MIGRATION_DATABASE_URL",
        "KC_BOOTSTRAP_ADMIN_USERNAME",
        "KC_BOOTSTRAP_ADMIN_PASSWORD",
        "KEYCLOAK_BIND",
        "KEYCLOAK_CONTAINER_PORT",
        "FIM_DATABASE_URL",
        "SESSION_HMAC_KEY",
        "OIDC_STATE_ENCRYPTION_KEY",
        "OIDC_ISSUER",
        "OIDC_CLIENT_ID",
        "OIDC_REDIRECT_URI",
        "OIDC_POST_LOGOUT_REDIRECT_URI",
        "APP_BASE_URL",
        "FIM_PLATFORM_AUDIT_SCOPE_ID",
        "ALLOW_INSECURE_OIDC_HTTP",
        "API_BIND",
        "FIM_WORKER_DATABASE_URL",
    }
)
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


class ComposeContextError(RuntimeError):
    pass


def execution_environment(paths: object | None = None) -> dict[str, str]:
    """Return the only environment allowed for Docker and Compose child processes."""
    docker_config = DOCKER_CONFIG_DIR if paths is None else Path(getattr(paths, "docker_config"))
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/root",
        "DOCKER_CONFIG": str(docker_config),
        "COMPOSE_DISABLE_ENV_FILE": "1",
    }


def docker_argv(args: Sequence[str]) -> list[str]:
    """Select the enrolled local daemon explicitly; never inherit a Docker context."""
    return [DOCKER, "--host", DOCKER_ENDPOINT, *args]


def compose_argv(paths: object, args: Sequence[str], *, profile: str = COMPOSE_PROFILE) -> list[str]:
    """Build the fixed Compose argv used by preflight, deployment and systemd."""
    project_root = Path(getattr(paths, "compose_root"))
    return docker_argv(
        [
            "compose",
            "--project-name",
            COMPOSE_PROJECT,
            "--project-directory",
            str(project_root),
            "--env-file",
            str(getattr(paths, "compose_env")),
            "--env-file",
            str(getattr(paths, "worker_release_env")),
            "--env-file",
            str(getattr(paths, "activation_file")),
            "--profile",
            profile,
            "-f",
            str(getattr(paths, "compose_file")),
            *args,
        ]
    )


def verify_docker_endpoint(paths: object, runner) -> dict[str, object]:
    """Require the pre-enrolled local Docker daemon identity before privileged use."""
    socket_path = Path(getattr(paths, "docker_socket"))
    identity_path = Path(getattr(paths, "docker_daemon_identity"))
    docker_config = Path(getattr(paths, "docker_config"))
    if socket_path != DOCKER_SOCKET or identity_path != DOCKER_IDENTITY_FILE or docker_config != DOCKER_CONFIG_DIR:
        raise ComposeContextError("Docker execution paths differ from the fixed host configuration")
    config_stat = docker_config.lstat()
    if (
        not stat.S_ISDIR(config_stat.st_mode)
        or config_stat.st_uid != 0
        or stat.S_IMODE(config_stat.st_mode) != 0o700
    ):
        raise ComposeContextError("Docker CLI config directory has unsafe owner, type or mode")
    try:
        with os.scandir(docker_config) as entries:
            if next(entries, None) is not None:
                raise ComposeContextError("Docker CLI config directory must remain empty")
    except OSError as error:
        raise ComposeContextError("Docker CLI config directory is unavailable") from error
    socket_stat = socket_path.lstat()
    if (
        not stat.S_ISSOCK(socket_stat.st_mode)
        or socket_stat.st_uid != 0
        or stat.S_IMODE(socket_stat.st_mode) != 0o660
    ):
        raise ComposeContextError("Docker endpoint socket has unsafe type, owner or mode")
    try:
        docker_gid = grp.getgrnam("docker").gr_gid
    except KeyError as error:
        raise ComposeContextError("trusted local docker host group is unavailable") from error
    try:
        identity_stat = identity_path.lstat()
        if (
            not stat.S_ISREG(identity_stat.st_mode)
            or identity_stat.st_uid != 0
            or identity_stat.st_nlink != 1
            or stat.S_IMODE(identity_stat.st_mode) != 0o600
        ):
            raise ComposeContextError("Docker endpoint identity file has unsafe owner, type, link count or mode")
        enrolled = json.loads(identity_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ComposeContextError("Docker endpoint identity file is unavailable or invalid") from error
    required = {
        "endpoint", "daemonId", "dockerRootDir", "serverVersion", "socketGid",
        "dockerClientVersion", "composeVersion",
    }
    if not isinstance(enrolled, dict) or set(enrolled) != required:
        raise ComposeContextError("Docker endpoint identity has an unexpected schema")
    if (
        enrolled.get("endpoint") != DOCKER_ENDPOINT
        or not isinstance(enrolled.get("daemonId"), str)
        or not enrolled["daemonId"]
        or not isinstance(enrolled.get("dockerRootDir"), str)
        or not enrolled["dockerRootDir"].startswith("/")
        or not isinstance(enrolled.get("serverVersion"), str)
        or not enrolled["serverVersion"]
        or not isinstance(enrolled.get("dockerClientVersion"), str)
        or not enrolled["dockerClientVersion"]
        or not isinstance(enrolled.get("composeVersion"), str)
        or not enrolled["composeVersion"]
        or not isinstance(enrolled.get("socketGid"), int)
        or enrolled["socketGid"] != socket_stat.st_gid
        or socket_stat.st_gid != docker_gid
    ):
        raise ComposeContextError("Docker endpoint identity does not match the fixed local socket")
    observed = runner(
        docker_argv(
            ["info", "--format", "{{.ID}}|{{.DockerRootDir}}|{{.ServerVersion}}"]
        )
    )
    fields = observed.split("|", 2)
    expected_fields = [enrolled["daemonId"], enrolled["dockerRootDir"], enrolled["serverVersion"]]
    if fields != expected_fields:
        raise ComposeContextError("Docker daemon identity differs from the host-enrolled endpoint")
    client_version = runner(docker_argv(["version", "--format", "{{.Client.Version}}"])).strip()
    compose_version = runner(docker_argv(["compose", "version", "--short"])).strip()
    if client_version != enrolled["dockerClientVersion"] or compose_version != enrolled["composeVersion"]:
        raise ComposeContextError("Docker CLI or Compose version differs from the host-enrolled execution context")
    return enrolled


def validate_compose_env_file(path: Path) -> None:
    """Reject unrecognized/reserved interpolation keys without reading values into logs."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ComposeContextError("Compose environment file is unreadable") from error

    seen: set[str] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "\x00" in line or "=" not in line:
            raise ComposeContextError(f"invalid Compose environment assignment at line {line_number}")
        key, _value = line.split("=", 1)
        if not ENV_KEY_RE.fullmatch(key):
            raise ComposeContextError(f"invalid Compose environment key at line {line_number}")
        if key in seen:
            raise ComposeContextError(f"duplicate Compose environment key: {key}")
        if key not in COMPOSE_ENV_KEYS:
            raise ComposeContextError(f"unapproved Compose environment key: {key}")
        seen.add(key)
