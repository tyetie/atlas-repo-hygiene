"""Docker Compose hygiene linter."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from guard.secrets_scan import IGNORED_DIRS, Finding, is_line_allowed

DB_IMAGE_NAMES: frozenset[str] = frozenset(
    {
        "postgres",
        "postgresql",
        "postgis",
        "timescaledb",
        "pgvector",
        "pgbouncer",
        "mysql",
        "mariadb",
        "mongo",
        "mongodb",
        "redis",
        "valkey",
        "keydb",
        "cassandra",
        "elasticsearch",
        "opensearch",
        "clickhouse",
        "clickhouse-server",
        "cockroach",
        "cockroachdb",
        "mssql",
        "server",  # handled explicitly when namespace is mssql
        "sqlserver",
        "neo4j",
        "influxdb",
        "surrealdb",
        "qdrant",
        "chromadb",
        "couchdb",
        "rethinkdb",
        "etcd",
    }
)

_DB_QUALIFIED_NAMES: frozenset[str] = frozenset({"mssql/server"})
_NON_DB_NAMES: frozenset[str] = frozenset({"server"})

_COMPOSE_FILENAME_RE = re.compile(
    r"^(?:docker-compose(?:[._-].+)?|compose(?:[._-].+)?|.+_compose)\.(?:ya?ml)$",
    re.IGNORECASE,
)

_ENV_DEFAULT_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]+)\}$")


def is_compose_filename(path: str | Path) -> bool:
    """Return True if path matches standard Docker Compose filename conventions."""
    return bool(_COMPOSE_FILENAME_RE.match(Path(path).name))


def _parse_image_ref(image: str) -> tuple[str, str | None, str | None]:
    """Split a container image reference into (repository, tag, digest)."""
    raw = image.strip()
    env_default = _ENV_DEFAULT_RE.match(raw)
    if env_default:
        raw = env_default.group(1).strip()

    digest: str | None = None
    if "@" in raw:
        raw, digest = raw.split("@", 1)

    last_segment = raw.rsplit("/", 1)[-1]
    if ":" in last_segment:
        repo, tag = raw.rsplit(":", 1)
    else:
        repo, tag = raw, None

    return repo.strip().lower(), (tag.strip() if tag else None), digest


def _is_db_image(repository: str) -> bool:
    """Return True if the normalized image repository refers to a database."""
    if not repository or repository.startswith("${"):
        return False
    parts = repository.split("/")
    basename = parts[-1]
    if len(parts) >= 2 and "/".join(parts[-2:]) in _DB_QUALIFIED_NAMES:
        return True
    if basename in _NON_DB_NAMES:
        return False
    return basename in DB_IMAGE_NAMES


def _find_service_line(lines: list[str], service_name: str, key: str | None = None) -> int:
    """Locate approximate 1-indexed line number for a service or one of its keys."""
    in_services = False
    services_indent = 0
    service_re = re.compile(rf"^(\s*){re.escape(service_name)}\s*:")
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*:") if key else None
    service_line = 0
    service_indent: int | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if not in_services:
            if stripped == "services:" or stripped.startswith("services: "):
                in_services = True
                services_indent = indent
            continue

        if service_line and indent <= (service_indent or 0):
            return service_line

        if not service_line:
            if indent <= services_indent:
                in_services = False
                continue
            if service_re.match(line):
                service_line = idx
                service_indent = indent
                if key_re is None:
                    return idx
        elif key_re and key_re.match(line):
            return idx

    return service_line or 1


def _has_restart_policy(service_cfg: dict[str, Any]) -> bool:
    """Return True when a valid non-'no' restart policy is configured."""
    restart = service_cfg.get("restart")
    if isinstance(restart, str) and restart.strip().lower() not in {"", "no", "false"}:
        return True
    if isinstance(restart, bool):
        return False

    deploy = service_cfg.get("deploy")
    if isinstance(deploy, dict):
        rp = deploy.get("restart_policy")
        if isinstance(rp, dict):
            condition = rp.get("condition")
            if isinstance(condition, str) and condition.strip().lower() not in {"", "none"}:
                return True
    return False


def _has_no_new_privileges(service_cfg: dict[str, Any]) -> bool:
    """Return True when security_opt explicitly enables no-new-privileges:true."""
    security_opt = service_cfg.get("security_opt")
    if not isinstance(security_opt, list):
        return False
    for opt in security_opt:
        if not isinstance(opt, str):
            continue
        normalized = "".join(opt.split()).lower()
        if normalized == "no-new-privileges:true":
            return True
    return False


def lint_compose_text(text: str, file_path: str = "<memory>") -> list[Finding]:
    """Lint Docker Compose YAML text for image, restart, and privilege hygiene."""
    findings: list[Finding] = []
    lines = text.splitlines()

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [
            Finding(
                rule_id="compose-invalid-yaml",
                severity="high",
                file=file_path,
                line=1,
                message=f"Failed to parse YAML: {exc}",
                match="<yaml>",
            )
        ]

    if not isinstance(data, dict):
        return findings

    services = data.get("services")
    if not isinstance(services, dict):
        return findings

    for service_name, service_cfg in services.items():
        if not isinstance(service_cfg, dict):
            continue

        svc_line = _find_service_line(lines, str(service_name))
        svc_line_text = lines[svc_line - 1] if 1 <= svc_line <= len(lines) else ""

        # 1. Check :latest (or implicit untagged :latest) on DB images
        image = service_cfg.get("image")
        if isinstance(image, str) and image.strip():
            img_line = _find_service_line(lines, str(service_name), "image")
            img_line_text = lines[img_line - 1] if 1 <= img_line <= len(lines) else ""
            if not (
                is_line_allowed(svc_line_text, "compose-db-latest")
                or is_line_allowed(img_line_text, "compose-db-latest")
            ):
                repo, tag, digest = _parse_image_ref(image)
                if _is_db_image(repo) and digest is None and (tag is None or tag.lower() == "latest"):
                    reason = (
                        "uses ':latest' tag"
                        if tag and tag.lower() == "latest"
                        else "omits an explicit version tag (implicitly ':latest')"
                    )
                    findings.append(
                        Finding(
                            rule_id="compose-db-latest",
                            severity="high",
                            file=file_path,
                            line=img_line,
                            message=f"Database service '{service_name}' {reason}",
                            match=image.strip(),
                        )
                    )

        # 2. Check restart policy
        if not _has_restart_policy(service_cfg):
            restart_line = (
                _find_service_line(lines, str(service_name), "restart")
                if "restart" in service_cfg
                else svc_line
            )
            restart_line_text = (
                lines[restart_line - 1] if 1 <= restart_line <= len(lines) else ""
            )
            if not (
                is_line_allowed(svc_line_text, "compose-missing-restart")
                or is_line_allowed(restart_line_text, "compose-missing-restart")
            ):
                findings.append(
                    Finding(
                        rule_id="compose-missing-restart",
                        severity="medium",
                        file=file_path,
                        line=restart_line,
                        message=f"Service '{service_name}' is missing a restart policy",
                        match=f"service:{service_name}",
                    )
                )

        # 3. Check security_opt no-new-privileges:true
        if not _has_no_new_privileges(service_cfg):
            sec_line = (
                _find_service_line(lines, str(service_name), "security_opt")
                if "security_opt" in service_cfg
                else svc_line
            )
            sec_line_text = lines[sec_line - 1] if 1 <= sec_line <= len(lines) else ""
            if not (
                is_line_allowed(svc_line_text, "compose-missing-no-new-privileges")
                or is_line_allowed(sec_line_text, "compose-missing-no-new-privileges")
            ):
                findings.append(
                    Finding(
                        rule_id="compose-missing-no-new-privileges",
                        severity="medium",
                        file=file_path,
                        line=sec_line,
                        message=(
                            f"Service '{service_name}' is missing "
                            "'security_opt: [\"no-new-privileges:true\"]'"
                        ),
                        match=f"service:{service_name}",
                    )
                )

    return findings


def lint_compose_file(path: str | Path) -> list[Finding]:
    """Lint a single Docker Compose YAML file."""
    file_path = Path(path)
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [
            Finding(
                rule_id="compose-read-error",
                severity="high",
                file=str(file_path),
                line=1,
                message=f"Unable to read compose file: {exc}",
                match=str(file_path),
            )
        ]
    return lint_compose_text(content, file_path=str(file_path))


def lint_compose_path(
    target: str | Path,
    ignored_dirs: Iterable[str] = IGNORED_DIRS,
) -> list[Finding]:
    """Lint a single compose file or recursively lint compose files in a directory."""
    target_path = Path(target)
    if target_path.is_file():
        return lint_compose_file(target_path)

    ignored = set(ignored_dirs)
    findings: list[Finding] = []
    for root, dirnames, filenames in os.walk(target_path):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored)
        root_path = Path(root)
        for filename in sorted(filenames):
            candidate = root_path / filename
            if is_compose_filename(candidate):
                findings.extend(lint_compose_file(candidate))
    return findings
