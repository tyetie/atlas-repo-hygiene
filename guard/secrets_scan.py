"""Secret, internal network address, and tailnet domain scanner."""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
    }
)

RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),  # guard: allow=rfc1918-ip
    ipaddress.IPv4Network("172.16.0.0/12"),  # guard: allow=rfc1918-ip
    ipaddress.IPv4Network("192.168.0.0/16"),  # guard: allow=rfc1918-ip
)

CGNAT_NETWORK: ipaddress.IPv4Network = ipaddress.IPv4Network(
    "100.64.0.0/10"  # guard: allow=cgnat-ip
)

_ALLOW_COMMENT_RE = re.compile(
    r"#\s*(?:guard|hygiene)\s*:\s*allow(?:=([A-Za-z0-9_.,-]+))?",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")

_TAILNET_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ts\.net\b",
    re.IGNORECASE,
)

_ENV_PLACEHOLDER_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*")

# Tuple of (rule_id, severity, description, compiled_regex, redact_match)
_PATTERN_RULES: tuple[tuple[str, str, str, re.Pattern[str], bool], ...] = (
    (
        "webhook-url",
        "high",
        "Potential webhook URL detected",
        re.compile(
            r"https://(?:"
            r"(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"
            r"|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"
            r"|[A-Za-z0-9.-]+\.(?:webhook\.office\.com|logic\.azure\.com)/(?:webhookb2|workflows)/[^\s\"'<>]+"
            r"|api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_-]{20,}"
            r"|[^\s\"'<>]*/webhooks?/[A-Za-z0-9._-]{16,}"
            r")",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential GitHub token detected",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential Slack token detected",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential AWS access key ID detected",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential API key detected",
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential Tailscale auth/API key detected",
        re.compile(r"\btskey-(?:auth|api|client)-[A-Za-z0-9-]{10,}\b"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential JWT token detected",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        True,
    ),
    (
        "private-key",
        "high",
        "Private key block header detected",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        True,
    ),
    (
        "secret-token",
        "high",
        "Potential hardcoded token or API key assignment detected",
        re.compile(
            r"\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|api[_-]?token|bot[_-]?token)\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{20,})[\"']?",
            re.IGNORECASE,
        ),
        True,
    ),
)

@dataclass(frozen=True)
class Finding:
    """A single hygiene finding emitted by a scanner or linter."""

    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    match: str

    def to_dict(self) -> dict[str, str | int]:
        """Serialize the finding to a JSON-compatible dictionary."""
        return asdict(self)


def redact_value(value: str) -> str:
    """Mask most of a secret value while retaining enough context for triage."""
    cleaned = value.strip()
    if len(cleaned) <= 10:
        return "***"
    return f"{cleaned[:6]}...{cleaned[-4:]}"


def load_allowlist(path: str | Path) -> list[str]:
    """Load allowlist patterns from a text file (blank lines and # comments ignored)."""
    allowlist_path = Path(path)
    patterns: list[str] = []
    for raw_line in allowlist_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_line_allowed(line: str, rule_id: str) -> bool:
    """Return True if an inline guard/hygiene allow comment suppresses rule_id."""
    match = _ALLOW_COMMENT_RE.search(line)
    if not match:
        return False
    rules_spec = match.group(1)
    if not rules_spec:
        return True
    allowed_rules = {item.strip().lower() for item in rules_spec.split(",") if item.strip()}
    return "all" in allowed_rules or rule_id.lower() in allowed_rules


def _matches_allowlist(
    candidate: str,
    line: str,
    allowlist: Sequence[str],
) -> bool:
    """Check whether a candidate value or full line matches any allowlist entry."""
    for entry in allowlist:
        pattern = entry.strip()
        if not pattern:
            continue
        if pattern.startswith("regex:"):
            expr = pattern[len("regex:") :].strip()
            if expr and (re.search(expr, candidate) or re.search(expr, line)):
                return True
        elif any(ch in pattern for ch in "*?["):
            if fnmatch.fnmatch(candidate, pattern) or fnmatch.fnmatch(candidate.lower(), pattern.lower()):
                return True
        else:
            if pattern in candidate or pattern in line:
                return True
    return False


def _is_binary_file(path: Path) -> bool:
    """Heuristic check for binary files using NUL bytes in the first 8 KiB."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def _iter_files(target: Path, ignored_dirs: Iterable[str] = IGNORED_DIRS) -> list[Path]:
    """Return sorted regular files under target, skipping ignored directories."""
    if target.is_file():
        return [target]
    ignored = set(ignored_dirs)
    files: list[Path] = []
    for root, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored)
        root_path = Path(root)
        for filename in sorted(filenames):
            files.append(root_path / filename)
    return files


def scan_text(
    text: str,
    file_path: str = "<memory>",
    allowlist: Sequence[str] | None = None,
) -> list[Finding]:
    """Scan text content for webhooks, tokens, RFC1918/CGNAT IPs, and tailnet domains."""
    patterns = list(allowlist) if allowlist else []
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        # 1. Webhooks, tokens, private keys
        for rule_id, severity, description, regex, should_redact in _PATTERN_RULES:
            if is_line_allowed(line, rule_id):
                continue
            for match in regex.finditer(line):
                raw_value = match.group(1) if match.lastindex else match.group(0)
                if _ENV_PLACEHOLDER_RE.match(raw_value):
                    continue
                if _matches_allowlist(raw_value, line, patterns):
                    continue
                display = redact_value(raw_value) if should_redact else raw_value
                key = (rule_id, line_no, display)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        file=file_path,
                        line=line_no,
                        message=description,
                        match=display,
                    )
                )

        # 2. RFC1918 and CGNAT IPv4 addresses
        for ip_match in _IPV4_RE.finditer(line):
            ip_str = ip_match.group(1)
            try:
                addr = ipaddress.IPv4Address(ip_str)
            except ipaddress.AddressValueError:
                continue

            if any(addr in net for net in RFC1918_NETWORKS):
                rule_id = "rfc1918-ip"
                message = "Private RFC1918 IPv4 address leak detected"
            elif addr in CGNAT_NETWORK:
                rule_id = "cgnat-ip"
                message = "CGNAT/Tailscale IPv4 address leak detected"
            else:
                continue

            if is_line_allowed(line, rule_id):
                continue
            if _matches_allowlist(ip_str, line, patterns):
                continue
            key = (rule_id, line_no, ip_str)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity="medium",
                    file=file_path,
                    line=line_no,
                    message=message,
                    match=ip_str,
                )
            )

        # 3. Tailnet domains (*.ts.net)
        if not is_line_allowed(line, "tailnet-domain"):
            for domain_match in _TAILNET_RE.finditer(line):
                domain = domain_match.group(0)
                if _matches_allowlist(domain, line, patterns):
                    continue
                key = ("tailnet-domain", line_no, domain.lower())
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id="tailnet-domain",
                        severity="medium",
                        file=file_path,
                        line=line_no,
                        message="Tailscale tailnet domain (*.ts.net) leak detected",
                        match=domain,
                    )
                )

    return findings


def scan_file(
    path: str | Path,
    allowlist: Sequence[str] | None = None,
) -> list[Finding]:
    """Scan a single text file for leaks and secrets."""
    file_path = Path(path)
    if _is_binary_file(file_path):
        return []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return scan_text(content, file_path=str(file_path), allowlist=allowlist)


def scan_path(
    target: str | Path,
    allowlist: Sequence[str] | None = None,
    ignored_dirs: Iterable[str] = IGNORED_DIRS,
) -> list[Finding]:
    """Recursively scan a file or directory for leaks and secrets."""
    target_path = Path(target)
    findings: list[Finding] = []
    for file_path in _iter_files(target_path, ignored_dirs=ignored_dirs):
        findings.extend(scan_file(file_path, allowlist=allowlist))
    return findings
