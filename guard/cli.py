"""Command-line interface for atlas-repo-hygiene."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from guard.compose_lint import is_compose_filename, lint_compose_file, lint_compose_path
from guard.secrets_scan import Finding, load_allowlist, scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas-repo-hygiene",
        description=(
            "Scan repositories and Docker Compose files for leaked webhooks, "
            "tokens, RFC1918/CGNAT IPs, tailnet domains, and compose hygiene issues."
        ),
    )
    parser.add_argument(
        "--path",
        dest="paths",
        action="append",
        help="File or directory path to scan (repeatable; defaults to '.').",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail (exit 1) on any finding, including medium/low severity warnings.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--allowlist",
        default=None,
        help="Path to an allowlist file with patterns to ignore.",
    )
    return parser


def _should_lint_single_file(path: Path) -> bool:
    if is_compose_filename(path):
        return True
    if path.suffix.lower() not in {".yml", ".yaml"}:
        return False
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    return "\nservices:" in f"\n{content}"


def _evaluate_failure(findings: Sequence[Finding], strict: bool) -> bool:
    if strict:
        return len(findings) > 0
    return any(f.severity == "high" for f in findings)


def _format_text(findings: Sequence[Finding], strict: bool, failed: bool) -> str:
    lines: list[str] = []
    for finding in findings:
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} "
            f"{finding.file}:{finding.line} - {finding.message} ({finding.match})"
        )
    high_count = sum(1 for f in findings if f.severity == "high")
    medium_count = sum(1 for f in findings if f.severity == "medium")
    low_count = sum(1 for f in findings if f.severity == "low")
    status = "FAILED" if failed else "PASSED"
    mode = "strict" if strict else "standard"
    lines.append(
        f"Summary ({mode}): {status} - {len(findings)} finding(s) "
        f"(high={high_count}, medium={medium_count}, low={low_count})"
    )
    return "\n".join(lines)


def _format_json(
    paths: Sequence[str],
    findings: Sequence[Finding],
    strict: bool,
    failed: bool,
) -> str:
    payload = {
        "paths": list(paths),
        "strict": strict,
        "summary": {
            "total": len(findings),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
            "failed": failed,
        },
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the atlas-repo-hygiene CLI and return an exit status code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    paths: list[str] = args.paths if args.paths else ["."]

    allowlist: list[str] = []
    if args.allowlist:
        allowlist_path = Path(args.allowlist)
        if not allowlist_path.is_file():
            print(f"Error: allowlist file not found: {args.allowlist}", file=sys.stderr)
            return 2
        allowlist = load_allowlist(allowlist_path)

    findings: list[Finding] = []
    for raw_path in paths:
        target = Path(raw_path)
        if not target.exists():
            print(f"Error: path does not exist: {raw_path}", file=sys.stderr)
            return 2
        findings.extend(scan_path(target, allowlist=allowlist))
        if target.is_file():
            if _should_lint_single_file(target):
                findings.extend(lint_compose_file(target))
        else:
            findings.extend(lint_compose_path(target))

    findings.sort(key=lambda f: (f.file, f.line, f.rule_id, f.match))
    failed = _evaluate_failure(findings, strict=args.strict)

    if args.as_json:
        print(_format_json(paths, findings, strict=args.strict, failed=failed))
    else:
        print(_format_text(findings, strict=args.strict, failed=failed))

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
