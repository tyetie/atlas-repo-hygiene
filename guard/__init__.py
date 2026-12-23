"""atlas-repo-hygiene: repository secrets scanner and Docker Compose linter."""

from guard.compose_lint import lint_compose_file, lint_compose_path, lint_compose_text
from guard.secrets_scan import (
    Finding,
    load_allowlist,
    scan_file,
    scan_path,
    scan_text,
)

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "__version__",
    "lint_compose_file",
    "lint_compose_path",
    "lint_compose_text",
    "load_allowlist",
    "scan_file",
    "scan_path",
    "scan_text",
]
