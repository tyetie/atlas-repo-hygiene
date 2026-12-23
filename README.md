# atlas-repo-hygiene

Lightweight Python guardrails that catch homelab opsec leaks and Docker Compose hardening regressions **before** they enter git history or ship to a host.

---

## Why Homelab Opsec Checks Belong in Pre-Commit and CI

Homelab repositories blur the line between infrastructure code and personal operational data. A single rushed commit routinely leaks:

- **Webhook URLs & API tokens** (Discord, Slack, Teams, Telegram, Tailscale auth keys, JWTs, private keys) that stay exposed in git history even after a follow-up revert.
- **Internal network topology** (RFC1918 addresses like `192.168.x.x` / `10.x.x.x`, CGNAT/Tailscale `100.64.0.0/10` IPs, and `*.ts.net` tailnet domains) that turn a public portfolio repo into a reconnaissance map.
- **Docker Compose hardening drift** (`:latest` or untagged database images that silently break migrations, missing restart policies that leave services down after reboots, and missing `no-new-privileges:true` that widen container privilege escalation paths).

Enforcing checks at **both** layers gives defense in depth:

| Layer | Role | Trade-off |
| --- | --- | --- |
| **Pre-commit (local)** | Fast feedback on staged files *before* a commit exists | Can be bypassed with `--no-verify` or missing local hooks |
| **CI (GitHub Actions)** | Non-bypassable merge gate combining `guard`, `pytest`, `bandit`, and `trivy` | Runs after a commit is pushed |

Running the same scanner locally and in CI stops accidental leaks early while guaranteeing clean PRs and main-branch history even when a local hook is skipped.

---

## Check Flow

```mermaid
flowchart LR
    A["Developer edits repo or Compose file"] --> B["Pre-commit hooks"]
    B --> C{"Local checks pass?"}
    C -- "No" --> D["Fix leak / Compose issue before commit"]
    D --> A
    C -- "Yes" --> E["Push / Open Pull Request"]
    E --> CI

    subgraph CI["GitHub Actions CI"]
        direction TB
        G["pytest + guard self-check"]
        H["bandit -r guard -ll"]
        I["trivy fs (vuln + secret)"]
    end

    CI --> J{"All gates pass?"}
    J -- "No" --> K["Block merge & surface redacted findings"]
    J -- "Yes" --> L["Merge to main"]
```

---

## What It Checks

### Secrets & Topology Scanner (`guard/secrets_scan.py`)

| Rule ID | Severity | Detects |
| --- | --- | --- |
| `webhook-url` | `high` | Discord, Slack, Microsoft Teams, Telegram bot API, and generic secret `/webhook[s]/...` URLs |
| `secret-token` | `high` | GitHub, Slack, AWS (`AKIA`/`ASIA`), `sk-...`, Tailscale (`tskey-*`), JWTs, and hardcoded token/key assignments |
| `private-key` | `high` | PEM/OpenSSH/PGP private key headers |
| `rfc1918-ip` | `medium` | Private IPv4 literals in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| `cgnat-ip` | `medium` | CGNAT / Tailscale IPv4 literals in `100.64.0.0/10` |
| `tailnet-domain` | `medium` | Tailscale MagicDNS hostnames (`*.ts.net`) |

Sensitive values (`webhook-url`, `secret-token`, `private-key`) are **redacted** in output so logs and JSON reports never echo full credentials.

### Docker Compose Linter (`guard/compose_lint.py`)

| Rule ID | Severity | Detects |
| --- | --- | --- |
| `compose-db-latest` | `high` | Database images (e.g., `postgres`, `mariadb`, `redis`, `mongo`, `mysql`) using `:latest` or omitting a tag/digest |
| `compose-missing-restart` | `medium` | Services missing a restart policy or set to `"no"` (accepts `deploy.restart_policy.condition`) |
| `compose-missing-no-new-privileges` | `medium` | Services missing `security_opt: ["no-new-privileges:true"]` |
| `compose-invalid-yaml` | `high` | Unparseable Compose YAML files |

---

## CLI Usage

Requires Python 3.10+ and `PyYAML` (plus `pytest` and `bandit` for testing/SAST).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pyyaml pytest bandit
```

### Standard vs. `--strict` Mode

- **Standard mode** (default): exits `1` only on `high` severity findings; `medium`/`low` findings print as warnings (exit `0`).
- **`--strict` mode**: exits `1` on **any** finding regardless of severity.
- Missing `--path` or `--allowlist` file exits `2`.

```bash
# Scan the guard package strictly (human-readable output)
python3 -m guard.cli --path guard --strict

# Scan multiple paths in one invocation
python3 -m guard.cli --path guard --path fixtures/clean_compose.yml --strict

# Emit machine-readable JSON for CI or dashboards
python3 -m guard.cli --path fixtures/clean_compose.yml --strict --json

# Fail on medium/high findings in a non-compliant fixture
python3 -m guard.cli --path fixtures/bad_compose.yml --strict --json

# Apply an external allowlist file
python3 -m guard.cli --path . --strict --allowlist .guard-allowlist
```

### Example `--json` Output

Running `python3 -m guard.cli --path fixtures/bad_compose.yml --strict --json` exits with status `1` and prints:

```json
{
  "paths": [
    "fixtures/bad_compose.yml"
  ],
  "strict": true,
  "summary": {
    "total": 9,
    "high": 3,
    "medium": 6,
    "low": 0,
    "failed": true
  },
  "findings": [
    {
      "rule_id": "compose-missing-no-new-privileges",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 4,
      "message": "Service 'db' is missing 'security_opt: [\"no-new-privileges:true\"]'",
      "match": "service:db"
    },
    {
      "rule_id": "compose-missing-restart",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 4,
      "message": "Service 'db' is missing a restart policy",
      "match": "service:db"
    },
    {
      "rule_id": "compose-db-latest",
      "severity": "high",
      "file": "fixtures/bad_compose.yml",
      "line": 5,
      "message": "Database service 'db' uses ':latest' tag",
      "match": "postgres:latest"
    },
    {
      "rule_id": "rfc1918-ip",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 8,
      "message": "Private RFC1918 IPv4 address leak detected",
      "match": "192.168.10.42"
    },
    {
      "rule_id": "rfc1918-ip",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 9,
      "message": "Private RFC1918 IPv4 address leak detected",
      "match": "10.20.30.40"
    },
    {
      "rule_id": "cgnat-ip",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 10,
      "message": "CGNAT/Tailscale IPv4 address leak detected",
      "match": "100.64.12.34"
    },
    {
      "rule_id": "tailnet-domain",
      "severity": "medium",
      "file": "fixtures/bad_compose.yml",
      "line": 11,
      "message": "Tailscale tailnet domain (*.ts.net) leak detected",
      "match": "atlas-node.tail12345.ts.net"
    },
    {
      "rule_id": "webhook-url",
      "severity": "high",
      "file": "fixtures/bad_compose.yml",
      "line": 12,
      "message": "Potential webhook URL detected",
      "match": "https:...0000"
    },
    {
      "rule_id": "secret-token",
      "severity": "high",
      "file": "fixtures/bad_compose.yml",
      "line": 13,
      "message": "Potential hardcoded token or API key assignment detected",
      "match": "synthe...cdef"
    }
  ]
}
```

### Allowlist & Inline Suppressions

1. **Allowlist file** (`--allowlist path/to/file`): blank lines and `#` comments are ignored. Supports exact/substring matches, shell globs (`*.example.ts.net`), and regular expressions (`regex:100\.64\.5\.\d+`).
2. **Inline comments**: suppress a line with `# guard: allow` or scope suppression to specific rules with `# guard: allow=rfc1918-ip,tailnet-domain`.

---

## Testing the Fixtures & Running Security Checks

The repository ships two sanitized fixtures:

- `fixtures/bad_compose.yml` — intentionally non-compliant (uses synthetic placeholders that trip `guard` without tripping Trivy's secret database).
- `fixtures/clean_compose.yml` — compliant reference stack using pinned image tags, `restart: unless-stopped`, `no-new-privileges:true`, `cap_drop: ["ALL"]`, `read_only: true`, healthchecks, and `${VAR:?required}` placeholders.

Run the full verification suite locally:

```bash
# 1. Pytest suite (asserts bad fixtures fail, clean fixtures pass, boundary & allowlist tests)
pytest -v

# 2. Direct CLI checks against both fixtures
python3 -m guard.cli --path fixtures/clean_compose.yml --strict --json
python3 -m guard.cli --path fixtures/bad_compose.yml --strict --json   # expected exit code: 1

# 3. Bandit SAST on guard/
bandit -r guard -ll

# 4. Trivy filesystem & secret scan (matches CI)
trivy fs --scanners vuln,secret --severity HIGH,CRITICAL --exit-code 1 --skip-dirs .venv .
```

To enable the local pre-commit hooks:

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml   # pytest, guard self-check, bandit, and trivy CI jobs
├── .pre-commit-config.yaml    # pre-commit-hooks, bandit, and local atlas-repo-hygiene hook
├── fixtures/
│   ├── bad_compose.yml        # sanitized failing fixture
│   └── clean_compose.yml      # compliant reference fixture
├── guard/
│   ├── __init__.py            # public package API
│   ├── cli.py                 # --path, --strict, --json, --allowlist CLI
│   ├── compose_lint.py        # Docker Compose hygiene linter
│   └── secrets_scan.py        # webhooks, tokens, RFC1918/CGNAT, tailnet scanner
└── tests/
    └── test_guard.py          # pytest suite for CLI, scanner, linter, and fixtures
```
