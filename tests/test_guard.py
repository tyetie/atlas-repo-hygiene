"""Tests for atlas-repo-hygiene (guard)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from guard.cli import main  # noqa: E402
from guard.compose_lint import lint_compose_file, lint_compose_text  # noqa: E402
from guard.secrets_scan import load_allowlist, scan_text  # noqa: E402

BAD_COMPOSE = REPO_ROOT / "fixtures" / "bad_compose.yml"
CLEAN_COMPOSE = REPO_ROOT / "fixtures" / "clean_compose.yml"


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestFixturesViaCLI:
    def test_bad_compose_fails_strict_and_standard(self, capsys) -> None:
        exit_strict = main(["--path", str(BAD_COMPOSE), "--strict", "--json"])
        out_strict = json.loads(capsys.readouterr().out)
        assert exit_strict == 1
        assert out_strict["strict"] is True
        assert out_strict["summary"]["failed"] is True
        rules = {item["rule_id"] for item in out_strict["findings"]}
        assert {
            "webhook-url",
            "secret-token",
            "rfc1918-ip",
            "cgnat-ip",
            "tailnet-domain",
            "compose-db-latest",
            "compose-missing-restart",
            "compose-missing-no-new-privileges",
        }.issubset(rules)

        exit_std = main(["--path", str(BAD_COMPOSE), "--json"])
        out_std = json.loads(capsys.readouterr().out)
        assert exit_std == 1
        assert out_std["summary"]["failed"] is True

    def test_bad_compose_redacts_secrets_in_output(self, capsys) -> None:
        exit_code = main(["--path", str(BAD_COMPOSE), "--strict", "--json"])
        raw = capsys.readouterr().out
        assert exit_code == 1
        assert "synthetic_placeholder_webhook_token_0000" not in raw
        assert "synthetic_test_token_value_1234567890abcdef" not in raw

    def test_clean_compose_passes_strict_and_standard(self, capsys) -> None:
        exit_strict = main(["--path", str(CLEAN_COMPOSE), "--strict", "--json"])
        out_strict = json.loads(capsys.readouterr().out)
        assert exit_strict == 0
        assert out_strict["summary"]["total"] == 0
        assert out_strict["summary"]["failed"] is False
        assert out_strict["findings"] == []

        exit_std = main(["--path", str(CLEAN_COMPOSE)])
        text_out = capsys.readouterr().out
        assert exit_std == 0
        assert "PASSED" in text_out

    def test_medium_only_finding_passes_standard_and_fails_strict(
        self, tmp_path: Path, capsys
    ) -> None:
        sample = tmp_path / "note.txt"
        sample.write_text("gateway=192.168.50.1\n", encoding="utf-8")

        assert main(["--path", str(sample)]) == 0
        assert "PASSED" in capsys.readouterr().out

        assert main(["--path", str(sample), "--strict"]) == 1
        assert "FAILED" in capsys.readouterr().out

    def test_missing_path_returns_exit_2(self, tmp_path: Path, capsys) -> None:
        missing = tmp_path / "does_not_exist.yml"
        assert main(["--path", str(missing)]) == 2
        assert "does not exist" in capsys.readouterr().err

    def test_cli_allowlist_file_suppresses_matches(self, tmp_path: Path, capsys) -> None:
        target = tmp_path / "config.env.example"
        target.write_text(
            "HOST=192.168.10.5\nNODE=dev.tail99999.ts.net\n",
            encoding="utf-8",
        )
        allow = tmp_path / "allowlist.txt"
        allow.write_text(
            "# Approved test entries\n192.168.10.5\n*.tail99999.ts.net\n",
            encoding="utf-8",
        )
        assert main(["--path", str(target), "--allowlist", str(allow), "--strict"]) == 0
        assert "PASSED" in capsys.readouterr().out


class TestSecretsScan:
    def test_detects_webhook_urls(self) -> None:
        slack_url = "https://hooks.slack.com/services/T000TEST0/B000TEST0/" + ("x" * 24)
        discord_url = "https://discord.com/api/webhooks/123456789012345678/" + ("a" * 30)
        teams_url = "https://contoso.webhook.office.com/webhookb2/abc123/IncomingWebhook/def456"
        tg_url = "https://api.telegram.org/bot123456789:" + ("B" * 24)

        for url in (slack_url, discord_url, teams_url, tg_url):
            findings = scan_text(f"WEBHOOK={url}\n")
            assert "webhook-url" in _rule_ids(findings), f"Missed webhook: {url}"

    def test_detects_tokens_and_private_key_headers(self) -> None:
        # Construct synthetic token shapes dynamically to avoid static scanner noise.
        gh_tok = "ghp_" + ("A" * 24)
        slack_tok = "xoxb-" + "123456-789012-abcdef"
        aws_key = "AKIA" + "0123456789ABCDEF"
        ts_key = "tskey-auth-" + "synthetic123456"
        api_key = "sk-proj-" + ("z" * 24)
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0." + ("S" * 20)
        priv_hdr = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
        generic = "API_KEY=synthetic_key_value_0123456789abcdef"

        for sample in (gh_tok, slack_tok, aws_key, ts_key, api_key, jwt_tok, priv_hdr, generic):
            findings = scan_text(sample + "\n")
            assert _rule_ids(findings) & {"secret-token", "private-key"}, f"Missed: {sample}"

    def test_env_var_placeholders_not_flagged_as_tokens(self) -> None:
        text = "API_TOKEN=${MY_SECRET_TOKEN_VALUE_HERE}\nSECRET_KEY=$ATLAS_SECRET_KEY\n"
        assert scan_text(text) == []

    def test_rfc1918_and_cgnat_boundaries(self) -> None:
        flagged = [
            ("10.0.0.1", "rfc1918-ip"),
            ("172.16.0.1", "rfc1918-ip"),
            ("172.31.255.254", "rfc1918-ip"),
            ("192.168.1.100", "rfc1918-ip"),
            ("100.64.0.1", "cgnat-ip"),
            ("100.100.100.100", "cgnat-ip"),
            ("100.127.255.254", "cgnat-ip"),
        ]
        for ip, expected_rule in flagged:
            findings = scan_text(f"addr={ip}\n")
            assert expected_rule in _rule_ids(findings), f"Expected {expected_rule} for {ip}"

        ignored = [
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "127.0.0.1",
            "192.0.2.10",
            "8.8.8.8",
            "10.999.0.1",
            "10.0.1.2.3",
        ]
        for ip in ignored:
            assert scan_text(f"addr={ip}\n") == [], f"Unexpected finding for {ip}"

    def test_tailnet_domain_detection(self) -> None:
        assert "tailnet-domain" in _rule_ids(scan_text("host=db.tail1a2b3.ts.net\n"))
        assert "tailnet-domain" in _rule_ids(scan_text("HOST=APP.TAIL1A2B3.TS.NET\n"))
        assert scan_text("host=example.com\nhost=notts.net\n") == []

    def test_allowlist_and_inline_suppression(self, tmp_path: Path) -> None:
        text = "\n".join(
            [
                "a=10.1.2.3",
                "b=node.allowed.ts.net",
                "c=100.64.5.6",
                "d=192.168.1.9  # guard: allow=rfc1918-ip",
                "e=100.64.7.8  # guard: allow",
            ]
        )
        allow_file = tmp_path / "allow.txt"
        allow_file.write_text(
            "\n".join(
                [
                    "# comment",
                    "10.1.2.3",
                    "*.allowed.ts.net",
                    r"regex:100\.64\.5\.\d+",
                ]
            ),
            encoding="utf-8",
        )
        patterns = load_allowlist(allow_file)
        assert scan_text(text, allowlist=patterns) == []

        # Inline rule-scoped comment should NOT suppress other rules on the same line
        partial = "x=100.64.1.1  # guard: allow=rfc1918-ip\n"
        assert "cgnat-ip" in _rule_ids(scan_text(partial))


class TestComposeLint:
    def test_fixture_files(self) -> None:
        bad_rules = _rule_ids(lint_compose_file(BAD_COMPOSE))
        assert {
            "compose-db-latest",
            "compose-missing-restart",
            "compose-missing-no-new-privileges",
        }.issubset(bad_rules)
        assert lint_compose_file(CLEAN_COMPOSE) == []

    def test_untagged_and_latest_db_images_flagged_but_pinned_and_digest_pass(self) -> None:
        compose = """
services:
  untagged_db:
    image: redis
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
  latest_db:
    image: docker.io/library/mariadb:latest
    restart: always
    security_opt:
      - no-new-privileges:true
  pinned_db:
    image: postgres:16.4
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
  digest_db:
    image: mongo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
  app_latest:
    image: nginx:latest
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
"""
        findings = lint_compose_text(compose, file_path="compose.yml")
        flagged_matches = {f.match for f in findings if f.rule_id == "compose-db-latest"}
        assert flagged_matches == {"redis", "docker.io/library/mariadb:latest"}
        assert len(findings) == 2

    def test_restart_policy_and_no_new_privileges_variants(self) -> None:
        compose = """
services:
  bad_restart_no:
    image: alpine:3.20
    restart: "no"
    security_opt:
      - no-new-privileges:false
  good_deploy_restart:
    image: alpine:3.20
    deploy:
      restart_policy:
        condition: on-failure
    security_opt:
      - no-new-privileges:true
"""
        findings = lint_compose_text(compose, file_path="compose.yml")
        assert _rule_ids(findings) == {
            "compose-missing-restart",
            "compose-missing-no-new-privileges",
        }
        assert all("bad_restart_no" in f.message for f in findings)

    def test_invalid_yaml_reports_finding(self) -> None:
        findings = lint_compose_text("services: [\n", file_path="broken.yml")
        assert len(findings) == 1
        assert findings[0].rule_id == "compose-invalid-yaml"
