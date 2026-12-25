from __future__ import annotations

from pathlib import Path

from vetlock.checks.secrets import check_config_secrets
from vetlock.models import ServerConfig, Severity


def _make_cfg(
    *,
    env: dict[str, str] | None = None,
    args: tuple[str, ...] = (),
    url: str | None = None,
    headers: dict[str, str] | None = None,
) -> ServerConfig:
    return ServerConfig(
        client="cursor",
        name="demo",
        source=Path(".cursor/mcp.json"),
        command="npx",
        args=args,
        env=env or {},
        url=url,
        headers=headers or {},
    )


def test_known_token_in_env_args_headers_url_vl001() -> None:
    gh_token = "ghp_" + "a" * 36
    openai_token = "sk-proj-" + "b" * 24
    bearer_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    url_pass = "SuperSecretPostgresPass99"

    cfg = _make_cfg(
        env={"GITHUB_TOKEN": gh_token},
        args=("--api-key", openai_token),
        headers={"Authorization": f"Bearer {bearer_secret}"},
        url=f"https://dbuser:{url_pass}@mcp.example.com/sse",
    )

    findings = check_config_secrets(cfg)

    assert len(findings) == 4
    assert all(f.rule_id == "VL001" for f in findings)
    assert all(f.severity == Severity.HIGH for f in findings)
    assert all(f.target_key == "cursor:demo" for f in findings)
    assert all(f.source == Path(".cursor/mcp.json") for f in findings)

    evidences = [f.evidence for f in findings]
    assert "ghp_…" in evidences
    assert "sk-p…" in evidences
    assert "Bearer eyJh…" in evidences
    assert "://dbuser:…@" in evidences


def test_env_references_ignored() -> None:
    cfg = _make_cfg(
        env={
            "GITHUB_TOKEN": "${GITHUB_TOKEN}",
            "API_KEY": "${env:API_KEY}",
            "MY_TOKEN": "$MY_TOKEN",
            "WIN_TOKEN": "%TOKEN%",
            "OP_SECRET": "op://vault/item",
            "VAULT_SECRET": "vault:secret/data",
            "LONG_BRACE_TOKEN": "${MY_LONG_GITHUB_TOKEN}",
            "LONG_DOLLAR_TOKEN": "$MY_LONG_GITHUB_TOKEN_VALUE",
            "LONG_PCT_TOKEN": "%MY_LONG_SECRET_TOKEN%",
            "LONG_ENV_REF": "env:MY_LONG_SECRET_TOKEN",
            "LONG_OP_REF": "op://Production Vault/My Item/credential",
            "LONG_VAULT_REF": "vault:secret/data/prod/api_key",
        }
    )

    assert check_config_secrets(cfg) == []


def test_generic_secret_env_key_vl002() -> None:
    cfg = _make_cfg(env={"API_KEY": "a" * 20})

    findings = check_config_secrets(cfg)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "VL002"
    assert finding.severity == Severity.MEDIUM
    assert finding.target_key == "cursor:demo"
    assert finding.source == Path(".cursor/mcp.json")
    assert finding.evidence == "API_KEY=aaaa…"


def test_generic_secret_env_key_variants_and_length_threshold() -> None:
    cfg = _make_cfg(
        env={
            "access_token": "t" * 16,
            "CLIENT_SECRET": "s" * 16,
            "db_password": "p" * 16,
            "sudo_passwd": "w" * 16,
            "github_pat": "g" * 16,
            "aws_credential": "c" * 16,
            "SHORT_API_KEY": "x" * 15,
        }
    )

    findings = check_config_secrets(cfg)

    assert len(findings) == 6
    assert all(f.rule_id == "VL002" for f in findings)
    assert all(f.severity == Severity.MEDIUM for f in findings)
    evidences = {f.evidence for f in findings}
    assert evidences == {
        "access_token=tttt…",
        "CLIENT_SECRET=ssss…",
        "db_password=pppp…",
        "sudo_passwd=wwww…",
        "github_pat=gggg…",
        "aws_credential=cccc…",
    }


def test_raw_secret_never_in_finding() -> None:
    raw_gh = "ghp_" + "Z9x8C7v6B5n4M3l2K1j0H9g8F7d6S5a4P3o2"
    raw_generic = "RawGenericSecretValue123456"
    raw_bearer = "BearerSecretTokenValue123456"
    raw_url_pass = "RawUrlPasswordValue123456"

    cfg = _make_cfg(
        env={
            "GH_TOKEN": raw_gh,
            "CUSTOM_SECRET": raw_generic,
        },
        headers={"Authorization": f"Bearer {raw_bearer}"},
        url=f"https://alice:{raw_url_pass}@example.com/mcp",
    )

    findings = check_config_secrets(cfg)
    assert len(findings) == 4

    for finding in findings:
        for secret in (raw_gh, raw_generic, raw_bearer, raw_url_pass):
            assert secret not in finding.message
            assert secret not in finding.evidence
        assert "Z9x8C7" not in finding.message
        assert "Z9x8C7" not in finding.evidence
        assert "SecretValue123456" not in finding.evidence
        assert "SecretTokenValue123456" not in finding.evidence
        assert "PasswordValue123456" not in finding.evidence


def test_non_secret_config_clean() -> None:
    cfg = _make_cfg(
        env={
            "NODE_ENV": "production",
            "LOG_FORMAT": "json_pretty_timestamped_output",
        },
        args=("-y", "@modelcontextprotocol/server-filesystem", "/workspace"),
        url="https://mcp.example.com/sse",
        headers={"Accept": "application/json"},
    )

    assert check_config_secrets(cfg) == []


def test_vl001_suppresses_duplicate_vl002_for_same_env_var() -> None:
    gh_token = "ghp_" + "k" * 36
    cfg = _make_cfg(env={"GITHUB_TOKEN": gh_token})

    findings = check_config_secrets(cfg)

    assert len(findings) == 1
    assert findings[0].rule_id == "VL001"
    assert findings[0].evidence == "ghp_…"


def test_anthropic_and_bearer_patterns_do_not_double_report() -> None:
    anthropic_key = "sk-ant-api03-SecretAnthropicTail123456"
    cfg = _make_cfg(
        env={"ANTHROPIC_API_KEY": anthropic_key},
        headers={"Authorization": f"Bearer {anthropic_key}"},
    )

    findings = check_config_secrets(cfg)

    assert len(findings) == 2
    assert all(f.rule_id == "VL001" for f in findings)
    assert [f.evidence for f in findings] == ["sk-a…", "sk-a…"]


def test_pat_word_boundary_avoids_everyday_env_key_false_positives() -> None:
    cfg = _make_cfg(
        env={
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "FILEPATH": "/workspace/data/example.txt",
            "DB_PATH": "/var/lib/app/database.sqlite",
            "EXCLUDE_PATTERN": "node_modules,dist,build,.venv",
            "DISPATCH": "https://dispatch.example.com/hook",
            "PAT": "p" * 16,
            "GITHUB_PAT": "g" * 16,
            "GH_PAT": "h" * 16,
            "my-pat": "m" * 16,
            "MY_PAT1": "n" * 16,
        }
    )

    findings = check_config_secrets(cfg)

    assert len(findings) == 5
    assert all(f.rule_id == "VL002" for f in findings)
    assert all(f.severity == Severity.MEDIUM for f in findings)
    assert {f.evidence for f in findings} == {
        "PAT=pppp…",
        "GITHUB_PAT=gggg…",
        "GH_PAT=hhhh…",
        "my-pat=mmmm…",
        "MY_PAT1=nnnn…",
    }


def test_url_password_secret_references_do_not_trigger_vl001() -> None:
    from vetlock.redaction import redact_text

    urls = (
        "https://user:${DB_PASS}@mcp.example.com/sse",
        "postgres://user:${DB_PASS}@localhost/db",
        "postgres://user:$DB_PASS@localhost/db",
        "postgres://user:%DB_PASS%@localhost/db",
        "postgres://user:env:DB_PASS@localhost/db",
    )
    for url in urls:
        cfg = _make_cfg(url=url)
        assert check_config_secrets(cfg) == [], f"Unexpected finding for {url!r}"
        # Redaction stays broad even for URLs carrying reference syntax.
        assert "DB_PASS" not in redact_text(url)
