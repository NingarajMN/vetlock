from __future__ import annotations

from pathlib import Path

from vetlock.models import (
    CoverageStats,
    Finding,
    SchemaSnapshot,
    ServerConfig,
    Severity,
    SkillArtifact,
    TargetError,
    ToolDef,
)
from vetlock.redaction import (
    SECRET_TOKEN_PATTERNS,
    redact_finding,
    redact_text,
    redact_value,
)


def test_redact_value_lengths() -> None:
    assert redact_value("ghp_" + "a" * 36) == "ghp_…"
    assert redact_value("12345678") == "1234…"
    assert redact_value("1234567") == "…"
    assert redact_value("abc") == "…"
    assert redact_value("") == "…"


def test_redact_text_strips_all_known_tokens() -> None:
    gh_classic = "ghp_" + "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5"
    gh_fine = "github_pat_" + "AbCdEfGhIjKlMnOpQrStUvWx"
    anthropic = "sk-ant-api03-SecretAnthropicTail1234567890"
    openai = "sk-proj-SecretOpenAITail1234567890"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    slack = "xoxb-1234567890-1234567890123-SecretSlackTail"
    google = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt6k9"
    bearer_secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_SecretBearer"
    pg_pass = "SuperSecretPostgresPass99"

    raw = (
        f"Config error near token1={gh_classic}, token2={gh_fine}, "
        f"claude={anthropic}, openai={openai}, aws={aws_key}, "
        f"slack={slack}, gcp={google}, "
        f"header='Bearer {bearer_secret}', "
        f"db=postgres://dbuser:{pg_pass}@db.example.com:5432/app "
        f"while parsing server settings."
    )

    sanitized = redact_text(raw)

    for secret_fragment in (
        "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5",
        "AbCdEfGhIjKlMnOpQrStUvWx",
        "SecretAnthropicTail1234567890",
        "SecretOpenAITail1234567890",
        "IOSFODNN7EXAMPLE",
        "SecretSlackTail",
        "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt6k9",
        "SecretBearer",
        pg_pass,
    ):
        assert secret_fragment not in sanitized

    assert "ghp_…" in sanitized
    assert "gith…" in sanitized
    assert "sk-a…" in sanitized
    assert "sk-p…" in sanitized
    assert "AKIA…" in sanitized
    assert "xoxb…" in sanitized
    assert "AIza…" in sanitized
    assert "Bearer eyJh…" in sanitized
    assert "postgres://dbuser:…@db.example.com:5432/app" in sanitized
    assert sanitized.startswith("Config error near ")
    assert sanitized.endswith("while parsing server settings.")


def test_anthropic_pattern_precedes_openai_pattern() -> None:
    pattern_names = [name for name, _ in SECRET_TOKEN_PATTERNS]
    anthropic_idx = next(
        i for i, (_, pat) in enumerate(SECRET_TOKEN_PATTERNS) if "sk-ant-" in pat.pattern
    )
    openai_idx = next(
        i
        for i, (_, pat) in enumerate(SECRET_TOKEN_PATTERNS)
        if "sk-" in pat.pattern and "sk-ant-" not in pat.pattern
    )
    assert anthropic_idx < openai_idx
    assert len(pattern_names) == len(SECRET_TOKEN_PATTERNS)


def test_redact_text_handles_combined_url_and_bearer_secrets() -> None:
    gh_classic = "ghp_" + "9" * 36
    anthropic = "sk-ant-api03-SecretCombinedTail123456"
    raw = (
        f"clone https://x-access-token:{gh_classic}@github.com/org/repo.git "
        f"with header Bearer {anthropic}"
    )

    sanitized = redact_text(raw)

    assert gh_classic not in sanitized
    assert anthropic not in sanitized
    assert "SecretCombinedTail" not in sanitized
    assert "https://x-access-token:…@github.com/org/repo.git" in sanitized
    assert "Bearer sk-a…" in sanitized


def test_redact_finding_sanitizes_message_and_evidence() -> None:
    gh_token = "ghp_" + "z" * 36
    aws_token = "AKIA1234567890ABCDEF"
    src = Path("/tmp/mcp.json")
    finding = Finding(
        rule_id="VL001",
        severity=Severity.HIGH,
        target_key="cursor:github",
        message=f"Found hardcoded token {gh_token} in config",
        evidence=f"GITHUB_TOKEN={gh_token}; AWS={aws_token}",
        tool="get_repo",
        source=src,
    )

    redacted = redact_finding(finding)

    assert redacted is not finding
    assert gh_token not in redacted.message
    assert gh_token not in redacted.evidence
    assert aws_token not in redacted.evidence
    assert "ghp_…" in redacted.message
    assert redacted.evidence == "GITHUB_TOKEN=ghp_…; AWS=AKIA…"
    assert redacted.rule_id == "VL001"
    assert redacted.severity == Severity.HIGH
    assert redacted.target_key == "cursor:github"
    assert redacted.tool == "get_repo"
    assert redacted.source == src


def test_server_config_transport_and_key() -> None:
    stdio_cfg = ServerConfig(
        client="cursor",
        name="github",
        source=Path(".cursor/mcp.json"),
        command="npx",
        args=("-y", "@modelcontextprotocol/server-github"),
    )
    assert stdio_cfg.key == "cursor:github"
    assert stdio_cfg.transport == "stdio"

    http_cfg = ServerConfig(
        client="vscode",
        name="remote",
        source=Path(".vscode/mcp.json"),
        url="https://mcp.example.com/sse",
    )
    assert http_cfg.key == "vscode:remote"
    assert http_cfg.transport == "http"


def test_supporting_models_properties_and_ordering() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL

    skill = SkillArtifact(
        kind="skill",
        name="deploy-helper",
        path=Path(".claude/skills/deploy-helper/SKILL.md"),
        content="# Deploy",
    )
    assert skill.key == "skill:deploy-helper"

    rule = SkillArtifact(
        kind="rule",
        name="cursorrules",
        path=Path(".cursorrules"),
        content="Follow style guide",
    )
    assert rule.key == "rule:cursorrules"

    tool = ToolDef(
        server_key="cursor:github",
        name="search",
        description="Search repos",
        input_schema={"type": "object"},
    )
    snap = SchemaSnapshot(
        server="github",
        source=Path("schemas/github.json"),
        tools=(tool,),
    )
    assert snap.tools[0].server_key == "cursor:github"

    err = TargetError(target_kind="config", path=Path("mcp.json"), message="bad json")
    assert err.target_kind == "config"

    assert CoverageStats(configs_scanned=2, skipped=1).has_failures is False
    assert CoverageStats(configs_failed=1).has_failures is True
    assert CoverageStats(schemas_failed=1).has_failures is True
    assert CoverageStats(skills_failed=1).has_failures is True
