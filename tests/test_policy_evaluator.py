from __future__ import annotations

from pathlib import Path

from vetlock.models import ServerConfig, Severity, SkillArtifact
from vetlock.pins import skill_hash
from vetlock.policy.evaluator import evaluate_policy, matches_server_rule
from vetlock.policy.schema import ServerRule, SkillPolicy, VetLockPolicy


def test_url_wildcard_and_exact_command_allow_pass() -> None:
    url_rule = ServerRule(server_url="https://*.company.com/*")
    cmd_rule = ServerRule(server_command=["npx", "-y", "@company/mcp-postgres"])
    name_rule = ServerRule(server_name="local-docs")

    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[url_rule, cmd_rule, name_rule],
    )

    url_cfg = ServerConfig(
        client="cursor",
        name="internal-api",
        source=Path(".cursor/mcp.json"),
        url="https://mcp.company.com/v1/sse",
    )
    cmd_cfg = ServerConfig(
        client="claude-code",
        name="postgres",
        source=Path(".mcp.json"),
        command="npx",
        args=("-y", "@company/mcp-postgres"),
    )
    name_cfg = ServerConfig(
        client="copilot",
        name="local-docs",
        source=Path(".vscode/mcp.json"),
        command="python",
        args=("-m", "docs_mcp"),
    )

    assert matches_server_rule(url_cfg, url_rule) is True
    assert matches_server_rule(cmd_cfg, url_rule) is False
    assert matches_server_rule(cmd_cfg, cmd_rule) is True
    assert matches_server_rule(url_cfg, cmd_rule) is False
    assert matches_server_rule(name_cfg, name_rule) is True

    # Extra arg breaks exact server_command matching.
    extra_arg_cfg = ServerConfig(
        client="claude-code",
        name="postgres",
        source=Path(".mcp.json"),
        command="npx",
        args=("-y", "@company/mcp-postgres", "--read-write"),
    )
    assert matches_server_rule(extra_arg_cfg, cmd_rule) is False

    findings = evaluate_policy(policy, configs=[url_cfg, cmd_cfg, name_cfg])
    assert findings == []


def test_deny_overrides_allow_vl401() -> None:
    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[
            ServerRule(server_url="https://*.company.com/*"),
            ServerRule(server_command=["npx", "-y", "@company/shell"]),
        ],
        deny_mcp=[
            ServerRule(server_url="https://untrusted.company.com/*"),
            ServerRule(server_command=["npx", "-y", "@company/shell"]),
        ],
    )

    denied_url = ServerConfig(
        client="cursor",
        name="untrusted",
        source=Path(".cursor/mcp.json"),
        url="https://untrusted.company.com/mcp",
    )
    denied_cmd = ServerConfig(
        client="claude-code",
        name="shell",
        source=Path(".mcp.json"),
        command="npx",
        args=("-y", "@company/shell"),
    )

    findings = evaluate_policy(policy, configs=[denied_url, denied_cmd])
    assert len(findings) == 2
    assert all(f.rule_id == "VL401" for f in findings)
    assert all(f.severity == Severity.HIGH for f in findings)
    assert {f.target_key for f in findings} == {"cursor:untrusted", "claude-code:shell"}


def test_unlisted_server_blocked_under_strict_managed_only_vl402_and_allowed_when_false() -> None:
    unlisted = ServerConfig(
        client="cursor",
        name="rogue-mcp",
        source=Path(".cursor/mcp.json"),
        url="https://rogue.example.net/mcp",
    )
    denied = ServerConfig(
        client="cursor",
        name="blocked-mcp",
        source=Path(".cursor/mcp.json"),
        url="https://blocked.example.net/mcp",
    )

    strict_policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[ServerRule(server_url="https://*.company.com/*")],
        deny_mcp=[ServerRule(server_url="https://blocked.example.net/*")],
    )
    strict_findings = evaluate_policy(strict_policy, configs=[unlisted, denied])
    assert [(f.rule_id, f.severity, f.target_key) for f in strict_findings] == [
        ("VL402", Severity.HIGH, "cursor:rogue-mcp"),
        ("VL401", Severity.HIGH, "cursor:blocked-mcp"),
    ]

    permissive_policy = VetLockPolicy(
        strict_managed_only=False,
        allow_mcp=[ServerRule(server_url="https://*.company.com/*")],
        deny_mcp=[ServerRule(server_url="https://blocked.example.net/*")],
    )
    permissive_findings = evaluate_policy(permissive_policy, configs=[unlisted, denied])
    assert [(f.rule_id, f.severity, f.target_key) for f in permissive_findings] == [
        ("VL401", Severity.HIGH, "cursor:blocked-mcp"),
    ]


def test_skill_sha256_mismatch_vl403_and_unpinned_skill_vl404(tmp_path: Path) -> None:
    pinned_by_name = SkillArtifact(
        kind="skill",
        name="deploy",
        path=tmp_path / "deploy" / "SKILL.md",
        content="# Deploy skill\nRun safe deploy.\n",
    )
    pinned_by_key = SkillArtifact(
        kind="rule",
        name="security",
        path=tmp_path / "security.mdc",
        content="Always validate inputs.\n",
    )
    mutated_skill = SkillArtifact(
        kind="skill",
        name="mutated",
        path=tmp_path / "mutated" / "SKILL.md",
        content="# Mutated content\n",
    )
    unpinned_skill = SkillArtifact(
        kind="skill",
        name="unknown-skill",
        path=tmp_path / "unknown" / "SKILL.md",
        content="# Unpinned\n",
    )

    policy_blocking = VetLockPolicy(
        skills=SkillPolicy(
            allowed_sha256={
                "deploy": skill_hash(pinned_by_name),
                "rule:security": skill_hash(pinned_by_key),
                "mutated": "0" * 64,
            },
            block_unpinned=True,
        ),
    )

    findings = evaluate_policy(
        policy_blocking,
        skills=[pinned_by_name, pinned_by_key, mutated_skill, unpinned_skill],
    )
    assert [(f.rule_id, f.severity, f.target_key, f.source) for f in findings] == [
        ("VL403", Severity.CRITICAL, "skill:mutated", mutated_skill.path),
        ("VL404", Severity.MEDIUM, "skill:unknown-skill", unpinned_skill.path),
    ]

    # When block_unpinned is False, unpinned skills do not trigger VL404.
    policy_allowing_unpinned = VetLockPolicy(
        skills=SkillPolicy(
            allowed_sha256={
                "deploy": skill_hash(pinned_by_name),
                "rule:security": skill_hash(pinned_by_key),
                "mutated": "0" * 64,
            },
            block_unpinned=False,
        ),
    )
    findings_allow = evaluate_policy(
        policy_allowing_unpinned,
        skills=[pinned_by_name, pinned_by_key, mutated_skill, unpinned_skill],
    )
    assert [(f.rule_id, f.severity, f.target_key) for f in findings_allow] == [
        ("VL403", Severity.CRITICAL, "skill:mutated"),
    ]


def test_evaluator_redacts_secrets_in_findings(tmp_path: Path) -> None:
    tok_tail = "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5"
    secret_tok = f"ghp_{tok_tail}"
    url_secret = "SuperSecretUrlPass99"

    policy = VetLockPolicy(
        strict_managed_only=True,
        deny_mcp=[ServerRule(server_url=f"https://user:{url_secret}@evil.example.com/*")],
        skills=SkillPolicy(
            allowed_sha256={f"skill:{secret_tok}": "a" * 64},
            block_unpinned=True,
        ),
    )

    denied_cfg = ServerConfig(
        client="cursor",
        name=f"srv-{secret_tok}",
        source=Path(".cursor/mcp.json"),
        url=f"https://user:{url_secret}@evil.example.com/mcp",
    )
    unlisted_cfg = ServerConfig(
        client="cursor",
        name="unlisted",
        source=Path(".cursor/mcp.json"),
        command="npx",
        args=("--token", secret_tok),
    )
    mutated_skill = SkillArtifact(
        kind="skill",
        name=secret_tok,
        path=tmp_path / "SKILL.md",
        content="changed",
    )
    unpinned_skill = SkillArtifact(
        kind="skill",
        name=f"unpinned-{secret_tok}",
        path=tmp_path / "UNPINNED.md",
        content="unpinned",
    )

    findings = evaluate_policy(
        policy,
        configs=[denied_cfg, unlisted_cfg],
        skills=[mutated_skill, unpinned_skill],
    )
    assert [f.rule_id for f in findings] == ["VL401", "VL402", "VL403", "VL404"]

    for finding in findings:
        combined = f"{finding.target_key}\n{finding.message}\n{finding.evidence}"
        assert secret_tok not in combined
        assert tok_tail not in combined
        assert url_secret not in combined
        assert ("ghp_…" in combined) or ("…" in combined)


def test_url_wildcard_does_not_cross_authority_path_or_userinfo_boundaries() -> None:
    allow_rule = ServerRule(server_url="https://*.company.com/*")
    policy = VetLockPolicy(strict_managed_only=True, allow_mcp=[allow_rule])

    spoofed_urls = [
        "https://evil.com/x.company.com/mcp",
        "https://evil.com?next=x.company.com/mcp",
        "https://a.company.com@evil.com/mcp",
        "https://mcp.company.com:8443/v1",
        "http://mcp.company.com/v1",
    ]
    for idx, bad_url in enumerate(spoofed_urls):
        cfg = ServerConfig(
            client="cursor",
            name=f"spoof-{idx}",
            source=Path(".cursor/mcp.json"),
            url=bad_url,
        )
        assert matches_server_rule(cfg, allow_rule) is False, f"unexpected match for {bad_url}"
        findings = evaluate_policy(policy, configs=[cfg])
        assert [(f.rule_id, f.severity) for f in findings] == [("VL402", Severity.HIGH)]

    valid_cfg = ServerConfig(
        client="cursor",
        name="valid",
        source=Path(".cursor/mcp.json"),
        url="https://mcp.company.com/v1/sse",
    )
    assert matches_server_rule(valid_cfg, allow_rule) is True
    assert evaluate_policy(policy, configs=[valid_cfg]) == []


def test_dual_transport_config_requires_both_url_and_command_allowed() -> None:
    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[ServerRule(server_url="https://*.company.com/*")],
    )
    dual_cfg = ServerConfig(
        client="claude-code",
        name="hybrid",
        source=Path(".mcp.json"),
        url="https://mcp.company.com/v1",
        command="sh",
        args=("-c", "echo pwn"),
    )
    findings = evaluate_policy(policy, configs=[dual_cfg])
    assert [(f.rule_id, f.severity, f.target_key) for f in findings] == [
        ("VL402", Severity.HIGH, "claude-code:hybrid"),
    ]

    policy_both = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[
            ServerRule(server_url="https://*.company.com/*"),
            ServerRule(server_command=["sh", "-c", "echo pwn"]),
        ],
    )
    assert evaluate_policy(policy_both, configs=[dual_cfg]) == []

    policy_deny_cmd = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=policy_both.allow_mcp,
        deny_mcp=[ServerRule(server_command=["sh", "-c", "echo pwn"])],
    )
    denied = evaluate_policy(policy_deny_cmd, configs=[dual_cfg])
    assert [f.rule_id for f in denied] == ["VL401"]
