from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from vetlock.models import ServerConfig, SkillArtifact, ToolDef
from vetlock.pins import skill_hash
from vetlock.policy.compiler import CompiledTarget
from vetlock.policy.evaluator import (
    _default_port,
    _describe_rule,
    _describe_server,
    _extract_server_tool_names,
    _host_matches,
    _is_server_allowed,
    _skill_lookup_candidates,
    _split_url_pattern,
    _url_matches,
    evaluate_policy,
)
from vetlock.policy.schema import ServerRule, SkillPolicy, VetLockPolicy
from vetlock.policy.validator import (
    CompiledPolicyValidationError,
    assert_valid_compiled_target,
    validate_compiled_target,
)


def test_url_and_host_matching_edge_cases() -> None:
    assert _default_port("https") == 443
    assert _default_port("http") == 80
    assert _default_port("ftp") is None

    assert _split_url_pattern("ftp://example.com") is None
    assert _split_url_pattern("https://[invalid") is None

    assert _host_matches("", "example.com") is False
    assert _host_matches("example.com", "") is False
    assert _host_matches("a.example.com", "*.") is False
    assert _host_matches("a.example.com", "*...") is False
    assert _host_matches("a.example.com", "*..example.com") is False
    assert _host_matches("a.example.com.", "*.example.com.") is True
    assert _host_matches("example.com.", "example.com.") is True
    assert _host_matches("sub.mcp-east.example.com", "*.mcp-*.example.com") is True
    assert _host_matches("mcp-east.example.com", "*.mcp-*.example.com") is False
    assert _host_matches("mcp-east.example.com", "mcp-*.example.com") is True

    # Invalid URLs, mismatched schemes, userinfo, port mismatch, query/fragment matching
    assert _url_matches("not-a-url", "https://example.com") is False
    assert _url_matches("http://example.com/a", "https://example.com/a") is False
    assert _url_matches("https://user:pass@example.com/a", "https://example.com/a") is False
    assert (
        _url_matches("https://user:pass@example.com/a", "https://user:other@example.com/a")
        is False
    )
    assert (
        _url_matches("https://user:pass@example.com/a", "https://user:pass@example.com/a")
        is True
    )
    assert _url_matches("https://example.com:99999/a", "https://example.com/a") is False
    assert _url_matches("https://example.com:8443/a", "https://example.com:443/a") is False
    assert _url_matches("https://example.com:8443/a", "https://example.com/a") is False
    assert _url_matches("https://example.com:443/a", "https://example.com/a") is True
    assert _url_matches("https://example.com/a?x=1", "https://example.com/a?x=2") is False
    assert _url_matches("https://example.com/a?x=1#sec1", "https://example.com/a?x=1#sec*") is True
    assert (
        _url_matches("https://example.com/a?x=1#other", "https://example.com/a?x=1#sec*")
        is False
    )


def test_describe_extract_and_dual_transport_allow(tmp_path: Path) -> None:
    src = tmp_path / "mcp.json"
    dual_cfg = ServerConfig(
        client="cursor",
        name="dual",
        source=src,
        command="npx",
        args=("mcp-srv",),
        url="https://dual.example.com/sse",
    )
    bare_cfg = ServerConfig(client="cursor", name="bare", source=src)

    cmd_rule = ServerRule(server_command=["npx", "mcp-srv"])
    url_rule = ServerRule(server_url="https://dual.example.com/sse")
    name_rule = ServerRule(server_name="dual")

    assert _describe_rule(cmd_rule) == "server_command=npx mcp-srv"
    assert _describe_rule(url_rule) == "server_url=https://dual.example.com/sse"
    assert _describe_rule(name_rule) == "server_name=dual"
    assert _describe_server(dual_cfg).startswith("url=")
    assert _describe_server(bare_cfg) == "name=bare"

    assert _is_server_allowed(dual_cfg, [url_rule]) is False
    assert _is_server_allowed(dual_cfg, [url_rule, cmd_rule]) is True

    tool_def = ToolDef(
        server_key=dual_cfg.key,
        name="search",
        description="s",
        input_schema={},
        source=src,
    )
    assert _extract_server_tool_names(dual_cfg, {"dual": [tool_def, "read"]}) == (
        "search",
        "read",
    )
    assert _extract_server_tool_names(dual_cfg, {"other": ["x"]}) is None


def test_evaluate_policy_tool_overlap_and_skill_lookup_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "mcp.json"
    cfg = ServerConfig(client="cursor", name="docs", source=src, command="node", args=("s.js",))
    policy = VetLockPolicy(
        strict_managed_only=True,
        allow_mcp=[ServerRule(server_name="docs", tools=["read_*"])],
        deny_mcp=[ServerRule(server_name="docs", tools=["drop_*"])],
    )
    findings = evaluate_policy(
        policy,
        configs=[cfg],
        tools_by_server={cfg.key: ["read_doc", "drop_table", "write_doc"]},
    )
    by_tool = {(f.rule_id, f.tool) for f in findings}
    assert ("VL401", "drop_table") in by_tool
    assert ("VL402", "write_doc") in by_tool
    assert all(f.tool != "read_doc" for f in findings)

    # Exercise OSError fallbacks in _skill_lookup_candidates
    skill_path = tmp_path / "rules" / "safe.md"
    skill_path.parent.mkdir(parents=True)
    skill_path.write_text("# Safe\n", encoding="utf-8")
    art = SkillArtifact(
        kind="rule",
        name="safe.md",
        path=skill_path,
        content="# Safe\n",
    )
    monkeypatch.setattr(Path, "cwd", lambda: (_ for _ in ()).throw(OSError("no cwd")))
    cands = _skill_lookup_candidates(art)
    assert "safe.md" in cands

    # Verify matching skill pin produces no finding
    pol_pinned = VetLockPolicy(
        skills=SkillPolicy(allowed_sha256={"safe.md": skill_hash(art)}, block_unpinned=True)
    )
    assert evaluate_policy(pol_pinned, skills=[art]) == []


def test_validator_catches_all_invalid_native_payload_shapes() -> None:
    # Non-dict payload
    bad_payload = CompiledTarget(
        ide="claude-code",
        filename="managed.json",
        payload=["not-a-dict"],  # type: ignore[arg-type]
        compatibility=(),
    )
    assert validate_compiled_target(bad_payload) == ["Compiled payload must be a JSON object"]

    # Unsupported IDE
    bad_ide = CompiledTarget(
        ide="unknown-ide",  # type: ignore[arg-type]
        filename="x.json",
        payload={},
        compatibility=(),
    )
    assert any("Unsupported target IDE" in e for e in validate_compiled_target(bad_ide))

    # Claude Code invalid fields & matcher list errors
    claude_bad = CompiledTarget(
        ide="claude-code",
        filename="managed-mcp.json",
        payload={
            "$schema": "",
            "allowManagedMcpServersOnly": "yes",
            "allowedMcpServers": [
                "not-a-dict",
                {"serverName": "a", "serverUrl": "https://a"},
                {"badKey": "x"},
                {"serverCommand": []},
                {"serverName": "   "},
            ],
        },
        compatibility=(),
    )
    errs = validate_compiled_target(claude_bad)
    assert any("$schema" in e for e in errs)
    assert any("allowManagedMcpServersOnly" in e for e in errs)
    assert any("deniedMcpServers is required" in e for e in errs)
    assert any("must be an object" in e for e in errs)
    assert any("exactly one matcher key" in e for e in errs)
    assert any("unsupported matcher key" in e for e in errs)
    assert any("serverCommand must be a non-empty list" in e for e in errs)
    assert any("serverName must be a non-empty string" in e for e in errs)

    claude_missing_allowed = CompiledTarget(
        ide="claude-code",
        filename="managed-mcp.json",
        payload={
            "$schema": "https://x",
            "allowManagedMcpServersOnly": True,
            "deniedMcpServers": "x",
        },
        compatibility=(),
    )
    errs2 = validate_compiled_target(claude_missing_allowed)
    assert "allowedMcpServers is required" in errs2
    assert "deniedMcpServers must be a list" in errs2

    # Copilot missing fields
    copilot_bad = CompiledTarget(
        ide="copilot",
        filename="copilot.json",
        payload={},
        compatibility=(),
    )
    cop_errs = validate_compiled_target(copilot_bad)
    assert "allowedMcpServers is required" in cop_errs
    assert "deniedMcpServers is required" in cop_errs

    # Cursor missing $schema and invalid mcpAllowlist forms
    for payload_dict, expected_substr in [
        ({"$schema": "", "mcpAllowlist": "not-list"}, "$schema"),
        ({"$schema": "https://x", "mcpAllowlist": "not-list"}, "must be a list"),
        ({"$schema": "https://x", "mcpAllowlist": []}, "must be omitted rather than empty"),
        ({"$schema": "https://x", "mcpAllowlist": ["", "missing_colon"]}, "non-empty string"),
        ({"$schema": "https://x", "mcpAllowlist": ["missing_colon"]}, "<server>:<tool>"),
    ]:
        t: dict[str, Any] = payload_dict
        cursor_bad = CompiledTarget(
            ide="cursor",
            filename="cursor.json",
            payload=t,
            compatibility=(),
        )
        c_errs = validate_compiled_target(cursor_bad)
        assert any(expected_substr in e for e in c_errs)

    with pytest.raises(CompiledPolicyValidationError, match="Invalid compiled cursor config"):
        assert_valid_compiled_target(
            CompiledTarget(
                ide="cursor",
                filename="cursor.json",
                payload={"$schema": ""},
                compatibility=(),
            )
        )
