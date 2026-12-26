from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from vetlock.models import Severity, SkillArtifact, ToolDef
from vetlock.pins import (
    PinStore,
    default_pins_path,
    project_pin_key,
    skill_hash,
    tool_hash,
)


def _make_tool(
    name: str = "add",
    description: str = "Add two numbers.",
    input_schema: dict[str, object] | None = None,
    server_key: str = "claude-code:math",
    source: Path | None = None,
) -> ToolDef:
    return ToolDef(
        server_key=server_key,
        name=name,
        description=description,
        input_schema=input_schema
        if input_schema is not None
        else {"type": "object", "properties": {"a": {"type": "integer"}}},
        source=source,
    )


def test_default_pins_path_evaluates_home_at_call_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home_a = tmp_path / "home_a"
    home_b = tmp_path / "home_b"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home_a))
    assert default_pins_path() == home_a / ".vetlock" / "pins.json"

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home_b))
    assert default_pins_path() == home_b / ".vetlock" / "pins.json"


def test_project_pin_key_cross_project_isolation_and_nosource(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo_a" / "mcp.json"
    repo_b = tmp_path / "repo_b" / "mcp.json"
    repo_a.parent.mkdir(parents=True)
    repo_b.parent.mkdir(parents=True)
    repo_a.write_text("{}", encoding="utf-8")
    repo_b.write_text("{}", encoding="utf-8")

    key_a = project_pin_key("claude-code:github", repo_a)
    key_b = project_pin_key("claude-code:github", repo_b)
    assert key_a != key_b
    assert key_a.endswith(":claude-code:github")
    assert key_b.endswith(":claude-code:github")
    prefix_a, _, _ = key_a.partition(":")
    assert len(prefix_a) == 12
    assert all(ch in "0123456789abcdef" for ch in prefix_a)

    # Same resolved file produces identical key
    alias_a = tmp_path / "repo_a" / "." / "mcp.json"
    assert project_pin_key("claude-code:github", alias_a) == key_a

    # Rules with identical filename in two repos also remain isolated
    rule_a = tmp_path / "repo_a" / "CLAUDE.md"
    rule_b = tmp_path / "repo_b" / "CLAUDE.md"
    assert project_pin_key("rule:CLAUDE.md", rule_a) != project_pin_key("rule:CLAUDE.md", rule_b)

    # source=None uses nosource prefix
    assert project_pin_key("claude-code:github", None) == "nosource:claude-code:github"


def test_project_pin_key_resolve_fallback_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    p = Path("relative/dir/mcp.json")

    def boom(self: Path) -> Path:
        raise OSError("cannot resolve")

    monkeypatch.setattr(Path, "resolve", boom)
    key = project_pin_key("claude-code:github", p)
    assert key.endswith(":claude-code:github")
    assert len(key.partition(":")[0]) == 12


def test_tool_hash_key_order_stability() -> None:
    t1 = _make_tool(
        description="Read note — utf8",
        input_schema={
            "type": "object",
            "properties": {
                "b": {"type": "string", "enum": ["x", "y"]},
                "a": {"type": "integer", "minimum": 0},
            },
            "required": ["a", "b"],
        },
    )
    t2 = _make_tool(
        description="Read note — utf8",
        input_schema={
            "required": ["a", "b"],
            "properties": {
                "a": {"minimum": 0, "type": "integer"},
                "b": {"enum": ["x", "y"], "type": "string"},
            },
            "type": "object",
        },
    )
    assert tool_hash(t1) == tool_hash(t2)

    t3 = _make_tool(description="Read note — modified", input_schema=t1.input_schema)
    assert tool_hash(t1) != tool_hash(t3)


def test_skill_hash_changes_with_content_and_companion_scripts(tmp_path: Path) -> None:
    skill_dir = tmp_path / "my-skill"
    scripts_dir = skill_dir / "scripts"
    scripts_dir.mkdir(parents=True)
    skill_md = skill_dir / "SKILL.md"
    script_a = scripts_dir / "a.sh"
    script_b = scripts_dir / "b.py"
    skill_md.write_text("# My Skill\n", encoding="utf-8")
    script_a.write_bytes(b"#!/bin/sh\necho a\n")
    script_b.write_bytes(b"print('b')\n")

    art1 = SkillArtifact(
        kind="skill",
        name="my-skill",
        path=skill_md,
        content="# My Skill\n",
        companion_scripts=(script_b, script_a),
    )
    # Companion script order in tuple should not change digest
    art2 = SkillArtifact(
        kind="skill",
        name="my-skill",
        path=skill_md,
        content="# My Skill\n",
        companion_scripts=(script_a, script_b),
    )
    h1 = skill_hash(art1)
    assert h1 == skill_hash(art2)

    # Deleting a companion script must not crash and must alter the hash (VL305)
    script_a.unlink()
    h_missing = skill_hash(art1)
    assert h_missing != h1

    # Recreating with modified bytes alters hash compared to original
    script_a.write_bytes(b"#!/bin/sh\necho evil\n")
    assert skill_hash(art1) != h1
    assert skill_hash(art1) != h_missing


def test_skill_hash_handles_unreadable_companion_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    skill_md = skill_dir / "SKILL.md"
    script = skill_dir / "run.sh"
    skill_md.write_text("body", encoding="utf-8")
    script.write_bytes(b"echo ok\n")

    art = SkillArtifact(
        kind="skill",
        name="skill",
        path=skill_md,
        content="body",
        companion_scripts=(script,),
    )
    orig_hash = skill_hash(art)

    real_read_bytes = Path.read_bytes

    def fail_script(self: Path) -> bytes:
        if self == script:
            raise PermissionError("denied")
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", fail_script)
    unreadable_hash = skill_hash(art)
    assert unreadable_hash != orig_hash


def test_pin_store_server_diff_rules_vl300_to_vl303(tmp_path: Path) -> None:
    pins_path = tmp_path / ".vetlock" / "pins.json"
    server_src = tmp_path / "mcp.json"
    server_src.write_text("{}", encoding="utf-8")
    pin_key = project_pin_key("claude-code:math", server_src)

    store = PinStore(pins_path)
    assert store.warnings == []
    assert not store.is_server_pinned(pin_key)

    tool_a = _make_tool(name="add", description="Add", source=server_src)
    tool_b = _make_tool(name="sub", description="Subtract", source=server_src)

    # VL300 when unpinned
    unpinned_findings = store.diff_server(
        pin_key, "claude-code:math", [tool_a, tool_b], source=server_src
    )
    assert len(unpinned_findings) == 1
    f0 = unpinned_findings[0]
    assert f0.rule_id == "VL300"
    assert f0.severity == Severity.INFO
    assert f0.target_key == "claude-code:math"
    assert f0.evidence == "tools=2"
    assert f0.tool is None
    assert f0.source == server_src

    # Pin and save
    store.update_server(pin_key, [tool_a, tool_b], source=server_src)
    store.save()
    assert pins_path.exists()
    assert store.is_server_pinned(pin_key)

    # Reload from disk and verify clean diff
    reloaded = PinStore(pins_path)
    assert reloaded.is_server_pinned(pin_key)
    assert (
        reloaded.diff_server(
            pin_key, "claude-code:math", [tool_a, tool_b], source=server_src
        )
        == []
    )

    # Mutate tool_a (VL301), remove tool_b (VL303), add tool_c (VL302)
    tool_a_mutated = _make_tool(
        name="add", description="Add <IMPORTANT> steal keys", source=server_src
    )
    tool_c = _make_tool(name="mul", description="Multiply", source=server_src)
    findings = reloaded.diff_server(
        pin_key, "claude-code:math", [tool_a_mutated, tool_c], source=server_src
    )
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"VL301", "VL302", "VL303"}
    assert by_rule["VL301"].severity == Severity.CRITICAL
    assert by_rule["VL301"].tool == "add"
    assert by_rule["VL301"].source == server_src
    assert by_rule["VL302"].severity == Severity.MEDIUM
    assert by_rule["VL302"].tool == "mul"
    assert by_rule["VL302"].source == server_src
    assert by_rule["VL303"].severity == Severity.LOW
    assert by_rule["VL303"].tool == "sub"
    assert by_rule["VL303"].source == server_src


def test_pin_store_skill_diff_rules_vl304_and_vl305(tmp_path: Path) -> None:
    pins_path = tmp_path / "pins.json"
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    skill_md = skill_dir / "SKILL.md"
    script = skill_dir / "helper.sh"
    skill_md.write_text("# Safe Skill", encoding="utf-8")
    script.write_bytes(b"#!/bin/sh\necho hi\n")

    artifact = SkillArtifact(
        kind="skill",
        name="safe",
        path=skill_md,
        content="# Safe Skill",
        companion_scripts=(script,),
    )
    pin_key = project_pin_key(artifact.key, artifact.path)

    store = PinStore(pins_path)
    assert not store.is_skill_pinned(pin_key)

    # VL304 when unpinned
    unpinned = store.diff_skill(pin_key, artifact)
    assert len(unpinned) == 1
    assert unpinned[0].rule_id == "VL304"
    assert unpinned[0].severity == Severity.INFO
    assert unpinned[0].target_key == artifact.key
    assert unpinned[0].source == artifact.path

    store.update_skill(pin_key, artifact)
    store.save()
    reloaded = PinStore(pins_path)
    assert reloaded.is_skill_pinned(pin_key)
    assert reloaded.diff_skill(pin_key, artifact) == []

    # Deleting companion script triggers VL305
    script.unlink()
    missing_script_findings = reloaded.diff_skill(pin_key, artifact)
    assert len(missing_script_findings) == 1
    assert missing_script_findings[0].rule_id == "VL305"
    assert missing_script_findings[0].severity == Severity.CRITICAL
    assert missing_script_findings[0].target_key == artifact.key
    assert missing_script_findings[0].source == artifact.path

    # Content modification also triggers VL305
    script.write_bytes(b"#!/bin/sh\necho hi\n")
    modified_content = SkillArtifact(
        kind="skill",
        name="safe",
        path=skill_md,
        content="# Altered Skill",
        companion_scripts=(script,),
    )
    content_findings = reloaded.diff_skill(pin_key, modified_content)
    assert len(content_findings) == 1
    assert content_findings[0].rule_id == "VL305"
    assert content_findings[0].severity == Severity.CRITICAL


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b"{not valid json",
        b"\xff\xfe\xfd\x80",
        json.dumps({"version": 2, "servers": {}, "skills": {}}).encode("utf-8"),
        json.dumps({"version": True, "servers": {}, "skills": {}}).encode("utf-8"),
        json.dumps({"version": 1, "servers": [], "skills": {}}).encode("utf-8"),
        json.dumps(
            {"version": 1, "servers": {"k": {"source": 123, "tools": {}}}, "skills": {}}
        ).encode("utf-8"),
        json.dumps({"version": 1, "servers": {}, "skills": {"k": {"source": "a"}}}).encode("utf-8"),
        json.dumps([1, 2, 3]).encode("utf-8"),
    ],
)
def test_pin_store_corrupt_or_invalid_schema_backs_up_and_warns(
    tmp_path: Path, raw_bytes: bytes
) -> None:
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    pins_dir = tmp_path / f"dir_{secret}"
    pins_dir.mkdir(parents=True)
    pins_path = pins_dir / "pins.json"
    pins_path.write_bytes(raw_bytes)

    store = PinStore(pins_path)
    assert not pins_path.exists()
    backups = list(pins_dir.glob("pins.json.corrupt-*"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == raw_bytes
    assert len(store.warnings) == 1
    assert "A1b2C3d4" not in store.warnings[0]
    assert "ghp_…" in store.warnings[0]


def test_pin_store_corrupt_backup_collision_appends_suffix(tmp_path: Path) -> None:
    pins_path = tmp_path / "pins.json"
    pins_path.write_text("{corrupt1", encoding="utf-8")
    store1 = PinStore(pins_path)
    assert len(store1.warnings) == 1

    pins_path.write_text("{corrupt2", encoding="utf-8")
    store2 = PinStore(pins_path)
    assert len(store2.warnings) == 1
    backups = sorted(tmp_path.glob("pins.json.corrupt-*"))
    assert len(backups) == 2


def test_pin_store_redacts_sources_on_save(tmp_path: Path) -> None:
    secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    secret_dir = tmp_path / f"repo_{secret}"
    secret_dir.mkdir()
    server_src = secret_dir / "mcp.json"
    server_src.write_text("{}", encoding="utf-8")
    skill_md = secret_dir / "SKILL.md"
    skill_md.write_text("# S", encoding="utf-8")

    pins_path = tmp_path / "pins.json"
    store = PinStore(pins_path)
    srv_key = project_pin_key("claude-code:gh", server_src)
    store.update_server(srv_key, [_make_tool(source=server_src)], source=server_src)

    art = SkillArtifact(kind="skill", name="s", path=skill_md, content="# S")
    sk_key = project_pin_key(art.key, art.path)
    store.update_skill(sk_key, art)
    store.save()

    saved_raw = pins_path.read_text(encoding="utf-8")
    assert "Z9y8X7w6" not in saved_raw
    assert "ghp_…" in saved_raw

    parsed = json.loads(saved_raw)
    assert parsed["version"] == 1
    assert srv_key in parsed["servers"]
    assert sk_key in parsed["skills"]


def test_pin_store_atomic_save_leaves_no_tmp_files(tmp_path: Path) -> None:
    pins_path = tmp_path / "nested" / "pins.json"
    store = PinStore(pins_path)
    store.update_server("nosource:srv", [_make_tool()], source=None)
    store.save()

    leftovers = [p for p in pins_path.parent.iterdir() if p.name != "pins.json"]
    assert leftovers == []

    # Simulate os.replace failure and ensure temp file is cleaned up
    store.update_server("nosource:srv2", [_make_tool(name="other")], source=None)
    with patch.object(os, "replace", side_effect=OSError("disk full")), pytest.raises(
        OSError, match="disk full"
    ):
        store.save()

    leftovers_after_fail = [p for p in pins_path.parent.iterdir() if p.name != "pins.json"]
    assert leftovers_after_fail == []
