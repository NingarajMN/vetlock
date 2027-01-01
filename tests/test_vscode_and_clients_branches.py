from __future__ import annotations

import json
from pathlib import Path

from vetlock.agents.clients import (
    _collect_plugin_configs,
    _collect_plugin_skill_dirs,
    _discover_extension_servers,
    _filter_safe_dirs,
    _find_plugin_manifests,
    _load_plugin_manifest_data,
    _resolve_within_root,
)
from vetlock.agents.vscode_extensions import (
    _decode_js_escape,
    _extract_call_args_span,
    _find_top_level_colon,
    _has_mcp_provider_contribution,
    _parse_js_string_array,
    _parse_js_string_literal,
    _parse_js_string_map,
    _parse_uri_literal,
    _scan_js_text,
    _skip_ws_and_comments,
    _split_top_level,
    _strip_comments_and_ws,
    extract_extension_mcp_servers,
)


def test_js_comment_escape_and_literal_parsers() -> None:
    text = "  // line comment\n  /* block comment */ 'ok' /* tail */"
    assert _skip_ws_and_comments(text, 0, len(text)) > 0
    unclosed = "/* never closes"
    assert _skip_ws_and_comments(unclosed, 0, len(unclosed)) == len(unclosed)
    assert _strip_comments_and_ws("  'abc' /* trailing */  ") == "'abc'"
    assert _strip_comments_and_ws("  'abc' */ ") == "'abc' */"

    # Escape decoding edge cases
    assert _decode_js_escape("", 0) is None
    assert _decode_js_escape("n", 0) == ("\n", 1)
    assert _decode_js_escape("\nrest", 0) == ("", 1)
    assert _decode_js_escape("\r\nrest", 0) == ("", 2)
    assert _decode_js_escape("\rrest", 0) == ("", 1)
    assert _decode_js_escape("x41", 0) == ("A", 3)
    assert _decode_js_escape("xZZ", 0) is None
    assert _decode_js_escape("u0042", 0) == ("B", 5)
    assert _decode_js_escape("uZZZZ", 0) is None
    assert _decode_js_escape("u12", 0) is None
    assert _decode_js_escape("u{43}", 0) == ("C", 5)
    assert _decode_js_escape("u{43", 0) is None
    assert _decode_js_escape("u{ZZZZ}", 0) is None
    assert _decode_js_escape("u{110000}", 0) is None
    assert _decode_js_escape("q", 0) == ("q", 1)

    # String literals
    assert _parse_js_string_literal(r"'hello\x20\u0077\u{6f}rld'") == "hello world"
    assert _parse_js_string_literal("`plain template`") == "plain template"
    assert _parse_js_string_literal("`hello ${name}`") is None
    assert _parse_js_string_literal("'a' + 'b'") is None
    assert _parse_js_string_literal(r"'bad\uZZ'") is None


def test_js_call_args_split_arrays_and_maps() -> None:
    # Nested brackets, braces, comments, and malformed inputs
    sample = (
        "/* c1 */ 'srv', // c2\n"
        "'npx', ['-y', 'pkg'], { 'X:Key': 'val:1', PLAIN: 'v2', broken, /* c3 */ })"
    )
    span = _extract_call_args_span(sample, 0)
    assert span is not None
    raw_args, _, _ = span
    assert len(raw_args) == 4
    assert _parse_js_string_array(raw_args[2]) == ("-y", "pkg")
    assert _parse_js_string_map(raw_args[3]) == {"X:Key": "val:1", "PLAIN": "v2"}

    # Malformed call spans
    assert _extract_call_args_span("notQuoted)", 0) is None
    assert _extract_call_args_span("'a', ])", 0) is None
    assert _extract_call_args_span("'a', })", 0) is None
    assert _extract_call_args_span("'a', [1))", 0) is None
    assert _extract_call_args_span("'a', , 'b')", 0) is None
    assert _extract_call_args_span("'unterminated", 0) is None

    # Split top-level edge cases
    assert _split_top_level("'a,b', /* c */ (1,2), // line\n [3,4], {k:1}") is not None
    assert _split_top_level(")") is None
    assert _split_top_level("]") is None
    assert _split_top_level("}") is None
    assert _split_top_level("'unclosed") is None

    # URI, array, map helpers
    assert _parse_uri_literal("vscode.Uri.parse('https://mcp.example/sse',)") == (
        "https://mcp.example/sse"
    )
    assert _parse_uri_literal("dynamicVar") is None
    assert _parse_js_string_array("undefined") == ()
    assert _parse_js_string_array("notArray") == ()
    assert _parse_js_string_array("['a', , dynamicVar, 'b']") == ("a", "b")
    assert _parse_js_string_map("null") == {}
    assert _parse_js_string_map("notObj") == {}
    assert _parse_js_string_map("{'a': '1', 'b': '2'") == {}
    assert _find_top_level_colon(r"'a\:b': 'c'") == 6
    assert _find_top_level_colon("no_colon_here") == -1


def test_scan_js_text_and_extension_directory_edge_cases(tmp_path: Path) -> None:
    src = tmp_path / "ext.js"
    js_code = (
        "new McpStdioServerDefinition(dynamicLabel, 'npx');\n"
        "new McpStdioServerDefinition('onlyOneArg');\n"
        "new McpStdioServerDefinition('', 'npx');\n"
        "new McpStdioServerDefinition('noCmd', dynamicCmd);\n"
        "new McpHttpServerDefinition('noUrl', dynamicUrl);\n"
        "new McpHttpServerDefinition('okHttp', vscode.Uri.parse('https://a.example/mcp'), "
        "{ 'Authorization': 'Bearer tok' });\n"
        "new McpStdioServerDefinition('okStdio', 'node', ['srv.js'], { ENV: '1' });\n"
    )
    cfgs = _scan_js_text(js_code, source=src, client="vscode")
    assert {c.name for c in cfgs} == {"okHttp", "okStdio"}

    # Missing / corrupt / non-dict package.json
    ext_dir = tmp_path / "my-ext"
    ext_dir.mkdir()
    assert _has_mcp_provider_contribution(ext_dir) is False
    (ext_dir / "package.json").write_text("{bad json", encoding="utf-8")
    assert _has_mcp_provider_contribution(ext_dir) is False
    (ext_dir / "package.json").write_text("[]", encoding="utf-8")
    assert _has_mcp_provider_contribution(ext_dir) is False
    (ext_dir / "package.json").write_text(json.dumps({"contributes": "bad"}), encoding="utf-8")
    assert _has_mcp_provider_contribution(ext_dir) is False

    # Valid extension dir with .git ignored and non-matching JS file skipped
    (ext_dir / "package.json").write_text(
        json.dumps({"contributes": {"mcpServerDefinitionProviders": [{"id": "p1"}]}}),
        encoding="utf-8",
    )
    git_dir = ext_dir / ".git"
    git_dir.mkdir()
    (git_dir / "ignored.js").write_text(
        "new McpStdioServerDefinition('fromGit', 'node');",
        encoding="utf-8",
    )
    (ext_dir / "unrelated.js").write_text("console.log('hi');", encoding="utf-8")
    (ext_dir / "dist").mkdir()
    (ext_dir / "dist" / "provider.mjs").write_text(
        "new McpStdioServerDefinition('realExt', 'node', ['index.js']);",
        encoding="utf-8",
    )
    extracted = extract_extension_mcp_servers(ext_dir)
    assert [c.name for c in extracted] == ["realExt"]
    assert extract_extension_mcp_servers(tmp_path / "does-not-exist") == []


def test_agent_clients_plugin_and_extension_helpers(tmp_path: Path) -> None:
    d1 = tmp_path / "d1"
    d1.mkdir()
    assert _filter_safe_dirs([d1, d1, tmp_path / "missing"]) == [d1]

    # _discover_extension_servers skips non-dir entries & deduplicates
    ext_root = tmp_path / "exts"
    ext_root.mkdir()
    (ext_root / "not-a-dir.txt").write_text("x", encoding="utf-8")
    ext_a = ext_root / "ext-a"
    ext_a.mkdir()
    (ext_a / "package.json").write_text(
        json.dumps({"contributes": {"mcpServerDefinitionProviders": [{"id": "a"}]}}),
        encoding="utf-8",
    )
    (ext_a / "index.js").write_text(
        "new McpStdioServerDefinition('extSrv', 'node', ['a.js']);",
        encoding="utf-8",
    )
    found_ext = _discover_extension_servers(
        [ext_root, ext_root, tmp_path / "none"],
        client="vscode",
    )
    assert [c.name for c in found_ext] == ["extSrv"]

    # _resolve_within_root blocks escapes
    assert _resolve_within_root(tmp_path, "") is None
    assert _resolve_within_root(tmp_path, "../outside.json") is None
    assert _resolve_within_root(tmp_path, "sub/ok.json") == tmp_path / "sub/ok.json"

    # Plugin manifests: list, string, escape, non-string entry, invalid type, skills list/default
    plugins_root = tmp_path / "plugins"
    p_ok = plugins_root / "p-ok"
    (p_ok / ".claude-plugin").mkdir(parents=True)
    (p_ok / "skills").mkdir()
    (p_ok / "extra-skills").mkdir()
    (p_ok / "mcp-a.json").write_text(
        json.dumps({"mcpServers": {"a": {"command": "node", "args": ["a.js"]}}}),
        encoding="utf-8",
    )
    m_ok = p_ok / ".claude-plugin" / "plugin.json"
    m_ok.write_text(
        json.dumps({"mcpServers": ["mcp-a.json"], "skills": ["skills", "extra-skills"]}),
        encoding="utf-8",
    )

    p_str = plugins_root / "p-str"
    (p_str / ".claude-plugin").mkdir(parents=True)
    (p_str / "skills").mkdir()
    (p_str / "srv.json").write_text(
        json.dumps({"mcpServers": {"b": {"command": "python", "args": ["b.py"]}}}),
        encoding="utf-8",
    )
    m_str = p_str / ".claude-plugin" / "plugin.json"
    m_str.write_text(json.dumps({"mcpServers": "srv.json"}), encoding="utf-8")

    p_bad = plugins_root / "p-bad"
    (p_bad / ".claude-plugin").mkdir(parents=True)
    m_escape = p_bad / ".claude-plugin" / "plugin.json"
    m_escape.write_text(json.dumps({"mcpServers": "../escape.json"}), encoding="utf-8")

    p_bad2 = plugins_root / "p-bad2"
    (p_bad2 / ".claude-plugin").mkdir(parents=True)
    m_list_bad = p_bad2 / ".claude-plugin" / "plugin.json"
    m_list_bad.write_text(json.dumps({"mcpServers": [123]}), encoding="utf-8")

    p_bad3 = plugins_root / "p-bad3"
    (p_bad3 / ".claude-plugin").mkdir(parents=True)
    m_list_esc = p_bad3 / ".claude-plugin" / "plugin.json"
    m_list_esc.write_text(json.dumps({"mcpServers": ["../escape.json"]}), encoding="utf-8")

    p_bad4 = plugins_root / "p-bad4"
    (p_bad4 / ".claude-plugin").mkdir(parents=True)
    m_type_bad = p_bad4 / ".claude-plugin" / "plugin.json"
    m_type_bad.write_text(json.dumps({"mcpServers": 42}), encoding="utf-8")

    p_arr = plugins_root / "p-arr"
    (p_arr / ".claude-plugin").mkdir(parents=True)
    m_arr = p_arr / ".claude-plugin" / "plugin.json"
    m_arr.write_text("[]", encoding="utf-8")

    manifests = _find_plugin_manifests(
        [plugins_root, tmp_path / "missing"],
        (".claude-plugin", "plugin.json"),
    )
    assert len(manifests) == 7

    cfgs, errs = _collect_plugin_configs(manifests, client="claude-code")
    assert {c.name for c in cfgs} == {"a", "b"}
    assert len(errs) == 5

    skill_dirs = _collect_plugin_skill_dirs(manifests)
    assert (p_ok / "skills") in skill_dirs
    assert (p_ok / "extra-skills") in skill_dirs
    assert (p_str / "skills") in skill_dirs

    # Confirm non-dict JSON raises ValueError in _load_plugin_manifest_data
    try:
        _load_plugin_manifest_data(m_arr)
    except ValueError as exc:
        assert "Expected JSON object" in str(exc)
    else:
        raise AssertionError("Expected ValueError for non-object manifest")
