from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path

import pytest

from vetlock.agents.vscode_extensions import (
    MAX_CALL_SCAN_CHARS,
    MAX_DEFINITIONS_PER_FILE,
    MAX_JS_FILE_BYTES,
    extract_extension_mcp_servers,
)


def _write_pkg(ext_dir: Path, payload: object) -> None:
    ext_dir.mkdir(parents=True, exist_ok=True)
    (ext_dir / "package.json").write_text(json.dumps(payload), encoding="utf-8")


def test_skips_extension_without_mcp_provider_contribution(tmp_path: Path) -> None:
    ext_dir = tmp_path / "ext-no-mcp"
    _write_pkg(ext_dir, {"name": "plain-ext", "contributes": {"commands": []}})
    (ext_dir / "extension.js").write_text(
        'new vscode.McpStdioServerDefinition("ignored", "npx", ["srv"]);',
        encoding="utf-8",
    )

    assert extract_extension_mcp_servers(ext_dir) == []


def test_extracts_stdio_and_http_definitions(tmp_path: Path) -> None:
    ext_dir = tmp_path / "ext-mcp"
    _write_pkg(
        ext_dir,
        {
            "name": "mcp-ext",
            "contributes": {
                "mcpServerDefinitionProviders": [{"id": "demo", "label": "Demo MCP"}]
            },
        },
    )
    out_dir = ext_dir / "dist"
    out_dir.mkdir(parents=True)
    (out_dir / "extension.js").write_text(
        """
        const vscode = require("vscode");
        function provide() {
            const stdioSrv = new vscode.McpStdioServerDefinition(
                "Demo Stdio",
                "npx",
                ["-y", "@example/mcp-server", "--read-only"],
                { API_TOKEN: "tok_static", "EXTRA-VAR": 'single-quoted' }
            );
            const httpSrv = new (0, vscode.McpHttpServerDefinition)(
                'Demo HTTP',
                vscode.Uri.parse("https://mcp.example.com/v1/sse"),
                { Authorization: "Bearer static123456" }
            );
            const plainUriSrv = new McpHttpServerDefinition(
                `Backtick HTTP`,
                Uri.parse(`https://plain.example.com/mcp`)
            );
            // Dynamic calls must NOT be extracted as static servers
            const dyn1 = new vscode.McpStdioServerDefinition(dynLabel, "npx");
            const dyn2 = new vscode.McpStdioServerDefinition("Dyn Cmd", dynamicCmd);
            const dyn3 = new vscode.McpHttpServerDefinition("Dyn Url", Uri.parse(dynamicUrl));
            const dyn4 = new vscode.McpHttpServerDefinition("Tmpl", `https://${host}/mcp`);
            return [stdioSrv, httpSrv, plainUriSrv];
        }
        """,
        encoding="utf-8",
    )

    configs = extract_extension_mcp_servers(ext_dir, client="vscode")
    by_name = {c.name: c for c in configs}
    assert set(by_name) == {"Demo Stdio", "Demo HTTP", "Backtick HTTP"}

    stdio = by_name["Demo Stdio"]
    assert stdio.client == "vscode"
    assert stdio.transport == "stdio"
    assert stdio.command == "npx"
    assert stdio.args == ("-y", "@example/mcp-server", "--read-only")
    assert stdio.env == {"API_TOKEN": "tok_static", "EXTRA-VAR": "single-quoted"}
    assert stdio.source == out_dir / "extension.js"

    http = by_name["Demo HTTP"]
    assert http.transport == "http"
    assert http.url == "https://mcp.example.com/v1/sse"
    assert http.headers == {"Authorization": "Bearer static123456"}

    plain = by_name["Backtick HTTP"]
    assert plain.transport == "http"
    assert plain.url == "https://plain.example.com/mcp"


def test_rejects_symlinks_and_oversize_js_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ext_dir = tmp_path / "ext-sec"
    _write_pkg(
        ext_dir,
        {
            "name": "sec-ext",
            "contributes": {
                "mcpServerDefinitionProviders": [{"id": "sec", "label": "Sec"}]
            },
        },
    )
    js_good = ext_dir / "good.mjs"
    js_good.write_text(
        'new McpStdioServerDefinition("safe", "node", ["safe.js"]);',
        encoding="utf-8",
    )
    js_huge = ext_dir / "huge.js"
    with js_huge.open("wb") as handle:
        handle.write(b'new McpStdioServerDefinition("huge", "node");')
        handle.seek(MAX_JS_FILE_BYTES + 1)
        handle.write(b" ")

    outside_js = tmp_path / "outside.js"
    outside_js.write_text(
        'new McpStdioServerDefinition("symlinked", "node", ["bad.js"]);',
        encoding="utf-8",
    )
    js_link = ext_dir / "linked.cjs"
    try:
        js_link.symlink_to(outside_js)
        created = True
    except (OSError, NotImplementedError):
        created = False

    configs = extract_extension_mcp_servers(ext_dir)
    assert [c.name for c in configs] == ["safe"]
    if created:
        assert "symlinked" not in {c.name for c in configs}

    # Also verify symlink skipping via lstat mock on restricted Windows hosts.
    real_lstat = Path.lstat

    def _mock_lstat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self == js_good:
            return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 64, 0, 0, 0))
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", _mock_lstat)
    assert extract_extension_mcp_servers(ext_dir) == []


def test_linear_time_bound_on_adversarial_nested_input(tmp_path: Path) -> None:
    ext_dir = tmp_path / "ext-dos"
    _write_pkg(
        ext_dir,
        {
            "name": "dos-ext",
            "contributes": {
                "mcpServerDefinitionProviders": [{"id": "dos", "label": "DoS"}]
            },
        },
    )
    # 1) Single huge unclosed argument list exceeding MAX_CALL_SCAN_CHARS
    # 2) Repeated unclosed calls that would trigger quadratic behavior without scan budgets
    # 3) Followed by a valid call only when within normal range
    repeated_unclosed = (
        'new McpStdioServerDefinition("lbl", "cmd", ' + ("[" * 200) + " "
    ) * 400
    huge_nested = (
        'new McpStdioServerDefinition("lbl", "cmd", ' + ("[" * (MAX_CALL_SCAN_CHARS + 5000))
    )
    (ext_dir / "adversarial.js").write_text(
        repeated_unclosed + "\n" + huge_nested,
        encoding="utf-8",
    )

    t0 = time.monotonic()
    configs = extract_extension_mcp_servers(ext_dir)
    elapsed = time.monotonic() - t0

    assert configs == []
    assert elapsed < 1.0


def test_caps_definitions_per_file(tmp_path: Path) -> None:
    ext_dir = tmp_path / "ext-cap"
    _write_pkg(
        ext_dir,
        {
            "name": "cap-ext",
            "contributes": {
                "mcpServerDefinitionProviders": [{"id": "cap", "label": "Cap"}]
            },
        },
    )
    lines = [
        f'new McpStdioServerDefinition("srv-{i}", "node", ["s{i}.js"]);'
        for i in range(MAX_DEFINITIONS_PER_FILE + 25)
    ]
    (ext_dir / "many.js").write_text("\n".join(lines), encoding="utf-8")

    configs = extract_extension_mcp_servers(ext_dir)
    assert len(configs) == MAX_DEFINITIONS_PER_FILE
