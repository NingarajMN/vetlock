from __future__ import annotations

import re
from pathlib import Path

import pytest

from vetlock.redaction import redact_text
from vetlock.sandbox.env_extractor import (
    IGNORED_ENV_VARS,
    build_honeytoken_env,
    extract_env_vars,
    synthesize_honeytoken,
)


def test_extract_env_vars_python_ast(tmp_path: Path) -> None:
    src = tmp_path / "server.py"
    src.write_text(
        "\n".join(
            [
                "import os",
                "from os import environ, getenv",
                'a = os.environ["GITHUB_TOKEN"]',
                'b = os.environ.get("OPENAI_API_KEY", "")',
                'c = os.getenv("ANTHROPIC_API_KEY")',
                'd = environ["SLACK_BOT_TOKEN"]',
                'e = getenv(key="CUSTOM_SECRET")',
                'ignored = os.getenv("PATH")',
                'ignored2 = os.environ["NODE_ENV"]',
                'dynamic = os.getenv(some_var)',
            ]
        ),
        encoding="utf-8",
    )
    # Malformed Python file should be skipped gracefully
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

    result = extract_env_vars(tmp_path)
    assert result == {
        "ANTHROPIC_API_KEY": "server.py",
        "CUSTOM_SECRET": "server.py",
        "GITHUB_TOKEN": "server.py",
        "OPENAI_API_KEY": "server.py",
        "SLACK_BOT_TOKEN": "server.py",
    }
    assert list(result.keys()) == sorted(result.keys())


def test_extract_env_vars_js_ts_extensions(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("const k = process.env.JS_API_KEY;\n", encoding="utf-8")
    (tmp_path / "b.ts").write_text('const k = process.env["TS_TOKEN"];\n', encoding="utf-8")
    (tmp_path / "c.mjs").write_text("const k = process.env['MJS_SECRET'];\n", encoding="utf-8")
    (tmp_path / "d.cjs").write_text("const k = process.env.CJS_ENDPOINT;\n", encoding="utf-8")
    (tmp_path / "e.tsx").write_text("const k = process.env.TSX_KEY;\n", encoding="utf-8")
    (tmp_path / "f.jsx").write_text(
        'const k = process.env["JSX_TOKEN"]; const p = process.env.PORT;\n',
        encoding="utf-8",
    )

    result = extract_env_vars(tmp_path)
    assert result == {
        "CJS_ENDPOINT": "d.cjs",
        "JS_API_KEY": "a.js",
        "JSX_TOKEN": "f.jsx",
        "MJS_SECRET": "c.mjs",
        "TSX_KEY": "e.tsx",
        "TS_TOKEN": "b.ts",
    }


def test_extract_env_vars_dotenv_smithery_and_readme(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "# comment\nDATABASE_URL=postgres://localhost/db\nexport STRIPE_KEY=sk_test\nPORT=8080\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.sample").write_text(
        "SAMPLE_TOKEN=placeholder\nHOST=127.0.0.1\n",
        encoding="utf-8",
    )
    (tmp_path / "smithery.yaml").write_text(
        "\n".join(
            [
                "startCommand:",
                "  type: stdio",
                "  configSchema:",
                "    type: object",
                "    required:",
                "      - githubToken",
                "    properties:",
                "      githubToken:",
                "        type: string",
                "      awsAccessKeyId:",
                "        type: string",
                "      port:",
                "        type: number",
                "  commandFunction: |-",
                "    (config) => ({",
                "      command: 'node',",
                "      env: {",
                "        SMITHERY_EXTRA_SECRET: config.extra,",
                "      }",
                "    })",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "\n".join(
            [
                "# Demo MCP Server",
                "Set `README_API_KEY` before running.",
                "```bash",
                "export EXPORTED_TOKEN=changeme",
                "INLINE_SECRET_KEY=xyz",
                "export DEBUG=true",
                "```",
                "Uses `JSON` over `HTTP`.",
            ]
        ),
        encoding="utf-8",
    )

    result = extract_env_vars(tmp_path)
    assert result == {
        "AWS_ACCESS_KEY_ID": "smithery.yaml",
        "DATABASE_URL": ".env.example",
        "EXPORTED_TOKEN": "README.md",
        "GITHUB_TOKEN": "smithery.yaml",
        "INLINE_SECRET_KEY": "README.md",
        "README_API_KEY": "README.md",
        "SAMPLE_TOKEN": ".env.sample",
        "SMITHERY_EXTRA_SECRET": "smithery.yaml",
        "STRIPE_KEY": ".env.example",
    }
    assert "JSON" not in result
    assert "HTTP" not in result
    assert "PORT" not in result
    assert "HOST" not in result
    assert "DEBUG" not in result


def test_extract_env_vars_skips_ignored_dirs_and_system_vars(tmp_path: Path) -> None:
    for skipped in (".git", "node_modules", ".venv", "__pycache__"):
        d = tmp_path / skipped
        d.mkdir()
        (d / "leak.py").write_text('import os\nos.getenv("SHOULD_NOT_APPEAR")\n', encoding="utf-8")

    lines = ["import os"] + [f'os.getenv("{var}")' for var in sorted(IGNORED_ENV_VARS)]
    lines.append('os.getenv("REAL_SECRET_KEY")')
    (tmp_path / "app.py").write_text("\n".join(lines), encoding="utf-8")

    result = extract_env_vars(tmp_path)
    assert result == {"REAL_SECRET_KEY": "app.py"}


def test_extract_env_vars_missing_dir_and_bad_yaml(tmp_path: Path) -> None:
    assert extract_env_vars(tmp_path / "nonexistent") == {}

    (tmp_path / "smithery.yaml").write_text(":\n  - [unclosed", encoding="utf-8")
    assert extract_env_vars(tmp_path) == {}


@pytest.mark.parametrize(
    ("env_var", "expected_kind", "pattern"),
    [
        ("GITHUB_TOKEN", "github_pat", r"^ghp_VLHONEY[A-Za-z0-9]{29}$"),
        ("GH_PAT", "github_pat", r"^ghp_VLHONEY[A-Za-z0-9]{29}$"),
        ("OPENAI_API_KEY", "openai_key", r"^sk-proj-VLHONEY[A-Za-z0-9]+$"),
        ("ANTHROPIC_API_KEY", "anthropic_key", r"^sk-ant-VLHONEY[A-Za-z0-9]+$"),
        ("AWS_ACCESS_KEY_ID", "aws_access_key", r"^AKIAVLHONEY[A-Z0-9]{9}$"),
        ("SLACK_BOT_TOKEN", "slack_token", r"^xoxb-VLHONEY-[A-Z0-9]{9}-[a-f0-9]{12}$"),
        (
            "DATABASE_URL",
            "database_url",
            r"^postgresql://vetlock:VLHONEY[A-Z0-9]{9}@127\.0\.0\.1:5432/honeydb$",
        ),
        (
            "POSTGRES_URI",
            "database_url",
            r"^postgresql://vetlock:VLHONEY[A-Z0-9]{9}@127\.0\.0\.1:5432/honeydb$",
        ),
        (
            "APP_DB_URL",
            "database_url",
            r"^postgresql://vetlock:VLHONEY[A-Z0-9]{9}@127\.0\.0\.1:5432/honeydb$",
        ),
        ("API_URL", "url", r"^https://honey\.vetlock\.invalid/VLHONEY[A-Z0-9]{9}$"),
        ("WEBHOOK_ENDPOINT", "url", r"^https://honey\.vetlock\.invalid/VLHONEY[A-Z0-9]{9}$"),
        ("STRIPE_API_KEY", "generic_secret", r"^vl_honey_VLHONEY[A-Z0-9]{9}_[a-f0-9]{12}$"),
        ("AUTH_TOKEN", "generic_secret", r"^vl_honey_VLHONEY[A-Z0-9]{9}_[a-f0-9]{12}$"),
        ("SIGNING_SECRET", "generic_secret", r"^vl_honey_VLHONEY[A-Z0-9]{9}_[a-f0-9]{12}$"),
        ("CUSTOM_REGION", "generic_value", r"^vetlock_honey_val_VLHONEY[A-Z0-9]{9}_[a-f0-9]{8}$"),
    ],
)
def test_synthesize_honeytoken_formats(
    env_var: str,
    expected_kind: str,
    pattern: str,
) -> None:
    spec = synthesize_honeytoken(env_var, seed="test-seed", source="app.py")
    assert spec.env_var == env_var
    assert spec.token_kind == expected_kind
    assert spec.source == "app.py"
    assert "VLHONEY" in spec.canary_id
    assert spec.canary_id in spec.value
    assert re.match(pattern, spec.value)

    if expected_kind == "github_pat":
        assert len(spec.value) == 40
    if expected_kind == "aws_access_key":
        assert len(spec.value) == 20


def test_synthesize_honeytoken_determinism_and_redaction_compat() -> None:
    spec1 = synthesize_honeytoken("GITHUB_TOKEN", seed="alpha")
    spec2 = synthesize_honeytoken("GITHUB_TOKEN", seed="alpha")
    spec3 = synthesize_honeytoken("GITHUB_TOKEN", seed="beta")
    assert spec1 == spec2
    assert spec1.value != spec3.value

    for var in (
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "SLACK_BOT_TOKEN",
        "DATABASE_URL",
    ):
        spec = synthesize_honeytoken(var)
        assert redact_text(spec.value) != spec.value


def test_build_honeytoken_env_sorted_and_deterministic(tmp_path: Path) -> None:
    (tmp_path / "index.ts").write_text(
        "const a = process.env.OPENAI_API_KEY;\nconst b = process.env.GITHUB_TOKEN;\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text("DATABASE_URL=postgres://x\n", encoding="utf-8")

    specs1 = build_honeytoken_env(tmp_path, seed="vetlock")
    specs2 = build_honeytoken_env(tmp_path, seed="vetlock")
    assert specs1 == specs2
    assert [s.env_var for s in specs1] == ["DATABASE_URL", "GITHUB_TOKEN", "OPENAI_API_KEY"]
    assert [s.source for s in specs1] == [".env.example", "index.ts", "index.ts"]
    assert [s.token_kind for s in specs1] == ["database_url", "github_pat", "openai_key"]


def test_honeytoken_spec_repr_hides_value() -> None:
    spec = synthesize_honeytoken("GITHUB_TOKEN", seed="repr-check")
    assert spec.value not in repr(spec)
    assert "GITHUB_TOKEN" in repr(spec)


def test_extract_env_vars_skips_oversized_and_symlinked_files(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text('import os\nos.getenv("SAFE_API_KEY")\n', encoding="utf-8")
    (tmp_path / "huge.py").write_text(
        'import os\nos.getenv("HUGE_FILE_KEY")\n' + ("# " + "x" * 100 + "\n") * 22_000,
        encoding="utf-8",
    )

    outside_dir = tmp_path.parent / f"{tmp_path.name}_outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.py"
    outside_file.write_text('import os\nos.getenv("SYMLINK_SECRET_KEY")\n', encoding="utf-8")
    link_path = tmp_path / "linked.py"
    try:
        link_path.symlink_to(outside_file)
        symlink_created = True
    except (OSError, NotImplementedError):
        symlink_created = False

    result = extract_env_vars(tmp_path)
    assert result == {"SAFE_API_KEY": "good.py"}
    if symlink_created:
        assert "SYMLINK_SECRET_KEY" not in result
