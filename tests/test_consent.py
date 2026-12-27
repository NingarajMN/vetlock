from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console

from vetlock.consent import collect_connect_consent, format_target_preview
from vetlock.models import ServerConfig


def _make_console() -> tuple[Console, io.StringIO]:
    buf = io.StringIO()
    return Console(file=buf, stderr=True, force_terminal=False, no_color=True, width=200), buf


def test_format_target_preview_stdio_redacts_secrets_and_env_values() -> None:
    gh_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    env_secret = "SUPER_SECRET_ENV_VALUE_987654"
    cfg = ServerConfig(
        client="cursor",
        name="stdio-srv",
        source=Path("mcp.json"),
        command="python",
        args=("-m", "demo_server", f"--token={gh_secret}", "arg with space\x1b[31m\u202e"),
        env={"Z_TOKEN": env_secret, "A_KEY": "another_secret_val"},
    )

    preview = format_target_preview(cfg)

    assert "python -m demo_server" in preview
    assert "'arg with space" in preview
    assert gh_secret not in preview
    assert "ghp_…" in preview
    assert env_secret not in preview
    assert "another_secret_val" not in preview
    assert "env=[A_KEY, Z_KEY]" not in preview
    assert "env=[A_KEY, Z_TOKEN]" in preview
    assert "\x1b" not in preview
    assert "\\u001b" in preview
    assert "\u202e" not in preview
    assert "\\u202e" in preview


def test_format_target_preview_http_strips_query_fragment_and_header_values() -> None:
    api_secret = "MY_QUERY_SECRET_123456"
    header_secret = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_SecretHeader"
    cfg = ServerConfig(
        client="vscode",
        name="remote-srv",
        source=Path("mcp.json"),
        url=f"https://user:TopSecretPass@mcp.example.com/v1?api_key={api_secret}&mode=ro#fragtok",
        headers={"X-Custom": "custom-secret-value", "Authorization": header_secret},
    )

    preview = format_target_preview(cfg)

    assert "https://***@mcp.example.com/v1?api_key=***&mode=***" in preview
    assert api_secret not in preview
    assert "user:" not in preview
    assert "TopSecretPass" not in preview
    assert "fragtok" not in preview
    assert "custom-secret-value" not in preview
    assert header_secret not in preview
    assert "headers=[Authorization, X-Custom]" in preview


def test_format_target_preview_redacts_username_only_userinfo() -> None:
    cfg = ServerConfig(
        client="vscode",
        name="token-user",
        source=Path("mcp.json"),
        url="https://mysecrettoken@mcp.example.com/mcp?auth_token=qsec#frag",
    )

    preview = format_target_preview(cfg)

    assert preview == "https://***@mcp.example.com/mcp?auth_token=***"
    assert "mysecrettoken" not in preview
    assert "qsec" not in preview
    assert "frag" not in preview


def test_format_target_preview_unconfigured_and_malformed_url() -> None:
    unconf_stdio = ServerConfig(client="c", name="empty", source=Path("mcp.json"))
    assert format_target_preview(unconf_stdio) == "<unconfigured>"

    class _EmptyHttp(ServerConfig):
        @property
        def transport(self) -> str:  # type: ignore[override]
            return "http"

    assert format_target_preview(_EmptyHttp(client="c", name="empty", source=Path("mcp.json"))) == (
        "<unconfigured>"
    )

    gh_secret = "ghp_" + "B" * 36
    malformed = ServerConfig(
        client="c",
        name="bad",
        source=Path("mcp.json"),
        url=f"http://[invalid-ipv6/{gh_secret}",
    )
    malformed_preview = format_target_preview(malformed)
    assert gh_secret not in malformed_preview
    assert "ghp_…" in malformed_preview


def test_collect_connect_consent_empty_returns_empty_and_silent() -> None:
    console, buf = _make_console()
    approved, declined = collect_connect_consent([], stderr_console=console)
    assert approved == []
    assert declined == []
    assert buf.getvalue() == ""


def test_collect_connect_consent_orders_stdio_first_no_truncation_and_per_target_answers() -> None:
    configs = [
        ServerConfig(
            client="c",
            name="remote1",
            source=Path("mcp.json"),
            url="https://one.example.com/mcp?token=secret1",
            headers={"Authorization": "Bearer secret-header-1"},
        ),
        ServerConfig(
            client="c",
            name="stdio1",
            source=Path("mcp.json"),
            command="node",
            args=("s1.js",),
            env={"API_KEY": "env-secret-1"},
        ),
        ServerConfig(
            client="c",
            name="remote2",
            source=Path("mcp.json"),
            url="https://two.example.com/mcp",
        ),
        ServerConfig(
            client="c",
            name="stdio2",
            source=Path("mcp.json"),
            command="python",
            args=("s2.py",),
        ),
        ServerConfig(
            client="c",
            name="stdio3",
            source=Path("mcp.json"),
            command="python",
            args=("s3.py",),
        ),
        ServerConfig(
            client="c",
            name="stdio4",
            source=Path("mcp.json"),
            command="python",
            args=("s4.py",),
        ),
        ServerConfig(
            client="c",
            name="stdio5",
            source=Path("mcp.json"),
            command="python",
            args=("s5.py",),
        ),
    ]
    responses = iter(["y", " YES ", "", "n", "maybe", "Y", "nope"])
    prompts: list[str] = []

    def _input(prompt: str) -> str:
        prompts.append(prompt)
        return next(responses)

    console, buf = _make_console()
    approved, declined = collect_connect_consent(
        configs,
        input_fn=_input,
        stderr_console=console,
    )

    assert [c.name for c in approved] == ["stdio1", "stdio2", "remote1"]
    assert [c.name for c in declined] == ["stdio3", "stdio4", "stdio5", "remote2"]
    output = buf.getvalue()
    assert "Connecting to 7 server(s); this launches:" in output
    assert "more)" not in output
    assert "secret1" not in output
    assert "secret-header-1" not in output
    assert "env-secret-1" not in output
    assert output.index("c:stdio1") < output.index("c:remote1")
    assert output.index("c:stdio5") < output.index("c:remote1")
    assert len(prompts) == 7
    assert prompts[0] == "Allow connecting to c:stdio1 (stdio)? [y/N]: "
    assert prompts[-1] == "Allow connecting to c:remote2 (http)? [y/N]: "


def test_collect_connect_consent_eof_declines_fail_closed() -> None:
    configs = [
        ServerConfig(client="c", name="s1", source=Path("mcp.json"), command="python"),
        ServerConfig(client="c", name="s2", source=Path("mcp.json"), command="node"),
    ]

    def _eof(_prompt: str) -> str:
        raise EOFError

    console, buf = _make_console()
    approved, declined = collect_connect_consent(
        configs,
        input_fn=_eof,
        stderr_console=console,
    )

    assert approved == []
    assert [c.name for c in declined] == ["s1", "s2"]
    assert "c:s1" in buf.getvalue()
    assert "c:s2" in buf.getvalue()


def test_collect_connect_consent_keyboard_interrupt_declines_remaining() -> None:
    configs = [
        ServerConfig(client="c", name="s1", source=Path("mcp.json"), command="python"),
        ServerConfig(client="c", name="s2", source=Path("mcp.json"), command="node"),
        ServerConfig(client="c", name="s3", source=Path("mcp.json"), command="uvx"),
    ]
    calls = 0

    def _interrupt(_prompt: str) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            return "yes"
        raise KeyboardInterrupt

    console, buf = _make_console()
    approved, declined = collect_connect_consent(
        configs,
        input_fn=_interrupt,
        stderr_console=console,
    )

    assert [c.name for c in approved] == ["s1"]
    assert [c.name for c in declined] == ["s2", "s3"]
    assert "Aborted by user" in buf.getvalue()


def test_collect_connect_consent_auto_approve_prints_all_targets_without_prompting() -> None:
    env_secret = "AUTO_APPROVE_ENV_SECRET_999"
    configs = [
        ServerConfig(
            client="c",
            name=f"srv{idx}",
            source=Path("mcp.json"),
            command="python",
            args=(f"srv{idx}.py",),
            env={"SECRET_KEY": env_secret},
        )
        for idx in range(7)
    ]

    def _must_not_prompt(_prompt: str) -> str:
        raise AssertionError("input_fn must not be called when auto_approve=True")

    console, buf = _make_console()
    approved, declined = collect_connect_consent(
        configs,
        auto_approve=True,
        input_fn=_must_not_prompt,
        stderr_console=console,
    )

    assert approved == configs
    assert declined == []
    output = buf.getvalue()
    assert "Connecting to 7 server(s); this launches:" in output
    for idx in range(7):
        assert f"c:srv{idx}" in output
        assert f"srv{idx}.py" in output
    assert "more)" not in output
    assert env_secret not in output
    assert "env=[SECRET_KEY]" in output
