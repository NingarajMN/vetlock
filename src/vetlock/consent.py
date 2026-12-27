from __future__ import annotations

import shlex
from collections.abc import Callable, Sequence
from urllib.parse import urlsplit, urlunsplit

from rich.console import Console
from rich.text import Text

from vetlock.models import ServerConfig
from vetlock.redaction import redact_text
from vetlock.report import _console_safe

__all__ = [
    "collect_connect_consent",
    "format_target_preview",
]


def _redact_url_for_preview(raw_url: str) -> str:
    """Redact URL query parameter values, fragments, credentials, and embedded secrets."""
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return redact_text(raw_url)

    sanitized_query = ""
    if parts.query:
        redacted_pairs: list[str] = []
        for item in parts.query.split("&"):
            if not item:
                continue
            key, _sep, _value = item.partition("=")
            redacted_pairs.append(f"{key}=***")
        sanitized_query = "&".join(redacted_pairs)

    sanitized_fragment = "***" if parts.fragment else ""
    rebuilt = urlunsplit(
        (parts.scheme, parts.netloc, parts.path, sanitized_query, sanitized_fragment)
    )
    return redact_text(rebuilt)


def format_target_preview(cfg: ServerConfig) -> str:
    """Format a single ServerConfig safely for stderr consent display.

    Raw environment variable values, HTTP header values, and URL query parameter
    values are never included.
    """
    if cfg.transport == "http":
        base = _redact_url_for_preview(cfg.url) if cfg.url else "<unconfigured>"
        if cfg.headers:
            keys = ", ".join(sorted(cfg.headers.keys()))
            raw_preview = f"{base} headers=[{keys}]"
        else:
            raw_preview = base
    else:
        base = shlex.join([cfg.command, *cfg.args]) if cfg.command else "<unconfigured>"
        if cfg.env:
            keys = ", ".join(sorted(cfg.env.keys()))
            raw_preview = f"{base} env=[{keys}]"
        else:
            raw_preview = base
    return _console_safe(redact_text(raw_preview))


def _write_stderr_line(console: Console, text: str) -> None:
    console.print(Text(_console_safe(redact_text(text))), soft_wrap=True)


def _write_stderr_prompt(console: Console, prompt: str) -> None:
    console.print(Text(prompt), end="", soft_wrap=True)
    flush = getattr(console.file, "flush", None)
    if callable(flush):
        flush()


def collect_connect_consent(
    configs: Sequence[ServerConfig],
    *,
    auto_approve: bool = False,
    input_fn: Callable[[str], str] | None = None,
    stderr_console: Console | None = None,
) -> tuple[list[ServerConfig], list[ServerConfig]]:
    """Display all target previews on stderr and collect per-target connect consent.

    Returns ``(approved_configs, declined_configs)``. Stdio targets are shown
    before remote HTTP targets without truncation. Empty input, unrecognized
    responses, and ``EOFError`` fail closed by declining the target.
    """
    if not configs:
        return [], []

    console = stderr_console if stderr_console is not None else Console(stderr=True)
    ordered = [
        *(cfg for cfg in configs if cfg.transport == "stdio"),
        *(cfg for cfg in configs if cfg.transport != "stdio"),
    ]

    _write_stderr_line(
        console,
        f"Connecting to {len(ordered)} server(s); this launches:",
    )
    for cfg in ordered:
        preview = format_target_preview(cfg)
        _write_stderr_line(console, f"  - {cfg.key} ({cfg.transport}): {preview}")

    if auto_approve:
        return list(configs), []

    approved: list[ServerConfig] = []
    declined: list[ServerConfig] = []

    for idx, cfg in enumerate(ordered):
        prompt = _console_safe(
            redact_text(f"Allow connecting to {cfg.key} ({cfg.transport})? [y/N]: ")
        )
        _write_stderr_prompt(console, prompt)
        try:
            answer = input() if input_fn is None else input_fn(prompt)
        except EOFError:
            _write_stderr_line(console, "")
            declined.append(cfg)
            continue
        except KeyboardInterrupt:
            _write_stderr_line(
                console,
                "Aborted by user; declining remaining server(s).",
            )
            declined.extend(ordered[idx:])
            break

        if answer.strip().lower() in ("y", "yes"):
            approved.append(cfg)
        else:
            declined.append(cfg)

    return approved, declined
