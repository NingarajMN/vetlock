from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest

from vetlock.net_security import (
    DestinationBlockedError,
    default_dns_resolver,
    validate_destination_url,
    validate_timeout,
)
from vetlock.observatory.client import (
    _extract_npm_packages,
    _extract_pypi_packages,
    _extract_python_modules,
    _normalize_command_name,
    _strip_npm_version,
    _strip_pypi_version,
)
from vetlock.skill_discovery import (
    MAX_SKILL_FILE_BYTES,
    _artifact_name,
    _collect_companion_scripts,
    _read_utf8_text,
    discover_skills,
)


def test_skill_discovery_edge_cases(tmp_path: Path) -> None:
    # NUL byte & oversized file rejection
    bin_file = tmp_path / "binary.md"
    bin_file.write_bytes(b"hello\x00world")
    with pytest.raises(ValueError, match="NUL bytes"):
        _read_utf8_text(bin_file)

    big_file = tmp_path / "huge.md"
    big_file.write_bytes(b"a" * (MAX_SKILL_FILE_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        _read_utf8_text(big_file)

    # Companion scripts ignores non-dir 'scripts' file and collects nested regular scripts
    skill_dir = tmp_path / "my-skill"
    skill_dir.mkdir()
    (skill_dir / "scripts").write_text("not a dir", encoding="utf-8")
    (skill_dir / "bin").mkdir()
    helper = skill_dir / "bin" / "helper.py"
    helper.write_text("print('ok')\n", encoding="utf-8")
    assert _collect_companion_scripts(skill_dir) == (helper,)

    assert _artifact_name(skill_dir / "SKILL.md", "skill") == "my-skill"
    assert _artifact_name(skill_dir / "custom.md", "skill") == "custom"
    assert _artifact_name(skill_dir / "AGENTS.md", "rule") == "AGENTS.md"

    # discover_skills: non-directory extra_dir (VL_E002), duplicate missing extra_dirs
    home = tmp_path / "home"
    cwd = tmp_path / "proj"
    home.mkdir()
    cwd.mkdir()
    not_a_dir = tmp_path / "plain.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    missing = tmp_path / "does-not-exist"
    extra_ok = tmp_path / "extra_skills"
    extra_ok.mkdir()
    (extra_ok / "guide.md").write_text("# Guide\n", encoding="utf-8")

    artifacts, errors = discover_skills(
        home,
        cwd,
        extra_dirs=[not_a_dir, missing, missing, extra_ok],
    )
    assert any(a.name == "guide.md" for a in artifacts)
    assert any(e.failure_code == "VL_E002" for e in errors)
    assert sum(1 for e in errors if "does not exist" in e.message) == 1


def test_net_security_dns_timeout_and_url_validation_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_getaddrinfo(
        host: str,
        port: int,
        type: int = 0,  # noqa: A002
    ) -> list[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1::1", port, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    assert default_dns_resolver("example.com", 443) == ("93.184.216.34", "2606:2800:220:1::1")

    with pytest.raises(ValueError, match="max_s"):
        validate_timeout(5.0, max_s=True)
    with pytest.raises(ValueError, match="max_s"):
        validate_timeout(5.0, max_s=0.0)
    with pytest.raises(ValueError, match="timeout_s"):
        validate_timeout(True)
    with pytest.raises(ValueError, match="timeout_s"):
        validate_timeout(float("inf"))

    with pytest.raises(ValueError, match="Unsupported network policy"):
        validate_destination_url("https://example.com", policy="bad")  # type: ignore[arg-type]
    with pytest.raises(DestinationBlockedError, match="string"):
        validate_destination_url(123)  # type: ignore[arg-type]
    with pytest.raises(DestinationBlockedError, match="Invalid HTTP URL"):
        validate_destination_url("https://example.com/\nfoo")
    with pytest.raises(DestinationBlockedError, match="missing hostname"):
        validate_destination_url("https:///only-path")
    with pytest.raises(DestinationBlockedError, match="Invalid port 0"):
        validate_destination_url("https://example.com:0/mcp")
    with pytest.raises(DestinationBlockedError, match="percent/zone"):
        validate_destination_url("https://[fe80::1%25eth0]/mcp")
    with pytest.raises(DestinationBlockedError, match="invalid IDNA"):
        validate_destination_url("https://" + ("é" * 70) + ".example.com/mcp")

    # resolve_dns=False skips DNS cleanly
    res = validate_destination_url("https://example.com/mcp", resolve_dns=False)
    assert res.resolved_ips == ()

    # DNS failure / empty / zone-id / invalid IP
    with pytest.raises(DestinationBlockedError, match="DNS resolution failed"):
        validate_destination_url(
            "https://example.com/mcp",
            resolve_dns=True,
            resolver=lambda _h, _p: (_ for _ in ()).throw(OSError("nxdomain")),
        )
    with pytest.raises(DestinationBlockedError, match="returned no IP"):
        validate_destination_url(
            "https://example.com/mcp",
            resolve_dns=True,
            resolver=lambda _h, _p: (),
        )
    with pytest.raises(DestinationBlockedError, match="zone identifier"):
        validate_destination_url(
            "https://example.com/mcp",
            resolve_dns=True,
            resolver=lambda _h, _p: ("fe80::1%eth0",),
        )
    with pytest.raises(DestinationBlockedError, match="Invalid resolved IP"):
        validate_destination_url(
            "https://example.com/mcp",
            resolve_dns=True,
            resolver=lambda _h, _p: ("not-an-ip",),
        )


def test_observatory_client_package_extraction_branches() -> None:
    assert _normalize_command_name("  ") == ""
    assert _normalize_command_name(r"C:\Program Files\nodejs\NPX.CMD") == "npx"
    assert _normalize_command_name("/usr/local/bin/uvx") == "uvx"

    assert _strip_npm_version("") == ""
    assert _strip_npm_version("@scope-only") == ""
    assert _strip_npm_version("@acme/mcp@2.0.0") == "@acme/mcp"
    assert _strip_npm_version("plain-pkg@latest") == "plain-pkg"

    assert _strip_pypi_version("") == ""
    assert _strip_pypi_version("mcp-server>=1.0.0") == "mcp-server"

    # npm / pnpm extraction edge cases
    assert _extract_npm_packages("npm", ["--", "pkg"]) == []
    assert _extract_npm_packages("npm", ["install", "pkg"]) == []
    assert _extract_npm_packages("npm", ["exec", "--package=@acme/a@1.0", "--", "b@2"]) == [
        "@acme/a",
        "b",
    ]
    assert _extract_npm_packages("npx", ["-y", "-p", "@acme/p", "--cache", "/tmp", "pos"]) == [
        "@acme/p",
        "pos",
    ]
    assert _extract_npm_packages("npm", ["-y"]) == []

    # pipx / uvx extraction edge cases
    assert _extract_pypi_packages("pipx", ["--", "pkg"]) == []
    assert _extract_pypi_packages("pipx", ["install", "pkg"]) == []
    assert _extract_pypi_packages("pipx", ["run", "--spec=mcp-a>=1", "--", "mcp-b==2"]) == [
        "mcp-a",
        "mcp-b",
    ]
    assert _extract_pypi_packages("uvx", ["--from", "mcp-x", "--python", "3.12", "mcp-y"]) == [
        "mcp-x",
        "mcp-y",
    ]
    assert _extract_pypi_packages("pipx", ["--quiet"]) == []

    # python -m extraction edge cases
    assert _extract_python_modules(["-W", "ignore", "-m", "my_pkg.server"]) == [
        "my-pkg.server",
        "my-pkg",
    ]
    assert _extract_python_modules(["-mmy_mod"]) == ["my-mod"]
    assert _extract_python_modules(["-c", "print(1)"]) == []
    assert _extract_python_modules(["script.py", "-m", "ignored"]) == []
    assert _extract_python_modules(["--", "-m", "ignored"]) == []
