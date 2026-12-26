from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from vetlock.redaction import redact_text

__all__ = [
    "MatcherKind",
    "PolicyLoadError",
    "ServerRule",
    "SkillPolicy",
    "VetLockPolicy",
    "load_policy",
]

MatcherKind = Literal["server_url", "server_command", "server_name"]

_SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PolicyLoadError(ValueError):
    """Raised when a vetlock.yaml policy file cannot be read, parsed, or validated."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


class ServerRule(BaseModel):
    """Allow or deny rule targeting an MCP server via exactly one transport matcher."""

    model_config = ConfigDict(extra="forbid")

    server_url: str | None = None
    server_command: list[str] | None = None
    server_name: str | None = None
    cursor_name: str | None = None
    tools: list[str] = Field(default_factory=lambda: ["*"])

    @field_validator("server_url")
    @classmethod
    def _validate_server_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith(("http://", "https://")):
            raise ValueError("server_url must start with http:// or https://")
        remainder = value.split("://", 1)[1]
        if not remainder.strip():
            raise ValueError("server_url must include a host or pattern after the scheme")
        return value

    @field_validator("server_command")
    @classmethod
    def _validate_server_command(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if not value:
            raise ValueError("server_command must be a non-empty list of strings")
        if any(not part.strip() for part in value):
            raise ValueError("server_command entries must be non-empty strings")
        return value

    @field_validator("server_name")
    @classmethod
    def _validate_server_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _SERVER_NAME_RE.fullmatch(value):
            raise ValueError("server_name must match ^[a-zA-Z0-9._-]+$")
        return value

    @field_validator("cursor_name")
    @classmethod
    def _validate_cursor_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            raise ValueError("cursor_name must be a non-empty string when set")
        return value

    @field_validator("tools")
    @classmethod
    def _validate_tools(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("tools must be a non-empty list of strings")
        if any(not tool.strip() for tool in value):
            raise ValueError("tools entries must be non-empty strings")
        return value

    @model_validator(mode="after")
    def _validate_single_matcher(self) -> ServerRule:
        active = sum(
            field is not None
            for field in (self.server_url, self.server_command, self.server_name)
        )
        if active != 1:
            raise ValueError(
                "ServerRule must specify exactly one of server_url, server_command, or server_name"
            )
        return self

    @property
    def matcher_kind(self) -> MatcherKind:
        if self.server_url is not None:
            return "server_url"
        if self.server_command is not None:
            return "server_command"
        return "server_name"


class SkillPolicy(BaseModel):
    """Policy governing SHA-256 pinning for AI agent skills and rule files."""

    model_config = ConfigDict(extra="forbid")

    allowed_sha256: dict[str, str] = Field(default_factory=dict)
    block_unpinned: bool = False

    @field_validator("allowed_sha256")
    @classmethod
    def _validate_allowed_sha256(cls, value: dict[str, str]) -> dict[str, str]:
        for name, digest in value.items():
            if not name.strip():
                raise ValueError("allowed_sha256 keys must be non-empty strings")
            if not _SHA256_RE.fullmatch(digest):
                raise ValueError(
                    f"allowed_sha256 value for {name!r} must be a 64-character lowercase hex digest"
                )
        return value


class VetLockPolicy(BaseModel):
    """Top-level schema for vetlock.yaml."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    strict_managed_only: bool = True
    allow_mcp: list[ServerRule] = Field(default_factory=list)
    deny_mcp: list[ServerRule] = Field(default_factory=list)
    skills: SkillPolicy = Field(default_factory=SkillPolicy)


def load_policy(path: Path) -> VetLockPolicy:
    """Load and validate a vetlock.yaml file into a VetLockPolicy."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyLoadError(f"Failed to read policy file {path}: {exc}") from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Failed to parse YAML in {path}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise PolicyLoadError(f"Policy file {path} must contain a top-level YAML mapping")

    try:
        return VetLockPolicy.model_validate(parsed)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid policy schema in {path}: {exc}") from exc
