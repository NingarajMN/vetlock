from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CoverageStats",
    "Finding",
    "PromptDef",
    "ResourceDef",
    "SchemaSnapshot",
    "ServerConfig",
    "ServerInspection",
    "Severity",
    "SkillArtifact",
    "TargetError",
    "ToolDef",
]


class Severity(IntEnum):
    """Severity levels for VetLock findings, ordered from least to most severe."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class ServerConfig:
    """Normalized MCP server entry discovered from a client configuration file."""

    client: str
    name: str
    source: Path
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    scope: str | None = None

    @property
    def key(self) -> str:
        """Stable identifier combining client name and server name."""
        return f"{self.client}:{self.name}"

    @property
    def transport(self) -> Literal["stdio", "http"]:
        """Transport inferred from whether an HTTP URL is configured."""
        return "http" if self.url else "stdio"


@dataclass(frozen=True)
class ToolDef:
    """Single MCP tool definition loaded from a schema snapshot or live server."""

    server_key: str
    name: str
    description: str
    input_schema: dict[str, Any]
    source: Path | None = None
    title: str | None = None
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None


@dataclass(frozen=True)
class PromptDef:
    """Single MCP prompt definition returned by ``prompts/list``."""

    server_key: str
    name: str
    description: str
    arguments: tuple[dict[str, Any], ...] = ()
    source: Path | None = None


@dataclass(frozen=True)
class ResourceDef:
    """Single MCP resource or resource template returned by ``resources/*list``."""

    server_key: str
    uri: str
    name: str
    description: str
    mime_type: str | None = None
    is_template: bool = False
    source: Path | None = None


@dataclass(frozen=True)
class ServerInspection:
    """Complete MCP protocol inspection result for a live server session."""

    server_key: str
    tools: tuple[ToolDef, ...]
    prompts: tuple[PromptDef, ...] = ()
    resources: tuple[ResourceDef, ...] = ()
    instructions: str | None = None
    server_version: str | None = None
    protocol_version: str | None = None
    capabilities: Mapping[str, Any] = field(default_factory=dict)
    partial_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class SchemaSnapshot:
    """Offline MCP tool schema snapshot for a server."""

    server: str
    source: Path
    tools: tuple[ToolDef, ...]


@dataclass(frozen=True)
class SkillArtifact:
    """Discovered agent skill or instruction/rule file and its companion scripts."""

    kind: Literal["skill", "rule"]
    name: str
    path: Path
    content: str
    companion_scripts: tuple[Path, ...] = ()

    @property
    def key(self) -> str:
        """Stable identifier combining artifact kind and name."""
        return f"{self.kind}:{self.name}"


@dataclass(frozen=True)
class Finding:
    """Security finding produced by a VetLock checker."""

    rule_id: str
    severity: Severity
    target_key: str
    message: str
    evidence: str = ""
    tool: str | None = None
    source: Path | None = None
    fingerprint: str | None = None
    confidence: Literal["high", "medium", "low"] | None = None


@dataclass(frozen=True)
class TargetError:
    """Error recorded while reading or parsing a scan target without aborting the scan."""

    target_kind: Literal[
        "config",
        "schema",
        "skill",
        "pin_store",
        "registry",
        "live_server",
        "policy",
        "sandbox",
    ]
    path: Path
    message: str
    failure_code: str | None = None
    is_failure: bool = True


@dataclass(frozen=True)
class CoverageStats:
    """Summary counts of scanned, failed, and skipped targets for a scan run."""

    configs_scanned: int = 0
    configs_failed: int = 0
    schemas_scanned: int = 0
    schemas_failed: int = 0
    skills_scanned: int = 0
    skills_failed: int = 0
    skipped: int = 0

    @property
    def has_failures(self) -> bool:
        """True if any target failed to load or parse."""
        return (self.configs_failed + self.schemas_failed + self.skills_failed) > 0
