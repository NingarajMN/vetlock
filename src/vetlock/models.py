from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CoverageStats",
    "Finding",
    "SchemaSnapshot",
    "ServerConfig",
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
    """Single MCP tool definition loaded from an offline schema snapshot."""

    server_key: str
    name: str
    description: str
    input_schema: dict[str, Any]
    source: Path | None = None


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


@dataclass(frozen=True)
class TargetError:
    """Error recorded while reading or parsing a scan target without aborting the scan."""

    target_kind: Literal["config", "schema", "skill"]
    path: Path
    message: str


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
