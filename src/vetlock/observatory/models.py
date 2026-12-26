from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from vetlock.models import Severity

__all__ = [
    "DriftEvent",
    "DriftTier",
    "SnapshotRecord",
    "TargetKind",
    "TargetRecord",
]

TargetKind = Literal["remote_mcp", "npm_mcp", "pypi_mcp", "skill_repo"]
DriftTier = Literal["noise", "suspicious", "malicious"]


@dataclass(frozen=True)
class TargetRecord:
    """Normalized catalog entry for an upstream MCP server, package, or skill repo."""

    canonical_id: str
    kind: TargetKind
    display_name: str
    endpoint_or_pkg: str
    sources: tuple[str, ...]
    repo_url: str | None = None
    active: bool = True


@dataclass(frozen=True)
class SnapshotRecord:
    """Immutable timestamped schema or error snapshot captured for a target."""

    id: int
    canonical_id: str
    captured_at: str
    server_version: str | None
    tools_sha256: str
    tools_json: str
    error: str | None = None


@dataclass(frozen=True)
class DriftEvent:
    """Immutable classified drift event detected between two target snapshots."""

    id: int
    canonical_id: str
    detected_at: str
    old_snapshot_id: int
    new_snapshot_id: int
    tool_name: str
    tier: DriftTier
    severity: Severity
    unversioned_mutation: bool
    added_text: str
    rule_ids: tuple[str, ...]
    summary: str
