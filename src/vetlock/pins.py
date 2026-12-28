from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict

from vetlock.models import Finding, Severity, SkillArtifact, ToolDef
from vetlock.redaction import enforce_owner_only_permissions, redact_text

__all__ = [
    "PinStore",
    "default_pins_path",
    "project_pin_key",
    "skill_hash",
    "tool_hash",
]


class _ServerEntry(TypedDict):
    source: str
    tools: dict[str, str]


class _SkillEntry(TypedDict):
    source: str
    sha256: str


def default_pins_path() -> Path:
    """Return the default user-level pin store path evaluated at call time."""
    return Path.home() / ".vetlock" / "pins.json"


def _safe_resolve_posix(path: Path) -> str:
    """Resolve a path to POSIX form, falling back to unresolved POSIX on OS/loop errors."""
    try:
        return path.resolve().as_posix()
    except (OSError, RuntimeError):
        return path.as_posix()


def project_pin_key(
    target_key: str,
    source: Path | None,
    scope: str | None = None,
) -> str:
    """Build a project-scoped pin key incorporating canonical source path and optional scope."""
    safe_target_key = redact_text(target_key)
    if source is None:
        if scope is None:
            return f"nosource:{safe_target_key}"
        scope_digest = hashlib.sha256(f"nosource\x00{scope}".encode()).hexdigest()[:12]
        return f"{scope_digest}:{safe_target_key}"
    resolved_posix = _safe_resolve_posix(source)
    hash_input = resolved_posix if scope is None else f"{resolved_posix}\x00{scope}"
    digest = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:12]
    return f"{digest}:{safe_target_key}"


def tool_hash(tool: ToolDef) -> str:
    """Compute a deterministic SHA-256 digest of a tool's definition and metadata."""
    data: dict[str, Any] = {
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
    }
    if tool.title is not None:
        data["title"] = tool.title
    if tool.output_schema is not None:
        data["output_schema"] = tool.output_schema
    if tool.annotations is not None:
        data["annotations"] = tool.annotations
    payload = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _script_rel_posix(script_path: Path, skill_dir: Path) -> str:
    """Return a stable POSIX path for a companion script relative to its skill directory."""
    try:
        return script_path.relative_to(skill_dir).as_posix()
    except ValueError:
        pass
    try:
        return script_path.resolve().relative_to(skill_dir.resolve()).as_posix()
    except (ValueError, OSError, RuntimeError):
        return script_path.name


def skill_hash(artifact: SkillArtifact) -> str:
    """Compute a deterministic SHA-256 digest of skill prose and all companion scripts."""
    hasher = hashlib.sha256()
    content_bytes = artifact.content.encode("utf-8")
    hasher.update(b"SKILL_CONTENT\x00")
    hasher.update(f"{len(content_bytes)}\x00".encode())
    hasher.update(content_bytes)

    skill_dir = artifact.path.parent
    indexed_scripts = sorted(
        (
            (_script_rel_posix(script_path, skill_dir), script_path)
            for script_path in artifact.companion_scripts
        ),
        key=lambda item: (item[0], item[1].as_posix()),
    )
    for rel_posix, script_path in indexed_scripts:
        rel_bytes = rel_posix.encode("utf-8")
        try:
            raw = script_path.read_bytes()
        except FileNotFoundError:
            hasher.update(b"SCRIPT_MISSING\x00" + rel_bytes + b"\x00")
        except OSError:
            hasher.update(b"SCRIPT_UNREADABLE\x00" + rel_bytes + b"\x00")
        else:
            hasher.update(
                b"SCRIPT\x00"
                + rel_bytes
                + b"\x00"
                + f"{len(raw)}\x00".encode()
                + raw
            )

    return hasher.hexdigest()


def _parse_store_data(
    raw: object,
) -> tuple[dict[str, _ServerEntry], dict[str, _SkillEntry]] | None:
    """Validate and normalize parsed JSON into version-1 server and skill pin maps."""
    if not isinstance(raw, dict):
        return None
    version = raw.get("version")
    if type(version) is not int or version != 1:
        return None

    raw_servers = raw.get("servers")
    raw_skills = raw.get("skills")
    if not isinstance(raw_servers, dict) or not isinstance(raw_skills, dict):
        return None

    servers: dict[str, _ServerEntry] = {}
    for pin_key, entry in raw_servers.items():
        if not isinstance(pin_key, str) or not isinstance(entry, dict):
            return None
        source = entry.get("source")
        tools = entry.get("tools")
        if not isinstance(source, str) or not isinstance(tools, dict):
            return None
        parsed_tools: dict[str, str] = {}
        for tool_name, digest in tools.items():
            if not isinstance(tool_name, str) or not isinstance(digest, str):
                return None
            parsed_tools[tool_name] = digest
        servers[pin_key] = {"source": source, "tools": parsed_tools}

    skills: dict[str, _SkillEntry] = {}
    for pin_key, entry in raw_skills.items():
        if not isinstance(pin_key, str) or not isinstance(entry, dict):
            return None
        source = entry.get("source")
        sha256 = entry.get("sha256")
        if not isinstance(source, str) or not isinstance(sha256, str):
            return None
        skills[pin_key] = {"source": source, "sha256": sha256}

    return servers, skills


def _tool_digests_by_name(
    tools: Sequence[ToolDef],
) -> tuple[dict[str, str], dict[str, int], dict[str, Path | None]]:
    """Compute per-name digests (hashing sorted duplicates), counts, and first source."""
    grouped: dict[str, list[str]] = {}
    sources: dict[str, Path | None] = {}
    for tool in tools:
        safe_name = redact_text(tool.name)
        grouped.setdefault(safe_name, []).append(tool_hash(tool))
        sources.setdefault(safe_name, tool.source)

    digests: dict[str, str] = {}
    counts: dict[str, int] = {}
    for name, item_digests in sorted(grouped.items()):
        counts[name] = len(item_digests)
        if len(item_digests) == 1:
            digests[name] = item_digests[0]
        else:
            payload = "dup:" + ",".join(sorted(item_digests))
            digests[name] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return digests, counts, sources


class PinStore:
    """Persistent, project-scoped hash baseline store for MCP servers and skills."""

    def __init__(self, path: Path, *, read_only: bool = False) -> None:
        self.path = path
        self.read_only = read_only
        self.load_failed = False
        self.warnings: list[str] = []
        self._servers: dict[str, _ServerEntry] = {}
        self._skills: dict[str, _SkillEntry] = {}

        try:
            exists = self.path.exists()
        except OSError as exc:
            self.load_failed = True
            self.warnings.append(
                redact_text(f"Unable to read pin store at {self.path}: {exc}")
            )
            return

        if not exists:
            return

        try:
            text = self.path.read_text(encoding="utf-8")
            parsed: object = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._handle_corrupt_store("Corrupt or unreadable pin store")
            return
        except OSError as exc:
            self.load_failed = True
            self.warnings.append(
                redact_text(f"Unable to read pin store at {self.path}: {exc}")
            )
            return

        validated = _parse_store_data(parsed)
        if validated is None:
            self._handle_corrupt_store("Unsupported or invalid pin store schema")
            return

        self._servers, self._skills = validated

    def _handle_corrupt_store(self, reason: str) -> None:
        self.load_failed = True
        self._servers = {}
        self._skills = {}
        if self.read_only:
            self.warnings.append(
                redact_text(f"{reason} at {self.path}; left untouched in read-only mode")
            )
            return
        try:
            backup = self._backup_corrupt_file()
        except OSError as exc:
            self.warnings.append(
                redact_text(
                    f"{reason} at {self.path}; failed to back up ({exc}) "
                    "and initialized empty baseline"
                )
            )
            return
        self.warnings.append(
            redact_text(
                f"{reason} at {self.path}; backed up to {backup} and initialized empty baseline"
            )
        )

    def _backup_corrupt_file(self) -> Path:
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        candidate = self.path.with_name(f"{self.path.name}.corrupt-{ts}")
        counter = 1
        while candidate.exists():
            candidate = self.path.with_name(f"{self.path.name}.corrupt-{ts}-{counter}")
            counter += 1
        os.replace(self.path, candidate)
        return candidate

    def is_server_pinned(self, pin_key: str) -> bool:
        """Return True when the given project-scoped server key has a saved baseline."""
        return pin_key in self._servers

    def diff_server(
        self,
        pin_key: str,
        target_key: str,
        tools: Sequence[ToolDef],
        source: Path | None = None,
    ) -> list[Finding]:
        """Compare observed MCP tools against the pinned baseline without mutating store."""
        current_digests, current_counts, current_sources = _tool_digests_by_name(tools)
        findings: list[Finding] = []

        if pin_key not in self._servers:
            findings.append(
                Finding(
                    rule_id="VL300",
                    severity=Severity.INFO,
                    target_key=target_key,
                    message=f"MCP server '{target_key}' has no approved pin baseline",
                    evidence=f"tools={len(tools)}",
                    tool=None,
                    source=source,
                )
            )
            for name, count in current_counts.items():
                if count > 1:
                    findings.append(
                        Finding(
                            rule_id="VL301",
                            severity=Severity.CRITICAL,
                            target_key=target_key,
                            message=(
                                f"Duplicate tool name '{name}' advertised by server "
                                "(integrity ambiguity)"
                            ),
                            evidence=f"count={count} actual={current_digests[name][:12]}",
                            tool=name,
                            source=current_sources[name] or source,
                        )
                    )
            return findings

        pinned_tools = self._servers[pin_key]["tools"]
        for name in sorted(set(current_digests) | set(pinned_tools)):
            if name in current_digests and current_counts[name] > 1:
                actual_digest = current_digests[name]
                ev = (
                    f"count={current_counts[name]} "
                    f"expected={pinned_tools[name][:12]} actual={actual_digest[:12]}"
                    if name in pinned_tools
                    else f"count={current_counts[name]} actual={actual_digest[:12]}"
                )
                findings.append(
                    Finding(
                        rule_id="VL301",
                        severity=Severity.CRITICAL,
                        target_key=target_key,
                        message=(
                            f"Duplicate tool name '{name}' advertised by server "
                            "(integrity ambiguity)"
                        ),
                        evidence=ev,
                        tool=name,
                        source=current_sources[name] or source,
                    )
                )
                continue
            if name in current_digests and name in pinned_tools:
                actual_digest = current_digests[name]
                expected_digest = pinned_tools[name]
                if actual_digest != expected_digest:
                    findings.append(
                        Finding(
                            rule_id="VL301",
                            severity=Severity.CRITICAL,
                            target_key=target_key,
                            message=(
                                f"Pinned MCP tool '{name}' definition changed "
                                "(possible rug pull)"
                            ),
                            evidence=(
                                f"expected={expected_digest[:12]} actual={actual_digest[:12]}"
                            ),
                            tool=name,
                            source=current_sources[name] or source,
                        )
                    )
            elif name in current_digests:
                actual_digest = current_digests[name]
                findings.append(
                    Finding(
                        rule_id="VL302",
                        severity=Severity.MEDIUM,
                        target_key=target_key,
                        message=f"New MCP tool '{name}' added since baseline was pinned",
                        evidence=f"sha256={actual_digest[:12]}",
                        tool=name,
                        source=current_sources[name] or source,
                    )
                )
            else:
                expected_digest = pinned_tools[name]
                findings.append(
                    Finding(
                        rule_id="VL303",
                        severity=Severity.LOW,
                        target_key=target_key,
                        message=f"Previously pinned MCP tool '{name}' was removed from server",
                        evidence=f"expected={expected_digest[:12]}",
                        tool=name,
                        source=source,
                    )
                )

        return findings

    def update_server(
        self,
        pin_key: str,
        tools: Sequence[ToolDef],
        source: Path | None = None,
    ) -> None:
        """Record or update the baseline tool digests for a project-scoped server key."""
        stored_source = redact_text(_safe_resolve_posix(source)) if source is not None else ""
        stored_tools, _, _ = _tool_digests_by_name(tools)
        self._servers[pin_key] = {
            "source": stored_source,
            "tools": stored_tools,
        }

    def is_skill_pinned(self, pin_key: str) -> bool:
        """Return True when the given project-scoped skill key has a saved baseline."""
        return pin_key in self._skills

    def diff_skill(self, pin_key: str, artifact: SkillArtifact) -> list[Finding]:
        """Compare a skill or rule artifact against its pinned baseline without mutating store."""
        if pin_key not in self._skills:
            return [
                Finding(
                    rule_id="VL304",
                    severity=Severity.INFO,
                    target_key=artifact.key,
                    message=f"Skill or rule '{artifact.key}' has no approved pin baseline",
                    evidence=f"scripts={len(artifact.companion_scripts)}",
                    source=artifact.path,
                )
            ]

        expected_digest = self._skills[pin_key]["sha256"]
        actual_digest = skill_hash(artifact)
        if actual_digest != expected_digest:
            return [
                Finding(
                    rule_id="VL305",
                    severity=Severity.CRITICAL,
                    target_key=artifact.key,
                    message=(
                        f"Pinned skill, rule, or companion script for '{artifact.key}' changed"
                    ),
                    evidence=f"expected={expected_digest[:12]} actual={actual_digest[:12]}",
                    source=artifact.path,
                )
            ]

        return []

    def update_skill(self, pin_key: str, artifact: SkillArtifact) -> None:
        """Record or update the baseline digest for a skill or rule artifact."""
        self._skills[pin_key] = {
            "source": redact_text(_safe_resolve_posix(artifact.path)),
            "sha256": skill_hash(artifact),
        }

    def save(self) -> None:
        """Atomically persist the pin store to disk via temp file, fsync, and os.replace."""
        parent = self.path.parent
        parent_existed = parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed:
            enforce_owner_only_permissions(parent, is_dir=True)
        payload: dict[str, Any] = {
            "version": 1,
            "servers": dict(sorted(self._servers.items())),
            "skills": dict(sorted(self._skills.items())),
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(serialized)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, self.path)
            enforce_owner_only_permissions(self.path)
        except BaseException:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            raise
