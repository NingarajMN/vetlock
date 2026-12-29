from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from vetlock.models import Finding, Severity

__all__ = [
    "CanaryFile",
    "HoneytokenSpec",
    "SandboxEvent",
    "SandboxEventKind",
    "SandboxIsolationLevel",
    "SandboxReport",
    "SandboxRuntime",
    "SandboxVerdict",
]

SandboxVerdict = Literal["clean", "suspicious", "malicious", "error"]
SandboxRuntime = Literal["local", "gvisor"]
SandboxIsolationLevel = Literal["process_only", "gvisor_spec_only", "gvisor_container"]
SandboxEventKind = Literal[
    "canary_read",
    "honeytoken_exfil",
    "network_beacon",
    "suspicious_exec",
    "stateful_rugpull",
    "runtime_error",
]


@dataclass(frozen=True)
class HoneytokenSpec:
    """Synthesized format-valid honeytoken injected into the sandbox environment."""

    env_var: str
    value: str = field(repr=False)
    token_kind: str
    canary_id: str
    source: str


@dataclass(frozen=True)
class CanaryFile:
    """Canary file planted inside the isolated honeypot home directory."""

    rel_path: str
    abs_path: Path
    canary_token: str
    label: str


@dataclass(frozen=True)
class SandboxEvent:
    """Single behavioral event detected during sandboxed execution or log analysis."""

    kind: SandboxEventKind
    severity: Severity
    rule_id: str
    message: str
    evidence: str = ""
    target: str = ""


@dataclass(frozen=True)
class SandboxReport:
    """Aggregated verdict and redacted findings from a sandbox evaluation run."""

    target_cmd: str
    runtime: SandboxRuntime
    verdict: SandboxVerdict
    events: tuple[SandboxEvent, ...]
    findings: tuple[Finding, ...]
    injected_env_vars: tuple[str, ...]
    tool_list_hashes: tuple[str, ...]
    duration_ms: int
    error: str | None = None
    isolation_level: SandboxIsolationLevel = "process_only"
    measured_rules: tuple[str, ...] = ("VL502", "VL505")
    unmeasured_rules: tuple[str, ...] = ("VL501", "VL503", "VL504")
    limitations: tuple[str, ...] = ()
    tools_invoked: int = 0
