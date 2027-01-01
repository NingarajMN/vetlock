"""Pydantic v2 request models and shared error types for the local dashboard API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "MAX_PATH_CHARS",
    "CompilePreviewRequest",
    "DashboardError",
    "PolicyCheckRequest",
    "ScanRequest",
    "SettingsUpdate",
    "Theme",
]

MAX_PATH_CHARS = 4096
_MAX_LIST = 50

Theme = Literal["light", "dark", "system"]
PolicyTarget = Literal["claude-code", "copilot", "cursor"]

PathStr = Field(min_length=1, max_length=MAX_PATH_CHARS)


class DashboardError(Exception):
    """Structured API error rendered as ``{"error": {code, message, remediation}}``."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        remediation: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.remediation = remediation


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ScanRequest(_StrictModel):
    """Request body for ``POST /api/v1/scans`` (always strictly offline)."""

    workspace_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    config_paths: list[str] = Field(default_factory=list, max_length=_MAX_LIST)
    schema_paths: list[str] = Field(default_factory=list, max_length=_MAX_LIST)
    skills_dirs: list[str] = Field(default_factory=list, max_length=_MAX_LIST)
    include_configs: bool = True
    include_skills: bool = True
    include_pins: bool = True
    pins_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)


class PolicyCheckRequest(_StrictModel):
    """Request body for ``POST /api/v1/policies/check``."""

    policy_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    workspace_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    config_paths: list[str] = Field(default_factory=list, max_length=_MAX_LIST)
    skills_dirs: list[str] = Field(default_factory=list, max_length=_MAX_LIST)
    include_configs: bool = True
    include_skills: bool = True


class CompilePreviewRequest(_StrictModel):
    """Request body for ``POST /api/v1/policies/compile-preview`` (in-memory only)."""

    policy_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    targets: list[PolicyTarget] = Field(default_factory=list, max_length=3)


class SettingsUpdate(_StrictModel):
    """Request body for ``PUT /api/v1/settings``; omitted fields are left unchanged."""

    workspace_paths: list[str] | None = Field(default=None, max_length=_MAX_LIST)
    policy_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    pins_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    observatory_db_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    guard_audit_log_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    theme: Theme | None = None
    retention_scans: int | None = Field(default=None, ge=1, le=10_000)
