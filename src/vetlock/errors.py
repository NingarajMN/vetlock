from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

__all__ = [
    "FAILURE_CATALOG",
    "FailureCode",
    "FailureMeta",
    "is_failure_code",
]

FailureCode = Literal[
    "VL_E001",
    "VL_E002",
    "VL_E003",
    "VL_E004",
    "VL_E005",
    "VL_E006",
    "VL_E007",
    "VL_E008",
    "VL_E009",
]


@dataclass(frozen=True)
class FailureMeta:
    """Metadata describing a typed VetLock local failure code."""

    code: FailureCode
    slug: str
    description: str
    is_failure: bool


FAILURE_CATALOG: dict[FailureCode, FailureMeta] = {
    "VL_E001": FailureMeta(
        code="VL_E001",
        slug="server_connect",
        description="Live MCP server startup or connection failed.",
        is_failure=True,
    ),
    "VL_E002": FailureMeta(
        code="VL_E002",
        slug="skill_read_error",
        description="Failed to read or parse an agent skill/rule or companion script.",
        is_failure=True,
    ),
    "VL_E003": FailureMeta(
        code="VL_E003",
        slug="file_not_found",
        description="Optional config or skill path not found.",
        is_failure=False,
    ),
    "VL_E004": FailureMeta(
        code="VL_E004",
        slug="unknown_format",
        description="Unrecognized or non-MCP configuration format.",
        is_failure=False,
    ),
    "VL_E005": FailureMeta(
        code="VL_E005",
        slug="parse_error",
        description="Failed to parse configuration, schema, or policy file.",
        is_failure=True,
    ),
    "VL_E006": FailureMeta(
        code="VL_E006",
        slug="network_blocked",
        description="HTTP destination blocked by SSRF/network policy or transport error.",
        is_failure=True,
    ),
    "VL_E007": FailureMeta(
        code="VL_E007",
        slug="store_load_error",
        description="Failed to load pin store or trust registry feed.",
        is_failure=True,
    ),
    "VL_E008": FailureMeta(
        code="VL_E008",
        slug="partial_capability",
        description="Live MCP server returned partial capabilities or hit pagination/item caps.",
        is_failure=True,
    ),
    "VL_E009": FailureMeta(
        code="VL_E009",
        slug="user_declined",
        description="User declined live execution or --server filter matched no targets.",
        is_failure=True,
    ),
}


def is_failure_code(code: str | None) -> bool:
    """Return True if code counts as an incomplete-scan failure (fail-closed if unknown)."""
    if code is None:
        return True
    for meta in FAILURE_CATALOG.values():
        if meta.code == code:
            return meta.is_failure
    return True
