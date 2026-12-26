from __future__ import annotations

from typing import Any

from vetlock.policy.compiler import CompiledTarget
from vetlock.redaction import redact_text

__all__ = [
    "CompiledPolicyValidationError",
    "assert_valid_compiled_target",
    "validate_compiled_target",
]

_VALID_MATCHER_KEYS: frozenset[str] = frozenset({"serverUrl", "serverCommand", "serverName"})


class CompiledPolicyValidationError(ValueError):
    """Raised when a compiled IDE policy payload violates native schema invariants."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_text(message))


def _validate_matcher_list(entries: Any, field_name: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(entries, list):
        return [f"{field_name} must be a list"]

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"{field_name}[{idx}] must be an object")
            continue
        if len(entry) != 1:
            errors.append(
                f"{field_name}[{idx}] must contain exactly one matcher key, got {len(entry)}"
            )
            continue
        key, value = next(iter(entry.items()))
        if key not in _VALID_MATCHER_KEYS:
            errors.append(f"{field_name}[{idx}] has unsupported matcher key {key!r}")
            continue
        if key == "serverCommand":
            if (
                not isinstance(value, list)
                or not value
                or any(not isinstance(part, str) or not part.strip() for part in value)
            ):
                errors.append(
                    f"{field_name}[{idx}].serverCommand must be a non-empty list of strings"
                )
        elif not isinstance(value, str) or not value.strip():
            errors.append(f"{field_name}[{idx}].{key} must be a non-empty string")

    return errors


def _validate_claude_code(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    schema = payload.get("$schema")
    if not isinstance(schema, str) or not schema.strip():
        errors.append("$schema must be a non-empty string")

    managed_only = payload.get("allowManagedMcpServersOnly")
    if not isinstance(managed_only, bool):
        errors.append("allowManagedMcpServersOnly must be a boolean")

    if "allowedMcpServers" not in payload:
        errors.append("allowedMcpServers is required")
    else:
        errors.extend(_validate_matcher_list(payload["allowedMcpServers"], "allowedMcpServers"))

    if "deniedMcpServers" not in payload:
        errors.append("deniedMcpServers is required")
    else:
        errors.extend(_validate_matcher_list(payload["deniedMcpServers"], "deniedMcpServers"))

    return errors


def _validate_copilot(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    if "allowedMcpServers" not in payload:
        errors.append("allowedMcpServers is required")
    else:
        errors.extend(_validate_matcher_list(payload["allowedMcpServers"], "allowedMcpServers"))

    if "deniedMcpServers" not in payload:
        errors.append("deniedMcpServers is required")
    else:
        errors.extend(_validate_matcher_list(payload["deniedMcpServers"], "deniedMcpServers"))

    return errors


def _validate_cursor(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    schema = payload.get("$schema")
    if not isinstance(schema, str) or not schema.strip():
        errors.append("$schema must be a non-empty string")

    if "mcpAllowlist" in payload:
        allowlist = payload["mcpAllowlist"]
        if not isinstance(allowlist, list):
            errors.append("mcpAllowlist must be a list of '<server>:<tool>' strings")
        elif not allowlist:
            errors.append(
                "mcpAllowlist must be omitted rather than empty to avoid state.vscdb fallback"
            )
        else:
            for idx, item in enumerate(allowlist):
                if not isinstance(item, str) or not item.strip():
                    errors.append(f"mcpAllowlist[{idx}] must be a non-empty string")
                    continue
                server, sep, tool = item.partition(":")
                if sep != ":" or not server.strip() or not tool.strip():
                    errors.append(
                        f"mcpAllowlist[{idx}] must match '<server>:<tool>' format, got {item!r}"
                    )

    return errors


def validate_compiled_target(target: CompiledTarget) -> list[str]:
    """Validate a CompiledTarget payload against native IDE schema invariants."""
    payload = target.payload
    if not isinstance(payload, dict):
        return [redact_text("Compiled payload must be a JSON object")]

    if target.ide == "claude-code":
        errors = _validate_claude_code(payload)
    elif target.ide == "copilot":
        errors = _validate_copilot(payload)
    elif target.ide == "cursor":
        errors = _validate_cursor(payload)
    else:
        errors = [f"Unsupported target IDE: {target.ide!r}"]

    return [redact_text(err) for err in errors]


def assert_valid_compiled_target(target: CompiledTarget) -> None:
    """Raise CompiledPolicyValidationError if the compiled target fails native validation."""
    errors = validate_compiled_target(target)
    if errors:
        joined = "; ".join(errors)
        raise CompiledPolicyValidationError(
            f"Invalid compiled {target.ide} config ({target.filename}): {joined}"
        )
