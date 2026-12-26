"""Cross-IDE managed MCP & skill policy schema, compiler, validator, and evaluator."""
from __future__ import annotations

from vetlock.policy.compiler import (
    ALL_TARGETS,
    CompatibilityItem,
    CompiledTarget,
    CompileResult,
    SupportLevel,
    TargetIDE,
    compile_policy,
)
from vetlock.policy.evaluator import evaluate_policy, matches_server_rule
from vetlock.policy.schema import (
    PolicyLoadError,
    ServerRule,
    SkillPolicy,
    VetLockPolicy,
    load_policy,
)
from vetlock.policy.validator import (
    CompiledPolicyValidationError,
    assert_valid_compiled_target,
    validate_compiled_target,
)

__all__ = [
    "ALL_TARGETS",
    "CompatibilityItem",
    "CompiledPolicyValidationError",
    "CompiledTarget",
    "CompileResult",
    "PolicyLoadError",
    "ServerRule",
    "SkillPolicy",
    "SupportLevel",
    "TargetIDE",
    "VetLockPolicy",
    "assert_valid_compiled_target",
    "compile_policy",
    "evaluate_policy",
    "load_policy",
    "matches_server_rule",
    "validate_compiled_target",
]
