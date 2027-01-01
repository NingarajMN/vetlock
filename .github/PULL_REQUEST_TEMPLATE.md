## Summary
<!-- Briefly describe what this PR changes and why. -->

## Related Issue
<!-- Closes #... (if applicable) -->

## Type of Change
- [ ] Bug fix (non-breaking)
- [ ] New feature (backward-compatible)
- [ ] Security hardening
- [ ] Documentation / examples
- [ ] Tests / benchmarks / CI

## Security & Engineering Checklist
- [ ] Preserves offline-by-default behavior (no silent network calls, telemetry, or unconsented MCP execution)
- [ ] All new/modified outputs, logs, errors, and persisted files pass through `vetlock.redaction`
- [ ] File writes use `vetlock.atomic_io` (atomic replacement + symlink refusal)
- [ ] Strict typing preserved (`python -m mypy src` passes with `0` errors and `0` `# type: ignore` in `src/`)
- [ ] `python -m ruff check .` passes with `0` errors
- [ ] `python -m pytest -m "not ml"` passes with meaningful unit/regression tests (synthetic fixtures only, no real secrets)
- [ ] Relevant documentation (`README.md`, `CHANGELOG.md`, `docs/`) updated if CLI flags, rules, or behavior changed

## Verification Evidence
<!-- Paste exact command outputs and test counts observed. -->
