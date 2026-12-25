# Pull Request Review Template

Use this checklist when reviewing pull requests to keep feedback thorough and actionable.

## Review Dimensions

- **Scope:** Does the PR solve one cohesive problem without unrelated refactoring?
- **Correctness:** Are edge cases (empty inputs, nulls, timeouts, concurrent writes) handled cleanly?
- **Security:** Are inputs validated, queries parameterized, secrets sourced from env/vault references, and errors free of sensitive data?
- **Performance:** Are there N+1 queries, unbounded loops, or blocking calls on hot paths?
- **Tests:** Do automated tests cover the changed behavior and regression cases?
- **Documentation & Rollback:** Are public API changes documented, and is there a safe rollback path for migrations or config changes?

## Feedback Style

- Prefix optional polish suggestions with `nit:` so authors can distinguish blockers from preferences.
- Explain *why* a change matters and provide a concrete suggestion when requesting edits.
