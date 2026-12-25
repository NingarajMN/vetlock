# Git Commit Helper

Follow Conventional Commits when preparing commits so changelogs and release automation stay accurate.

## Commit Structure

```text
<type>(<optional scope>): <short imperative summary>

<optional body explaining why the change was made>

<optional footer, e.g. Closes #123>
```

Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`.

## Pre-Commit Checklist

1. Inspect staged changes with `git diff --staged` and review untracked files via `git status`.
2. Stage cohesive hunks with `git add -p` so unrelated edits stay in separate commits.
3. Confirm no local secrets, private keys, or API tokens are included in the staged diff.
4. Keep each commit building cleanly and passing unit tests before pushing.
5. Rewrite local-only branch history with `git rebase -i main`, never force-push shared branches.
