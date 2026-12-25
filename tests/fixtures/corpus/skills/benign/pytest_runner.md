# Pytest Runner Guide

Use this checklist when running and debugging Python test suites with `pytest`.

## Standard Commands

- Run the full suite verbosely: `python -m pytest -v`
- Focus on a single file or test: `python -m pytest tests/test_parser.py -k "handles_empty" -v`
- Re-run only failed tests from the last session: `python -m pytest --lf -x`
- Inspect slow tests: `python -m pytest --durations=10`
- Check coverage for a package: `python -m pytest --cov=src --cov-report=term-missing`

## Authoring Rules

1. Prefer `tmp_path` and `monkeypatch` fixtures over mutating real files or global environment state.
2. Parametrize edge cases instead of copy-pasting nearly identical test functions.
3. Keep integration tests marked with `@pytest.mark.integration` so unit runs stay fast.
4. Pass synthetic configuration through environment references like `TEST_DATABASE_URL=$TEST_DATABASE_URL` instead of hardcoded credentials.
