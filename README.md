# VetLock

Local-first, offline-only static security scanner for AI coding environments (MCP configurations, offline MCP tool-schema snapshots, and `SKILL.md` / agent rule files).

> **Status:** Early v0.1.0 scaffold. See [docs/threat-model.md](docs/threat-model.md) for the security threat model and roadmap.

## Development

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
.venv/Scripts/python -m ruff check .
.venv/Scripts/python -m mypy src
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
