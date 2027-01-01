# VetLock Release Process, Packaging & Provenance

**Current Target:** `v1.0.1`  
**Package Format:** PEP 517 (`hatchling`) pure-Python wheel (`py3-none-any`) + source distribution (`.tar.gz`).

> **Governance Rule:** Do **not** publish to PyPI, create GitHub Releases, or push release tags without explicit maintainer approval.

---

## 1. Pre-Release Checklist

- [ ] `pyproject.toml`, `src/vetlock/__init__.py`, `CHANGELOG.md`, `README.md`, and `docs/threat-model.md` agree on the exact target version.
- [ ] `python -m ruff check .` passes with zero errors.
- [ ] `python -m mypy src` passes with zero errors (`strict = true`, Python `3.12`) on Linux CI or an authorized non-WDAC host.
- [ ] `python -m pytest -m "not ml" -v` passes across Ubuntu, Windows, and macOS (Python `3.12` and `3.13`).
- [ ] `python -m build` produces both `dist/vetlock-<version>-py3-none-any.whl` and `dist/vetlock-<version>.tar.gz`.
- [ ] Fresh isolated virtual environment installation succeeds for:
  1. Built wheel (`pip install dist/vetlock-<version>-py3-none-any.whl`)
  2. Core source install (`pip install .`)
  3. Live extra (`pip install ".[live]"`)
  4. Development extra (`pip install -e ".[dev,live]"`)
  5. Optional ML extra (`pip install ".[ml]"`, where GPU/CPU PyTorch wheel is available)
- [ ] CLI smoke checks pass inside the fresh venv (`vetlock --version`, `python -m vetlock --version`, `vetlock --help`, offline `vetlock scan --schema-file ... --json`, and `pip uninstall -y vetlock`).
- [ ] Build artifact SHA-256 checksums (`SHA256SUMS.txt`, stored outside `dist/` so `dist/` contains only `.whl` and `.tar.gz`) and CycloneDX SBOM are generated and archived with the release.

---

## 2. Reproducible Local Build & Verification Commands

```bash
# 1. Build sdist and wheel cleanly
python -m pip install --upgrade build
python -m build --outdir dist

# 2. Generate SHA-256 checksums outside dist/ (keep dist/ pure .whl + .tar.gz for PyPI upload)
python -c "
import hashlib, pathlib
lines = []
for f in sorted(pathlib.Path('dist').glob('*')):
    if f.is_file():
        lines.append(f'{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}')
pathlib.Path('SHA256SUMS.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
print('\n'.join(lines))
"

# 3. Verify fresh-venv installation, CLI entry points, and clean uninstall
python -m venv /tmp/vetlock-verify
/tmp/vetlock-verify/bin/python -m pip install dist/vetlock-*.whl
/tmp/vetlock-verify/bin/vetlock --version
/tmp/vetlock-verify/bin/python -m vetlock --version
/tmp/vetlock-verify/bin/vetlock scan --schema-file tests/fixtures/corpus/mcp/benign/filesystem.json --json
/tmp/vetlock-verify/bin/python -m pip uninstall -y vetlock
```

---

## 3. Dependency Inventory & Software Bill of Materials (SBOM)

### Core Runtime Dependencies (`pyproject.toml`)
| Package | Constraint | License | Purpose |
|---|---|---|---|
| `typer` | `>=0.12` | MIT | CLI framework & argument parsing |
| `rich` | `>=13` | MIT | Sanitized terminal tables & formatting |
| `pyyaml` | `>=6.0` | MIT | `vetlock.yaml` policy loading (`safe_load`) |
| `pydantic` | `>=2.0` | MIT | Strict schema validation (`ConfigDict(extra="forbid")`) |

### Optional Feature Dependencies
| Extra | Packages | Purpose |
|---|---|---|
| `[live]` | `mcp>=1.10` | Opt-in `--connect` live MCP inspection, `observatory poll`, and `--runtime local` sandbox |
| `[ml]` | `transformers>=4.44`, `torch` | Opt-in `--ml` local Llama Prompt Guard 2 (`22M`) classifier |
| `[dev]` | `build>=1.2`, `pytest>=8`, `pytest-asyncio>=0.24`, `pytest-cov>=5`, `ruff>=0.6`, `mypy>=1.11`, `types-PyYAML>=6.0` | Build, lint, strict typing, coverage, and test automation |

### Generating a CycloneDX SBOM for Release Artifacts
```bash
python -m pip install cyclonedx-bom
cyclonedx-py environment --output-format JSON --output dist/vetlock-sbom.cdx.json
```

---

## 4. Build Provenance & PyPI Trusted Publishing

VetLock provides `.github/workflows/release.yml` configured for **PyPI Trusted Publishing (OIDC)** — zero long-lived PyPI API tokens stored in repository secrets:

1. In PyPI project settings (**Publishing -> Add a new pending publisher**), register:
   - Owner: `NingarajMN`
   - Repository: `vetlock`
   - Workflow name: `release.yml`
   - Environment name: `release`
2. In GitHub repository settings (**Environments -> `release`**), enable **Required reviewers** so no distribution can be published without explicit maintainer approval.
3. `.github/workflows/release.yml` uses `workflow_dispatch` only, generates `SHA256SUMS.txt` outside `dist/` (uploaded as a separate `release-checksums` artifact so `dist/` contains only `.whl` and `.tar.gz` for Twine/PyPI), attaches GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance@v2` — note: GitHub Artifact Attestations require a public repository or GitHub Enterprise Cloud), and publishes via `pypa/gh-action-pypi-publish@release/v1` with `id-token: write`.
