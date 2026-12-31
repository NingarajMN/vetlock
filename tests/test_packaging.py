from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

from vetlock import __version__
from vetlock.observatory.poller import RESEARCH_USER_AGENT

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_metadata_and_version_consistency() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]

    assert project["name"] == "vetlock"
    assert project["version"] == __version__
    assert project["license"] == {"text": "Apache-2.0"}
    assert project["requires-python"] == ">=3.12"
    assert project["scripts"]["vetlock"] == "vetlock.cli:app"
    assert "Repository" in project["urls"]
    assert "Changelog" in project["urls"]
    assert "live" in project["optional-dependencies"]
    assert "ml" in project["optional-dependencies"]
    assert "dev" in project["optional-dependencies"]


def test_research_user_agent_tracks_package_version() -> None:
    assert f"VetLock-Observatory/{__version__}" in RESEARCH_USER_AGENT


def test_python_module_entrypoint_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "vetlock", "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert __version__ in result.stdout
