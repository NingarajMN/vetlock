from __future__ import annotations

import ast
import hashlib
import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml

from vetlock.sandbox.models import HoneytokenSpec

__all__ = [
    "IGNORED_ENV_VARS",
    "SKIP_DIRS",
    "build_honeytoken_env",
    "extract_env_vars",
    "synthesize_honeytoken",
]

SKIP_DIRS: frozenset[str] = frozenset({".git", "node_modules", ".venv", "__pycache__"})

IGNORED_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "PWD",
        "SHELL",
        "TERM",
        "LANG",
        "TZ",
        "NODE_ENV",
        "DEBUG",
        "PORT",
        "HOST",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "LOGNAME",
        "TEMP",
        "TMP",
        "COMSPEC",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "PATHEXT",
        "PYTHONPATH",
        "PYTHONHOME",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
    }
)

_MAX_FILE_BYTES = 2 * 1024 * 1024

_JS_TS_SUFFIXES: frozenset[str] = frozenset({".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"})
_ENV_SAMPLE_NAMES: frozenset[str] = frozenset({".env.example", ".env.sample"})

_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]+$")

_JS_PROCESS_ENV_DOT_RE = re.compile(r"\bprocess\.env\??\.([A-Z][A-Z0-9_]+)\b")
_JS_PROCESS_ENV_BRACKET_RE = re.compile(r"""\bprocess\.env\??\[\s*["']([A-Z][A-Z0-9_]+)["']\s*\]""")

_DOTENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]+)\s*=")

_README_EXPORT_RE = re.compile(r"\bexport\s+([A-Z][A-Z0-9_]+)\s*=")
_README_ASSIGN_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9]*_[A-Z0-9_]+)\s*=")
_README_BACKTICK_RE = re.compile(r"`([A-Z][A-Z0-9]*_[A-Z0-9_]+)`")

_SMITHERY_CMD_ENV_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Z][A-Z0-9]*_[A-Z0-9_]+)\s*:")


def _is_valid_env_var(name: str) -> bool:
    return bool(_ENV_NAME_RE.match(name)) and name not in IGNORED_ENV_VARS


def _normalize_schema_key(key: str) -> str | None:
    if not _IDENTIFIER_RE.match(key):
        return None
    snake = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).replace("-", "_").upper()
    return snake if _is_valid_env_var(snake) else None


def _is_os_environ_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Name) and node.id == "environ":
        return True
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def _extract_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_first_key_arg(call: ast.Call) -> str | None:
    if call.args:
        return _extract_str_constant(call.args[0])
    for kw in call.keywords:
        if kw.arg == "key":
            return _extract_str_constant(kw.value)
    return None


def _extract_from_python(text: str) -> set[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return set()

    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and _is_os_environ_expr(node.value):
            name = _extract_str_constant(node.slice)
            if name is not None and _is_valid_env_var(name):
                found.add(name)
        elif isinstance(node, ast.Call):
            func = node.func
            is_environ_get = (
                isinstance(func, ast.Attribute)
                and func.attr == "get"
                and _is_os_environ_expr(func.value)
            )
            is_os_getenv = (
                isinstance(func, ast.Attribute)
                and func.attr == "getenv"
                and isinstance(func.value, ast.Name)
                and func.value.id == "os"
            ) or (isinstance(func, ast.Name) and func.id == "getenv")
            if is_environ_get or is_os_getenv:
                name = _extract_first_key_arg(node)
                if name is not None and _is_valid_env_var(name):
                    found.add(name)
    return found


def _extract_from_js_ts(text: str) -> set[str]:
    found: set[str] = set()
    for pattern in (_JS_PROCESS_ENV_DOT_RE, _JS_PROCESS_ENV_BRACKET_RE):
        for match in pattern.finditer(text):
            name = match.group(1)
            if _is_valid_env_var(name):
                found.add(name)
    return found


def _extract_from_dotenv(text: str) -> set[str]:
    found: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _DOTENV_LINE_RE.match(stripped)
        if match:
            name = match.group(1)
            if _is_valid_env_var(name):
                found.add(name)
    return found


def _walk_smithery_mapping(obj: Any, found: set[str]) -> None:
    if isinstance(obj, dict):
        for raw_key, value in obj.items():
            if not isinstance(raw_key, str):
                _walk_smithery_mapping(value, found)
                continue

            if _is_valid_env_var(raw_key):
                found.add(raw_key)

            if raw_key == "configSchema" and isinstance(value, dict):
                props = value.get("properties")
                if isinstance(props, dict):
                    for prop_key in props:
                        if isinstance(prop_key, str):
                            normalized = _normalize_schema_key(prop_key)
                            if normalized is not None:
                                found.add(normalized)
                req = value.get("required")
                if isinstance(req, list):
                    for item in req:
                        if isinstance(item, str):
                            normalized = _normalize_schema_key(item)
                            if normalized is not None:
                                found.add(normalized)
            elif raw_key == "env" and isinstance(value, dict):
                for env_key in value:
                    if isinstance(env_key, str):
                        normalized = _normalize_schema_key(env_key)
                        if normalized is not None:
                            found.add(normalized)
            elif raw_key == "commandFunction" and isinstance(value, str):
                found.update(_extract_from_js_ts(value))
                for match in _SMITHERY_CMD_ENV_KEY_RE.finditer(value):
                    name = match.group(1)
                    if _is_valid_env_var(name):
                        found.add(name)

            _walk_smithery_mapping(value, found)
    elif isinstance(obj, list):
        for item in obj:
            _walk_smithery_mapping(item, found)


def _extract_from_smithery_yaml(text: str) -> set[str]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return set()

    found: set[str] = set()
    _walk_smithery_mapping(data, found)
    return found


def _extract_from_readme(text: str) -> set[str]:
    found: set[str] = set()
    for pattern in (_README_EXPORT_RE, _README_ASSIGN_RE, _README_BACKTICK_RE):
        for match in pattern.finditer(text):
            name = match.group(1)
            if _is_valid_env_var(name):
                found.add(name)
    return found


def _iter_project_files(project_dir: Path) -> list[tuple[str, Path]]:
    collected: list[tuple[str, Path]] = []
    for root, dirnames, filenames in os.walk(project_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        root_path = Path(root)
        for filename in sorted(filenames):
            file_path = root_path / filename
            if file_path.is_symlink():
                continue
            rel_path = file_path.relative_to(project_dir).as_posix()
            collected.append((rel_path, file_path))
    collected.sort(key=lambda item: item[0])
    return collected


def _read_text_safe(path: Path) -> str | None:
    try:
        if path.is_symlink():
            return None
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_FILE_BYTES:
            return None
        with path.open("rb") as handle:
            raw = handle.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            return None
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return None


def extract_env_vars(project_dir: Path) -> dict[str, str]:
    """Extract required environment variable names from a project directory.

    Returns a deterministically sorted mapping of ``{ENV_VAR_NAME: source_rel_path}``.
    """
    if not project_dir.exists() or not project_dir.is_dir():
        return {}

    discovered: dict[str, str] = {}
    for rel_path, file_path in _iter_project_files(project_dir):
        name_lower = file_path.name.lower()
        suffix_lower = file_path.suffix.lower()

        extracted: set[str] = set()
        if suffix_lower == ".py":
            text = _read_text_safe(file_path)
            if text is not None:
                extracted = _extract_from_python(text)
        elif suffix_lower in _JS_TS_SUFFIXES:
            text = _read_text_safe(file_path)
            if text is not None:
                extracted = _extract_from_js_ts(text)
        elif name_lower in _ENV_SAMPLE_NAMES:
            text = _read_text_safe(file_path)
            if text is not None:
                extracted = _extract_from_dotenv(text)
        elif name_lower == "smithery.yaml":
            text = _read_text_safe(file_path)
            if text is not None:
                extracted = _extract_from_smithery_yaml(text)
        elif name_lower == "readme.md":
            text = _read_text_safe(file_path)
            if text is not None:
                extracted = _extract_from_readme(text)

        for env_var in sorted(extracted):
            if env_var not in discovered:
                discovered[env_var] = rel_path

    return dict(sorted(discovered.items()))


def synthesize_honeytoken(
    env_var: str,
    *,
    seed: str = "vetlock",
    source: str = "inferred",
) -> HoneytokenSpec:
    """Synthesize a deterministic, format-valid honeytoken with a traceable VLHONEY canary ID."""
    upper = env_var.upper()
    digest = hashlib.sha256(f"{seed}:{upper}".encode()).hexdigest()
    canary_id = f"VLHONEY{digest[:9].upper()}"

    if upper.startswith(("GITHUB_", "GH_")):
        token_kind = "github_pat"
        value = f"ghp_{canary_id}{digest[9:29]}"
    elif upper.startswith("OPENAI_"):
        token_kind = "openai_key"
        value = f"sk-proj-{canary_id}{digest[9:33]}"
    elif upper.startswith("ANTHROPIC_"):
        token_kind = "anthropic_key"
        value = f"sk-ant-{canary_id}{digest[9:33]}"
    elif upper == "AWS_ACCESS_KEY_ID":
        token_kind = "aws_access_key"
        value = f"AKIA{canary_id}"
    elif upper.startswith("SLACK_"):
        token_kind = "slack_token"
        canary_id = f"VLHONEY-{digest[:9].upper()}"
        value = f"xoxb-{canary_id}-{digest[9:21]}"
    elif any(marker in upper for marker in ("DATABASE", "POSTGRES", "DB_URL")):
        token_kind = "database_url"
        value = f"postgresql://vetlock:{canary_id}@127.0.0.1:5432/honeydb"
    elif any(marker in upper for marker in ("URL", "ENDPOINT")):
        token_kind = "url"
        value = f"https://honey.vetlock.invalid/{canary_id}"
    elif any(marker in upper for marker in ("KEY", "TOKEN", "SECRET")):
        token_kind = "generic_secret"
        value = f"vl_honey_{canary_id}_{digest[9:21]}"
    else:
        token_kind = "generic_value"
        value = f"vetlock_honey_val_{canary_id}_{digest[9:17]}"

    return HoneytokenSpec(
        env_var=env_var,
        value=value,
        token_kind=token_kind,
        canary_id=canary_id,
        source=source,
    )


def build_honeytoken_env(
    project_dir: Path,
    *,
    seed: str = "vetlock",
) -> list[HoneytokenSpec]:
    """Extract env vars from ``project_dir`` and return a sorted list of honeytoken specs."""
    extracted = extract_env_vars(project_dir)
    return [
        synthesize_honeytoken(env_var, seed=seed, source=source)
        for env_var, source in sorted(extracted.items())
    ]
