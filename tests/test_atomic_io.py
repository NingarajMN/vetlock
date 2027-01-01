from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from vetlock.atomic_io import (
    MAX_PATH_COMPONENT_BYTES,
    atomic_write_bytes,
    atomic_write_text,
    os_exists,
    os_read_bytes,
    os_scandir_names,
    to_os_path,
)
from vetlock.cli import _write_json_atomic as cli_write_json_atomic
from vetlock.cli import _write_text_atomic_safe as cli_write_text_atomic_safe
from vetlock.guard.installer import guard_status, install_client_hooks, uninstall_client_hooks
from vetlock.inventory.bundle import write_inventory_bundle
from vetlock.observatory.client import TrustRegistryClient
from vetlock.observatory.models import TargetRecord
from vetlock.observatory.scoring import export_registry_json
from vetlock.observatory.store import ObservatoryStore
from vetlock.pins import PinStore


def _build_nested_path(base: Path, target_length: int, filename: str) -> Path:
    """Build a nested path under ``base`` whose full path length equals ``target_length``."""
    base_str = str(base)
    remaining = target_length - len(base_str) - 1 - len(filename) - 1
    assert remaining > 0, f"base path already too long ({len(base_str)}) for target {target_length}"
    parts: list[str] = []
    while remaining > 40:
        parts.append("d" * 39)
        remaining -= 40
    if remaining > 0:
        parts.append("d" * remaining)
    candidate = base.joinpath(*parts, filename)
    assert len(str(candidate)) == target_length
    return candidate


def _cleanup_long_tree(root: Path) -> None:
    """Remove a directory tree cleanly even when Windows paths exceed MAX_PATH."""
    shutil.rmtree(to_os_path(root, force_extended=True), ignore_errors=True)


def test_atomic_write_short_path_and_existing_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "short.json"
    atomic_write_text(target, '{"v": 1}\n')
    assert os_read_bytes(target).decode("utf-8") == '{"v": 1}\n'

    # Overwrite existing file atomically and preserve UTF-8 BOM when requested.
    atomic_write_text(target, '{"v": 2}\n', has_bom=True)
    raw = os_read_bytes(target)
    assert raw == b'\xef\xbb\xbf{"v": 2}\n'
    assert os_scandir_names(tmp_path) == ["short.json"]


@pytest.mark.parametrize("target_length", [85, 234, 247, 252, 257, 265, 300])
def test_atomic_write_path_length_matrix(tmp_path: Path, target_length: int) -> None:
    """Regression matrix covering reported Windows MAX_PATH failures (247-300+ chars)."""
    root = tmp_path / f"len_{target_length}"
    min_len = len(str(root)) + 1 + len("hooks.json") + 2
    effective_len = max(target_length, min_len)
    target = _build_nested_path(root, effective_len, "hooks.json")
    try:
        atomic_write_text(target, '{"round": 1}\n')
        assert os_exists(target)
        assert os_read_bytes(target) == b'{"round": 1}\n'
        # Overwrite existing long destination cleanly and leave zero .tmp files.
        atomic_write_text(target, '{"round": 2}\n')
        assert os_read_bytes(target) == b'{"round": 2}\n'
        entries = os_scandir_names(target.parent)
        assert entries == ["hooks.json"]
    finally:
        _cleanup_long_tree(root)


def test_atomic_write_unicode_spaces_and_deep_nesting(tmp_path: Path) -> None:
    root = tmp_path / "unicode root"
    deep = (
        root
        / "folder with spaces"
        / "日本語_ディレクトリ"
        / "café_résumé_dir"
        / ("nested_" + "a" * 50)
        / ("sub_" + "b" * 50)
        / ("leaf_" + "c" * 50)
    )
    target = deep / "my config file.json"
    try:
        atomic_write_text(target, '{"hello": "世界"}\n')
        assert os_exists(target)
        assert os_read_bytes(target).decode("utf-8") == '{"hello": "世界"}\n'
        assert os_scandir_names(deep) == ["my config file.json"]
    finally:
        _cleanup_long_tree(root)


def test_atomic_write_cleans_up_temp_and_preserves_existing_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "existing.json"
    atomic_write_text(target, '{"original": true}\n')

    # Failure in pre_replace_check must clean up temp file and keep original intact.
    def _boom(_path: Path) -> None:
        raise RuntimeError("pre-replace check rejected target")

    with pytest.raises(RuntimeError, match="pre-replace check rejected target"):
        atomic_write_text(target, '{"corrupt": true}\n', pre_replace_check=_boom)

    assert os_read_bytes(target) == b'{"original": true}\n'
    assert os_scandir_names(tmp_path) == ["existing.json"]

    # Failure in os.replace must also clean up temp file and preserve existing file.
    def _fail_replace(_src: str, _dst: str) -> None:
        raise OSError(errno.EACCES, "simulated replace failure")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        atomic_write_bytes(target, b'{"new": true}\n')

    assert os_read_bytes(target) == b'{"original": true}\n'
    assert os_scandir_names(tmp_path) == ["existing.json"]


def test_atomic_write_rejects_oversized_component_with_actionable_error(tmp_path: Path) -> None:
    too_long_name = "a" * (MAX_PATH_COMPONENT_BYTES + 1) + ".json"
    target = tmp_path / too_long_name
    with pytest.raises(OSError) as exc_info:
        atomic_write_text(target, "{}\n")
    assert exc_info.value.errno == errno.ENAMETOOLONG
    assert "255-byte filesystem limit" in str(exc_info.value)
    assert os_scandir_names(tmp_path) == []


def test_atomic_write_rejects_nul_byte_in_path(tmp_path: Path) -> None:
    bad = Path(str(tmp_path) + os.sep + "bad\x00file.json")
    with pytest.raises(OSError) as exc_info:
        atomic_write_text(bad, "{}\n")
    assert exc_info.value.errno == errno.EINVAL


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits apply on non-Windows hosts")
def test_atomic_write_preserves_posix_permissions(tmp_path: Path) -> None:
    owner_target = tmp_path / "secret.json"
    atomic_write_text(owner_target, "{}\n", owner_only=True)
    assert stat.S_IMODE(owner_target.stat().st_mode) == 0o600

    policy_target = tmp_path / "policy.json"
    atomic_write_text(policy_target, "{}\n", mode=0o644)
    assert stat.S_IMODE(policy_target.stat().st_mode) == 0o644


def test_cursor_and_copilot_hooks_round_trip_on_long_windows_paths(tmp_path: Path) -> None:
    """Reproduces and verifies the reported Cursor & Copilot hook long-path scenario."""
    root = tmp_path / "guard_lp"
    home = _build_nested_path(root, max(240, len(str(root)) + 40), "u")
    try:
        for client in ("cursor", "copilot"):
            res1 = install_client_hooks(client, home=home)
            assert res1.action == "installed"
            assert len(str(res1.target_path)) >= 250

            # Second install exercises backup creation + atomic write on long path.
            res2 = install_client_hooks(client, home=home, fail_mode="open")
            assert res2.action == "updated"
            assert res2.backup_path is not None
            assert os_exists(res2.backup_path)
            assert not any(
                name.endswith(".tmp") for name in os_scandir_names(res2.target_path.parent)
            )

            statuses = guard_status([client], home=home)
            assert len(statuses) == 1
            assert statuses[0].installed is True
            assert statuses[0].error is None

            unres = uninstall_client_hooks(client, home=home)
            assert unres.action == "uninstalled"
            assert not os_exists(res1.target_path)
    finally:
        _cleanup_long_tree(root)


def test_observatory_export_and_client_cache_on_long_paths(tmp_path: Path) -> None:
    """Reproduces and verifies Observatory export & registry cache on >=255 char paths."""
    root = tmp_path / "obs_lp"
    out_dir = _build_nested_path(root, max(235, len(str(root)) + 40), "exp")
    cache_dir = _build_nested_path(root / "cache", max(235, len(str(root)) + 46), "rc")
    try:
        store = ObservatoryStore(Path(":memory:"))
        try:
            store.upsert_target(
                TargetRecord(
                    canonical_id="remote_mcp:https://mcp.example.com/sse",
                    kind="remote_mcp",
                    display_name="Example MCP",
                    endpoint_or_pkg="https://mcp.example.com/sse",
                    sources=("official",),
                )
            )
            index_path = export_registry_json(store, out_dir)
            assert os_exists(index_path)
            assert len(str(index_path)) >= 245
            target_files = os_scandir_names(out_dir / "targets")
            assert len(target_files) == 1
            assert not any(name.endswith(".tmp") for name in target_files)

            client = TrustRegistryClient.from_path(out_dir)
            assert len(client.entries) == 1
        finally:
            store.close()

        # Also test TrustRegistryClient URL cache atomic write + read on long path.
        cache_path = cache_dir / ("a" * 32 + ".json")
        payload = json.dumps({"schema_version": 2, "targets": []}).encode("utf-8")
        client2 = TrustRegistryClient.from_url(
            "https://registry.example.com/index.json",
            cache_path=cache_path,
            fetcher=lambda _u, _h, _t: payload,
        )
        assert len(client2.entries) == 0
        assert os_exists(cache_path)
        assert not any(name.endswith(".tmp") for name in os_scandir_names(cache_dir))
    finally:
        _cleanup_long_tree(root)


def test_pins_inventory_and_cli_atomic_writers_on_long_paths(tmp_path: Path) -> None:
    root = tmp_path / "other_lp"
    base_dir = _build_nested_path(root, max(240, len(str(root)) + 40), "work")
    try:
        # PinStore save + corrupt backup rename on long path.
        pins_path = base_dir / "pins.json"
        store = PinStore(pins_path)
        store.save()
        assert os_exists(pins_path)
        atomic_write_text(pins_path, "{corrupt json")
        corrupt_store = PinStore(pins_path)
        assert corrupt_store.load_failed is True
        assert not os_exists(pins_path)
        assert any(".corrupt-" in name for name in os_scandir_names(base_dir))

        # Inventory bundle write on long path.
        bundle_path = base_dir / "fleet-inventory-bundle.json"
        write_inventory_bundle({"schema_version": 1, "users": []}, bundle_path)
        assert os_exists(bundle_path)

        # CLI JSON & text atomic writers on long path.
        policy_out = base_dir / "managed-settings.json"
        cli_write_json_atomic(policy_out, {"allowManagedMcpServersOnly": True})
        assert os_exists(policy_out)

        mdm_out = base_dir / "vetlock-managed-profile.mobileconfig"
        cli_write_text_atomic_safe(mdm_out, "<plist/>")
        assert os_exists(mdm_out)

        assert not any(name.endswith(".tmp") for name in os_scandir_names(base_dir))
    finally:
        _cleanup_long_tree(root)


def test_to_os_path_preserves_extended_and_device_prefixes_and_short_lstat_monkeypatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify forward-slash //?/ prefixes aren't mangled and short-path lstat respects patches."""
    if os.name == "nt":
        assert to_os_path("//?/C:/foo/bar", force_extended=True) == "\\\\?\\C:\\foo\\bar"
        assert to_os_path("//./pipe/demo", force_extended=True) == "\\\\.\\pipe\\demo"
        assert (
            to_os_path("\\\\server\\share\\dir\\file.json", force_extended=True)
            == "\\\\?\\UNC\\server\\share\\dir\\file.json"
        )

    short_file = tmp_path / "short.json"
    short_file.write_text("{}", encoding="utf-8")

    def _boom_lstat(self: Path) -> os.stat_result:
        if self == short_file:
            raise PermissionError("simulated lstat block")
        return os.lstat(self)

    monkeypatch.setattr(Path, "lstat", _boom_lstat)
    from vetlock.atomic_io import os_lstat

    with pytest.raises(PermissionError, match="simulated lstat block"):
        os_lstat(short_file)


def test_os_open_read_refuses_symlinks_on_windows_without_o_nofollow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "linked.json"
    target.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("vetlock.atomic_io.os_is_symlink", lambda p: p == target)
    if not hasattr(os, "O_NOFOLLOW"):
        with pytest.raises(OSError) as exc_info:
            os_read_bytes(target)
        assert exc_info.value.errno == errno.ELOOP
