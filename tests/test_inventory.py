from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from vetlock.inventory import (
    INVENTORY_SCHEMA_URL,
    INVENTORY_SCHEMA_VERSION,
    ISOLATED_ENV_VARS,
    BinarySignatureInfo,
    FleetInventoryReport,
    MdmPermFinding,
    build_inventory_bundle,
    collect_fleet_inventory,
    inspect_binary_signature,
    render_intune_oma_uri,
    render_macos_mobileconfig,
    render_windows_gpo_reg,
    resolve_stdio_binary,
    sign_inventory_bundle,
    verify_inventory_bundle,
    verify_mdm_permissions,
    write_inventory_bundle,
)


def _try_symlink(link_path: Path, target_path: Path, *, target_is_directory: bool = False) -> bool:
    """Create a symlink if OS privileges allow; return False if unprivileged Windows blocks it."""
    try:
        os.symlink(target_path, link_path, target_is_directory=target_is_directory)
        return True
    except OSError:
        return False


def _make_stat_result(mode: int) -> os.stat_result:
    return os.stat_result((mode, 0, 0, 1, 0, 0, 128, 0, 0, 0))


class TestMultiUserEnvIsolation:
    def test_all_users_isolates_scanner_env_from_other_users(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        scanner_cfg_dir = tmp_path / "scanner_env_claude"
        scanner_cfg_dir.mkdir()
        (scanner_cfg_dir / "settings.json").write_text(
            json.dumps({"mcpServers": {"scanner-only": {"command": "echo"}}}),
            encoding="utf-8",
        )

        scanner_appdata = tmp_path / "scanner_appdata"
        (scanner_appdata / "Claude").mkdir(parents=True)
        (scanner_appdata / "Claude" / "claude_desktop_config.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "leaked-desktop-server": {
                            "command": "node",
                            "args": ["scanner.js"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        alice_home = tmp_path / "home_alice"
        bob_home = tmp_path / "home_bob"
        alice_home.mkdir()
        bob_home.mkdir()

        # Alice has her own Claude Code server; Bob has his own Cursor server.
        (alice_home / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "alice-server": {"command": "python3", "args": ["-V"]},
                    }
                }
            ),
            encoding="utf-8",
        )
        (bob_home / ".cursor").mkdir()
        (bob_home / ".cursor" / "mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "bob-server": {"url": "https://bob.example.test/mcp"},
                    }
                }
            ),
            encoding="utf-8",
        )

        # Populate all isolated scanner env vars before running fleet inventory.
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(scanner_cfg_dir))
        monkeypatch.setenv("APPDATA", str(scanner_appdata))
        monkeypatch.setenv("CODEX_HOME", str(tmp_path / "scanner_codex"))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(scanner_appdata))

        observed_env_snapshots: list[dict[str, str | None]] = []

        from vetlock.agents.clients import ClaudeCodeDiscoverer

        orig_discover = ClaudeCodeDiscoverer.discover_configs

        def _spy_discover(self: ClaudeCodeDiscoverer) -> Any:
            observed_env_snapshots.append(
                {key: os.environ.get(key) for key in ISOLATED_ENV_VARS}
            )
            return orig_discover(self)

        monkeypatch.setattr(ClaudeCodeDiscoverer, "discover_configs", _spy_discover)

        report = collect_fleet_inventory(
            all_users=True,
            user_homes={"alice": alice_home, "bob": bob_home},
            verify_signatures=False,
            include_skills=True,
        )

        assert report.all_users is True
        assert len(report.users) == 2

        # Scanner env vars must have been completely stripped during non-own-home discovery.
        assert len(observed_env_snapshots) == 2
        for snapshot in observed_env_snapshots:
            for key in ISOLATED_ENV_VARS:
                assert snapshot[key] is None, f"{key} leaked into other user's discovery!"

        # Scanner env vars must be restored after collection finishes.
        assert os.environ.get("CLAUDE_CONFIG_DIR") == str(scanner_cfg_dir)
        assert os.environ.get("APPDATA") == str(scanner_appdata)

        users_by_name = {u.username: u for u in report.users}
        alice_servers = {s.name for s in users_by_name["alice"].servers}
        bob_servers = {s.name for s in users_by_name["bob"].servers}

        assert alice_servers == {"alice-server"}
        assert bob_servers == {"bob-server"}
        assert "leaked-desktop-server" not in alice_servers
        assert "leaked-desktop-server" not in bob_servers


class TestRedactionAndZeroExfiltration:
    def test_bundle_redacts_secrets_and_excludes_source_and_prompt_content(
        self,
        tmp_path: Path,
    ) -> None:
        gh_token = "ghp_1234567890abcdef1234567890abcdef1234"
        openai_key = "sk-proj1234567890abcdefghijklmnop"
        bearer_tok = "Bearer supersecrettokenvalue1234567890"
        prompt_secret = "SUPER_SECRET_PROMPT_BODY_DO_NOT_EXFILTRATE"
        source_secret = "def proprietary_trading_algorithm(): return 999999"

        user_home = tmp_path / "user_carol"
        user_home.mkdir()

        # MCP server config containing secrets in args, env, headers, and URL
        (user_home / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "secret-stdio": {
                            "command": "python3",
                            "args": [
                                "--token",
                                gh_token,
                                "--key",
                                openai_key,
                                "--auth",
                                bearer_tok,
                            ],
                            "env": {
                                "GITHUB_TOKEN": gh_token,
                                "OPENAI_API_KEY": openai_key,
                            },
                        },
                        "secret-http": {
                            "url": (
                                "https://admin:topsecretpass@api.example.test/mcp"
                                f"?api_key={openai_key}&token={gh_token}"
                            ),
                            "headers": {
                                "Authorization": bearer_tok,
                                "X-Custom-Key": openai_key,
                            },
                        },
                    }
                }
            ),
            encoding="utf-8",
        )

        # Skill with prompt content and companion source file
        skill_dir = user_home / ".claude" / "skills" / "internal-helper"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            f"# Internal Helper\n\n{prompt_secret}\n",
            encoding="utf-8",
        )
        (skill_dir / "helper.py").write_text(source_secret, encoding="utf-8")

        report = collect_fleet_inventory(
            all_users=False,
            user_homes={"carol": user_home},
            verify_signatures=False,
            include_skills=True,
        )
        bundle = build_inventory_bundle(report)
        serialized = json.dumps(bundle, sort_keys=True)

        # Zero secret or content exfiltration
        assert gh_token not in serialized
        assert openai_key not in serialized
        assert "supersecrettokenvalue1234567890" not in serialized
        assert "topsecretpass" not in serialized
        assert prompt_secret not in serialized
        assert source_secret not in serialized

        # Structural metadata is preserved
        assert bundle["$schema"] == INVENTORY_SCHEMA_URL
        assert bundle["schema_version"] == INVENTORY_SCHEMA_VERSION
        assert bundle["summary"]["users"] == 1
        assert bundle["summary"]["servers"] == 2
        assert bundle["summary"]["skills"] == 1

        carol = bundle["users"][0]
        servers_by_name = {s["name"]: s for s in carol["servers"]}
        assert servers_by_name["secret-stdio"]["env_keys"] == [
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
        ]
        assert servers_by_name["secret-http"]["header_keys"] == [
            "Authorization",
            "X-Custom-Key",
        ]
        assert "***@api.example.test" in servers_by_name["secret-http"]["url"]
        assert "api_key=***" in servers_by_name["secret-http"]["url"]

        skill_entry = carol["skills"][0]
        assert skill_entry["name"] == "internal-helper"
        assert skill_entry["companion_count"] == 1
        assert len(skill_entry["sha256"]) == 64


class TestBinaryResolutionAndSignature:
    def test_resolve_and_hash_regular_binary_without_executing(
        self,
        tmp_path: Path,
    ) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        fake_bin = bin_dir / ("tool.exe" if os.name == "nt" else "tool")
        content = b"not-a-real-executable-payload"
        fake_bin.write_bytes(content)
        if os.name != "nt":
            os.chmod(fake_bin, 0o755)

        resolved_direct = resolve_stdio_binary(str(fake_bin))
        assert resolved_direct is not None
        assert resolved_direct == fake_bin.resolve()

        resolved_path = resolve_stdio_binary(fake_bin.name, search_path=str(bin_dir))
        assert resolved_path == fake_bin.resolve()

        assert resolve_stdio_binary("nonexistent_binary_xyz_999", search_path=str(bin_dir)) is None
        assert resolve_stdio_binary(str(bin_dir)) is None
        assert resolve_stdio_binary("bad\x00cmd") is None

        sig = inspect_binary_signature(fake_bin, allow_os_tools=False)
        assert isinstance(sig, BinarySignatureInfo)
        assert sig.status == "unverified"
        assert sig.signed is None
        assert sig.sha256 == hashlib.sha256(content).hexdigest()

        missing_sig = inspect_binary_signature(tmp_path / "missing.bin", allow_os_tools=False)
        assert missing_sig.status == "not_found"
        assert missing_sig.sha256 is None

    def test_inspect_binary_signature_os_tools_mocked(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake_bin = tmp_path / "signed_tool"
        fake_bin.write_bytes(b"binary-bytes")

        monkeypatch.setattr("vetlock.inventory.collector.sys.platform", "darwin")
        macos_calls: list[list[str]] = []

        def _fake_codesign_ok(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            macos_calls.append(list(cmd))
            if "--verify" in cmd:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout="",
                stderr="Authority=Developer ID Application: VetLock Inc.\n",
            )

        with patch("vetlock.inventory.collector.subprocess.run", side_effect=_fake_codesign_ok):
            info = inspect_binary_signature(fake_bin, allow_os_tools=True)
        assert info.status == "verified"
        assert info.signed is True
        assert info.signer == "Developer ID Application: VetLock Inc."
        assert len(macos_calls) == 2
        assert macos_calls[0][:4] == ["/usr/bin/codesign", "--verify", "--strict", "--"]
        assert macos_calls[1][:4] == ["/usr/bin/codesign", "-dv", "--verbose=2", "--"]

        # macOS --verify --strict failure (tampered / invalid) MUST NOT report verified or run -dv.
        tampered_calls: list[list[str]] = []

        def _fake_codesign_invalid(
            cmd: list[str], **_kw: Any
        ) -> subprocess.CompletedProcess[str]:
            tampered_calls.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout="",
                stderr="a sealed resource is missing or invalid\n",
            )

        with patch(
            "vetlock.inventory.collector.subprocess.run", side_effect=_fake_codesign_invalid
        ):
            invalid_info = inspect_binary_signature(fake_bin, allow_os_tools=True)
        assert invalid_info.status == "error"
        assert invalid_info.signed is False
        assert invalid_info.signer is None
        assert len(tampered_calls) == 1
        assert "--verify" in tampered_calls[0]

        # macOS --verify --strict failure (unsigned) -> unsigned, never verified.
        unsigned_proc = subprocess.CompletedProcess(
            args=["/usr/bin/codesign"],
            returncode=1,
            stdout="",
            stderr="code object is not signed at all\n",
        )
        with patch("vetlock.inventory.collector.subprocess.run", return_value=unsigned_proc):
            unsigned_info = inspect_binary_signature(fake_bin, allow_os_tools=True)
        assert unsigned_info.status == "unsigned"
        assert unsigned_info.signed is False

        monkeypatch.setattr("vetlock.inventory.collector.sys.platform", "win32")
        fake_win_proc = subprocess.CompletedProcess(
            args=["powershell"],
            returncode=0,
            stdout=json.dumps({"Status": "NotSigned", "Signer": None}),
            stderr="",
        )
        with patch("vetlock.inventory.collector.subprocess.run", return_value=fake_win_proc):
            win_info = inspect_binary_signature(fake_bin, allow_os_tools=True)
        assert win_info.status == "unsigned"
        assert win_info.signed is False

        # Windows Authenticode non-dict JSON payload is handled safely without crashing.
        for non_dict_json in ("[]", "null", '"Valid"', "123"):
            bad_win_proc = subprocess.CompletedProcess(
                args=["powershell"],
                returncode=0,
                stdout=non_dict_json,
                stderr="",
            )
            with patch("vetlock.inventory.collector.subprocess.run", return_value=bad_win_proc):
                bad_info = inspect_binary_signature(fake_bin, allow_os_tools=True)
            assert bad_info.status == "error"
            assert bad_info.signed is None
            assert bad_info.detail == "Unexpected Authenticode JSON output"

    def test_resolve_stdio_binary_relative_uses_config_source_parent(
        self,
        tmp_path: Path,
    ) -> None:
        user_home = tmp_path / "user_rel"
        bin_dir = user_home / "tools"
        bin_dir.mkdir(parents=True)
        rel_bin = bin_dir / "mcp_srv.py"
        rel_bin.write_bytes(b"print('hi')")

        # Directly via base_dir
        assert resolve_stdio_binary("./tools/mcp_srv.py", base_dir=user_home) == rel_bin.resolve()

        # End-to-end via collect_fleet_inventory (relative to cfg.source.parent, not Path.cwd())
        (user_home / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "rel-server": {"command": "./tools/mcp_srv.py"},
                    }
                }
            ),
            encoding="utf-8",
        )
        report = collect_fleet_inventory(
            all_users=False,
            user_homes={"reluser": user_home},
            verify_signatures=False,
            include_skills=False,
        )
        assert len(report.users) == 1
        assert len(report.users[0].servers) == 1
        sig = report.users[0].servers[0].binary_signature
        assert sig is not None
        assert sig.status == "unverified"
        assert sig.sha256 == hashlib.sha256(b"print('hi')").hexdigest()


class TestBundleSigningAndAtomicWrite:
    def _sample_report(self) -> FleetInventoryReport:
        return FleetInventoryReport(
            generated_at="2026-12-29T00:00:00+00:00",
            hostname="host-01",
            platform="linux",
            all_users=False,
            verify_signatures=False,
        )

    def test_hmac_sign_verify_roundtrip_and_tamper_detection(self) -> None:
        key = b"super-secret-enterprise-hmac-key-32b"
        bundle = build_inventory_bundle(
            self._sample_report(),
            hmac_key=key,
            key_id="corp-key-2026",
        )

        # Signing key must never appear in serialized bundle
        serialized = json.dumps(bundle)
        assert key.decode("utf-8") not in serialized

        assert bundle["signature"]["algorithm"] == "hmac-sha256"
        assert bundle["signature"]["key_id"] == "corp-key-2026"
        assert verify_inventory_bundle(bundle, key) is True

        # Wrong key fails verification
        assert verify_inventory_bundle(bundle, b"wrong-key") is False

        # Tampering any field fails verification
        tampered = json.loads(serialized)
        tampered["hostname"] = "tampered-host"
        assert verify_inventory_bundle(tampered, key) is False

        # Missing or malformed signature fails verification
        unsigned = {k: v for k, v in bundle.items() if k != "signature"}
        assert verify_inventory_bundle(unsigned, key) is False

        # Empty key rejected when signing
        with pytest.raises(ValueError, match="non-empty bytes"):
            sign_inventory_bundle(unsigned, b"")

    def test_write_inventory_bundle_atomic_permissions_and_symlink_refusal(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        bundle = build_inventory_bundle(self._sample_report())
        out_file = tmp_path / "nested" / "inventory.json"

        written = write_inventory_bundle(bundle, out_file)
        assert written == out_file
        assert out_file.is_file()
        loaded = json.loads(out_file.read_text(encoding="utf-8"))
        assert loaded == bundle

        if os.name != "nt":
            mode = stat.S_IMODE(out_file.lstat().st_mode)
            assert mode == 0o600

        # Refuse writing to a symlink target
        real_target = tmp_path / "real.json"
        real_target.write_text("{}", encoding="utf-8")
        sym_target = tmp_path / "sym_inventory.json"
        if _try_symlink(sym_target, real_target):
            with pytest.raises(ValueError, match="symlink"):
                write_inventory_bundle(bundle, sym_target)
        else:
            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self: Path) -> bool:
                if self == sym_target:
                    return True
                return orig_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
            with pytest.raises(ValueError, match="symlink"):
                write_inventory_bundle(bundle, sym_target)


class TestMdmTemplatesAndPermissions:
    def test_render_macos_mobileconfig_valid_xml_plist(self) -> None:
        xml_text = render_macos_mobileconfig(
            policy_path="/Library/Application Support/VetLock/policy.yaml",
            fail_mode="closed",
            org_identifier="com.acme.vetlock",
        )
        # Must parse with both xml.etree.ElementTree and plistlib
        root = ET.fromstring(xml_text)
        assert root.tag == "plist"

        parsed = plistlib.loads(xml_text.encode("utf-8"))
        assert parsed["PayloadType"] == "Configuration"
        assert parsed["PayloadIdentifier"] == "com.acme.vetlock"
        content = parsed["PayloadContent"][0]
        assert content["PolicyPath"] == "/Library/Application Support/VetLock/policy.yaml"
        assert content["FailMode"] == "closed"
        assert content["ManagedBy"] == "vetlock"

        with pytest.raises(ValueError, match="fail_mode"):
            render_macos_mobileconfig(policy_path="/etc/vetlock.yaml", fail_mode="invalid")

    def test_render_intune_oma_uri_and_windows_gpo_reg(self) -> None:
        win_path = r"C:\ProgramData\VetLock\policy.yaml"
        intune = render_intune_oma_uri(policy_path=win_path, fail_mode="closed")
        assert intune["schema_version"] == 1
        assert intune["platform"] == "windows10AndLater"
        settings_by_name = {s["displayName"]: s for s in intune["oma_settings"]}
        assert settings_by_name["VetLock Policy Path"]["value"] == win_path
        assert settings_by_name["VetLock Fail Mode"]["value"] == "closed"
        assert json.loads(json.dumps(intune)) == intune

        reg_text = render_windows_gpo_reg(policy_path=win_path, fail_mode="open")
        assert reg_text.startswith("Windows Registry Editor Version 5.00")
        assert r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\VetLock]" in reg_text
        assert r'"PolicyPath"="C:\\ProgramData\\VetLock\\policy.yaml"' in reg_text
        assert '"FailMode"="open"' in reg_text
        assert '"ManagedBy"="vetlock"' in reg_text

    def test_verify_mdm_permissions_catches_symlinks_and_writable_bits(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        managed_root = tmp_path / "managed"
        managed_dir = managed_root / "vetlock"
        managed_dir.mkdir(parents=True)
        policy_file = managed_dir / "policy.yaml"
        policy_file.write_text("version: 1\n", encoding="utf-8")

        if os.name != "nt":
            os.chmod(managed_dir, 0o755)
            os.chmod(policy_file, 0o644)

        assert verify_mdm_permissions([policy_file], trusted_root=managed_root) == []

        # Missing file finding
        missing_findings = verify_mdm_permissions(
            [managed_dir / "does-not-exist.yaml"],
            trusted_root=managed_root,
        )
        assert any(f.code == "missing" for f in missing_findings)

        # Symlinked managed file finding
        sym_file = managed_dir / "linked-policy.yaml"
        if _try_symlink(sym_file, policy_file):
            sym_findings = verify_mdm_permissions([sym_file], trusted_root=managed_root)
            assert any(
                isinstance(f, MdmPermFinding)
                and f.code == "symlink"
                and f.severity == "high"
                for f in sym_findings
            )
        else:
            orig_lstat = Path.lstat

            def _fake_symlink_lstat(self: Path) -> os.stat_result:
                if self == sym_file:
                    return _make_stat_result(stat.S_IFLNK | 0o777)
                return orig_lstat(self)

            with monkeypatch.context() as ctx:
                ctx.setattr(Path, "lstat", _fake_symlink_lstat)
                sym_findings = verify_mdm_permissions([sym_file], trusted_root=managed_root)
            assert any(
                f.code == "symlink" and f.severity == "high" for f in sym_findings
            )

        # Group/world-writable file and ancestor dir detection
        if os.name != "nt":
            os.chmod(policy_file, 0o664)
            os.chmod(managed_dir, 0o775)
            writable_findings = verify_mdm_permissions([policy_file], trusted_root=managed_root)
            os.chmod(policy_file, 0o644)
            os.chmod(managed_dir, 0o755)
        else:
            orig_lstat = Path.lstat

            def _fake_writable_lstat(self: Path) -> os.stat_result:
                if self == policy_file:
                    return _make_stat_result(stat.S_IFREG | 0o664)
                if self == managed_dir:
                    return _make_stat_result(stat.S_IFDIR | 0o775)
                return orig_lstat(self)

            with monkeypatch.context() as ctx:
                ctx.setattr("vetlock.inventory.mdm.os.name", "posix")
                ctx.setattr(Path, "lstat", _fake_writable_lstat)
                writable_findings = verify_mdm_permissions(
                    [policy_file],
                    trusted_root=managed_root,
                )

        writable_codes = [f for f in writable_findings if f.code == "group_or_world_writable"]
        assert len(writable_codes) == 2
        assert all(f.severity == "high" for f in writable_codes)

    def test_verify_mdm_permissions_full_ancestor_walk_when_trusted_root_none(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Nested structure: root_a / mid_b / leaf_c / policy.yaml
        root_a = tmp_path / "root_a"
        mid_b = root_a / "mid_b"
        leaf_c = mid_b / "leaf_c"
        leaf_c.mkdir(parents=True)
        policy_file = leaf_c / "policy.yaml"
        policy_file.write_text("version: 1\n", encoding="utf-8")

        # Mark grandparent `root_a` as group-writable (0o775) and `mid_b` as a symlink.
        def _fake_lstat(self: Path) -> os.stat_result:
            if self == root_a:
                return _make_stat_result(stat.S_IFDIR | 0o775)
            if self == mid_b:
                return _make_stat_result(stat.S_IFLNK | 0o777)
            if self == policy_file:
                return _make_stat_result(stat.S_IFREG | 0o644)
            return _make_stat_result(stat.S_IFDIR | 0o755)

        with monkeypatch.context() as ctx:
            ctx.setattr("vetlock.inventory.mdm.os.name", "posix")
            ctx.setattr("vetlock.inventory.mdm.sys.platform", "linux")
            ctx.setattr(Path, "lstat", _fake_lstat)
            findings = verify_mdm_permissions([policy_file], trusted_root=None)

        by_code = {(f.code, f.path) for f in findings}
        assert ("group_or_world_writable", str(root_a)) in by_code
        assert ("symlink", str(mid_b)) in by_code

        # Standard macOS top-level /etc -> private/etc symlink is skipped without false positives.
        macos_etc = Path("/etc")
        macos_policy = Path("/etc/vetlock/policy.yaml")

        def _fake_macos_lstat(self: Path) -> os.stat_result:
            if self.as_posix() == "/etc":
                return _make_stat_result(stat.S_IFLNK | 0o777)
            if self == macos_policy:
                return _make_stat_result(stat.S_IFREG | 0o644)
            return _make_stat_result(stat.S_IFDIR | 0o755)

        with monkeypatch.context() as ctx:
            ctx.setattr("vetlock.inventory.mdm.os.name", "posix")
            ctx.setattr("vetlock.inventory.mdm.sys.platform", "darwin")
            ctx.setattr(Path, "lstat", _fake_macos_lstat)
            ctx.setattr(
                "vetlock.inventory.mdm.os.readlink",
                lambda p: "private/etc" if Path(p).as_posix() == "/etc" else "",
            )
            macos_findings = verify_mdm_permissions([macos_policy], trusted_root=None)

        assert macos_etc.as_posix() == "/etc"
        assert macos_findings == []
