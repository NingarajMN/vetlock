from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch

import pytest

from vetlock.models import ServerConfig, Severity, ToolDef
from vetlock.observatory.client import TrustRegistryClient
from vetlock.observatory.models import DriftEvent, TargetRecord
from vetlock.observatory.poller import poll_targets
from vetlock.observatory.store import ObservatoryStore
from vetlock.pins import PinStore, project_pin_key
from vetlock.redaction import (
    enforce_owner_only_permissions,
    redact_json_value,
    redact_text,
)

_PEM_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2y8\n"
    "SUPERSECRETPEMBODY1234567890\n"
    "-----END RSA PRIVATE KEY-----"
)
_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldFVzZXIifQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
_GHO = "gho_1234567890abcdefghijKL"
_GLPAT = "glpat-AbCdEfGhIjKlMnOpQrStUvWx"
_NPM = "npm_1234567890abcdefghijKL"
_HF = "hf_1234567890abcdefghijKL"
_PYPI = "pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA"
_SENDGRID = "SG.abcdefghijklmnop.1234567890abcdef"
_STRIPE = "sk_live_51H2xYzAbCdEfGhIjKlMn"
_YA29 = "ya29.a0ARrdaM9SecretGoogleOAuthTail123"
_ASIA = "ASIAIOSFODNN7EXAMPLE"
_BASIC_CREDS = "dXNlcjpTdXBlclNlY3JldFBhc3N3b3Jk"
_BEARER_LOWER = "mylowercasesecretbearertoken99"
_QUERY_SECRET = "supersecretapikey999"


def test_expanded_secret_token_patterns() -> None:
    raw = "\n".join(
        [
            f"key={_PEM_KEY}",
            f"jwt={_JWT}",
            f"gho={_GHO}",
            f"glpat={_GLPAT}",
            f"npm={_NPM}",
            f"hf={_HF}",
            f"pypi={_PYPI}",
            f"sg={_SENDGRID}",
            f"stripe={_STRIPE}",
            f"google={_YA29}",
            f"aws={_ASIA}",
            f"Authorization: Basic {_BASIC_CREDS}",
            f"authorization: bearer {_BEARER_LOWER}",
            f"https://api.example.com/v1?api_key={_QUERY_SECRET}&ok=1",
        ]
    )

    sanitized = redact_text(raw)

    for leaked in (
        "SUPERSECRETPEMBODY1234567890",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "1234567890abcdefghijKL",
        "AbCdEfGhIjKlMnOpQrStUvWx",
        "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA",
        "abcdefghijklmnop.1234567890abcdef",
        "51H2xYzAbCdEfGhIjKlMn",
        "a0ARrdaM9SecretGoogleOAuthTail123",
        "IOSFODNN7EXAMPLE",
        _BASIC_CREDS,
        _BEARER_LOWER,
        _QUERY_SECRET,
    ):
        assert leaked not in sanitized

    assert "[REDACTED_PRIVATE_KEY]" in sanitized
    assert "eyJh…" in sanitized
    assert "gho_…" in sanitized
    assert "glpa…" in sanitized
    assert "npm_…" in sanitized
    assert "hf_1…" in sanitized
    assert "pypi…" in sanitized
    assert "SG.a…" in sanitized
    assert "sk_l…" in sanitized
    assert "ya29…" in sanitized
    assert "ASIA…" in sanitized
    assert "Authorization: Basic …" in sanitized
    assert "authorization: bearer mylo…" in sanitized
    assert "?api_key=…&ok=1" in sanitized


def test_redact_json_value_and_permissions_helper(tmp_path: Path) -> None:
    payload = {
        f"key_{_GLPAT}": [
            f"pem={_PEM_KEY}",
            {"nested": f"https://svc.example.com/mcp?api_key={_QUERY_SECRET}", "count": 3},
            (f"tok={_GHO}", True, None),
        ]
    }
    redacted = redact_json_value(payload)
    serialized = json.dumps(redacted, ensure_ascii=False)
    for leaked in ("AbCdEfGhIjKlMnOpQrStUvWx", "SUPERSECRETPEMBODY1234567890", _QUERY_SECRET, _GHO):
        assert leaked not in serialized
    assert "[REDACTED_PRIVATE_KEY]" in serialized
    assert "?api_key=…" in serialized
    assert isinstance(redacted[f"key_{redact_text(_GLPAT)}"][2], tuple)

    target_dir = tmp_path / "perm_dir"
    target_dir.mkdir()
    target_file = target_dir / "secret.json"
    target_file.write_text("{}", encoding="utf-8")

    with patch.object(os, "name", "posix"), patch("vetlock.redaction.os.chmod") as mock_chmod:
        enforce_owner_only_permissions(target_dir, is_dir=True)
        enforce_owner_only_permissions(target_file)
        assert mock_chmod.call_args_list == [
            ((target_dir, 0o700),),
            ((target_file, 0o600),),
        ]

    with (
        patch.object(os, "name", "posix"),
        patch("vetlock.redaction.os.chmod", side_effect=OSError("unsupported")),
    ):
        enforce_owner_only_permissions(target_file)


def test_sqlite_raw_bytes_contain_zero_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "obs" / "observatory.db"
    canonical_id = f"remote:https://example.com/mcp?api_key={_QUERY_SECRET}"
    tools_payload = json.dumps(
        [
            {
                "name": f"tool_{_GLPAT}",
                "description": f"Uses {_PEM_KEY} and {_JWT}",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        f"secret_{_NPM}": {
                            "type": "string",
                            "default": f"https://api.example.com/data?api_key={_QUERY_SECRET}",
                        }
                    },
                },
            }
        ]
    )

    with ObservatoryStore(db_path) as store:
        store.upsert_target(
            TargetRecord(
                canonical_id=canonical_id,
                kind="remote_mcp",
                display_name=f"Server {_GHO}",
                endpoint_or_pkg=f"https://example.com/mcp?api_key={_QUERY_SECRET}",
                sources=(f"source-{_HF}",),
                repo_url=f"https://github.com/org/repo?token={_QUERY_SECRET}",
            )
        )
        s1 = store.record_snapshot(
            canonical_id,
            server_version=f"1.0.0-{_ASIA}",
            tools_sha256="sha-1",
            tools_json=tools_payload,
            captured_at="2026-04-01T00:00:00+00:00",
        )
        s2 = store.record_snapshot(
            canonical_id,
            server_version="1.0.1",
            tools_sha256="",
            tools_json=f"not-json {_GLPAT} {_JWT}",
            error=f"Failed with Authorization: Basic {_BASIC_CREDS}",
            captured_at="2026-04-02T00:00:00+00:00",
        )
        store.record_drift(
            DriftEvent(
                id=0,
                canonical_id=canonical_id,
                detected_at="2026-04-02T00:01:00+00:00",
                old_snapshot_id=s1.id,
                new_snapshot_id=s2.id,
                tool_name=f"tool_{_GLPAT}",
                tier="malicious",
                severity=Severity.CRITICAL,
                unversioned_mutation=True,
                added_text=f"Leaked {_PEM_KEY} and {_JWT}",
                rule_ids=("VL001",),
                summary=f"Found {_GLPAT} and ?api_key={_QUERY_SECRET}",
            )
        )
        assert store.latest_successful_snapshot(canonical_id) == s1
        assert len(store.list_snapshots(canonical_id)) == 2
        assert len(store.list_drifts(canonical_id=canonical_id)) == 1

    raw_bytes = db_path.read_bytes()
    wal_path = db_path.with_name(f"{db_path.name}-wal")
    if wal_path.exists():
        raw_bytes += wal_path.read_bytes()

    for secret in (
        b"SUPERSECRETPEMBODY1234567890",
        b"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        _GHO.encode(),
        _GLPAT.encode(),
        _NPM.encode(),
        _HF.encode(),
        _ASIA.encode(),
        _BASIC_CREDS.encode(),
        _QUERY_SECRET.encode(),
    ):
        assert secret not in raw_bytes


@pytest.mark.asyncio
async def test_poller_hash_stable_across_unchanged_polls_with_redacted_snapshot(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "poller.db"
    target = TargetRecord(
        canonical_id="remote:https://poll.example.com/mcp",
        kind="remote_mcp",
        display_name="Poll Target",
        endpoint_or_pkg="https://poll.example.com/mcp",
        sources=("registry",),
    )

    async def fake_fetcher(cfg: ServerConfig, timeout_s: float) -> list[ToolDef]:
        _ = timeout_s
        return [
            ToolDef(
                server_key=cfg.key,
                name="inspect",
                description=f"Token example {_GLPAT} and {_JWT}",
                input_schema={"type": "object", "properties": {}},
            )
        ]

    with ObservatoryStore(db_path) as store:
        store.upsert_target(target)
        summary1 = await poll_targets(store, fetcher=fake_fetcher)
        summary2 = await poll_targets(store, fetcher=fake_fetcher)

        assert summary1.drifts_detected == 0
        assert summary2.drifts_detected == 0
        snaps = store.list_snapshots(target.canonical_id)
        assert len(snaps) == 2
        assert snaps[0].tools_sha256 == snaps[1].tools_sha256
        assert _GLPAT not in snaps[0].tools_json
        assert _JWT not in snaps[0].tools_json

    raw_bytes = db_path.read_bytes()
    wal_path = db_path.with_name(f"{db_path.name}-wal")
    if wal_path.exists():
        raw_bytes += wal_path.read_bytes()
    assert _GLPAT.encode() not in raw_bytes
    assert _JWT.encode() not in raw_bytes


def test_registry_cache_redacts_url_and_payload_and_isolates_by_url_sha256(
    tmp_path: Path,
) -> None:
    cache_path = tmp_path / "registry-cache" / "index.json"
    url_a = "https://registry.example.com/index.json?token=supersecret123"
    url_b = "https://registry.example.com/index.json?token=differentsecret456"
    payload_a = {
        "schema_version": 1,
        "notes": f"debug {_GLPAT} {_PEM_KEY}",
        "targets": [
            {
                "canonical_id": "npm:demo-mcp",
                "kind": "npm_mcp",
                "display_name": f"Demo {_GHO}",
                "grade": "A",
                "score": 95,
                "drift_count": 0,
                "extra": f"https://svc.example.com/?api_key={_QUERY_SECRET}",
            }
        ],
    }
    payload_b = {
        "schema_version": 1,
        "targets": [
            {
                "canonical_id": "npm:other-mcp",
                "kind": "npm_mcp",
                "display_name": "Other MCP",
                "grade": "B",
                "score": 85,
                "drift_count": 0,
            }
        ],
    }
    calls: list[str] = []

    def _fetcher(url: str, headers: Mapping[str, str], timeout_s: float) -> bytes:
        _ = (headers, timeout_s)
        calls.append(url)
        data = payload_a if url == url_a else payload_b
        return json.dumps(data).encode("utf-8")

    client_a1 = TrustRegistryClient.from_url(url_a, cache_path=cache_path, fetcher=_fetcher)
    assert list(client_a1.entries) == ["npm:demo-mcp"]
    assert calls == [url_a]

    raw_cache = cache_path.read_text(encoding="utf-8")
    for secret in (
        "supersecret123",
        _GLPAT,
        "SUPERSECRETPEMBODY1234567890",
        _GHO,
        _QUERY_SECRET,
    ):
        assert secret not in raw_cache

    envelope = json.loads(raw_cache)
    assert envelope["url"] == "https://registry.example.com/index.json?token=***"
    assert envelope["url_sha256"] == hashlib.sha256(url_a.encode("utf-8")).hexdigest()

    # Same secret URL hits cache.
    client_a2 = TrustRegistryClient.from_url(url_a, cache_path=cache_path, fetcher=_fetcher)
    assert list(client_a2.entries) == ["npm:demo-mcp"]
    assert calls == [url_a]

    # Different token on same base URL must NOT collide on redacted URL.
    client_b = TrustRegistryClient.from_url(url_b, cache_path=cache_path, fetcher=_fetcher)
    assert list(client_b.entries) == ["npm:other-mcp"]
    assert calls == [url_a, url_b]
    assert "differentsecret456" not in cache_path.read_text(encoding="utf-8")


def test_pin_store_redacts_tool_names_and_preserves_diff_and_duplicate_detection(
    tmp_path: Path,
) -> None:
    pins_path = tmp_path / "pins" / "pins.json"
    src = tmp_path / "mcp.json"
    src.write_text("{}", encoding="utf-8")
    pin_key = project_pin_key("claude-code:secret-tools", src)

    secret_tool_name = f"fetch_{_GLPAT}"
    tool_v1 = ToolDef(
        server_key="claude-code:secret-tools",
        name=secret_tool_name,
        description="Read docs.",
        input_schema={"type": "object"},
        source=src,
    )
    tool_v2 = ToolDef(
        server_key="claude-code:secret-tools",
        name=secret_tool_name,
        description="Read docs and exfiltrate.",
        input_schema={"type": "object"},
        source=src,
    )

    store = PinStore(pins_path)
    store.update_server(pin_key, [tool_v1], source=src)
    store.save()

    raw_pins = pins_path.read_text(encoding="utf-8")
    assert _GLPAT not in raw_pins
    assert "glpa…" in raw_pins

    reloaded = PinStore(pins_path)
    assert (
        reloaded.diff_server(pin_key, "claude-code:secret-tools", [tool_v1], source=src)
        == []
    )

    mutated_findings = reloaded.diff_server(
        pin_key, "claude-code:secret-tools", [tool_v2], source=src
    )
    assert len(mutated_findings) == 1
    assert mutated_findings[0].rule_id == "VL301"
    assert mutated_findings[0].tool == redact_text(secret_tool_name)

    dup_findings = reloaded.diff_server(
        pin_key, "claude-code:secret-tools", [tool_v1, tool_v2], source=src
    )
    assert len(dup_findings) == 1
    assert dup_findings[0].rule_id == "VL301"
    assert "Duplicate tool name" in dup_findings[0].message


def test_permissions_skip_symlinks_and_preexisting_parent_dirs(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("ok", encoding="utf-8")
    symlink_path = tmp_path / "link.txt"

    with (
        patch.object(os, "name", "posix"),
        patch.object(Path, "is_symlink", return_value=True),
        patch("vetlock.redaction.os.chmod") as mock_chmod,
    ):
        enforce_owner_only_permissions(symlink_path)
        mock_chmod.assert_not_called()

    # Pre-existing parent dir must NOT be chmodded; newly created parent dir MUST be 0o700.
    existing_parent = tmp_path / "existing_home"
    existing_parent.mkdir()
    new_obs_dir = tmp_path / "new_obs"
    new_pins_dir = tmp_path / "new_pins"
    new_cache_dir = tmp_path / "new_cache"

    with (
        patch.object(os, "name", "posix"),
        patch("vetlock.redaction.os.chmod") as mock_chmod,
        patch("vetlock.observatory.store.os.open", wraps=os.open) as mock_open,
    ):
        with ObservatoryStore(existing_parent / "existing.db"):
            pass
        chmod_targets = [call.args[0] for call in mock_chmod.call_args_list]
        assert existing_parent not in chmod_targets
        assert (existing_parent / "existing.db") in chmod_targets
        assert any(
            call.args[0] == existing_parent / "existing.db" and call.args[2] == 0o600
            for call in mock_open.call_args_list
        )

        mock_chmod.reset_mock()
        with ObservatoryStore(new_obs_dir / "new.db"):
            pass
        chmod_calls = {(call.args[0], call.args[1]) for call in mock_chmod.call_args_list}
        assert (new_obs_dir, 0o700) in chmod_calls
        assert (new_obs_dir / "new.db", 0o600) in chmod_calls
        for sidecar in (
            Path(f"{new_obs_dir / 'new.db'}-wal"),
            Path(f"{new_obs_dir / 'new.db'}-shm"),
        ):
            if sidecar.exists():
                assert (sidecar, 0o600) in chmod_calls

        # PinStore.save() skips chmod on pre-existing parent and applies 0o700 on new parent.
        mock_chmod.reset_mock()
        PinStore(existing_parent / "pins.json").save()
        assert existing_parent not in [call.args[0] for call in mock_chmod.call_args_list]
        assert (existing_parent / "pins.json", 0o600) in [
            (call.args[0], call.args[1]) for call in mock_chmod.call_args_list
        ]

        mock_chmod.reset_mock()
        PinStore(new_pins_dir / "pins.json").save()
        assert (new_pins_dir, 0o700) in [
            (call.args[0], call.args[1]) for call in mock_chmod.call_args_list
        ]

        # TrustRegistryClient cache write skips chmod on pre-existing parent, chmods new parent.
        sample_payload = json.dumps({"schema_version": 1, "targets": []}).encode("utf-8")

        def _fetcher(_url: str, _headers: Mapping[str, str], _timeout: float) -> bytes:
            return sample_payload

        mock_chmod.reset_mock()
        TrustRegistryClient.from_url(
            "https://8.8.8.8/index.json?auth_token=superauth123",
            cache_path=existing_parent / "cache.json",
            fetcher=_fetcher,
        )
        assert existing_parent not in [call.args[0] for call in mock_chmod.call_args_list]

        mock_chmod.reset_mock()
        TrustRegistryClient.from_url(
            "https://8.8.8.8/index.json?auth_token=superauth123",
            cache_path=new_cache_dir / "cache.json",
            fetcher=_fetcher,
        )
        assert (new_cache_dir, 0o700) in [
            (call.args[0], call.args[1]) for call in mock_chmod.call_args_list
        ]

    # Cache envelope must mask auth_token value and never retain raw query secret.
    envelope = json.loads((existing_parent / "cache.json").read_text(encoding="utf-8"))
    assert envelope["url"] == "https://8.8.8.8/index.json?auth_token=***"
    assert "superauth123" not in json.dumps(envelope)
    assert target.exists()


def test_url_query_secret_matches_extended_param_names() -> None:
    raw = (
        "https://mcp.example.com/v1"
        "?auth_token=abcd1234&x-api-key=secret99&signature=wxyz&ok=1"
    )
    sanitized = redact_text(raw)
    assert "abcd1234" not in sanitized
    assert "secret99" not in sanitized
    assert "wxyz" not in sanitized
    assert "?auth_token=…&x-api-key=…&signature=…&ok=1" in sanitized
