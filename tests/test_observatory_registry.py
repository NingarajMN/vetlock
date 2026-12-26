from __future__ import annotations

import json
from pathlib import Path

import pytest

from vetlock.observatory.models import TargetRecord
from vetlock.observatory.registry import (
    canonical_target_id,
    import_catalog_file,
    normalize_remote_url,
    normalize_repo_url,
    parse_catalog_entries,
)
from vetlock.observatory.store import ObservatoryStore


def test_deduplicates_remote_urls_across_sources(tmp_path: Path) -> None:
    assert (
        normalize_remote_url("HTTPS://MCP.Example.com:443/sse/?utm_source=x#top")
        == "https://mcp.example.com/sse"
    )
    assert normalize_remote_url("http://MCP.Example.com:80/api/") == "http://mcp.example.com/api"
    assert normalize_remote_url("https://mcp.example.com:8443/sse/") == (
        "https://mcp.example.com:8443/sse"
    )
    assert normalize_remote_url("https://mcp.example.com/") == "https://mcp.example.com"

    official_entries = [
        {
            "server": {
                "name": "Example MCP",
                "remotes": [
                    {
                        "type": "sse",
                        "url": "HTTPS://MCP.Example.com:443/sse/?utm_source=x#top",
                    }
                ],
                "repository": {
                    "url": "https://github.com/ExampleOrg/Example-MCP.git",
                    "source": "github",
                },
            }
        }
    ]
    smithery_entries = [
        {
            "qualifiedName": "@example/mcp",
            "displayName": "Example MCP Server",
            "deploymentUrl": "https://mcp.example.com/sse",
        }
    ]
    glama_entries = [
        {
            "name": "Example MCP",
            "endpoint": "https://mcp.example.com:443/sse/",
        }
    ]

    parsed_official = parse_catalog_entries(official_entries, source_name="official")
    parsed_smithery = parse_catalog_entries(smithery_entries, source_name="smithery")
    parsed_glama = parse_catalog_entries(glama_entries, source_name="glama")

    assert len(parsed_official) == 1
    assert len(parsed_smithery) == 1
    assert len(parsed_glama) == 1
    assert (
        parsed_official[0].canonical_id
        == parsed_smithery[0].canonical_id
        == parsed_glama[0].canonical_id
        == "remote:https://mcp.example.com/sse"
    )

    with ObservatoryStore(tmp_path / "observatory.db") as store:
        assert store.upsert_target(parsed_official[0]) is True
        assert store.upsert_target(parsed_smithery[0]) is False
        assert store.upsert_target(parsed_glama[0]) is False

        targets = store.list_targets(kind="remote_mcp")
        assert len(targets) == 1
        merged = targets[0]
        assert merged.canonical_id == "remote:https://mcp.example.com/sse"
        assert merged.endpoint_or_pkg == "https://mcp.example.com/sse"
        assert merged.sources == ("glama", "official", "smithery")
        assert merged.repo_url == "https://github.com/exampleorg/example-mcp"


def test_deduplicates_git_repos_and_npm_pypi_packages() -> None:
    repo_variants = [
        "https://github.com/Org/Repo.git/",
        "http://github.com/Org/Repo/",
        "git@github.com:Org/Repo.git",
        "github.com/Org/Repo",
        "git+https://github.com/Org/Repo.git",
    ]
    for variant in repo_variants:
        assert normalize_repo_url(variant) == "github.com/org/repo"
        assert canonical_target_id("skill_repo", variant) == "skill:github.com/org/repo"

    assert canonical_target_id("npm_mcp", "@Acme/MCP-Server") == "npm:@acme/mcp-server"
    assert canonical_target_id("pypi_mcp", "MCP_Server.Fetch") == "pypi:mcp-server-fetch"
    assert canonical_target_id("pypi_mcp", "mcp--server_fetch") == "pypi:mcp-server-fetch"

    official_pkg_batch = parse_catalog_entries(
        [
            {
                "name": "Acme Filesystem",
                "packages": [
                    {
                        "registryType": "npm",
                        "identifier": "@Acme/Server-FS",
                    }
                ],
                "repository": {"url": "https://github.com/Acme/Server-FS.git"},
            },
            {
                "kind": "npm_mcp",
                "package": "@acme/server-fs",
                "display_name": "Acme FS",
            },
            {
                "name": "Py Fetch",
                "packages": [
                    {
                        "registry_name": "pypi",
                        "name": "MCP_Server.Fetch",
                    }
                ],
            },
            {
                "name": "Glama Fetch",
                "pypiPackage": "mcp-server-fetch",
            },
            {
                "kind": "skill_repo",
                "repo_url": "git@github.com:Org/Skill-Repo.git",
                "name": "Org Skill",
            },
            {
                "name": "Org Skill Mirror",
                "repository": "https://github.com/Org/Skill-Repo/",
            },
        ],
        source_name="official",
    )

    by_id = {record.canonical_id: record for record in official_pkg_batch}
    assert set(by_id) == {
        "npm:@acme/server-fs",
        "pypi:mcp-server-fetch",
        "skill:github.com/org/skill-repo",
    }
    assert by_id["npm:@acme/server-fs"].repo_url == "https://github.com/acme/server-fs"
    assert by_id["npm:@acme/server-fs"].sources == ("official",)
    assert by_id["pypi:mcp-server-fetch"].endpoint_or_pkg == "mcp-server-fetch"
    assert by_id["skill:github.com/org/skill-repo"].endpoint_or_pkg == "github.com/org/skill-repo"


def test_filters_placeholder_and_broken_entries() -> None:
    bad_urls = [
        "",
        "   ",
        "ftp://mcp.example.com/sse",
        "https://localhost:3000/sse",
        "http://127.0.0.1:8080/mcp",
        "http://0.0.0.0:8080/mcp",
        "http://[::1]:8000/sse",
        "https://example.com",
        "https://example.com/",
        "https://your-server.example.com/sse",
        "https://<your-url>/sse",
        "TODO",
        "placeholder",
        "https://changeme/sse",
        "not-a-url",
    ]
    for bad in bad_urls:
        with pytest.raises(ValueError):
            normalize_remote_url(bad)

    bad_repos = [
        "",
        "https://github.com/only-owner",
        "https://localhost/org/repo",
        "https://example.com",
        "TODO",
        "<your-repo>",
        "placeholder",
        "not-a-repo",
    ]
    for bad in bad_repos:
        with pytest.raises(ValueError):
            normalize_repo_url(bad)

    for bad_pkg in ["", "   ", "TODO", "placeholder", "changeme", "<your-package>", "bad pkg"]:
        with pytest.raises(ValueError):
            canonical_target_id("npm_mcp", bad_pkg)
        with pytest.raises(ValueError):
            canonical_target_id("pypi_mcp", bad_pkg)

    mixed_entries = [
        {"name": "Localhost", "url": "http://localhost:3000/sse"},
        {"name": "Loopback", "endpoint": "https://127.0.0.1/mcp"},
        {"name": "Bare Example", "url": "https://example.com/"},
        {"name": "Template", "deploymentUrl": "https://<your-url>/mcp"},
        {"name": "TODO", "npmPackage": "TODO"},
        {"name": "Placeholder PyPI", "pypiPackage": "placeholder"},
        {"name": "Empty", "url": ""},
        {"name": "Broken Repo", "repository": "https://github.com/only-owner"},
        {
            "name": "Placeholder Endpoint With Repo",
            "endpoint": "http://localhost:3000/sse",
            "repository": "https://github.com/org/should-not-become-skill",
        },
        {
            "name": "Placeholder Glama NPM",
            "url": "https://glama.ai/mcp/servers/bad",
            "npmPackage": "placeholder",
        },
        {
            "name": "Official Local Remote Fallback To NPM",
            "remotes": [{"url": "http://127.0.0.1:8080/sse"}],
            "packages": [{"registryType": "npm", "identifier": "@acme/fallback-ok"}],
        },
        {"name": "Valid Remote", "url": "https://mcp.example.com/sse"},
        {
            "name": "Valid Glama NPM",
            "url": "https://glama.ai/mcp/servers/1",
            "npmPackage": "@acme/ok",
        },
    ]
    records = parse_catalog_entries(mixed_entries, source_name="glama")
    assert [r.canonical_id for r in records] == [
        "npm:@acme/fallback-ok",
        "remote:https://mcp.example.com/sse",
        "npm:@acme/ok",
    ]


def test_import_catalog_file_supports_list_and_wrapper_dicts(tmp_path: Path) -> None:
    list_file = tmp_path / "official.json"
    list_file.write_text(
        json.dumps(
            [
                {
                    "server": {
                        "name": "Alpha",
                        "remotes": [{"url": "HTTPS://Alpha.Example.com:443/sse/"}],
                    }
                },
                {"name": "Invalid", "url": "http://localhost:9000/sse"},
            ]
        ),
        encoding="utf-8",
    )

    servers_file = tmp_path / "smithery.json"
    servers_file.write_text(
        json.dumps(
            {
                "servers": [
                    {
                        "qualifiedName": "@alpha/mcp",
                        "deploymentUrl": "https://alpha.example.com/sse?ref=smithery",
                    },
                    {
                        "qualifiedName": "@beta/tools",
                        "npmPackage": "@Beta/Tools",
                    },
                    {"name": "Placeholder", "url": "https://your-server.example.com/mcp"},
                ]
            }
        ),
        encoding="utf-8",
    )

    items_file = tmp_path / "glama.json"
    items_file.write_text(
        json.dumps(
            {
                "items": [
                    {"name": "Gamma", "pypiPackage": "gamma_mcp.server"},
                ]
            }
        ),
        encoding="utf-8",
    )

    entries_file = tmp_path / "skills.json"
    entries_file.write_text(
        json.dumps(
            {
                "entries": [
                    {"kind": "skill_repo", "repo_url": "git@github.com:Org/Cool-Skill.git"},
                ]
            }
        ),
        encoding="utf-8",
    )

    with ObservatoryStore(tmp_path / "obs.db") as store:
        assert import_catalog_file(list_file, "official", store) == (1, 1)
        assert import_catalog_file(servers_file, "smithery", store) == (2, 1)
        assert import_catalog_file(items_file, "glama", store) == (1, 0)
        assert import_catalog_file(entries_file, "awesome", store) == (1, 0)

        targets = store.list_targets()
        by_id: dict[str, TargetRecord] = {t.canonical_id: t for t in targets}
        assert set(by_id) == {
            "remote:https://alpha.example.com/sse",
            "npm:@beta/tools",
            "pypi:gamma-mcp-server",
            "skill:github.com/org/cool-skill",
        }
        assert by_id["remote:https://alpha.example.com/sse"].sources == ("official", "smithery")


def test_import_catalog_file_redacts_secrets_in_errors(tmp_path: Path) -> None:
    gh_pat = "ghp_" + "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5"
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(json.dumps({"unexpected": gh_pat}), encoding="utf-8")

    with ObservatoryStore(tmp_path / "obs.db") as store, pytest.raises(ValueError) as exc_info:
        import_catalog_file(bad_file, "broken", store)

    assert "aB3dE6gH9jK1mN4pQ7sT0vW3yZ6cF9iL2oP5" not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/mcp",
        "http://172.16.0.1/mcp",
        "http://192.168.1.10/mcp",
        "http://127.0.0.2/mcp",
        "http://100.64.0.1/mcp",
        "http://[::ffff:127.0.0.1]/mcp",
        "http://[::ffff:169.254.169.254]/mcp",
        "http://[fe80::1]/mcp",
        "http://[fc00::1]/mcp",
    ],
)
def test_normalize_remote_url_rejects_non_global_ip_literals(bad_url: str) -> None:
    with pytest.raises(ValueError):
        normalize_remote_url(bad_url)


def test_normalize_remote_url_allows_public_global_ip() -> None:
    assert normalize_remote_url("https://93.184.216.34/mcp/") == "https://93.184.216.34/mcp"
