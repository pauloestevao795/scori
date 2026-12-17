"""Tests for the Docker base-image ecosystem adapter (scori.docker)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import responses as rsps

from scori._types import Dependency
from scori.docker import (
    _docker_cache_path,
    _fetch_docker_tags,
    _fetch_tag_digest,
    _hub_identity_for,
    _parse_dockerfile,
    _parse_tag_version,
    _split_ref,
    compute_docker,
    load_transitive_counts_docker,
    scan_docker,
)
from scori.manifest_edit import _docker_line, line_updater_for

# ---------------------------------------------------------------------------
# _split_ref
# ---------------------------------------------------------------------------


def test_split_ref_tag_only() -> None:
    assert _split_ref("node:18") == ("node", "18", None)


def test_split_ref_no_tag() -> None:
    assert _split_ref("node") == ("node", None, None)


def test_split_ref_registry_with_port_no_tag() -> None:
    assert _split_ref("myregistry:5000/myimage") == (
        "myregistry:5000/myimage",
        None,
        None,
    )


def test_split_ref_registry_with_port_and_tag() -> None:
    assert _split_ref("myregistry:5000/myimage:1.0") == (
        "myregistry:5000/myimage",
        "1.0",
        None,
    )


def test_split_ref_digest_only() -> None:
    digest = "sha256:" + "a" * 64
    assert _split_ref(f"node@{digest}") == ("node", None, digest)


def test_split_ref_tag_and_digest() -> None:
    digest = "sha256:" + "a" * 64
    assert _split_ref(f"node:18@{digest}") == ("node", "18", digest)


# ---------------------------------------------------------------------------
# _hub_identity_for
# ---------------------------------------------------------------------------


def test_hub_identity_official_image() -> None:
    assert _hub_identity_for("node") == "library/node"


def test_hub_identity_namespaced_image() -> None:
    assert _hub_identity_for("myorg/myimage") == "myorg/myimage"


def test_hub_identity_explicit_docker_io() -> None:
    assert _hub_identity_for("docker.io/node") == "library/node"


def test_hub_identity_non_hub_registry_is_none() -> None:
    assert _hub_identity_for("ghcr.io/owner/image") is None
    assert _hub_identity_for("gcr.io/project/image") is None
    assert _hub_identity_for("quay.io/org/image") is None


# ---------------------------------------------------------------------------
# _parse_tag_version
# ---------------------------------------------------------------------------


def test_parse_tag_version_with_flavor() -> None:
    version, flavor = _parse_tag_version("18-bookworm")
    assert str(version) == "18"
    assert flavor == "-bookworm"


def test_parse_tag_version_plain_semver() -> None:
    version, flavor = _parse_tag_version("3.12.4")
    assert str(version) == "3.12.4"
    assert flavor == ""


def test_parse_tag_version_non_numeric_is_none() -> None:
    assert _parse_tag_version("latest") is None
    assert _parse_tag_version("alpine") is None


# ---------------------------------------------------------------------------
# _parse_dockerfile
# ---------------------------------------------------------------------------


def test_parse_dockerfile_simple_from() -> None:
    assert _parse_dockerfile("FROM node:18\n") == [("node", "18", None)]


def test_parse_dockerfile_skips_multi_stage_alias() -> None:
    text = (
        "FROM node:18 AS builder\n"
        "RUN npm install\n"
        "FROM builder AS final\n"
        "COPY --from=builder /app /app\n"
    )
    assert _parse_dockerfile(text) == [("node", "18", None)]


def test_parse_dockerfile_skips_scratch() -> None:
    assert _parse_dockerfile("FROM scratch\n") == []


def test_parse_dockerfile_resolves_arg_substitution() -> None:
    text = "ARG BASE=node:18\nFROM ${BASE}\n"
    assert _parse_dockerfile(text) == [("node", "18", None)]


def test_parse_dockerfile_resolves_arg_with_inline_default() -> None:
    text = "FROM node:${VERSION:-18}\n"
    assert _parse_dockerfile(text) == [("node", "18", None)]


def test_parse_dockerfile_skips_unresolvable_arg() -> None:
    text = "FROM ${UNDEFINED_BASE}\n"
    assert _parse_dockerfile(text) == []


def test_parse_dockerfile_digest_pinned() -> None:
    digest = "sha256:" + "a" * 64
    text = f"FROM node:18@{digest}\n"
    assert _parse_dockerfile(text) == [("node", "18", digest)]


def test_parse_dockerfile_platform_flag() -> None:
    text = "FROM --platform=linux/amd64 node:18\n"
    assert _parse_dockerfile(text) == [("node", "18", None)]


def test_parse_dockerfile_implicit_latest() -> None:
    assert _parse_dockerfile("FROM node\n") == [("node", None, None)]


# ---------------------------------------------------------------------------
# scan_docker
# ---------------------------------------------------------------------------


def test_scan_docker_discovers_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM node:18\n")
    deps = scan_docker(tmp_path)
    assert len(deps) == 1
    assert deps[0]["name"] == "node"
    assert deps[0]["version_spec"] == "18"
    assert deps[0]["source_file"] == "Dockerfile"


def test_scan_docker_discovers_dockerfile_variants(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile.prod").write_text("FROM python:3.12\n")
    (tmp_path / "api.dockerfile").write_text("FROM golang:1.22\n")
    deps = scan_docker(tmp_path)
    names = {d["name"] for d in deps}
    assert names == {"python", "golang"}


def test_scan_docker_dedupes_same_image_across_files(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM node:18\n")
    sub = tmp_path / "service"
    sub.mkdir()
    (sub / "Dockerfile").write_text("FROM node:20\n")
    deps = scan_docker(tmp_path)
    assert len(deps) == 1


def test_scan_docker_no_dockerfile(tmp_path: Path) -> None:
    assert scan_docker(tmp_path) == []


def test_scan_docker_implicit_latest_tag(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM node\n")
    deps = scan_docker(tmp_path)
    assert deps[0]["version_spec"] == "latest"


def test_scan_docker_digest_pinned_version_spec(tmp_path: Path) -> None:
    digest = "sha256:" + "a" * 64
    (tmp_path / "Dockerfile").write_text(f"FROM node:18@{digest}\n")
    deps = scan_docker(tmp_path)
    assert deps[0]["version_spec"] == f"18@{digest}"


def test_scan_docker_bare_digest_no_tag_does_not_default_to_latest(
    tmp_path: Path,
) -> None:
    """A digest-only reference is immutably pinned, not floating — it must
    not be encoded the same way as an unpinned `:latest` reference."""
    digest = "sha256:" + "a" * 64
    (tmp_path / "Dockerfile").write_text(f"FROM node@{digest}\n")
    deps = scan_docker(tmp_path)
    assert deps[0]["version_spec"] == f"@{digest}"


def test_scan_docker_skips_skip_dirs(tmp_path: Path) -> None:
    vendored = tmp_path / "node_modules" / "somepkg"
    vendored.mkdir(parents=True)
    (vendored / "Dockerfile").write_text("FROM node:18\n")
    assert scan_docker(tmp_path) == []


# ---------------------------------------------------------------------------
# load_transitive_counts_docker
# ---------------------------------------------------------------------------


def test_load_transitive_counts_docker_always_empty(tmp_path: Path) -> None:
    assert load_transitive_counts_docker(tmp_path) == {}


# ---------------------------------------------------------------------------
# _fetch_docker_tags
# ---------------------------------------------------------------------------


def test_fetch_docker_tags_success() -> None:
    cache_path = _docker_cache_path("library/fetch-test")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://hub.docker.com/v2/repositories/library/fetch-test/tags"
                "?page_size=100",
                json={
                    "results": [
                        {
                            "name": "18",
                            "last_updated": "2024-01-01T00:00:00Z",
                            "digest": "sha256:aaa",
                        },
                    ],
                    "next": None,
                },
                status=200,
            )
            tags = _fetch_docker_tags("library/fetch-test")
        assert tags is not None
        assert tags["18"]["digest"] == "sha256:aaa"
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_docker_tags_404_is_none_and_cached() -> None:
    cache_path = _docker_cache_path("library/does-not-exist")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://hub.docker.com/v2/repositories/library/does-not-exist/tags"
                "?page_size=100",
                status=404,
            )
            assert _fetch_docker_tags("library/does-not-exist") is None
        # second call must be served from cache -- no second HTTP mock needed
        assert _fetch_docker_tags("library/does-not-exist") is None
    finally:
        cache_path.unlink(missing_ok=True)


def test_fetch_docker_tags_network_error_not_cached() -> None:
    import requests

    cache_path = _docker_cache_path("library/network-fail")
    cache_path.unlink(missing_ok=True)
    try:
        with rsps.RequestsMock() as rsp:
            rsp.add(
                rsps.GET,
                "https://hub.docker.com/v2/repositories/library/network-fail/tags"
                "?page_size=100",
                body=requests.ConnectionError("boom"),
            )
            assert _fetch_docker_tags("library/network-fail") is None
        assert not cache_path.exists()
    finally:
        cache_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# _fetch_tag_digest
# ---------------------------------------------------------------------------


def test_fetch_tag_digest_resolves() -> None:
    with rsps.RequestsMock() as rsp:
        rsp.add(
            rsps.GET,
            "https://hub.docker.com/v2/repositories/library/node/tags/20",
            json={"last_updated": "2025-01-01T00:00:00Z", "digest": "sha256:bbb"},
            status=200,
        )
        assert _fetch_tag_digest("node", "20") == "sha256:bbb"


def test_fetch_tag_digest_non_hub_registry_is_none() -> None:
    assert _fetch_tag_digest("ghcr.io/owner/image", "1.0") is None


# ---------------------------------------------------------------------------
# compute_docker
# ---------------------------------------------------------------------------


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_same_flavor_major_jump(mock_tags: Any) -> None:
    mock_tags.return_value = {
        "18-bookworm": {"last_updated": "2024-01-01T00:00:00Z", "digest": "sha256:a"},
        "20-bookworm": {"last_updated": "2025-06-01T00:00:00Z", "digest": "sha256:b"},
        "20-alpine": {"last_updated": "2025-06-01T00:00:00Z", "digest": "sha256:c"},
    }
    dep = Dependency(name="node", version_spec="18-bookworm", source_file="Dockerfile")
    result = compute_docker(dep)

    assert result["current_version"] == "18-bookworm"
    assert result["latest_version"] == "20-bookworm"
    assert result["version_jump"] == "major"
    assert result["score"] > 0
    assert result["cve_current"] == 0
    assert result["cve_latest"] == 0
    assert result["scorecard_score"] is None
    assert result["license"] is None


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_no_same_flavor_tag_is_unknown_jump(mock_tags: Any) -> None:
    mock_tags.return_value = {
        "18-bookworm": {"last_updated": "2024-01-01T00:00:00Z", "digest": "sha256:a"},
    }
    dep = Dependency(name="node", version_spec="18-alpine", source_file="Dockerfile")
    result = compute_docker(dep)

    assert result["version_jump"] == "unknown"
    assert result["latest_version"] == "18-alpine"


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_floating_latest_tag_flagged(mock_tags: Any) -> None:
    mock_tags.return_value = {
        "latest": {"last_updated": "2025-01-01T00:00:00Z", "digest": "sha256:a"},
    }
    dep = Dependency(name="node", version_spec="latest", source_file="Dockerfile")
    result = compute_docker(dep)

    assert result["version_jump"] == "unknown"
    assert any("floating" in s for s in result["breaking_signals"])
    assert result["score"] >= 4


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_digest_pinned_unknown_jump(mock_tags: Any) -> None:
    digest = "sha256:" + "a" * 64
    mock_tags.return_value = {
        "18": {"last_updated": "2024-01-01T00:00:00Z", "digest": digest},
    }
    dep = Dependency(
        name="node", version_spec=f"18@{digest}", source_file="Dockerfile"
    )
    result = compute_docker(dep)

    assert result["version_jump"] == "unknown"
    assert result["months_outdated"] > 0


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_bare_digest_no_tag_not_flagged_floating(
    mock_tags: Any,
) -> None:
    """A digest-only pin is immutable, the opposite of floating — it must
    not get the `:latest` floating-tag signal just because it has no tag."""
    digest = "sha256:" + "a" * 64
    mock_tags.return_value = {}
    dep = Dependency(name="node", version_spec=f"@{digest}", source_file="Dockerfile")
    result = compute_docker(dep)

    assert result["version_jump"] == "unknown"
    assert result["months_outdated"] == 0.0
    assert result["breaking_signals"] == []
    assert result["current_version"] == f"@{digest}"


@patch("scori.docker._fetch_docker_tags")
def test_compute_docker_unresolved_repo_is_unknown_label(mock_tags: Any) -> None:
    mock_tags.return_value = None
    dep = Dependency(
        name="myorg/private-image", version_spec="1.0", source_file="Dockerfile"
    )
    result = compute_docker(dep)

    assert result["label"] == "Unknown"
    assert result["score"] == 0
    assert result["latest_version"] == "0.0.0"


def test_compute_docker_non_hub_registry_is_unknown_label() -> None:
    dep = Dependency(
        name="ghcr.io/owner/image", version_spec="1.0", source_file="Dockerfile"
    )
    result = compute_docker(dep)

    assert result["label"] == "Unknown"
    assert result["score"] == 0


# ---------------------------------------------------------------------------
# manifest_edit.py — Docker dispatch and write-back
# ---------------------------------------------------------------------------


def test_line_updater_for_dockerfile_variants() -> None:
    assert line_updater_for("Dockerfile") is _docker_line
    assert line_updater_for("backend/Dockerfile.prod") is _docker_line
    assert line_updater_for("api.dockerfile") is _docker_line


def test_line_updater_for_unrelated_file_is_none() -> None:
    assert line_updater_for("docker-compose.yml") is None


def test_docker_line_rewrites_tag() -> None:
    result = _docker_line("FROM node:18-bookworm AS build\n", "node", "20-bookworm")
    assert result == "FROM node:20-bookworm AS build\n"


def test_docker_line_no_match_returns_none() -> None:
    assert _docker_line("FROM python:3.12\n", "node", "20") is None


@patch("scori.docker._fetch_tag_digest")
def test_docker_line_digest_pinned_resolves_new_digest(mock_digest: Any) -> None:
    mock_digest.return_value = "sha256:" + "b" * 64
    old_digest = "sha256:" + "a" * 64
    line = f"FROM node:18@{old_digest}\n"
    result = _docker_line(line, "node", "20")
    assert result == f"FROM node:20@sha256:{'b' * 64}\n"
    mock_digest.assert_called_once_with("node", "20")


@patch("scori.docker._fetch_tag_digest")
def test_docker_line_digest_unresolvable_skips_write(mock_digest: Any) -> None:
    mock_digest.return_value = None
    old_digest = "sha256:" + "a" * 64
    line = f"FROM node:18@{old_digest}\n"
    assert _docker_line(line, "node", "20") is None
