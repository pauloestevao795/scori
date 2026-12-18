"""Tests for cache export/import (v2.16.0)."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from scori.cacheio import export_cache, import_cache, summarize


def _write(path: Path, content: str, age_seconds: float = 0.0) -> None:
    path.write_text(content, encoding="utf-8")
    if age_seconds:
        t = time.time() - age_seconds
        os.utime(path, (t, t))


def test_summarize_empty_dir(tmp_path: Path) -> None:
    empty = tmp_path / "does-not-exist"
    s = summarize(empty)
    assert s.file_count == 0
    assert s.total_bytes == 0
    assert s.prefixes == ()


def test_summarize_counts_files_and_prefixes(tmp_path: Path) -> None:
    _write(tmp_path / "docker_library_node.json", '{"a": 1}')
    _write(tmp_path / "requests.json", '{"b": 2}')
    s = summarize(tmp_path)
    assert s.file_count == 2
    assert s.total_bytes == len('{"a": 1}') + len('{"b": 2}')
    assert s.prefixes == ("docker", "pypi")


def test_export_skips_expired_files(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write(src / "fresh.json", "{}")
    _write(src / "stale.json", "{}", age_seconds=2 * 3600)  # TTL is 1h

    result = export_cache(tmp_path / "bundle.tar.gz", cache_dir=src)

    assert result.exported == 1
    assert result.skipped_expired == 1
    import tarfile

    with tarfile.open(result.output, "r:gz") as tar:
        assert tar.getnames() == ["fresh.json"]


def test_export_excludes_output_file_inside_cache_dir(tmp_path: Path) -> None:
    """tarfile.open(output, "w:gz") creates `output` on disk immediately —
    if `output` lives inside `cache_dir` itself, a naive directory scan
    done afterwards would see that brand-new archive and try to add it to
    itself. This regression test pins the fix."""
    _write(tmp_path / "requests.json", "{}")
    archive = tmp_path / "bundle.tar.gz"

    result = export_cache(archive, cache_dir=tmp_path)

    assert result.exported == 1
    import tarfile

    with tarfile.open(archive, "r:gz") as tar:
        assert tar.getnames() == ["requests.json"]


def test_export_preserves_mtime(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    f = src / "requests.json"
    _write(f, "{}", age_seconds=600)
    original_mtime = f.stat().st_mtime

    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    import tarfile

    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember("requests.json")
        assert abs(member.mtime - original_mtime) < 2


def test_import_into_empty_dir_extracts_everything(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write(src / "requests.json", '{"a": 1}')
    _write(src / "docker_library_node.json", '{"b": 2}')
    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    dst = tmp_path / "dst"
    result = import_cache(archive, cache_dir=dst)

    assert result.imported == 2
    assert result.skipped_local_fresher == 0
    assert (dst / "requests.json").read_text() == '{"a": 1}'
    assert (dst / "docker_library_node.json").read_text() == '{"b": 2}'


def test_import_preserves_mtime_from_archive(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    f = src / "requests.json"
    _write(f, "{}", age_seconds=600)
    original_mtime = f.stat().st_mtime
    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    dst = tmp_path / "dst"
    import_cache(archive, cache_dir=dst)

    imported_mtime = (dst / "requests.json").stat().st_mtime
    assert abs(imported_mtime - original_mtime) < 2


def test_import_sets_permissions_to_0600(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write(src / "requests.json", "{}")
    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    dst = tmp_path / "dst"
    import_cache(archive, cache_dir=dst)

    mode = (dst / "requests.json").stat().st_mode & 0o777
    assert mode == 0o600


def test_import_keeps_local_file_when_fresher(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write(src / "requests.json", '{"from": "archive"}')
    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    dst = tmp_path / "dst"
    dst.mkdir()
    local = dst / "requests.json"
    _write(local, '{"from": "local"}')
    future = time.time() + 1000
    os.utime(local, (future, future))

    result = import_cache(archive, cache_dir=dst)

    assert result.imported == 0
    assert result.skipped_local_fresher == 1
    assert local.read_text() == '{"from": "local"}'


def test_import_overwrites_local_file_when_older(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write(src / "requests.json", '{"from": "archive"}')
    archive = tmp_path / "bundle.tar.gz"
    export_cache(archive, cache_dir=src)

    dst = tmp_path / "dst"
    dst.mkdir()
    local = dst / "requests.json"
    _write(local, '{"from": "local"}', age_seconds=10_000)

    result = import_cache(archive, cache_dir=dst)

    assert result.imported == 1
    assert result.skipped_local_fresher == 0
    assert local.read_text() == '{"from": "archive"}'


def test_import_rejects_path_traversal_member(tmp_path: Path) -> None:
    import tarfile

    archive = tmp_path / "evil.tar.gz"
    outside = tmp_path / "outside.json"
    with tarfile.open(archive, "w:gz") as tar:
        info = tarfile.TarInfo(name="../outside.json")
        payload = b"{}"
        info.size = len(payload)
        import io

        tar.addfile(info, io.BytesIO(payload))

    dst = tmp_path / "dst"
    result = import_cache(archive, cache_dir=dst)

    assert result.imported == 0
    assert not outside.exists()
    assert not (dst / ".." / "outside.json").resolve().exists()


def test_cmd_cache_export_empty_cache_returns_1(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import scori.friction as friction_mod
    from scori.__main__ import main

    monkeypatch.setattr(friction_mod, "CACHE_DIR", tmp_path / "empty-cache")
    rc = main(["cache", "export", "--output", str(tmp_path / "bundle.tar.gz")])
    assert rc == 1


def test_cmd_cache_export_then_import_roundtrip(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import scori.friction as friction_mod
    from scori.__main__ import main

    src_cache = tmp_path / "src-cache"
    src_cache.mkdir()
    _write(src_cache / "requests.json", '{"a": 1}')
    monkeypatch.setattr(friction_mod, "CACHE_DIR", src_cache)

    archive = tmp_path / "bundle.tar.gz"
    rc = main(["cache", "export", "--output", str(archive)])
    assert rc == 0
    assert archive.exists()

    dst_cache = tmp_path / "dst-cache"
    monkeypatch.setattr(friction_mod, "CACHE_DIR", dst_cache)
    rc = main(["cache", "import", str(archive)])
    assert rc == 0
    assert (dst_cache / "requests.json").read_text() == '{"a": 1}'


def test_cmd_cache_import_missing_archive_returns_1(tmp_path: Path) -> None:
    from scori.__main__ import main

    rc = main(["cache", "import", str(tmp_path / "does-not-exist.tar.gz")])
    assert rc == 1
