"""Cache export/import for air-gapped environments.

Every registry/GitHub/Docker Hub/etc. fetch scori makes is already cached
on disk, one JSON file per fetch, under `CACHE_DIR` (`~/.cache/scori/` —
see `friction.py`). This module turns that directory into a single
portable archive: run scori once on a machine *with* internet access,
export the cache, copy the archive to an air-gapped CI runner that can't
reach PyPI/npm/GitHub/etc. at all, and import it there so the same run
gets real data instead of every fetch failing.

This is a directory-level backup/restore, not a per-signal one — it
doesn't need to understand any individual cache file's own JSON shape,
only its path and mtime (every cache writer in this project already uses
the same `CACHE_TTL_SECONDS` freshness window and the same
`path.chmod(0o600)` privacy convention; this module preserves both).
`~/.local/share/scori/history/` (project score history, a different
directory entirely) is deliberately out of scope — this is the *fetch*
cache, not project state.
"""

from __future__ import annotations

import os
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import friction


@dataclass(frozen=True)
class CacheSummary:
    file_count: int
    total_bytes: int
    prefixes: tuple[str, ...]  # distinct cache-file prefixes, e.g. "docker", "npm"


@dataclass(frozen=True)
class ExportSummary:
    exported: int
    skipped_expired: int
    output: Path


@dataclass(frozen=True)
class ImportSummary:
    imported: int
    skipped_local_fresher: int


def _prefix_of(name: str) -> str:
    """The cache-file's own naming prefix, e.g. "docker_library_node.json"
    -> "docker", "npmscripts_left-pad_1.0.0.json" -> "npmscripts". A file
    with no "_" (a bare per-package PyPI cache, e.g. "requests.json") has
    no distinct prefix of its own — grouped under "pypi" since that's the
    only cache writer that names files this way."""
    stem = name.removesuffix(".json")
    head, sep, _rest = stem.partition("_")
    return head if sep else "pypi"


def summarize(cache_dir: Path | None = None) -> CacheSummary:
    """What's currently in the cache — file count, total size, and which
    ecosystems' cache files are present — so export/import never operates
    blind."""
    cache_dir = friction.CACHE_DIR if cache_dir is None else cache_dir
    if not cache_dir.is_dir():
        return CacheSummary(file_count=0, total_bytes=0, prefixes=())
    files = [p for p in cache_dir.iterdir() if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    prefixes = tuple(sorted({_prefix_of(p.name) for p in files}))
    return CacheSummary(file_count=len(files), total_bytes=total, prefixes=prefixes)


def export_cache(output: Path, cache_dir: Path | None = None) -> ExportSummary:
    """Bundle every *fresh* (not yet expired per `CACHE_TTL_SECONDS`) file
    in `cache_dir` into a gzipped tar archive at `output`. Each member's
    original mtime is preserved in the archive, not reset to "now" — an
    importer's own TTL check must see the real original fetch time, or
    every imported entry would look freshly-fetched regardless of how old
    the underlying data actually is, silently defeating the TTL mechanism
    everywhere else in this project. Stale entries are skipped entirely
    rather than bundled — handing an air-gapped runner stale data
    presented as fresh would be worse than handing it nothing.

    The file list is resolved *before* `output` is opened for writing —
    `tarfile.open(..., "w:gz")` creates the archive file on disk
    immediately, so if `output` happens to live inside `cache_dir` itself,
    scanning the directory afterwards would see that brand-new, empty,
    trivially-fresh archive and try to add it to itself."""
    cache_dir = friction.CACHE_DIR if cache_dir is None else cache_dir
    now = time.time()
    to_export: list[Path] = []
    skipped = 0
    if cache_dir.is_dir():
        for path in sorted(cache_dir.iterdir()):
            if not path.is_file() or path.resolve() == output.resolve():
                continue
            if now - path.stat().st_mtime > friction.CACHE_TTL_SECONDS:
                skipped += 1
                continue
            to_export.append(path)

    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output, "w:gz") as tar:
        for path in to_export:
            tar.add(path, arcname=path.name)
    return ExportSummary(
        exported=len(to_export), skipped_expired=skipped, output=output
    )


def import_cache(archive: Path, cache_dir: Path | None = None) -> ImportSummary:
    """Extract `archive` into `cache_dir`, one file at a time. A locally
    present file is kept as-is (and counted as skipped) whenever it's at
    least as fresh as the archived copy — an import must never let bundled
    data silently overwrite something more recently fetched on the
    importing machine itself. Every written file gets `chmod(0o600)`
    re-applied regardless of what the archive preserved, matching every
    cache writer's own privacy convention in this project, and its mtime
    is set to the archived member's original mtime (not import time), so
    TTL freshness checks keep working against the real original fetch."""
    cache_dir = friction.CACHE_DIR if cache_dir is None else cache_dir
    cache_dir.mkdir(parents=True, exist_ok=True)
    imported = 0
    skipped = 0
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            # Reject path traversal/absolute members defensively — this
            # archive format is flat (export_cache always writes a bare
            # filename as arcname), so a member with path separators or a
            # leading ".." is either foreign or malicious, never ours.
            name = Path(member.name).name
            if not name or name != member.name or ".." in Path(member.name).parts:
                skipped += 1
                continue
            dest = cache_dir / name
            if dest.exists() and dest.stat().st_mtime >= member.mtime:
                skipped += 1
                continue
            extracted = tar.extractfile(member)
            if extracted is None:
                skipped += 1
                continue
            dest.write_bytes(extracted.read())
            dest.chmod(0o600)
            # Restore the archived member's own mtime — the original
            # fetch time, not import time — so TTL freshness checks on
            # this machine evaluate the real age of the underlying data.
            os.utime(dest, (member.mtime, member.mtime))
            imported += 1
    return ImportSummary(imported=imported, skipped_local_fresher=skipped)
