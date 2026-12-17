"""Manifest-line rewriting for `scori update`/`scori fix` --apply.

Each ecosystem pins a dependency version with different syntax, so every
writer below matches one manifest's line format and returns the rewritten
line, or None if the line doesn't declare `package`. `line_updater_for`
dispatches on the manifest's filename; ecosystems with no entry here (Java,
Swift, Elixir, Lua, GitHub Actions — nested XML, source-level DSLs, or (for
GitHub Actions) a `uses:` ref embedded in an arbitrarily-named workflow
file, too risky to rewrite with a line regex) are read-only: `scori
update`/`fix` still show them in dry run, but `--apply` skips writing them.

Docker is dispatched separately from `_UPDATERS`/`_SUFFIX_UPDATERS`: a
Dockerfile's basename is one of `Dockerfile`, `Dockerfile.<anything>`, or
`*.dockerfile`/`*.Dockerfile` — no single exact name or fixed suffix
covers all of those, so `line_updater_for` checks for it directly. A
digest-pinned `FROM image:tag@sha256:...` line needs the new tag's digest
re-resolved from Docker Hub to preserve the pin style (dropping it would
silently downgrade an immutable pin to a mutable one); if that lookup
fails, the line is left unwritten (returns None) rather than writing a
stale or missing digest.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

LineUpdater = Callable[[str, str, str], "str | None"]


def _python_line(line: str, package: str, new_version: str) -> str | None:
    pkg_pat = r"[-_.]".join(re.escape(part) for part in re.split(r"[-_.]", package))
    m = re.match(
        r'^(\s*["\']?)(' + pkg_pat + r")(\[.*?\])?(\s*)"
        r'(==|>=|~=|!=|<=|>|<)([^\s,;"\'\\]+)',
        line,
        re.IGNORECASE,
    )
    if not m:
        return None
    prefix = line[: m.start(5)]
    suffix = line[m.end() :]
    return f"{prefix}=={new_version}{suffix}"


def _json_line(line: str, package: str, new_version: str) -> str | None:
    """npm package.json / PHP composer.json: "name": "^1.2.3" """
    pat = re.escape(package)
    m = re.match(
        r'^(\s*"' + pat + r'"\s*:\s*")(?:\^|~|>=|<=|>|<|=)?[^"]+(".*)$',
        line,
        re.DOTALL,
    )
    if not m:
        return None
    return f"{m.group(1)}{new_version}{m.group(2)}"


def _go_line(line: str, package: str, new_version: str) -> str | None:
    """go.mod: require github.com/foo/bar v1.2.3"""
    pat = re.escape(package)
    m = re.match(r"^(\s*(?:require\s+)?" + pat + r"\s+)v?[^\s]+((?:\s.*)?)$", line)
    if not m:
        return None
    return f"{m.group(1)}v{new_version.lstrip('v')}{m.group(2)}"


def _rust_line(line: str, package: str, new_version: str) -> str | None:
    """Cargo.toml: name = "1.2.3" or name = { version = "1.2.3", ... }"""
    pat = re.escape(package)
    m = re.match(
        r'^(\s*' + pat + r'\s*=\s*(?:\{[^}]*?version\s*=\s*)?")[^"]+(".*)$',
        line,
        re.DOTALL,
    )
    if not m:
        return None
    return f"{m.group(1)}{new_version}{m.group(2)}"


def _dotnet_line(line: str, package: str, new_version: str) -> str | None:
    """csproj PackageReference or legacy packages.config entry."""
    pat = re.escape(package)
    m = re.match(
        r'^(\s*<PackageReference\s+Include="' + pat + r'"\s+Version=")[^"]+(".*)$',
        line,
        re.IGNORECASE | re.DOTALL,
    )
    if m:
        return f"{m.group(1)}{new_version}{m.group(2)}"
    m = re.match(
        r'^(\s*<package\s+id="' + pat + r'"\s+version=")[^"]+(".*)$',
        line,
        re.IGNORECASE | re.DOTALL,
    )
    if not m:
        return None
    return f"{m.group(1)}{new_version}{m.group(2)}"


def _ruby_line(line: str, package: str, new_version: str) -> str | None:
    """Gemfile: gem "name", "~> 1.2.3" """
    pat = re.escape(package)
    m = re.match(
        r"^(\s*gem\s+[\"']" + pat + r"[\"']\s*,\s*[\"'])"
        r"(?:~>|>=|<=|=)?\s*[^\"']+([\"'].*)$",
        line,
        re.DOTALL,
    )
    if not m:
        return None
    return f"{m.group(1)}{new_version}{m.group(2)}"


def _dart_line(line: str, package: str, new_version: str) -> str | None:
    """pubspec.yaml: name: ^1.2.3"""
    pat = re.escape(package)
    m = re.match(r'^(\s*' + pat + r':\s*"?)(?:\^|~|>=|<=|>|<)?[^"\s]+("?\s*)$', line)
    if not m:
        return None
    return f"{m.group(1)}{new_version}{m.group(2)}"


def _docker_line(line: str, package: str, new_version: str) -> str | None:
    """Dockerfile: FROM [--platform=...] image:tag[@sha256:digest] [AS stage]"""
    pat = re.escape(package)
    m = re.match(
        r"^(\s*FROM\s+(?:--platform=\S+\s+)?" + pat + r":)"
        r"([^\s@]+)(@sha256:[0-9a-f]+)?(\s.*)?$",
        line,
        re.IGNORECASE | re.DOTALL,
    )
    if not m:
        return None
    prefix, _old_tag, digest, suffix = m.groups()
    suffix = suffix or ""
    if digest:
        from .docker import _fetch_tag_digest

        new_digest = _fetch_tag_digest(package, new_version)
        if new_digest is None:
            return None
        return f"{prefix}{new_version}@{new_digest}{suffix}"
    return f"{prefix}{new_version}{suffix}"


_UPDATERS: dict[str, LineUpdater] = {
    "requirements.txt": _python_line,
    "requirements-dev.txt": _python_line,
    "requirements-test.txt": _python_line,
    "pyproject.toml": _python_line,
    "setup.cfg": _python_line,
    "package.json": _json_line,
    "composer.json": _json_line,
    "go.mod": _go_line,
    "Cargo.toml": _rust_line,
    "packages.config": _dotnet_line,
    "Gemfile": _ruby_line,
    "pubspec.yaml": _dart_line,
}
_SUFFIX_UPDATERS: dict[str, LineUpdater] = {
    ".csproj": _dotnet_line,
}


def line_updater_for(source_file: str) -> LineUpdater | None:
    """Return the line-rewrite function for this manifest, or None if unsupported."""
    name = Path(source_file).name
    updater = _UPDATERS.get(name)
    if updater is not None:
        return updater
    for suffix, fn in _SUFFIX_UPDATERS.items():
        if name.endswith(suffix) and name != suffix:
            return fn
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.lower().endswith(
        ".dockerfile"
    ):
        return _docker_line
    return None


def is_writable(source_file: str) -> bool:
    """Whether `--apply` can rewrite this manifest file."""
    return line_updater_for(source_file) is not None
