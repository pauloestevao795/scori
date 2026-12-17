"""Central registry of non-Python ecosystem adapters.

Every adapter module (npm, golang, rust, java, dotnet, ruby, php, dart,
swift, elixir, lua) exposes the same three-function shape — scan_<suffix>(),
compute_<suffix>(), and load_transitive_counts_<suffix>() — built on the
shared friction algorithm in friction.py. This module maps a --lang value
to its module name, function-name suffix, and (for --lang auto) which
manifest filenames/suffixes route a discovered dependency to it.

Before this registry existed, that same table was duplicated as near-
identical elif chains in four places (__main__.py's _compute_all,
_cmd_friction, and _cmd_monitor, plus scanner.py's scan_all) — so adding a
new ecosystem meant editing four spots and it was easy to forget one,
silently breaking --lang x for just one command. Adding an ecosystem now
means adding one entry to ECOSYSTEMS below.

Imports are intentionally lazy (via importlib, triggered only by
load_ecosystem()) so that importing this module — or __main__.py, which
imports it at module scope — doesn't eagerly pull in every ecosystem
adapter's own dependencies (pyyaml, etc.) just to run `scori scan` or
`scori --version`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ._types import Dependency, FrictionResult


@dataclass(frozen=True)
class EcosystemSpec:
    module: str
    suffix: str
    source_files: tuple[str, ...] = ()
    source_suffixes: tuple[str, ...] = ()
    # Substring match, for manifests with arbitrary filenames identified by
    # their directory instead (e.g. any *.yml/*.yaml under
    # .github/workflows/) — a generic suffix registration for ".yml"/".yaml"
    # would collide with another ecosystem's exact-match entry that happens
    # to share the same extension (Dart's "pubspec.yaml"), since whichever
    # ecosystem is iterated first under --lang auto would incorrectly claim
    # the other's dependency.
    source_contains: tuple[str, ...] = ()

    def matches_source_file(self, source_file: str) -> bool:
        if source_file in self.source_files:
            return True
        if any(source_file.endswith(suf) for suf in self.source_suffixes):
            return True
        return any(sub in source_file for sub in self.source_contains)


ECOSYSTEMS: dict[str, EcosystemSpec] = {
    "npm": EcosystemSpec("npm", "npm", source_files=("package.json",)),
    "go": EcosystemSpec("golang", "go", source_files=("go.mod",)),
    "rust": EcosystemSpec("rust", "rust", source_files=("Cargo.toml",)),
    "java": EcosystemSpec(
        "java",
        "java",
        source_files=("pom.xml", "build.gradle", "build.gradle.kts"),
    ),
    "dotnet": EcosystemSpec(
        "dotnet",
        "dotnet",
        source_files=("packages.config",),
        source_suffixes=(".csproj",),
    ),
    "ruby": EcosystemSpec("ruby", "ruby", source_files=("Gemfile",)),
    "php": EcosystemSpec("php", "php", source_files=("composer.json",)),
    "dart": EcosystemSpec("dart", "dart", source_files=("pubspec.yaml",)),
    "swift": EcosystemSpec("swift", "swift", source_files=("Package.swift",)),
    "elixir": EcosystemSpec("elixir", "elixir", source_files=("mix.exs",)),
    "lua": EcosystemSpec("lua", "lua", source_suffixes=(".rockspec",)),
    "github-actions": EcosystemSpec(
        "ghactions", "ghactions", source_contains=(".github/workflows/",)
    ),
    "docker": EcosystemSpec(
        "docker",
        "docker",
        source_contains=("Dockerfile",),
        source_suffixes=(".dockerfile",),
    ),
}


@dataclass(frozen=True)
class Ecosystem:
    scan: Callable[[str | Path], list[Dependency]]
    compute: Callable[..., FrictionResult]
    load_transitive_counts: Callable[[Path], dict[str, int]]
    spec: EcosystemSpec


@cache
def load_ecosystem(lang: str) -> Ecosystem:
    """Lazily import an ecosystem adapter module and bind its three
    standard functions. Cached — each adapter module is imported once per
    process regardless of how many times a given --lang is used."""
    spec = ECOSYSTEMS[lang]
    module: Any = import_module(f".{spec.module}", package="scori")
    return Ecosystem(
        scan=getattr(module, f"scan_{spec.suffix}"),
        compute=getattr(module, f"compute_{spec.suffix}"),
        load_transitive_counts=getattr(
            module, f"load_transitive_counts_{spec.suffix}"
        ),
        spec=spec,
    )
