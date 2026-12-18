"""Multi-repo / monorepo aggregate scanning support.

scori has always taken a single `--path` per invocation. An org running it
across many repositories (the real-world case behind v2.5.0's "six real
production Java/Maven repos") had to script N separate invocations and
stitch the output together itself. `resolve_paths()` below merges a
repeatable `--path` flag with an optional `--paths-file` (one path per
line, blank lines and `#`-comments skipped) into one ordered path list —
every scori command that now accepts multiple paths calls this once, then
runs its own existing single-repo scan/compute pipeline once per path.

`FrictionResult` (the stable public API since v1.0.0 — see ROADMAP.md's
v1.0.0 section) is never extended with a repo field: which repo produced
a result is metadata about the *scan*, not a fact about the dependency
itself. Every multi-repo-aware command instead carries each result
alongside its source repo as a plain `(repo, FrictionResult)` pair, purely
for display/labeling, and never feeds the repo path back into the
TypedDict itself.
"""

from __future__ import annotations

from pathlib import Path

from ._types import FrictionResult


def resolve_paths(
    path_args: str | list[str] | None, paths_file: str | None
) -> list[str]:
    """Merge `--path` (repeatable) and `--paths-file` into one ordered,
    deduplicated list of project paths.

    `path_args` may be a single string (every pre-multi-repo caller and
    test fixture already passes one), a list (argparse's `action="append"`
    once a command takes `--path` more than once), or `None`. Falls back
    to `["."]` when neither is given — the exact single-repo default every
    scori command already had before this feature, so a command invoked
    with no `--path`/`--paths-file` at all behaves identically to before.
    """
    paths: list[str] = (
        []
        if path_args is None
        else [path_args]
        if isinstance(path_args, str)
        else list(path_args)
    )
    if paths_file:
        for raw_line in Path(paths_file).read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if line:
                paths.append(line)

    seen: set[str] = set()
    ordered: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    return ordered or ["."]


def label_results(
    repo_results: list[tuple[str, list[FrictionResult]]],
) -> list[tuple[str, FrictionResult]]:
    """Flatten a per-repo list of result-lists into one (repo, result)
    sequence, preserving repo order and each repo's own result order."""
    labeled: list[tuple[str, FrictionResult]] = []
    for repo, results in repo_results:
        for r in results:
            labeled.append((repo, r))
    return labeled
