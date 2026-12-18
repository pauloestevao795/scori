"""scori CLI.

Available commands:
    scori scan --path .
    scori friction --path . [--path REPO2 ...] [--paths-file FILE]
                             [--format json|table|html|markdown|cyclonedx]
                             [--summarise] [--digest] [--include-prereleases]
                             [--verbose]
    scori monitor --path . [--path REPO2 ...] [--paths-file FILE]
                            [--watch [--interval N]]
    scori update --path . [--dry-run | --apply [--max-friction LABEL]
                           | --rollback] [--lang X]
    scori report --path . [--format html|json] [--output FILE] [--ci [--threshold N]]
    scori history --path . [--limit N]
    scori order --path . [--path REPO2 ...] [--paths-file FILE] [--stub-diff] [--lang X]
    scori fix --path . [--path REPO2 ...] [--paths-file FILE] [--apply]
                        [--max-friction LABEL] [--lang X]
    scori file-issues --path . [--path REPO2 ...] [--paths-file FILE]
                       [--apply] [--threshold N] [--tracker github|jira]
                       [--lang X]
    scori graph PACKAGE --path . [--path REPO2 ...] [--paths-file FILE]
                                  [--format table|json|dot] [--lang X]
    scori check --path . [--path REPO2 ...] [--paths-file FILE]
                          [--threshold N] [--lang X]
    scori cache export [--output FILE]
    scori cache import FILE
    scori tui --path . [--lang X]

`scori tui` is an interactive terminal dashboard over one scan's results
(curses-based, stdlib only) — browse, sort (`s`), filter to High/Critical
(`f`), inspect full details (Enter), mark dependencies for update
(space), and apply every marked update in place (`a`), the same
`--apply` mechanism `scori update` itself uses. A snapshot view of one
scan, not a live `--watch`-style refresh; single `--path` only, not a
multi-repo aggregate like the other commands below.

`scori cache export`/`scori cache import` bundle/restore the on-disk
fetch cache (`~/.cache/scori/`) as one archive — run scori once on a
machine with internet access, copy the archive to an air-gapped CI
runner, and import it there so the same run gets real data instead of
every fetch failing. Only still-fresh entries are ever exported; import
never overwrites a local file that's already at least as fresh as the
archived copy.

`--path` is repeatable and `--paths-file` (one path per line, '#'-comments
and blank lines skipped) lists many more at once — both compose, for
scanning several repositories/a monorepo's many projects in one run
instead of one invocation per repo. A single `--path` (or none at all)
behaves exactly as before this feature existed.

`--digest` prints one combined, plain-language LLM brief covering every
pending update at once (one LLM call), unlike `--summarise`'s one call
per High/Critical dependency — the two flags are independent and may be
used together or separately.

`scori friction`'s default table (format `table`, the default format)
shows Package/Current/Latest/Jump/Score/Label/Vuln plus one consolidated
Risks column (license incompatibility, install-script risk, typosquat
risk — rare for most dependency sets, so folded into one column instead
of three that are usually empty) — this keeps the table readable at a
normal terminal width. `--verbose` restores the full Scorecard/License/
Install/Typo/Maintainers breakdown as separate columns instead. Every
other format (`json`, `cyclonedx`, `html`, `markdown`) always carries the
full per-signal detail regardless of `--verbose`.

`scori file-issues` is the alternative to `scori fix` for teams that
don't want scori editing the codebase at all: one GitHub issue per
dependency scoring at or above `--threshold` (default 75), instead of a
single PR. Note the filter direction is the opposite of `fix`'s
`--max-friction` (which bounds what's safe to auto-edit, "at or below");
this command flags what's risky enough to need a human, "at or above."
`--tracker jira` is a documented not-yet-implemented option.
"""

from __future__ import annotations

import argparse
import json as jsonlib
import os
import shutil
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from html import escape as _esc
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from ._registry import ECOSYSTEMS, load_ecosystem
from ._types import Dependency, FrictionResult
from .config import ScoriConfig
from .friction import compute, rate_limit_hit_count
from .history import compute_trends, load_history, save_snapshot
from .license_policy import apply_license_compliance
from .lockfile import detect_update_conflicts, load_transitive_counts
from .manifest_edit import is_writable, line_updater_for
from .multirepo import resolve_paths
from .scanner import scan
from .summarise import summarise, summarise_digest

_LANG_CHOICES = ["auto", "python", *ECOSYSTEMS.keys()]

console = Console()


def _compute_all(
    deps: list[Dependency],
    project_root: Path,
    stub_diff: bool = False,
    lang: str = "python",
    include_prereleases: bool = False,
) -> list[FrictionResult]:
    docker_image = ScoriConfig.load(project_root).docker_image
    runner: Callable[[Dependency], FrictionResult]
    if lang == "auto":
        ecosystems = {name: load_ecosystem(name) for name in ECOSYSTEMS}
        transitives = {
            name: eco.load_transitive_counts(project_root)
            for name, eco in ecosystems.items()
        }
        transitive_py = load_transitive_counts(project_root)

        def _run_auto(d: Dependency) -> FrictionResult:
            for name, eco in ecosystems.items():
                if eco.spec.matches_source_file(d["source_file"]):
                    extra = (
                        {"include_prereleases": include_prereleases}
                        if name == "java"
                        else {}
                    )
                    return eco.compute(
                        d,
                        transitive_affected=transitives[name].get(
                            d["name"].lower(), 0
                        ),
                        project_root=project_root,
                        **extra,
                    )
            return compute(
                d,
                transitive_affected=transitive_py.get(d["name"].lower(), 0),
                project_root=project_root,
                stub_diff=stub_diff,
                docker_image=docker_image,
            )

        runner = _run_auto
    elif lang in ECOSYSTEMS:
        eco = load_ecosystem(lang)
        transitive = eco.load_transitive_counts(project_root)
        extra = {"include_prereleases": include_prereleases} if lang == "java" else {}

        def _run_lang(d: Dependency) -> FrictionResult:
            return eco.compute(
                d,
                transitive_affected=transitive.get(d["name"].lower(), 0),
                project_root=project_root,
                **extra,
            )

        runner = _run_lang
    else:
        transitive = load_transitive_counts(project_root)

        def _run_py(d: Dependency) -> FrictionResult:
            return compute(
                d,
                transitive_affected=transitive.get(d["name"].lower(), 0),
                project_root=project_root,
                stub_diff=stub_diff,
                docker_image=docker_image,
            )

        runner = _run_py

    workers = min(16, len(deps)) if deps else 1
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(runner, deps))


def _cmd_scan(args: argparse.Namespace) -> int:
    deps = scan(args.path)
    for d in deps:
        console.print(
            f"[bold]{d['name']}[/] {d['version_spec']} [dim]({d['source_file']})[/]"
        )
    return 0


def _fmt_cves(current: int, latest: int) -> str:
    if current == -1:
        # current version was unresolved — only show latest
        return f"[red]? → {latest}[/]" if latest > 0 else "?"
    if current == 0 and latest == 0:
        return "—"
    if current > 0 and latest == 0:
        return f"[red]{current}[/] → [green]0 ✓[/]"
    if current > 0 and latest < current:
        return f"[red]{current}[/] → [yellow]{latest}[/]"
    if current > 0:
        return f"[red]{current}[/]"
    return f"[yellow]→ {latest}[/]"  # new CVE appeared in latest


def _fmt_scorecard(score: float | None) -> str:
    """OpenSSF Scorecard's 0-10 project health score, or "—" when scori has
    no data for this dependency (not GitHub-hosted, or never scanned by
    Scorecard's own crawler — not an error)."""
    return "—" if score is None else f"{score:.1f}"


def _fmt_license(license_id: str | None, incompatible: bool | None) -> str:
    """Raw license identifier, or "—" when scori has none for this
    dependency; flagged with a warning marker when it looks incompatible
    with the scanning project's own license (see license_policy.py)."""
    if not license_id:
        return "—"
    return f"[red]⚠ {license_id}[/]" if incompatible else license_id


def _fmt_license_plain(license_id: str | None, incompatible: bool | None) -> str:
    if not license_id:
        return "—"
    return f"⚠ {license_id}" if incompatible else license_id


def _fmt_install_script(risk: bool | None) -> str:
    """Whether installing this dependency can run arbitrary code (an npm
    lifecycle hook, or a Python sdist with no prebuilt wheel) — "—" when
    checked-and-clear or not applicable to this ecosystem (`None`), a
    warning marker when flagged. See install_script_signals for details."""
    return "[red]⚠[/]" if risk else "—"


def _fmt_install_script_plain(risk: bool | None) -> str:
    return "⚠" if risk else "—"


def _fmt_typosquat(risk: bool | None, similar_to: str | None) -> str:
    """Whether this dependency's name looks like a typosquat of a popular
    package (see typosquat.py) — "—" when checked-and-clear or not
    applicable to this ecosystem (`None`), a warning marker naming the
    package it resembles when flagged."""
    return f"[red]⚠ looks like '{similar_to}'[/]" if risk else "—"


def _fmt_typosquat_plain(risk: bool | None, similar_to: str | None) -> str:
    return f"⚠ looks like '{similar_to}'" if risk else "—"


def _fmt_maintainers(active: int | None, days: int | None) -> str:
    """Compact rendering of the two raw bus-factor numbers (see
    friction.py's `_fetch_active_maintainers`/`_fetch_days_since_last_commit`)
    — "—" when neither is available (not GitHub-hosted, or one of the seven
    ecosystems without owner/repo resolution for this signal). No derived
    risk label is computed here; scori shows the two facts and leaves the
    interpretation to the user, same principle as Scorecard's raw score."""
    if active is None and days is None:
        return "—"
    parts = []
    if active is not None:
        parts.append(f"{active} active")
    if days is not None:
        parts.append(f"{days}d ago")
    return " · ".join(parts)


def _fmt_risks(r: FrictionResult) -> str:
    """Consolidated red-flag column for the compact default table — folds
    the three rare binary risk signals (license incompatibility,
    install-script risk, typosquat risk) that are "—" for the
    overwhelming majority of dependencies into one column instead of
    three mostly-empty ones. Scorecard/License-id/Maintainers (not rare,
    but also not alarming on their own) move to `--verbose` instead. Full
    per-signal detail is always available via `--format json`,
    `--format cyclonedx`, `--format html`, `--format markdown`, or
    `--verbose`."""
    flags: list[str] = []
    if r["license_incompatible"]:
        flags.append(f"license ({r['license']})" if r["license"] else "license")
    if r["install_script_risk"]:
        flags.append("install-script")
    if r["typosquat_risk"]:
        flags.append(f"typo→{r['typosquat_similar_to']}")
    if not flags:
        return "—"
    return f"[red]⚠ {', '.join(flags)}[/]"


def _format_table(results: list[FrictionResult], verbose: bool = False) -> None:
    table = Table(title="scori — friction scores")
    table.add_column("Package", overflow="fold")
    table.add_column("Current")
    table.add_column("Latest")
    table.add_column("Jump")
    table.add_column("Score", justify="right")
    table.add_column("Label")
    table.add_column("Vuln", justify="center")
    if verbose:
        table.add_column("Scorecard", justify="right")
        table.add_column("License")
        table.add_column("Install", justify="center")
        table.add_column("Typo")
        table.add_column("Maintainers")
    else:
        table.add_column("Risks", overflow="fold")
    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }
    for r in results:
        color = color_map.get(r["label"], "white")
        row = [
            r["name"],
            r["current_version"],
            r["latest_version"],
            r["version_jump"],
            f"[{color}]{r['score']}[/]",
            f"[{color}]{r['label']}[/]",
            _fmt_cves(r["cve_current"], r["cve_latest"]),
        ]
        if verbose:
            row.extend(
                [
                    _fmt_scorecard(r["scorecard_score"]),
                    _fmt_license(r["license"], r["license_incompatible"]),
                    _fmt_install_script(r["install_script_risk"]),
                    _fmt_typosquat(r["typosquat_risk"], r["typosquat_similar_to"]),
                    _fmt_maintainers(
                        r["active_maintainers"], r["days_since_last_commit"]
                    ),
                ]
            )
        else:
            row.append(_fmt_risks(r))
        table.add_row(*row)
    console.print(table)
    if not verbose:
        console.print(
            "[dim]Tip: pass --verbose for the full Scorecard/License/"
            "Install/Typo/Maintainers breakdown.[/]"
        )


def _fmt_cves_plain(current: int, latest: int) -> str:
    if current == -1:
        return f"? → {latest}" if latest > 0 else "?"
    if current == 0 and latest == 0:
        return "—"
    if current > 0 and latest == 0:
        return f"{current} → 0 ✓"
    if current > 0 and latest < current:
        return f"{current} → {latest}"
    if current > 0:
        return str(current)
    return f"→ {latest}"


def _format_markdown(results: list[FrictionResult], threshold: int = 75) -> str:
    label_emoji = {"Low": "🟢", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}
    over = [r for r in results if r["score"] > threshold]
    header = "## scori — dependency friction scores\n\n"
    if over:
        names = ", ".join(f"`{r['name']}`" for r in over)
        header += (
            f"> ⚠️ **{len(over)} {'dependency' if len(over) == 1 else 'dependencies'} "
            f"exceeded threshold {threshold}:** {names}\n\n"
        )
    rows = [
        "| Package | Current | Latest | Jump | Score | Label | Vuln | Scorecard "
        "| License | Install | Typo | Maintainers |",
        "|---------|---------|--------|------|------:|-------|:----:|----------:"
        "|---------|:-------:|------|-------------|",
    ]
    for r in results:
        emoji = label_emoji.get(r["label"], "⚪")
        cve_cell = _fmt_cves_plain(r["cve_current"], r["cve_latest"])
        typo_cell = _fmt_typosquat_plain(r["typosquat_risk"], r["typosquat_similar_to"])
        maintainers_cell = _fmt_maintainers(
            r["active_maintainers"], r["days_since_last_commit"]
        )
        rows.append(
            f"| {r['name']} | {r['current_version']} | {r['latest_version']} "
            f"| {r['version_jump']} | {r['score']} "
            f"| {emoji} {r['label']} | {cve_cell} "
            f"| {_fmt_scorecard(r['scorecard_score'])} "
            f"| {_fmt_license_plain(r['license'], r['license_incompatible'])} "
            f"| {_fmt_install_script_plain(r['install_script_risk'])} "
            f"| {typo_cell} | {maintainers_cell} |"
        )
    return header + "\n".join(rows)


def _html_row(r: FrictionResult) -> str:
    typo_cell = _esc(
        _fmt_typosquat_plain(r["typosquat_risk"], r["typosquat_similar_to"])
    )
    maintainers_cell = _esc(
        _fmt_maintainers(r["active_maintainers"], r["days_since_last_commit"])
    )
    return (
        f"<tr><td>{_esc(r['name'])}</td><td>{_esc(r['current_version'])}</td>"
        f"<td>{_esc(r['latest_version'])}</td><td>{_esc(r['version_jump'])}</td>"
        f"<td>{r['score']}</td><td>{_esc(r['label'])}</td>"
        f"<td>{_esc(_fmt_cves_plain(r['cve_current'], r['cve_latest']))}</td>"
        f"<td>{_esc(_fmt_scorecard(r['scorecard_score']))}</td>"
        f"<td>{_esc(_fmt_license_plain(r['license'], r['license_incompatible']))}</td>"
        f"<td>{_esc(_fmt_install_script_plain(r['install_script_risk']))}</td>"
        f"<td>{typo_cell}</td>"
        f"<td>{maintainers_cell}</td>"
        "</tr>"
    )


def _format_html(results: list[FrictionResult]) -> str:
    rows = "\n".join(_html_row(r) for r in results)
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>scori report</title></head><body>"
        "<h1>scori — friction scores</h1>"
        "<table border='1' cellpadding='6' cellspacing='0'>"
        "<thead><tr><th>Package</th><th>Current</th><th>Latest</th>"
        "<th>Jump</th><th>Score</th><th>Label</th><th>Vuln</th>"
        "<th>Scorecard</th><th>License</th><th>Install</th><th>Typo</th>"
        "<th>Maintainers</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )


def _summarise_result(r: FrictionResult) -> str:
    """Fetch release text for a result and return an LLM summary."""
    from .friction import _gather

    data = _gather(r["name"])
    releases: list[dict] = data.get("releases", [])  # type: ignore[type-arg]
    changelog: str = data.get("changelog", "")
    release_text = "\n".join(rel.get("body", "") for rel in releases if rel.get("body"))
    text = f"{release_text}\n{changelog}"
    return summarise(r["name"], r["current_version"], r["latest_version"], text)


_DIGEST_MAX_DETAILED = 25


def _digest_line(r: FrictionResult) -> str:
    """One compact "name: current → latest | score label | signals" line
    for the batch LLM digest — only signals that actually fired are
    listed, so a clean dependency doesn't clutter the prompt with a wall
    of "False"/"None" noise."""
    signals: list[str] = []
    if r["cve_current"]:
        signals.append(f"{r['cve_current']} CVE(s)")
    if r["breaking_signals"]:
        signals.append(f"{len(r['breaking_signals'])} breaking signal(s)")
    if r["months_outdated"] >= 1:
        signals.append(f"{r['months_outdated']:.0f}mo outdated")
    if r["license_incompatible"]:
        signals.append("license-incompatible")
    if r["install_script_risk"]:
        signals.append("risky install script")
    if r["typosquat_risk"]:
        signals.append(f"possible typosquat of {r['typosquat_similar_to']}")
    if r["active_maintainers"] is not None and r["active_maintainers"] <= 1:
        signals.append(f"{r['active_maintainers']} active maintainer(s)")
    signal_text = f" | {', '.join(signals)}" if signals else ""
    return (
        f"{r['name']}: {r['current_version']} → {r['latest_version']} | "
        f"score={r['score']} {r['label']}{signal_text}"
    )


def _print_digest(results: list[FrictionResult]) -> None:
    """Print one combined, plain-language brief covering every pending
    update at once (`scori friction --digest`) — a complement to the
    detailed per-dependency table printed just before it, not a
    replacement for it. Covers every pending dependency (same "pending"
    definition `scori monitor` already uses), not just High/Critical like
    the existing per-package `--summarise`, matching the approved scope:
    "every pending update," not a repeat of `--summarise`'s narrower net.
    """
    pending = [
        r
        for r in results
        if r["current_version"] != r["latest_version"]
        and r["current_version"] != "0.0.0"
    ]
    if not pending:
        console.print("[green]No pending updates — nothing to digest.[/]")
        return

    # Cap how many dependencies get full detail in the prompt rather than
    # cramming an unbounded list into one call — the rest are folded into
    # a one-line footnote instead. Solves "too many pending deps" by
    # trimming input, not by adding more LLM calls — a second call would
    # defeat this feature's whole point (one cohesive brief, not a pile of
    # per-package blurbs to read instead of a pile of per-package blurbs).
    pending.sort(key=lambda r: r["score"], reverse=True)
    detailed = pending[:_DIGEST_MAX_DETAILED]
    omitted = pending[_DIGEST_MAX_DETAILED:]
    lines = [_digest_line(r) for r in detailed]

    digest = summarise_digest(lines, omitted_count=len(omitted))
    console.print()
    if digest:
        console.print(Panel(digest, title="scori — update digest", expand=False))
    else:
        console.print(
            "[yellow]No LLM backend available for --digest — set "
            "ANTHROPIC_API_KEY or OPENAI_API_KEY, or run Ollama locally.[/]"
        )


def _cmd_friction(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_friction_one(args, paths[0])
    return _cmd_friction_multi(args, paths)


def _cmd_friction_one(args: argparse.Namespace, path: str) -> int:
    cfg = ScoriConfig.load(Path(path))
    threshold = args.threshold if args.threshold != 75 else cfg.threshold
    lang: str = getattr(args, "lang", "auto")

    if lang == "auto":
        from .scanner import scan_all
        raw_deps = scan_all(path)
    elif lang in ECOSYSTEMS:
        raw_deps = load_ecosystem(lang).scan(path)
    else:
        raw_deps = scan(path)
    deps = [d for d in raw_deps if d["name"].lower() not in cfg.ignore]
    project_root = Path(path)
    results = _compute_all(
        deps,
        project_root,
        stub_diff=args.stub_diff,
        lang=lang,
        include_prereleases=getattr(args, "include_prereleases", False),
    )
    apply_license_compliance(results, project_root)

    save_snapshot(project_root, results)

    if args.format == "json":
        print(jsonlib.dumps(results, indent=2))
    elif args.format == "cyclonedx":
        from .sbom import to_cyclonedx

        print(jsonlib.dumps(to_cyclonedx(results), indent=2))
    elif args.format == "html":
        out = Path(path) / "scori-report.html"
        out.write_text(_format_html(results), encoding="utf-8")
        console.print(f"[green]HTML report written to {out}[/]")
    elif args.format == "markdown":
        print(_format_markdown(results, threshold=threshold))
    else:
        _format_table(results, verbose=getattr(args, "verbose", False))
        if args.summarise:
            flagged = [r for r in results if r["label"] in ("High", "Critical")]
            if flagged:
                console.print()
                console.print("[bold]LLM update summaries:[/]")
                for r in flagged:
                    summary = _summarise_result(r)
                    if summary:
                        console.print(f"  [bold]{r['name']}[/]: [dim]{summary}[/]")
        if getattr(args, "digest", False):
            _print_digest(results)
    if args.ci:
        over = [r for r in results if r["score"] > threshold]
        if over:
            names = ", ".join(r["name"] for r in over)
            console.print(
                f"[red]CI: {len(over)} dependenc{'y' if len(over) == 1 else 'ies'} "
                f"exceeded threshold {threshold}: {names}[/]"
            )
            return 1
        console.print(f"[green]CI: all dependencies within threshold {threshold}[/]")
    return 0


def _cmd_friction_multi(args: argparse.Namespace, paths: list[str]) -> int:
    """Multi-repo aggregate: run the same single-repo scan/compute pipeline
    once per path (each repo's own .scori.toml/--lang auto resolve
    independently), then combine for display. FrictionResult itself is
    never extended with a repo field (see multirepo.py's docstring) — each
    result is paired with its source repo only at this display layer."""
    lang: str = getattr(args, "lang", "auto")
    repo_results: list[tuple[str, list[FrictionResult]]] = []
    repo_thresholds: dict[str, int] = {}

    for path in paths:
        cfg = ScoriConfig.load(Path(path))
        repo_thresholds[path] = (
            args.threshold if args.threshold != 75 else cfg.threshold
        )

        if lang == "auto":
            from .scanner import scan_all
            raw_deps = scan_all(path)
        elif lang in ECOSYSTEMS:
            raw_deps = load_ecosystem(lang).scan(path)
        else:
            raw_deps = scan(path)
        deps = [d for d in raw_deps if d["name"].lower() not in cfg.ignore]
        project_root = Path(path)
        results = _compute_all(
            deps,
            project_root,
            stub_diff=args.stub_diff,
            lang=lang,
            include_prereleases=getattr(args, "include_prereleases", False),
        )
        apply_license_compliance(results, project_root)
        save_snapshot(project_root, results)
        repo_results.append((path, results))

    if args.format == "json":
        combined = [
            {"repo": repo, **r} for repo, results in repo_results for r in results
        ]
        print(jsonlib.dumps(combined, indent=2))
    elif args.format == "cyclonedx":
        from .sbom import to_cyclonedx

        combined_bom = {repo: to_cyclonedx(results) for repo, results in repo_results}
        print(jsonlib.dumps(combined_bom, indent=2))
    elif args.format == "html":
        for repo, results in repo_results:
            out = Path(repo) / "scori-report.html"
            out.write_text(_format_html(results), encoding="utf-8")
            console.print(f"[green]HTML report written to {out}[/]")
    elif args.format == "markdown":
        sections = [
            f"## Repo: {repo}\n\n"
            + _format_markdown(results, threshold=repo_thresholds[repo])
            for repo, results in repo_results
        ]
        print("\n\n".join(sections))
    else:
        for repo, results in repo_results:
            console.print(f"\n[bold cyan]Repo: {repo}[/]")
            _format_table(results, verbose=getattr(args, "verbose", False))
            if args.summarise:
                flagged = [r for r in results if r["label"] in ("High", "Critical")]
                if flagged:
                    console.print()
                    console.print("[bold]LLM update summaries:[/]")
                    for r in flagged:
                        summary = _summarise_result(r)
                        if summary:
                            console.print(f"  [bold]{r['name']}[/]: [dim]{summary}[/]")
            if getattr(args, "digest", False):
                _print_digest(results)

    if args.ci:
        any_over = False
        for repo, results in repo_results:
            threshold = repo_thresholds[repo]
            over = [r for r in results if r["score"] > threshold]
            if over:
                any_over = True
                names = ", ".join(r["name"] for r in over)
                console.print(
                    f"[red]CI: {repo}: {len(over)} "
                    f"dependenc{'y' if len(over) == 1 else 'ies'} "
                    f"exceeded threshold {threshold}: {names}[/]"
                )
            else:
                console.print(
                    f"[green]CI: {repo}: all dependencies within "
                    f"threshold {threshold}[/]"
                )
        return 1 if any_over else 0
    return 0


def _format_monitor_table(results: list[FrictionResult]) -> None:
    table = Table(title="scori — updates available")
    table.add_column("Package", overflow="fold")
    table.add_column("Installed")
    table.add_column("Latest")
    table.add_column("Jump")
    table.add_column("Score", justify="right")
    table.add_column("Label")
    table.add_column("Vuln", justify="center")
    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }
    for r in results:
        color = color_map.get(r["label"], "white")
        cve_cell = _fmt_cves(r["cve_current"], r["cve_latest"])
        # Flag packages where updating fixes CVEs with a star marker
        fixes_cves = r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"]
        name_cell = f"[bold]{r['name']}[/] [yellow]★[/]" if fixes_cves else r["name"]
        table.add_row(
            name_cell,
            r["current_version"],
            r["latest_version"],
            r["version_jump"],
            f"[{color}]{r['score']}[/]",
            f"[{color}]{r['label']}[/]",
            cve_cell,
        )
    console.print(table)
    fixes_any = any(
        r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"] for r in results
    )
    if fixes_any:
        console.print("[dim]★ updating this package fixes known vulns[/]")


def _cmd_monitor(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    lang: str = getattr(args, "lang", "auto")
    single = len(paths) == 1
    # Loaded once, outside the --watch loop, for every path — same timing
    # as the single-repo code this replaces (a .scori.toml edit mid-watch
    # was never picked up without restarting, for one repo or many).
    repo_cfgs = [(path, ScoriConfig.load(Path(path))) for path in paths]

    first = True
    while True:
        if not first:
            console.clear()
        first = False

        any_updates = False
        for path, cfg in repo_cfgs:
            if lang == "auto":
                from .scanner import scan_all
                raw_deps = scan_all(path)
            elif lang in ECOSYSTEMS:
                raw_deps = load_ecosystem(lang).scan(path)
            else:
                raw_deps = scan(path)
            deps = [d for d in raw_deps if d["name"].lower() not in cfg.ignore]
            project_root = Path(path)
            all_results = _compute_all(deps, project_root, lang=lang)

            updates = [
                r
                for r in all_results
                if r["current_version"] != r["latest_version"]
                and r["current_version"] != "0.0.0"
            ]
            updates.sort(key=lambda r: r["score"], reverse=True)

            if updates:
                any_updates = True
                if not single:
                    console.print(f"\n[bold cyan]Repo: {path}[/]")
                _format_monitor_table(updates)
            elif single:
                console.print("[green]All dependencies are up to date.[/]")

        if not single and not any_updates:
            console.print("[green]All repos are up to date.[/]")

        if not args.watch:
            break

        console.print(f"\n[dim]Checking every {args.interval}s — Ctrl+C to stop.[/]")
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            break

    return 0


_REPORT_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
       background: #0d1117; color: #e6edf3; padding: 2rem; }
h1 { font-size: 1.5rem; margin-bottom: .25rem; }
.meta { color: #8b949e; font-size: .85rem; margin-bottom: 2rem; }
.summary { display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 8px;
        padding: 1rem 1.5rem; min-width: 120px; text-align: center; }
.card .count { font-size: 2rem; font-weight: 700; }
.card .label { font-size: .8rem; color: #8b949e; margin-top: .25rem; }
.low .count { color: #3fb950; }
.medium .count { color: #d29922; }
.high .count { color: #f0883e; }
.critical .count { color: #f85149; }
.total .count { color: #e6edf3; }
table { width: 100%; border-collapse: collapse; background: #161b22;
        border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }
th { background: #21262d; color: #8b949e; font-size: .75rem; text-transform: uppercase;
     letter-spacing: .05em; padding: .75rem 1rem; text-align: left; }
td { padding: .75rem 1rem; border-top: 1px solid #21262d; font-size: .9rem; }
tr:hover td { background: #1c2128; }
.dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%;
       margin-right: .5rem; vertical-align: middle; }
.dot-low { background: #3fb950; }
.dot-medium { background: #d29922; }
.dot-high { background: #f0883e; }
.dot-critical { background: #f85149; }
.dot-unknown { background: #8b949e; }
.score-low { color: #3fb950; font-weight: 600; }
.score-medium { color: #d29922; font-weight: 600; }
.score-high { color: #f0883e; font-weight: 600; }
.score-critical { color: #f85149; font-weight: 600; }
.score-unknown { color: #8b949e; font-weight: 600; }
.cve-fixed { color: #3fb950; }
.cve-bad { color: #f85149; }
.cve-none { color: #8b949e; }
"""


def _fmt_cves_html(current: int, latest: int) -> str:
    if current == -1:
        return f'<span class="cve-none">? → {latest}</span>' if latest > 0 else "?"
    if current == 0 and latest == 0:
        return '<span class="cve-none">—</span>'
    if current > 0 and latest == 0:
        fixed = '<span class="cve-fixed">0 ✓</span>'
        return f'<span class="cve-bad">{current}</span> → {fixed}'
    if current > 0 and latest < current:
        return f'<span class="cve-bad">{current}</span> → {latest}'
    if current > 0:
        return f'<span class="cve-bad">{current}</span>'
    return f"→ {latest}"


def _build_rich_html(results: list[FrictionResult], path: str) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    counts: dict[str, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for r in results:
        counts[r["label"]] = counts.get(r["label"], 0) + 1

    summary_cards = "".join(
        f'<div class="card {label.lower()}">'
        f'<div class="count">{counts[label]}</div>'
        f'<div class="label">{label}</div></div>'
        for label in ("Low", "Medium", "High", "Critical")
    )
    summary_cards += (
        f'<div class="card total">'
        f'<div class="count">{len(results)}</div>'
        f'<div class="label">Total</div></div>'
    )

    rows = ""
    for r in results:
        lbl = r["label"].lower()
        typo_cell = _esc(
            _fmt_typosquat_plain(r["typosquat_risk"], r["typosquat_similar_to"])
        )
        maintainers_cell = _esc(
            _fmt_maintainers(r["active_maintainers"], r["days_since_last_commit"])
        )
        rows += (
            f"<tr>"
            f'<td><span class="dot dot-{lbl}"></span>{_esc(r["name"])}</td>'
            f"<td>{_esc(r['current_version'])}</td>"
            f"<td>{_esc(r['latest_version'])}</td>"
            f"<td>{_esc(r['version_jump'])}</td>"
            f'<td class="score-{lbl}">{r["score"]}</td>'
            f'<td class="score-{lbl}">{_esc(r["label"])}</td>'
            f"<td>{_fmt_cves_html(r['cve_current'], r['cve_latest'])}</td>"
            f"<td>{_esc(_fmt_scorecard(r['scorecard_score']))}</td>"
            f"<td>{_esc(_fmt_license_plain(r['license'], r['license_incompatible']))}"
            f"</td>"
            f"<td>{_esc(_fmt_install_script_plain(r['install_script_risk']))}</td>"
            f"<td>{typo_cell}</td>"
            f"<td>{maintainers_cell}</td>"
            f"<td>{_esc(r['recommendation'])}</td>"
            f"</tr>\n"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>scori report — {_esc(path)}</title>
<style>{_REPORT_CSS}</style>
</head>
<body>
<h1>scori — friction report</h1>
<p class="meta">Project: <strong>{_esc(path)}</strong>
&nbsp;·&nbsp; Generated: {now}</p>
<div class="summary">{summary_cards}</div>
<table>
<thead><tr>
<th>Package</th><th>Current</th><th>Latest</th>
<th>Jump</th><th>Score</th><th>Label</th><th>Vuln</th><th>Scorecard</th>
<th>License</th><th>Install</th><th>Typo</th><th>Maintainers</th>
<th>Recommendation</th>
</tr></thead>
<tbody>{rows}</tbody>
</table>
</body>
</html>"""


def _cmd_report(args: argparse.Namespace) -> int:
    cfg = ScoriConfig.load(Path(args.path))
    threshold = args.threshold if args.threshold != 75 else cfg.threshold

    from .scanner import scan_all

    deps = scan_all(args.path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    project_root = Path(args.path)
    results = _compute_all(deps, project_root, lang="auto")
    apply_license_compliance(results, project_root)
    results.sort(key=lambda r: r["score"], reverse=True)

    if args.format == "json":
        content = jsonlib.dumps(results, indent=2)
        if args.output:
            Path(args.output).write_text(content, encoding="utf-8")
            console.print(f"[green]JSON report written to {args.output}[/]")
        else:
            print(content)
    else:
        html = _build_rich_html(results, args.path)
        out = args.output or "scori-report.html"
        Path(out).write_text(html, encoding="utf-8")
        console.print(f"[green]HTML report written to {out}[/]")

    if args.ci:
        over = [r for r in results if r["score"] > threshold]
        if over:
            names = ", ".join(r["name"] for r in over)
            console.print(
                f"[red]CI: {len(over)} "
                f"dependenc{'y' if len(over) == 1 else 'ies'} "
                f"exceeded threshold {threshold}: {names}[/]"
            )
            return 1
        console.print(f"[green]CI: all dependencies within threshold {threshold}[/]")
    return 0


_LABEL_MAX_SCORE: dict[str, int] = {
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 100,
}
_BACKUP_DIR = ".scori-backup"


# Maps user-supplied source_file names to hardcoded safe literals so that
# taint from remote data never reaches path construction.
_SAFE_MANIFEST_NAMES: dict[str, str] = {
    "requirements.txt": "requirements.txt",
    "requirements-dev.txt": "requirements-dev.txt",
    "requirements-test.txt": "requirements-test.txt",
    "pyproject.toml": "pyproject.toml",
    "setup.cfg": "setup.cfg",
    "package.json": "package.json",
    "composer.json": "composer.json",
    "go.mod": "go.mod",
    "Cargo.toml": "Cargo.toml",
    "packages.config": "packages.config",
    "Gemfile": "Gemfile",
    "pubspec.yaml": "pubspec.yaml",
}
# Project-specific filenames (e.g. MyApp.csproj) can't be hardcoded by literal
# name, so this suffix is allowed as long as the basename is more than just
# the suffix itself — Path(...).name already strips any directory component.
_SAFE_MANIFEST_SUFFIX = ".csproj"


def _safe_manifest_path(project_root: Path, source_file: str) -> Path | None:
    """Return the manifest path using a hardcoded filename, or None if not allowed."""
    name = Path(source_file).name
    safe_name = _SAFE_MANIFEST_NAMES.get(name)
    if safe_name is not None:
        return project_root.resolve() / safe_name
    if name.endswith(_SAFE_MANIFEST_SUFFIX) and name != _SAFE_MANIFEST_SUFFIX:
        return project_root.resolve() / name
    return None


def _backup_manifests(project_root: Path, source_files: set[str]) -> Path:
    backup_dir = project_root / _BACKUP_DIR
    backup_dir.mkdir(exist_ok=True)
    for sf in source_files:
        src = _safe_manifest_path(project_root, sf)
        if src is not None and src.exists():
            shutil.copy2(src, backup_dir / src.name)
    return backup_dir


def _cmd_update(args: argparse.Namespace) -> int:
    cfg = ScoriConfig.load(Path(args.path))
    project_root = Path(args.path).resolve()

    if args.rollback:
        backup_dir = project_root / _BACKUP_DIR
        if not backup_dir.exists():
            console.print("[red]No backup found. Run 'scori update --apply' first.[/]")
            return 1
        restored = [f for f in backup_dir.iterdir() if f.is_file()]
        if not restored:
            console.print("[red]Backup directory is empty.[/]")
            return 1
        for f in restored:
            shutil.copy2(f, project_root / f.name)
            console.print(f"[green]Restored {f.name}[/]")
        console.print("[green]Rollback complete.[/]")
        return 0

    lang: str = getattr(args, "lang", "auto")
    if lang == "auto":
        from .scanner import scan_all

        deps = scan_all(args.path)
    elif lang in ECOSYSTEMS:
        deps = load_ecosystem(lang).scan(args.path)
    else:
        deps = scan(args.path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    results = _compute_all(deps, project_root, lang=lang)

    max_score = (
        _LABEL_MAX_SCORE.get(args.max_friction.lower(), 100)
        if args.max_friction
        else 100
    )
    to_update = [
        r
        for r in results
        if r["current_version"] != r["latest_version"]
        and r["current_version"] != "0.0.0"
        and r["score"] <= max_score
    ]

    if not to_update:
        console.print("[green]No updates match the current filters.[/]")
        return 0

    dep_map = {d["name"].lower(): d["source_file"] for d in deps}
    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }

    mode = "dry run" if args.dry_run else "pending"
    table = Table(title=f"scori update — {len(to_update)} update(s) [{mode}]")
    table.add_column("Package", overflow="fold")
    table.add_column("Current → Latest")
    table.add_column("Score")
    table.add_column("File")
    for r in to_update:
        color = color_map.get(r["label"], "white")
        table.add_row(
            r["name"],
            f"{r['current_version']} → [bold]{r['latest_version']}[/]",
            f"[{color}]{r['score']} {r['label']}[/]",
            dep_map.get(r["name"].lower(), "?"),
        )
    console.print(table)

    if args.dry_run or not args.apply:
        console.print(
            "[dim]Dry run — no files modified. Use --apply to write changes.[/]"
        )
        return 0

    unwritable = sorted(
        {
            r["name"]
            for r in to_update
            if not is_writable(dep_map.get(r["name"].lower(), ""))
        }
    )
    if unwritable:
        console.print(
            "[yellow]Skipping write-back — manifest format not yet supported "
            f"for --apply: {', '.join(unwritable)}[/]"
        )
    to_update = [r for r in to_update if r["name"] not in unwritable]
    if not to_update:
        console.print("[green]No updates left to apply after filtering.[/]")
        return 0

    # Backup then apply
    source_files = {
        dep_map[r["name"].lower()] for r in to_update if r["name"].lower() in dep_map
    }
    backup_dir = _backup_manifests(project_root, source_files)
    console.print(f"[dim]Backup saved to {backup_dir}[/]")

    # Group by file so each manifest is read and written exactly once.
    by_file: dict[str, list[tuple[str, str]]] = {}
    for r in to_update:
        sf = dep_map.get(r["name"].lower())
        if sf:
            by_file.setdefault(sf, []).append((r["name"], r["latest_version"]))

    applied = 0
    for sf, pkg_updates in by_file.items():
        manifest = _safe_manifest_path(project_root, sf)
        updater = line_updater_for(sf)
        if manifest is None or updater is None or not manifest.exists():
            continue
        original = manifest.read_text(encoding="utf-8")
        lines = original.splitlines(keepends=True)
        for name, latest in pkg_updates:
            for i, line in enumerate(lines):
                new_line = updater(line, name, latest)
                if new_line is not None:
                    lines[i] = new_line
                    applied += 1
                    break
        updated = "".join(lines)
        if len(updated) < len(original):
            console.print(
                f"[red]Safety check failed for {sf}: file would shrink "
                f"({len(original)} → {len(updated)} bytes). Skipping write.[/]"
            )
            continue
        manifest.write_text(updated, encoding="utf-8")

    noun = "dependency" if applied == 1 else "dependencies"
    console.print(f"[green]Updated {applied} {noun}.[/]")
    console.print("[dim]To revert: scori update --rollback[/]")
    return 0


def apply_single_dependency_update(
    project_root: Path, name: str, latest: str, source_file: str
) -> str:
    """Apply one dependency's version update to its manifest, reusing the
    exact same safety primitives `scori update --apply` is built on
    (`is_writable`, `line_updater_for`, `_safe_manifest_path`,
    `_backup_manifests`) — written separately from `_cmd_update`'s own
    loop because that one intentionally groups updates by file to read
    and write each manifest exactly once across a whole batch, which
    doesn't fit `scori tui`'s one-dependency-at-a-time "apply marked
    update" action. Returns a short, human-readable outcome message for
    every expected failure mode (unwritable ecosystem, missing manifest,
    no matching line, the same shrink-safety check `scori update` already
    has) rather than raising — only a genuine, unexpected I/O error
    propagates.
    """
    if not is_writable(source_file):
        return f"{name}: manifest format not supported for --apply ({source_file})"
    manifest = _safe_manifest_path(project_root, source_file)
    if manifest is None or not manifest.exists():
        return f"{name}: manifest not found ({source_file})"
    updater = line_updater_for(source_file)
    if updater is None:
        return f"{name}: no updater available for {source_file}"

    _backup_manifests(project_root, {source_file})
    original = manifest.read_text(encoding="utf-8")
    lines = original.splitlines(keepends=True)
    applied = False
    for i, line in enumerate(lines):
        new_line = updater(line, name, latest)
        if new_line is not None:
            lines[i] = new_line
            applied = True
            break
    if not applied:
        return f"{name}: no matching line found in {source_file}"
    updated = "".join(lines)
    if len(updated) < len(original):
        return f"{name}: safety check failed (file would shrink), not written"
    manifest.write_text(updated, encoding="utf-8")
    return f"{name}: updated to {latest} in {source_file}"


def _cmd_tui(args: argparse.Namespace) -> int:
    try:
        import curses  # noqa: F401
    except ImportError:
        console.print(
            "[red]scori tui requires the stdlib curses module, which isn't "
            "available on this platform (e.g. Windows without the separate "
            "windows-curses package).[/]"
        )
        return 1

    project_root = Path(args.path).resolve()
    cfg = ScoriConfig.load(project_root)
    lang: str = getattr(args, "lang", "auto")
    if lang == "auto":
        from .scanner import scan_all

        deps = scan_all(args.path)
    elif lang in ECOSYSTEMS:
        deps = load_ecosystem(lang).scan(args.path)
    else:
        deps = scan(args.path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    results = _compute_all(deps, project_root, lang=lang)
    apply_license_compliance(results, project_root)

    if not results:
        console.print("[yellow]No dependencies found.[/]")
        return 0

    dep_map = {d["name"].lower(): d["source_file"] for d in deps}

    from .tui import run_tui

    run_tui(results, project_root, dep_map)
    return 0


_TREND_COLOR: dict[str, str] = {
    "↑": "red",
    "↓": "green",
    "—": "dim",
    "↕": "yellow",
}


def _history_date_labels(history: list[dict]) -> list[str]:  # type: ignore[type-arg]
    """One label per snapshot, newest-disambiguating: plain "MM-DD" unless
    two snapshots fall on the same day (common when re-running `scori
    friction` repeatedly within a session), in which case every label
    gains an "HH:MM" suffix so same-day snapshots stay distinguishable."""
    labels = [
        datetime.fromtimestamp(e["ts"], tz=UTC).strftime("%m-%d") for e in history
    ]
    if len(set(labels)) != len(labels):
        return [
            datetime.fromtimestamp(e["ts"], tz=UTC).strftime("%m-%d %H:%M")
            for e in history
        ]
    return labels


def _history_score_label(score: int) -> str:
    if score <= 25:
        return "Low"
    if score <= 50:
        return "Medium"
    if score <= 75:
        return "High"
    return "Critical"


_HISTORY_COLOR_MAP = {
    "Low": "green",
    "Medium": "yellow",
    "High": "orange1",
    "Critical": "red",
    "Unknown": "dim",
}


def _fmt_history_score(score: int | None) -> str:
    if score is None:
        return "—"
    color = _HISTORY_COLOR_MAP.get(_history_score_label(score), "white")
    return f"[{color}]{score}[/]"


def _fmt_history_span(first: int | None, latest: int | None) -> str:
    """Compact "first -> latest" summary for the default table — the same
    "Current -> Latest" visual convention `update`/`fix` already use,
    collapsing an unbounded number of per-snapshot columns (the thing
    that made --verbose necessary) down to one."""
    if first is None and latest is None:
        return "—"
    first_text = _fmt_history_score(first) if first is not None else "?"
    latest_text = _fmt_history_score(latest) if latest is not None else "?"
    if first == latest:
        return latest_text
    return f"{first_text} → {latest_text}"


def _cmd_history(args: argparse.Namespace) -> int:
    project_root = Path(args.path)
    history = load_history(project_root, limit=args.limit)
    if not history:
        console.print("[dim]No history yet — run scori friction to start tracking[/]")
        return 0

    trends = compute_trends(history)
    verbose = getattr(args, "verbose", False)

    # Collect all package names (preserve insertion order across entries)
    all_pkgs: list[str] = []
    seen: set[str] = set()
    for entry in history:
        for pkg in entry.get("scores", {}):
            if pkg not in seen:
                seen.add(pkg)
                all_pkgs.append(pkg)

    table = Table(title="scori — score history")
    table.add_column("Package", style="bold", overflow="fold")
    if verbose:
        for label in _history_date_labels(history):
            table.add_column(label, justify="right")
    else:
        table.add_column("Score", overflow="fold")
    table.add_column("Trend", justify="center")

    for pkg in all_pkgs:
        row: list[str] = [pkg]
        if verbose:
            for entry in history:
                row.append(_fmt_history_score(entry.get("scores", {}).get(pkg)))
        else:
            first_score = next(
                (
                    e.get("scores", {}).get(pkg)
                    for e in history
                    if e.get("scores", {}).get(pkg) is not None
                ),
                None,
            )
            latest_score = next(
                (
                    e.get("scores", {}).get(pkg)
                    for e in reversed(history)
                    if e.get("scores", {}).get(pkg) is not None
                ),
                None,
            )
            row.append(_fmt_history_span(first_score, latest_score))
        trend = trends.get(pkg, "—")
        trend_color = _TREND_COLOR.get(trend, "white")
        row.append(f"[{trend_color}]{trend}[/]")
        table.add_row(*row)

    console.print(table)
    if not verbose:
        console.print(
            "[dim]Tip: pass --verbose for every snapshot as its own column.[/]"
        )
    return 0


def _cmd_order(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_order_one(args, paths[0])
    for path in paths:
        console.print(f"\n[bold cyan]Repo: {path}[/]")
        _cmd_order_one(args, path)
    return 0


def _cmd_order_one(args: argparse.Namespace, path: str) -> int:
    cfg = ScoriConfig.load(Path(path))
    lang: str = getattr(args, "lang", "auto")
    if lang == "auto":
        from .scanner import scan_all

        deps = scan_all(path)
    elif lang in ECOSYSTEMS:
        deps = load_ecosystem(lang).scan(path)
    else:
        deps = scan(path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    project_root = Path(path)
    results = _compute_all(
        deps, project_root, stub_diff=getattr(args, "stub_diff", False), lang=lang
    )

    # Filter to only those with available updates
    updatable = [
        r
        for r in results
        if r["current_version"] != r["latest_version"]
        and r["current_version"] != "0.0.0"
    ]

    if not updatable:
        console.print("[green]All dependencies are up to date.[/]")
        return 0

    label_order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

    def _sort_key(r: FrictionResult) -> tuple[int, int, int]:
        fixes_cves = int(r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"])
        return (label_order.get(r["label"], 0), -fixes_cves, r["score"])

    updatable.sort(key=_sort_key)

    def _reason(r: FrictionResult) -> str:
        fixes_cves = r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"]
        parts: list[str] = []
        if fixes_cves:
            n = r["cve_current"] - r["cve_latest"]
            parts.append(f"fixes {n} CVE{'s' if n != 1 else ''}")
        jump = r["version_jump"]
        if jump == "patch":
            parts.append("patch update, low risk")
        elif jump == "minor":
            parts.append("minor version jump — run tests")
        elif jump == "major":
            parts.append("major version jump — review changelog")
        if r["breaking_signals"]:
            parts.append("breaking signals detected")
        if r["yanked"]:
            parts.append("current version is yanked")
        return "; ".join(parts) if parts else r["label"].lower() + " friction"

    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }

    table = Table(title="scori — suggested update order")
    table.add_column("#", justify="right", style="dim")
    table.add_column("Package", overflow="fold")
    table.add_column("Score", justify="right")
    table.add_column("Label")
    table.add_column("Reason")

    for i, r in enumerate(updatable, start=1):
        color = color_map.get(r["label"], "white")
        fixes_cves = r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"]
        name_cell = f"{r['name']} [yellow]★[/]" if fixes_cves else r["name"]
        table.add_row(
            str(i),
            name_cell,
            f"[{color}]{r['score']}[/]",
            f"[{color}]{r['label']}[/]",
            _reason(r),
        )

    console.print(table)
    fixes_any = any(
        r["cve_current"] > 0 and r["cve_latest"] < r["cve_current"] for r in updatable
    )
    if fixes_any:
        console.print("[dim]★ updating this package fixes known vulns[/]")

    conflicts = detect_update_conflicts(project_root, [r["name"] for r in updatable])
    if conflicts:
        console.print()
        console.print("[bold yellow]⚠ Shared transitive dependencies detected:[/]")
        for c in conflicts:
            console.print(f"  [yellow]{c}[/]")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_check_one(args, paths[0])

    any_fail = False
    for path in paths:
        console.print(f"\n[bold cyan]Repo: {path}[/]")
        if _cmd_check_one(args, path) != 0:
            any_fail = True
    return 1 if any_fail else 0


def _cmd_check_one(args: argparse.Namespace, path: str) -> int:
    from .policy import CheckRule, evaluate_rules

    cfg = ScoriConfig.load(Path(path))
    threshold = args.threshold if args.threshold != 75 else cfg.threshold
    lang: str = getattr(args, "lang", "auto")

    if lang == "auto":
        from .scanner import scan_all

        raw_deps = scan_all(path)
    elif lang in ECOSYSTEMS:
        raw_deps = load_ecosystem(lang).scan(path)
    else:
        raw_deps = scan(path)
    deps = [d for d in raw_deps if d["name"].lower() not in cfg.ignore]
    project_root = Path(path)
    results = _compute_all(deps, project_root, lang=lang)
    apply_license_compliance(results, project_root)

    # The legacy single-threshold check (v0.2.0's `--ci --threshold`) always
    # applies too, as its own implicit rule — explicit [[check.rule]]
    # entries in .scori.toml add to it rather than silently replacing it,
    # so `scori check` is still useful with zero rules configured.
    rules = [
        CheckRule(name="threshold", conditions={"score_gte": threshold}, action="fail"),
        *cfg.rules,
    ]

    matches = evaluate_rules(results, rules)
    if not matches:
        console.print(
            f"[green]check: no rules fired across {len(results)} dependencies.[/]"
        )
        return 0

    for m in matches:
        style = "red" if m.action == "fail" else "yellow"
        verb = "FAIL" if m.action == "fail" else "WARN"
        console.print(
            f'[{style}]{m.dependency} → {verb} "{m.rule_name}": {m.details}[/]'
        )

    any_fail = any(m.action == "fail" for m in matches)
    if any_fail:
        console.print("[red]check: one or more fail rules fired.[/]")
    else:
        console.print("[yellow]check: warn rule(s) fired, no fail rules.[/]")
    return 1 if any_fail else 0


def _cmd_cache_export(args: argparse.Namespace) -> int:
    from .cacheio import export_cache, summarize

    before = summarize()
    if before.file_count == 0:
        console.print("[yellow]Cache is empty — nothing to export.[/]")
        return 1
    console.print(
        f"Cache: {before.file_count} file(s), {before.total_bytes:,} bytes, "
        f"ecosystems: {', '.join(before.prefixes) or '—'}"
    )
    result = export_cache(Path(args.output))
    console.print(
        f"[green]Exported {result.exported} fresh file(s) to {result.output}[/]"
        + (
            f" ({result.skipped_expired} expired file(s) skipped)"
            if result.skipped_expired
            else ""
        )
    )
    return 0


def _cmd_cache_import(args: argparse.Namespace) -> int:
    from .cacheio import import_cache

    archive = Path(args.archive)
    if not archive.exists():
        console.print(f"[red]Error: {archive} does not exist.[/]")
        return 1
    result = import_cache(archive)
    console.print(
        f"[green]Imported {result.imported} file(s)[/]"
        + (
            f", kept {result.skipped_local_fresher} already-fresher local file(s)"
            if result.skipped_local_fresher
            else ""
        )
    )
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_graph_one(args, paths[0])

    any_fail = False
    for path in paths:
        console.print(f"\n[bold cyan]Repo: {path}[/]")
        if _cmd_graph_one(args, path) != 0:
            any_fail = True
    return 1 if any_fail else 0


def _cmd_graph_one(args: argparse.Namespace, path: str) -> int:
    from .depgraph import blast_radius, to_dot, to_json

    project_root = Path(path)
    lang: str = args.lang
    try:
        result = blast_radius(args.package, lang, project_root)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/]")
        return 1

    if not result.supported:
        console.print(
            f"[yellow]No dependency graph available for --lang {lang}.[/] Only "
            "python, npm, rust, ruby, php, and elixir expose a "
            "reverse-dependency graph in their lockfile."
        )
        return 1

    if not result.found:
        console.print(
            f"[yellow]'{args.package}' was not found in the dependency graph.[/]"
        )
        return 1

    if args.format == "json":
        print(jsonlib.dumps(to_json(result), indent=2))
        return 0
    if args.format == "dot":
        print(to_dot(result))
        return 0

    if not result.affected:
        console.print(
            f"[green]No direct dependency routes through '{result.target}'.[/]"
        )
        return 0

    table = Table(title=f"scori — blast radius of {result.target}")
    table.add_column("Direct dependency", overflow="fold")
    table.add_column("Path")
    for a in result.affected:
        table.add_row(a.name, " → ".join(a.path))
    console.print(table)
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_fix_one(args, paths[0])

    any_fail = False
    for path in paths:
        console.print(f"\n[bold cyan]Repo: {path}[/]")
        if _cmd_fix_one(args, path) != 0:
            any_fail = True
    return 1 if any_fail else 0


def _cmd_fix_one(args: argparse.Namespace, path: str) -> int:
    from .fix import create_pr, current_branch

    cfg = ScoriConfig.load(Path(path))
    project_root = Path(path).resolve()

    lang: str = getattr(args, "lang", "auto")
    if lang == "auto":
        from .scanner import scan_all

        deps = scan_all(path)
    elif lang in ECOSYSTEMS:
        deps = load_ecosystem(lang).scan(path)
    else:
        deps = scan(path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    results = _compute_all(deps, project_root, lang=lang)

    max_score = (
        _LABEL_MAX_SCORE.get(args.max_friction.lower(), 100)
        if args.max_friction
        else 100
    )
    dep_map = {d["name"].lower(): d["source_file"] for d in deps}

    result_map = {r["name"].lower(): r for r in results}
    updatable = [
        (
            r["name"],
            r["current_version"],
            r["latest_version"],
            dep_map.get(r["name"].lower(), ""),
        )
        for r in results
        if r["current_version"] != r["latest_version"]
        and r["current_version"] != "0.0.0"
        and r["score"] <= max_score
    ]

    # Sort lowest friction first (safest updates in the PR)
    def _fix_sort_key(t: tuple[str, str, str, str]) -> int:
        e = result_map.get(t[0].lower())
        return e["score"] if e else 100

    updatable.sort(key=_fix_sort_key)

    if not updatable:
        console.print("[green]No updates to apply.[/]")
        return 0

    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }
    table = Table(
        title="scori fix — proposed PR" + (" [dry run]" if not args.apply else "")
    )
    table.add_column("Package", overflow="fold")
    table.add_column("Current → Latest")
    table.add_column("Score")
    table.add_column("File")
    for name, cur, lat, sf in updatable:
        r_entry = result_map.get(name.lower())
        label = r_entry["label"] if r_entry else ""
        color = color_map.get(str(label), "white")
        score: int | str = r_entry["score"] if r_entry else "?"
        table.add_row(
            name,
            f"{cur} → [bold]{lat}[/]",
            f"[{color}]{score} {label}[/]" if label else str(score),
            sf or "?",
        )
    console.print(table)

    dry_run = not args.apply
    if dry_run:
        console.print(
            "\n[dim]Dry run — no PR created. Use --apply to open a GitHub PR.[/]"
        )
        return 0

    unwritable = sorted({name for name, _, _, sf in updatable if not is_writable(sf)})
    if unwritable:
        console.print(
            "[yellow]Skipping write-back — manifest format not yet supported "
            f"for --apply: {', '.join(unwritable)}[/]"
        )
    updatable = [u for u in updatable if u[0] not in unwritable]
    if not updatable:
        console.print("[green]No updates left to apply after filtering.[/]")
        return 0

    try:
        base = current_branch(project_root)
        outcome = create_pr(
            project_root=project_root,
            updates=updatable,
            results=results,
            base_branch=base,
            dry_run=False,
        )
        pr_url = outcome.get("pr_url") or ""
        console.print(f"\n[green]PR created: {pr_url}[/]")
    except (ValueError, RuntimeError) as e:
        console.print(f"[red]Error: {e}[/]")
        return 1

    return 0


def _cmd_file_issues(args: argparse.Namespace) -> int:
    paths = resolve_paths(args.path, getattr(args, "paths_file", None))
    if len(paths) == 1:
        return _cmd_file_issues_one(args, paths[0])

    any_fail = False
    for path in paths:
        console.print(f"\n[bold cyan]Repo: {path}[/]")
        if _cmd_file_issues_one(args, path) != 0:
            any_fail = True
    return 1 if any_fail else 0


def _cmd_file_issues_one(args: argparse.Namespace, path: str) -> int:
    from .file_issues import file_issues

    cfg = ScoriConfig.load(Path(path))
    project_root = Path(path).resolve()

    lang: str = getattr(args, "lang", "auto")
    if lang == "auto":
        from .scanner import scan_all

        deps = scan_all(path)
    elif lang in ECOSYSTEMS:
        deps = load_ecosystem(lang).scan(path)
    else:
        deps = scan(path)
    deps = [d for d in deps if d["name"].lower() not in cfg.ignore]
    results = _compute_all(deps, project_root, lang=lang)
    apply_license_compliance(results, project_root)

    threshold = args.threshold if args.threshold != 75 else cfg.threshold
    dry_run = not args.apply

    try:
        outcome = file_issues(
            project_root,
            results,
            threshold=threshold,
            tracker=args.tracker,
            dry_run=dry_run,
        )
    except ValueError as e:
        console.print(f"[red]Error: {e}[/]")
        return 1

    candidates = outcome["candidates"]
    if not candidates:
        console.print(
            f"[green]No dependencies at or above threshold {threshold}.[/]"
        )
        return 0

    table = Table(
        title="scori file-issues — above-threshold dependencies"
        + (" [dry run]" if dry_run else "")
    )
    table.add_column("Package", overflow="fold")
    table.add_column("Current → Latest")
    table.add_column("Score")
    color_map = {
        "Low": "green",
        "Medium": "yellow",
        "High": "orange1",
        "Critical": "red",
        "Unknown": "dim",
    }
    for r in candidates:
        color = color_map.get(str(r["label"]), "white")
        table.add_row(
            r["name"],
            f"{r['current_version']} → [bold]{r['latest_version']}[/]",
            f"[{color}]{r['score']} {r['label']}[/]",
        )
    console.print(table)

    if dry_run:
        console.print(
            "\n[dim]Dry run — no issues filed. Use --apply to create them "
            "(requires GITHUB_TOKEN).[/]"
        )
        return 0

    for url in outcome["created"]:
        console.print(f"[green]Issue created: {url}[/]")
    if outcome["skipped_duplicate"]:
        names = ", ".join(outcome["skipped_duplicate"])
        console.print(
            f"[yellow]Skipped (already has an open issue): {names}[/]"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scori")
    parser.add_argument("--version", action="version", version=f"scori {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="List dependencies of the target project")
    p_scan.add_argument("--path", default=".", help="Path to the target project")
    p_scan.set_defaults(func=_cmd_scan)

    p_fric = sub.add_parser("friction", help="Compute friction score per dependency")
    p_fric.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_fric.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_fric.add_argument(
        "--format",
        choices=["json", "table", "html", "markdown", "cyclonedx"],
        default="table",
    )
    p_fric.add_argument(
        "--ci",
        action="store_true",
        help="Exit with code 1 if any dependency exceeds the threshold",
    )
    p_fric.add_argument(
        "--threshold",
        type=int,
        default=75,
        metavar="SCORE",
        help="Score threshold for --ci (default: 75)",
    )
    p_fric.add_argument(
        "--summarise",
        action="store_true",
        help="Print LLM summaries for High/Critical dependencies (table format only)",
    )
    p_fric.add_argument(
        "--digest",
        action="store_true",
        help=(
            "Print one combined LLM brief covering every pending update"
            " (table format only; independent of --summarise)"
        ),
    )
    p_fric.add_argument(
        "--stub-diff",
        action="store_true",
        help="Download wheels and diff .pyi stubs for API removal signals (slow)",
    )
    p_fric.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Table format only: show the full Scorecard/License/Install/"
            "Typo/Maintainers breakdown instead of the consolidated Risks"
            " column (default: compact)"
        ),
    )
    p_fric.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_fric.add_argument(
        "--include-prereleases",
        action="store_true",
        help=(
            "Java/Maven only: consider milestone/RC/alpha/beta/snapshot"
            " builds as a possible 'latest' version (default: stable"
            " releases only, since Maven Central has no registry-level"
            " 'latest stable' concept)"
        ),
    )
    p_fric.set_defaults(func=_cmd_friction)

    p_mon = sub.add_parser(
        "monitor", help="Show dependencies with available updates, sorted by friction"
    )
    p_mon.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_mon.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_mon.add_argument(
        "--watch",
        action="store_true",
        help="Poll continuously for new releases",
    )
    p_mon.add_argument(
        "--interval",
        type=int,
        default=300,
        metavar="SECONDS",
        help="Polling interval in seconds when --watch is active (default: 300)",
    )
    p_mon.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_mon.set_defaults(func=_cmd_monitor)

    p_upd = sub.add_parser(
        "update", help="Update dependency versions in manifest files"
    )
    p_upd.add_argument("--path", default=".", help="Path to the target project")
    upd_mode = p_upd.add_mutually_exclusive_group()
    upd_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would change without modifying files (default behaviour)",
    )
    upd_mode.add_argument(
        "--apply",
        action="store_true",
        help="Write updates to manifest files and create a backup",
    )
    upd_mode.add_argument(
        "--rollback",
        action="store_true",
        help="Restore manifest files from the last backup",
    )
    p_upd.add_argument(
        "--max-friction",
        metavar="LABEL",
        choices=["low", "medium", "high", "critical"],
        help="Only update deps at or below this label (low/medium/high/critical)",
    )
    p_upd.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_upd.set_defaults(func=_cmd_update)

    p_rep = sub.add_parser("report", help="Generate a friction report (HTML or JSON)")
    p_rep.add_argument("--path", default=".", help="Path to the target project")
    p_rep.add_argument(
        "--format",
        choices=["html", "json"],
        default="html",
        help="Output format (default: html)",
    )
    p_rep.add_argument(
        "--output",
        metavar="FILE",
        help="Output file path (default: scori-report.html or stdout for json)",
    )
    p_rep.add_argument(
        "--ci",
        action="store_true",
        help="Exit with code 1 if any dependency exceeds the threshold",
    )
    p_rep.add_argument(
        "--threshold",
        type=int,
        default=75,
        metavar="SCORE",
        help="Score threshold for --ci (default: 75)",
    )
    p_rep.set_defaults(func=_cmd_report)

    p_hist = sub.add_parser(
        "history", help="Show friction score history for the project"
    )
    p_hist.add_argument("--path", default=".", help="Path to the target project")
    p_hist.add_argument(
        "--limit",
        type=int,
        default=10,
        metavar="N",
        help="Number of historical snapshots to show (default: 10)",
    )
    p_hist.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Show every snapshot as its own column instead of the"
            " compact First -> Latest summary (default: compact)"
        ),
    )
    p_hist.set_defaults(func=_cmd_history)

    p_fix = sub.add_parser(
        "fix", help="Open a GitHub PR with recommended dependency updates"
    )
    p_fix.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_fix.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_fix.add_argument(
        "--apply",
        action="store_true",
        help="Create the PR (requires GITHUB_TOKEN). Default: dry run only.",
    )
    p_fix.add_argument(
        "--max-friction",
        metavar="LABEL",
        choices=["low", "medium", "high", "critical"],
        help="Only include deps at or below this label in the PR",
    )
    p_fix.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_fix.set_defaults(func=_cmd_fix)

    p_issues = sub.add_parser(
        "file-issues",
        help="File one tracker issue per above-threshold dependency",
    )
    p_issues.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_issues.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_issues.add_argument(
        "--apply",
        action="store_true",
        help="File the issues (requires GITHUB_TOKEN). Default: dry run only.",
    )
    p_issues.add_argument(
        "--threshold",
        type=int,
        default=75,
        metavar="SCORE",
        help="File an issue for every dependency at or above this score (default: 75)",
    )
    p_issues.add_argument(
        "--tracker",
        choices=["github", "jira"],
        default="github",
        help="Issue tracker to file against (jira: not yet implemented)",
    )
    p_issues.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_issues.set_defaults(func=_cmd_file_issues)

    p_ord = sub.add_parser(
        "order", help="Show a ranked update plan sorted by risk and CVE impact"
    )
    p_ord.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_ord.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_ord.add_argument(
        "--stub-diff",
        action="store_true",
        help="Download wheels and diff .pyi stubs for API removal signals (slow)",
    )
    p_ord.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_ord.set_defaults(func=_cmd_order)

    p_graph = sub.add_parser(
        "graph",
        help=(
            "Show which direct dependencies route through PACKAGE"
            " (blast radius)"
        ),
    )
    p_graph.add_argument("package", help="Target package name")
    p_graph.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_graph.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_graph.add_argument(
        "--format",
        choices=["table", "json", "dot"],
        default="table",
        help="Output format — dot emits Graphviz DOT text (default: table)",
    )
    p_graph.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_graph.set_defaults(func=_cmd_graph)

    p_check = sub.add_parser(
        "check",
        help="Evaluate .scori.toml [[check.rule]] policies against every dependency",
    )
    p_check.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="Path to the target project (repeatable for multi-repo scans)",
    )
    p_check.add_argument(
        "--paths-file",
        metavar="FILE",
        help=(
            "File listing one project path per line, for scanning many repos"
            " at once ('#' comments and blank lines skipped)"
        ),
    )
    p_check.add_argument(
        "--threshold",
        type=int,
        default=75,
        metavar="SCORE",
        help=(
            "Implicit fail-rule score threshold, same meaning as"
            " friction --ci (default: 75)"
        ),
    )
    p_check.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_check.set_defaults(func=_cmd_check)

    p_cache = sub.add_parser(
        "cache", help="Export/import the on-disk fetch cache (air-gapped CI reuse)"
    )
    cache_sub = p_cache.add_subparsers(dest="cache_action", required=True)

    p_cache_export = cache_sub.add_parser(
        "export", help="Bundle every fresh cache file into one archive"
    )
    p_cache_export.add_argument(
        "--output",
        default="scori-cache.tar.gz",
        metavar="FILE",
        help="Archive path to write (default: scori-cache.tar.gz)",
    )
    p_cache_export.set_defaults(func=_cmd_cache_export)

    p_cache_import = cache_sub.add_parser(
        "import", help="Restore cache files from an export_cache archive"
    )
    p_cache_import.add_argument("archive", help="Archive path to import")
    p_cache_import.set_defaults(func=_cmd_cache_import)

    p_tui = sub.add_parser(
        "tui",
        help="Interactive terminal dashboard over one scan's friction results",
    )
    p_tui.add_argument(
        "--path",
        default=".",
        help=(
            "Path to the target project (single path only — not a"
            " multi-repo aggregate like other commands)"
        ),
    )
    p_tui.add_argument(
        "--lang",
        choices=_LANG_CHOICES,
        default="auto",
        help=(
            "Dependency ecosystem — auto detects all supported ecosystems"
            " (default: auto)"
        ),
    )
    p_tui.set_defaults(func=_cmd_tui)

    args = parser.parse_args(argv)
    exit_code = int(args.func(args))
    hits = rate_limit_hit_count()
    if hits and not os.environ.get("GITHUB_TOKEN"):
        print(
            f"Hint: hit GitHub's unauthenticated API rate limit ({hits} "
            "call(s) this run, 60/hour without a token). Set GITHUB_TOKEN"
            " for 5000/hour — a token with no special scopes works.",
            file=sys.stderr,
        )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
