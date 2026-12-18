# scori

**Software Composition Risk Intelligence** — *Know the cost before you update.*

[![PyPI](https://img.shields.io/pypi/v/scori.svg)](https://pypi.org/project/scori/)
[![Python](https://img.shields.io/pypi/pyversions/scori.svg)](https://pypi.org/project/scori/)
[![License](https://img.shields.io/pypi/l/scori.svg)](LICENSE)
[![CI](https://github.com/pauloestevao795/scori/actions/workflows/ci.yml/badge.svg)](https://github.com/pauloestevao795/scori/actions/workflows/ci.yml)
[![friction](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/pauloestevao795/scori/main/badge.json)](https://github.com/pauloestevao795/scori)

Free tools like `pip-audit`, OSV-Scanner, and Dependabot detect vulnerabilities and open update PRs — but none of them answer the question that matters: *is it worth updating this lib right now, or does the migration cost outweigh the risk of not doing it?* `scori` quantifies that friction as a single 0–100 score per dependency, using public data from PyPI, npm, GitHub, and the OSV vulnerability database.

Supports **Python**, **Node.js**, **Go**, **Rust**, **Java**, **C# / .NET**, **Ruby**, **PHP**, **Dart / Flutter**, **Swift**, **Elixir**, **Lua**, **GitHub Actions**, and **Docker** base images — including monorepos with any combination.

## Install

```bash
pip install scori
# or
uv add scori
```

## Usage

### Friction scores

```bash
# Auto-detects Python and npm manifests — works from any project root
scori friction --path .

# Output formats
scori friction --path . --format json > report.json
scori friction --path . --format cyclonedx > sbom.cdx.json  # CycloneDX 1.5 SBOM
scori friction --path . --format html                        # writes scori-report.html
scori friction --path . --format markdown                    # GitHub / PR comments

# CI gate
scori friction --path . --ci                 # exit 1 if any score > 75
scori friction --path . --ci --threshold 50  # stricter gate

# Extra signals
scori friction --path . --summarise          # LLM plain-language summary per High/Critical update
scori friction --path . --digest             # one combined LLM brief covering every pending update
scori friction --path . --stub-diff          # diff .pyi stubs for API removal signals (slow)
scori friction --path . --verbose            # full Scorecard/License/Install/Typo/Maintainers columns

# Restrict to one ecosystem when needed
scori friction --path . --lang python
scori friction --path . --lang npm
scori friction --path . --lang go
scori friction --path . --lang rust
scori friction --path . --lang java
scori friction --path . --lang dotnet
scori friction --path . --lang ruby
scori friction --path . --lang php
scori friction --path . --lang dart
scori friction --path . --lang swift
scori friction --path . --lang elixir
scori friction --path . --lang lua
scori friction --path . --lang github-actions
scori friction --path . --lang docker
```

### Monitor, update, and fix

```bash
# Show only deps with updates available, sorted by friction
scori monitor --path .
scori monitor --path . --watch               # re-check every 5 minutes
scori monitor --path . --watch --interval 60

# Preview and apply version updates
scori update --path . --dry-run
scori update --path . --apply
scori update --path . --apply --max-friction medium
scori update --path . --rollback

# Generate a standalone report
scori report --path .
scori report --path . --format json
scori report --path . --output out.html
scori report --path . --ci --threshold 60

# Score history and trends
scori history --path .
scori history --path . --limit 20

# Recommended update order with conflict detection
scori order --path .
scori order --path . --stub-diff

# Open a GitHub PR with the recommended updates (requires GITHUB_TOKEN)
scori fix --path .
scori fix --path . --apply
scori fix --path . --apply --max-friction low

# File one GitHub issue per above-threshold dependency instead of a PR
# (requires GITHUB_TOKEN for --apply; repeated runs skip already-filed ones)
scori file-issues --path .
scori file-issues --path . --apply
scori file-issues --path . --apply --threshold 50

# Which direct dependencies route through PACKAGE, and by what path
scori graph PACKAGE --path .
scori graph PACKAGE --path . --format json
scori graph PACKAGE --path . --format dot | dot -Tpng -o blast-radius.png

# Evaluate combined CI policies from .scori.toml's [[check.rule]]
scori check --path .
scori check --path . --threshold 50

# Interactive terminal dashboard over one scan's results
scori tui --path .

# List all detected dependencies
scori scan --path .

# Multi-repo / monorepo aggregate scan — friction, monitor, order, fix,
# graph, and check all accept --path more than once, plus --paths-file
scori friction --path ./service-a --path ./service-b --format json
scori check --path ./service-a --path ./service-b --threshold 50
scori friction --paths-file repos.txt --format table
```

### Dependency graph / blast radius

`scori graph PACKAGE` answers a sharper question than a bare transitive
count: *if I touch `PACKAGE`, which of my project's own direct
dependencies actually route through it, and by what path?* `--format
table` (default) prints one row per affected direct dependency with its
path; `--format json` is for scripting; `--format dot` emits Graphviz DOT
text you can pipe into `dot`/any graph viewer — no extra runtime
dependency required.

Only ecosystems whose lockfile exposes a real reverse-dependency graph
support this: **Python**, **npm**, **Rust**, **Ruby**, **PHP**, and
**Elixir**. The other ecosystems (Go, Java, .NET, Dart, Swift, Lua,
GitHub Actions, Docker) report an honest "no dependency graph available
for this ecosystem" message instead of a guess.

### Policy engine: `scori check`

`scori friction --ci --threshold N` only ever supports one rule: fail if
any dependency's score exceeds a number. `scori check` evaluates
combined rules declared in `.scori.toml`'s `[[check.rule]]` array of
tables instead:

```toml
[[check.rule]]
name = "critical-with-cve"
if = { label = "Critical", cve_current_gt = 0 }
action = "fail"

[[check.rule]]
name = "license-flagged"
if = { license_incompatible = true }
action = "warn"
```

`if` is a flat, AND-only set of field conditions (no OR/NOT) over a
dependency's full result: exact match on `label` or any boolean signal
field (`license_incompatible`, `install_script_risk`, `typosquat_risk`,
`yanked`), or a `_gt`/`_gte`/`_lt`/`_lte`/`_eq` numeric suffix on `score`,
`cve_current`, `cve_latest`, `active_maintainers`,
`days_since_last_commit`, `scorecard_score`, `months_outdated`, or
`transitive_affected` (an unavailable `None` signal never satisfies a
numeric condition). `action` is `"fail"` (exits 1) or `"warn"` (prints
only; the default when omitted). The legacy `--threshold` behavior
always applies too, as its own implicit rule — explicit rules add to it
rather than replacing it, so `scori check` is useful even with none
configured.

### Multi-repo / monorepo aggregate scan

`scori friction`, `monitor`, `order`, `fix`, `graph`, and `check` all
accept `--path` more than once, and a `--paths-file FILE` (one path per
line, `#`-comments and blank lines skipped) for scanning dozens of repos
in one run — both compose:

```shell
scori friction --path ./repo-a --path ./repo-b --format json
scori check --paths-file repos.txt --threshold 60
```

Each repo's own `.scori.toml` and `--lang auto` detection resolve
independently — this is "do the same single-repo scan N times and
combine for display," not a new algorithm. `--format json`'s combined
array wraps each entry with a `"repo"` key; table/markdown output prints
a `Repo: <path>` heading per repo. `scori check`'s exit code is `1` if
*any* repo has a fail; `scori monitor --watch` polls every given repo on
the same tick instead of hanging on the first one forever. A single
`--path` (or none at all) behaves exactly as it always has.

### Cache export/import for air-gapped environments

Every registry/GitHub/Docker Hub fetch scori makes is already cached on
disk at `~/.cache/scori/`. `scori cache export`/`scori cache import`
turn that directory into one portable archive, for a CI runner that
can't reach the internet at all:

```shell
# on a machine with internet access
scori friction --path .                       # populates the cache
scori cache export --output scori-cache.tar.gz

# copy scori-cache.tar.gz to the air-gapped runner, then:
scori cache import scori-cache.tar.gz
scori friction --path .                        # reuses the imported data
```

Only still-fresh cache entries (not yet expired per the 1-hour TTL) are
bundled by `export` — a stale entry is skipped rather than handed to the
air-gapped runner disguised as fresh. `import` never lets a bundled file
overwrite a local one that's already at least as fresh, and every
imported file keeps its original fetch timestamp, so TTL checks on the
importing machine still evaluate the real age of the data.

### Batch LLM digest

`scori friction --digest` prints one combined, plain-language brief covering every pending update in a single LLM call — a complement to the per-dependency `--summarise` flag (one call per High/Critical dependency), not a replacement for it. The two flags are independent and may be used together or separately, and share the same opt-in Ollama → Claude → OpenAI backend chain:

```shell
scori friction --path . --digest
```

```
                        scori — friction scores
┏━━━━━━━━━┳━━━━━━━━━┳━━━━━━━┳━━━━━━━┳━━━━━━━━━━┓
┃ Package ┃ Current ┃ Latest┃ Score ┃ Label    ┃
┡━━━━━━━━━╇━━━━━━━━━╇━━━━━━━╇━━━━━━━╇━━━━━━━━━━┩
│ six     │ 1.0.0   │ 1.17.0│    82 │ Critical │
└─────────┴─────────┴───────┴───────┴──────────┘
╭──────────────────── scori — update digest ─────────────────────╮
│ Update `six` first — it's 16 years out of date and installs     │
│ from an sdist (no prebuilt wheel), so the build backend runs    │
│ locally. Low risk otherwise; no CVEs or breaking signals found. │
╰───────────────────────────────────────────────────────────────╯
```

Covers every dependency that isn't already up to date (same definition `scori monitor` uses), a broader net than `--summarise`'s High/Critical-only filter. Each dependency contributes one compact line with only its firing signals (CVEs, breaking signals, months outdated, license incompatibility, install-script risk, typosquat risk, a thin maintainer count); input is capped to the top 25 dependencies by score, with the rest folded into a one-line footnote, rather than risking an unbounded prompt or making more LLM calls. "No pending updates" and "no LLM backend reachable" both print a clear message instead of a crash or a silent no-op.

### File issues instead of a PR

`scori file-issues` is the alternative to `scori fix` for teams that don't want scori editing the codebase at all — it files one GitHub issue per dependency scoring at or above `--threshold` (default 75), instead of a single PR bundling every included dependency into one table:

```shell
scori file-issues --path .                        # dry run — lists what would be filed
scori file-issues --path . --apply                 # files the issues (requires GITHUB_TOKEN)
scori file-issues --path . --apply --threshold 50
```

Note the filter direction is the *opposite* of `fix`'s `--max-friction` (a safety ceiling on what's safe to auto-edit, "at or below") — this command flags what's risky enough to need a human, "at or above," reusing `scori check`/`friction --ci`'s `--threshold` convention instead. Each issue body includes current/latest version, score and label, and every signal that fired (CVEs, breaking signals, months outdated, license incompatibility, install-script risk, typosquat risk, Scorecard, maintainer activity). Repeated runs don't pile up duplicates — a dependency that already has a matching open `scori: update <package> (...)` issue is skipped. `--tracker jira` is a documented, not-yet-implemented option: unlike `GITHUB_TOKEN`'s universal no-account convention, Jira needs org-specific configuration with no reasonable default to guess at, so it errors immediately with a clear message instead of a guessed implementation.

### Interactive dashboard: `scori tui`

```shell
scori tui --path .
scori tui --path . --lang npm
```

A terminal dashboard over one scan's results — a snapshot, not a live `--watch`-style refresh; re-run to refresh. Built on the stdlib `curses` module, not a new dependency (not available on Windows without the separate `windows-curses` package — `scori tui` prints a clear message instead of crashing there).

| Key | Action |
| --- | --- |
| `j`/`k` or ↓/↑ | Move the selection |
| `Enter` | Full details for the selected dependency (CVEs, breaking signals, license, Scorecard, maintainer activity, ...) |
| `space` | Mark/unmark the selected dependency for update |
| `s` | Toggle sort: score ↔ name |
| `f` | Toggle filter: all ↔ High/Critical only |
| `a` | Apply every marked update in place |
| `q` / `Esc` | Quit |

"Apply" reuses the exact same manifest-writing mechanism `scori update --apply` uses — the same ecosystems that are read-only there are read-only here too, with a clear in-app message rather than a silent no-op.

### Supported manifest formats

| Ecosystem | Manifests | Lockfiles |
| --- | --- | --- |
| **Python** | `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `Pipfile`, `environment.yml`, `conda.yml` | `uv.lock`, `poetry.lock` |
| **Node.js** | `package.json` | `package-lock.json` (v1/v2/v3), `yarn.lock`, `pnpm-lock.yaml` |
| **Go** | `go.mod` | `go.sum` |
| **Rust** | `Cargo.toml` | `Cargo.lock` (v1/v2/v3) |
| **Java** | `pom.xml`, `build.gradle`, `build.gradle.kts` | `gradle.lockfile` |
| **C# / .NET** | `*.csproj`, `packages.config` | — |
| **Ruby** | `Gemfile` | `Gemfile.lock` |
| **PHP** | `composer.json` | `composer.lock` |
| **Dart / Flutter** | `pubspec.yaml` | `pubspec.lock` |
| **Swift** | `Package.swift` | `Package.resolved` |
| **Elixir** | `mix.exs` | `mix.lock` |
| **Lua** | `*.rockspec` | — |
| **GitHub Actions** | `.github/workflows/*.yml`/`*.yaml` (`uses:` pins) | — |
| **Docker** | `Dockerfile`, `Dockerfile.*`, `*.dockerfile` (`FROM` base-image pins) | — |

### Polyglot monorepos

Running `scori friction --path .` from a project root scores all supported ecosystems in one table — no flags needed:

```text
my-project/
  back/     ← pyproject.toml, uv.lock
  front/    ← package.json, package-lock.json
  service/  ← go.mod, go.sum
  agent/    ← Cargo.toml, Cargo.lock
  api/      ← pom.xml
  legacy/   ← App.csproj
  blog/     ← Gemfile, Gemfile.lock
  cms/      ← composer.json, composer.lock
  mobile/   ← pubspec.yaml, pubspec.lock
  ios/      ← Package.swift, Package.resolved
  worker/   ← mix.exs, mix.lock
  plugin/   ← myplugin-1.0-1.rockspec
```

```bash
cd my-project
scori friction --path .   # every supported ecosystem, one table
```

### Example output

The default table (format `table`, the default format) is deliberately compact — seven columns, so it stays readable at a normal terminal width instead of wrapping:

```text
                           scori — friction scores
┌──────────────┬─────────┬─────────┬───────┬───────┬──────────┬─────────┬──────────────────────┐
│ Package      │ Current │ Latest  │ Jump  │ Score │ Label    │  Vuln   │ Risks                │
├──────────────┼─────────┼─────────┼───────┼───────┼──────────┼─────────┼──────────────────────┤
│ django       │ 3.2.0   │ 5.1.0   │ major │  78   │ Critical │ 3 → 0 ✓ │ —                     │
│ lodash       │ 4.17.20 │ 4.17.21 │ patch │  12   │ Low      │ 1 → 0 ✓ │ —                     │
│ nltk         │ 3.8.1   │ 3.9.4   │ minor │  35   │ Medium   │ 9 → 0 ✓ │ —                     │
│ requests     │ 2.31.0  │ 2.32.3  │ patch │   8   │ Low      │    —    │ —                     │
│ gpl-lib      │ 1.0.0   │ 1.2.0   │ minor │  25   │ Low      │    —    │ ⚠ license (GPL-3.0...)│
│ native-addon │ 2.0.0   │ 2.1.0   │ minor │  15   │ Low      │    —    │ ⚠ install-script      │
└──────────────┴─────────┴─────────┴───────┴───────┴──────────┴─────────┴──────────────────────┘
Tip: pass --verbose for the full Scorecard/License/Install/Typo/Maintainers breakdown.
```

The **Vuln** column shows known vulnerabilities in your current version and whether they are fixed in the latest release:

- `9 → 0 ✓` — 9 vulns in current, all fixed in latest (prioritize this update)
- `3` — 3 vulns, still present in latest (updating won't help)
- `—` — no known vulnerabilities in either version

The **Risks** column consolidates the three signals that are "—" for the overwhelming majority of dependencies — license incompatibility, install-script risk, and typosquat risk — into one column instead of three mostly-empty ones: `⚠ license (GPL-3.0-only)`, `⚠ install-script`, `⚠ typo→requests`, any combination of those joined by commas, or `—` when none apply.

Pass `--verbose` to replace **Risks** with the full per-signal breakdown as separate columns instead — Scorecard, License, Install, Typo, Maintainers — useful when piping to a wide terminal, a log file, or a CI artifact:

```text
scori friction --path . --verbose
```

- **Scorecard** — the project's [OpenSSF Scorecard](https://securityscorecards.dev) health score (0–10, higher is better) — purely informational, not folded into the friction score itself. `—` means scori couldn't resolve a GitHub repository for this dependency, or Scorecard has never scanned it; see [How it works](#how-it-works) for which ecosystems this is currently wired up for.
- **License** — the dependency's license as reported by its own registry — also purely informational, never folded into the friction score. A `⚠` marker flags a dependency whose license looks incompatible with the scanning project's own license (by default: a copyleft dependency — GPL/AGPL — pulled into a permissive project); `—` means scori has no license data for this dependency. See [License compliance](#license-compliance) for the full policy and how to configure it.
- **Install** — flags a dependency whose install mechanism can run arbitrary code at install time — the same mechanism behind real incidents like `node-ipc` (2022) and `event-stream` (2018). `⚠` means scori found a reason to flag it; `—` covers both "checked and clear" and "this ecosystem has no verifiable signal to check." See [Install-script risk](#install-script-risk) below.
- **Typo** — flags a dependency whose name looks like a typosquat of a much more popular package (e.g. the real malicious npm package `crossenv` impersonating `cross-env`) — purely informational, never folded into the friction score. `⚠ looks like 'X'` names the popular package it resembles; `—` covers both "checked and clear" and "this ecosystem has no reference list to check against." Scoped to npm and Python/PyPI only. See [Typosquat detection](#typosquat-detection) below.
- **Maintainers** — shows `active_maintainers`/`days_since_last_commit` compactly (e.g. `2 active · 14d ago`) — purely informational, never folded into the friction score, and scori doesn't compute a risk verdict from it. `—` means neither field resolved (not GitHub-hosted, or one of the ecosystems without owner/repo resolution for this signal). See [Maintainer activity](#maintainer-activity) below.

`--verbose` only affects the `table` format — `--format json`/`cyclonedx`/`html`/`markdown` always carry every signal regardless.

When CWE IDs are present in OSV data, scori maps them to OWASP Top 10 2021 categories (e.g. `CWE-79` → `A03 Injection`).

`scori monitor` shows only packages with a newer release available, sorted by friction score (highest first), and marks with ★ any package where updating also fixes known CVEs.

---

## How it works

The friction score is a weighted sum of six components (max 100):

| Component                           | Max weight | Logic                                              |
|-------------------------------------|------------|----------------------------------------------------|
| Semantic version jump               | 50         | patch=5, minor=25, major=50                        |
| Breaking signals in changelog       | 20         | +4 per keyword found in release notes or CHANGELOG |
| Affected transitive dependencies    | 15         | +3 per reverse dep (from lockfile graph)           |
| CVEs fixed by updating              | 15         | +3 per fixed CVE (CRITICAL CVEs count double)      |
| Months without updating in project  | 10         | +1 per month (max 10)                              |
| Current version yanked / deprecated | 5          | +5 if yanked (PyPI) or deprecated (npm)            |

Labels:

- 0–25 → **Low** → *Safe to update*
- 26–50 → **Medium** → *Update with tests*
- 51–75 → **High** → *Update in isolated branch*
- 76–100 → **Critical** → *Manual migration required*

CVE data is fetched from the [OSV database](https://osv.dev) (free, no auth required). CRITICAL-severity CVEs count double, so the most dangerous vulnerabilities push higher in the queue. CVEs that remain in the latest version do not affect the score.

Transitive dependency counts are read from `uv.lock`, `poetry.lock`, `package-lock.json`, or `Cargo.lock`.

### Data sources

| Source | Data |
| --- | --- |
| `https://pypi.org/pypi/{pkg}/json` | Latest version, release dates, yanked status, license (trove classifier preferred over the unreliable `info.license` field) |
| `https://registry.npmjs.org/{pkg}` | Latest version, publish dates, deprecated status, license |
| `https://proxy.golang.org/{module}/@latest` | Latest Go module version and publish time |
| `https://proxy.golang.org/{module}/@v/{version}.info` | Per-version publish timestamp for Go |
| `https://crates.io/api/v1/crates/{name}` | Latest version, publish dates, yanked status, license for Rust |
| `https://search.maven.org/solrsearch/select` | Latest version and publish timestamp for Java (Maven Central) |
| `https://repo1.maven.org/maven2/…/{artifact}-{version}.pom` | Parent POM / `dependencyManagement` BOM resolution for Maven dependencies that omit an explicit `<version>`, and the dependency's own `<licenses>` block |
| `https://api.nuget.org/v3-flatcontainer/{id}/index.json` | All published versions for a NuGet package |
| `https://api.nuget.org/v3/registration5-semver1/{id}/{version}.json` | Per-version publish timestamp and `listed` (unlisted = yanked) for NuGet; links to the catalog entry fetched for `licenseExpression`/`licenseUrl` |
| `https://rubygems.org/api/v1/versions/{gem}.json` | All published versions + publish dates + per-version `licenses` for a gem |
| `https://rubygems.org/api/v2/rubygems/{gem}/versions/{version}.json` | Per-version `yanked` status for RubyGems, queried only when a version is missing from the bulk list above |
| `https://repo.packagist.org/p2/{vendor}/{package}.json` | All published versions + publish dates + per-version `license` + package-level `abandoned` status for a Packagist package |
| `https://pub.dev/api/packages/{package}` | All published versions + publish dates + per-version `retracted` status for a pub.dev package |
| `https://pub.dev/api/packages/{package}/score` | pub.dev's own detected `license:<spdx-id>` tag (the package metadata endpoint above carries no license field) |
| `https://api.github.com/repos/{owner}/{repo}/releases` | Release notes for breaking signal detection, and latest-version data for github.com-hosted Swift packages |
| `https://raw.githubusercontent.com/…/CHANGELOG.md` | CHANGELOG for additional breaking signal scanning |
| `https://api.github.com/repos/{owner}/{repo}/license` | GitHub's own detected license (SPDX id) for a github.com-hosted dependency — Go, Swift, and GitHub Actions |
| `https://hex.pm/api/packages/{package}` | All published versions + publish dates + retirements + package-level `meta.licenses` for a Hex.pm package |
| `https://luarocks.org/manifest` | All published packages + versions across LuaRocks (no publish dates, no license data) |
| `https://api.github.com/repos/{owner}/{repo}/commits/{ref}` | Resolves a SHA/branch-pinned GitHub Action ref to its commit date |
| `https://hub.docker.com/v2/repositories/{namespace}/{image}/tags` | All published tags + `last_updated` + manifest digest for a Docker Hub base image |
| `https://api.osv.dev/v1/query` | Known CVEs per version with severity (PyPI + npm + Go + crates.io + Maven + NuGet + RubyGems + Packagist (partial) + Pub + SwiftURL + Hex + GitHub Actions (client-side version filtering — see below) + more — no Lua/LuaRocks or Docker coverage) |
| `https://api.securityscorecards.dev/projects/github.com/{owner}/{repo}` | OpenSSF Scorecard health score (0–10), shown as the **Scorecard** column — informational only, never part of the friction score |
| `https://api.github.com/repos/{owner}/{repo}/stats/contributors` | Per-contributor weekly commit activity, used to count `active_maintainers` (a commit in the last 90 days) |
| `https://api.github.com/repos/{owner}/{repo}/commits?per_page=1` | The default branch's newest commit date, used for `days_since_last_commit` |

OSV's "GitHub Actions" ecosystem has advisory ranges with no registered version comparator, so OSV's own server-side version filter silently returns nothing for any version. scori fetches every advisory for an action unfiltered and determines applicability to the actual pinned ref client-side instead, against each advisory's `fixed` event. OSV has no ecosystem for container base images at all (confirmed live — it rejects both "Docker" and "OCI" as invalid ecosystem names), so Docker's `cve_current`/`cve_latest` are always `(0, 0)`.

Resolving a GitHub `owner/repo` for the Scorecard lookup only works for ecosystems that already extract or trivially know it as part of their own changelog/breaking-signal detection: **Python, npm, Go, Rust, Swift, and GitHub Actions**. Java, .NET, Ruby, PHP, Dart, Elixir, and Lua always report `scorecard_score: null` rather than guessing at a repository. Docker always reports `scorecard_score: null` too, for a different reason: Scorecard measures a source repository, not a container base-image reference, so the question doesn't apply rather than failing to resolve.

Set `GITHUB_TOKEN` to raise the GitHub API rate limit from 60/h to 5000/h. Registry and GitHub data is cached in `~/.cache/scori/` for 1 hour. OSV results are cached in memory per run. Without a token, any run that actually hits the unauthenticated limit prints a one-line hint to stderr at the end (not per-dependency) naming how many calls were refused — any output piped from `--format json`/`cyclonedx` stays on stdout, unaffected.

A coordinate/package that only exists in a private registry is not resolvable from the public sources above — see [Private registries](#private-registries) for how to point scori at an internal Maven or npm registry instead.

### License compliance

Every dependency carries a `license` field (the raw identifier/expression reported by its own registry) and a `license_incompatible` field — `true`/`false` once a license resolves, `null` when scori has no license data for that dependency at all. Neither is folded into the 0–100 friction score: license fit is a different question from update risk.

The default policy flags only a **copyleft** dependency (GPL/AGPL) pulled into a **permissive** project (MIT/Apache/BSD/ISC/...). Weak-copyleft (LGPL, MPL, EPL) is never flagged — dynamic linking against those is generally fine, and inventing a false positive there would be worse than staying silent. The project's own license is read from whichever root manifest exists (`pyproject.toml`, `package.json`, `Cargo.toml`, `composer.json`, `pom.xml`, in that order) unless overridden in `.scori.toml`:

```toml
[license]
project = "MIT"                        # override auto-detection
deny = ["GPL-3.0-only", "AGPL-3.0-only"]  # always flag these, regardless of category
```

Per-ecosystem license coverage is honest and partial, same principle as the Scorecard column: Python, npm, Rust, Ruby, PHP, Dart (via pub.dev's `/score` tags), Elixir, and NuGet (via the catalog entry's `licenseExpression`/`licenseUrl`) all resolve a real license most of the time; Go, Swift, and GitHub Actions resolve it from GitHub's own license detector for github.com-hosted repositories; Java resolves it from the dependency's own POM (not the parent chain, so artifacts that only declare `<licenses>` on a parent — Spring Boot's own modules, for instance — report `license: null`); Lua/LuaRocks has no license data at all in its aggregated manifest and always reports `license: null`. Docker always reports `license: null` as well, because a container base image isn't a single licensed package — the question doesn't apply, the same reasoning as its `scorecard_score`.

### Install-script risk

Every dependency also carries an `install_script_risk` field (`true`/`false` once checked, `null` when this ecosystem has no verifiable signal at all) and an `install_script_signals` list with the specific finding(s) behind the flag. Like `license_incompatible`, this is purely informational and never folded into the friction score.

This is deliberately scoped to the two ecosystems where the signal is real and checkable from data scori already fetches — it is not a best-effort guess everywhere:

- **npm**: flagged when the current version's own manifest declares a `preinstall`, `install`, or `postinstall` lifecycle script — the three hooks that run automatically on a consumer's `npm install` (unlike `prepare`/`test`, which don't). The actual script command is included in `install_script_signals`, truncated to 80 characters.
- **Python**: flagged when the current version was published to PyPI with no `bdist_wheel` file at all, only an sdist — installing it forces pip to run the package's build backend locally (classically `setup.py build`, capable of arbitrary code) instead of installing a prebuilt wheel verbatim. scori doesn't inspect `setup.py` content itself (that would require downloading and parsing the sdist); the absence of a wheel is the honest, checkable proxy.

Every other ecosystem — Go, Rust, Java, .NET, Ruby, PHP, Dart, Swift, Elixir, Lua, GitHub Actions, Docker — always reports `install_script_risk: null`. Most of them compile from source or have no lifecycle-hook concept at install time at all; for the rest, checking would require an extra, expensive fetch scori doesn't attempt. `null` here means "not checked," never "confirmed safe."

### Typosquat detection

Every dependency also carries a `typosquat_risk` field (`true`/`false` once checked, `null` when this ecosystem has no reference list to check against) and a `typosquat_similar_to` field naming the popular package it resembles when flagged. Like `install_script_risk`, this is purely informational and never folded into the friction score.

scori has a hard no-account guarantee, so this can't be a live lookup against a ranking API — instead it bundles two small, *static* seed lists (a few hundred long-established names each) of popular npm and PyPI package names, hand-curated once rather than fetched live. A hand-written Levenshtein edit-distance check (no new runtime dependency) flags a name within distance 1 (names ≤ 6 characters) or 2 (longer names) of a popular name it isn't itself — tuned against real historical pairs like `reqeusts`/`requests`, `colourama`/`colorama`, and the actual malicious npm package `crossenv`/`cross-env`, while correctly not flagging a package against its own underscore/hyphen spelling variant (`python_dateutil` vs. `python-dateutil`).

Scoped to npm and Python/PyPI only — by far the two ecosystems with the most documented real-world typosquatting incidents. Every other ecosystem always reports `typosquat_risk: null` — not "confirmed safe," just "no reference list to check against."

### Maintainer activity

Every dependency also carries `active_maintainers` (contributors with a commit in the last 90 days) and `days_since_last_commit` (age of the default branch's newest commit), both `int | None`. Distinct from the **Scorecard** column: Scorecard measures project hygiene (branch protection, fuzzing, pinned CI, ...), not whether anyone is still actively maintaining the project. Neither field is folded into the friction score, and scori doesn't compute a derived risk label from them — it shows the two raw facts (rendered as e.g. `2 active · 14d ago` in table output) and leaves the interpretation to you.

Reuses the exact `owner/repo` resolution the Scorecard column already has, so the same six ecosystems get real data: **Python, npm, Go, Rust, Swift, and GitHub Actions**, via GitHub's own REST API (`/stats/contributors` and `/commits`, both no-auth-required and `GITHUB_TOKEN`-aware). The other seven — Java, .NET, Ruby, PHP, Dart, Elixir, Lua — always report both fields as `null`. GitHub computes `/stats/contributors` asynchronously and returns `202 Accepted` with an empty body on a repo's first-ever request; scori treats that as "not yet available" and doesn't cache it, so a later run can get a real answer once GitHub finishes computing it.

### Version resolution

**Python**: pinned spec → local venv (`.venv/`, `venv/`, `env/`) → conda (`conda list --json`) → pyenv (`.python-version`) → fallback `0.0.0`.

**Node.js**: `package-lock.json` → `yarn.lock` → `pnpm-lock.yaml` → `node_modules/{name}/package.json` → spec lower bound → fallback `0.0.0`.

**Docker**: tags aren't uniformly semver ("alpine", "slim", "bookworm" are common non-comparable suffixes), so a tag like `18-bookworm` is split into a numeric version (`18`) and a flavor suffix (`-bookworm`) and compared only against other `*-bookworm` tags on the same repository. A tag with no numeric prefix at all (`latest`, `alpine`) reports `version_jump: "unknown"`; `months_outdated` always reflects the current tag's own `last_updated` timestamp from Docker Hub, regardless of whether a comparison was possible.

---

## Python API

Stable public API from version 1.0 — `FrictionResult`, `Dependency`, `compute()`, `scan()`, `scan_all()`, `compute_npm()`, `scan_npm()`, `compute_go()`, `scan_go()`, `compute_rust()`, `scan_rust()`, `compute_java()`, `scan_java()`, `compute_dotnet()`, `scan_dotnet()`, `compute_ruby()`, `scan_ruby()`, `compute_php()`, `scan_php()`, `compute_dart()`, `scan_dart()`, `compute_swift()`, `scan_swift()`, `compute_elixir()`, `scan_elixir()`, `compute_lua()`, `scan_lua()`, `compute_ghactions()`, `scan_ghactions()`, `compute_docker()`, and `scan_docker()` will not change in backwards-incompatible ways in 1.x releases.

```python
from scori import (
    compute, compute_npm, compute_go, compute_rust,
    compute_java, compute_dotnet, compute_ruby, compute_php, compute_dart,
    compute_swift, compute_elixir, compute_lua, compute_ghactions, compute_docker,
    scan, scan_npm, scan_go, scan_rust,
    scan_java, scan_dotnet, scan_ruby, scan_php, scan_dart, scan_swift,
    scan_elixir, scan_lua, scan_ghactions, scan_docker, scan_all,
    Dependency, FrictionResult,
)

# Polyglot scan — every supported ecosystem in one call
deps = scan_all("/path/to/project")

# Per-ecosystem scans
py_deps     = scan("/path/to/project")
npm_deps    = scan_npm("/path/to/project")
go_deps     = scan_go("/path/to/project")
rust_deps   = scan_rust("/path/to/project")
java_deps   = scan_java("/path/to/project")
dotnet_deps = scan_dotnet("/path/to/project")
ruby_deps   = scan_ruby("/path/to/project")
php_deps    = scan_php("/path/to/project")
dart_deps   = scan_dart("/path/to/project")
swift_deps  = scan_swift("/path/to/project")
elixir_deps = scan_elixir("/path/to/project")
lua_deps    = scan_lua("/path/to/project")
ghactions_deps = scan_ghactions("/path/to/project")
docker_deps = scan_docker("/path/to/project")

# Score a Python dependency
result: FrictionResult = compute(Dependency(
    name="django",
    version_spec="==3.2.0",
    source_file="requirements.txt",
))

# Score an npm dependency
result = compute_npm(Dependency(
    name="lodash",
    version_spec="^4.17.20",
    source_file="package.json",
))

# Score a Go module
result = compute_go(Dependency(
    name="github.com/gin-gonic/gin",
    version_spec="v1.8.0",
    source_file="go.mod",
))

# Score a Rust crate
result = compute_rust(Dependency(
    name="serde",
    version_spec="1.0",
    source_file="Cargo.toml",
))

# Score a Java (Maven) dependency
result = compute_java(Dependency(
    name="com.google.guava:guava",
    version_spec="30.0-jre",
    source_file="pom.xml",
))

# Score a C#/.NET (NuGet) dependency
result = compute_dotnet(Dependency(
    name="Newtonsoft.Json",
    version_spec="12.0.1",
    source_file="App.csproj",
))

# Score a Ruby gem
result = compute_ruby(Dependency(
    name="rails",
    version_spec="6.0.0",
    source_file="Gemfile",
))

# Score a PHP (Packagist) dependency
result = compute_php(Dependency(
    name="monolog/monolog",
    version_spec="^2.0",
    source_file="composer.json",
))

# Score a Dart (pub.dev) dependency
result = compute_dart(Dependency(
    name="http",
    version_spec="0.13.0",
    source_file="pubspec.yaml",
))

# Score a Swift package (identified by its full repository URL)
result = compute_swift(Dependency(
    name="https://github.com/apple/swift-log.git",
    version_spec="1.0.0",
    source_file="Package.swift",
))

# Score an Elixir (Hex.pm) dependency
result = compute_elixir(Dependency(
    name="phoenix",
    version_spec="~> 1.7.0",
    source_file="mix.exs",
))

# Score a Lua (LuaRocks) dependency
result = compute_lua(Dependency(
    name="luasocket",
    version_spec=">= 3.0",
    source_file="myrock-1.0-1.rockspec",
))

# Score a GitHub Action (identified by its owner/repo)
result = compute_ghactions(Dependency(
    name="actions/checkout",
    version_spec="v4.0.0",
    source_file=".github/workflows/ci.yml",
))

# Score a Docker base image pin
result = compute_docker(Dependency(
    name="node",
    version_spec="18-bookworm",
    source_file="Dockerfile",
))

print(result["score"])           # e.g. 12
print(result["label"])           # "Low"
print(result["version_jump"])    # "patch"
print(result["recommendation"])
```

`FrictionResult` fields: `name`, `current_version`, `latest_version`, `score`, `label`, `version_jump`, `breaking_signals`, `transitive_affected`, `months_outdated`, `yanked`, `recommendation`, `cve_current`, `cve_latest`, `cwe_ids`, `scorecard_score`, `license`, `license_incompatible`, `install_script_risk`, `install_script_signals`, `typosquat_risk`, `typosquat_similar_to`, `active_maintainers`, `days_since_last_commit`.

---

## GitHub Actions

```yaml
- uses: pauloestevao795/scori@v1.2.0
  with:
    threshold: '75'       # fail if any dep score exceeds this (default: 75)
    comment-pr: 'true'    # post friction table as a PR comment
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

Full example — gate PRs that touch dependency files:

```yaml
name: scori friction check
on:
  pull_request:
    paths:
      - 'requirements*.txt'
      - 'pyproject.toml'
      - 'setup.cfg'
      - 'package.json'
      - 'package-lock.json'

jobs:
  friction:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: pauloestevao795/scori@v1.2.0
        with:
          threshold: '75'
          comment-pr: 'true'
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

## Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/pauloestevao795/scori
    rev: v1.2.0
    hooks:
      - id: scori-friction
        args: [--threshold, '75']  # optional: override default threshold
```

The hook runs `scori friction --ci` and blocks the commit if any dependency exceeds the threshold. It fires when `requirements*.txt`, `pyproject.toml`, `setup.cfg`, or `package.json` are staged.

---

## Configuration

Create `.scori.toml` at the project root to customize behaviour:

```toml
[scori]
profile = "conservative"  # conservative (50) | balanced (75) | aggressive (90)
threshold = 60            # explicit threshold overrides profile default

[ignore]
packages = ["boto3", "some-internal-lib"]  # skip these deps (applies to all ecosystems)

[license]
project = "MIT"                          # override auto-detection of this project's own license
deny = ["GPL-3.0-only", "AGPL-3.0-only"]  # always flag these dependency licenses as incompatible

[[check.rule]]
name = "critical-with-cve"
if = { label = "Critical", cve_current_gt = 0 }
action = "fail"       # scori check exits 1 if this rule fires on any dependency

[[check.rule]]
name = "license-flagged"
if = { license_incompatible = true }
action = "warn"       # prints only, doesn't affect scori check's exit code
```

See [License compliance](#license-compliance) for the default policy `[license]` customizes, and [Policy engine: `scori check`](#policy-engine-scori-check) for the full `[[check.rule]]` condition syntax.

### Private registries

A dependency that only exists in a private/internal registry (not on Maven Central or the public npm registry) is used as-is — `latest_version` resolves honestly to unresolved (`label: "Unknown"`) rather than fabricating a fake "major update" score, *unless* scori can find your private registry:

- **Maven**: set `SCORI_MAVEN_REPO_URL` (and optionally `SCORI_MAVEN_TOKEN` for bearer-token auth), or let scori read a `<mirror mirrorOf="*">`/`<mirrorOf="central">` entry from `~/.m2/settings.xml` — the same file Maven/Gradle themselves use — with credentials from the matching `<server>` entry. Queried only when Maven Central itself returns no hits for a coordinate, so public dependencies are unaffected.
- **npm**: scori reads `.npmrc` the same way `npm install` does — project-local `.npmrc` first, then `~/.npmrc` — including scoped-package registry overrides (`@scope:registry=`) and per-registry auth tokens (`//host/path/:_authToken=`, with `${ENV_VAR}` interpolation).

By default, Java/Maven's "latest" excludes milestone/RC/alpha/beta/snapshot qualifiers in favor of the highest real stable release (Maven Central has no registry-level "latest stable" concept, unlike npm/PyPI). Pass `--include-prereleases` to `scori friction` to consider those too.

---

## Roadmap

- **v1.0 ✅** — stable API, `Pipfile`/`conda.yml` support, parallel HTTP fetch, integration tests
- **v1.1 ✅** — Node.js ecosystem (`package.json`, npm registry, OSV, all lockfile formats, polyglot auto-detection)
- **v1.2 ✅** — Go (`go.mod`/`go.sum`, proxy.golang.org) and Rust (`Cargo.toml`/`Cargo.lock`, crates.io) ecosystems
- **v1.3 ✅** — Java (`pom.xml`/`build.gradle`, Maven Central) and C# / .NET (`*.csproj`, NuGet) ecosystems
- **v1.4 ✅** — Ruby (`Gemfile`, rubygems.org), PHP (`composer.json`, Packagist), and Dart / Flutter (`pubspec.yaml`, pub.dev) ecosystems
- **v1.5 ✅** — Swift (`Package.swift`, GitHub Releases API), Elixir (`mix.exs`, Hex.pm, full OSV coverage), and Lua (`*.rockspec`, LuaRocks root manifest) ecosystems — completes the full v1.3 → v1.5 ecosystem-expansion scope

See [ROADMAP.md](ROADMAP.md) for the full multi-ecosystem plan.

## Contributing

PRs and issues are welcome. Local setup:

```bash
git clone https://github.com/pauloestevao795/scori
cd scori
uv sync --group dev
uv run pre-commit install
uv run pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide.

## License

MIT
