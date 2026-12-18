# Changelog

All notable changes to this project are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
semantic versioning [SemVer](https://semver.org/).

## [2.21.0] - 2026-12-18

### Added

- **Docker-label version resolution (opt-in).** Closes the last unchecked
  box in the roadmap's "Broader version resolution" section. `scori
  friction`/`monitor`/`order`/`check`/`fix`/`graph`/`file-issues`/`tui`'s
  current-version resolution for Python dependencies now has a fourth,
  optional source: a Docker image's labels, tried last in the
  venv → conda → pyenv → Docker chain. Off by default — only runs when a
  project sets `.scori.toml`'s new `[resolution] docker_image = "..."`.
  Looks for a label named `org.scori.pip.<package>`, which a project's own
  Dockerfile has to stamp explicitly (e.g.
  `LABEL org.scori.pip.requests="2.31.0"`); unlike venv/conda/pyenv, there's
  no universal place inside an arbitrary image to introspect installed
  package versions without running it, which this deliberately avoids —
  so it only ever recovers what a project chose to expose, never guesses.
  Requires the `docker` CLI; a missing CLI, a nonexistent image, or a
  missing label all fail closed to the existing spec-based fallback rather
  than erroring.

## [2.20.3] - 2026-12-18

### Security

- **`--stub-diff` no longer risks a decompression-bomb DoS.** A full
  codebase security audit (manual review of every `requests.get`,
  `tarfile`/`zipfile` extraction, cache-path construction, subprocess
  call, XML/YAML parser, and HTML-escaping path) found one real gap:
  `stubdiff.py`'s wheel inspector read each `.pyi`/`.py` member's
  content straight into memory with no size check, so a wheel on PyPI
  (or any mirror) with a tiny compressed member that declares a huge
  uncompressed size could exhaust memory during `scori friction
  --stub-diff`. Members over 20 MB uncompressed (checked via the zip's
  own central-directory size field, before decompressing) are now
  skipped instead of read.
- Everything else audited came back clean: GitHub-API cache paths are
  sanitized against path traversal everywhere (confirmed for all 14
  ecosystems); `cache import`'s tar extraction already rejected
  traversal/absolute members (no change needed); XML parsing
  (`dotnet.py`, `java.py`, `license_policy.py`) already goes through
  `defusedxml` exclusively; PHP advisory YAML already uses
  `yaml.safe_load`; every `subprocess.run` call uses an argument list,
  never a shell string; `GITHUB_TOKEN` is never logged; and both HTML
  report renderers (`_format_html`, `_build_rich_html`) already
  `html.escape()` every value that can come from an untrusted manifest
  file before embedding it.
- Bumped the local dev lockfile's `urllib3` off a version with three
  known CVEs (chunked-transfer and Deflate decoding issues, proxy TLS
  config bleed) — transitive via `requests`, not pinned by scori
  itself, so this only affects this repo's own dev environment, not
  what `pip install scori` resolves for users.

## [2.20.2] - 2026-12-18

### Fixed

- **`scori history`'s table no longer overflows.** A full capability
  dogfooding pass found that `history` had the exact same unbounded-
  column problem `friction` had before v2.20.0 — one column per
  snapshot, with no cap. The default view is now a compact
  Package/Score/Trend table (`Score` shown as a `first → latest`
  span); pass `--verbose` to get the original one-column-per-snapshot
  breakdown. Same-day snapshots disambiguate their date labels with an
  `HH:MM` suffix instead of colliding.
- **Rate-limit hint coverage gap closed for GitHub Actions and PHP.**
  The same dogfooding pass organically exhausted the real
  unauthenticated GitHub quota and found that `ghactions.py`'s
  commit-ref-to-date lookup and `php.py`'s FriendsOfPHP
  advisories fetch each made their own direct `requests.get()` call to
  `api.github.com`, bypassing the shared rate-limit instrumentation —
  so a rate-limited run of either ecosystem silently returned
  `Unknown`/empty results with no hint. Both now report through the
  same `_record_if_rate_limited()` path as every other ecosystem.

## [2.20.1] - 2026-12-18

### Fixed

- **`Risks` column no longer truncates.** A second dogfooding pass on
  v2.20.0 found that a fired Risks flag (license/install-script/
  typosquat) could still lose its most useful word to an ellipsis at a
  narrow terminal width — e.g. `⚠ license (GPL-3.0-o…`. The column now
  wraps (`overflow="fold"`, the same behavior `Package` already used for
  long names) instead of cropping, so the full warning always survives,
  just taking a couple of extra lines on the rows that actually fire.
- **Rate-limit hint proven end-to-end.** Added a test that mocks only
  the network layer and drives a real `scori friction` run through
  `main()` → `compute()` → a 403-rate-limited GitHub response, asserting
  on the CLI's actual stderr — closing the gap where the hint had only
  been exercised by poking internals directly.

## [2.20.0] - 2026-12-18

### Changed

- **`scori friction`'s default table is compact.** The default `table`
  format now shows Package/Current/Latest/Jump/Score/Label/Vuln plus one
  consolidated **Risks** column (license incompatibility, install-script
  risk, typosquat risk — "—" for the overwhelming majority of
  dependencies) instead of always rendering Scorecard/License/Install/
  Typo/Maintainers as five separate columns. At a normal terminal width,
  the old 12-column table wrapped every header into an unreadable
  vertical letter-stack; the compact default fixes that. A new
  `--verbose` flag restores the full per-signal breakdown as separate
  columns. `--format json`/`cyclonedx`/`html`/`markdown` are unaffected —
  they always carry every signal regardless of `--verbose`.
- **GitHub rate-limit hint.** Without `GITHUB_TOKEN`, GitHub's 60/hour
  unauthenticated limit previously degraded Scorecard/license/
  maintainer/release signals to silent `Unknown`s with no explanation.
  scori now counts calls refused specifically for being rate-limited
  (as opposed to a real 404 or a permissions 403) and, if any occurred
  and no token is set, prints one aggregated hint to stderr at the end
  of the run naming how many — never mixed into `--format json`/
  `cyclonedx` stdout output.

## [2.19.0] - 2026-12-18

### Added

- **`scori tui`.** An interactive terminal dashboard (stdlib `curses`, no
  new dependency) over one scan's friction results: browse, sort by
  score or name (`s`), filter to High/Critical only (`f`), move the
  selection (`j`/`k`/arrows), open a full details view for the selected
  dependency (Enter), mark dependencies for update (space), and apply
  every marked update in place (`a`). "Apply" reuses the exact same
  `is_writable`/`line_updater_for`/`_safe_manifest_path`/
  `_backup_manifests` primitives `scori update --apply` is already built
  on via a new `apply_single_dependency_update()`, so the same
  ecosystems that are read-only for `scori update --apply` are read-only
  here too. A snapshot view of one scan — no live `--watch`-equivalent
  refresh. Not available on a platform without `curses` (e.g. Windows
  without the separate `windows-curses` package) — errors with a clear
  message rather than crashing.

## [2.18.0] - 2026-12-18

### Added

- **`scori file-issues`.** An alternative to `scori fix` (v0.7) for teams
  that don't want scori editing the codebase at all: files one GitHub
  issue per dependency scoring at or above `--threshold` (default 75),
  instead of a single PR. `--apply` requires `GITHUB_TOKEN` and resolves
  the target repo the same way `scori fix` already does; dry run by
  default. Each issue body includes current/latest version, score and
  label, and every signal that fired (CVEs, breaking signals, months
  outdated, license incompatibility, install-script risk, typosquat risk,
  Scorecard, maintainer activity). Repeated runs skip any dependency that
  already has a matching open `scori: update <package> (...)` issue,
  instead of piling up duplicates. `--tracker jira` is a documented,
  not-yet-implemented option — it errors with a clear message rather than
  a guessed, org-specific configuration shape.

## [2.17.0] - 2026-12-18

### Added

- **Batch LLM digest.** `scori friction --digest` prints one combined,
  plain-language brief covering every pending update in a single LLM
  call, complementing (not replacing) `--summarise`'s (v0.5) existing
  one-call-per-High/Critical-dependency blurbs — the two flags are
  independent and may be used together or separately, sharing the same
  Ollama → Claude → OpenAI backend chain. Covers every dependency that
  isn't already up to date (the same definition `scori monitor` uses),
  a broader net than `--summarise`'s High/Critical-only filter. Each
  dependency contributes one compact line with only its firing signals
  (CVEs, breaking signals, months outdated, license incompatibility,
  install-script risk, typosquat risk, thin maintainer count); input is
  capped to the top 25 dependencies by score, with the rest folded into
  a one-line footnote, rather than risking an unbounded prompt or adding
  more LLM calls. Prints as its own panel after the normal table; both
  "no pending updates" and "no LLM backend reachable" print a clear
  message instead of a crash or silent no-op.

## [2.16.0] - 2026-12-18

### Added

- **Cache export/import for air-gapped environments.** `scori cache
  export [--output FILE]` (default `scori-cache.tar.gz`) bundles every
  still-fresh file under `~/.cache/scori/` into one gzipped tar archive;
  `scori cache import FILE` restores one. Lets a CI runner with no
  internet access reuse a cache bundle fetched on a connected machine
  instead of every PyPI/npm/GitHub/Docker Hub/etc. fetch failing. A cache
  file already expired per `CACHE_TTL_SECONDS` is skipped at export time
  rather than bundled as if it were fresh. Each archived member's
  original mtime is preserved (not reset to import time), so TTL
  freshness checks on the importing machine stay meaningful; import never
  overwrites a local file that's already at least as fresh as the
  archived copy, and every written file gets `chmod(0o600)` re-applied
  regardless of what the archive preserved. New `src/scori/cacheio.py`
  module; doesn't touch `~/.local/share/scori/history/` (a separate
  directory — project score history, not the fetch cache).

## [2.15.0] - 2026-12-18

### Added

- **Multi-repo / monorepo aggregate scan.** `scori friction`, `monitor`,
  `order`, `fix`, `graph`, and `check` now accept `--path` more than once
  (`--path repo-a --path repo-b ...`) and a `--paths-file FILE` (one path
  per line, `#`-comments and blank lines skipped) for scanning dozens of
  repos in one run instead of one invocation per repo — both compose, via
  a new `scori.multirepo.resolve_paths()`. Each repo's own `.scori.toml`
  and `--lang auto` detection resolve independently; `scori check`'s exit
  code is `1` if any repo has a fail; `scori monitor --watch` polls every
  given repo on the same tick. `--format json`'s combined output wraps
  each `FrictionResult` with a `"repo"` key; table/markdown output prints
  a `Repo: <path>` heading per repo. `FrictionResult` itself is not
  extended with a repo field — it stays exactly the stable public API it
  has been since v1.0.0; the repo label lives only at the CLI's display
  layer. A single `--path` (or none at all) produces byte-for-byte the
  same output as before this feature.

## [2.14.0] - 2026-12-17

### Added

- **Policy engine: `scori check`.** A new subcommand,
  `scori check --path . [--threshold N] [--lang X]`, evaluates combined
  rules against every dependency's full `FrictionResult` — the original
  `--ci`/`--threshold` gate (v0.2.0) only ever supported one rule (fail
  if `score` exceeds a number), but a result now carries a dozen more
  signals (CVEs, `license_incompatible`, `install_script_risk`,
  `typosquat_risk`, `scorecard_score`, `active_maintainers`, ...) a real
  CI policy might want to combine.
  - Rules are declared in `.scori.toml`'s new `[[check.rule]]` array of
    tables: `if = { ... }` is a flat, AND-only set of field conditions
    (no OR/NOT — a deliberately small DSL), and `action` is `"fail"`
    (exits 1) or `"warn"` (prints only, default when omitted).
  - Conditions support exact match on `label` and the boolean signal
    fields, plus `_gt`/`_gte`/`_lt`/`_lte`/`_eq` numeric suffixes on
    `score`, `cve_current`, `cve_latest`, `active_maintainers`,
    `days_since_last_commit`, `scorecard_score`, `months_outdated`, and
    `transitive_affected`. An unavailable (`None`) numeric signal never
    satisfies a numeric condition.
  - The legacy `--threshold` behavior is preserved exactly as its own
    always-present implicit rule; explicit `[[check.rule]]` entries add
    to it rather than replacing it.
  - A malformed rule (missing `if`, an unrecognized condition key) is
    skipped with a warning on stderr at config-load time, not a crash.
  - `scori friction --ci --threshold` itself is unchanged.

## [2.13.0] - 2026-12-17

### Added

- **Maintainer "bus factor" signal.** Every `FrictionResult` now carries
  `active_maintainers` (contributors with a commit in the last 90 days)
  and `days_since_last_commit` (age of the default branch's newest
  commit), both `int | None`. Distinct from `scorecard_score` (v2.7.0):
  Scorecard measures project hygiene, not whether anyone is still
  actively maintaining the project. Neither field is folded into the
  0-100 friction score, and no derived risk label/boolean is computed —
  scori shows the two raw facts and leaves interpretation to the user.
  - Reuses the exact owner/repo GitHub resolution `scorecard_score`
    already has, so the same six ecosystems get real data: Python, npm,
    Go, Rust, Swift, and GitHub Actions. The other seven (Java, .NET,
    Ruby, PHP, Dart, Elixir, Lua) report both fields as `null`.
  - Data comes from GitHub's own REST API: `/stats/contributors` for the
    active-maintainer count, `/commits?per_page=1` for the last-commit
    date — both no-auth-required and `GITHUB_TOKEN`-aware like every
    other GitHub call in this project.
  - GitHub computes `/stats/contributors` asynchronously and returns
    `202 Accepted` with an empty body on a repo's first-ever request —
    treated as "not yet available" and deliberately not cached, unlike a
    real `404`/`200` result, so a later run can get a real answer once
    GitHub finishes computing it.
  - New "Maintainers" column in table/markdown/HTML/rich-HTML output
    (e.g. `2 active · 14d ago`), plus `scori:active-maintainers` /
    `scori:days-since-last-commit` custom properties in CycloneDX SBOM
    output.

## [2.12.0] - 2026-12-17

### Added

- **Typosquat detection.** Every `FrictionResult` now carries a
  `typosquat_risk` field (`true`/`false` once checked, `null` when this
  ecosystem has no reference list at all) and a `typosquat_similar_to`
  field naming the popular package it resembles when flagged. Like
  `scorecard_score`/`license`/`install_script_risk`, **neither field is
  factored into the 0-100 friction score** — informational only.
  - New `typosquat.py` module bundles two small, static seed lists (a few
    hundred long-established names each) of popular npm and PyPI package
    names — a deliberately hand-curated snapshot, not a live or
    exhaustive ranking, consistent with scori's no-account guarantee
    (no paid/rate-limited third-party ranking API).
  - A hand-written Levenshtein edit-distance check (no new runtime
    dependency) flags a name within distance 1 (names ≤ 6 characters) or
    2 (longer names) of a popular name it isn't itself — tuned against
    real historical pairs (`reqeusts`/`requests`, `colourama`/`colorama`,
    the actual malicious npm package `crossenv`/`cross-env`) — while
    correctly not flagging a package against its own underscore/hyphen
    spelling variant (`python_dateutil` vs. `python-dateutil`).
  - Scoped to npm and Python/PyPI only — by far the two ecosystems with
    the most documented real-world typosquatting incidents. Every other
    ecosystem reports `typosquat_risk: null` — not "confirmed safe," just
    "no reference list to check against."
  - Shown as a new "Typo" column in table/markdown/HTML/rich-HTML output,
    included in JSON, and added as a `scori:typosquat-risk` custom
    property in CycloneDX SBOM output.

## [2.11.0] - 2026-12-17

### Added

- **Risky install-script signal.** Every `FrictionResult` now carries an
  `install_script_risk` field (`true`/`false` once checked, `null` when
  this ecosystem has no verifiable signal at all) and an
  `install_script_signals` list with the specific finding(s) behind the
  flag. Like `scorecard_score` and `license`, **neither field is factored
  into the 0-100 friction score** — this is informational only.
  Deliberately scoped to the two ecosystems where the signal is real and
  checkable from data scori already fetches, not a best-effort guess
  everywhere:
  - **npm**: flagged when the current version's own manifest declares a
    `preinstall`, `install`, or `postinstall` lifecycle script — the
    three hooks that run automatically on a consumer's `npm install`
    (unlike `prepare`/`test`, which don't). The actual script command is
    captured in `install_script_signals`, truncated to 80 characters. One
    extra per-version registry request, cached separately from the main
    per-package payload.
  - **Python**: flagged when the current version was published to PyPI
    with no `bdist_wheel` file at all, only an sdist — installing it
    forces pip to run the package's build backend locally (classically
    `setup.py build`, capable of arbitrary code) instead of installing a
    prebuilt wheel verbatim. No new network call — reuses the release
    file list already fetched from the PyPI JSON API.
  - Every other ecosystem (Go, Rust, Java, .NET, Ruby, PHP, Dart, Swift,
    Elixir, Lua, GitHub Actions, Docker) always reports
    `install_script_risk: null` — most compile from source with no
    lifecycle-hook concept at install time, and for the rest, checking
    would require an extra, expensive fetch scori doesn't attempt. `null`
    means "not checked," never "confirmed safe."
  - Shown as a new "Install" column in table/markdown/HTML/rich-HTML
    output, included in JSON, and added as a `scori:install-script-risk`
    custom property in CycloneDX SBOM output (no first-class CycloneDX
    field exists for this, unlike `licenses`).

## [2.10.0] - 2026-12-17

### Added

- **`scori graph` command** — dependency graph / blast-radius
  visualization. `scori graph PACKAGE [--path .] [--lang X] [--format
  table|json|dot]` reports which of a project's *direct* dependencies
  route through `PACKAGE`, and by what path, instead of just a bare
  reverse-dependency count. `--format dot` emits Graphviz DOT text with
  no new runtime dependency — pipe it into your own `dot`/graph viewer.
- A new `depgraph.py` module builds a forward dependency graph per
  ecosystem by reusing each one's own lockfile-walking logic (the same
  parsers that already produce a bare reverse-dep count for
  `transitive_affected`, now also recording *which* package each edge
  belongs to), then does a cycle-safe reverse BFS from the target package
  up to the project's own direct dependencies, keeping a shortest path to
  each one reached.
- **Honest, verified partial coverage**: only Python, npm, Rust, Ruby,
  PHP, and Elixir have a real reverse-dependency graph in their lockfile
  — the only six `load_transitive_counts_<suffix>()` implementations that
  parse one at all. `scori graph` reports "no dependency graph available
  for this ecosystem" for the other eight (Go, Java, .NET, Dart, Swift,
  Lua, GitHub Actions, Docker) instead of fabricating a graph.

## [2.9.0] - 2026-12-17

### Added

- **New ecosystem: Docker base images.** A `FROM image:tag` pin in a
  `Dockerfile`/`Dockerfile.*`/`*.dockerfile` now gets a friction score via
  `--lang docker` (or automatically under `--lang auto`), the same way
  GitHub Actions' `uses:` pins are scored. Data comes from the public
  Docker Hub tags API — no auth required. `scan_docker()` correctly skips
  multi-stage build's internal `FROM <previous-stage>` references (tracked
  via each file's own `AS <stage>` aliases), `scratch`, and resolves
  `ARG`-based substitution (`ARG BASE=node:18` ... `FROM ${BASE}`,
  including `${VAR:-default}` inline defaults) when possible — skipping
  the line entirely when a variable can't be resolved, rather than
  guessing.
- Docker tags aren't uniformly semver (`alpine`, `slim`, `bookworm` are
  common non-comparable suffixes), so a tag like `18-bookworm` is split
  into a numeric version and a flavor suffix and compared only against
  other same-flavor tags on the repository; a tag with no numeric prefix
  at all (`latest`, `alpine`) reports `version_jump: "unknown"`, and
  `months_outdated` always reflects the current tag's own `last_updated`
  timestamp from Docker Hub. An unpinned (floating `:latest`) reference is
  flagged via the existing `breaking_signals` list rather than a fake
  version jump. A digest-pinned reference (`image@sha256:...`) has no
  semver to compare, exactly like a SHA-pinned GitHub Action, so
  `version_jump` is `"unknown"` for it too.
- Only Docker Hub (including unqualified "official" images under the
  `library/` namespace) has a free, no-auth tag API — an image hosted on
  `ghcr.io`, `gcr.io`, `quay.io`, or any other explicit registry reports
  the `"Unknown"` label rather than a guessed score. OSV has no ecosystem
  for container base images at all (confirmed live), so `cve_current`/
  `cve_latest` are always `(0, 0)`; Scorecard and the license-compliance
  signal (v2.8.0) both measure a repository or package, neither of which
  a base image is, so `scorecard_score`/`license`/`license_incompatible`
  are always `None` for this ecosystem.
- `scori update`/`fix --apply` can rewrite a `FROM` line in place via a
  new `manifest_edit.py` entry, including re-resolving a new digest to
  preserve a digest pin's style — Docker is now a writable ecosystem, like
  npm/Go/Rust/.NET/Ruby/PHP/Dart.

## [2.8.0] - 2026-12-17

### Added

- **License compliance signal.** Every `FrictionResult` now carries a
  `license` field (the raw identifier/expression reported by the
  dependency's own registry) and a `license_incompatible` field
  (`true`/`false` once a license resolves, `null` when scori has no
  license data at all), shown as a new "License" column in the
  table/markdown/HTML/rich-HTML reports, included in JSON output, and
  populated as a proper CycloneDX `licenses` entry (`license.id` for a
  recognized SPDX id, `license.name` for free text) in SBOM output. Like
  `scorecard_score` in v2.7.0, **neither field is factored into the
  0-100 friction score** — license fit is a different question from
  update risk, and mixing the two would have silently moved every
  existing score.
- **Default compatibility policy**: a dependency classified `copyleft`
  (GPL/AGPL) is flagged when the scanning project's own license
  classifies as `permissive` (MIT/Apache/BSD/ISC/...); `weak-copyleft`
  (LGPL/MPL/EPL) is never flagged, since dynamic linking against those is
  generally fine and a false positive there would be worse than staying
  silent. The project's own license is read from whichever root manifest
  exists (`pyproject.toml`, `package.json`, `Cargo.toml`,
  `composer.json`, `pom.xml`, in that order), overridable via a new
  `.scori.toml` `[license]` section (`project = "..."` override,
  `deny = [...]` for an explicit denylist regardless of category).
- **Per-ecosystem coverage, honest where data genuinely doesn't exist**:
  Python (PyPI trove classifiers, preferred over the unreliable
  `info.license` field), npm, Rust (crates.io's per-version `license`),
  Ruby (RubyGems' per-version `licenses`), PHP (Packagist's per-version
  `license`), Elixir (Hex.pm's package-level `meta.licenses`), and
  .NET (NuGet's catalog-entry `licenseExpression`/`licenseUrl`, one extra
  request since the registration leaf this adapter already uses only
  links to it) all resolve a real license most of the time. Go, Swift,
  and GitHub Actions resolve it via a new shared `_fetch_github_license()`
  helper against GitHub's own License API, for github.com-hosted
  repositories — the same owner/repo resolution already used for
  Scorecard. Java resolves it from the dependency's own POM's
  `<licenses>` block (not the parent chain — unlike version resolution,
  walking `<parent>` here risked attributing a dependency's license to an
  unrelated BOM it happens to import), so artifacts that only declare
  `<licenses>` on a parent POM (several Spring Boot modules, for example)
  honestly report `license: null`. Dart has no license field in pub.dev's
  package metadata endpoint at all (confirmed live) but does expose one
  as a `license:<spdx-id>` tag on its separate `/score` endpoint. Lua has
  no license data anywhere in LuaRocks' aggregated manifest and always
  reports `license: null` — the third documented gap in that ecosystem,
  alongside its existing "no publish dates" and "no OSV coverage" limits.

## [2.7.0] - 2026-12-17

### Added

- **OpenSSF Scorecard signal.** Every `FrictionResult` now carries a
  `scorecard_score` field — the project's
  [OpenSSF Scorecard](https://securityscorecards.dev/) health score
  (0-10, from the public `api.securityscorecards.dev` API), shown as a
  new "Scorecard" column in the table/markdown/HTML/rich-HTML reports
  and included in JSON output. It is **purely informational and never
  factored into the 0-100 friction score** — Scorecard measures a
  project's overall security posture (branch protection, fuzzing, CI
  pinning, etc.), which is a different question from "is this specific
  version jump risky," and folding it in would have silently changed
  every existing score. Resolving a GitHub `owner/repo` for a dependency
  is currently only wired up for Python, npm, Go, Rust, Swift, and
  GitHub Actions, which already extract or trivially know the GitHub
  repository as part of their changelog/breaking-signal detection; Java,
  .NET, Ruby, PHP, Dart, Elixir, and Lua report `scorecard_score: null`
  unconditionally rather than guessing — honest partial coverage, same
  principle as the `"Unknown"` label added in v2.5.0. Results are
  disk-cached like every other registry lookup; a project Scorecard has
  never scanned (404) caches as `null` as a stable fact, but a network
  error doesn't get cached, since that's a transient condition, not a
  fact about the project.

## [2.6.0] - 2026-12-16

### Added

- **New ecosystem: GitHub Actions.** `uses: owner/repo@ref` pins in
  `.github/workflows/*.yml`/`*.yaml` now get a friction score, the same
  way a package registry dependency does — a compromised or re-tagged
  Action (the 2025 `tj-actions/changed-files` supply-chain incident is
  exactly this threat model) is a real, differentiated risk no other
  open-source tool scores. Registry data comes from the GitHub Releases
  API (already used for Go and Swift); OSV does have a "GitHub Actions"
  ecosystem covering real incidents like the one above, but its advisory
  ranges have no registered version comparator, so OSV's own server-side
  version filter silently returns nothing for any version — scori
  fetches every advisory unfiltered and determines applicability
  client-side against each advisory's `fixed` event instead. A SHA pin
  (the security-recommended form, since tags/branches are mutable) has
  no semver to jump-classify, so `version_jump` is `"unknown"` for it,
  but `months_outdated` is still computed via the pinned commit's own
  date, so a stale SHA-pinned action isn't scored as friction-free.
  Read-only in `scori update`/`fix --apply`, like Java/Swift/Elixir/Lua.
  Registering a new ecosystem with a filename-less manifest (any
  `*.yml`/`*.yaml` under a specific directory) also needed a new
  `EcosystemSpec.source_contains` substring-match field in `_registry.py`
  — a generic `.yml`/`.yaml` suffix registration would have collided
  with Dart's exact-match `pubspec.yaml` under `--lang auto`.

## [2.5.0] - 2026-12-16

### Added

- **Private/internal registry support for Maven and npm.** A coordinate or
  package that only exists in a company registry — never on Maven Central
  or the public npm registry — is now resolved there as a fallback,
  instead of settling for an unresolved "Unknown" result. Maven reads
  `SCORI_MAVEN_REPO_URL`/`SCORI_MAVEN_TOKEN` env vars, or failing that a
  `<mirror mirrorOf="*">`/`<mirrorOf="central">` entry in
  `~/.m2/settings.xml` with credentials from the matching `<server>`
  entry (the same file Maven/Gradle themselves use); npm reads
  project-local then user-level `.npmrc`, including scoped-package
  registry overrides (`@scope:registry=`) and per-registry auth tokens
  with `${ENV_VAR}` interpolation. Both are queried only once the public
  registry itself comes back empty, so public-only projects see zero
  behavior change.
- **`--include-prereleases` flag for `scori friction`.** Java/Maven's
  "latest" now excludes milestone/RC/alpha/beta/snapshot qualifiers by
  default, picking the highest real stable release instead — Maven
  Central has no registry-level "latest stable" concept, so a project
  that publishes milestones alongside stable patches in the same release
  train (confirmed live: Spring Framework's `7.0.0-M6` landed minutes
  after the real latest stable `6.2.8`) could otherwise have scori
  recommend updating to a pre-release. Pass `--include-prereleases` to
  restore the old behavior.

### Fixed

- **A dependency with no resolvable "latest" version (private/internal
  package, or an unreachable registry) could fabricate a fake "major
  update" score** instead of honestly reporting that nothing could be
  assessed — every ecosystem adapter guarded against an unresolved
  *current* version but not an unresolved *latest* one, so comparing a
  real installed version against the internal "not found" sentinel
  always produced a confident-looking jump/score/label. Fixed across all
  ecosystems with a new `FrictionLabel` value, `"Unknown"`, returned
  whenever the latest version (or the registry itself) couldn't be
  resolved, with `score` forced to 0 so it can't skew sorting or CI
  threshold checks.
- **Java friction scores could differ between two runs of the same
  unchanged dependency.** The per-version publish timestamp used for
  "months outdated" scoring (up to 10 points) was never disk-cached, so
  a transient Maven Central hiccup on one run — even after the existing
  retry/backoff — silently fell back to a lower score than a run where
  the network call happened to succeed. Now disk-cached with no TTL
  (a published version's timestamp can never change), written only on a
  successful fetch so a real failure still retries on the next run
  instead of permanently pinning a wrong value.
- **The `--format table` "Package" column** truncated long coordinates
  (e.g. Maven's `groupId:artifactId`) instead of wrapping them, making
  the table unreadable for real Java/Maven projects.
- The plain `scori report --format html` output printed the internal
  "unresolved CVE count" sentinel (`-1`) verbatim instead of a `?`
  placeholder, the one report format that hadn't already been updated
  for this.

## [2.4.0] - 2026-12-16

### Added

- **Gradle version-catalog support.** `implementation(libs.guava)`-style
  accessors into `gradle/libs.versions.toml` now resolve to a real
  coordinate and version, instead of being silently skipped like every
  other non-literal reference. Both `[libraries]` entry forms are
  supported: the `"group:artifact:version"` shorthand string, and the
  table form (`module = "group:artifact"` or `group`/`name`) with either
  a literal `version` or a `version.ref` into `[versions]`. Gradle treats
  `-`, `_`, and `.` as interchangeable alias separators (so alias
  `guava-core` and accessor `libs.guava.core` are the same catalog
  entry), which this now normalizes on both sides before matching.
  Literal `group:artifact:version` string coordinates keep parsing
  exactly as before.

## [2.3.0] - 2026-12-16

### Added

- **FriendsOfPHP Security Advisories as a second PHP vulnerability source.**
  Packagist's OSV feed lags behind FriendsOfPHP's own advisory database for
  some packages, so `compute_php` now queries both and merges the results,
  deduplicating by CVE/GHSA id (via a new `_vuln_ids` helper in
  `friction.py`) so an advisory reported by both sources is never
  double-counted. FriendsOfPHP-only advisories are matched against the
  current version using its branch-level composer-style version
  constraints, and count as 1 weighted point each since the feed carries
  no CVSS severity data. The advisory listing is fetched once per package
  via the GitHub API (60 requests/hour unauthenticated, 5000/hour with a
  `GITHUB_TOKEN` env var — same convention already used for GitHub-hosted
  ecosystems) and cached on disk like every other ecosystem's data.

## [2.2.0] - 2026-12-16

### Added

- **Real yanked/deprecated detection for .NET, Ruby, PHP, and Dart**,
  matching the real signal Python, npm, and Elixir already had (the other
  six ecosystems all hardcoded `yanked=False`):
  - **.NET**: NuGet's `listed` flag (unlisting is NuGet's yank
    equivalent), reusing the existing per-version registration request
    that already fetched the publish date.
  - **Ruby**: RubyGems' per-version `yanked` field via a small separate
    v2 API lookup, called only when a version is missing from the bulk
    versions list scori already fetches (rare in practice, so this adds
    no extra request for the common case).
  - **PHP**: Packagist's `abandoned` flag — package-level, not
    per-version like the others, but it's the closest real signal
    Packagist exposes, and it's already present in the response scori
    fetches for the version list.
  - **Dart**: pub.dev's per-version `retracted` field, also already
    present in the existing versions response.
  - Java (Maven Central artifacts are immutable, no removal API exists)
    and Swift (git-tag-based dependencies have no registry-level
    deprecation signal) still hardcode `yanked=False` — there's no real
    signal to surface for either.

## [2.1.0] - 2026-12-16

### Added

- **Retry-with-backoff for Maven Central searches.** Scoring a large
  project's worker pool can trigger `403`/`429` responses from
  `search.maven.org` under concurrent load; `_maven_search` now retries
  up to 3 times with exponential backoff (0.5s, 1s) on those plus 5xx
  responses before giving up. A genuine 404 still fails immediately
  without wasting retries.

## [2.0.0] - 2026-12-16

### Removed

- **BREAKING: the `alternatives` field on `FrictionResult`**, along with
  the PyPI "alternatives" suggestion feature that populated it. It relied
  on PyPI's XML-RPC `search` method, permanently disabled since 2018 —
  the call always raised and was silently swallowed, so the "consider
  these alternatives" section in CLI/HTML/Markdown output had shown
  nothing for CVE-flagged dependencies since it was built. No free,
  no-auth replacement search API exists, so the feature was removed
  rather than left to keep failing silently. Any consumer of
  `scori friction --format json` reading `alternatives` by key (it was
  always `[]` in practice) needs to drop that read.

## [1.13.0] - 2026-12-16

### Added

- **`scori update` and `scori fix` now support `--lang`**, matching
  `friction`/`monitor` — both previously called the Python-only
  `scan()`/`compute()` path directly, so they silently ignored every
  non-Python dependency. A new shared `manifest_edit.py` module dispatches
  `--apply` write-back by manifest filename: npm (`package.json`), Go
  (`go.mod`), Rust (`Cargo.toml`), .NET (`.csproj`/`packages.config`),
  Ruby (`Gemfile`), PHP (`composer.json`), and Dart (`pubspec.yaml`) are
  now rewritten in place, same as Python's existing requirements.txt/
  pyproject.toml/setup.cfg support. Java, Swift, Elixir, and Lua manifests
  are still shown in the dry-run table and `order`/`fix` output, but
  `--apply` explicitly skips writing them (nested XML and source-level
  DSLs aren't safe to rewrite with a line regex) rather than risk
  corrupting the file.

## [1.12.0] - 2026-12-16

### Changed

- **Collapsed ecosystem dispatch into a single registry** (`_registry.py`).
  `_compute_all`, `_cmd_friction`, `_cmd_monitor`, and `scanner.scan_all`
  each repeated the same `elif lang == "x": ...` chain for every
  ecosystem; they now read from one `ECOSYSTEMS` table via a cached
  `load_ecosystem()` lookup, so adding a new ecosystem only means adding
  one entry instead of editing four call sites.

## [1.11.0] - 2026-12-16

### Added

- **Maven parent POM / `dependencyManagement` resolution**, including
  `<scope>import</scope>` BOM imports. A dependency that omits its
  `<version>` entirely — the standard Spring Boot convention, among
  others — is now resolved by walking the `<parent>` chain and any BOM
  imports, preferring a POM already present in the scanned project tree
  (matched by `groupId`/`artifactId` only, ignoring version mismatches
  that are common across multi-repo checkouts) and falling back to
  fetching the real POM from Maven Central otherwise. Unreachable/private
  artifacts are skipped rather than aborting the whole chain. Maven
  version ranges are still not resolved to a concrete version — same
  documented limitation as everywhere else in this project. Validated
  against a real 6-repo/37-`pom.xml` Spring Boot workspace: unresolved
  `current_version` dropped from 61% to 4% of all dependencies.

### Security

- **Capped the number of remote POM fetches per scan** (50) — a crafted
  `pom.xml` with many distinct BOM-import coordinates could otherwise
  force unbounded sequential network calls against Maven Central.
- **Switched XML parsing to `defusedxml`** in the Java and .NET adapters,
  closing an entity-expansion ("billion laughs") DoS a crafted
  `pom.xml`/`.csproj` could otherwise trigger.
- **Capped the LuaRocks manifest download** at 50 MB, streamed instead of
  read fully into memory — same pattern already used for wheel downloads
  in `stubdiff.py`.
- **Percent-encode dependency names interpolated into registry URLs**
  (PyPI, NuGet, Hex.pm, and the stub-diff wheel lookup), for consistency
  with the Maven POM fetcher, which already did this.
- **Stopped caching transient Maven Central failures as "not found".** A
  burst of concurrent requests against a large project can trip Maven
  Central's search-API rate limiting (`403`); this was being cached
  identically to a genuine missing package for the full 1-hour TTL,
  poisoning results for an hour. Only a successfully-fetched result is
  cached now.

### Changed

- Hoisted the identical `_find_balanced()` bracket-scanner, previously
  duplicated verbatim in the Elixir and Lua adapters (and reimplemented
  separately in Swift's), into a single shared helper in `friction.py`.

## [1.10.0] - 2026-12-16

### Added

- **Lua ecosystem support** (`--lang lua`): parses `*.rockspec`'s
  `dependencies = {...}` table with a balanced-brace scanner over quoted
  `"name constraint"` strings (skipping the `lua` interpreter
  pseudo-dependency), and scores dependencies against the LuaRocks root
  manifest (`https://luarocks.org/manifest`, a ~5 MB Lua table literal
  covering every published package — LuaRocks has no per-package JSON API),
  fetched and parsed once per 1-hour cache window with a small
  depth-tracking scanner.
- `compute_lua()` and `scan_lua()` join the stable public API, wired into
  `scori friction --lang lua`, `scori monitor --lang lua`, and
  `--lang auto` / `scori report`.
- This completes the full v1.3 → v1.5 ecosystem-expansion scope (Java,
  C#/.NET, Ruby, PHP, Dart/Flutter, Swift, Elixir, Lua).

### Known limitation

- OSV has no Lua/LuaRocks ecosystem at all (confirmed live — the query API
  rejects both "Lua" and "LuaRocks" as invalid ecosystem names), so CVE
  fields are always `(0, 0)` once a version resolves. The manifest carries
  no publish dates, so "months outdated" is always 0.
  `load_transitive_counts_lua()` always returns `{}` — LuaRocks has no
  lockfile; dependencies resolve directly from rockspecs at install time.

## [1.9.0] - 2026-12-16

### Added

- **Elixir ecosystem support** (`--lang elixir`): parses `mix.exs`'s
  `deps do [...] end` function with a balanced-brace scanner over
  `{:name, "version_req", opts}` tuples (skipping `path:`/`git:`/`github:`/
  `in_umbrella:`-sourced deps, which aren't published to Hex.pm), resolves
  pinned versions from `mix.lock` (also an Elixir term, parsed the same
  way), and scores dependencies via the Hex.pm package API.
- **Real transitive dependency counts for Elixir**, parsed from each locked
  package's own `deps` list in `mix.lock` — same approach as Ruby/PHP.
- **Real yanked/retired detection for Elixir** via Hex.pm's `retirements`
  field — the first newly-added ecosystem adapter in this project to
  implement this signal (Java/.NET/Ruby/PHP/Dart/Swift all hardcode
  `yanked=False`).
- `compute_elixir()` and `scan_elixir()` join the stable public API, wired
  into `scori friction --lang elixir`, `scori monitor --lang elixir`, and
  `--lang auto` / `scori report`.

### Fixed

- Corrected this project's roadmap assumption that Elixir would have "no
  OSV coverage." OSV actually has full `Hex` ecosystem coverage (verified
  live against a real Phoenix CVE) — `compute_elixir()` queries CVEs like
  every other ecosystem, with full score-formula parity.

## [1.8.0] - 2026-12-16

### Added

- **Swift ecosystem support** (`--lang swift`): parses `Package.swift`'s
  `.package(url:...)` dependency declarations with a balanced-paren scanner
  (the manifest is executable Swift source, not a declarative format, so a
  plain regex can't handle nested calls like `.upToNextMajor(from:...)`),
  resolves pinned versions from `Package.resolved` (both the v1 and the
  v2/v3 pin-format JSON), and scores dependencies via the GitHub Releases
  API for github.com-hosted packages (the common case), mapping OSV
  advisories for `ecosystem=SwiftURL` (keyed on the full repository URL).
- `compute_swift()` and `scan_swift()` join the stable public API, wired
  into `scori friction --lang swift`, `scori monitor --lang swift`, and
  `--lang auto` / `scori report`.

### Known limitation

- Swift Package Index's metadata API requires an auth token for most
  endpoints, which would break scori's "no account required" guarantee.
  Non-GitHub-hosted Swift packages therefore can't be resolved and fall
  back to an "unknown" version jump with no CVE/maintenance signal.
- `Package.resolved` pins are a flat list, not a dependency graph, so
  `load_transitive_counts_swift()` always returns `{}` (same limitation as
  Java, C#/.NET, and Dart).

## [1.7.0] - 2026-12-16

### Added

- **Dart / Flutter ecosystem support** (`--lang dart`): parses
  `pubspec.yaml`'s `dependencies`/`dev_dependencies` (skipping
  `sdk:`/`path:`/`git:` entries, which aren't published to pub.dev),
  resolves pinned versions from `pubspec.lock`, scores dependencies via
  the pub.dev package API, and maps OSV advisories for `ecosystem=Pub`
  (full coverage).
- `compute_dart()` and `scan_dart()` join the stable public API, wired
  into `scori friction --lang dart`, `scori monitor --lang dart`, and
  `--lang auto` / `scori report`.
- This completes the v1.4 roadmap milestone (Ruby + PHP + Dart/Flutter).

### Changed

- Added `pyyaml>=6.0` as a new runtime dependency (plus `types-pyyaml`
  for the dev/type-check toolchain) to parse `pubspec.yaml`/`pubspec.lock`.
  Only `yaml.safe_load()` is used, consistent with the project's existing
  no-unsafe-deserialization posture.

## [1.6.0] - 2026-12-16

### Added

- **PHP ecosystem support** (`--lang php`): parses composer.json's
  `require`/`require-dev` sections (skipping platform requirements like
  `php`, `ext-*`, `lib-*` — anything without a `vendor/package` slash),
  resolves pinned versions from `composer.lock`, scores dependencies via
  the Packagist `p2` metadata API, and maps OSV advisories for
  `ecosystem=Packagist`.
- **Real transitive dependency counts for PHP**, parsed from each locked
  package's own `require` section in `composer.lock` — the same technique
  used for Ruby and Rust.
- `compute_php()` and `scan_php()` join the stable public API, wired into
  `scori friction --lang php`, `scori monitor --lang php`, and
  `--lang auto` / `scori report`.

### Known limitation

- Packagist's OSV coverage is partial; the community-maintained PHP
  Security Advisories Database is not yet cross-referenced (tracked in
  ROADMAP.md § Future opportunities).

## [1.5.0] - 2026-12-16

### Added

- **Ruby ecosystem support** (`--lang ruby`): parses `Gemfile` (skipping
  `git:`/`path:`/`github:` sourced gems, which aren't published to
  rubygems.org), resolves pinned versions from `Gemfile.lock`, scores
  dependencies via the rubygems.org versions API, and maps OSV advisories
  for `ecosystem=RubyGems`.
- **Real transitive dependency counts for Ruby**, parsed from
  `Gemfile.lock`'s `specs:` block the same way Rust's `Cargo.lock` reverse
  dependencies are counted — unlike the Java and .NET adapters, which have
  no lockfile dependency graph to read.
- `compute_ruby()` and `scan_ruby()` join the stable public API, wired into
  `scori friction --lang ruby`, `scori monitor --lang ruby`, and
  `--lang auto` / `scori report`.

## [1.4.0] - 2026-12-16

### Added

- **C# / .NET ecosystem support** (`--lang dotnet`): parses `*.csproj`
  (SDK-style and legacy, both attribute and nested `<Version>` form) and
  legacy `packages.config`, fetches metadata from the NuGet V3
  flat-container and registration APIs, and maps OSV advisories for
  `ecosystem=NuGet`. `compute_dotnet()` and `scan_dotnet()` are part of the
  stable public API and wired into `scori friction --lang dotnet`,
  `scori monitor --lang dotnet`, and `--lang auto` / `scori report`.
- This completes the v1.3 roadmap milestone (Java + C# / .NET).

### Known limitation

- No .NET lockfile is parsed (`packages.lock.json` is opt-in and rarely
  committed) — the installed version is read directly from the manifest.

## [1.3.0] - 2026-12-16

### Added

- **Java ecosystem support** (`--lang java`): parses `pom.xml` (Maven) and
  `build.gradle` / `build.gradle.kts` (Gradle), resolves pinned versions
  from `gradle.lockfile` where present, fetches metadata from the Maven
  Central Search API, and maps OSV advisories for `ecosystem=Maven`.
  `compute_java()` and `scan_java()` are part of the stable public API and
  wired into `scori friction --lang java`, `scori monitor --lang java`,
  and `--lang auto` / `scori report` (via `scan_all()`).
- Maven version qualifiers (`-jre`, `.Final`, `-SNAPSHOT`, `.RELEASE`, ...)
  are stripped before classifying the version jump, so real-world
  coordinates (e.g. Guava's `30.0-jre` → `33.4.8-jre`) are correctly
  classified as major/minor/patch instead of falling back to `unknown`.

### Known limitation

- Gradle version catalogs (`libs.versions.toml`) and Maven parent-POM
  `dependencyManagement` inheritance are not resolved yet — see
  ROADMAP.md § Future opportunities.

## [1.2.5] - 2026-12-16

### Security

- **Fixed stored XSS in `scori friction --format html` and `scori report`**:
  package name, version, label, recommendation, and alternative-package
  fields were interpolated into the generated HTML report without escaping.
  A malicious or typosquatted dependency (or a compromised registry
  response) could embed `<script>` markup that executed when the report was
  opened in a browser or shared as a CI artifact. Both `_format_html()` and
  `_build_rich_html()` now `html.escape()` every field sourced from manifest
  parsing or registry data.
- **Fixed a GitHub Actions script-injection risk in `action.yml`**: the
  `path` and `threshold` inputs were spliced directly into a `run:` bash
  block via `${{ ... }}` template expansion instead of `env:`, which is
  GitHub's documented injection anti-pattern. Both inputs are now passed
  through `env:` and referenced as shell variables.
- Cache files under `~/.cache/scori/` and the score-history file under
  `~/.local/share/scori/history/` are now explicitly `chmod 0600` after
  writing, matching the privacy claim already made in `SECURITY.md`.
- `--stub-diff` wheel downloads are now capped at 100 MB and streamed to
  disk instead of buffered fully in memory, guarding against memory
  exhaustion from an oversized release artifact.

## [1.2.4] - 2026-06-05

### Fixed

- **`scori report --format html` now populates the package table for npm
  projects** (and Go/Rust projects): the `report` command was calling the
  Python-only `scan()` function instead of the polyglot `scan_all()`, so
  non-Python ecosystems returned an empty dependency list and the HTML
  tbody was always empty. Fixed by switching to `scan_all()` and passing
  `lang="auto"` to `_compute_all()`, the same path already used by
  `scori friction`.

### Internal

- Resolved all pre-existing `ruff` E501/I001/UP035/SIM105/F401 lint
  warnings and four `mypy` strict-mode errors (`version_jump` typed as
  `str` instead of `VersionJump` in the npm, Go, Rust, and Python
  adapters).
- Upgraded `pip` lock-file pin from 26.1.1 → 26.1.2 (PYSEC-2026-196).

## [1.2.3] - 2026-06-03

### Fixed

- **`scori fix` and `scori update` now correctly match packages whose names
  contain hyphens, underscores, or dots** (e.g. `python-dotenv`, `pytest-cov`,
  `zope.interface`): the regex used to locate and rewrite manifest lines was
  broken for these names because `re.escape` escaped the separator *before* the
  character-class substitution, producing a malformed pattern (`python\\[-_.]dotenv`
  instead of `python[-_.]dotenv`). Those packages silently failed to update —
  their lines were left unchanged while all-alpha packages were updated normally.
  Fixed by splitting on `[-_.]` and joining the escaped parts with the character
  class, the same normalisation strategy used by PyPI.
- **Manifest files are now read and written exactly once per file** (previously
  each package triggered a separate read→write cycle on the same file). The new
  approach groups all pending updates by target file, applies them in a single
  in-memory pass, and writes back once. A byte-length safety check now guards
  every write: if the updated content is shorter than the original the write is
  aborted and an error is reported, preventing any accidental truncation.

## [1.2.2] - 2026-05-19

### Fixed

- **Version-jump score no longer inflated for packages with unknown installed
  version**: when the installed version resolves to `0.0.0` (no lockfile, venv,
  or pinned spec found), scori previously computed `_version_jump("0.0.0",
  "X.Y.Z")` which always returns `major` (+50 pts) — making every unresolved
  package appear as Medium/High/Critical. Now, when `current == "0.0.0"`, the
  jump component is skipped (`jump="unknown"`, `jump_pts=0`). Other signals
  (breaking keywords, CVEs, months outdated) still contribute if available.
  Fix applied to all four adapters: Python, npm, Go, and Rust.

## [1.2.1] - 2026-05-19

### Fixed

- **Network timeout no longer crashes scori**: `_gather` (PyPI) and `_fetch_npm`
  (npm registry) now catch `requests.RequestException` (timeouts, connection
  errors) instead of letting exceptions propagate through `ThreadPoolExecutor`
  and crash the process. Packages whose registry was unreachable are returned
  with `score=0` and `recommendation="Registry unavailable — retry when network
  is restored"`; they do not appear as updates in `scori monitor`.
  The failed result is not cached, so the next run retries automatically.

## [1.2.0] - 2026-05-19

### Added

- **Go ecosystem support** (`--lang go` on `scori friction` and `scori monitor`):
  - `go.mod` parser reads `require` directives (single-line and block forms)
  - Installed version resolved from `go.sum` (highest matching semver);
    falls back to the spec string when no `go.sum` is present
  - Module metadata fetched from `proxy.golang.org/@latest` with 1-hour local
    cache (`~/.cache/scori/go_{module}.json`)
  - Per-version publish timestamp lazily fetched from
    `proxy.golang.org/@v/{version}.info` for accurate `months_outdated`
  - Breaking signals via GitHub releases and CHANGELOG for modules hosted on
    `github.com/`
  - CVEs via the OSV database (`ecosystem: "Go"`)
  - Module path encoding per the Go proxy protocol (uppercase letters → `!lower`)
  - `compute_go()` and `scan_go()` exported from the top-level `scori` package

- **Rust ecosystem support** (`--lang rust` on `scori friction` and `scori monitor`):
  - `Cargo.toml` parser reads `[dependencies]`, `[dev-dependencies]`, and
    `[build-dependencies]`; skips `path = "..."` and `git = "..."` entries
    (not from crates.io)
  - Installed version resolved from `Cargo.lock` (v1/v2/v3); falls back to
    semver requirement lower-bound
  - crates.io API client (`https://crates.io/api/v1/crates/{name}`) with the
    required `User-Agent` header; per-version `created_at` timestamps for
    accurate `months_outdated`; `yanked` flag mapped to the `yanked` field in
    `FrictionResult`
  - Transitive reverse-dependency count from `Cargo.lock` `dependencies` lists
    (handles both v3 bare-name format and v1/v2 `"name version (url)"` format)
  - Breaking signals via GitHub releases and CHANGELOG (extracted from the
    crate's `repository` field)
  - CVEs via the OSV database (`ecosystem: "crates.io"`, which covers RustSec
    advisories)
  - `compute_rust()` and `scan_rust()` exported from the top-level `scori` package

- **Quad-polyglot auto-detection**: `scori friction --path .` and `scan_all()`
  now discover Python, npm, Go, and Rust manifests in a single pass. The
  `source_file` field (`go.mod`, `Cargo.toml`) routes each dependency to its
  correct compute function.

- New `--lang` choices: `go` and `rust` added alongside `auto`, `python`, `npm`
  on both `scori friction` and `scori monitor`.

## [1.1.1] - 2026-05-19

### Added

- **Polyglot auto-detection** (`--lang auto`, now the default): running
  `scori friction --path .` or `scori monitor --path .` from a project root
  that contains both Python and Node.js code now scores all dependencies in a
  single table — no `--lang` flag required. Pure Python and pure npm projects
  are unaffected (auto silently finds zero deps of the other type).
- `scan_all()` public API function: combines `scan()` and `scan_npm()` without
  cross-ecosystem deduplication (a Python and an npm package may share a name
  and are treated as distinct entries).
- `scan_npm` and `compute_npm` exported from the top-level `scori` package.

## [1.1.0] - 2026-05-19

### Added

- **Node.js / npm ecosystem support** (`--lang npm` on `scori friction` and
  `scori monitor`):
  - `package.json` parser reads `dependencies` and `devDependencies`
  - Installed version resolved from `package-lock.json` (v1/v2/v3),
    `yarn.lock` (classic and berry), `pnpm-lock.yaml` (v6/v8/v9), or
    `node_modules/{name}/package.json`; falls back to the semver range
    lower bound when no lockfile is present
  - npm registry client (`https://registry.npmjs.org/{pkg}`) with 1-hour
    local cache (stored as `~/.cache/scori/npm_{pkg}.json`)
  - Transitive reverse-dependency count from `package-lock.json`
  - `deprecated` flag mapped to the `yanked` field in `FrictionResult`
  - CVEs via the OSV database (`ecosystem: "npm"`)
  - Breaking signals via GitHub releases + CHANGELOG (reuses the same
    detection logic as the Python adapter)
- `scori.npm` module exported as part of the stable public API:
  `scan_npm`, `compute_npm`, `load_transitive_counts_npm`
- `_fetch_osv` now accepts an `ecosystem` parameter (default `"PyPI"`),
  enabling reuse across all future ecosystem adapters

## [1.0.0] - 2026-05-19

### Added

- **Stable public API**: `FrictionResult`, `Dependency`, `FrictionLabel`, `VersionJump`,
  `compute()`, and `scan()` are now exported directly from the `scori` package and will
  not change in backwards-incompatible ways in 1.x releases.
- **`Pipfile` manifest support**: reads `[packages]` and `[dev-packages]` sections,
  handling both string specs (`">=2.0"`, `"*"`) and inline table specs
  (`{version = "==4.2.0", extras = ["bcrypt"]}`).
- **`conda.yml` / `environment.yml` support**: reads `dependencies:` sections including
  nested `pip:` blocks; normalises conda `=` exact pinning to PEP 508 `==`; supports
  all four common filename variants (`environment.yml`, `environment.yaml`, `conda.yml`,
  `conda.yaml`).
- **Integration test suite** (`tests/test_integration.py`): tests `compute()` and `scan()`
  against real PyPI packages and real-world project layouts. Run with `pytest -m integration`.
  Excluded from the default test run to avoid mandatory network access in CI.
- **Parallel HTTP fetching**: dependency scores are now computed concurrently via
  `ThreadPoolExecutor` (up to 16 workers), significantly reducing wall-clock time on
  projects with many dependencies.

### Changed

- Development status classifier updated from `Alpha` to `Production/Stable`.
- GitHub Actions example and pre-commit hook reference updated to `v1.0.0`.

## [0.7.1] - 2026-05-13

### Fixed

- Path traversal: `source_file` values from dependency results are now validated
  against a hardcoded allowlist (`_SAFE_MANIFEST_NAMES`) before being used in
  `shutil.copy2` or path concatenation — eliminates Snyk MEDIUM findings
- SHA-256 docstring correction in `history.py` (was incorrectly labelled SHA-1)
- Recursive manifest discovery: `scan()` now traverses subdirectories, skipping
  `.venv/`, `site-packages/`, `build/` and other non-source dirs
- Badge workflow commits now attributed to `pauloestevao` instead of
  `github-actions[bot]`

### Added

- `SECURITY.md`: vulnerability reporting policy and data-flow disclosure
- `pip-audit` step in CI: blocks on any CVE in scori's own dependencies

## [0.7.0] - 2026-05-13

### Added

- `scori fix` command: opens a GitHub pull request with the recommended
  dependency updates from `scori order`. Requires `GITHUB_TOKEN`. Default is
  dry run (shows the proposed PR table without touching git); `--apply` creates
  the branch, commits the version bumps, pushes, and opens the PR via the
  GitHub REST API. `--max-friction <label>` limits the updates included.
- `scori friction --format cyclonedx`: emits a CycloneDX 1.5 JSON Software
  Bill of Materials. Each component carries standard fields (`name`, `version`,
  `purl`) plus scori-specific properties: `scori:friction-score`, `scori:label`,
  `scori:version-jump`, `scori:latest-version`, `scori:cwe-ids`, and
  `scori:breaking-signals`. Enables downstream compliance tooling without
  requiring a separate SBOM tool.

## [0.6.0] - 2026-05-13

### Added

- `.pyi` stub diff as an opt-in breaking signal (`--stub-diff` flag on
  `scori friction` and `scori order`): downloads the current and latest wheels
  from PyPI, extracts public symbols from `.pyi` stubs (falling back to `.py`
  source), and reports removed public names as breaking signals. Off by default
  to avoid slowing down regular runs.
- Conflict detection in `scori order`: after ranking the update queue, scori
  now reads the lockfile to identify pairs of packages that share transitive
  dependencies. Packages in the same update batch with shared transitive deps
  are flagged with a "test together" warning so cascading changes aren't missed.
- Conda version resolution: `_current_version_from_spec` now tries
  `conda list --json` as a fallback when no local venv is found, so conda
  environments get accurate installed-version data without pinning.
- Pyenv version resolution: similarly, scori reads `.python-version` and checks
  the active pyenv Python's `site-packages` as an additional fallback.
- Dynamic friction badge for README: a new GitHub Actions workflow
  (`.github/workflows/badge.yml`) runs on every push to `main`, computes the
  average friction score across all project dependencies, writes a
  shields.io-compatible `badge.json`, and commits it back to the repo. The
  README badge auto-updates on the next page load.
- `CONTRIBUTING.md`: local setup, code style, how to add a new breaking-signal
  detector, and priority areas for external contribution.

## [0.5.0] - 2026-05-13

### Added

- Per-project `.scori.toml` configuration with three built-in risk profiles:
  `conservative` (threshold 50), `balanced` (threshold 75, default), and
  `aggressive` (threshold 90). An explicit `threshold` key in `[scori]`
  overrides the profile default. Packages listed under `[ignore] packages`
  are skipped entirely.
- Score history: every `scori friction` run appends a JSONL snapshot to
  `~/.local/share/scori/history/<project-sha1>.jsonl`. Use
  `scori history --path .` to view the last 10 snapshots with trend
  indicators (↑ rising, ↓ falling, — stable, ↕ fluctuating) per package.
- `scori order` command: ranks dependencies by recommended update order,
  balancing friction score with OSV vulnerability data to surface the highest
  value / lowest risk updates first.
- LLM changelog summary (`--summarise` flag on `scori friction`): calls Ollama
  (localhost:11434) first, then falls back to Claude (ANTHROPIC_API_KEY) and
  OpenAI (OPENAI_API_KEY). Returns a concise plain-English summary of what
  changes in a given update. Off by default — never required to use scori.
- Vuln column replaces the CVEs column in all output formats, now including
  CWE weakness IDs (e.g. `CWE-79`) collected from the OSV response and mapped
  to OWASP Top 10 2021 categories (e.g. `A03 Injection`).

## [0.4.0] - 2026-05-12

### Added

- `scori friction --format markdown`: outputs a GitHub-flavoured markdown table
  with emoji traffic-light indicators, a warning block for dependencies that
  exceeded the threshold, and an alternatives section — designed for automated
  PR comments.
- GitHub Actions composite action (`action.yml`): single-step integration that
  installs scori, runs the friction check, gates on a configurable threshold,
  and optionally posts the markdown table as a pull request comment
  (uses `--edit-last` to update rather than duplicate the comment on re-runs).
  Inputs: `path`, `threshold` (default 75), `github-token`, `comment-pr`,
  `format`. Output: `result` (JSON array of `FrictionResult` objects).
- Pre-commit hook (`.pre-commit-hooks.yaml`): add scori to
  `.pre-commit-config.yaml` with `repo: https://github.com/pauloestevao795/scori`.
  The hook runs `scori friction --ci` and blocks commits when any dependency
  exceeds the threshold. Only fires when manifest files change
  (`requirements*.txt`, `pyproject.toml`, `setup.cfg`).

## [0.3.0] - 2026-05-12

### Added

- Real transitive dependency counts via `uv.lock` / `poetry.lock` parsing:
  scori now reads the lockfile at the project root and counts how many other
  packages depend on the package being evaluated (reverse-dep count). This
  number feeds directly into the friction score (`+3 per dep, max 15`).
  Falls back to 0 when no lockfile is present. Supports both `uv.lock`
  (TOML-based) and `poetry.lock` formats.
- CVSS-weighted CVE scoring: CRITICAL-severity vulnerabilities (as reported
  by the GitHub Advisory Database via OSV `database_specific.severity`) now
  count double in the friction score calculation. A package with one CRITICAL
  CVE fixed by updating scores higher than a package with one LOW CVE fixed,
  pushing more urgent updates to the top of the queue.
- CHANGELOG.md scanning as an additional breaking signal source: scori now
  fetches `CHANGELOG.md` (and common variants) from the package's GitHub
  repository and scans the relevant version sections for breaking-change
  keywords alongside existing GitHub release notes scanning. Also detects
  `BREAKING CHANGE:` Conventional Commit footers in both release notes and
  CHANGELOG content.

## [0.2.0] - 2026-05-12

### Added

- Dynamic alternative library discovery for packages with unresolved CVEs:
  scori extracts keywords from the vulnerable package's PyPI metadata, queries
  the PyPI XMLRPC search API for similar packages, and cross-checks each
  candidate against the OSV database — returning up to 3 alternatives with
  0 known vulnerabilities. No hardcoded list; results are cached in-memory per
  run. Suggestions appear below the friction table in the CLI and in a
  dedicated section in the HTML report.
- `scori report` command: generates a polished standalone report
  - `--format html` (default): dark-theme HTML with traffic-light indicators,
    summary cards by label, and per-dependency recommendations; sorted by
    friction score descending
  - `--format json`: structured JSON suitable for CI/CD consumption
  - `--output FILE`: write to a custom path instead of `scori-report.html`
  - `--ci` / `--threshold`: exit 1 if any dependency exceeds the threshold
- `scori update` command with three modes:
  - `--dry-run`: shows a table of pending version bumps without touching files
  - `--apply`: writes updated versions to manifest files and creates a backup
    in `.scori-backup/`
  - `--rollback`: restores manifest files from the last backup
  - `--max-friction <label>`: limits updates to deps at or below the given
    friction label (`low`, `medium`, `high`, `critical`)
- `scori monitor` command: shows only dependencies with available updates,
  sorted by friction score (highest first); marks with ★ packages where
  updating fixes known CVEs
- `--watch` flag on `scori monitor` for continuous polling (default interval:
  300 s, configurable via `--interval`)
- CVEs fixed by the latest release now contribute up to +15 pts to the
  friction score (`+3` per fixed CVE, capped at 15); CVEs that persist in
  the latest version do not affect the score
- `--ci` flag on `scori friction`: exits with code 1 if any dependency score
  exceeds a configurable threshold (default: 75, override with `--threshold`)
- `CVEs` column in `scori friction` table showing known vulnerabilities per
  version via the OSV API
- Installed version resolution for unpinned dependencies by inspecting the
  project's local venv (`.venv/`, `venv/`, `env/`)

## [0.1.0] - 2026-05-12

### Added

- `scori scan`: reads requirements.txt, pyproject.toml, setup.cfg
- `scori friction`: computes friction score 0–100 per dependency
- Local cache in ~/.cache/scori/ with 1-hour TTL
- Output as table (CLI), JSON, and basic HTML
