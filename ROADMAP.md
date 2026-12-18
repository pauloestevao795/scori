# scori Roadmap

> *Know the cost before you update.*

scori is a free, auth-free CLI for Python that quantifies the real cost of updating a dependency as a single friction score (0–100). It complements tools like `pip-audit`, OSV-Scanner, and Dependabot — which tell you *what* to update — by answering the harder question: *should you update it now, and how much will it hurt?* The friction score is a concept not yet present in open-source dependency tooling, and scori aims to make it a first-class signal in every Python project's maintenance workflow.

---

## Current status — v0.1.0 ✅

- [x] `scori scan`: reads `requirements.txt`, `pyproject.toml` (PEP 517/518), `setup.cfg`
- [x] `scori friction`: computes friction score 0–100 per dependency
- [x] Weighted scoring algorithm: version jump, breaking signals, transitive deps, months outdated, yanked status
- [x] Labels: Low / Medium / High / Critical with color-coded table output
- [x] CVEs column via [OSV API](https://osv.dev) — shown as `3 → 0 ✓`, separate from the score
- [x] Output formats: table (rich), JSON, HTML
- [x] Local cache in `~/.cache/scori/` with 1-hour TTL (PyPI + GitHub data)
- [x] `GITHUB_TOKEN` support to raise API rate limit from 60/h to 5000/h
- [x] Installed version resolution for unpinned deps via local venv inspection

**Known limitations in v0.1.0:**

- Unpinned dependencies without a local venv fall back to `0.0.0` (no conda/pyenv/Docker support yet)
- Transitive dependency count is always 0 — requires a lockfile parser (planned for v0.3)
- CVE count is informational only — not yet factored into the friction score
- `scori monitor`, `scori update`, and `scori report` are stubbed in the CLI but not implemented

---

## v0.2 — Full CLI surface

Complete the commands already declared in the CLI but not yet implemented.

### `scori monitor` ✅

- [x] Poll PyPI for new releases on all project dependencies
- [x] Output a "updates available" table sorted by friction score (highest friction first)
- [x] `--watch` flag for continuous monitoring with a configurable interval
- [x] Highlight dependencies where a new release also fixes known CVEs (★ marker)

### `scori update` ✅

- [x] `--dry-run`: show a diff of what would change in the manifest without applying
- [x] `--apply`: apply updates and create an automatic backup of the original manifest
- [x] `--rollback`: restore the most recent backup
- [x] `--max-friction <label>`: only update deps at or below a given friction label (e.g. `medium`)

### `scori report` ✅

- [x] Standalone HTML report with a visual traffic-light indicator per dependency
- [x] Structured JSON export suitable for CI/CD pipeline consumption
- [x] `--ci` flag: exit with code 1 if any dependency exceeds a configurable score threshold

---

## v0.3 — Smarter scoring

Improve the accuracy and depth of the friction score algorithm.

### Real transitive dependency counts

- [x] Parse `uv.lock` to count packages that depend on the package being updated
- [x] Parse `poetry.lock` for the same
- [x] Use the resolved count in the score weight (currently always 0)

### CVEs in the score

- [x] Incorporate OSV CVE count directly into the weighted algorithm (up to +15 pts)
- [x] Weight CVSS ≥ 9.0 CVEs more heavily than lower-severity ones

### Improved breaking signal detection

- [x] Scan `CHANGELOG.md` from the GitHub repo in addition to release notes
- [x] Detect `BREAKING CHANGE:` in Conventional Commits commit history
- [x] Heuristic diff of `.pyi` type stub files between versions as an API-change signal (`--stub-diff`)

### Broader version resolution

- [x] Resolve unpinned versions via `conda list --json` when inside a conda environment
- [x] Support pyenv shims as a version source
- [x] Optional: detect version from Docker image labels (requires Docker CLI,
  off by default) — opt-in via `.scori.toml`'s new `[resolution] docker_image`
  key, last in the venv → conda → pyenv → Docker priority chain. Looks for a
  label named `org.scori.pip.<package>` that a project's own Dockerfile has
  to stamp explicitly (e.g. `LABEL org.scori.pip.requests="2.31.0"`) — unlike
  venv/conda/pyenv, there's no universal place inside an arbitrary image to
  introspect installed versions without actually running it, which this
  deliberately avoids doing, so it only ever recovers what a project chose
  to expose.

---

## v0.4 — Integrations

Bring scori into the workflows and tools developers already use.

### GitHub Actions

- [x] Composite action (`action.yml`) — install scori + run friction check in one step
- [x] Automatic PR comment with the markdown friction table (`comment-pr: true`)
- [x] Dynamic badge for `README.md` showing the project's average friction score (`badge.json` via GitHub Actions)

### Pre-commit hook

- [x] Official hook for `.pre-commit-config.yaml` (`.pre-commit-hooks.yaml`)
- [x] Configurable threshold — block commit if any dep exceeds it

---

## v0.5 — Intelligence layer ✅

Higher-level features that turn scori from a scoring tool into a maintenance advisor.

### Score history

- [x] Track friction scores over time per project in local storage (JSONL at `~/.local/share/scori/history/`)
- [x] Trend indicators per package (↑ ↓ — ↕) via `scori history --path .`

### Risk profiles

- [x] Per-project `.scori.toml` configuration for custom thresholds and weights
- [x] Built-in profiles: `conservative` (50), `balanced` (75), `aggressive` (90)
- [x] `[ignore] packages` list to skip specific dependencies entirely

### Suggested update order

- [x] `scori order` command: ranks deps by update priority (friction + vuln data)
- [x] Detect conflicts between simultaneous updates: shared transitive deps flagged in `scori order`

### LLM-assisted changelog summary *(opt-in)*

- [x] Plain-language summary of what changes in a given update (`--summarise`)
- [x] Supports local inference via Ollama, Claude (ANTHROPIC_API_KEY), or OpenAI (OPENAI_API_KEY)
- [x] Off by default; enabled explicitly with `--summarise`

### Vuln column (CWE / OWASP)

- [x] Renamed CVEs column to Vuln across all output formats
- [x] Collect CWE IDs from OSV `database_specific.cwe_ids` field
- [x] Map CWE IDs to OWASP Top 10 2021 categories via `_CWE_TO_OWASP`

---

## v0.7 — `scori fix` and SBOM output ✅

Two additions with high real-world impact that require no new concepts — just
building on the data already computed.

### `scori fix` — automated update PR

- [x] `scori fix --path . [--apply] [--max-friction LABEL]`: open a GitHub PR
  with the recommended updates; dry run by default, `--apply` creates the PR
- [x] PR body includes the full friction table ordered by lowest risk first
- [x] `--max-friction <label>`: limit updates included in the PR

### SBOM output (CycloneDX)

- [x] `scori friction --format cyclonedx`: CycloneDX 1.5 JSON with purl,
  `scori:friction-score`, `scori:label`, `scori:cwe-ids`, `scori:breaking-signals`
- [x] Enables downstream compliance tooling (NTIA, EU CRA, US EO 14028)

---

## v1.0 — Stable release ✅

- [x] Stable public API guarantee: `FrictionResult`, `Dependency`, `compute()`
  will not change in backwards-incompatible ways in 1.x releases
- [x] `Pipfile` / `Pipfile.lock` manifest support
- [x] `conda.yml` / `environment.yml` environment file support
- [x] Integration test suite against well-known real-world projects (`-m integration`)
- [x] Performance: parallel HTTP fetching across dependencies via `ThreadPoolExecutor`

---

## Beyond Python — scori for other ecosystems

The friction score algorithm is language-agnostic. The language-specific parts
are thin adapters: a manifest parser, a registry client, and a lockfile parser.
OSV already covers npm, Rust, Go, Ruby, Maven, NuGet, and Dart — so the
vulnerability layer transfers immediately to most target ecosystems.

The implementation strategy is a **single Python project** with per-ecosystem
adapter modules, exposed via a `--lang` flag:

```shell
scori friction --lang npm
scori friction --lang go
scori friction --lang java
```

This keeps all scoring logic, CLI, cache, and output formats shared. Each
ecosystem contributes only three modules: a manifest parser, a registry client,
and a lockfile parser.

### Ecosystem support matrix

| Ecosystem | Manifest | Lockfile | Registry | OSV |
| --- | --- | --- | --- | --- |
| **Node.js** | `package.json` | `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` | npm registry API | ✓ |
| **Go** | `go.mod` | `go.sum` | proxy.golang.org | ✓ |
| **Java** | `pom.xml` / `build.gradle` | `gradle.lockfile` | Maven Central API | ✓ |
| **Rust** | `Cargo.toml` | `Cargo.lock` | crates.io API | ✓ / RustSec |
| **Ruby** | `Gemfile` | `Gemfile.lock` | rubygems.org API | ✓ |
| **C# / .NET** | `*.csproj` / `packages.config` | — | NuGet API | ✓ |
| **PHP** | `composer.json` | `composer.lock` | Packagist API | partial |
| **Dart / Flutter** | `pubspec.yaml` | `pubspec.lock` | pub.dev API | ✓ |
| **Swift** | `Package.swift` | `Package.resolved` | GitHub Releases API (github.com-hosted) | limited |
| **Elixir** | `mix.exs` | `mix.lock` | Hex.pm API | ✓ |
| **Lua** | `*.rockspec` | — | LuaRocks root manifest | — |

---

## v1.1 — Node.js ecosystem ✅

The highest-value target: largest package registry in the world, frequent
security events, and full OSV coverage.

- [x] Parse `package.json` (dependencies + devDependencies)
- [x] Resolve installed versions from `package-lock.json` (v1/v2/v3),
  `yarn.lock` (classic + berry), and `pnpm-lock.yaml` (v6/v8/v9)
- [x] Fetch metadata from the npm registry API (version history, publish dates,
  deprecation flags); trimmed payload cached at `~/.cache/scori/npm_{pkg}.json`
- [x] Transitive dep count via `package-lock.json` reverse-dep graph
- [x] `--lang npm` flag wires all of the above into `scori friction` and
  `scori monitor`; `deprecated` maps to the `yanked` field in `FrictionResult`

---

## v1.2 — Go and Rust ✅

Both have excellent OSV/RustSec coverage and deterministic lockfiles, making
the friction signal high-quality from day one.

### Go

- [x] Parse `go.mod` for direct dependencies (single-line and block `require`)
- [x] Resolve versions from `go.sum` (highest semver across all files in tree)
- [x] Fetch metadata from `proxy.golang.org/@latest` with 1-hour local cache
- [x] Per-version publish timestamp via `proxy.golang.org/@v/{version}.info`
- [x] Module path encoding per Go proxy protocol (uppercase → `!lower`)
- [x] Breaking signals via GitHub releases and CHANGELOG for `github.com/` modules
- [x] CVEs via OSV (`ecosystem: "Go"`)
- [x] `compute_go()` and `scan_go()` in stable public API

### Rust

- [x] Parse `Cargo.toml` (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`)
- [x] Skip path/git dependencies (not from crates.io)
- [x] Resolve versions from `Cargo.lock` (v1/v2/v3); accepts `registry+` and `sparse+`
- [x] Transitive reverse-dep count from `Cargo.lock` `dependencies` lists
- [x] Fetch metadata from crates.io API with required `User-Agent` header
- [x] Per-version `created_at` timestamps for accurate `months_outdated`
- [x] `yanked` flag from crates.io API
- [x] CVEs via OSV (`ecosystem: "crates.io"`, covers RustSec advisories)
- [x] `compute_rust()` and `scan_rust()` in stable public API

---

## v1.3 — Java and C# / .NET ✅

Enterprise ecosystems with high update friction in practice — exactly the
problem scori was built to quantify.

### Java ✅

- [x] Parse `pom.xml` (Maven) and `build.gradle` / `build.gradle.kts` (Gradle)
- [x] Resolve pinned versions from `gradle.lockfile` where present
- [x] Fetch metadata from Maven Central Search API
- [x] Map OSV advisories for Maven ecosystem
- [x] `compute_java()` and `scan_java()` in stable public API
- [x] Strip Maven version qualifiers (`-jre`, `.Final`, `-SNAPSHOT`, ...) before
  classifying the version jump, so real-world coordinates (e.g. Guava's
  `30.0-jre`) don't silently fall back to `unknown`/0 points
- [x] Resolve Maven parent POM / `dependencyManagement` inheritance,
  including `<scope>import</scope>` BOM imports — a dependency that omits
  its `<version>` entirely (the standard Spring Boot convention, among
  others) is resolved by walking the `<parent>` chain and any BOM imports,
  preferring a POM already present in the scanned project tree and falling
  back to fetching the real POM from Maven Central otherwise. Validated
  against a real 6-repo/37-`pom.xml` Spring Boot workspace: unresolved
  `current_version` dropped from 61% to 4% of all dependencies.

**Known limitations:** Gradle version catalogs (`libs.versions.toml` +
`implementation(libs.guava)`-style references) are not resolved — only
literal `group:artifact:version` string coordinates in `build.gradle(.kts)`
are parsed. Tracked as a future opportunity below. Separately, Maven
version *ranges* (e.g. `[1.0,2.0)`) resolved through `dependencyManagement`
are not resolved to a concrete version, consistent with every other
range-handling limitation in this project.

### C# / .NET ✅

- [x] Parse `*.csproj` (SDK-style and legacy, attribute or nested
  `<Version>` element) and legacy `packages.config`
- [x] Fetch metadata from the NuGet V3 API (flat-container for the version
  list, registration API for per-version publish timestamps)
- [x] OSV NuGet ecosystem coverage
- [x] `compute_dotnet()` and `scan_dotnet()` in stable public API

**Known limitation:** no lockfile is parsed (`packages.lock.json` is
opt-in and rarely committed), so the installed version is always read
directly from the manifest's `Version` attribute/element.

---

## v1.4 — Ruby, PHP, and Dart / Flutter ✅

- [x] **Ruby ✅**: parse `Gemfile` (skipping `git:`/`path:`/`github:` sourced
  gems), resolve from `Gemfile.lock`, rubygems.org API. Reverse dependency
  counts are parsed from `Gemfile.lock`'s `specs:` block (same technique as
  Rust's `Cargo.lock`), unlike the Java/.NET adapters which don't expose
  one. `compute_ruby()`/`scan_ruby()` are part of the stable public API.
- [x] **PHP ✅**: parse `composer.json` (`require` + `require-dev`, skipping
  platform requirements like `php`/`ext-*`/`lib-*` which have no vendor
  slash), resolve from `composer.lock`, Packagist `p2` metadata API. Reverse
  dependency counts come from each locked package's own `require` section,
  same technique as Ruby/Rust. OSV coverage is partial for Packagist (see
  below) — not yet supplemented with the
  [PHP Security Advisories Database](https://github.com/FriendsOfPHP/security-advisories),
  tracked as a future opportunity.
- [x] **Dart / Flutter ✅**: parse `pubspec.yaml` `dependencies` +
  `dev_dependencies` (skipping `sdk:`/`path:`/`git:` entries — Flutter SDK
  and local/git packages aren't on pub.dev), resolve from `pubspec.lock`,
  pub.dev API, full OSV coverage (`ecosystem=Pub`). Adds `pyyaml` as a new
  runtime dependency to parse the YAML manifest/lockfile (via
  `yaml.safe_load` only). `compute_dart()`/`scan_dart()` are part of the
  stable public API.

---

## v1.5 — Swift, Elixir, and Lua ✅

Lower-priority ecosystems with limited or no OSV coverage; friction score is
still meaningful via version-jump and maintenance signals even without CVE data.

- [x] **Swift ✅**: parses `Package.swift` (balanced-paren scan of
  `.package(url:...)` calls — the manifest is executable Swift source, not a
  declarative format), resolves installed versions from `Package.resolved`
  (v1 and v2/v3 pin formats). Swift Package Index's metadata API requires an
  auth token for most endpoints, which would break scori's "no account
  required" guarantee — so for github.com-hosted packages (the common case),
  latest-version data comes from the GitHub Releases API instead (same
  source `golang.py` already uses for Go modules). CVE data via OSV's
  `SwiftURL` ecosystem, keyed on the full repository URL.
  - Known limitation: non-GitHub-hosted packages can't be resolved and fall
    back to an "unknown" version jump. `Package.resolved` pins are a flat
    list, not a dependency graph, so `load_transitive_counts_swift()` always
    returns `{}` (same limitation as Java/.NET/Dart).
- [x] **Elixir ✅**: parses `mix.exs`'s `deps do [...] end` function (a
  balanced-brace scan over `{:name, "version_req", opts}` tuples, same
  technique as the Swift adapter — mix.exs is executable Elixir source, not
  declarative), resolves installed versions from `mix.lock` (also an Elixir
  term, parsed with the same balanced-brace technique), and scores via the
  Hex.pm package API (`latest_stable_version` field).
  - **Correction to this roadmap's original assumption**: OSV actually has
    full `Hex` ecosystem coverage (verified live against a real Phoenix
    CVE), not "no OSV coverage" as originally planned here — `compute_elixir()`
    queries `ecosystem=Hex` like every other ecosystem, full parity with CVE
    scoring.
  - **Real transitive dependency counts**, parsed from each locked package's
    own `deps` list in `mix.lock` — same technique as Ruby/PHP, unlike
    Java/.NET/Dart/Swift where the lockfile exposes no graph.
  - **Real yanked/retired detection** via Hex.pm's `retirements` field — no
    other newly-added ecosystem in this project implements this signal yet
    (they all hardcode `yanked=False`); worth backporting where a registry
    exposes the data (see Future opportunities).
- [x] **Lua ✅**: parses `*.rockspec`'s `dependencies = {...}` table (a
  balanced-brace scan over quoted `"name constraint"` strings — a rockspec
  is itself a flat Lua table literal, skipping the `lua` interpreter
  pseudo-dependency the same way other adapters skip platform
  requirements). LuaRocks has no per-package JSON API; instead it publishes
  one aggregated root manifest (`https://luarocks.org/manifest`, a ~5 MB Lua
  table literal covering every published package) that's fetched and parsed
  once per cache window with a small depth-tracking scanner.
  - Known limitation (confirmed, not assumed, unlike the Elixir correction
    above): OSV has no Lua/LuaRocks ecosystem at all — the query API
    rejects both "Lua" and "LuaRocks" as invalid ecosystem names — so CVE
    fields are always `(0, 0)` once a version resolves. The manifest also
    carries no publish dates, so "months outdated" is always 0.
    `load_transitive_counts_lua()` always returns `{}` — LuaRocks has no
    lockfile at all (dependencies resolve directly from rockspecs at
    install time).

This completes the full v1.3 → v1.5 ecosystem-expansion scope (8 new
ecosystems: Java, C#/.NET, Ruby, PHP, Dart/Flutter, Swift, Elixir, Lua).

---

## Non-goals

scori has a deliberate scope. The following are explicitly out of scope:

- **Not a CVE scanner.** scori shows CVE counts as context, but `pip-audit` and
  OSV-Scanner do this properly. Use them alongside scori, not instead.
- **Not a package manager.** scori reads and optionally edits manifests, but it
  does not resolve or install packages.
- **No account required.** scori will never require a login, subscription, or
  mandatory API key. Optional tokens (e.g. `GITHUB_TOKEN`) improve rate limits,
  but the tool is always fully functional without them.

---

## The v2.x push — closing gaps after v1.5

v1.5 finished the ecosystem-expansion arc (8 new ecosystems in one push),
but it left ten loose ends behind: cross-cutting infrastructure every
ecosystem now needed, a breaking change that had quietly been dead code for
years, and a few registries nobody had actually checked for a real
yank/deprecation signal. They weren't tackled in the order first prioritized
— foundation work went first, then the breaking change, then hardening,
then new signals, so later items would have less to rework. Here's the
story in the order it actually happened:

**v1.12.0 — one dispatch registry instead of four copy-pasted `elif`
chains.** `_compute_all`, `_cmd_friction`, and `_cmd_monitor` each needed
the same `elif lang == "x": ...` block repeated for all 11 ecosystems — easy
to add a new ecosystem and forget one spot, silently breaking `--lang x` for
just one command. `_registry.py` now holds a single `ECOSYSTEMS` table plus
a cached `load_ecosystem()` lookup; `scanner.scan_all` and all three
`__main__` dispatch sites read from it instead of repeating the chain. This
went first because everything else below touches ecosystem dispatch in some
way.

**v1.13.0 — `scori update` and `scori fix` stopped being Python-only.** Both
commands now accept `--lang` like `friction`/`monitor` and read/score every
ecosystem through that same registry. Manifest write-back (`--apply`) is
wired through a new shared `manifest_edit.py` dispatcher, covering npm, Go,
Rust, .NET, Ruby, PHP, and Dart's simple, line-oriented manifest syntax.
Java (nested XML without reliable per-dependency line anchoring), Swift,
Elixir, and Lua (source-level DSLs) stay read-only — `update`/`fix` still
show them in the dry-run table, but `--apply` skips writing them with an
explicit console warning rather than risk corrupting a manifest it can't
safely parse.

**v2.0.0 — removed the dead PyPI "alternatives" feature. Breaking change.**
`_fetch_alternatives_online()` relied on PyPI's XML-RPC `search` method,
which PyPI permanently disabled in 2018 — the call always raised and was
silently swallowed by a bare `except Exception`, so every CLI/HTML/Markdown
"consider these alternatives" section had shown nothing for CVE-flagged
Python dependencies for years. There's no free, no-auth replacement search
API (PyPI has none; third-party indexes need a key, which would break
scori's no-account guarantee), so the feature — including the `alternatives`
field on `FrictionResult` and every ecosystem's now-pointless
`alternatives=[]` — was removed rather than kept failing silently. Removing
a public field is a real breaking change, hence the major version bump.

**v2.1.0 — Maven Central stopped falling over under load.** Scoring a large
real-world project (~200 dependencies) with the default worker pool could
trigger `403` responses from `search.maven.org`. `_maven_search` now retries
up to 3 times with exponential backoff (0.5s, 1s) on 403/429/5xx responses
before giving up — a genuine 404 still fails immediately. Combined with an
earlier fix that stops caching transient failures, a rate-limited burst run
now mostly self-heals within the same run instead of needing a second pass.

**v2.2.0 — real yanked/deprecated detection for four more ecosystems.**
Python, npm, and Elixir already had a real "this version was pulled"
signal; the other eight ecosystems all hardcoded `yanked=False`. Checking
each registry for a real signal rather than inventing one turned up four:
NuGet's `listed` flag (unlisting is NuGet's yank equivalent), RubyGems'
per-version `yanked` field via a small separate v2 lookup (only called when
a version is missing from the bulk list — rare in practice, so no extra
request for the common case), Packagist's package-level `abandoned` flag,
and pub.dev's per-version `retracted` field — all four already present or
cheaply reachable from data scori was fetching anyway. Maven Central has no
public API for artifact removal (published coordinates are immutable) and
Swift Package Manager's git-tag-based dependencies have no registry-level
deprecation signal either — both still hardcode `yanked=False`, now because
there's nothing real to report rather than because it was never checked.

**v2.3.0 — PHP's vulnerability coverage stopped lagging behind Packagist.**
`compute_php` now cross-references the community-maintained
[PHP Security Advisories Database](https://github.com/FriendsOfPHP/security-advisories)
(a simple YAML-per-advisory feed) alongside OSV, deduplicating by CVE/GHSA
id (via a new `_vuln_ids` helper in `friction.py`) so nothing OSV already
reports gets double-counted. Packagist advisories on OSV lagged behind
FriendsOfPHP's own feed, so `scori friction --lang php` used to miss real,
known CVEs that FriendsOfPHP already had.

**Then, finally, shipped to PyPI.** `pyproject.toml`/`__init__.py` had
climbed all the way to `2.3.0` across the five releases above, but
`pip install scori` was still stuck resolving to a stale `1.2.4` — none of
the Maven/security/registry work of the last ten versions had actually
reached a real-world user yet. The PyPI Trusted Publisher was already
configured for this repo, so pushing the `v2.3.0` tag was all it took:
`publish.yml` built and published it immediately.

**v2.4.0 — Gradle version catalogs.** `implementation(libs.guava)`-style
accessors into `gradle/libs.versions.toml` now resolve to a real coordinate
and version instead of being silently skipped. `_load_version_catalog()`
parses every `*.versions.toml` under the project (both `[libraries]` entry
forms: the `"group:artifact:version"` shorthand and the table form with
`module`/`group`+`name` plus a literal `version` or a `version.ref` into
`[versions]`), and `_from_build_gradle()` matches each `libs.foo.bar`
accessor against it after normalizing Gradle's interchangeable `-`/`_`/`.`
alias separators. Literal `group:artifact:version` string coordinates keep
parsing exactly as before — this had become the more conspicuous gap in the
Java adapter now that the Maven side has full `dependencyManagement`
resolution.

**v2.5.0 — real-world Maven usage turned up six issues `v2.3.0` missed.**
Running scori against six real production Java/Maven repos (one with an
npm frontend) surfaced problems no synthetic test had hit:

- Every ecosystem's score/label computation checked an unresolved
  *current* version but not an unresolved *latest* one — a private
  coordinate that doesn't exist on the public registry fabricated a fake
  "major update, score 50" instead of honestly reporting that nothing
  could be assessed. Fixed with a new `"Unknown"` `FrictionLabel`, forced
  to `score=0`, across all ecosystems.
- That same gap explained an apparent nondeterminism bug (`--format
  table` vs `--format json` giving different scores for one unchanged
  dependency) only in the sense that it ruled it out — the real cause
  was Java's per-version publish timestamp never being disk-cached, so a
  transient Maven Central hiccup silently produced a lower score on one
  run than a run where the network call happened to succeed. Now cached
  to disk with no TTL, written only on success.
- Maven coordinates resolved "latest" to a pre-release 35 times across
  the six repos (Spring's `7.0.0-M6` landing minutes after the real
  latest stable `6.2.8` was the clearest case) — Maven Central has no
  registry-level "latest stable" concept, every uploaded version is just
  another doc. `_fetch_java` now excludes milestone/RC/alpha/beta/
  snapshot qualifiers by default; `--include-prereleases` restores the
  old behavior.
- All six repos depend on internal coordinates/packages that only exist
  in each company's own Artifactory/Azure Artifacts registry — the
  single biggest real-world gap reported. Maven now falls back to
  `SCORI_MAVEN_REPO_URL`/`~/.m2/settings.xml`, and npm to `.npmrc`, once
  the public registry itself comes back empty.
- The `--format table` "Package" column truncated long Maven coordinates
  instead of wrapping them — unreadable for real `groupId:artifactId`
  names.
- One report format (`scori report --format html`, the plain one, not
  the Rich-HTML one) printed the internal unresolved-CVE sentinel (`-1`)
  verbatim instead of the `?` placeholder every other format already
  used.

A sixth reported case — `org.bouncycastle:bcprov-jdk16` resolving
"latest" to `1.46` despite Bouncy Castle having much newer releases —
turned out not to be a bug: that exact artifact ID genuinely stopped
receiving new versions in 2011 when the project renamed its newer
artifacts (`bcprov-jdk15on`, `bcprov-jdk18on`, ...), which is a
cross-artifact rename outside scori's detection scope, not stale data.

**v2.6.0 — new ecosystem: GitHub Actions.** `uses: owner/repo@ref` pins in
`.github/workflows/*.yml`/`*.yaml` now get a friction score the same way a
package registry dependency does — a compromised or re-tagged Action (the
2025 `tj-actions/changed-files` supply-chain incident is exactly this
threat model) is a real, differentiated risk no other open-source tool
scores. Registry data comes from the GitHub Releases API, already used for
Go and Swift. OSV does have a "GitHub Actions" ecosystem covering real
incidents like the one above, but confirmed live that its advisory ranges
have no registered version comparator — OSV's own server-side version
filter silently returns nothing for any version argument. `ghactions.py`
fetches every advisory unfiltered instead and determines applicability to
the actual pinned ref client-side, against each advisory's `fixed` event.
A SHA pin (the security-recommended form, since tags/branches are mutable
and re-taggable — how the tj-actions incident worked) has no semver to
jump-classify, so `version_jump` is `"unknown"` for it, but
`months_outdated` is still computed via the pinned commit's own date via
one extra GitHub API call, so a stale-but-correctly-SHA-pinned action
isn't scored as friction-free. Read-only in `scori update`/`fix --apply`,
like Java/Swift/Elixir/Lua. Registering an ecosystem identified by its
directory rather than an exact filename also needed a new
`EcosystemSpec.source_contains` substring-match field in `_registry.py` —
a generic `.yml`/`.yaml` suffix registration would have collided with
Dart's exact-match `pubspec.yaml` under `--lang auto`, since whichever
ecosystem iterates first would incorrectly claim the other's dependency.

**v2.7.0 — supply-chain risk signal: OpenSSF Scorecard.** The last of the
original ten open items. Every result now carries `scorecard_score` — a
project's [OpenSSF Scorecard](https://securityscorecards.dev) health score
(0-10), fetched from its public API (no auth required, consistent with
scori's no-account guarantee) and shown as its own column. Deliberately
**not** folded into the 0-100 friction score: Scorecard measures overall
project hygiene (branch protection, fuzzing, pinned CI, ...), a different
question from "is this specific version jump risky," and mixing the two
would have silently moved every existing score. Resolving a GitHub
`owner/repo` for a dependency only works today for the six ecosystems that
already extract or trivially know it as part of their own changelog or
breaking-signal detection — Python, npm, Go, Rust, Swift, and GitHub
Actions. The other seven (Java, .NET, Ruby, PHP, Dart, Elixir, Lua) report
`scorecard_score: null` unconditionally rather than guessing at a repo —
honest partial coverage, same principle as the `"Unknown"` label from
v2.5.0. A project Scorecard has never scanned caches its `null` result like
any other fact; a network error doesn't get cached, since that's transient,
not a fact about the project.

**v2.8.0 — license compliance signal.** The first of the three ideas
promoted from "Other ideas" below. Every result now carries a `license`
field (the raw identifier/expression reported by the dependency's own
registry) and a `license_incompatible` field, shown as a new "License"
column and populated as a proper CycloneDX `licenses` entry in SBOM
output. Deliberately **not** folded into the 0-100 friction score, same
principle as Scorecard: license fit is a different question from update
risk. The default policy flags only a `copyleft` dependency (GPL/AGPL)
pulled into a `permissive` project — `weak-copyleft` (LGPL/MPL/EPL) is
never flagged, since a false positive there would be worse than staying
silent about it. The scanning project's own license is read from whichever
root manifest exists (`pyproject.toml`, `package.json`, `Cargo.toml`,
`composer.json`, `pom.xml`), overridable via a new `.scori.toml [license]`
section. Coverage is honest and partial, same principle as Scorecard's own
rollout: Python, npm, Rust, Ruby, PHP, Elixir, and .NET resolve a real
license from their own registry most of the time; Go, Swift, and GitHub
Actions resolve it via a new shared `_fetch_github_license()` helper
against GitHub's own License API, reusing the same owner/repo resolution
already in place for Scorecard; Java resolves it from the dependency's own
POM (not the parent chain, so artifacts that only declare `<licenses>` on
a parent — several Spring Boot modules, for instance — report `null`);
Dart has no license field in pub.dev's main package endpoint at all, but
does expose one as a `license:<spdx-id>` tag on its separate `/score`
endpoint; Lua has no license data anywhere in LuaRocks' aggregated
manifest and always reports `null` — a third documented gap in that
ecosystem, alongside its existing "no publish dates" and "no OSV
coverage" limits.

**v2.9.0 — new ecosystem: Docker base images.** The second of the three
ideas promoted from "Other ideas" below. A `FROM image:tag` pin in a
`Dockerfile`/`Dockerfile.*`/`*.dockerfile` now gets a friction score the
same way `github-actions` treats a `uses:` pin — `docker.py` mirrors
`ghactions.py`'s shape closely: `scan_docker()`, `compute_docker()`, and a
`load_transitive_counts_docker()` that always returns `{}` (a base image
has no reverse-dependency graph). A multi-stage build's `FROM
<previous-stage>` is correctly recognized as an internal reference, not an
external dependency, by tracking each file's own `AS <stage>` aliases in
order; `scratch` is skipped the same way. `ARG`-based substitution
(`ARG BASE=node:18` ... `FROM ${BASE}`, including `${VAR:-default}`
inline defaults) is resolved when possible and the `FROM` line is skipped
entirely when it isn't — no `--build-arg` visibility at scan time, so
guessing was never an option.

Only Docker Hub (including unqualified "official" images under the
`library/` namespace) has a free, no-auth tag-listing API — an image on
`ghcr.io`, `gcr.io`, `quay.io`, or any other explicit registry host reports
the `"Unknown"` label instead of a guessed score, the same treatment a
non-GitHub-hosted Swift package or a private Maven coordinate already
gets. Docker tags aren't uniformly semver ("alpine", "slim", "bookworm"
are common, non-comparable suffixes), so a tag is split into a numeric
version and a flavor suffix and compared only against same-flavor tags on
the registry; a tag with no numeric prefix at all reports `version_jump:
"unknown"`, and `months_outdated` always reflects the current tag's own
`last_updated` timestamp regardless of whether a comparison was possible —
never fabricated. An unpinned reference (the implicit `:latest`) is
flagged via a synthetic entry in the existing `breaking_signals` list
("floating `:latest` tag...") rather than overloading the unrelated
`yanked` boolean — a qualitative risk fits that field's actual purpose. A
digest-pinned reference (`image@sha256:...`) has no semver to compare,
exactly like a SHA-pinned GitHub Action, so `version_jump` is `"unknown"`
for it too; a bare digest with *no* accompanying tag has no tag identity
to look up at all without an expensive reverse scan of every tag on the
repository, which scori doesn't attempt, so `months_outdated` is `0.0` —
a documented gap, not a guess.

OSV has no ecosystem for container base images at all (confirmed live —
the query API rejects both "Docker" and "OCI" as invalid ecosystem
names), so `cve_current`/`cve_latest` are always `(0, 0)`, the same
honest gap Lua already has for its own registry. Scorecard and the
license-compliance signal (v2.8.0) both measure a single source repository
or package, neither of which a base-image reference is, so
`scorecard_score` and `license`/`license_incompatible` are always `None`
for Docker — not a lookup that failed, a question that doesn't apply.
`scori update`/`fix --apply` can rewrite a `FROM` line in place (including
re-resolving a new digest to preserve a digest pin's style, dropping the
write entirely rather than the pin if that resolution fails), via a new
entry in the shared `manifest_edit.py` dispatcher — Docker joins
npm/Go/Rust/.NET/Ruby/PHP/Dart as a writable ecosystem, unlike
Java/Swift/Elixir/Lua/GitHub Actions.

**v2.10.0 — `scori graph`: dependency graph / blast-radius visualization.**
The third and last of the three ideas promoted from "Other ideas" below.
`transitive_affected` (every ecosystem's own
`load_transitive_counts_<suffix>()`) only ever answered "how many other
locked packages depend on this one" as a bare count. The new `scori graph
PACKAGE [--path .] [--lang X] [--format table|json|dot]` command answers a
sharper question: "if I touch `PACKAGE`, which of my project's own
*direct* dependencies actually route through it, and by what path?" A new
`depgraph.py` builds a forward dependency graph per ecosystem (reusing
each one's own lockfile-walking logic — `lockfile._build_dep_graph()` for
Python, the same block-walkers `ruby.py`/`elixir.py` already use for their
own reverse-dep *counts*, now also recording *which* package each edge
belongs to), reverses it, and does a cycle-safe BFS from the target up to
every direct dependency, keeping the shortest path to each. `--format dot`
emits Graphviz DOT text directly — no `graphviz` runtime dependency added,
consistent with every other scori output format never requiring an extra
install.

Only six ecosystems have a real reverse-dependency graph in their
lockfile at all — Python (`uv.lock`/`poetry.lock`), npm
(`package-lock.json`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), PHP
(`composer.lock`), and Elixir (`mix.lock`) — because those are the only
six `load_transitive_counts_<suffix>()` implementations that parse one at
all, rather than unconditionally returning `{}`. The other eight
ecosystems (Go, Java, .NET, Dart, Swift, Lua, GitHub Actions, Docker)
report `scori graph`'s honest "no dependency graph available for this
ecosystem" message instead of fabricating one — the same principle behind
every other partial-coverage signal already shipped (`scorecard_score` in
v2.7.0, `license` in v2.8.0, Docker's always-empty CVE fields in v2.9.0).

This closes out the three-item "Other ideas" backlog below — nothing is
currently queued there. New ideas are welcome via issues/discussions; see
"How to contribute".

**v2.11.0 — risky install-script signal.** The first of ten ideas
promoted from "Other ideas" below. Every result now carries an
`install_script_risk` field (`true`/`false` once checked, `null` when
this ecosystem has no verifiable signal at all) and an
`install_script_signals` list with the specific finding(s) — flagging a
dependency whose install mechanism can run arbitrary code, the exact
mechanism behind real incidents like `node-ipc` (2022) and `event-stream`
(2018). Like `scorecard_score` and `license`, never folded into the
0-100 friction score. Deliberately scoped to the two ecosystems where
this is a real, checkable fact rather than a guess: npm flags a
`preinstall`/`install`/`postinstall` lifecycle hook present in the
current version's own manifest (the three hooks that actually run on a
consumer's `npm install`, unlike `prepare`/`test`), capturing the script
text itself in `install_script_signals`; Python flags a version published
to PyPI with no `bdist_wheel` at all, only an sdist — installing it forces
pip to run the package's build backend locally (classically `setup.py
build`, capable of arbitrary code) rather than installing a prebuilt
wheel verbatim. The other eleven ecosystems (Go, Rust, Java, .NET, Ruby,
PHP, Dart, Swift, Elixir, Lua, GitHub Actions, Docker) always report
`install_script_risk: null` — most compile from source with no
lifecycle-hook concept at install time at all, and for the rest, checking
would require an extra, expensive fetch scori doesn't attempt. `null`
here means "not checked," never "confirmed safe."

**v2.12.0 — typosquat detection.** The second of ten ideas promoted from
"Other ideas" below. Every result now carries a `typosquat_risk` field
(`true`/`false` once checked, `null` when this ecosystem has no reference
list at all) and a `typosquat_similar_to` field naming the popular
package it resembles when flagged — catching a dependency whose name is
suspiciously close to a much more popular one, a real supply-chain attack
vector (the actual, historical npm package `crossenv` impersonated
`cross-env` by dropping its hyphen; `colourama` impersonated `colorama`
on PyPI). Like `scorecard_score`/`license`/`install_script_risk`, never
folded into the 0-100 friction score. scori has a hard no-account
guarantee, so this can't be a live lookup against a ranking API — instead
`typosquat.py` bundles two small, *static* seed lists (a few hundred
long-established names each) of popular npm and PyPI package names,
hand-curated once rather than fetched live, and is honest about that
being a periodically-stale snapshot, not an exhaustive ranking. A plain
Levenshtein edit-distance check (hand-written, no new runtime dependency)
flags a name within distance 1 (names ≤ 6 characters) or 2 (longer
names) of a popular name it isn't already — validated against the real
`reqeusts`/`requests`, `colourama`/`colorama`, and `crossenv`/`cross-env`
pairs above, while *not* flagging a package against its own
underscore/hyphen spelling variant (e.g. `python_dateutil` vs.
`python-dateutil` — PyPI itself treats those as the same name). Scoped to
just npm and PyPI, by far the two ecosystems with the most documented
real-world typosquatting incidents, rather than producing eleven more
shallow, unmaintained lists; every other ecosystem reports
`typosquat_risk: null` — not "confirmed safe," just "no reference list to
check against."

**v2.13.0 — maintainer "bus factor" signal.** Every result now carries
two more raw numbers: `active_maintainers` (contributors with a commit in
the last 90 days) and `days_since_last_commit` (age of the default
branch's newest commit). Distinct from `scorecard_score` (v2.7.0):
Scorecard measures project *hygiene* — branch protection, fuzzing,
pinned CI — not "is anyone still actually showing up." A project with one
maintainer who hasn't committed in 18 months is a real risk Scorecard's
checks don't directly capture. No derived risk label/boolean is computed
here — scori shows the two facts and leaves the interpretation to the
user, same principle as showing Scorecard's raw score instead of a
pass/fail verdict. Reuses the exact owner/repo resolution `scorecard_score`
already has, so the same six ecosystems get real data — Python, npm, Go,
Rust, Swift, and GitHub Actions — via GitHub's own REST API (contributor
weekly commit stats and the default branch's latest commit, both already
no-auth-required and `GITHUB_TOKEN`-aware like every other GitHub call
this project makes); the other seven (Java, .NET, Ruby, PHP, Dart,
Elixir, Lua) report both fields as `null`, same partial coverage as
Scorecard itself. GitHub computes the contributor-stats endpoint
asynchronously and returns `202 Accepted` with an empty body on a repo's
first-ever request — treated as "not yet available" and deliberately not
cached, unlike a real `404`/`200`, so a later run can get a real answer
once GitHub finishes computing it.

**v2.14.0 — policy engine: `scori check`.** The original `--ci`/
`--threshold` gate (v0.2.0) only ever supported one rule: fail if any
dependency's `score` exceeds a single number. By now a `FrictionResult`
carries a dozen more signals (CVEs, `license_incompatible`,
`install_script_risk`, `typosquat_risk`, `scorecard_score`,
`active_maintainers`, ...) a real CI policy might want to combine. The
new `scori check --path . [--threshold N] [--lang X]` command evaluates
`.scori.toml`'s new `[[check.rule]]` array of tables — each rule is a
flat, AND-only (no OR/NOT — a deliberately small DSL, not a general
expression language) set of field conditions:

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

Conditions support exact match on `label` and on the boolean signal
fields (`license_incompatible`, `install_script_risk`, `typosquat_risk`,
`yanked`), plus `_gt`/`_gte`/`_lt`/`_lte`/`_eq` numeric suffixes on
`score`, `cve_current`, `cve_latest`, `active_maintainers`,
`days_since_last_commit`, `scorecard_score`, `months_outdated`, and
`transitive_affected` — an unresolved/not-applicable numeric signal
(`None`) never satisfies a numeric condition, it's never coerced to `0`.
`action = "fail"` makes `scori check` exit `1`; `"warn"` only prints.
The legacy `--threshold` behavior is preserved exactly as its own
always-present implicit rule (`score_gte: threshold`, `action: "fail"`)
— explicit `[[check.rule]]` entries add to it rather than replacing it,
so `scori check` is useful even with zero rules configured, and a
project combining both gets the union of checks. A malformed rule entry
(missing `if`, an unrecognized condition key) is skipped with a warning
on stderr at config-load time, not a hard crash.

**v2.15.0 — multi-repo / monorepo aggregate scan.** Every command that
takes a project path (`friction`, `monitor`, `order`, `fix`, `graph`,
`check`) now accepts `--path` more than once, plus a `--paths-file FILE`
(one path per line, `#`-comments and blank lines skipped) for scanning
dozens of repos at once — both compose into one ordered, deduplicated
list via a new `multirepo.resolve_paths()`. This is "do the same
single-repo thing N times and combine for display," not a new algorithm:
each repo's own `.scori.toml` and `--lang auto` detection resolve
independently, exactly as if `scori` had been invoked once per repo.
`FrictionResult` (the stable public API since v1.0.0) is deliberately
**not** extended with a repo field — which repo produced a result is
metadata about the *scan*, not a fact about the dependency — so multi-repo
mode pairs each result with its source repo only at the CLI's display
layer, e.g. a `{"repo": ..., ...}` envelope around each entry in
`--format json`'s combined array, or a `Repo: <path>` heading before each
repo's own table section. `scori check`'s exit code is `1` if *any* repo
has a fail; `scori monitor --watch` polls every given repo on the same
tick instead of hanging on the first one forever. A single `--path` (or
none at all) is untouched — byte-for-byte the same output as before this
feature, verified for every affected command.

**v2.16.0 — cache export/import for air-gapped environments.** `scori
cache export [--output FILE]` bundles every still-fresh (not yet expired
per `CACHE_TTL_SECONDS`) file under `~/.cache/scori/` into one gzipped tar
archive; `scori cache import FILE` restores one. Run scori once on a
machine with internet access, copy the archive to an air-gapped CI runner
that can't reach PyPI/npm/GitHub/Docker Hub/etc. at all, and import it
there so the same run gets real data instead of every fetch failing. A
stale entry is skipped entirely at export time rather than bundled —
handing an air-gapped runner stale data presented as fresh would be worse
than handing it nothing — and each member's original mtime is preserved
inside the archive, not reset to "now," so TTL freshness checks on the
importing machine evaluate the real age of the underlying data rather
than treating every imported entry as freshly fetched. Import never lets
a bundled file silently overwrite a local one that's already at least as
fresh; every written file gets `chmod(0o600)` re-applied regardless of
what the archive preserved, matching every cache writer's own privacy
convention in this project. This is a directory-level backup/restore, not
a per-signal one — the new `cacheio.py` never needs to understand any
individual cache file's own JSON shape, only its path and mtime, and
deliberately doesn't touch `~/.local/share/scori/history/` (project score
history, a different directory entirely) — that's project state, not the
fetch cache this feature targets.

**v2.17.0 — batch LLM digest.** `scori friction --digest` prints one
combined, plain-language brief covering every pending update in a single
LLM call, instead of `--summarise`'s (v0.5) one-call-per-High/Critical-
dependency blurbs — reading a dozen separate little summaries back to
back doesn't answer "what should I actually do this week," one cohesive
prioritized brief does. The two flags are independent (either, both, or
neither) and share the exact same Ollama → Claude → OpenAI backend
chain `summarise()` already had; `--digest` covers *every* pending
dependency (the same "pending" definition `scori monitor` already uses —
`current_version != latest_version`, excluding unresolved `0.0.0`), a
deliberately broader net than `--summarise`'s High/Critical-only filter,
per the approved scope. Each dependency contributes one compact line
(`name: current → latest | score label | signals`) with only the signals
that actually fired (CVEs, breaking signals, months outdated, license
incompatibility, install-script risk, typosquat risk, a thin maintainer
count) — a clean dependency doesn't clutter the prompt with "False"/
"None" noise. Rather than risk cramming an unbounded pending list into
one prompt, or solving that by adding more LLM calls (which would defeat
the whole point — one cohesive brief, not a pile of blurbs to read
instead of a pile of blurbs), input is capped: only the top 25
dependencies by score get a full detail line, with the rest folded into
a one-line "...and N more lower-risk pending updates" footnote. The
digest prints as its own panel after the normal table — a complement to
the detailed data, not a replacement for it — and "no pending updates"/
"no LLM backend reachable" both print a clear one-line message rather
than a crash or a silent no-op.

**v2.18.0 — `scori file-issues`.** An alternative to `scori fix` (v0.7)
for teams that don't want scori editing the codebase at all: `scori
file-issues --path . [--threshold N] [--tracker github|jira] [--apply]`
files one GitHub issue per dependency scoring at or above `--threshold`
(default 75), instead of a single PR bundling every included dependency
into one table — issues are meant to be independently triaged, assigned,
and closed one at a time, unlike a PR. The filter direction is
deliberately the *opposite* of `fix`'s `--max-friction` (a safety ceiling
on what's safe to auto-edit, "at or below"): this command flags what's
risky enough to need a human, "at or above," so it reuses `scori
check`/`friction --ci`'s existing `--threshold` convention instead of
`--max-friction`'s inverted one. Dry run by default, same safety-first
precedent as `fix`/`update`; `--apply` requires `GITHUB_TOKEN` and resolves
the target repo the same way `fix.py` already does (the local `origin`
remote). Each issue body includes current/latest version, score and
label, and every signal that actually fired (CVEs, breaking signals,
months outdated, license incompatibility, install-script risk, typosquat
risk, Scorecard, maintainer activity) — the same "only show what fired"
principle the v2.17.0 digest line already established. Repeated runs
don't pile up duplicates: before filing, it lists open issues matching
`scori: update <package> (...)` and skips any dependency that already has
one. **Jira is a documented, not-yet-implemented `--tracker jira`
option** — unlike `GITHUB_TOKEN`'s universal no-account convention, Jira
needs org-specific configuration (base URL, project key, auth) with no
single reasonable default to guess at without a real instance to validate
against, so `--tracker jira` errors immediately with a clear message
rather than shipping a half-working guess.

**v2.19.0 — `scori tui`.** The last of the ten approved ideas actually
implemented in this push (IDE inline hints, below, stays excluded
pending its own scoping conversation). An interactive terminal dashboard
— browse friction results, sort by score or name (`s`), filter to
High/Critical only (`f`), move the selection (`j`/`k`/arrows), open a
full details view for the selected dependency (Enter — everything the
table view has no room for: CVEs, breaking signals, license, Scorecard,
maintainer activity, ...), mark dependencies for update (space), and
apply every marked update in place (`a`). Built on stdlib `curses`, not
a new dependency — this project's `pyproject.toml` makes no explicit
Windows-support claim (no `Operating System ::` classifier), so a
dependency-free choice that happens not to work on Windows without the
separate `windows-curses` package is defensible, and `scori tui` catches
the resulting `ImportError` there with a clear message rather than a
crash. "Trigger updates interactively" reuses the exact same
`is_writable`/`line_updater_for`/`_safe_manifest_path`/
`_backup_manifests` primitives `scori update --apply` is already built
on, via a new `apply_single_dependency_update()` — a one-dependency-at-a-
time sibling to `_cmd_update`'s own batch-grouped-by-file loop, not a
reimplementation of it, so the same ecosystems that are read-only for
`scori update --apply` are read-only here too, with a clear in-app
message rather than a silent no-op. A snapshot view of one scan's
results — there's no `--watch`-equivalent live refresh; re-run `scori
tui` to refresh. All state logic (sort/filter/selection/marking/apply)
lives in plain functions with no `curses` call in them, specifically so
it's unit-tested without a real terminal; only the thin rendering/input
loop itself touches `curses`, and isn't independently tested.

## Other ideas (unprioritized)

One idea approved for the v2.8.0–v2.19.0 push remains queued, excluded
from the normal pick-up-next lifecycle:

- **IDE inline hints** — show a dependency's friction score next to its
  declaration in the manifest, inside the editor. Unlike every other item
  here, this isn't a feature of the `scori` Python package itself — it's
  a separate editor-extension project (e.g. a VS Code extension or an
  LSP server) that would *consume* scori's existing JSON output. Scoping
  that project is a separate conversation before implementation starts,
  so it stays out of the normal implement-next rotation until that
  conversation happens.

## How to contribute

Contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the
full guide. Any unchecked item in the version sections above, or a new
proposal filed as an issue, is a good starting point.

Issues labelled **`good first issue`** on GitHub are the recommended starting
point for new contributors.

---

## Versioning policy

scori follows [Semantic Versioning](https://semver.org).

- Patch releases (`0.x.y`) fix bugs without changing behaviour.
- Minor releases (`0.x`) add features in a backwards-compatible way.
- Breaking changes to the CLI interface will only occur in major releases.
- The public Python API (`FrictionResult`, `Dependency`, `compute()`) is
  considered stable from v1.0 onwards.
