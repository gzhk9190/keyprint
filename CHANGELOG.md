# Changelog

All notable changes to keyprint are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

## [0.3.5] — Windows ergonomics

### Added
- `keyprint /?`, `keyprint -?`, `keyprint /help`, `keyprint -help` all print
  help (Windows-style help flags; `keyprint /? scan` == `keyprint scan --help`)

## [0.3.4] — CLI ergonomics

*(0.3.3 burned on PyPI by a failed upload that registered the filename; 0.3.4 is identical content.)*

### Added
- `keyprint-cli` is now a command alias for `keyprint` (the PyPI package name
  doubles as the command - typing the package name after install is no longer
  a dead end)
- `keyprint help` and `keyprint help <command>` work as aliases of
  `--help` / `<command> --help`

## [0.3.2] — dogfooding hardening

The self-scan workflow immediately paid for itself: keyprint's own repository
exposed two false-positive classes on real source code, both now rejected and
pinned by regression tests.

### Fixed
- Charset *alphabet* constants (`GITHUB_ALPHABET = "0123456789ABC...xyz"`) no
  longer match the generic catalog shape - a token embedding the ordered digit
  run `0123456789` is a charset definition, not a key
- Leading-underscore identifiers (`_base62_bigendian`) no longer match; the
  generic shape now forbids leading/trailing separators (hex tokens and UUIDs
  remain valid - regression-tested)
- Self-scan workflow excluded from flagging the rule corpus's own synthetic
  fixtures (`exclude:` input, added in 0.3.1)

### Added
- `TestIdentifierShapeRejection` - the dogfooding FPs as permanent tests

## [0.3.1] — action + hardening

### Added
- **GitHub Action** (`action.yml`): composite action — install, scan, SARIF to
  code scanning, deep-analysis markdown to the job summary, findings gate
  (`fail-on-findings`), pinning via `version:` input; the repo self-scans
  nightly with it (`.github/workflows/selfscan.yml`)
- `scan --exclude PATTERN` / `analyze --exclude PATTERN` (repeatable globs;
  matched against path or filename) — standard suppression for test fixtures
  and generated artifacts, exposed as the action's `exclude:` input

### Fixed
- **Crash**: dedupe's ambiguity pass raised on entropy-fallback findings
  (`'NoneType' has no attribute 'id'`) when a fallback and a rule claimed the
  same span - affected `scan` on catalog-scale rule sets
- Snake/kebab-case identifiers (rule ids, env names like `database_url`) no
  longer match the generic catalog shape; hex tokens and UUIDs stay valid

## [0.3.0] — scale: 1,500+ providers

### Added
- **Provider catalog layer** — 1,492 machine-generated, context-bound rules on
  top of the 53 hand-verified rules: 1,545 rules covering 1,501 distinct providers
- Provider-name evidence signal with specificity: an exact provider-name match
  (`TRAVIS_CI` → travis-ci) outranks substring hints (`TRAVIS_CI` → travis)
- Catalog built from factual provider-name catalogs (trufflehog detector list,
  secrets-patterns-db names, curated regional block) — **no third-party regexes
  shipped** (upstream patterns are CC-BY-SA/AGPL; names are facts; shapes are
  keyprint's own templates), keeping the Apache-2.0 package clean
- Engine fast-paths so scale does not cost performance: prefix-index probing at
  all positions (a longer catalog prefix can no longer shadow the hand rule
  owning a format), token-based context-name lookup (a 7,000-alternative regex
  proved 400x slower than dict lookups), hand-rule-first span claiming
- Scan performance at catalog scale: 1,000 lines × 1,545 rules in ~0.1 s
- `tests/test_catalog.py` — scale regression gates (1,500-provider bar),
  attribution correctness, cross-provider binding, prose-word immunity,
  performance ceiling
- Selftest now covers the full catalog: 3,135 fixture checks in ~1 s

### Fixed
- Required context now binds to the same line as the token (a neighboring
  line's variable could bless the wrong token)
- Generic catalog shape requires mixed charset (digits + lowercase) — prose
  identifiers and ALL-CAPS variable names no longer self-match

## [0.2.0] — deep analysis

### Added
- **`keyprint analyze PATH`** — the deep-analysis layer that turns findings into
  a security assessment:
  - **intent classification** — live-looking / placeholder / test fixture /
    documentation example, always reported with its rationale (false-positive
    suppression without silent hiding)
  - **provenance forensics** — first commit that introduced each secret (hash,
    date, author) via read-only `git log -S`; working-tree vs history-only status
  - **exposure surface** — file class, gitignore status, remote URL, consumers
    and literal occurrences (rotation blast radius)
  - **explainable severity** — deterministic 0–10 score:
    capability × confidence × exposure × intent, every factor printed;
    bands critical/high/medium/low/info; `--fail-on-critical` for CI
  - `--format markdown|json` for reports and pipelines
- **Fingerprint accuracy program** (`keyprint/corpus.py`, PLAN §8):
  - signed reference corpus: per-row provenance (model, provider, temperature,
    seed, system-prompt/request/response SHA-256, request_id) with HMAC-signed
    rows and manifest; raw traffic is hashed, never stored
  - probe selection by measured mutual information (uninformative probes pruned)
  - distribution-based scoring: hierarchical family → version posteriors from
    k-sample reference distributions (Dirichlet-smoothed), replacing seed
    point-estimates whenever a corpus-built bank exists
  - `keyprint fingerprint --record-transcript`, `--corpus-stats`, `--eval`,
    `--build-corpus`
  - evaluation harness: leave-one-session-out top-1, ECE + reliability curve,
    open-world rejection percentile-calibrated on known-session fits and
    MI-weighted (synthetic-corpus results: top-1 0.990, ECE 0.076, rejection
    precision 1.000, false-rejection ≤ 0.05 across all six held-out folds)
  - synthetic fixture corpus mode so the whole pipeline is CI-verifiable
    without any network access; synthetic results are always labelled as such
- `docs/COVERAGE.md` — generated per-rule coverage table
- Repository presence: contributing guide, security policy, issue templates
  (incl. a dedicated false-negative template), release workflow, banner
- Fixture hygiene: all synthetic fixtures are whitespace-split at rest so
  secret scanners (GitHub push protection included) do not flag the repo; the
  loader re-assembles fixtures only when the result matches its own rule

## [0.1.0] — usable tool

### Added
- 53-rule attribution corpus with weighted-evidence scoring
  (prefix / structure / checksum / context), confidence tiers, and honest
  ambiguity reporting (`unknown` with shape-filtered alternatives)
- Checksum validators: GitHub CRC32, Discord snowflake+HMAC shape, JWT
  segmentation, and more
- Truncated-key attribution (`sk-ant-…` from a screenshot)
- `explain`, `scan` (files/dirs/git-history, `--fail-on-findings`),
  `verify` (8 gated provider specs, liveness taxonomy, local audit log),
  `fingerprint` (offline plan / gated live probes incl. hidden-egress check),
  `rules export` (gitleaks / trufflehog / semgrep / nuclei),
  `rotate` (consumer discovery across .env / code / CI / Docker / Terraform /
  k8s with provider-specific runbooks), `selftest`
- Zero runtime dependencies; stdlib only; Python ≥ 3.10
- Redaction by default (`sk-ant…4f2a`); `--show-secret` to override
- Published to PyPI as [`keyprint-cli`](https://pypi.org/project/keyprint-cli/)
