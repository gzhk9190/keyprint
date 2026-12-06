# Changelog

All notable changes to keyprint are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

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
