# keyprint

<p align="center">
  <img src="assets/banner.svg" alt="keyprint — offline attribution of API keys and secrets" width="100%">
</p>

<p align="center">
  <a href="https://pypi.org/project/keyprint-cli/"><img alt="PyPI" src="https://img.shields.io/pypi/v/keyprint-cli?color=blue&label=pypi"></a>
  <a href="https://pypi.org/project/keyprint-cli/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/keyprint-cli"></a>
  <a href="https://github.com/gzhk9190/keyprint/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/gzhk9190/keyprint/ci.yml?branch=main&label=tests"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-green"></a>
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-zero-success">
  <img alt="Network" src="https://img.shields.io/badge/network%20calls-none%20by%20default-success">
</p>

**Not another secret scanner.** Scanners detect strings. keyprint answers the three
questions that matter *after* detection:

1. **Whose is it?** — provider, format, confidence, and (for keys you own) the owning identity
2. **What does it unlock?** — capabilities, financial exposure, and the exact revocation path
3. **What breaks if I rotate it?** — every consumer across `.env`, source, CI, Docker,
   Terraform, and Kubernetes, as an ordered pre-revocation runbook

Zero runtime dependencies. Nothing leaves your machine by default. Ever.

```bash
pip install keyprint-cli
```

---

## Demo

<img src="assets/demo.svg" alt="keyprint output in a terminal: a CRITICAL 9.0 finding in red with provenance and rotation runbook, a struck-through INFO fixture, a yellow catalog-tier attribution, and a cyan truncated-key attribution" width="820">

*Same sessions, copy-pasteable:*

```
$ keyprint explain 'GITHUB_TOKEN=ghp_0123…'
ghp_01...Mbyp  GitHub token (classic) (certain)
  evidence: prefix +30 (ghp_) | structure +25 (length 40) | checksum +35 (github valid) | context +20 (GITHUB_TOKEN)
  capabilities: repo read/write (ghp_); user identity (gho_); scopes visible via X-OAuth-Scopes
  revoke: https://github.com/settings/tokens
```

Truncated attribution — the workflow researchers actually have. You found
`sk-ant-…` in a screenshot. You can't verify a fragment; you don't need to:

```
$ keyprint explain 'sk-ant-api03-Uv2xKp9wLm'
sk-ant...9wLm  Anthropic API key (possible)
  evidence: prefix +15 (sk-ant- (truncated attribution)) | visible-shape +0 (16 chars visible, charset plausible)
  note: truncated key - attribution from prefix + shape; verification impossible
```

And the one that makes it an analysis tool rather than an identifier — `analyze`.
The same token gets very different verdicts depending on where it lives, and every
factor of the verdict is printed, never hidden inside a number:

```
$ keyprint analyze .
assessment: 2 finding(s) - 1 critical, 1 info
  live-looking: 1   committed/in-history: 2
  oldest exposure: 2024-11-03

[CRITICAL 9.0] ghp_01...Mbyp  GitHub token (classic) (certain)  .env:1
  context:   env-file / live-looking
  exposure:  committed and present in git history (remote: https://github.com/you/app)
  history:   introduced 2024-11-03 by Old Committer (0ed1b29e20)
  rotation:  1 consumer(s) reference this credential
    - capability: account & repository control (3.0)
    - confidence: certain (x1)
    - exposure: x1.2

[INFO 0.9] ghp_01...Mbyp  GitHub token (classic) (certain)  tests/test_auth.py:1
  context:   test-fixture / fixture
  exposure:  non-production context
  history:   introduced 2024-11-03 by Old Committer (0ed1b29e20)
    - capability: account & repository control (3.0)
    - intent: located in test fixtures - likely intentional (x0.25)
```

`analyze` layers four judgments on every finding:

1. **Intent** — live-looking, placeholder, test fixture, or documentation example.
   Suppressed findings stay visible with their rationale; nothing is silently hidden.
2. **Provenance** — which commit introduced the secret, when, by whom, and whether
   it is still in the working tree or only in history (read-only, local git).
3. **Exposure surface** — file class, gitignore status, remote URL, and every
   consumer that would break at rotation.
4. **Severity** — deterministic 0–10: capability × confidence × exposure × intent,
   with each factor printed as a rationale line. No opaque ML score.

Rotation planning — revoke without taking prod down at 2 a.m.:

```
$ keyprint rotate "sk_live_…" --tree .
rotation plan: sk_liv...abcd  stripe (stripe-secret-key)

  1. REVOKE at the provider
     - Dashboard -> Developers -> API keys -> 'Roll' the secret key
     - Review Dashboard -> Logs and Payments for charges you did not make
     - Check for webhooks added by an attacker (Developers -> Webhooks)

  2. PURGE the literal secret from these files (it is committed!)
     .env:2  [secret-literal]  sk_liv...abcd (literal!)
  4. UPDATE CI pipelines (also fix org/repo secrets, not just files)
     .github/workflows/ci.yml:10  [ci]  STRIPE_SECRET_KEY: ${{ secrets.STRIPE_SECRET_KEY }}
  8. VERIFY code readers pick up the new credential
     src/billing.py:3  [code]  client = openai(api_key=os.getenv("STRIPE_SECRET_KEY"))

  WARNING: secret appears as a literal 1 time(s) in the tree.
     After rotation, purge git history too: git filter-repo --replace-text
```

## How it decides

Weighted evidence, never a bare label. A tier is always printed with its evidence:

| Signal | Weight | Notes |
|---|---|---|
| distinctive prefix | +30 | provider-unique (`sk-ant-`, `xoxb-`, `sk_live_`) |
| structure match | +25 | length + charset per rule |
| **checksum valid** | **+35** | GitHub CRC, Discord snowflake, JWT segmentation — near-decisive |
| checksum failed | −30 | downgrades rather than eliminates |
| context boost | +20 | env-var names, `Authorization: Bearer`, file paths |

Tiers: `certain` ≥ 80 · `likely` ≥ 55 · `possible` ≥ 30 · else `unknown`.
Ambiguity is reported, never resolved by guessing. High-entropy strings no rule
claims get an honest `unknown` with shape-filtered alternatives.

## Commands

| Command | What it does | Network |
|---|---|---|
| `keyprint explain TEXT` | attribute one key (arg or stdin); handles truncated keys | never |
| `keyprint scan PATH…` | scan files/directories; `--git-history` scans all commit history | never |
| `keyprint analyze PATH` | deep analysis: intent, provenance, exposure, explainable severity | never |
| `keyprint rotate KEY` | pre-rotation runbook: what breaks if this key is revoked | never |
| `keyprint rotate --scan-json report.json` | rotation plans for every finding in a scan | never |
| `keyprint verify KEY` | liveness + identity + scopes for keys **you own** | gated |
| `keyprint fingerprint --endpoint URL` | probe plan (offline) / model fingerprinting behind a reseller endpoint | gated |
| `keyprint rules export --format gitleaks\|trufflehog\|semgrep\|nuclei` | the corpus as rules for scanners you already run | never |
| `keyprint selftest` | 151 fixture checks against the engine | never |

Formats: `--format text|json|sarif|markdown`. SARIF drops straight into GitHub
code scanning. CI gate: `keyprint scan . --fail-on-findings`.

Output is color-coded by confidence tier (bold red `certain`, yellow `likely`,
cyan `possible`, dim `unknown`, magenta `placeholder`); automatic on TTYs,
clean for pipes — `--no-color`, `NO_COLOR`, `FORCE_COLOR` supported.

## Coverage — 1,545 rules across 1,501 providers

Two tiers, honestly labeled:

- **53 hand-verified rules** — distinctive prefixes, checksums, capability maps,
  verify specs, curated fixtures. These can reach `certain`.
- **1,492 catalog rules** — machine-generated, context-bound: a token under a
  variable that names its provider (`MAILGUN_API_KEY=...`, `TRAVIS_CI=...`)
  attributes to that provider at `likely`, with provider-name specificity
  (exact name match outranks substring hints). Catalog rules never exceed
  `likely` — the tier cap is the honesty guarantee.

Provider names come from factual catalogs (trufflehog's detector list,
secrets-patterns-db pattern names, plus a curated regional block covering
East/Southeast/South Asian, LATAM and European providers). No third-party
regexes are shipped: shapes are generated from keyprint's own templates and
validated at build time (compile, ReDoS-gate, fixture checks — a rule that
cannot prove itself is dropped, and the build prints the count).

Hand-verified highlights (full table: [`docs/COVERAGE.md`](docs/COVERAGE.md)):

| Provider | Credential | Checksum | Verifiable |
|---|---|---|---|
| GitHub | classic PAT / fine-grained PAT | CRC32 | ✅ |
| AWS | access key ID / secret | — | ✅ STS |
| Anthropic / OpenAI / Google / Groq / Mistral / Cohere / … | API keys | — | partial |
| Stripe | secret / restricted / publishable | — | ✅ |
| Slack / Discord / Telegram | bot & user tokens | Discord snowflake | ✅ Slack |
| GitLab / npm / PyPI / Sentry / Notion / Linear / … | tokens | — | — |

*The hand-verified corpus is data — new providers are one JSON block plus
fixtures (see CONTRIBUTING.md). The catalog regenerates via
`tools/build_catalog.py` and is gated by `tests/test_catalog.py`, including a
hard regression test on the 1,500-provider bar.*

## The trust premise

- **No network by default.** `explain`, `scan`, `rotate`, `rules` are fully offline.
- **Verification is gated.** `verify` calls provider endpoints (read-only, declared
  side effects printed *before* the call) but refuses to run without
  `--authorized-owner`. Batch runs hard-capped at 10/run.
- **Redaction by default.** Secrets render as `sk-ant…4f2a`; full output only with `--show-secret`.
- **Local audit trail.** Every verification call is appended to `~/.keyprint/audit.jsonl`
  (secret-free) so "we only hit read-only endpoints" is a provable statement.

**Will never be built:** a hosted paste-your-key service; verification of keys you
don't own; bulk credential checking; key cracking; training-data extraction probes.

## Accuracy, measured

Every fixture is checked in CI; the benchmark harness regenerates a synthetic
corpus (10 positives + 10 format-matched negatives per rule) and reports
precision/recall. Current: **3135/3135 fixtures across 1,545 rules, recall 1.00, specificity 1.00**
(seed 1337). Run it yourself: `keyprint selftest && python bench/run.py` (1.2 s).

### The fingerprint corpus program

Nobody in this space publishes reproducible accuracy. The fingerprinting side
has the same discipline, as a runnable pipeline (`keyprint/corpus.py`):

```bash
# record transcripts from endpoints YOU own (raw requests/responses are
# hashed, never stored; rows are HMAC-signed with KEYPRINT_CORPUS_KEY)
keyprint fingerprint --record-transcript captures.json

# verify provenance offline + see which probes actually discriminate
keyprint fingerprint --corpus-stats        # per-probe mutual information (bits)

# build the reference bank - scoring switches to k-sample distributions
keyprint fingerprint --build-corpus

# publish the numbers: top-1, ECE + reliability curve, open-world rejection
keyprint fingerprint --eval
```

Methodology, enforced by the code: probe selection by measured mutual
information (uninformative probes are pruned, not kept for vibes); percentile-
calibrated open-set rejection (a novel backend must fit every known family
worse than known sessions typically fit their best family, MI-weighted);
entire families withheld from bank construction to measure generalisation;
hierarchical family → version posteriors with an explicit inconclusive band;
and signed manifests so any row in the corpus can be independently verified
offline. Without a recorded corpus, `--eval` runs on a clearly-labelled
SYNTHETIC fixture corpus so the pipeline itself is CI-verifiable — the honest
alternative to publishing invented numbers.

## Installation

```bash
pip install keyprint-cli          # PyPI
# or from source
git clone https://github.com/gzhk9190/keyprint && cd keyprint
pip install -e .                  # stdlib-only runtime; build tools only for dev
```

Requires Python ≥ 3.10. Windows / macOS / Linux.

## Use it in CI

The repo ships a composite action — one block, no Docker build:

```yaml
# .github/workflows/secret-scan.yml
name: secret-scan
on: [push, pull_request]
permissions:
  security-events: write   # SARIF upload
  contents: read
jobs:
  keyprint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }   # full history: analyze reports provenance per secret
      - uses: gzhk9190/keyprint@v0.3.2
        with:
          paths: '.'
          min-confidence: 'possible'   # certain | likely | possible
          exclude: 'tests/* docs/*'
          fail-on-findings: 'true'
          upload-sarif: 'true'         # findings appear in the Security tab
```

What the action does: installs `keyprint-cli` (zero runtime dependencies, no
network calls by the tool itself), scans, uploads SARIF to code scanning, and
posts the **deep-analysis report** — intent, provenance, exposure, explainable
severity — to the job summary. Findings fail the build so a leaked key cannot
merge quietly; `fail-on-findings: 'false'` turns it advisory. Keyprint scans
its own repository nightly with the same action (`.github/workflows/selfscan.yml`)
— the dogfood is public.

## Contributing

Rules are data and contributions are the fastest way to help — see
[CONTRIBUTING.md](CONTRIBUTING.md). A new provider is one JSON block: pattern,
prefixes, capabilities, revoke URL, and fixtures. Engine work (scoring, new
checksums) is equally welcome; CI gates everything on the fixture suite and the
benchmark, so regressions cannot land quietly.

## Security

See [SECURITY.md](SECURITY.md). In short: this tool never sends a secret anywhere
except provider endpoints you explicitly authorize; if you find a way it could,
that's a bug worth reporting.

## License

[Apache-2.0](LICENSE) — the patent grant matters for a security tool.
