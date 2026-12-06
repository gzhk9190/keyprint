# Contributing to keyprint

Thanks for helping. Two ground rules before anything else:

1. **Nothing in this project should ever transmit a secret by default.** If your
   change adds a network call, it needs a gate and a declared side-effect spec
   (`verify.py` is the model).
2. **Accuracy is the product.** Every rule ships with fixtures, and CI fails on
   fixture regressions. A rule without fixtures does not get merged.

## The easy, high-value contribution: a new provider rule

The rule corpus is plain JSON. To add a provider:

1. Open `keyprint/rules/data/providers.json` and copy the nearest existing rule
   as a template.
2. Fill in:
   - `id` — kebab-case, stable, never renamed once released
   - `provider`, `category`, `title`
   - `pattern` — a regex that matches the **full token** (prefix included)
   - `prefixes` — distinctive literal prefixes used for indexing and truncated
     attribution (empty for context-only rules)
   - `requires_context` — for generic shapes (32-hex, 40-char base64) that must
     not fire without a naming context like `MAILGUN_API_KEY=`
   - `capabilities` — what the key can actually reach; this is what users read
     at 2 a.m.
   - `revoke_url` / `docs_url`
   - `verify` — only if the provider has a safe read-only identity endpoint and
     you have verified its behavior (see `verify.py` SPECS)
3. Add fixtures:
   - `valid` — format-true synthetic keys (never real ones). If the format has a
     checksum, compute it (`keyprint` bundles the validators — see
     `tests/test_engine.py::make_github_token` for the pattern).
   - `invalid` — same-family strings that must NOT match.
   - `truncated` — recognizable prefixes for partial-key attribution.
4. Run the gates:

```bash
keyprint selftest            # your rule's fixtures must pass
python -m unittest discover -s tests
python bench/run.py          # recall/specificity must not regress
```

5. Open a PR. The coverage table in `docs/COVERAGE.md` is regenerated from the
   corpus — include the regenerated version if you can.

## Engine contributions

- **checksums**: if a provider format carries a checksum we don't validate yet,
  that's a near-decisive accuracy win. Implement in `checksum.py` with tests,
  wire the rule's `checksum` field, add a negative fixture.
- **context fusion**: new consumer patterns (`rotate.py`) and new context
  signals (`context.py`) are both wanted.
- **verification specs**: read-only endpoints only. Each spec must declare
  `cost`, `audit_visible`, `may_alert`. If the endpoint could ever look like
  credential-stuffing support, it does not belong here.

## Ground rules

- No real secrets in any file, ever. Synthetic fixtures are whitespace-split at
  rest so secret-scanners (including this one and GitHub push protection) do not
  flag the repo; the loader re-assembles them when they match their own rule.
- Python stdlib only for the runtime. Dev deps (`build`, `twine`, `pytest`) stay
  in `[dev]`.
- Keep every PR small and mechanical where possible — rule PRs especially.

## Reporting a false positive / false negative

Open an issue with: the provider, the observed vs expected tier, and (for
false negatives) a redacted sample that reproduces (`sk-ant…4f2a` shape, never
the real secret). False negatives on real-world formats are the most valuable
reports in the project.
