# keyprint

Offline attribution of API keys and secrets. Not another secret *scanner* —
scanners detect strings; keyprint answers the three questions that matter
after detection:

1. **Whose is it?** provider, format, and — with authorized verification —
   the owning identity.
2. **What does it unlock?** capabilities, financial exposure, revocation path.
3. **Is the service what it claims?** (fingerprinting — planned, see PLAN.md)

Zero runtime dependencies. Nothing leaves your machine by default. Ever.

"```
pip install keyprint-cli
keyprint explain <key-or-text>
```

Live on PyPI: https:// pypi.org /project /keyprin t-cli/

## The trust premise

- **No network by default.** `explain` and `scan` are fully offline.
- **Verification is gated.** `keyprint verify` calls provider endpoints —
  read-only, declared side effects printed *before* the call — but refuses to
  run without `--authorized-owner` attesting the key is yours. Batch runs are
  hard-capped. This tool will not become a credential-stuffing kit.
- **Redaction by default.** Output shows `sk-ant…4f2a`; full secrets only
  with `--show-secret`.
- **Local audit trail.** Every verification call is appended to
  `~/.keypri nt/audit .jsonl` (no secrets in it) so "we only hit read-only
  endpoints" is a provable statement.

## Commands

| Command | What it does | Network |
|---|---|---|
| `keyprint explain TEXT` | attribute one key from an argument or stdin; handles truncated keys (`sk-ant-…`, `ghp_9x2…`) | never |
| `keyprint scan PATH…` | scan files/directories; `--git-history` scans all commit history | never |
| `keyprint verify KEY` | liveness + identity + scopes for keys **you own** (liveness taxonomy distinguishes revoked from IP-blocked) | gated |
| `keyprint fingerprint --endpoint URL --key K` | probe plan (offline) or live model fingerprinting behind an OpenAI-c ompatibl e endpoint — detects service substitution and hidden egress | gated |
| `keyprint rotate KEY` | pre-rotation runbook: every consumer of the key across .env, source, CI, Docker, Terraform, k8s — ordered steps so revocation doesn't break prod | never |
| `keyprint rotate --scan-json report.json --tree .` | rotation plans for every finding in a scan report | never |
| `keyprint rules list` / `export --format gitleaks\|trufflehog\|semgrep\|nuclei\|keyprint` | inspect/export the corpus — keyprint as upstream for scanners you already run | never |
| `keyprint selftest` | run all bundled fixtures against the engine | never |

Formats: `--format text|json|sarif|markdown`. SARIF drops straight into
GitHub code scanning. CI gate: `keyprint scan . --fail-on-findings`.

Output is color-coded by confidence tier (red/bold = `certain`, yellow =
`likely`, cyan = `possible`, dim = `unknown`, magenta = `placeholder`).
Color is automatic on TTYs and off for pipes/CI; override with `--no-color`
or the standard `NO_COLOR` env var (`FORCE_COLOR=1` forces it on).

## How attribution works

Weighted evidence, never a bare label:

```
$ keyprint explain 'GITHUB_T OKEN=ghp _0123 456789AB CDEFGHIJ KLMNOPQR ST4PMbyp'
ghp_01...Mbyp  GitHub token (classic) (certain)
  evidence: prefix +30 (ghp_) | structure +25 (length 40...) | checksum +35 (github valid) | context +20 (GITHUB_TOKEN)
  capabilities: repo read/write; user identity; scopes visible via X-OAuth-Scopes
  revoke: https:// github.c om/setti ngs/toke ns
```

- **checksums**: GitHub's CRC-based token checksum, Discord's embedded
  snowflake, JWT header segmentation — a valid checksum is near-decisive;
  a failed one *downgrades* rather than eliminates.
- **context fusion**: env-var names, `Authorization: Bearer`, file paths
  disambiguate generic shapes (`sk-` could be OpenAI or DeepSeek; the
  surrounding `DEEPSEEK _API_KEY =` settles it).
- **placeholder suppression**: `YOUR_API_KEY`, `xxxx…`, documentation
  samples (`AKIAIOSF ODNN7EXA MPLE`) are classified, not reported.
- **honest unknowns**: high-entropy strings no rule claims are reported as
  `unknown` with classified alternatives — never force-fit.
- **truncated attribution**: `sk-ant-api03-…` in a screenshot identifies
  Anthropic without ever holding a usable secret.

## Measured accuracy

Bundled selftest: 146/146 fixture checks across 53 rules
(`keyprint selftest`). Synthetic benchmark (10 positives + 10 negatives per
rule, seed 1337, `bench/run.py`): mean recall 1.00, mean specificity 1.00.
The benchmark harness is the accuracy claim; the README table regenerates
from it.

## Coverage (53 rules)

| Provider | Credential | Prefix | Checksum | Verifiable |
|---|---|---|---|---|
<!-- COVERAGE -->
| anthropic | Anthropic API key | `sk-ant-` | - | yes |
| aws | AWS access key ID | `AKIA` | - | yes |
| aws | AWS secret access key | `(context)` | - | yes |
| azure | Azure storage account connection string | `(context)` | - | - |
| braintree | PayPal Braintree access token | `access_token$` | - | - |
| cloudflare | Cloudflare API token (scoped) | `(context)` | - | - |
| cloudflare | Cloudflare Global API key | `(context)` | - | - |
| cohere | Cohere API key | `(context)` | - | - |
| database | MongoDB connection string with password | `(context)` | - | - |
| database | PostgreSQL connection string with password | `(context)` | - | - |
| datadog | Datadog API key | `(context)` | - | - |
| deepseek | DeepSeek API key | `(context)` | - | - |
| digitalocean | DigitalOcean personal access token | `dop_v1_` | - | - |
| discord | Discord bot token | `(context)` | checksum | - |
| figma | Figma personal access token | `figd_` | - | - |
| fireworks | Fireworks AI API key | `fw_` | - | - |
| generic-crypto | PGP private key block | `-----BEGIN PGP PRIVATE KEY` | - | - |
| generic-crypto | SSH private key | `-----BEGIN OPENSSH PRIVATE KEY` | - | - |
| generic-jwt | JSON Web Token | `(context)` | checksum | - |
| github | GitHub personal access token (fine-grained) | `github_pat_` | - | yes |
| github | GitHub token (classic) | `ghp_` | checksum | yes |
| gitlab | GitLab OAuth application secret / token | `gloas-` | - | - |
| gitlab | GitLab personal access token | `glpat-` | - | - |
| google | GCP service account private key (JSON) | `(context)` | - | - |
| google | Google API key (AIza) | `AIza` | - | yes |
| google | Google OAuth2 token (ya29. / AQ. access, 1// refresh) | `ya29.` | - | - |
| groq | Groq API key | `gsk_` | - | - |
| huggingface | Hugging Face access token | `hf_` | - | yes |
| linear | Linear API key | `lin_` | - | - |
| mailgun | Mailgun API key | `(context)` | - | - |
| mistral | Mistral AI API key | `(context)` | - | - |
| notion | Notion integration token | `secret_` | - | - |
| npm | npm access token | `npm_` | - | - |
| openai | OpenAI API key (legacy) | `sk-` | - | yes |
| openai | OpenAI project API key | `sk-proj-` | - | yes |
| openrouter | OpenRouter API key | `sk-or-` | - | - |
| perplexity | Perplexity API key | `pplx-` | - | - |
| pypi | PyPI upload token | `pypi-` | - | - |
| sendgrid | SendGrid API key | `SG.` | - | - |
| sentry | Sentry auth token | `sntrys_` | - | - |
| shopify | Shopify access token (shpat/shpss/shpca) | `shpat_` | - | - |
| slack | Slack app-level token | `xapp-` | - | - |
| slack | Slack bot token | `xoxb-` | - | yes |
| slack | Slack incoming webhook URL | `https:// hooks.sl ack.com/ services /` | - | - |
| slack | Slack user token | `xoxp-` | - | yes |
| square | Square access token | `sq0atp-` | - | - |
| stripe | Stripe publishable key | `pk_live_` | - | - |
| stripe | Stripe restricted API key | `rk_live_` | - | yes |
| stripe | Stripe secret API key | `sk_live_` | - | yes |
| telegram | Telegram bot token | `(context)` | - | - |
| together | Together AI API key | `together_` | - | - |
| twilio | Twilio API key (SID) | `SK` | - | yes |
| xai | xAI (Grok) API key | `xai-` | - | - |
<!-- /COVERAGE -->

## Threat model / non-goals

- No hosted paste-your-key service.
- No verification of keys you don't own.
- No bulk validation above 10/run, ever, without an explicit flag that says
  you understand that bulk checking is credential stuffing's signature.
- No key cracking, no training-data extraction probes.
- Fingerprinting probes are benign-b y-constr uction behavioural suites.

## License

Apache-2.0. See PLAN.md for the full roadmap (rotation-impact analysis,
signed attestation, rule-pack repo, WASM page, fingerprint reference corpus).
