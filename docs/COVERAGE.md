# Rule coverage

`53` provider rules bundled with v0.1. Checksum = format carries a checksum the
engine validates (near-decisive evidence). Verifiable = an authorized read-only
liveness/identity check exists (`keyprint verify`).

| Provider | Credential | Prefix | Checksum | Verifiable |
|---|---|---|---|---|
| anthropic | Anthropic API key | `sk-ant-` | — | ✅ |
| aws | AWS access key ID | `AKIA` | — | ✅ |
| aws | AWS secret access key | `(context)` | — | ✅ |
| azure | Azure storage account connection string | `(context)` | — | — |
| braintree | PayPal Braintree access token | `access_token$` | — | — |
| cloudflare | Cloudflare API token (scoped) | `(context)` | — | — |
| cloudflare | Cloudflare Global API key | `(context)` | — | — |
| cohere | Cohere API key | `(context)` | — | — |
| database | MongoDB connection string with password | `(context)` | — | — |
| database | PostgreSQL connection string with password | `(context)` | — | — |
| datadog | Datadog API key | `(context)` | — | — |
| deepseek | DeepSeek API key | `(context)` | — | — |
| digitalocean | DigitalOcean personal access token | `dop_v1_` | — | — |
| discord | Discord bot token | `(context)` | ✅ discord | — |
| figma | Figma personal access token | `figd_` | — | — |
| fireworks | Fireworks AI API key | `fw_` | — | — |
| generic-crypto | PGP private key block | `-----BEGIN PGP PRIVATE KEY` | — | — |
| generic-crypto | SSH private key | `-----BEGIN OPENSSH PRIVATE KEY` | — | — |
| generic-jwt | JSON Web Token | `(context)` | ✅ jwt | — |
| github | GitHub personal access token (fine-grained) | `github_pat_` | — | ✅ |
| github | GitHub token (classic) | `ghp_` | ✅ github | ✅ |
| gitlab | GitLab OAuth application secret / token | `gloas-` | — | — |
| gitlab | GitLab personal access token | `glpat-` | — | — |
| google | GCP service account private key (JSON) | `(context)` | — | — |
| google | Google API key (AIza) | `AIza` | — | ✅ |
| google | Google OAuth2 token (ya29. / AQ. access, 1// refresh) | `ya29.` | — | — |
| groq | Groq API key | `gsk_` | — | — |
| huggingface | Hugging Face access token | `hf_` | — | ✅ |
| linear | Linear API key | `lin_` | — | — |
| mailgun | Mailgun API key | `(context)` | — | — |
| mistral | Mistral AI API key | `(context)` | — | — |
| notion | Notion integration token | `secret_` | — | — |
| npm | npm access token | `npm_` | — | — |
| openai | OpenAI API key (legacy) | `sk-` | — | ✅ |
| openai | OpenAI project API key | `sk-proj-` | — | ✅ |
| openrouter | OpenRouter API key | `sk-or-` | — | — |
| perplexity | Perplexity API key | `pplx-` | — | — |
| pypi | PyPI upload token | `pypi-` | — | — |
| sendgrid | SendGrid API key | `SG.` | — | — |
| sentry | Sentry auth token | `sntrys_` | — | — |
| shopify | Shopify access token (shpat/shpss/shpca) | `shpat_` | — | — |
| slack | Slack app-level token | `xapp-` | — | — |
| slack | Slack bot token | `xoxb-` | — | ✅ |
| slack | Slack incoming webhook URL | `https://hooks.slack.com/services/` | — | — |
| slack | Slack user token | `xoxp-` | — | ✅ |
| square | Square access token | `sq0atp-` | — | — |
| stripe | Stripe publishable key | `pk_live_` | — | — |
| stripe | Stripe restricted API key | `rk_live_` | — | ✅ |
| stripe | Stripe secret API key | `sk_live_` | — | ✅ |
| telegram | Telegram bot token | `(context)` | — | — |
| together | Together AI API key | `together_` | — | — |
| twilio | Twilio API key (SID) | `SK` | — | ✅ |
| xai | xAI (Grok) API key | `xai-` | — | — |
