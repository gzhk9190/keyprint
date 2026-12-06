"""Rotation-impact analysis — the pre-revocation runbook.

Revoking a key without knowing its consumers is how you take prod down at
2 a.m. This module answers: before I rotate this key, what breaks?

Pipeline:
  finding (provider + key) -> var names from rule context
  -> scan the tree for (a) the secret itself, (b) every consumer of those
     names across .env files, source code, CI workflows, Dockerfiles,
     Terraform, k8s manifests
  -> classify each hit: DEFINITION / CODE / CI / DOCKER / TERRAFORM / K8S
  -> ordered runbook: revoke -> update definitions -> update consumers ->
     redeploy -> verify.

Everything offline; the key never appears in output (redacted).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .engine import Finding
from .redact import redact_inline
from .scanner import iter_files

BOLDC = "[1m"
REDC = "[31m"
YELLOWC = "[33m"
GREENC = "[32m"
DIMS = "[2m"
DIMC = "[2m"

SKIP_SUFFIX = {".png", ".jpg", ".gif", ".pdf", ".zip", ".gz", ".exe", ".dll", ".ico"}

# env-var naming variants a single logical secret can live under
_NAME_VARIANTS = {
    "GITHUB_TOKEN": ["GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT", "GH_PAT"],
    "GH_TOKEN": ["GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT"],
    "OPENAI_API_KEY": ["OPENAI_API_KEY", "OPENAI_TOKEN"],
    "ANTHROPIC_API_KEY": ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
    "AWS_SECRET_ACCESS_KEY": ["AWS_SECRET_ACCESS_KEY"],
    "AWS_ACCESS_KEY_ID": ["AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY"],
    "STRIPE_SECRET_KEY": ["STRIPE_SECRET_KEY", "STRIPE_API_KEY"],
    "STRIPE_API_KEY": ["STRIPE_SECRET_KEY", "STRIPE_API_KEY"],
    "SLACK_BOT_TOKEN": ["SLACK_BOT_TOKEN", "SLACK_TOKEN", "SLACK_BOT_TOKEN_LEGACY"],
    "SLACK_TOKEN": ["SLACK_TOKEN", "SLACK_BOT_TOKEN"],
}

# provider-specific revocation runbooks; generic fallback at the end
PROVIDER_RUNBOOKS: dict[str, list[str]] = {
    "github": [
        "GitHub -> Settings -> Developer settings -> Personal access tokens",
        "Delete the leaked token (do NOT regenerate it - regenerate keeps the identity)",
        "If the token was used by CI: update org/repo secrets, then re-run the workflows",
        "Check Settings -> Security log for usage you do not recognize",
        "If it was an org token: audit repos accessed and check for new deploy keys/webhooks",
    ],
    "aws": [
        "IAM -> Users (or Roles) -> Security credentials -> find the access key",
        "Phase 1: DEACTIVATE the key (not delete) - watch CloudTrail for failed calls for 24h",
        "Create a replacement key pair, distribute it, re-activate services",
        "Phase 2: DELETE the old key only after confirming zero usage",
        "Check CloudTrail for unauthorized API calls made with the leaked key",
    ],
    "openai": [
        "platform.openai.com -> API keys -> create replacement key first",
        "Update all consumers to the new key, confirm they work",
        "Revoke the leaked key",
        "Review Dashboard -> Usage for spend you did not cause; set a hard limit",
    ],
    "anthropic": [
        "console.anthropic.com -> Settings -> API keys -> create replacement first",
        "Update all consumers, confirm they work, then revoke the leaked key",
        "Review usage/spend in the console for unexpected activity",
    ],
    "stripe": [
        "Dashboard -> Developers -> API keys -> 'Roll' the secret key",
        "Stripe shows the old key briefly - update consumers immediately",
        "Review Dashboard -> Logs and Payments for charges you did not make",
        "Check for webhooks added by an attacker (Developers -> Webhooks)",
    ],
    "slack": [
        "api.slack.com/apps -> your app -> OAuth & Permissions -> reinstall or rotate",
        "For user tokens: revoke via the app's token rotation or sign the user out of all sessions",
        "Review the app's activity in the workspace audit logs",
    ],
    "google": [
        "console.cloud.google.com -> APIs & Services -> Credentials",
        "For AIza keys: replace key, then delete the leaked one (key restrictions help: API + referrer/IP)",
        "For OAuth tokens (AQ./ya29.): they expire on their own, but revoke the underlying grant at myaccount.google.com/permissions",
        "For refresh tokens (1//): revoke at myaccount.google.com/permissions or via oauth2.revoke",
        "Enable API key rotation policy and check Cloud Audit Logs for abuse",
    ],
    "npm": [
        "npmjs.com -> settings -> Access Tokens -> delete the leaked token",
        "CRITICAL: check npm packages for unauthorized versions published with it",
        "If a package was tampered with: unpublish/depublish the bad version and notify dependents",
    ],
    "telegram": [
        "Message @BotFather -> /revoke -> the old token dies immediately and cannot be recovered",
        "Update the bot's deployment with the new token",
        "Review bot message history for unauthorized sends",
    ],
    "sendgrid": [
        "app.sendgrid.com -> Settings -> API keys -> delete leaked key (create replacement first)",
        "Review Activity feed for phishing mail sent from your domain - this is the common abuse",
        "Check domain reputation/SPAM listings after mail-abuse incidents",
    ],
    "twilio": [
        "console.twilio.com -> Account -> API keys -> delete the key",
        "Review usage records for SMS/voice abuse (premium toll fraud is common)",
    ],
    "cloudflare": [
        "dash.cloudflare.com -> My Profile -> API Tokens -> roll/delete",
        "For the Global API key: rotating it logs out every API integration you own - plan for it",
        "Review audit log for zone/DNS changes made with the key",
    ],
}

GENERIC_RUNBOOK = [
    "Create a replacement credential first (zero-downtime rotation)",
    "Update every consumer listed below, confirm they work",
    "Revoke the leaked credential at the provider console",
    "Review provider-side logs for unauthorized use during the exposure window",
]


@dataclass
class Consumer:
    file: str
    line: int
    kind: str  # definition | code | ci | docker | terraform | k8s | secret-literal
    snippet: str

    def render(self) -> str:
        snip = self.snippet.strip()
        if len(snip) > 90:
            snip = snip[:87] + "..."
        return f"  {self.file}:{self.line}  [{self.kind}]  {snip}"


@dataclass
class RotationPlan:
    key_hint: str
    provider: str
    rule_id: str
    var_names: list[str]
    consumers: list[Consumer] = field(default_factory=list)
    literal_hits: int = 0

    def runbook(self) -> list[str]:
        base = PROVIDER_RUNBOOKS.get(self.provider, GENERIC_RUNBOOK)
        return list(base)

    def to_dict(self) -> dict:
        return {
            "key": self.key_hint,
            "provider": self.provider,
            "rule": self.rule_id,
            "var_names": self.var_names,
            "literal_hits": self.literal_hits,
            "consumers": [c.__dict__ for c in self.consumers],
            "runbook": self.runbook(),
        }


_PATTERNS = [
    # (kind, regex)
    ("code", re.compile(r"process\.env\.([A-Z_0-9]+)")),
    ("code", re.compile(r"os\.environ(?:\.get)?[\[(]\s*[\"']([A-Z_0-9]+)")),
    ("code", re.compile(r"os\.getenv[\[(]\s*[\"']([A-Z_0-9]+)")),
    ("code", re.compile(r"Environment\.GetEnvironmentVariable\(\s*\"([A-Z_0-9]+)")),
    ("code", re.compile(r"System\.getenv\(\s*\"([A-Z_0-9]+)")),
    ("ci", re.compile(r"\$\{\{\s*secrets\.([A-Z_0-9]+)\s*\}\}")),
    ("ci", re.compile(r"\$([A-Z_0-9]{4,})\b")),
    ("docker", re.compile(r"^\s*(?:ENV|ARG)\s+([A-Z_0-9]+)")),
    ("definition", re.compile(r"^\s*(?:export\s+)?([A-Z_][A-Z_0-9]{2,})\s*[:=]")),
    ("definition", re.compile(r"^\s*([A-Z_][A-Z_0-9]{2,})\s*:\s*\S")) ,
    ("k8s", re.compile(r"secretKeyRef:\s*\n?\s*name:\s*(\S+)")),
    ("terraform", re.compile(r"(?:variable|api_key|token|secret)\s*=\s*\"?([A-Za-z_0-9]+)")),
]


def _classify_line(line: str, names: list[str]) -> tuple[str, str] | None:
    upper = line.upper()
    hit_name = next((n for n in names if n in upper), None)
    if not hit_name:
        return None
    for kind, rx in _PATTERNS:
        m = rx.search(line)
        if m and (m.group(1).upper() in names or kind in ("ci", "docker", "k8s", "terraform")):
            return kind, line
    # name mentioned but no structural pattern: weak reference
    return "code", line


def scan_consumers(tree: str, var_names: list[str], token: str, redacted: str) -> tuple[list[Consumer], int]:
    consumers: list[Consumer] = []
    literal_hits = 0
    for f in iter_files([tree]):
        if f.suffix.lower() in SKIP_SUFFIX:
            continue
        try:
            if f.stat().st_size > 2 * 1024 * 1024:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(f)
        for i, line in enumerate(text.splitlines(), 1):
            if token and token in line:
                literal_hits += 1
                consumers.append(Consumer(rel, i, "secret-literal", redacted + " (literal!)"))
                continue
            hit = _classify_line(line, var_names)
            if hit:
                consumers.append(Consumer(rel, i, hit[0], line))
    return consumers, literal_hits


def build_plan(finding: Finding, tree: str) -> RotationPlan:
    rule = finding.rule
    base_names = list(rule.context) if rule else []
    env_names = []
    for n in base_names:
        n = n.strip()
        if " " in n or ":" in n:  # things like "Authorization: Bearer ghp_" are not var names
            head = n.split(":")[0].strip()
            if head and head.upper() == head:
                env_names.append(head)
            continue
        env_names.append(n)
    variants: list[str] = []
    for n in env_names:
        for v in _NAME_VARIANTS.get(n, [n]):
            if v not in variants:
                variants.append(v)
    consumers, literal_hits = scan_consumers(tree, variants, finding.token, finding.redacted)
    return RotationPlan(
        key_hint=finding.redacted,
        provider=rule.provider if rule else "unknown",
        rule_id=rule.id if rule else "?",
        var_names=variants,
        consumers=consumers,
        literal_hits=literal_hits,
    )


def render_plan(plan: RotationPlan, colorize=lambda s, *c: s) -> str:
    B, R, Y, C, G, D, M = ("\033[1m", "\033[31m", "\033[33m", "\033[36m", "\033[32m", "\033[2m", "\033[35m")
    def dim(s): return colorize(s, D)
    lines = [
        colorize(f"rotation plan: {plan.key_hint}  {plan.provider} ({plan.rule_id})", B),
        dim(f"  identity in the wild: {', '.join(plan.var_names) or '(none)'}"),
        "",
        colorize("  1. REVOKE at the provider", R),
    ]
    for step in plan.runbook():
        lines.append(dim(f"     - {step}"))
    if plan.consumers:
        by_kind: dict[str, list[Consumer]] = {}
        for c in plan.consumers:
            by_kind.setdefault(c.kind, []).append(c)
        order = ["secret-literal", "definition", "ci", "docker", "k8s", "terraform", "code"]
        titles = {
            "secret-literal": "2. PURGE the literal secret from these files (it is committed!)",
            "definition": "3. UPDATE definitions (env files, config) to the replacement",
            "ci": "4. UPDATE CI pipelines (also fix org/repo secrets, not just files)",
            "docker": "5. UPDATE Dockerfiles / compose",
            "k8s": "6. UPDATE k8s Secrets, then rollout restart the workloads",
            "terraform": "7. UPDATE Terraform variables and re-apply",
            "code": "8. VERIFY code readers pick up the new credential",
        }
        for kind in order:
            group = by_kind.get(kind)
            if not group:
                continue
            step_no = {"secret-literal": 2, "definition": 3, "ci": 4, "docker": 5,
                       "k8s": 6, "terraform": 7, "code": 8}[kind]
            lines.append("")
            lines.append(colorize(f"  {titles[kind]}", YELLOWC if kind != "secret-literal" else REDC))
            for c in group[:15]:
                lines.append(dim(c.render()))
            if len(group) > 15:
                lines.append(dim(f"     ... and {len(group) - 15} more"))
    else:
        lines.append("")
        lines.append(dim("  2. No consumers found in this tree - the key may be used outside this repo."))
    if plan.literal_hits:
        lines.append("")
        lines.append(colorize(f"  WARNING: secret appears as a literal {plan.literal_hits} time(s) in the tree.", R))
        lines.append(dim("     After rotation, purge git history too: git filter-repo --replace-text"))
    return "\n".join(lines)


def plan_from_json_report(path: str, tree: str) -> list[RotationPlan]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    from .engine import default_engine
    engine = default_engine()
    plans = []
    for f in doc.get("findings", []):
        if not f.get("rule"):
            continue
        rule = next((r for r in engine.rules if r.id == f["rule"]), None)
        if not rule:
            continue
        fake = Finding(token="", rule=rule, provider=rule.provider, title=rule.title,
                       confidence=f.get("confidence", ""), score=None, evidence=[],
                       line_number=f.get("line", 0), column=0, file=f.get("file", ""))
        # re-derive var names; the literal token is not needed for consumer scan
        plan = build_plan(fake, tree)
        plans.append(plan)
    return plans