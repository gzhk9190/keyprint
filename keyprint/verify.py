"""Authorized verification of keys you own.

Hard gates, enforced in code:
- requires an explicit --authorized-owner attestation;
- refuses to run without it (attribution alone is always available offline);
- refuses batch verification above a hard cap without --i-know-this-is-bulk;
- every network call is appended to a local audit log (no secrets in it).

Each spec declares cost and side effects BEFORE the call is printed and made.
Liveness taxonomy: valid / revoked / invalid / expired / quota-exhausted /
ip-restricted / rate-limited / error. Distinguishing 'revoked' from
'valid-but-blocked' removes the most common false negative in this class.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

AUDIT_LOG = Path.home() / ".keyprint" / "audit.jsonl"
HARD_BATCH_CAP = 10


@dataclass
class Spec:
    provider: str
    method: str
    url: str
    headers: dict          # values may use {key}
    body: str | None = None
    cost: str = "free"
    audit_visible: str = "yes - the call appears in provider logs"
    may_alert: str = "no"
    notes: str = ""
    parse_identity: str = ""  # json path list for identity fields
    parse_scopes_header: str | None = None

    def describe(self) -> str:
        return (f"{self.method} {self.url}\n"
                f"  cost: {self.cost} | audit-visible: {self.audit_visible} | may-alert: {self.may_alert}\n"
                f"  notes: {self.notes}")


def _h(auth: str, extra: dict | None = None) -> dict:
    h = {"User-Agent": "keyprint/0.1 (offline attribution tool; authorized verification)"}
    if auth:
        h.update(extra or {})
    return h


SPECS: dict[str, Spec] = {
    "github": Spec(
        provider="github", method="GET", url="https://api.github.com/user",
        headers={"Authorization": "Bearer {key}", "Accept": "application/vnd.github+json"},
        cost="free", audit_visible="yes - appears in GitHub audit logs of the account",
        may_alert="possible - GitHub may notify the account holder of unusual access",
        parse_identity=["login", "id", "type"],
        parse_scopes_header="X-OAuth-Scopes",
    ),
    "openai": Spec(
        provider="openai", method="GET", url="https://api.openai.com/v1/models",
        headers={"Authorization": "Bearer {key}"},
        cost="free", audit_visible="yes",
        may_alert="possible on repeated failures",
        parse_identity=["object"],
    ),
    "anthropic": Spec(
        provider="anthropic", method="GET", url="https://api.anthropic.com/v1/models",
        headers={"x-api-key": "{key}", "anthropic-version": "2023-06-01"},
        cost="free", audit_visible="yes",
        may_alert="no",
    ),
    "stripe": Spec(
        provider="stripe", method="GET", url="https://api.stripe.com/v1/balance",
        headers={"Authorization": "Bearer {key}"},
        cost="free", audit_visible="yes - key usage is logged in the Stripe dashboard",
        may_alert="yes - Stripe may email the account owner on new key usage",
        parse_identity=["object"],
    ),
    "slack": Spec(
        provider="slack", method="POST", url="https://slack.com/api/auth.test",
        headers={"Authorization": "Bearer {key}", "Content-Type": "application/x-www-form-urlencoded"},
        body="", cost="free", audit_visible="yes",
        parse_identity=["team", "user", "bot_id"],
    ),
    "google": Spec(
        provider="google", method="GET",
        url="https://www.googleapis.com/oauth2/v1/tokeninfo?access_token={key}",
        headers={}, cost="free", audit_visible="no (tokeninfo endpoint)",
        parse_identity=["aud", "scope", "expires_in"],
    ),
    "huggingface": Spec(
        provider="huggingface", method="GET", url="https://huggingface.co/api/whoami-v2",
        headers={"Authorization": "Bearer {key}"},
        cost="free", audit_visible="yes", parse_identity=["name", "type"],
    ),
    "twilio": Spec(
        provider="twilio", method="GET", url="https://api.twilio.com/2010-04-01/Accounts.json",
        headers={"Authorization": "Basic {basic}"},
        cost="free", audit_visible="yes", parse_identity=["sid", "friendly_name"],
    ),
}


def classify_liveness(status: int, body: str, provider: str) -> tuple[str, str]:
    """(liveness, human note)."""
    if status == 200:
        return "valid", "credential accepted"
    if status == 401:
        return "revoked-or-invalid", "rejected by provider - revoked, malformed, or wrong secret"
    if status == 403:
        low = body.lower()
        if "quota" in low or "billing" in low or "limit" in low:
            return "quota-exhausted", "identity accepted but blocked by quota/billing"
        if "ip" in low or "region" in low or "not allowed" in low:
            return "ip-restricted", "identity accepted but blocked by IP/region policy"
        return "forbidden", "authenticated identity lacks permission (key may still be live)"
    if status == 429:
        return "rate-limited", "rate limited - identity may be valid; retry later"
    if status == 410:
        return "expired", "resource gone"
    if status in (301, 302):
        return "error", "unexpected redirect"
    return "error", f"HTTP {status}"


class VerifyResult:
    def __init__(self, provider: str, liveness: str, note: str, status: int,
                 identity: dict, scopes: str | None, spec: Spec):
        self.provider = provider
        self.liveness = liveness
        self.note = note
        self.status = status
        self.identity = identity
        self.scopes = scopes
        self.spec = spec

    def render(self, key_hint: str) -> str:
        lines = [f"{self.provider}: {self.liveness} ({self.note})", f"  HTTP {self.status}, key {key_hint}"]
        if self.identity:
            for k, v in self.identity.items():
                lines.append(f"  identity.{k}: {v}")
        if self.scopes is not None:
            lines.append(f"  scopes: {self.scopes or '(none)'}")
        return "\n".join(lines)


def verify_key(provider: str, key: str, *, basic: str | None = None,
               timeout: int = 15) -> VerifyResult:
    if provider not in SPECS:
        raise KeyError(f"no verification spec for provider '{provider}' "
                       f"(available: {', '.join(sorted(SPECS))})")
    spec = SPECS[provider]
    headers = {k: v.replace("{key}", key).replace("{basic}", basic or "")
               for k, v in spec.headers.items()}
    data = spec.body.encode() if spec.body is not None else None
    req = urllib.request.Request(spec.url, headers=headers, data=data, method=spec.method)
    status, body = 0, ""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, body = resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as e:
        _audit(spec, None, note=f"network error: {e}")
        raise ConnectionError(f"network error calling {spec.url}: {e}") from e

    identity: dict = {}
    try:
        payload = json.loads(body)
        for path in [p for p in spec.parse_identity.split(",") if p]:
            if isinstance(payload, dict) and path.strip() in payload:
                identity[path.strip()] = payload[path.strip()]
    except _json.JSONDecodeError:
        pass
    scopes = None
    if spec.parse_scopes_header:
        # urlopen hides response headers on HTTPError; capture what we can
        try:
            with urllib.request.urlopen(urllib.request.Request(spec.url, headers=headers, method=spec.method), timeout=timeout) as resp:
                scopes = resp.headers.get(spec.parse_scopes_header)
        except urllib.error.HTTPError as e:
            scopes = e.headers.get(spec.parse_scopes_header)
        except (urllib.error.URLError, OSError):
            scopes = None
    liveness, note = classify_liveness(status, body, provider)
    _audit(spec, status)
    return VerifyResult(provider, liveness, note, status, identity, scopes, spec)


def _audit(spec: Spec, status: int | None, note: str | None = None) -> None:
    """Local-only, secret-free audit trail of every network call."""
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "provider": spec.provider,
        "method": spec.method,
        "url": spec.url.split("?")[0],
        "status": status,
        "note": note,
    }
    with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
        fh.write(_json.dumps(entry) + "\n")


def ownership_gate(count: int, owner: str | None, assume_yes: bool, bulk_flag: bool) -> None:
    if not owner:
        sys.stderr.write(
            "refusing to verify: no ownership attestation.\n"
            "  Verification calls provider endpoints with the key. That is only\n"
            "  legitimate for a key YOU own or are authorized to test.\n"
            "  Pass --authorized-owner <you@example.com> to attest ownership.\n"
            "  Offline attribution (explain/scan) needs no gate and works on any string.\n")
        sys.exit(2)
    if count > HARD_BATCH_CAP and not bulk_flag:
        sys.stderr.write(
            f"refusing to verify {count} keys: bulk validation above {HARD_BATCH_CAP}\n"
            "  requires --i-know-this-is-bulk. Bulk credential checking is the\n"
            "  signature of credential-stuffing; this tool does not enable it silently.\n")
        sys.exit(2)
    if not assume_yes:
        sys.stderr.write(
            f"attested owner: {owner}\n"
            f"keys to verify: {count}\n"
            "Each call is read-only but audit-visible; details are printed per provider.\n"
            "Proceed? [y/N] ")
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            sys.stderr.write("aborted by user.\n")
            sys.exit(1)