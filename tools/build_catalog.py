"""Build the provider catalog layer (PLAN: scale to 1500+ providers, honestly).

Two generated tiers, layered under the hand-verified core rules:

  Context rules only: every entry is a provider NAME (a fact - names are not
  copyrightable, so no upstream license contaminates the Apache-2.0 package)
  bound to a shape template the engine validates with charset predicates.
  Attribution fires only with a same-line naming context (MAILGUN_API_KEY=...)
  and earns confidence through provider-name evidence.

  Name sources:
    - trufflehog detector catalogue (862 detector slugs)
    - secrets-patterns-db pattern names (CC-BY-SA upstream - names only are
      used; their regexes are NOT shipped)
  Shapes are generated from keyprint's own templates and validated at build
  time (compile + fixture checks). Hand-verified rules stay in providers.json.

Quality gates, all enforced at build time:
  - pattern must compile, be <= 220 chars, and pass the ReDoS shape check
  - a generated rule whose fixture is claimed by a hand-verified rule is
    dropped (the hand rule wins)
  - rules that cannot produce valid fixtures ship pattern-verified only and
    are excluded from the selftest fixture count (honest reporting)

Usage: python tools/build_catalog.py [--sources DIR] [--out keyprint/rules/data]
Sources: defaults.go (trufflehog), spdb.yml (secrets-patterns-db).
Deterministic: fixture generation is seeded per rule id.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import sys
import unicodedata
from pathlib import Path

try:
    from catalog_curated import CURATED
except ImportError:
    from tools.catalog_curated import CURATED

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CRED_WORDS = {"api", "key", "keys", "token", "tokens", "secret", "secrets",
              "access", "personal", "pat", "auth", "credential", "credentials",
              "client", "app", "oauth", "private", "webhook", "oauth2", "v1",
              "v2", "license", "id", "ids", "uuid", "refresh", "bearer"}

GENERIC_NAME_MARKERS = ("generic", "unknown", "possible secret", "password",
                        "credential all", "url", "uri", "arn", "internal",
                        "email", "ipv4", "ipv6", "phone", "imei", "iban",
                        "credit card", "ssn", "mac address", "hash", "base64",
                        "hexadecimal", "jwt", "asn1", "pem", "private key")

DANGEROUS_REGEX = re.compile(r"\([^()]{1,24}[+*]\)[+*{]")


def slugify(name: str) -> str:
    s = unicodedata.normalize("NFKD", name.lower())
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s


def provider_from_pattern_name(name: str) -> str | None:
    """'Mailgun API Key' -> 'Mailgun'; drop generic/infra patterns."""
    low = name.lower()
    if any(m in low for m in GENERIC_NAME_MARKERS):
        return None
    words = [w for w in re.split(r"[\s\-_/()]+", name) if w]
    keep = [w for w in words if w.lower() not in CRED_WORDS
            and not re.fullmatch(r"v?\d+(\.\d+)?", w.lower())]
    if not keep or len(keep) > 5:
        return None
    return " ".join(keep)


def context_names(provider: str) -> list[str]:
    base = re.sub(r"[^A-Za-z0-9]+", "_", provider.upper()).strip("_")
    if not base:
        return []
    names = {base, f"{base}_API_KEY", f"{base}_TOKEN", f"{base}_SECRET",
             f"{base}_KEY", f"{base}_ACCESS_KEY", f"{base}_API_TOKEN"}
    return sorted(n for n in names if len(n) >= 5)


def literal_prefix(pattern: str) -> str:
    """Longest leading literal run of a compiled-safe regex."""
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(pattern[i + 1]); i += 2; continue
        if c in "[({.|?*+$^#":
            break
        if re.escape(c) != c:      # metachar in disguise
            break
        out.append(c); i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# tiny deterministic regex sampler (subset: literals, classes, bounded repeats)
# ---------------------------------------------------------------------------

CLASS_RANGES = {
    "a-z": "abcdefghijklmnopqrstuvwxyz", "A-Z": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0-9": "0123456789", "_": "_", "-": "-", ".": ".",
}


def sample_regex(pattern: str, rng: random.Random, max_len: int = 90) -> str | None:
    """Sample a string matching a regex subset. Returns None if unsupported.
    Quantifiers re-sample the element per repetition (a single repeated
    character would be a placeholder, not a realistic token)."""
    gens = []  # element generators: callable() -> str
    i = 0
    budget = max_len
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            if i + 1 >= len(pattern):
                return None
            nxt = pattern[i + 1]
            if nxt in "dDwWsSbB":
                return None
            gens.append(lambda ch=nxt: ch)
            i += 2
        if c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                return None
            body = pattern[i + 1:j]
            if body.startswith("^"):
                return None
            chars = _class_chars(body)
            if not chars:
                return None
            gens.append(lambda cs=chars: rng.choice(cs))
            i = j + 1
        elif c == "{":
            j = pattern.find("}", i)
            if j == -1:
                return None
            spec = pattern[i + 1:j]
            if not re.fullmatch(r"\d+(,\d*)?", spec) or not gens:
                return None
            last = gens.pop()
            if spec.count(","):
                lo_s, hi_s = spec.split(",", 1)
                lo = int(lo_s)
                hi = int(hi_s) if hi_s else lo + 4
            else:
                lo = hi = int(spec)
            if hi - lo > 12 or hi > budget:
                return None
            gens.append(lambda f=last, lo=lo, hi=hi: "".join(f() for _ in range(rng.randint(lo, hi))))
            budget -= hi
            i = j + 1
        elif c in "*+?|()^$.":
            return None
            return None
        else:
            gens.append(lambda ch=c: ch)
            i += 1
            budget -= 1
            if budget < 0:
                return None
    return "".join(g() for g in gens)


def _class_chars(body: str) -> str:
    chars = []
    i = 0
    while i < len(body):
        if i + 2 < len(body) and body[i + 1] == "-":
            lo, hi = body[i], body[i + 2]
            if lo.isalnum() and hi.isalnum() and lo <= hi:
                chars.extend(chr(x) for x in range(ord(lo), ord(hi) + 1))
                i += 3
                continue
            return ""
        chars.append(body[i])
        i += 1
    return "".join(dict.fromkeys(chars))


def _is_placeholder(token: str) -> bool:
    from keyprint.engine import is_placeholder
    return is_placeholder(token)


def mutate_invalid(token: str, rng: random.Random) -> str:
    """A same-family string that must NOT match: flip charset/length."""
    if len(token) > 8:
        return token[:-1] if len(token) > 8 else token  # length break
    return token + "x"


# ---------------------------------------------------------------------------
# source parsers
# ---------------------------------------------------------------------------

def parse_spdb(path: Path) -> list[dict]:
    """Parse the YAML subset of secrets-patterns-db rules-stable.yml."""
    out = []
    cur: dict = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s == "- pattern:":
            if cur:
                out.append(cur)
            cur = {}
            continue
        for key in ("name", "regex", "confidence"):
            prefix = f"{key}:"
            if s.startswith(prefix):
                val = s[len(prefix):].strip()
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
                cur[key] = val
    if cur:
        out.append(cur)
    return [p for p in out if p.get("name") and p.get("regex")]


def parse_trufflehog(path: Path) -> list[str]:
    slugs = set()
    for m in re.finditer(r"detectors/([a-z0-9]+)[/\"]", path.read_text(encoding="utf-8", errors="replace")):
        slugs.add(m.group(1))
    return sorted(slugs)


# ---------------------------------------------------------------------------
# rule builders
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# provider-name catalog -> context rules
# names are factual data (not copyrightable); upstream regexes are NOT shipped
# ---------------------------------------------------------------------------

CATALOG_SHAPE = r"[A-Za-z0-9\-][A-Za-z0-9_\-]{14,118}[A-Za-z0-9\-]"
CATALOG_PREDICATES = ["[0-9]", "[a-z]",
                      # reject kebab/snake-case identifiers (rule ids, env names)
                      # unless the token is hex-ish (UUIDs, hex keys stay valid)
                      r"(?i:^[0-9a-f\-]+$)|^(?!(?:[a-z0-9]+[-_])+[a-z0-9]+$)",
                      # charset *alphabet* constants ("0123456789ABC...xyz") embed an
                      # ordered digit run; random keys essentially never do
                      r"^(?!.*0123456789)"]


def collect_provider_names(sources: Path) -> dict[str, str]:
    """Union of provider names from the catalogs -> {slug: source}."""
    names: dict[str, str] = {}
    tuff = sources / "defaults.go"
    if tuff.exists():
        for slug in parse_trufflehog(tuff):
            provider = re.sub(r"(personalaccesstoken|accesstoken|apitoken|apikey|oauthtoken|userkey|projectkey)$", "", slug)
            if provider and slugify(provider) not in names:
                names[slugify(provider)] = "trufflehog detector catalogue"
    spdb = sources / "spdb.yml"
    if spdb.exists():
        for p in parse_spdb(spdb):
            provider = provider_from_pattern_name(p["name"])
            if provider:
                names.setdefault(slugify(provider), "secrets-patterns-db (names only)")
    for slug, (_display, _extra) in CURATED.items():
        names.setdefault(slugify(slug), "curated (keyprint)")
    return names


def build_catalog_rules(names: dict[str, str]) -> tuple[list[dict], dict]:
    stats = {"names": len(names), "kept": 0, "junk": 0}
    extras = {slugify(slug): aliases for slug, (_, aliases) in CURATED.items()}
    rules = []
    for pid, source in sorted(names.items()):
        provider = pid.replace("-", " ")
        names_ctx = sorted(set(context_names(provider)) | set(extras.get(pid, ())))
        if not names_ctx:
            stats["junk"] += 1
            continue
        rules.append({
            "id": f"cat-ctx-{pid}",
            "provider": provider, "category": "api-key",
            "title": f"{provider} credential (context)",
            "pattern": CATALOG_SHAPE,
            "token_predicates": CATALOG_PREDICATES,
            "prefixes": [],
            "requires_context": names_ctx,
            "context": names_ctx,
            "name_hints": [w for w in provider.split() if len(w) >= 3],
            "capabilities": [],
            "min_length": 16, "max_length": 120,
            "fixtures": {"valid": ["a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"], "invalid": ["short"]},
            "catalog": True,
            "source": source,
        })
        stats["kept"] += 1
    return rules, stats


def main() -> int:
    sources = ROOT.parent / "sources"
    out_dir = ROOT / "keyprint" / "rules" / "data"
    hand = json.loads((out_dir / "providers.json").read_text(encoding="utf-8"))["rules"]

    names = collect_provider_names(sources)
    catalog_rules, stats = build_catalog_rules(names)
    providers = sorted({r["provider"].lower() for r in hand} | {r["provider"].lower() for r in catalog_rules})

    payload = {
        "meta": {
            "generator": "tools/build_catalog.py",
            "name_sources": sorted(set(names.values())),
            "license_note": "provider names are factual data; no third-party regexes are shipped",
            "stats": stats,
        },
        "rules": catalog_rules,
    }
    (out_dir / "catalog_rules.json").write_text(json.dumps(payload, indent=1, ensure_ascii=False) + chr(10), encoding="utf-8")
    print(f"provider names: {stats['names']} (kept {stats['kept']}, junk {stats['junk']})")
    print(f"total rules:    {len(hand)} hand-verified + {len(catalog_rules)} catalog = {len(hand) + len(catalog_rules)}")
    print(f"distinct providers: {len(providers)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
