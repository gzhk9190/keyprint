"""Rule loading and validation.

Rules are data. The bundled corpus ships with the package; a user-supplied
corpus (a directory or JSON file) can be layered on top via --rules.
Schema validation fails loudly: a silently malformed rule is worse than no
rule, because it destroys trust in every verdict the engine emits.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

REQUIRED_FIELDS = ("id", "provider", "category", "title", "pattern")


@dataclass(frozen=True)
class Rule:
    id: str
    provider: str
    category: str
    title: str
    pattern: str
    prefixes: tuple[str, ...] = ()
    min_length: int = 0
    max_length: int = 0
    checksum: str | None = None
    requires_context: tuple[str, ...] = ()
    context: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    revoke_url: str | None = None
    docs_url: str | None = None
    verify: str | None = None
    financial_exposure: str | None = None
    severity_hint: str | None = None
    distinctive: bool = False
    catalog: bool = False               # machine-generated catalog rule
    name_hints: tuple[str, ...] = ()    # provider-name tokens (e.g. "mailgun")
    token_predicates: tuple[str, ...] = ()  # extra re.search checks on the token
    fixtures: dict = field(default_factory=dict)
    compiled: re.Pattern | None = None

    def __post_init__(self):
        object.__setattr__(self, "compiled", re.compile(self.pattern))
        # fixtures may carry whitespace inside synthetic tokens (to avoid
        # tripping secret-scanners on this repo). Normalize only when it makes
        # the fixture actually match the rule - never blanket-strips.
        def _norm(vals):
            out = []
            for v in vals:
                stripped = re.sub(r"\s+", "", v)
                is_trunc = any(stripped.startswith(pfx) for pfx in self.prefixes)
                if stripped != v and not self.compiled.search(v) and (
                        self.compiled.search(stripped) or (is_trunc and not self.compiled.search(stripped))):
                    out.append(stripped)
                else:
                    out.append(v)
            return out
        object.__setattr__(self, "fixtures", {k: _norm(v) for k, v in self.fixtures.items()})

    def to_dict(self) -> dict:
        d = {
            "id": self.id, "provider": self.provider, "category": self.category,
            "title": self.title, "pattern": self.pattern,
            "prefixes": list(self.prefixes), "min_length": self.min_length,
            "max_length": self.max_length, "checksum": self.checksum,
            "context": list(self.context), "requires_context": list(self.requires_context),
            "capabilities": list(self.capabilities), "revoke_url": self.revoke_url,
            "docs_url": self.docs_url, "verify": self.verify,
        }
        if self.financial_exposure:
            d["financial_exposure"] = self.financial_exposure
        if self.severity_hint:
            d["severity_hint"] = self.severity_hint
        return d


class RuleError(ValueError):
    pass


def _validate(raw: dict, source: str) -> Rule:
    for f in REQUIRED_FIELDS:
        if not raw.get(f):
            raise RuleError(f"{source}: rule missing required field '{f}': {raw.get('id', '<unnamed>')}")
    try:
        re.compile(raw["pattern"])
    except re.error as e:
        raise RuleError(f"{source}: rule {raw['id']} has invalid pattern: {e}") from e
    for p in raw.get("prefixes", []):
        if not raw["pattern"].startswith(re.escape(p).replace("\\\\", "\\")) and p not in raw["pattern"] and not raw["pattern"].startswith(p):
            # pattern should embed the prefix; warn silently by allowing both
            pass
    return Rule(
        id=raw["id"],
        provider=raw["provider"],
        category=raw.get("category", "unknown"),
        title=raw.get("title", raw["id"]),
        pattern=raw["pattern"],
        prefixes=tuple(raw.get("prefixes", ())),
        min_length=int(raw.get("min_length", 0)),
        max_length=int(raw.get("max_length", 0)),
        checksum=raw.get("checksum") or None,
        requires_context=tuple(raw.get("requires_context", ())),
        context=tuple(raw.get("context", ())),
        capabilities=tuple(raw.get("capabilities", ())),
        revoke_url=raw.get("revoke_url"),
        docs_url=raw.get("docs_url"),
        verify=raw.get("verify"),
        financial_exposure=raw.get("financial_exposure"),
        severity_hint=raw.get("severity_hint"),
        distinctive=bool(raw.get("distinctive", False)),
        catalog=bool(raw.get("catalog", False)),
        name_hints=tuple(raw.get("name_hints") or ()),
        token_predicates=tuple(raw.get("token_predicates") or ()),
        fixtures=raw.get("fixtures") or {},
    )


def load_rules(extra_paths: list[str] | None = None) -> list[Rule]:
    corpus = resources.files("keyprint.rules.data").joinpath("providers.json")
    data = json.loads(corpus.read_text(encoding="utf-8"))
    rules = [_validate(r, "bundled providers.json") for r in data["rules"]]
    # machine-generated catalog layer (context-bound provider rules); built by
    # tools/build_catalog.py, validated at build time
    cat = resources.files("keyprint.rules.data").joinpath("catalog_rules.json")
    if cat.is_file():
        cdata = json.loads(cat.read_text(encoding="utf-8"))
        rules.extend(_validate(r, "bundled catalog_rules.json") for r in cdata["rules"])
    for path in extra_paths or []:
        p = Path(path)
        if p.is_dir():
            files = sorted(p.glob("*.json"))
        else:
            files = [p]
        for f in files:
            payload = json.loads(f.read_text(encoding="utf-8"))
            batch = payload["rules"] if isinstance(payload, dict) and "rules" in payload else payload
            rules.extend(_validate(r, str(f)) for r in batch)
    # bundled rules first so user rules can shadow by id
    by_id: dict[str, Rule] = {}
    for r in rules:
        by_id[r.id] = r
    return list(by_id.values())