"""Rule export to scanners people already run.

keyprint as upstream: one rule corpus, four export formats. Every export
carries provenance in its description field so downstream users know the
rules came from (and can update from) keyprint.
"""

from __future__ import annotations

import json
import re


def _clean(pattern: str) -> str:
    # gitleaks wants an anchor-free pattern that matches the secret substring;
    # our patterns are already substring-friendly (they do not use ^ $).
    return pattern


def export_rules(rules, fmt: str) -> str:
    if fmt == "keyprint":
        return json.dumps({"schema_version": 1,
                           "rules": [r.to_dict() for r in rules]}, indent=2)
    if fmt == "gitleaks":
        out = [{"id": r.id,
                "description": f"{r.title} (keyprint:{r.id})",
                "regex": _clean(r.pattern),
                "keywords": list(r.prefixes),
                "tags": [r.provider, r.category, "keyprint"]}
               for r in rules]
        return json.dumps(out, indent=2)
    if fmt == "trufflehog":
        out = []
        for r in rules:
            if not r.verify:
                continue
            out.append({"name": f"keyprint-{r.id}",
                        "verification_endpoint": r.verify,
                        "regex": {"pattern": _clean(r.pattern)},
                        "keywords": list(r.prefixes),
                        "note": "verification handled by keyprint specs"})
        return json.dumps(out, indent=2)
    if fmt == "semgrep":
        rules_out = []
        for r in rules:
            if not r.prefixes:
                continue
            prefix = re.escape(r.prefixes[0])
            rules_out.append({
                "id": f"keyprint.{r.id}",
                "patterns": [{"pattern-regex": _clean(r.pattern)}],
                "message": f"{r.title} - potential {r.provider} secret",
                "languages": ["generic"],
                "severity": "ERROR",
                "metadata": {"provider": r.provider, "source": "keyprint"},
            })
        return json.dumps({"rules": rules_out}, indent=2)
    if fmt == "nuclei":
        tmpl = []
        for r in rules:
            if not r.prefixes:
                continue
            tmpl.append(f"""id: {r.id}
info:
  name: {r.title}
  author: keyprint
  severity: high
  tags: keyprint,{r.provider}
  metadata:
    provenance: keyprint-rules
file:
  extensions:
    - all
  extractors:
    - type: regex
      name: {r.id}
      regex:
        - "{_clean(r.pattern)}" """)
        return "\n---\n".join(tmpl)
    raise ValueError(f"unknown export format: {fmt}")