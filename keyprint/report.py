"""Report renderers: human text, JSON, SARIF 2.1.0, markdown."""

from __future__ import annotations

import json as _json
from datetime import datetime, timezone

from .engine import Finding
from . import style
from .style import BOLD, CYAN, DIM, GREEN, MAGENTA, YELLOW, paint

TIER_ORDER = {"certain": 0, "likely": 1, "possible": 2, "unknown": 3, "placeholder": 4}


def render_text(findings: list[Finding], show_secret: bool = False) -> str:
    if not findings:
        return "no findings."
    lines = []
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    for file, group in by_file.items():
        group.sort(key=lambda f: (f.line_number, TIER_ORDER.get(f.confidence, 9)))
        lines.append(paint(file, BOLD))
        for f in group:
            secret = f.token if show_secret else f.redacted
            tok_c, lbl_c = style.tier_colors(f.confidence)
            lines.append("  " + paint(f"L{f.line_number}:{f.column}", DIM) + "  " + paint(secret, tok_c))
            label = paint(f"{f.title}", lbl_c) + paint(f" ({f.confidence})", DIM)
            if f.placeholder:
                label += paint(" [PLACEHOLDER]", MAGENTA)
            lines.append("      " + label)
            if f.evidence:
                lines.append(paint(f"      evidence: {f.score.render_evidence()}", DIM))
            if f.alternatives:
                lines.append(paint(f"      also consistent with: {', '.join(f.alternatives)}", DIM))
            if f.capabilities():
                lines.append(paint("      capabilities: ", DIM) + paint("; ".join(f.capabilities()), YELLOW))
            if f.financial_exposure():
                lines.append(paint("      financial exposure: ", DIM) + paint(f.financial_exposure(), YELLOW))
            if f.revoke_url():
                lines.append(paint("      revoke: ", DIM) + paint(f.revoke_url(), GREEN))
            lines.append("")
    return "\n".join(lines)


def render_json(findings: list[Finding], show_secret: bool = False) -> str:
    doc = {
        "tool": "keyprint",
        "generated": datetime.now(timezone.utc).isoformat(),
        "count": len(findings),
        "findings": [f.to_dict(redact_secret=not show_secret) for f in findings],
    }
    return _json.dumps(doc, indent=2)


def render_sarif(findings: list[Finding], show_secret: bool = False) -> str:
    rules_meta = {}
    results = []
    for f in findings:
        if f.rule and f.rule.id not in rules_meta:
            rules_meta[f.rule.id] = {
                "id": f.rule.id,
                "name": f.rule.title,
                "shortDescription": {"text": f.rule.title},
                "fullDescription": {"text": f"{f.rule.provider} credential attribution"},
                "helpUri": f.rule.docs_url or "",
                "properties": {
                    "provider": f.rule.provider,
                    "category": f.rule.category,
                    "capabilities": list(f.rule.capabilities),
                    "revoke_url": f.rule.revoke_url or "",
                },
            }
        level = {"certain": "error", "likely": "error", "possible": "warning",
                 "unknown": "note", "placeholder": "none"}.get(f.confidence, "note")
        results.append({
            "ruleId": f.rule.id if f.rule else "KP0000-unknown-credential-shape",
            "level": level,
            "message": {"text": f"{f.title} ({f.confidence})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line_number, "startColumn": f.column},
                }
            }],
            "partialFingerprints": {"kp/v1": _fingerprint(f)},
            "properties": {"confidence": f.confidence, "evidence": [e.render() for e in f.evidence]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "keyprint", "version": "0.1.0",
                                "informationUri": "https://github.com/gzhk9190/keyprint",
                                "rules": list(rules_meta.values())}},
            "results": results,
        }],
    }
    return _json.dumps(doc, indent=2)


def _fingerprint(f: Finding) -> str:
    import hashlib
    basis = f"{f.file}|{f.line_number}|{f.provider}|{f.token[:2]}{f.token[-2:] if len(f.token) >= 4 else ''}"
    return hashlib.sha256(basis.encode()).hexdigest()[:32]


def render_markdown(findings: list[Finding], show_secret: bool = False) -> str:
    if not findings:
        return "No findings.\n"
    out = ["# keyprint findings", "", "| Secret | Provider | Confidence | Line | Evidence |", "|---|---|---|---|---|"]
    for f in findings:
        secret = f.token if show_secret else f.redacted
        evidence = f.score.render_evidence().replace("|", "\\|")
        out.append(f"| `{secret}` | {f.provider} | {f.confidence} | {f.file}:{f.line_number} | {evidence} |")
    out.append("")
    return "\n".join(out)


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "markdown": render_markdown,
    "md": render_markdown,
}