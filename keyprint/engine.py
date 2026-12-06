"""The attribution engine.

Pipeline per text input:

  prefix candidates -> per-rule full-pattern match -> checksum validation
  -> context fusion -> placeholder suppression -> weighted scoring
  -> evidence-annotated Finding (never a bare label).

Design notes:
- "certain" requires converging evidence; "possible" covers prefix-only
  attribution (truncated keys), the workflow researchers actually have.
- Ambiguity is reported: when multiple providers claim the same shape the
  winner carries an `ambiguous` penalty and every claimant is listed.
- Strings no rule claims but that look credential-shaped fall through to
  an honest high-entropy "unknown" with classified alternatives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import checksum
from .context import classify_charset, find_context, is_placeholder, shannon_entropy
from .redact import redact_inline
from .ruleset import Rule
from .scoring import Evidence, Score, WEIGHTS, tier_for

# Distinctive prefix: long enough to name a provider on its own.
_DISTINCTIVE_PREFIX = 5

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-/+=.:@$&]{16,}")


@dataclass
class Finding:
    token: str
    rule: Rule | None
    provider: str
    title: str
    confidence: str
    score: Score
    evidence: list[Evidence]
    line_number: int
    column: int
    file: str = "<input>"
    context_hits: list[str] = field(default_factory=list)
    placeholder: bool = False
    truncated: bool = False
    alternatives: list[str] = field(default_factory=list)
    claims: list[dict] = field(default_factory=list)

    @property
    def redacted(self) -> str:
        return redact_inline(self.token)

    @property
    def display(self) -> str:
        label = self.title
        conf = self.confidence + (" [placeholder]" if self.placeholder else "")
        return f"{self.redacted}  {label} ({conf})"

    def capabilities(self) -> tuple[str, ...]:
        return self.rule.capabilities if self.rule else ()

    def revoke_url(self) -> str | None:
        return self.rule.revoke_url if self.rule else None

    def docs_url(self) -> str | None:
        return self.rule.docs_url if self.rule else None

    def verify_key(self) -> str | None:
        return self.rule.verify if self.rule else None

    def financial_exposure(self) -> str | None:
        return self.rule.financial_exposure if self.rule else None

    def to_dict(self, redact_secret: bool = True) -> dict:
        out = {
            "file": self.file,
            "line": self.line_number,
            "column": self.column,
            "provider": self.provider,
            "rule": self.rule.id if self.rule else None,
            "title": self.title,
            "confidence": self.confidence,
            "score": self.score.value,
            "evidence": [e.render() for e in self.evidence],
            "context": self.context_hits,
            "placeholder": self.placeholder,
            "truncated": self.truncated,
            "capabilities": list(self.capabilities()),
            "revoke_url": self.revoke_url(),
            "docs_url": self.docs_url(),
            "verify_supported": self.verify_key(),
            "financial_exposure": self.financial_exposure(),
            "secret": None if redact_secret else self.token,
            "secret_redacted": self.redacted,
        }
        if self.alternatives:
            out["alternatives"] = self.alternatives
        return out


class Engine:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self._by_id = {r.id: r for r in rules}
        self._prefix_index: dict[str, list[Rule]] = {}
        for r in rules:
            for p in r.prefixes:
                self._prefix_index.setdefault(p, []).append(r)
        # longest prefixes first for truncated attribution
        self._prefixes = sorted(self._prefix_index, key=len, reverse=True)
        self._prefix_alt = re.compile("|".join(re.escape(p) for p in self._prefixes)) if self._prefixes else None

    # ------------------------------------------------------------------
    # full-fidelity matching on a block of text
    # ------------------------------------------------------------------
    def scan_text(self, text: str, file: str = "<input>", context_window: int = 2) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()
        claimed_global: list[tuple[int, int]] = []

        for i, line in enumerate(lines):
            window = "\n".join(lines[max(0, i - context_window): i + context_window + 1])
            claimed_spans: list[tuple[int, int]] = []
            for rule in self.rules:
                for m in rule.compiled.finditer(line):
                    token = m.group(0)
                    start = m.start()
                    if any(s <= start and start < e for s, e in claimed_spans):
                        continue
                    if rule.requires_context and not any(
                            c.lower() in window.lower() for c in rule.requires_context):
                        continue  # shape fits but no naming context: not reportable
                    findings.append(
                        self._score_match(rule, token, line, window, i + 1, start + 1, file, truncated=False)
                    )
                    claimed_spans.append((start, start + len(token)))
                    claimed_global.append((i, start, start + len(token)))

        findings.extend(self._entropy_fallback(lines, claimed_global, file))
        return self._dedupe(findings)

    def _score_match(
        self, rule: Rule, token: str, line: str, window: str,
        line_number: int, column: int, file: str, truncated: bool,
    ) -> Finding:
        evidence: list[Evidence] = []
        value = 0
        placeholder = is_placeholder(token)
        context_hits = find_context(window, rule.context)

        best_prefix = max((p for p in rule.prefixes if token.startswith(p)), key=len, default=None)

        checksum_ok = False
        if rule.checksum:
            checksum_ok = self._validate_checksum(rule.checksum, token) and not placeholder

        # a checksum-bearing format validates the prefix as much as the prefix
        # validates the checksum: either one makes the format distinctive
        distinctive = (best_prefix is not None and
                       (len(best_prefix) >= _DISTINCTIVE_PREFIX
                        or getattr(rule, "distinctive", False)
                        or checksum_ok))
        if best_prefix and distinctive:
            value += WEIGHTS["distinctive_prefix"]
            evidence.append(Evidence("prefix", WEIGHTS["distinctive_prefix"], best_prefix))
        elif best_prefix:
            value += WEIGHTS["generic_prefix"]
            evidence.append(Evidence("prefix", WEIGHTS["generic_prefix"], f"{best_prefix} (short, collision-prone)"))

        value += WEIGHTS["structure_match"]
        evidence.append(Evidence("structure", WEIGHTS["structure_match"],
                                 f"length {len(token)}{f', charset {classify_charset(token)}' if not truncated else ''}"))

        if rule.checksum:
            if checksum_ok:
                value += WEIGHTS["checksum_valid"]
                evidence.append(Evidence("checksum", WEIGHTS["checksum_valid"], f"{rule.checksum} valid"))
            elif placeholder and self._validate_checksum(rule.checksum, token):
                evidence.append(Evidence("checksum", 0, f"{rule.checksum} valid (but placeholder shape)"))
            else:
                value += WEIGHTS["checksum_failed"]
                evidence.append(Evidence("checksum", WEIGHTS["checksum_failed"], f"{rule.checksum} invalid"))

        if context_hits:
            value += WEIGHTS["context_boost"]
            evidence.append(Evidence("context", WEIGHTS["context_boost"], ", ".join(context_hits[:3])))
        if rule.requires_context and any(c.lower() in window.lower() for c in rule.requires_context):
            value += WEIGHTS["required_context"]
            evidence.append(Evidence("required-context", WEIGHTS["required_context"], ""))

        if placeholder:
            evidence.append(Evidence("placeholder", 0, "documentation/dummy shape"))
            return Finding(
                token=token, rule=rule, provider=rule.provider, title=rule.title,
                confidence="placeholder", score=Score("placeholder", value, evidence),
                evidence=evidence, line_number=line_number, column=column, file=file,
                context_hits=context_hits, placeholder=True, truncated=truncated,
            )

        tier = "possible" if truncated else tier_for(max(value, 0))
        return Finding(
            token=token, rule=rule, provider=rule.provider, title=rule.title,
            confidence=tier, score=Score(tier, value, evidence),
            evidence=evidence, line_number=line_number, column=column, file=file,
            context_hits=context_hits, truncated=truncated,
        )

    def _validate_checksum(self, kind: str, token: str) -> bool:
        if kind == "github":
            prefix, _, payload = token.partition("_")
            return checksum.validate_github_token(payload)
        if kind == "discord":
            return checksum.validate_discord_token(token)
        if kind == "jwt":
            return checksum.validate_jwt(token)
        if kind == "luhn":
            return checksum.validate_luhn(token)
        return False

    # ------------------------------------------------------------------
    # high-entropy fallback for strings no rule claims
    # ------------------------------------------------------------------
    def _entropy_fallback(self, lines: list[str], claimed: list[tuple], file: str) -> list[Finding]:
        def overlaps(lineno: int, start: int, end: int) -> bool:
            return any(not (end <= s or start >= e) and ln == lineno for ln, s, e in claimed)

        out = []
        for i, line in enumerate(lines):
            for m in _TOKEN_RE.finditer(line):
                start = m.start()
                if overlaps(i, start, start + len(m.group(0))):
                    continue
                token = m.group(0)
                if is_placeholder(token) or len(token) < 20:
                    continue
                if shannon_entropy(token) < 3.0:
                    continue
                evidence = [
                    Evidence("no-rule", 0, "no provider rule claims this shape"),
                    Evidence("entropy", 0, f"{shannon_entropy(token):.2f} bits/char, charset {classify_charset(token)}"),
                ]
                alts = self._suggest_alternatives(token)
                out.append(Finding(
                    token=token, rule=None, provider="unknown", title=f"unknown credential-shaped string ({len(token)} chars)",
                    confidence="unknown", score=Score("unknown", 0, evidence),
                    evidence=evidence, line_number=i + 1, column=start + 1, file=file,
                    alternatives=alts,
                ))
        return out

    def _suggest_alternatives(self, token: str) -> list[str]:
        alts = []
        n = len(token)
        for r in self.rules:
            if not r.requires_context:
                continue
            if r.min_length and r.max_length and r.min_length <= n <= r.max_length:
                # only plausible if the shape itself fits (prefix/charset),
                # not merely the length
                if r.compiled.search(token):
                    alts.append(f"{r.provider} ({r.id}, requires context: {', '.join(r.requires_context[:2])})")
        if not alts:
            alts.append("no known format fits - vendor-specific or opaque token")
        return alts[:4]

    # ------------------------------------------------------------------
    # truncated attribution: prefix + partial shape, no full match
    # ------------------------------------------------------------------
    def explain_truncated(self, text: str) -> list[Finding]:
        """Identify partial/truncated keys from prefix and visible shape."""
        findings: list[Finding] = []
        stripped = text.strip().strip("'\"`")
        if self._prefix_alt:
            for m in self._prefix_alt.finditer(stripped):
                prefix = m.group(0)
                rest = stripped[m.start():].strip()
                for rule in self._prefix_index.get(prefix, []):
                    full = rule.compiled.fullmatch(rest)
                    if full:
                        continue  # fully matched; scan path handles it
                    # shape check on what is visible: charset must be plausible
                    visible = rest[len(prefix):].rstrip(".…")
                    ok_chars = all(ch.isalnum() or ch in "-_+/=$." for ch in visible)
                    if not ok_chars and visible:
                        continue
                    # length plausibility: visible portion cannot exceed max
                    if rule.max_length and len(rest) > rule.max_length:
                        continue
                    evidence = [
                        Evidence("prefix", 15, f"{prefix} (truncated attribution)"),
                        Evidence("visible-shape", 0, f"{len(visible)} chars visible, charset plausible"),
                    ]
                    context_hits = find_context(stripped, rule.context)
                    if context_hits:
                        evidence.append(Evidence("context", WEIGHTS["context_boost"], ", ".join(context_hits[:3])))
                    tier = "likely" if (context_hits and len(prefix) >= 10) else "possible"
                    findings.append(Finding(
                        token=rest, rule=rule, provider=rule.provider, title=rule.title,
                        confidence=tier, score=Score(tier, 0, evidence),
                        evidence=evidence, line_number=1, column=m.start() + 1,
                        context_hits=context_hits, truncated=True,
                    ))
        # partial-structure specials: JWT and Discord tokens are attributable
        # from their decodable first segment alone.
        if stripped.startswith("eyJ"):
            first_seg = stripped.split(".")[0]
            try:
                import base64 as _b64
                import json as _json
                pad = first_seg + "=" * (-len(first_seg) % 4)
                hdr = _json.loads(_b64.urlsafe_b64decode(pad))
                if isinstance(hdr, dict) and isinstance(hdr.get("alg"), str):
                    rule = self._by_id.get("jwt-oidc-token")
                    if rule:
                        evidence = [Evidence("partial-jwt", 20, f"decodable header, alg={hdr['alg']}")]
                        findings.append(Finding(
                            token=stripped, rule=rule, provider=rule.provider, title=rule.title,
                            confidence="possible", score=Score("possible", 0, evidence),
                            evidence=evidence, line_number=1, column=1, truncated=True,
                        ))
            except Exception:
                pass
        if 1 <= stripped.count(".") <= 2 and " " not in stripped:
            try:
                import base64 as _b64
                first_seg = stripped.split(".")[0]
                if len(first_seg) >= 10 and all(ch.isalnum() or ch in "-_" for ch in first_seg):
                    pad = first_seg + "=" * (-len(first_seg) % 4)
                    decoded = _b64.urlsafe_b64decode(pad)
                    if all(48 <= b <= 57 for b in decoded):  # ASCII-digit id (Discord's actual encoding)
                        user_id = int(decoded)
                    else:
                        user_id = int.from_bytes(decoded, "big")
                ts = (user_id >> 22) + checksum.DISCORD_EPOCH_MS
                if ts >= checksum.DISCORD_EPOCH_MS:
                    rule = self._by_id.get("discord-bot-token")
                    if rule:
                        evidence = [Evidence("partial-discord", 20, "decodable snowflake segment")]
                        findings.append(Finding(
                            token=stripped, rule=rule, provider=rule.provider, title=rule.title,
                            confidence="possible", score=Score("possible", 0, evidence),
                            evidence=evidence, line_number=1, column=1, truncated=True,
                        ))
            except Exception:
                pass
        return self._dedupe(findings)

    # ------------------------------------------------------------------
    def _dedupe(self, findings: list[Finding]) -> list[Finding]:
        seen: dict[tuple, Finding] = {}
        for f in findings:
            key = (f.file, f.line_number, f.column, f.rule.id if f.rule else "unknown")
            if key not in seen or _rank(f) > _rank(seen[key]):
                seen[key] = f
        ordered = list(seen.values())

        # ambiguity pass: same span claimed by multiple rules
        by_span: dict[tuple, list[Finding]] = {}
        for f in ordered:
            by_span.setdefault((f.file, f.line_number, f.token), []).append(f)
        for group in by_span.values():
            if len(group) < 2:
                continue
            group.sort(key=_rank, reverse=True)
            winner = group[0]
            others = [g for g in group[1:] if g.confidence != "placeholder"]
            if others:
                winner.alternatives = [f"{g.provider} ({g.rule.id})" for g in others]
                winner.claims = [{"provider": g.provider, "rule": g.rule.id, "score": g.score.value} for g in group]
                evidence = Evidence("ambiguous", WEIGHTS["ambiguous"],
                                    "also claimed by: " + ", ".join(winner.alternatives))
                winner.score = Score(winner.score.tier, winner.score.value + WEIGHTS["ambiguous"],
                                     winner.score.evidence + [evidence])
                winner.evidence = winner.score.evidence
                # re-tier after penalty
                if not winner.truncated:
                    winner.confidence = tier_for(max(winner.score.value, 0))
                    winner.score.tier = winner.confidence
        return ordered


def _rank(f: Finding) -> int:
    return f.score.value


def default_engine() -> Engine:
    from .ruleset import load_rules
    return Engine(load_rules())