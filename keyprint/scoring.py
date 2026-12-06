"""Evidence-based confidence scoring.

Additive weighted evidence -> tier. A tier is never printed without its
evidence list; the evidence *is* the verdict. Tiers:

    certain   - format + structure + a checksum or context converges
    likely    - strong format evidence, no checksum available
    possible  - prefix/shape evidence only (includes truncated attribution)
    unknown   - high-entropy string no rule claims; alternatives listed
    placeholder - matches a format but is a documentation sample / dummy
"""

from __future__ import annotations

from dataclasses import dataclass, field

WEIGHTS = {
    "distinctive_prefix": 30,   # provider-unique prefix present in match
    "generic_prefix": 10,       # short/collision-prone prefix
    "structure_match": 25,      # full pattern matched (length + charset)
    "checksum_valid": 35,       # format carries one and it validates
    "checksum_failed": -30,     # format carries one and it does not
    "context_boost": 20,        # env var / header / path naming the provider
    "required_context": 10,     # required context satisfied
    "provider_name": 15,        # the variable name itself names the provider
    "ambiguous": -10,           # another provider claims the same shape
}

TIER_THRESHOLDS = ((80, "certain"), (55, "likely"), (30, "possible"), (0, "unknown"))


@dataclass
class Evidence:
    signal: str
    weight: int
    detail: str = ""

    def render(self) -> str:
        d = f" ({self.detail})" if self.detail else ""
        sign = "+" if self.weight >= 0 else ""
        return f"{self.signal} {sign}{self.weight}{d}"


@dataclass
class Score:
    tier: str
    value: int
    evidence: list[Evidence] = field(default_factory=list)

    def render_evidence(self) -> str:
        return " | ".join(e.render() for e in self.evidence)


def tier_for(value: int) -> str:
    for threshold, name in TIER_THRESHOLDS:
        if value >= threshold:
            return name
    return "unknown"