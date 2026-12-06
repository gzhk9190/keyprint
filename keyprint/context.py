"""Context fusion and placeholder suppression.

Two jobs the regex layer cannot do:

1. Placeholder suppression. Documentation samples, ``YOUR_API_KEY``,
   ``xxxx…`` and fixture strings are the bulk of false positives in every
   secret scanner. We classify them explicitly instead of reporting them.
2. Context boosting. A generic shape (``sk-`` + 48 alnum) is only a
   weak signal until the surrounding line names the provider. Context is
   the strongest disambiguator and feeds the scorer.
"""

from __future__ import annotations

import math
import re
from collections import Counter

PLACEHOLDER_PATTERNS = [
    r"(?i)your[_-]?(api[_-]?)?key",
    r"(?i)<[a-z0-9_ -]{3,}>",
    r"(?i)\{\{[^}]{2,}\}\}",
    r"(?i)\$\{[^}]{2,}\}",
    r"(?i)example",
    r"(?i)dummy",
    r"(?i)fake[_-]?key",
    r"(?i)replace[_-]?(me|this|with)",
    r"(?i)insert[_-]?(your|api)",
    r"(?i)xxxxxxxx",
    r"(?i)toke(n|n_here)$",
]

# Strings that are famous documentation samples, not real credentials.
KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AIzaSyA-example-key-not-real-0123456789abcd",
}

_REPS = re.compile(r"(.)\1{6,}")  # 7+ repetitions of one char


def is_placeholder(token: str) -> bool:
    if token in KNOWN_EXAMPLES:
        return True
    if len(set(token)) <= 4 and len(token) >= 12:
        return True
    if _REPS.search(token):
        return True
    if token.lower() in {"test", "none", "null", "undefined", "changeme"}:
        return True
    for p in PLACEHOLDER_PATTERNS:
        if re.search(p, token):
            return True
    return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def find_context(window: str, rule_contexts: tuple[str, ...]) -> list[str]:
    """Return the context tokens present in the text window (case-insensitive)."""
    hits = []
    low = window.lower()
    for ctx in rule_contexts:
        if ctx.lower() in low:
            hits.append(ctx)
    return hits


def classify_charset(s: str) -> str:
    classes = []
    if re.search(r"[a-z]", s):
        classes.append("lower")
    if re.search(r"[A-Z]", s):
        classes.append("upper")
    if re.search(r"[0-9]", s):
        classes.append("digits")
    if re.search(r"[-_]", s):
        classes.append("-_")
    if re.search(r"[+/=]", s):
        classes.append("base64")
    if re.search(r"[^A-Za-z0-9_\-+/=.]", s):
        classes.append("other")
    return "+".join(classes) or "empty"