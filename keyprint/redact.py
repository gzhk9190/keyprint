"""Secret redaction.

The tool must never propagate a secret further than it has to. Default
representation of any finding is the last 4 characters plus a shape
descriptor; full tokens are shown only under --show-secret.
"""

from __future__ import annotations


def redact(token: str, keep: int = 4) -> str:
    if len(token) <= keep + 6:
        return "*" * len(token)
    return f"{token[:6]}...{token[-keep:]} ({len(token)} chars)"


def redact_inline(token: str, keep: int = 4) -> str:
    if len(token) <= keep + 6:
        return "*" * len(token)
    return f"{token[:6]}...{token[-keep:]}"