"""Checksum validators for credential formats that carry one.

A valid checksum is near-decisive evidence: random strings pass format
regexes all the time, but they essentially never pass a real checksum.
Conversely, a checksum failure *downgrades* confidence rather than
eliminating a match, because we cannot guarantee every provider's
algorithm is exactly reproduced here.
"""

from __future__ import annotations

import base64
import binascii
import calendar
import datetime as _dt
import json

# ---------------------------------------------------------------------------
# GitHub token checksum (classic ghp_/gho_/ghu_/ghs_/ghr_ tokens).
#
# GitHub tokens are 36 chars after the prefix: a 30-char body plus a 6-char
# checksum rendered in the token alphabet. Algorithm is publicly documented
# (GitHub secret-scanning format docs / community reverse engineering):
# a standard CRC-32 (poly 0xEDB88320, init/xorout 0xFFFFFFFF) over the body,
# encoded big-endian in base62 over the GitHub token alphabet.
# ---------------------------------------------------------------------------

GITHUB_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def crc32_github(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            mask = -(crc & 1)
            crc = (crc >> 1) ^ (0xEDB88320 & mask)
    return ~crc & 0xFFFFFFFF


def _base62_bigendian(value: int, width: int) -> str:
    chars = []
    while value:
        value, rem = divmod(value, 62)
        chars.append(GITHUB_ALPHABET[rem])
    encoded = "".join(reversed(chars))
    return encoded.rjust(width, GITHUB_ALPHABET[0])


def github_token_checksum(body: str) -> str:
    """Compute the 6-char checksum for a 30-char GitHub token body."""
    return _base62_bigendian(crc32_github(body.encode()), 6)


def validate_github_token(payload: str) -> bool:
    """payload = the 36 chars following gh?_ ."""
    if len(payload) != 36:
        return False
    body, check = payload[:30], payload[30:]
    if any(c not in GITHUB_ALPHABET for c in body):
        return False
    return github_token_checksum(body) == check


# ---------------------------------------------------------------------------
# Discord bot tokens: three base64url segments. Segment 1 decodes to the
# bot user ID (a Discord snowflake); the top 22 bits are a millisecond
# timestamp that must land after Discord's epoch (2015-01-01) and not in
# the far future.
# ---------------------------------------------------------------------------

DISCORD_EPOCH_MS = 1420070400000  # 2015-01-01


def validate_discord_token(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    if len(parts[1]) < 5 or len(parts[2]) < 26:
        return False
    try:
        pad = parts[0] + "=" * (-len(parts[0]) % 4)
        decoded = base64.urlsafe_b64decode(pad)
        # Discord encodes the bot user ID as ASCII digits in most tokens;
        # fall back to raw big-endian bytes for other encodings.
        if decoded and all(48 <= b <= 57 for b in decoded):
            user_id = int(decoded)
        else:
            user_id = int.from_bytes(decoded, "big")
    except (binascii.Error, ValueError):
        return False
    if user_id <= 0 or user_id >> 22 <= 0:
        return False
    ts_ms = (user_id >> 22) + DISCORD_EPOCH_MS
    if ts_ms < DISCORD_EPOCH_MS:
        return False
    now_ms = calendar.timegm(_dt.datetime.now(_dt.UTC).timetuple()) * 1000
    # Bot accounts cannot predate the platform nor be issued in the future.
    return DISCORD_EPOCH_MS <= ts_ms <= now_ms + 86400_000


def discord_token_timestamp(token: str) -> int | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        pad = parts[0] + "=" * (-len(parts[0]) % 4)
        decoded = base64.urlsafe_b64decode(pad)
        if decoded and all(48 <= b <= 57 for b in decoded):
            user_id = int(decoded)
        else:
            user_id = int.from_bytes(decoded, "big")
    except (binascii.Error, ValueError):
        return None
    return (user_id >> 22) + DISCORD_EPOCH_MS


# ---------------------------------------------------------------------------
# JWT / OIDC tokens: three base64url segments; header must parse as a JSON
# object carrying an alg. We validate structure only -- signature checking
# is out of scope for offline attribution.
# ---------------------------------------------------------------------------


def validate_jwt(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        header_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64))
    except (binascii.Error, ValueError):
        return False
    return isinstance(header, dict) and isinstance(header.get("alg"), str)


def jwt_header(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        pad = parts[0] + "=" * (-len(parts[0]) % 4)
        return json.loads(base64.urlsafe_b64decode(pad))
    except (binascii.Error, ValueError):
        return None


# ---------------------------------------------------------------------------
# Luhn (used by some payment-adjacent test fixtures) and a generic
# mod-37,2 checksum for formats that use it.
# ---------------------------------------------------------------------------


def validate_luhn(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


CHECKSUMS = {
    "github": validate_github_token,
    "discord": validate_discord_token,
    "jwt": validate_jwt,
    "luhn": validate_luhn,
}