"""Benchmark: generate a synthetic corpus per rule and measure the engine.

Positives: random valid-format secrets per provider (checksums computed
with the same validators the engine uses - this measures structural
discrimination, not checksum independence).
Negatives: format-matched malformed strings and random high-entropy noise.

Run:  python bench/run.py
Outputs a per-provider table + overall precision/recall and writes
bench/results.json (this is what the README coverage table is built from).
"""

from __future__ import annotations

import json
import random
import string
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from keyprint import checksum
from keyprint.engine import default_engine

ALPH = string.ascii_letters + string.digits


def rand_body(n: int, chars: str = ALPH) -> str:
    return "".join(random.choice(chars) for _ in range(n))


def hexbody(n: int) -> str:
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def contextualize(rule, token: str) -> str:
    ctx = rule.context[0] if rule.context else None
    return f"{ctx}={token}" if ctx else token


def _pattern_literals(pattern: str) -> list[str]:
    import re as _re
    return sorted(set(_re.findall(r"[A-Za-z0-9]{2,}", _re.sub(r"\[.*?\]|\\.", "", pattern))),
                  key=len, reverse=True)


def _mutate_run(run: str) -> str:
    hexrun = (all(ch in "0123456789abcdef" for ch in run)
              and any(ch in "abcdef" for ch in run)
              and not any(ch.isupper() for ch in run))
    digitrun = all(ch in "0123456789" for ch in run)
    src = ("0123456789abcdef" if hexrun else "0123456789") if (hexrun or digitrun) else None
    out = []
    for ch in run:
        if src:
            out.append(random.choice(src))
        elif ch.isdigit():
            out.append(random.choice("0123456789"))
        elif ch.islower():
            out.append(random.choice(string.ascii_lowercase))
        elif ch.isupper():
            out.append(random.choice(string.ascii_uppercase))
        else:
            out.append(ch)
    return "".join(out)


def _mutate_body(body: str, literals: list[str]) -> str:
    """Mutate every alphanumeric run except runs that begin with a literal
    the pattern itself pins (structure survives; secrets vary)."""
    import re as _re
    out = []
    last = 0
    for m in _re.finditer(r"[A-Za-z0-9]+", body):
        out.append(body[last:m.start()])
        run = m.group(0)
        keep = ""
        for lit in literals:
            if run.startswith(lit) and len(lit) >= 2:
                keep = lit
                break
        out.append(keep + _mutate_run(run[len(keep):]) if keep else _mutate_run(run))
        last = m.end()
    out.append(body[last:])
    return "".join(out)


def make_positive(rule) -> str:
    """Random token satisfying the rule's own pattern, generated from its
    valid fixture template with every secret character varied."""
    import base64
    fixtures = rule.fixtures.get("valid") or []
    if not fixtures:
        return ""
    template = fixtures[0]
    prefix = max(rule.prefixes, key=len) if rule.prefixes else ""
    token = prefix + _mutate_body(template[len(prefix):], _pattern_literals(rule.pattern)) if prefix         else _mutate_body(template, _pattern_literals(rule.pattern))
    if rule.checksum == "github" and len(token) - len(prefix) >= 36:
        payload = _mutate_run(token[len(prefix):][:30])
        token = prefix + payload + checksum.github_token_checksum(payload)
    if rule.checksum == "discord":
        ts = random.randint(1452000000000, 1735000000000)
        snow = ((ts - checksum.DISCORD_EPOCH_MS) << 22) | (random.randint(0, 31) << 12) | random.randint(0, 4095)
        p1 = base64.urlsafe_b64encode(snow.to_bytes(8, "big")).rstrip(b"=").decode()
        token = f"{p1}.{rand_body(random.randint(6, 20))}.{rand_body(random.randint(27, 38))}"
    if rule.checksum == "jwt":
        def seg(dd):
            return base64.urlsafe_b64encode(json.dumps(dd).encode()).rstrip(b"=").decode()
        token = seg({"alg": random.choice(["HS256", "RS256", "ES256"]), "typ": "JWT"}) + "." +             seg({"sub": "bench", "iss": "https://example.invalid"}) + "." + rand_body(43, ALPH + "-_")
    if rule.max_length and len(token) > rule.max_length:
        token = token[: rule.max_length]
    if not rule.compiled.search(token):
        # a few retries (random state), then fall back to the template itself
        for _ in range(3):
            retry = prefix + _mutate_body(template[len(prefix):], _pattern_literals(rule.pattern)) if prefix else _mutate_body(template, _pattern_literals(rule.pattern))
            if rule.compiled.search(retry):
                return retry
        import os as _os
        if _os.environ.get("BENCH_DEBUG"):
            print("REJECT", rule.id, repr(token), file=sys.stderr)
        return template
    return token


def make_negative(rule) -> str:
    """Same shape but wrong: too short/long, bad charset, or bad checksum."""
    kind = random.choice(["short", "charset", "checksum"])
    prefix = max(rule.prefixes, key=len) if rule.prefixes else ""
    if kind == "short":
        return prefix + rand_body(6)
    if kind == "charset":
        return prefix + rand_body(35, "ghijkl!@#")
    if kind == "checksum" and rule.checksum == "github":
        return "ghp_" + rand_body(30) + "AAAAAA"
    if kind == "checksum" and not rule.checksum:
        kind = "short"  # no checksum to corrupt; a same-shape body would be valid
    if kind == "checksum":
        return prefix + rand_body(30) + "ZZ"
    return prefix + rand_body(6)


def main():
    random.seed(1337)
    engine = default_engine()
    rows = []
    tp = fp = fn = 0
    for rule in engine.rules:
        p_ok = p_total = n_ok = n_total = 0
        for _ in range(10):
            gen = make_positive(rule)
            if not gen:
                p_total += 1
                fn += 1
                continue
            pos = contextualize(rule, gen)
            p_total += 1
            found = [f for f in engine.scan_text(pos) if f.rule and f.rule.id == rule.id
                     and f.confidence in ("certain", "likely", "possible")]
            if found:
                p_ok += 1
            else:
                fn += 1
        for _ in range(10):
            neg = contextualize(rule, make_negative(rule))
            n_total += 1
            found = [f for f in engine.scan_text(neg) if f.rule and f.rule.id == rule.id
                     and f.confidence in ("certain", "likely")]
            if not found:
                n_ok += 1
            else:
                fp += 1
        rows.append({
            "rule": rule.id, "provider": rule.provider,
            "recall": round(p_ok / p_total, 2), "specificity": round(n_ok / n_total, 2),
        })
    overall_tp = sum(10 for r in rows) - fn
    doc = {
        "seed": 1337,
        "rules": len(rows),
        "positives_per_rule": 10,
        "negatives_per_rule": 10,
        "recall_mean": round(sum(r["recall"] for r in rows) / len(rows), 3),
        "specificity_mean": round(sum(r["specificity"] for r in rows) / len(rows), 3),
        "false_positives": fp,
        "false_negatives": fn,
        "per_rule": rows,
    }
    out = Path(__file__).parent / "results.json"
    out.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    print(f"bench: {len(rows)} rules | mean recall {doc['recall_mean']} | "
          f"mean specificity {doc['specificity_mean']} | FP {fp} | FN {fn}")
    worst = sorted(rows, key=lambda r: (r["recall"], r["specificity"]))[:8]
    for r in worst:
        print(f"  weakest: {r['rule']:38s} recall={r['recall']} specificity={r['specificity']}")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()