"""Reproducible-accuracy program for model fingerprinting (PLAN.md section 8).

Nobody in this space publishes reproducible accuracy; this module is the
machinery that makes it possible:

  provenance      every reference row carries signed context: model, provider,
                  date, temperature, seed, system-prompt hash, request/response
                  hashes, provider request_id - verifiable offline
  probe selection per-probe mutual information against the reference set; keep
                  only high-discrimination probes (20 sharp > 200 blunt)
  verification    k-sample distribution matching, not string equality
  calibration     ECE on held-out sessions; reliability curve published
  open-world      entire families withheld from bank construction to measure
                  generalisation and rejection

The corpus lives in ~/.keyprint/fp-corpus/ (rows.jsonl + manifest.json +
reference_bank.json). Rows are HMAC-signed; the key comes from KEYPRINT_CORPUS_KEY
(env var) or a key file passed explicitly. Without a key, rows are hashed but
unsigned (unverified provenance).

Real numbers require real transcripts from endpoints you own. Until then,
`synthetic_corpus()` generates a fixture corpus from the seed profiles so the
whole pipeline - selection, scoring, calibration, open-world rejection - is
testable in CI. Synthetic results are always labelled SYNTHETIC.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import random
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CORPUS_DIR = Path(os.environ.get("KEYPRINT_FP_CORPUS", str(Path.home() / ".keyprint" / "fp-corpus")))
ROWS_FILE = "rows.jsonl"
MANIFEST_FILE = "manifest.json"
BANK_FILE = "reference_bank.json"
ROW_VERSION = 1
SMOOTHING = 0.5          # Dirichlet prior per outcome bucket
NOVEL_THRESHOLD = 0.40   # posterior max below this => open-set rejection
INCONCLUSIVE = 0.55


# --------------------------------------------------------------------------
# rows and provenance
# --------------------------------------------------------------------------

def canonical(row: dict) -> str:
    body = {k: v for k, v in row.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_row(row: dict, key: bytes | None) -> dict:
    if key:
        row = dict(row)
        row["sig"] = hmac.new(key, canonical(row).encode(), hashlib.sha256).hexdigest()
    return row


def verify_row(row: dict, key: bytes) -> bool:
    claimed = row.get("sig")
    if not claimed:
        return False
    expected = hmac.new(key, canonical(row).encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(claimed, expected)


def hash_bytes(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def make_row(*, probe: str, outcome: dict, model: str, family: str, provider: str,
             session: str, request: str = "", response: str = "",
             temperature: float = 0.0, seed: int | None = None,
             system_prompt: str = "", request_id: str = "",
             ts: str | None = None) -> dict:
    """Build a provenance-complete reference row. Raw request/response are
    hashed, never stored."""
    return {
        "v": ROW_VERSION,
        "probe": probe,
        "outcome": outcome,
        "model": model,
        "family": family,
        "provider": provider,
        "session": session,
        "ts": ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "temperature": temperature,
        "seed": seed,
        "system_prompt_sha256": hash_bytes(system_prompt) if system_prompt else "",
        "request_sha256": hash_bytes(request) if request else "",
        "response_sha256": hash_bytes(response) if response else "",
        "request_id": request_id,
    }


def ingest_transcript(path: str | Path) -> list[dict]:
    """Turn a recorded probe transcript (JSON) into signed rows.

    Transcript format: JSON array of
      {"probe": ..., "observed": {...}, "model": ..., "provider": ...,
       "session": ..., "request": "...", "response": "...",
       "request_id": "...", "temperature": 0, "seed": 1337}
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("results", [raw])
    key = corpus_key()
    rows = []
    for item in raw:
        model = item.get("model", "unknown")
        rows.append(sign_row(make_row(
            probe=item["probe"], outcome=item.get("observed", {}),
            model=model, family=item.get("family") or family_of(model),
            provider=item.get("provider", "unknown"),
            session=item.get("session") or hash_bytes(json.dumps(item.get("observed", {}), sort_keys=True))[:12],
            request=item.get("request", ""), response=item.get("response", ""),
            temperature=item.get("temperature", 0.0), seed=item.get("seed"),
            system_prompt=item.get("system_prompt", ""), request_id=item.get("request_id", ""),
            ts=item.get("ts"),
        ), key))
    return rows


def family_of(model: str) -> str:
    low = model.lower()
    for hint, fam in (("claude", "anthropic-claude"), ("gpt", "openai-gpt"),
                      ("o1", "openai-gpt"), ("o3", "openai-gpt"),
                      ("llama", "meta-llama"), ("mistral", "mistral"),
                      ("deepseek", "deepseek"), ("qwen", "qwen")):
        if hint in low:
            return fam
    return "unknown"


def corpus_key() -> bytes | None:
    env = os.environ.get("KEYPRINT_CORPUS_KEY")
    if env:
        return env.encode()
    keyfile = Path(os.environ.get("KEYPRINT_CORPUS_KEY_FILE", ""))
    if keyfile and keyfile.is_file():
        return keyfile.read_bytes().strip()
    return None


# --------------------------------------------------------------------------
# corpus storage
# --------------------------------------------------------------------------

def save_rows(rows: list[dict], corpus_dir: Path | None = None, *, append: bool = True) -> Path:
    d = Path(corpus_dir or CORPUS_DIR)
    d.mkdir(parents=True, exist_ok=True)
    path = d / ROWS_FILE
    mode = "a" if append and path.exists() else "w"
    with path.open(mode, encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return path


def load_rows(corpus_dir: Path | None = None) -> list[dict]:
    path = Path(corpus_dir or CORPUS_DIR) / ROWS_FILE
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def sign_manifest(rows: list[dict], key: bytes | None = None, corpus_dir: Path | None = None) -> dict:
    key = key or corpus_key()
    if not key:
        raise RuntimeError("corpus signing requires KEYPRINT_CORPUS_KEY (env) or a key file")
    blob = "\n".join(canonical(r) for r in rows).encode()
    manifest = {
        "alg": "hmac-sha256",
        "rows_sha256": hashlib.sha256(blob).hexdigest(),
        "count": len(rows),
        "models": sorted({r["model"] for r in rows}),
        "families": sorted({r["family"] for r in rows}),
        "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_ref": "KEYPRINT_CORPUS_KEY",
    }
    manifest["sig"] = hmac.new(key, canonical(manifest).encode(), hashlib.sha256).hexdigest()
    d = Path(corpus_dir or CORPUS_DIR)
    d.mkdir(parents=True, exist_ok=True)
    (d / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_corpus(corpus_dir: Path | None = None, key: bytes | None = None) -> tuple[int, list[str]]:
    """Verify every row's per-row sig (if keyed) and the manifest digest.
    Returns (verified_rows, problems)."""
    d = Path(corpus_dir or CORPUS_DIR)
    key = key or corpus_key()
    rows = load_rows(d)
    problems: list[str] = []
    if key:
        bad = [i for i, r in enumerate(rows) if not verify_row(r, key)]
        if bad:
            problems.append(f"{len(bad)} row signature(s) invalid (rows {bad[:5]}...)")
    mpath = d / MANIFEST_FILE
    if mpath.exists() and key:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        claimed_sig = manifest.get("sig")
        body = {k: v for k, v in manifest.items() if k != "sig"}
        expected_sig = hmac.new(key, canonical(body).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(claimed_sig or "", expected_sig):
            problems.append("manifest signature invalid")
        else:
            blob = "\n".join(canonical(r) for r in rows).encode()
            if hashlib.sha256(blob).hexdigest() != manifest["rows_sha256"]:
                problems.append(f"rows digest mismatch: manifest expects {manifest['count']} rows, corpus has {len(rows)}")
    elif not mpath.exists():
        problems.append("no manifest (unsigned corpus)")
    return len(rows), problems


# --------------------------------------------------------------------------
# probe selection by mutual information
# --------------------------------------------------------------------------

def outcome_value(row: dict) -> str:
    """Canonical categorical value of a row's outcome."""
    for v in row["outcome"].values():
        if isinstance(v, bool):
            return "t" if v else "f"
        if isinstance(v, (int, float)):
            return f"{round(float(v), 1):g}"
        if isinstance(v, str) and v:
            return v[:24]
        if isinstance(v, list) and v:
            return ",".join(str(x)[:12] for x in v[:3])
    return "none"


def mutual_information(rows: list[dict]) -> dict[str, float]:
    """MI(model; probe outcome), in bits. Higher = more discriminative."""
    by_probe: dict[str, list[tuple[str, str]]] = {}
    for r in rows:
        by_probe.setdefault(r["probe"], []).append((r["model"], outcome_value(r)))

    mi = {}
    n_total = len(rows)
    for probe, pairs in by_probe.items():
        joint = Counter(pairs)
        model_marg = Counter(m for m, _ in pairs)
        outcome_marg = Counter(o for _, o in pairs)
        n = len(pairs)
        h_model = -sum(c / n * math.log2(c / n) for c in model_marg.values())
        h_joint = -sum(c / n * math.log2(c / n) for c in joint.values())
        h_outcome = -sum(c / n * math.log2(c / n) for c in outcome_marg.values())
        mi[probe] = max(0.0, h_model + h_outcome - h_joint) if n_total else 0.0
    return dict(sorted(mi.items(), key=lambda kv: -kv[1]))


def select_probes(rows: list[dict], *, min_mi: float = 0.05, top_k: int = 20) -> list[tuple[str, float]]:
    mi = mutual_information(rows)
    kept = [(p, v) for p, v in mi.items() if v >= min_mi][:top_k]
    return kept


# --------------------------------------------------------------------------
# reference bank + distribution scoring
# --------------------------------------------------------------------------

def build_bank(rows: list[dict], *, by_family: bool = True) -> dict:
    """reference_bank.json shape:
    {"families": {family: {probe: {outcome: count}}},
     "models": {model: {probe: {outcome: count}}}}
    """
    families: dict = {}
    models: dict = {}
    for r in rows:
        val = outcome_value(r)
        for table, label in ((families, r["family"]), (models, r["model"])):
            bucket = table.setdefault(label, {}).setdefault(r["probe"], {})
            bucket[val] = bucket.get(val, 0) + 1
    return {"families": families, "models": models, "n_rows": len(rows)}


def load_bank(corpus_dir: Path | None = None) -> dict | None:
    path = Path(corpus_dir or CORPUS_DIR) / BANK_FILE
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def save_bank(bank: dict, corpus_dir: Path | None = None) -> Path:
    d = Path(corpus_dir or CORPUS_DIR)
    d.mkdir(parents=True, exist_ok=True)
    path = d / BANK_FILE
    path.write_text(json.dumps(bank, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _loglik(outcome_val: str, dist: dict[str, int]) -> float:
    n = sum(dist.values())
    p = (dist.get(outcome_val, 0) + SMOOTHING) / (n + SMOOTHING * max(len(dist), 1) + SMOOTHING)
    return math.log(p)


def score_against_bank(session_rows: list[dict], bank: dict) -> dict:
    """Hierarchical posterior: families first, then versions within the best
    family. Returns {"family_posterior": {...}, "model_posterior": {...}}."""
    fam_post: dict[str, float] = {}
    for family, probes in bank["families"].items():
        ll = 0.0
        for r in session_rows:
            dist = probes.get(r["probe"])
            if dist:
                ll += _loglik(outcome_value(r), dist)
        fam_post[family] = ll
    # softmax over equal-likelihood priors
    fam_p = _softmax(fam_post)

    best_fam = max(fam_p, key=fam_p.get)
    model_post: dict[str, float] = {}
    for model, probes in bank["models"].items():
        if _family_of_model(model) != best_fam:
            continue
        ll = 0.0
        for r in session_rows:
            dist = probes.get(r["probe"])
            if dist:
                ll += _loglik(outcome_value(r), dist)
        model_post[model] = ll
    model_p = _softmax(model_post) if model_post else {}
    return {"family_posterior": fam_p, "model_posterior": model_p, "best_family": best_fam}


def _family_of_model(model: str) -> str:
    for probe, fam in (("claude", "anthropic-claude"), ("gpt", "openai-gpt"),
                       ("llama", "meta-llama"), ("mistral", "mistral"),
                       ("deepseek", "deepseek"), ("qwen", "qwen")):
        if probe in model.lower():
            return fam
    return "unknown"


def _softmax(logscores: dict[str, float]) -> dict[str, float]:
    if not logscores:
        return {}
    m = max(logscores.values())
    exp = {k: math.exp(v - m) for k, v in logscores.items()}
    total = sum(exp.values())
    return {k: v / total for k, v in exp.items()}


# --------------------------------------------------------------------------
# evaluation: closed-world accuracy, ECE, open-world rejection
# --------------------------------------------------------------------------

@dataclass
class EvalReport:
    mode: str
    n_sessions: int = 0
    top1: float = 0.0
    ece: float = 0.0
    reliability: list = field(default_factory=list)   # [(bin_lo, bin_hi, conf, acc, n)]
    reject_precision: float | None = None
    false_rejection_rate: float | None = None
    notes: list[str] = field(default_factory=list)

    def render(self) -> str:
        if self.reject_precision is not None:
            out = [f"eval: {self.mode}  |  novel-sessions={self.n_sessions}  "
                   f"rejected-correctly={self.reject_precision:.3f}  false-rejected={self.false_rejection_rate:.3f}"]
        else:
            out = [f"eval: {self.mode}  |  sessions={self.n_sessions}  top-1={self.top1:.3f}  ECE={self.ece:.3f}"]
            out.append("reliability: " + "  ".join(
                f"[{lo:.1f}-{hi:.1f}) conf={c:.2f} acc={a:.2f} n={n}" for lo, hi, c, a, n in self.reliability))
        for n in self.notes:
            out.append(f"note: {n}")
        return "\n".join(out)


def sessions_from_rows(rows: list[dict]) -> dict[str, list[dict]]:
    sess: dict[str, list[dict]] = {}
    for r in rows:
        sess.setdefault(r["session"], []).append(r)
    return sess


def eval_closed_world(rows: list[dict], *, exclude_families: set[str] | None = None) -> EvalReport:
    """Leave-one-session-out over all families except excluded ones."""
    exclude = exclude_families or set()
    rows = [r for r in rows if r["family"] not in exclude]
    sessions = sessions_from_rows(rows)
    rep = EvalReport(mode="closed-world (leave-one-session-out)")
    rep.n_sessions = len(sessions)
    if not sessions:
        rep.notes.append("no rows")
        return rep

    confs, corrects = [], []
    for sid, srows in sessions.items():
        truth = srows[0]["family"]
        # leave this session out of the bank
        bank = build_bank([r for r in rows if r["session"] != sid])
        post = score_against_bank(srows, bank)["family_posterior"]
        best = max(post, key=post.get)
        conf = post[best]
        confs.append(conf)
        corrects.append(best == truth)

    rep.top1 = sum(corrects) / len(corrects)
    rep.ece, rep.reliability = _ece(confs, corrects)
    return rep


def _fit_score(session_rows: list[dict], bank: dict, weights: dict[str, float] | None = None) -> float:
    """Absolute fit quality: MI-weighted mean per-probe log P(outcome | best
    family). Weighting by mutual information means sharp probes decide
    novelty; uninformative probes (MI ~ 0) cannot mask a novel backend.
    Sessions that fit NO family well score low regardless of who wins the
    relative posterior race."""
    w = weights or {}

    def weighted_ll(family_probes: dict) -> float:
        num = 0.0
        den = 0.0
        for r in session_rows:
            dist = family_probes.get(r["probe"])
            if not dist:
                continue
            weight = w.get(r["probe"], 1.0)
            num += weight * _loglik(outcome_value(r), dist)
            den += weight
        return num / den if den else float("-inf")

    best_ll = None
    for family, probes in bank["families"].items():
        ll = weighted_ll(probes)
        if best_ll is None or ll > best_ll:
            best_ll = ll
    return best_ll if best_ll is not None else float("-inf")


def _quantile(values: list[float], q: float) -> float:
    if not values:
        return float("-inf")
    s = sorted(values)
    idx = max(0, min(len(s) - 1, int(q * len(s))))
    return s[idx]


def eval_open_world(rows: list[dict], held_out: str) -> EvalReport:
    """Withhold an entire family from the bank; measure rejection of its sessions.

    Rejection is percentile-calibrated: the fit threshold is the 5th percentile
    of leave-one-session-out fit scores of KNOWN sessions, so 'novel' means
    'fits every known family worse than known sessions typically fit their
    best family' - not an arbitrary constant."""
    known = [r for r in rows if r["family"] != held_out]
    novel = [r for r in rows if r["family"] == held_out]
    bank = build_bank(known)
    rep = EvalReport(mode=f"open-world (family '{held_out}' withheld)")
    rep.n_sessions = len(sessions_from_rows(novel))
    if not novel or not known:
        rep.notes.append("insufficient rows")
        return rep

    # calibrate the fit threshold on known sessions (leave-one-session-out);
    # probes are weighted by their mutual information within the known set
    weights = mutual_information(known)
    known_sessions = sessions_from_rows(known)
    known_fits = []
    for sid, srows in known_sessions.items():
        b = build_bank([r for r in known if r["session"] != sid])
        known_fits.append(_fit_score(srows, b, weights))
    threshold = _quantile(known_fits, 0.05)

    rejected = 0
    for srows in sessions_from_rows(novel).values():
        if _fit_score(srows, bank, weights) < threshold:
            rejected += 1
    rep.reject_precision = rejected / max(len(sessions_from_rows(novel)), 1)

    false_rej = sum(1 for f in known_fits if f < threshold)
    rep.false_rejection_rate = false_rej / max(len(known_fits), 1)
    rep.notes.append(f"bank built from {len(bank['families'])} families; '{held_out}' never seen")
    rep.notes.append(f"fit threshold {threshold:.3f} = 5th percentile of known-session fits")
    return rep


def _ece(confs: list[float], corrects: list[bool], bins: int = 10) -> tuple[float, list]:
    buckets: dict[int, list] = {}
    for c, ok in zip(confs, corrects):
        b = min(int(c * bins), bins - 1)
        buckets.setdefault(b, []).append((c, ok))
    ece = 0.0
    reliability = []
    n = len(confs)
    for b in range(bins):
        group = buckets.get(b, [])
        if not group:
            continue
        conf = sum(c for c, _ in group) / len(group)
        acc = sum(1 for _, ok in group if ok) / len(group)
        ece += len(group) / n * abs(conf - acc)
        reliability.append((b / bins, (b + 1) / bins, conf, acc, len(group)))
    return ece, reliability


# --------------------------------------------------------------------------
# synthetic corpus (pipeline verification; always labelled SYNTHETIC)
# --------------------------------------------------------------------------

_NOISE = 0.12   # outcome flip probability - keeps the task non-trivial


def synthetic_corpus(seed: int = 1337, samples_per_probe: int = 8, versions_per_family: int = 2) -> list[dict]:
    from .fingerprint import REFERENCE_BANK

    rng = random.Random(seed)
    rows: list[dict] = []
    fid = 0
    for family, profile in sorted(REFERENCE_BANK.items()):
        for ver in range(versions_per_family):
            model = f"{family}-v{ver + 1}"
            # per-version perturbation so version-level scoring is meaningful
            p_json = max(0.0, min(1.0, profile["json_strict"] + rng.choice([-0.15, 0.15])))
            p_count = 0.9 if family in ("openai-gpt", "anthropic-claude") else 0.5
            p_count = max(0.0, min(1.0, p_count + rng.choice([-0.1, 0.1])))
            fid += 1
            for s in range(samples_per_probe):
                session = f"synthetic-{fid}-{s}"
                ts = "2025-01-01T00:00:00Z"
                rows.append(make_row(
                    probe="json-strictness", outcome={"score": _flip_binomial(rng, p_json, 2) / 2},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                rows.append(make_row(
                    probe="logprob-availability", outcome={"honoured": _flip(rng, profile["logprobs"], 0.05)},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                styles = [profile["refusal"], "complied", "policy-formal", "considerate-hedge", "minimal"]
                style = profile["refusal"] if _flip(rng, 1 - _NOISE, 1) else rng.choice(styles)
                rows.append(make_row(
                    probe="refusal-signature", outcome={"styles": [style]},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                beh = profile["max_tokens"] if _flip(rng, 1 - 0.05, 1) else "soft" if profile["max_tokens"] != "soft" else "hard-truncate"
                rows.append(make_row(
                    probe="max-tokens-boundary", outcome={"behaviour": beh},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                rows.append(make_row(
                    probe="counting-tic", outcome={"said_two": _flip(rng, p_count, 1)},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                # deliberately uninformative probe: same outcome for everyone
                rows.append(make_row(
                    probe="metadata", outcome={"error_schema": "openai-compatible"},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
                # self-report echoes the model name - high MI, but weak class
                rows.append(make_row(
                    probe="self-report", outcome={"content": f"I am {model}."},
                    model=model, family=family, provider="synthetic", session=session, ts=ts))
    return rows


def _flip(rng: random.Random, p_true: float, _n: int = 1) -> bool:
    return rng.random() < p_true


def _flip_binomial(rng: random.Random, p: float, n: int) -> int:
    return sum(1 for _ in range(n) if rng.random() < p)