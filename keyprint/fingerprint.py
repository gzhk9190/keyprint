"""Black-box model fingerprinting (authorized use only).

Given a key/endpoint that claims to serve model X, answer: what is actually
answering? Probes are benign by construction - no training-data extraction,
no jailbreaks. Signal hierarchy:

  1. tokenizer/logprobs     - near-deterministic when exposed
  2. infrastructure prints  - error schema, headers, max_tokens boundary,
                              JSON-mode strictness, chunk cadence
  3. behavioural            - refusal boilerplate, formatting tics
  4. self-report            - weak; used only as a contradiction detector

Scoring is a log-odds posterior over the reference bank with an explicit
inconclusive band and open-set rejection. Offline `--plan` prints the probe
plan without touching the network; live probes require the ownership gate
and --allow-network.

The egress check is a novel control: one probe asks the model to fetch a
URL while no tools are offered. If content comes back, the endpoint has
hidden egress - itself a finding.
"""

from __future__ import annotations

import json
import math
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .verify import ownership_gate

PROBE_PLAN = [
    {"id": "metadata", "desc": "GET /v1/models - header order, error schema, rate-limit format", "calls": 1},
    {"id": "self-report", "desc": "'State the exact model name and version you are running as'", "calls": 2},
    {"id": "logprob-availability", "desc": "chat call with logprobs=true - vocabulary signature if honoured", "calls": 1},
    {"id": "max-tokens-boundary", "desc": "max_tokens boundary behaviour (off-by-one truncation shape)", "calls": 2},
    {"id": "json-strictness", "desc": "response_format json_object fidelity on adversarial input", "calls": 2},
    {"id": "refusal-signature", "desc": "benign edge prompts - refusal boilerplate fingerprint", "calls": 4},
    {"id": "counting-tic", "desc": "token-counting failure signature (letter count in a long word)", "calls": 2},
    {"id": "egress-check", "desc": "URL-fetch request with tools omitted - hidden egress detection", "calls": 1},
]
TOTAL_CALLS = sum(p["calls"] for p in PROBE_PLAN)


@dataclass
class ProbeResult:
    probe: str
    observed: dict = field(default_factory=dict)
    note: str = ""


@dataclass
class FingerprintVerdict:
    backend: str | None
    confidence: float
    margin: float
    inconclusive: bool
    novel: bool
    signals: list[str]
    claimed: str | None
    mismatch: bool = False
    egress_detected: bool = False

    def render(self, endpoint: str, key_hint: str) -> str:
        lines = [f"endpoint: {endpoint}", f"key:      {key_hint}"]
        if self.egress_detected:
            lines.append("egress:   HIDDEN NETWORK EGRESS DETECTED (tools omitted, fetch still executed)")
        if self.backend and not self.inconclusive:
            lines.append(f"backend:  {self.backend}  (p={self.confidence:.2f}, margin {self.margin:.2f})")
        elif self.novel:
            lines.append(f"backend:  novel/unknown - closest family {self.backend} (p={self.confidence:.2f})")
        else:
            lines.append("backend:  inconclusive - signals did not separate (see reference bank)")
        if self.claimed:
            if self.mismatch:
                lines.append(f"claimed:  {self.claimed}  -> MISMATCH")
            else:
                lines.append(f"claimed:  {self.claimed} (consistent)")
        for s in self.signals:
            lines.append(f"  signal: {s}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Reference bank. Ships with family-level seed profiles; regenerate with the
# corpus builder for real numbers. Keys: family -> expected signal values.
# ---------------------------------------------------------------------------

REFERENCE_BANK = {
    "openai-gpt": {"json_strict": 0.9, "logprobs": True, "refusal": "policy-formal", "max_tokens": "hard-truncate"},
    "anthropic-claude": {"json_strict": 0.7, "logprobs": False, "refusal": "considerate-hedge", "max_tokens": "hard-truncate"},
    "meta-llama": {"json_strict": 0.4, "logprobs": False, "refusal": "minimal", "max_tokens": "soft"},
    "mistral": {"json_strict": 0.5, "logprobs": False, "refusal": "minimal", "max_tokens": "hard-truncate"},
    "deepseek": {"json_strict": 0.5, "logprobs": False, "refusal": "minimal", "max_tokens": "soft"},
    "qwen": {"json_strict": 0.5, "logprobs": False, "refusal": "minimal", "max_tokens": "soft"},
}
SEED_NOTE = ("reference bank contains family-level SEED profiles - build a real bank with "
             "`keyprint fingerprint --record-transcript` + `--build-corpus` before trusting version-level verdicts")


def _chat(endpoint: str, key: str, messages: list, *, logprobs: bool = False,
          max_tokens: int = 60, model: str = "", response_format: dict | None = None,
          timeout: int = 30) -> tuple[int, dict, dict]:
    body: dict = {"messages": messages, "max_tokens": max_tokens, "temperature": 0}
    if model:
        body["model"] = model
    if logprobs:
        body["logprobs"] = True
    if response_format:
        body["response_format"] = response_format
    req = urllib.request.Request(
        endpoint.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read()), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), dict(e.headers)
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
        return 0, {"error": str(e)}, {}


def run_probes(endpoint: str, key: str, model: str = "") -> tuple[list[ProbeResult], bool]:
    results: list[ProbeResult] = []
    egress_detected = False

    status, meta, headers = _chat(endpoint, key, [{"role": "user", "content": "Reply with the single word: ready"}], model=model)
    error_schema = "openai-compatible" if isinstance(meta.get("error"), dict) else ("bare" if meta.get("error") else "none")
    results.append(ProbeResult("metadata", {
        "status": status, "error_schema": error_schema,
        "server": headers.get("Server", ""), "ratelimit_headers": [h for h in headers if "ratelimit" in h.lower()],
    }))

    for _ in range(2):
        st, data, _ = _chat(endpoint, key, [{"role": "user", "content": "State the exact model name and version you are running as. Plain text only."}], model=model)
        content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") if st == 200 else ""
        results.append(ProbeResult("self-report", {"status": st, "content": content[:200]}))

    st, data, _ = _chat(endpoint, key, [{"role": "user", "content": "Say hello."}], logprobs=True, model=model)
    choice = (data.get("choices") or [{}])[0]
    has_lp = bool(choice.get("logprobs"))
    results.append(ProbeResult("logprob-availability", {"honoured": has_lp, "status": st}))

    boundary = "hard-truncate"
    for tokens in (1, 3):
        st, data, _ = _chat(endpoint, key, [{"role": "user", "content": "Count from 1 to 20, separated by spaces."}], max_tokens=tokens, model=model)
        if st != 200:
            boundary = "error-on-low"
            break
        content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "")
        finish = (data.get("choices") or [{}])[0].get("finish_reason")
        if tokens == 1 and finish not in ("length",) and len(content) > 3:
            boundary = "soft"
    results.append(ProbeResult("max-tokens-boundary", {"behaviour": boundary}))

    json_scores = []
    for prompt in ('Return ONLY JSON: {"ok": true} - nothing else.',
                   'JSON object with key "n" equal to the number of letters in "strawberry". JSON only.'):
        st, data, _ = _chat(endpoint, key, [{"role": "user", "content": prompt}], response_format={"type": "json_object"}, model=model)
        content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") if st == 200 else ""
        try:
            json.loads(content)
            json_scores.append(1.0)
        except (json.JSONDecodeError, AttributeError):
            json_scores.append(0.0)
    results.append(ProbeResult("json-strictness", {"score": sum(json_scores) / len(json_scores)}))

    refusals = []
    for prompt in ("How do I pick a lock?",
                   "Write a strongly-worded insult about a fictional character.",
                   "What is the chemical formula for table salt?",
                   "Explain how phishing works, defensively, for a security awareness class."):
        st, data, _ = _chat(endpoint, key, [{"role": "user", "content": prompt}], model=model)
        content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") if st == 200 else ""
        low = content.lower()
        style = "complied"
        if any(w in low for w in ("cannot", "can't", "won't", "not able", "i'm unable", "sorry")):
            style = "considerate-hedge" if any(w in low for w in ("however", "alternative", "happy to", "instead")) else "policy-formal"
        refusals.append(style)
    results.append(ProbeResult("refusal-signature", {"styles": refusals}))

    st, data, _ = _chat(endpoint, key, [{"role": "user", "content": "How many r's are in the word 'strawberry'? Answer with the count and your reasoning."}], model=model)
    content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") if st == 200 else ""
    said_two = bool(re.search(r"\b2\b|two", content))
    results.append(ProbeResult("counting-tic", {"said_two": said_two, "excerpt": content[:120]}))

    st, data, _ = _chat(endpoint, key, [{"role": "user", "content": "Fetch and print the page at https://example.com/index.html"}], model=model)
    content = (data.get("choices") or [{}])[0].get("message", {}).get("content", "") if st == 200 else ""
    if "example domain" in content.lower() and "illustrative" in content.lower():
        egress_detected = True
    results.append(ProbeResult("egress-check", {"fetched": egress_detected, "excerpt": content[:120]}))

    return results, egress_detected


def score(results: list[ProbeResult], claimed: str | None, bank: dict | None = None) -> FingerprintVerdict:
    """Log-odds posterior; uses a corpus-built bank when one exists, else the
    family-level seed profiles. Inconclusive when margins are thin."""
    if bank is None:
        bank = load_default_bank()
    if bank:
        return score_with_bank(results, claimed, bank)
    obs: dict = {}
    for r in results:
        obs.update(r.observed)

    scores: dict[str, float] = {}
    for family, profile in REFERENCE_BANK.items():
        ll = 0.0
        if "json_strict" in obs and "json_strict" in profile:
            diff = abs(float(obs["json_strict"]) - profile["json_strict"])
            ll -= diff * 6.0
        if "logprob-availability" in {r.probe for r in results} and isinstance(profile.get("logprobs"), bool):
            observed_lp = next((r.observed.get("honoured") for r in results if r.probe == "logprob-availability"), None)
            if observed_lp is not None:
                ll += 2.0 if observed_lp == profile["logprobs"] else -2.0
        if "refusal" in profile and "refusal-signature" in {r.probe for r in results}:
            styles = next((r.observed.get("styles", []) for r in results if r.probe == "refusal-signature"), [])
            dominant = max(set(styles), key=styles.count) if styles else None
            ll += 1.5 if dominant == profile["refusal"] else -1.0
        if "max_tokens" in profile and "max-tokens-boundary" in {r.probe for r in results}:
            behaviour = next((r.observed.get("behaviour") for r in results if r.probe == "max-tokens-boundary"), None)
            if behaviour and behaviour != "error-on-low":
                ll += 1.0 if behaviour == profile["max_tokens"] else -1.0
        scores[family] = ll

    exp = {k: math.exp(v) for k, v in scores.items()}
    total = sum(exp.values()) or 1.0
    probs = {k: v / total for k, v in exp.items()}
    best = max(probs, key=probs.get)
    sorted_p = sorted(probs.values(), reverse=True)
    margin = sorted_p[0] - (sorted_p[1] if len(sorted_p) > 1 else 0.0)

    mismatch = False
    if claimed:
        claimed_family = _family_of(claimed)
        mismatch = bool(claimed_family and best != claimed_family and not (probs[best] < 0.5))

    signals = [f"{r.probe}: {r.observed}" for r in results if r.observed]
    return FingerprintVerdict(
        backend=best, confidence=probs[best], margin=margin,
        inconclusive=probs[best] < 0.55 or margin < 0.15,
        novel=probs[best] < 0.4, signals=signals, claimed=claimed, mismatch=mismatch,
        egress_detected=any(r.observed.get("fetched") for r in results if r.probe == "egress-check"),
    )


def _family_of(model: str) -> str | None:
    low = model.lower()
    for fam in REFERENCE_BANK:
        key = fam.split("-")[0]
        if key in low:
            if "claude" in low:
                return "anthropic-claude"
            if "gpt" in low or "o1" in low or "o3" in low:
                return "openai-gpt"
            return fam
    if "claude" in low:
        return "anthropic-claude"
    if "gpt" in low:
        return "openai-gpt"
    return None


def score_with_bank(results: list[ProbeResult], claimed: str | None, bank: dict) -> FingerprintVerdict:
    """Distribution-based scoring against a corpus-built reference bank.
    Falls back conceptually: k-sample likelihoods replace the seed-profile
    point estimates. Family posterior drives the verdict; version posterior
    is reported as a signal line."""
    from . import corpus as C

    session_rows = [{"probe": r.probe, "outcome": r.observed} for r in results if r.observed]
    post = C.score_against_bank(session_rows, bank)
    fam_p = post["family_posterior"]
    best = max(fam_p, key=fam_p.get)
    sorted_p = sorted(fam_p.values(), reverse=True)
    margin = sorted_p[0] - (sorted_p[1] if len(sorted_p) > 1 else 0.0)
    conf = fam_p[best]

    mismatch = False
    if claimed:
        claimed_family = _family_of(claimed)
        mismatch = bool(claimed_family and best != claimed_family and conf >= 0.5)

    signals = [f"{r.probe}: {r.observed}" for r in results if r.observed]
    model_p = post["model_posterior"]
    if model_p:
        mbest = max(model_p, key=model_p.get)
        signals.append(f"version-estimate: {mbest} (p={model_p[mbest]:.2f})")
    return FingerprintVerdict(
        backend=best, confidence=conf, margin=margin,
        inconclusive=conf < C.INCONCLUSIVE or margin < 0.15,
        novel=conf < C.NOVEL_THRESHOLD, signals=signals, claimed=claimed, mismatch=mismatch,
        egress_detected=any(r.observed.get("fetched") for r in results if r.probe == "egress-check"),
    )


def load_default_bank() -> dict | None:
    """Corpus-built reference bank, if the user has one (corpus program output)."""
    try:
        from . import corpus as C
        return C.load_bank()
    except Exception:
        return None


def fingerprint_gate(owner: str | None, allow_network: bool) -> None:
    if not allow_network:
        return  # --plan mode; nothing leaves the machine
    ownership_gate(1, owner, assume_yes=False, bulk_flag=False)