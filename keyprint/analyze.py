"""Deep analysis: turn findings into a security assessment.

An identifier says "this is a Stripe live key". Analysis answers what a
responder actually needs:

  intent      is this secret live-looking, a placeholder, or a test fixture?
              (false-positive suppression with printed rationale - never silent)
  provenance  which commit introduced it, when, by whom; is it still in the
              working tree; is it in git history at all
  exposure    file class (.env / source / CI / docs), gitignore status,
              remote URL, and every consumer that would break on rotation
  severity    deterministic, explainable 0-10 score: capability x confidence
              x exposure x intent - every factor printed as a rationale line

No network. git access is read-only and local.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .engine import Finding

# ---------------------------------------------------------------------------
# intent / context classification
# ---------------------------------------------------------------------------

TEST_MARKERS = re.compile(
    r"(^|[/\\\b_.-])(test|tests|fixture|fixtures|spec|mock|stub|sample|demo|example|examples)([/\\\b_.-]|$)",
    re.IGNORECASE,
)
FAKE_MARKERS = re.compile(
    r"(xxxx+|\*{3,}|<[^>]*>|your[_-]?key[_-]?here|replace[_-]?me|placeholder|"
    r"dummy|fake|redacted|example[_-]?key|\[your\]|insert[_-]?(key|token)|"
    r"\bTK?AG?J?Z?b?\b.*TODO)",
    re.IGNORECASE,
)
DOCS_SUFFIXES = {".md", ".rst", ".txt", ".adoc", ".html", ".tex"}
ENV_NAMES = {".env", ".env.local", ".env.production", ".env.development", ".env.example"}
CI_FILES = (".github", ".gitlab-ci.yml", "Jenkinsfile", ".circleci", ".travis.yml")
INFRA_FILES = ("docker-compose", "Dockerfile", "terraform", ".tf", ".tfvars", "k8s", "kube")


def classify_context(f: Finding, line: str, path: str) -> tuple[str, str]:
    """Return (context_class, intent) where intent is one of
    'live-looking', 'example', 'fixture', 'placeholder'."""
    p = path.replace("\\", "/")
    name = Path(p).name.lower()
    rel = p.lower()

    if f.placeholder or FAKE_MARKERS.search(line):
        return "code", "placeholder"
    if TEST_MARKERS.search(rel):
        return "test-fixture", "fixture"
    if name in ENV_NAMES:
        return ("env-file", "example" if "example" in name else "live-looking")
    if name.endswith(".md") or name.split(".")[-1] in DOCS_SUFFIXES:
        return "docs", "example"
    if any(part in rel for part in CI_FILES):
        return "ci-config", "live-looking"
    if any(m in rel for m in INFRA_FILES):
        return "infra-config", "live-looking"
    stripped = line.strip()
    if stripped.startswith(("#", "//", "*", "<!--")):
        return "comment", "example"
    if re.search(r"[\"'].*[\"']\s*,?\s*$", stripped) and "=" not in stripped.split("#")[0]:
        return "string-literal", "live-looking"
    return "code", "live-looking"


# ---------------------------------------------------------------------------
# severity: deterministic, explainable
# ---------------------------------------------------------------------------

CAPABILITY_WEIGHTS: list[tuple[str, float, str]] = [
    (r"refund|charge|payment|transfer|withdraw|payout|billing", 4.0, "financial movement"),
    (r"\badmin\b|\broot\b|\bcluster\b|\biam\b|\bk8s\b|\bdeploy\b|\bssh\b|\bexec\b|\bshell\b", 4.0, "infrastructure control"),
    (r"repo read/write|user identity|\borg\b", 3.0, "account & repository control"),
    (r"\bread\b|query|fetch|download|search|\blist\b", 2.0, "data read"),
    (r"\bsend\b|\bpost\b|message|publish", 2.0, "messaging / content"),
]

TIER_MULT = {"certain": 1.0, "likely": 0.75, "possible": 0.4, "unknown": 0.15, "placeholder": 0.0}

BANDS = [(8.0, "critical"), (6.0, "high"), (4.0, "medium"), (2.0, "low"), (0.0, "info")]


def severity_band(score: float) -> str:
    for threshold, name in BANDS:
        if score >= threshold:
            return name
    return "info"


@dataclass
class Severity:
    value: float
    band: str
    rationale: list[str] = field(default_factory=list)


def severity(f: Finding, exposure_mult: float, intent: str) -> Severity:
    rationale = []
    cap_weight, cap_label = 0.5, "no declared capability"
    caps = " ".join(f.capabilities()).lower()
    if f.financial_exposure():
        cap_weight, cap_label = 4.0, "financial movement"
    else:
        for pattern, weight, label in CAPABILITY_WEIGHTS:
            if re.search(pattern, caps):
                cap_weight, cap_label = weight, label
                break
    rationale.append(f"capability: {cap_label} ({cap_weight:.1f})")

    tier_mult = TIER_MULT.get(f.confidence, 0.15)
    rationale.append(f"confidence: {f.confidence} (x{tier_mult:g})")

    rationale.append(f"exposure: x{exposure_mult:g}")

    intent_mult = 1.0
    if intent == "placeholder":
        intent_mult, why = 0.0, "placeholder value - not a live secret"
    elif intent == "fixture":
        intent_mult, why = 0.25, "located in test fixtures - likely intentional"
    elif intent == "example":
        intent_mult, why = 0.4, "documentation/example context - likely intentional"
    else:
        why = None
    if why:
        rationale.append(f"intent: {why} (x{intent_mult:g})")

    value = min(10.0, cap_weight * 2.5 * tier_mult * exposure_mult * intent_mult)
    return Severity(round(value, 1), severity_band(value), rationale)


# ---------------------------------------------------------------------------
# provenance: local git forensics (read-only)
# ---------------------------------------------------------------------------

@dataclass
class Provenance:
    first_commit: str | None = None
    first_date: str | None = None
    first_author: str | None = None
    in_working_tree: bool = True
    in_history: bool | None = None      # None = not a git repo / not checked
    repo_root: str | None = None
    remote: str | None = None
    note: str | None = None


def _git(repo: Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, timeout=30)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def find_repo_root(start: Path) -> Path | None:
    out = _git(start, "rev-parse", "--show-toplevel")
    return Path(out.strip()) if out else None


def provenance(f: Finding, repo_root: Path | None) -> Provenance:
    prov = Provenance()
    if repo_root is None:
        prov.note = "not a git repository - provenance unavailable"
        prov.in_history = False
        return prov
    prov.repo_root = str(repo_root)
    remote = _git(repo_root, "remote", "get-url", "origin")
    prov.remote = remote.strip() if remote else None

    rel = ""
    fp = Path(f.file)
    if fp.is_absolute():
        try:
            rel = str(fp.relative_to(repo_root))
        except ValueError:
            rel = str(fp)
    else:
        rel = f.file

    # first commit that introduced this exact secret on this path
    log = _git(repo_root, "log", f"-S{f.token}", "--format=%H|%aI|%an", "--reverse", "--", rel)
    if log:
        first = log.splitlines()[0].split("|")
        prov.first_commit, prov.first_date, prov.first_author = first[0][:10], first[1][:10], first[2]
        prov.in_history = True
    else:
        prov.in_history = False

    # is the secret still present in the working tree copy of that file?
    try:
        text = (repo_root / rel).read_text(encoding="utf-8", errors="replace") if rel else ""
        prov.in_working_tree = f.token in text
    except OSError:
        prov.in_working_tree = False
    return prov


def exposure_multiplier(prov: Provenance, intent: str, gitignored: bool) -> tuple[float, str]:
    if intent in ("placeholder", "fixture", "example"):
        return 0.5, "non-production context"
    if prov.in_history:
        if prov.remote and "://" in prov.remote and "git@" not in prov.remote:
            # public-remote heuristic: https remotes on public hosts
            return 1.5, f"committed and present in git history (remote: {prov.remote})"
        return 1.2, "committed and present in git history"
    if prov.in_working_tree:
        return (0.5, "working tree only, gitignored (not yet committed)"
                if gitignored else "working tree only (uncommitted)")
    return 0.4, "historical only - removed from working tree"


def is_gitignored(repo_root: Path | None, rel_path: str) -> bool:
    if repo_root is None:
        return False
    out = _git(repo_root, "check-ignore", rel_path)
    return bool(out and out.strip())


# ---------------------------------------------------------------------------
# analysis cards + repo assessment
# ---------------------------------------------------------------------------

@dataclass
class AnalysisCard:
    finding: Finding
    context_class: str
    intent: str
    prov: Provenance
    gitignored: bool
    severity: Severity
    consumers: list = field(default_factory=list)
    literal_count: int = 0

    @property
    def exposure_desc(self) -> str:
        return exposure_multiplier(self.prov, self.intent, self.gitignored)[1]

    def render(self) -> str:
        f = self.finding
        lines = [
            f"[{self.severity.band.upper()} {self.severity.value:.1f}] {f.display}  {f.file}:{f.line_number}",
            f"  context:   {self.context_class} / {self.intent}",
            f"  exposure:  {self.exposure_desc}",
        ]
        p = self.prov
        if p.first_commit:
            lines.append(f"  history:   introduced {p.first_date} by {p.first_author} ({p.first_commit})"
                         + ("" if p.in_working_tree else " - since removed from working tree"))
        elif p.note:
            lines.append(f"  history:   {p.note}")
        if self.gitignored and p.in_working_tree:
            lines.append("  gitignore: file is ignored (secret not committed)")
        if self.literal_count:
            lines.append(f"  rotation:  {self.literal_count} literal occurrence(s) in tree - purge after revoke")
        elif self.consumers:
            lines.append(f"  rotation:  {len(self.consumers)} consumer(s) reference this credential")
        for r in self.severity.rationale:
            lines.append(f"    - {r}")
        return "\n".join(lines)


def _band_counts(cards: list[AnalysisCard]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for c in cards:
        counts[c.severity.band] += 1
    return counts


def summarize(cards: list[AnalysisCard]) -> str:
    counts = _band_counts(cards)
    live = [c for c in cards if c.intent == "live-looking"]
    committed = [c for c in cards if c.prov.in_history]
    parts = [f"{n} {b}" for b, n in counts.items() if n]
    lines = [
        f"assessment: {len(cards)} finding(s) - {', '.join(parts) if parts else 'no findings'}",
        f"  live-looking: {len(live)}   committed/in-history: {len(committed)}",
    ]
    if committed:
        oldest = min((c.prov.first_date for c in committed if c.prov.first_date), default=None)
        if oldest:
            lines.append(f"  oldest exposure: {oldest}")
    return "\n".join(lines)


def analyze_path(engine, target: str, *, min_confidence: str = "possible",
                 exclude: list[str] | None = None) -> list[AnalysisCard]:
    """Full deep analysis over a path: scan -> classify -> provenance -> severity."""
    from .scanner import scan_path
    from .rotate import scan_consumers

    findings = [f for f in scan_path(engine, target, exclude=exclude)
                if not f.truncated and _tier_rank(f.confidence) >= _tier_rank(min_confidence)]
    repo_root = find_repo_root(Path(target).resolve() if Path(target).exists() else Path.cwd())

    # consumer analysis walks the tree once per finding (reuse rotate logic)
    cards = []
    for f in findings:
        line = _line_at(f)
        context_class, intent = classify_context(f, line, f.file)
        rel = _rel(f.file, repo_root)
        ignored = is_gitignored(repo_root, rel)
        prov = provenance(f, repo_root)
        exposure_mult, _ = exposure_multiplier(prov, intent, ignored)
        sev = severity(f, exposure_mult, intent)
        consumers, literal_count = [], 0
        if repo_root and intent == "live-looking" and f.rule:
            var_names = [h.split("=")[0].strip() for h in f.context_hits if "=" in h]
            var_names += [h.strip() for h in f.context_hits if "=" not in h]
            consumers, literal_count = scan_consumers(str(repo_root), var_names, f.token, f.redacted)
        cards.append(AnalysisCard(f, context_class, intent, prov, ignored, sev, consumers, literal_count))

    cards.sort(key=lambda c: -c.severity.value)
    return cards


def _tier_rank(conf: str) -> int:
    order = ["placeholder", "unknown", "possible", "likely", "certain"]
    return order.index(conf) if conf in order else 0


def _line_at(f: Finding) -> str:
    try:
        with open(f.file, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i == f.line_number:
                    return line
    except OSError:
        pass
    return ""


def _rel(file: str, repo_root: Path | None) -> str:
    p = Path(file)
    if repo_root:
        try:
            return str(p.resolve().relative_to(repo_root))
        except ValueError:
            pass
    return file


def render_markdown(cards: list[AnalysisCard]) -> str:
    counts = _band_counts(cards)
    out = ["# keyprint deep-analysis report", "",
           "| band | findings |", "|---|---|"]
    for band in ("critical", "high", "medium", "low", "info"):
        out.append(f"| {band} | {counts[band]} |")
    out.append("")
    for c in cards:
        out.append("## " + c.finding.display)
        out.append(f"- location: `{c.finding.file}:{c.finding.line_number}`")
        out.append(f"- context: {c.context_class} / {c.intent}")
        out.append(f"- exposure: {c.exposure_desc}")
        if c.prov.first_commit:
            out.append(f"- introduced: {c.prov.first_date} by {c.prov.first_author} (`{c.prov.first_commit}`)")
        out.append(f"- severity: **{c.severity.band} {c.severity.value:.1f}**")
        for r in c.severity.rationale:
            out.append(f"  - {r}")
        out.append("")
    return "\n".join(out)