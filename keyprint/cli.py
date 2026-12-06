"""keyprint command-line interface.

Subcommands:
  explain      attribute one key from an argument or stdin (offline)
  scan         scan files/directories (offline)
  verify       authorized liveness check of keys you own (networked, gated)
  fingerprint  model fingerprinting plan or run (gated)
  rules        list / export the rule corpus
  selftest     run the built-in fixture suite against the engine
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, style
from .engine import Engine
from .report import RENDERERS
from .ruleset import load_rules
from .scanner import scan_git_history, scan_path, scan_stdin

from .style import BOLD, CYAN, DIM, GREEN, MAGENTA, RESET, YELLOW, paint


def _engine(args) -> Engine:
    return Engine(load_rules(getattr(args, "rules", None)))


# ---------------------------------------------------------------- explain
def cmd_explain(args) -> int:
    engine = _engine(args)
    text = args.text if args.text else sys.stdin.read()
    findings = engine.scan_text(text, file="<input>")
    trunc = engine.explain_truncated(text)
    if trunc:
        # truncated attribution outranks the generic unknown fallback
        findings = [f for f in findings if f.provider != "unknown"] + trunc
    if args.format == "text":
        if not findings:
            print("no attribution: input does not match any known credential format "
                  "and is not a truncated key.")
            return 1
        for f in findings:
            secret = f.token if args.show_secret else f.redacted
            tok_c, lbl_c = style.tier_colors(f.confidence)
            print(paint(secret, tok_c) + "  " + paint(f.title, lbl_c)
                  + paint(f" ({f.confidence})", DIM)
                  + (paint(" [PLACEHOLDER]", MAGENTA) if f.placeholder else ""))
            print(paint(f"  evidence: {f.score.render_evidence()}", DIM))
            if f.alternatives:
                print(paint(f"  also consistent with: {', '.join(f.alternatives)}", DIM))
            if f.capabilities():
                print(paint(f"  capabilities: ", DIM) + paint("; ".join(f.capabilities()), YELLOW))
            if f.financial_exposure():
                print(paint(f"  financial exposure: ", DIM) + paint(f.financial_exposure(), YELLOW))
            if f.revoke_url():
                print(paint("  revoke: ", DIM) + paint(f.revoke_url(), GREEN))
            if f.truncated:
                print(paint("  note: truncated key - attribution from prefix + shape; verification impossible", DIM))
    else:
        print(RENDERERS[args.format](findings, args.show_secret))
    return 0


# ----------------------------------------------------------------- rotate
def cmd_rotate(args) -> int:
    from .rotate import build_plan, plan_from_json_report, render_plan
    from .style import paint, BOLD, RED, DIM
    tree = args.tree or "."
    plans = []
    if args.scan_json:
        plans = plan_from_json_report(args.scan_json, tree)
        if not plans:
            print("no findings with rules in that scan report; nothing to rotate.")
            return 1
    else:
        engine = _engine(args)
        findings = engine.scan_text(args.key, file="<arg>")
        if not findings or all(f.rule is None for f in findings):
            findings = engine.explain_truncated(args.key)
        real = [f for f in findings if f.rule and f.confidence in ("certain", "likely", "possible")]
        if not real:
            print("cannot rotate: input does not match any known credential format.")
            return 1
        best = max(real, key=lambda f: f.score.value)
        plans = [build_plan(best, tree)]
    if args.format == "text":
        for plan in plans:
            print(render_plan(plan))
            print()
        print(paint("reminder: rotate replacement FIRST, revoke LAST. Ordering is deliberate.", DIM))
    else:
        import json as _json
        print(_json.dumps([p.to_dict() for p in plans], indent=2))
    return 0


# ------------------------------------------------------------------- scan
def cmd_scan(args) -> int:
    engine = _engine(args)
    findings: list = []
    if args.git_history:
        findings.extend(scan_git_history(engine, args.paths[0]))
    for p in args.paths:
        if p == "-":
            findings.extend(scan_stdin(engine))
        else:
            findings.extend(scan_path(engine, p, exclude=args.exclude))
    min_rank = {"placeholder": 0, "unknown": 1, "possible": 2, "likely": 3, "certain": 4}
    floor = min_rank[args.min_confidence]
    findings = [f for f in findings if min_rank.get(f.confidence, 0) >= floor] if not args.all else findings
    print(RENDERERS[args.format](findings, args.show_secret))
    return 1 if (args.fail_on_findings and findings) else 0


# ---------------------------------------------------------------- analyze
def cmd_analyze(args) -> int:
    from . import analyze as A
    engine = _engine(args)
    cards = A.analyze_path(engine, args.paths[0], min_confidence=args.min_confidence,
                           exclude=getattr(args, "exclude", None))
    if args.format == "json":
        import json as _json
        out = []
        for c in cards:
            f = c.finding
            out.append({
                "file": f.file, "line": f.line_number, "provider": f.provider,
                "title": f.title, "confidence": f.confidence,
                "secret_redacted": f.redacted,
                "context_class": c.context_class, "intent": c.intent,
                "severity": c.severity.value, "band": c.severity.band,
                "rationale": c.severity.rationale,
                "provenance": {"first_commit": c.prov.first_commit,
                               "first_date": c.prov.first_date,
                               "first_author": c.prov.first_author,
                               "in_working_tree": c.prov.in_working_tree,
                               "in_history": c.prov.in_history,
                               "remote": c.prov.remote},
                "gitignored": c.gitignored,
                "consumers": len(c.consumers), "literal_occurrences": c.literal_count,
                "capabilities": list(f.capabilities()),
                "revoke_url": f.revoke_url(),
            })
        print(_json.dumps(out, indent=2))
    elif args.format == "markdown":
        print(A.render_markdown(cards))
    else:
        print(A.summarize(cards))
        print()
        for c in cards:
            print(c.render())
            print()
    if args.fail_on_critical and any(c.severity.band == "critical" for c in cards):
        return 1
    return 0


# ----------------------------------------------------------------- verify
def cmd_verify(args) -> int:
    from . import verify as V
    keys: list[tuple[str, str]] = []  # (provider, key)
    for item in args.keys:
        if ":" in item and item.split(":", 1)[0] in V.SPECS:
            provider, key = item.split(":", 1)
        elif args.provider:
            provider, key = args.provider, item
        else:
            sys.stderr.write(f"cannot infer provider for key {item[:6]}…; pass --provider or provider:key\n")
            return 2
        keys.append((provider, key))
    V.ownership_gate(len(keys), args.authorized_owner, args.yes, args.i_know_this_is_bulk)
    rc = 0
    for provider, key in keys:
        spec = V.SPECS[provider]
        print(f"[{provider}] about to call: {spec.describe()}")
        try:
            result = V.verify_key(provider, key, basic=args.basic)
        except ConnectionError as e:
            print(f"[{provider}] {e}")
            rc = 1
            continue
        hint = key[:6] + "…" + key[-4:] if len(key) > 12 else "****"
        print(result.render(hint))
        if result.liveness in ("valid",):
            print("  action: no action needed (your key)")
        elif result.liveness in ("revoked-or-invalid",):
            print("  action: rotate if you expected this key to be valid")
        print()
    print(f"audit log (local only): {V.AUDIT_LOG}")
    return rc


# ------------------------------------------------------------ fingerprint
def cmd_fingerprint(args) -> int:
    from . import fingerprint as F
    from . import corpus as C

    if getattr(args, "record_transcript", None):
        rows = C.ingest_transcript(args.record_transcript)
        path = C.save_rows(rows)
        signed = ""
        try:
            m = C.sign_manifest(C.load_rows())
            signed = f", manifest signed ({m['count']} rows, {len(m['models'])} models)"
        except RuntimeError:
            signed = ", corpus UNSIGNED (set KEYPRINT_CORPUS_KEY to sign)"
        print(f"ingested {len(rows)} row(s) -> {path}{signed}")
        print("provenance per row: request/response SHA-256, system-prompt hash, request_id")
        return 0

    if getattr(args, "corpus_stats", False):
        n, problems = C.verify_corpus()
        rows = C.load_rows()
        src = f"{n} rows in {C.CORPUS_DIR}"
        synthetic = False
        if not rows:
            rows = C.synthetic_corpus()
            synthetic = True
            src = f"no corpus on disk - SYNTHETIC fixture corpus ({len(rows)} rows, seed 1337)"
        print(src)
        for p in problems:
            print(f"  WARNING: {p}")
        mi = C.mutual_information(rows)
        kept = C.select_probes(rows)
        print(f"\nprobe discrimination (mutual information, bits){' - SYNTHETIC' if synthetic else ''}:")
        for probe, v in mi.items():
            keep = "keep" if (probe, v) in kept or any(p == probe for p, _ in kept) else "PRUNE"
            print(f"  {probe:24s} {v:6.3f}  {keep}")
        print(f"\nselection: keep {len(kept)} probe(s) at MI >= 0.05 (20 sharp > 200 blunt)")
        return 0

    if getattr(args, "eval_corpus", False):
        rows = C.load_rows()
        synthetic = not rows
        if synthetic:
            rows = C.synthetic_corpus()
        label = "SYNTHETIC fixture corpus - pipeline verification only" if synthetic else "recorded corpus"
        print(f"accuracy eval on {label} ({len(rows)} rows, {len(C.sessions_from_rows(rows))} sessions)")
        print()
        cw = C.eval_closed_world(rows)
        print(cw.render())
        print()
        families = sorted({r["family"] for r in rows})
        for fam in families:
            ow = C.eval_open_world(rows, fam)
            print(ow.render())
            print()
        if synthetic:
            print("these numbers validate the pipeline, not the probes.")
            print("real numbers: record transcripts from endpoints you own ->")
            print("  keyprint fingerprint --record-transcript captures.json")
            print("  keyprint fingerprint --eval   (re-run on the recorded corpus)")
        return 0

    if args.build_corpus:
        rows = C.load_rows()
        synthetic = not rows
        if synthetic:
            rows = C.synthetic_corpus()
        bank = C.build_bank(rows)
        path = C.save_bank(bank)
        src = "SYNTHETIC (seed profiles + noise)" if synthetic else "recorded corpus"
        print(f"reference bank built from {src}: {len(bank['families'])} families, "
              f"{len(bank['models'])} models, {bank['n_rows']} rows -> {path}")
        if synthetic:
            print("the bank now carries seed-profile distributions; scoring uses them")
            print("automatically. Rebuild from real transcripts to trust version-level verdicts.")
        else:
            print("scoring now uses k-sample distributions from your recorded corpus.")
        return 0

    if not args.allow_network:
        print(f"probe plan (offline; nothing will be called): {F.TOTAL_CALLS} requests")
        for p in F.PROBE_PLAN:
            print(f"  {p['id']:22s} x{p['calls']}  {p['desc']}")
        print(f"\nreference families: {', '.join(F.REFERENCE_BANK)}")
        print(f"note: {F.SEED_NOTE}")
        print("\nto run live: add --allow-network (requires --authorized-owner)")
        return 0
    F.fingerprint_gate(args.authorized_owner, args.allow_network)
    results, egress = F.run_probes(args.endpoint, args.key, args.model)
    verdict = F.score(results, args.claims)
    key_hint = args.key[:6] + "…" + args.key[-4:] if len(args.key) > 12 else "****"
    print(verdict.render(args.endpoint, key_hint))
    return 0 if not verdict.inconclusive else 3


# ------------------------------------------------------------------ rules
def cmd_rules(args) -> int:
    rules = load_rules(args.rules)
    if args.rules_cmd == "list":
        for r in rules:
            cs = f" checksum={r.checksum}" if r.checksum else ""
            ver = f" verifiable" if r.verify else ""
            print(f"{r.provider:16s} {r.id:34s}{cs}{ver}")
        print(f"\n{len(rules)} rules")
    elif args.rules_cmd == "export":
        from .export import export_rules
        print(export_rules(rules, args.format))
    return 0


# --------------------------------------------------------------- selftest
def cmd_selftest(args) -> int:
    engine = _engine(args)
    total = passed = 0
    failures = []
    table = []
    for rule in engine.rules:
        ctx = f"{rule.context[0]}=" if rule.context else ""
        for fx in rule.fixtures.get("valid", []):
            total += 1
            found = engine.scan_text(f"{ctx}{fx}")
            hit = next((f for f in found if f.rule and f.rule.id == rule.id
                        and f.confidence in ("certain", "likely")), None)
            if hit:
                passed += 1
            else:
                confs = ", ".join(f"{f.rule.id}:{f.confidence}" if f.rule else "entropy-fallback" for f in found) or "none"
                failures.append(f"  MISS {rule.id}: {fx[:20]}… got [{confs}]")
        for fx in rule.fixtures.get("invalid", []):
            total += 1
            found = engine.scan_text(f"{ctx}{fx}")
            bad = next((f for f in found if f.rule and f.rule.id == rule.id
                        and f.confidence in ("certain", "likely")), None)
            if not bad:
                passed += 1
            else:
                failures.append(f"  FALSE-POSITIVE {rule.id}: {fx[:20]}… scored {bad.confidence}")
        for fx in rule.fixtures.get("truncated", []):
            if not fx:
                continue
            total += 1
            found = engine.explain_truncated(fx)
            hit = next((f for f in found if f.rule and f.rule.id == rule.id), None)
            if hit:
                passed += 1
            else:
                failures.append(f"  TRUNC-MISS {rule.id}: {fx[:20]}…")
        table.append((rule.provider, rule.id, bool(rule.checksum), bool(rule.verify)))
    print(f"selftest: {passed}/{total} fixture checks passed ({len(table)} rules)")
    if failures:
        print("failures:")
        print("\n".join(failures))
        return 1
    return 0


# ------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="keyprint",
                                description="Offline attribution of API keys and secrets.")
    p.add_argument("--version", action="version", version=f"keyprint {__version__}")
    p.add_argument("--no-color", action="store_true",
                   help="disable colored output (also honors NO_COLOR; auto-off when piped)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--rules", action="append", default=[],
                        help="extra rule file or directory (layered over the bundled corpus)")
        sp.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
        sp.add_argument("--show-secret", action="store_true",
                        help="print full secrets (default: redacted to last 4)")

    ep = sub.add_parser("explain", help="attribute one key (offline)")
    ep.add_argument("text", nargs="?", help="key or text containing a key; stdin if omitted")
    ep.add_argument("--all", action="store_true", help="include placeholder findings")
    common(ep)
    ep.set_defaults(func=cmd_explain)

    rp2 = sub.add_parser("rotate", help="pre-rotation runbook: what breaks if this key is revoked")
    rp2.add_argument("key", nargs="?", help="the key to rotate (or omit with --scan-json)")
    rp2.add_argument("--scan-json", help="a keyprint --format json scan report to plan for all findings")
    rp2.add_argument("--tree", default=".", help="project tree to analyze for consumers (default: cwd)")
    common(rp2)
    rp2.set_defaults(func=cmd_rotate)

    sp = sub.add_parser("scan", help="scan files/directories (offline)")
    sp.add_argument("paths", nargs="+", help="files or directories; '-' for stdin")
    sp.add_argument("--min-confidence", choices=["placeholder", "unknown", "possible", "likely", "certain"],
                    default="possible")
    sp.add_argument("--all", action="store_true", help="report placeholder findings too")
    sp.add_argument("--git-history", action="store_true", help="also scan full git history of the first path")
    sp.add_argument("--fail-on-findings", action="store_true", help="exit 1 when findings above threshold exist (CI)")
    sp.add_argument("--exclude", action="append", default=[],
                    help="glob patterns to skip (repeatable); matches path or filename")
    common(sp)
    sp.set_defaults(func=cmd_scan)

    ap = sub.add_parser("analyze", help="deep analysis: intent, provenance, exposure, severity per finding")
    ap.add_argument("paths", nargs="+", help="files or directories to analyze")
    ap.add_argument("--min-confidence", choices=["unknown", "possible", "likely", "certain"],
                    default="possible")
    ap.add_argument("--exclude", action="append", default=[],
                    help="glob patterns to skip (repeatable); matches path or filename")
    ap.add_argument("--fail-on-critical", action="store_true", help="exit 1 when critical findings exist (CI)")
    common(ap)
    ap.set_defaults(func=cmd_analyze)

    vp = sub.add_parser("verify", help="authorized liveness check (networked, gated)")
    vp.add_argument("keys", nargs="+", help="KEY or provider:KEY items")
    vp.add_argument("--provider", help="provider for keys given without a provider: prefix")
    vp.add_argument("--basic", help="base64 user:pass for providers needing Basic auth (e.g. twilio)")
    vp.add_argument("--authorized-owner", help="ownership attestation (your identity)")
    vp.add_argument("--yes", action="store_true", help="skip confirmation prompt")
    vp.add_argument("--i-know-this-is-bulk", action="store_true", help="allow >10 verifications per run")
    vp.set_defaults(func=cmd_verify)

    fp = sub.add_parser("fingerprint", help="model fingerprinting behind an endpoint")
    fp.add_argument("--endpoint", help="OpenAI-compatible base URL")
    fp.add_argument("--key", help="API key for the endpoint")
    fp.add_argument("--model", default="", help="model id to request (if required by endpoint)")
    fp.add_argument("--claims", default=None, help="model name the seller claims to serve")
    fp.add_argument("--authorized-owner", help="ownership attestation")
    fp.add_argument("--allow-network", action="store_true", help="execute live probes (default: plan only)")
    fp.add_argument("--build-corpus", action="store_true", help="build reference_bank.json from recorded rows (synthetic if none)")
    fp.add_argument("--record-transcript", metavar="FILE", help="ingest a recorded probe transcript (JSON) into the corpus")
    fp.add_argument("--corpus-stats", action="store_true", help="corpus verification + probe mutual-information table")
    fp.add_argument("--eval", dest="eval_corpus", action="store_true", help="accuracy eval: top-1, ECE, open-world rejection")
    fp.set_defaults(func=cmd_fingerprint)

    rp = sub.add_parser("rules", help="inspect or export the rule corpus")
    rsub = rp.add_subparsers(dest="rules_cmd", required=True)
    lp = rsub.add_parser("list")
    common(lp)
    xp = rsub.add_parser("export")
    xp.add_argument("--format", choices=["gitleaks", "trufflehog", "semgrep", "nuclei", "keyprint"], required=True)
    xp.add_argument("--out", help="write to file instead of stdout")
    xp.add_argument("--rules", action="append", default=[])
    xp.set_defaults(func=cmd_rules, format="text")
    rp.set_defaults(func=cmd_rules)

    st = sub.add_parser("selftest", help="run built-in fixture checks against the engine")
    common(st)
    st.set_defaults(func=cmd_selftest)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("help", "/?", "-?", "/help", "-help",
                            "--help", "-h") and len(argv) == 1:
        argv = ["--help"]
    elif argv and argv[0] in ("help", "/?", "-?"):
        # `keyprint help scan` / `keyprint /? scan` == `keyprint scan --help`
        argv = argv[1:] + ["--help"]
    elif argv and argv[0] == "help":
        # `keyprint help scan` == `keyprint scan --help`
        argv = argv[1:] + ["--help"]
    args = build_parser().parse_args(argv)
    style.enable_windows_ansi()
    style.set_enabled(style.decide() and not getattr(args, "no_color", False))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())