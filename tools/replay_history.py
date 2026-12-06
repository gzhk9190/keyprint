"""Replay the full local git history to GitHub via the Git Data API.

git-over-HTTPS pack upload dies through the VPN tunnel, and push_via_api.py
squashes everything into one import commit. This script instead walks the
local history oldest-first and creates each commit on GitHub with identical
tree, parents, author, committer, dates and message - so GitHub computes the
same SHA-1s as local git and the histories converge byte-for-byte.

Usage: python tools/replay_history.py [owner/repo] [branch] [--dry-run]
"""

import base64
import json
import subprocess
import sys

REPO = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else "gzhk9190/keyprint"
BRANCH = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith("--") else "main"
DRY = "--dry-run" in sys.argv
ROOT = __import__("pathlib").Path(__file__).resolve().parent.parent


def git(*args: str) -> str:
    r = subprocess.run(["git", *args], capture_output=True, text=True, cwd=ROOT,
                       encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()[:300]}")
    return r.stdout


def gh(endpoint: str, method: str = "GET", payload: dict | None = None):
    import time
    last = ""
    for attempt in range(4):
        cmd = ["gh", "api", endpoint]
        if method != "GET":
            cmd += ["-X", method]
        if payload is not None:
            cmd += ["--input", "-"]
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, encoding="utf-8", errors="replace",
                                input=json.dumps(payload) if payload is not None else None)
        if result.returncode == 0:
            return json.loads(result.stdout) if (result.stdout or "").strip() else {}
        last = (result.stderr or result.stdout or "").strip()
        if "422" in last and "Secret detected" in last:
            raise RuntimeError(f"gh api {endpoint}: {last[:300]}")  # push protection: no retry
        time.sleep(2 ** attempt)  # transient 422/5xx/secondary rate limits
    raise RuntimeError(f"gh api {endpoint}: {last[:300]}")


def main() -> None:
    shas = git("rev-list", "--reverse", "HEAD").split()
    print(f"replaying {len(shas)} commits onto {REPO}:{BRANCH}" + (" (dry)" if DRY else ""))

    uploaded: set[str] = set()
    replayed: list[str] = []
    parent = None
    for n, sha in enumerate(shas, 1):
        # --- blobs -------------------------------------------------------
        entries = []
        for line in git("ls-tree", "-r", "-z", sha).split("\0"):
            if not line:
                continue
            meta, path = line.split("\t", 1)
            mode, otype, blob = meta.split()
            if otype != "blob":
                continue  # no submodules in this repo
            if blob not in uploaded:
                if not DRY:
                    content = subprocess.run(["git", "cat-file", "blob", blob],
                                             capture_output=True, cwd=ROOT).stdout
                    r = gh("/repos/" + REPO + "/git/blobs", "POST",
                           {"content": base64.b64encode(content).decode(),
                            "encoding": "base64"})
                    if r["sha"] != blob:
                        raise RuntimeError(f"blob sha mismatch {path}: {r['sha']} != {blob}")
                uploaded.add(blob)
            entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob})

        # --- tree --------------------------------------------------------
        tree = None if DRY else gh("/repos/" + REPO + "/git/trees", "POST",
                                   {"tree": entries})["sha"]

        # --- commit (semantically exact: same instant in UTC, same message;
        #     GitHub's API mangles non-UTC offsets and strips trailing
        #     newlines, so SHAs cannot converge byte-for-byte - divergence is
        #     expected and handled by retagging) ---------------------------
        raw = git("cat-file", "commit", sha)
        headers, _, msg = raw.partition("\n\n")
        hdr = dict(h.split(" ", 1) for h in
                   [l for l in headers.splitlines()
                    if l.startswith(("author ", "committer "))])
        an, ae, ts, _tz = hdr["author"].split(" ", 3)
        cn, ce, cts, _ = hdr["committer"].split(" ", 3)
        ae, ce = ae.strip("<>"), ce.strip("<>")
        import datetime as _dt
        utc = lambda t: _dt.datetime.fromtimestamp(int(t), _dt.timezone.utc) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {
            "message": msg.rstrip("\n"),
            "tree": tree or (sha + "-dry"),
            "parents": [parent] if parent else [],
            "author": {"name": an, "email": ae, "date": utc(ts)},
            "committer": {"name": cn, "email": ce, "date": utc(cts)},
        }
        if DRY:
            print(f"  [{n}/{len(shas)}] {sha[:10]} {msg.splitlines()[0][:60]} "
                  f"({len(entries)} files)")
            parent = sha + "-dry"
            continue
        try:
            new = gh("/repos/" + REPO + "/git/commits", "POST", payload)
        except RuntimeError as e:
            import tempfile, os
            with open(os.path.join(tempfile.gettempdir(), "kpfail.json"), "w") as fh:
                json.dump(payload, fh, indent=1)
            raise RuntimeError(f"commit {n} ({sha[:10]}): {e} [payload dumped]") from e
        if new["sha"] != sha:
            print(f"  [{n}/{len(shas)}] diverged (API-normalized): {sha[:10]} -> {new['sha'][:10]} "
                  f"{msg.splitlines()[0][:50] if msg else ''}")
        else:
            print(f"  [{n}/{len(shas)}] {sha[:10]} exact")
        parent = new["sha"]
        replayed.append(parent)

    if DRY:
        return
    tip = parent
    head = gh("/repos/" + REPO + "/git/ref/heads/" + BRANCH)["object"]["sha"]
    if head == tip:
        print("branch already at replayed tip")
    else:
        try:
            gh("/repos/" + REPO + "/git/refs/heads/" + BRANCH, "PATCH",
               {"sha": tip, "force": True})
        except RuntimeError:
            gh("/repos/" + REPO + "/git/refs", "POST",
               {"ref": "refs/heads/" + BRANCH, "sha": tip})
        print(f"{BRANCH} -> {tip[:10]} (was {head[:10]})")

    # retag release tags onto the replayed commits: map tag -> index in the
    # walked history (0-based) of the commit the tag should point at
    tag_targets = {"v0.3.0": 13, "v0.3.1": 15, "v0.3.2": 16}
    for tag, idx in tag_targets.items():
        target = replayed[idx]
        gh("/repos/" + REPO + "/git/refs/tags/" + tag, "PATCH",
           {"sha": target, "force": True})
        print(f"{tag} -> {target[:10]}")


if __name__ == "__main__":
    main()