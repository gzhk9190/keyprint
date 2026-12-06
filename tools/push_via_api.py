"""Push the local git tree to GitHub via the Git Data API (bypasses broken
git-over-HTTPS upload through the VPN tunnel). Creates ONE initial commit
containing the exact local tree of HEAD, then points origin/main at it.

Usage: python tools/push_via_api.py [owner/repo] [branch]
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

REPO = sys.argv[1] if len(sys.argv) > 1 else "gzhk9190/keyprint"
BRANCH = sys.argv[2] if len(sys.argv) > 2 else "main"
ROOT = Path(__file__).resolve().parent.parent


def gh(endpoint: str, method: str = "GET", payload: dict | None = None):
    cmd = ["gh", "api", endpoint]
    if method != "GET":
        cmd += ["-X", method]
    if payload is not None:
        cmd += ["--input", "-"]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                            input=json.dumps(payload) if payload is not None else None)
    if result.returncode != 0:
        raise RuntimeError(f"gh api {endpoint} failed: {result.stderr.strip()[:400]}")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def main() -> int:
    files = subprocess.run(["git", "ls-files"], capture_output=True, text=True,
                           cwd=ROOT, check=True).stdout.splitlines()
    files = [f for f in files if f.strip()]
    print(f"pushing {len(files)} tracked files to {REPO}:{BRANCH}")

    entries = []
    for rel in files:
        data = (ROOT / rel).read_bytes()
        blob = gh(f"repos/{REPO}/git/blobs", "POST", {
            "content": base64.b64encode(data).decode(),
            "encoding": "base64",
        })
        entries.append({"path": rel, "mode": "100644", "type": "blob", "sha": blob["sha"]})
        print(f"  blob {rel} ({len(data)} bytes)")

    tree = gh(f"repos/{REPO}/git/trees", "POST", {"tree": entries})
    commit_msg = subprocess.run(["git", "log", "-1", "--format=%B"],
                                capture_output=True, text=True, cwd=ROOT).stdout.strip()
    commit = gh(f"repos/{REPO}/git/commits", "POST", {
        "message": commit_msg + "\n\n(imported via Git Data API: local HTTPS push blocked by tunnel)",
        "tree": tree["sha"],
        "parents": [],
    })
    # branch may exist (bootstrap commit) - update it, else create it
    try:
        gh(f"repos/{REPO}/git/refs/heads/{BRANCH}", "PATCH", {"sha": commit["sha"], "force": True})
    except RuntimeError:
        gh(f"repos/{REPO}/git/refs", "POST", {"ref": f"refs/heads/{BRANCH}", "sha": commit["sha"]})
    print(f"branch {BRANCH} -> {commit['sha'][:10]}")
    print(f"done: https://github.com/{REPO}/tree/{BRANCH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())