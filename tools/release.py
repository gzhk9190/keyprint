# Release script for keyprint-cli.
# Reads the PyPI token from %USERPROFILE%\.pypirc — the token itself never
# needs to be typed into a shell, a script argument, or any chat.
#
# Usage (from the repo root, in PowerShell):
#   python tools\release.py            # build + upload
#   python tools\release.py --check    # build + validate only, no upload
#
# Steps:
#   1. python -m build
#   2. twine check
#   3. twine upload (credentials come from %USERPROFILE%\.pypirc)

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPIRC = Path.home() / ".pypirc"

def run(cmd, **kw):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, cwd=ROOT, check=True, **kw)

def main() -> int:
    token_ready = "PASTE_FRESH_TOKEN_HERE" not in PYPIRC.read_text(encoding="utf-8") if PYPIRC.exists() else False
    if "--check" not in sys.argv:
        if not token_ready:
            print("ERROR: %USERPROFILE%\\.pypirc still contains the placeholder.\n"
                  "Paste your fresh API token into it first (never into chat).")
            return 2
        run([sys.executable, "-m", "build"])
    else:
        run([sys.executable, "-m", "build"])
    dist = sorted((ROOT / "dist").glob("*"))
    run([sys.executable, "-m", "twine", "check", *map(str, dist)])
    if "--check" in sys.argv:
        print("check-only: not uploading.")
        return 0
    run([sys.executable, "-m", "twine", "upload", *map(str, dist)])
    print("\nPublished. Verify: https://pypi.org/project/keyprint-cli/")
    return 0

if __name__ == "__main__":
    sys.exit(main())
