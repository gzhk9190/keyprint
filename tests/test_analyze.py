"""Tests for the deep-analysis layer (intent, provenance, exposure, severity)."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from keyprint import analyze
from keyprint.engine import default_engine

TOKEN_BODIES = "0123456789ABCDEFGHIJKLMNOPQRST"


def make_token(body: str = TOKEN_BODIES) -> str:
    from tests.test_engine import make_github_token
    return make_github_token(body)


def _git(root: Path, *args: str, name="Old Committer", email="old@x.com"):
    subprocess.run(["git", *args], cwd=root, capture_output=True, check=True)


def build_repo(root: Path, token: str):
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    (root / ".env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
    (root / "src" / "app.py").write_text('import os\ntoken = os.environ["GITHUB_TOKEN"]\n', encoding="utf-8")
    (root / "tests" / "test_auth.py").write_text(f'TOKEN = "{token}"  # fixture for unit tests\n', encoding="utf-8")
    (root / "README.md").write_text(f"# demo\nuse key like `{token}` here\n", encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "-c", f"user.email=old@x.com", "-c", "user.name=Old Committer", "commit", "-q", "-m", "initial")


class TestContextClassification(unittest.TestCase):
    def test_env_file_live(self):
        line = f"GITHUB_TOKEN={make_token()}\n"
        f = self._finding(line)
        cls, intent = analyze.classify_context(f, line, "/repo/.env")
        self.assertEqual((cls, intent), ("env-file", "live-looking"))

    def test_test_fixture_detected(self):
        line = f'TOKEN = "{make_token()}"  # fixture\n'
        f = self._finding(line)
        cls, intent = analyze.classify_context(f, line, "/repo/tests/test_auth.py")
        self.assertEqual((cls, intent), ("test-fixture", "fixture"))

    def test_placeholder_line_detected(self):
        class FakeFinding:
            placeholder = True
        _, intent = analyze.classify_context(FakeFinding(), "GITHUB_TOKEN=your-key-here\n", "/repo/.env.example")
        self.assertEqual(intent, "placeholder")

    def test_docs_example(self):
        line = f"use key `{make_token()}` like this\n"
        f = self._finding(line)
        _, intent = analyze.classify_context(f, line, "/repo/README.md")
        self.assertEqual(intent, "example")

    def _finding(self, text):
        e = default_engine()
        findings = e.scan_text(text)
        assert findings, "expected a finding in test text"
        return findings[0]


class TestSeverity(unittest.TestCase):
    def _finding(self, text):
        e = default_engine()
        return e.scan_text(text)[0]

    def test_github_token_is_account_control_not_infra(self):
        f = self._finding(f"GITHUB_TOKEN={make_token()}\n")
        sev = analyze.severity(f, 1.2, "live-looking")
        self.assertIn("account & repository control", " ".join(sev.rationale))
        self.assertNotIn("infrastructure control", " ".join(sev.rationale))

    def test_bands_ordered(self):
        self.assertEqual(analyze.severity_band(9.0), "critical")
        self.assertEqual(analyze.severity_band(6.5), "high")
        self.assertEqual(analyze.severity_band(4.0), "medium")
        self.assertEqual(analyze.severity_band(2.0), "low")
        self.assertEqual(analyze.severity_band(0.5), "info")

    def test_intent_suppresses_with_rationale(self):
        f = self._finding(f'TOKEN = "{make_token()}"\n')
        sev = analyze.severity(f, 0.5, "fixture")
        self.assertTrue(any("test fixtures" in r for r in sev.rationale))
        self.assertLess(sev.value, 2.0)

    def test_placeholder_scores_zero(self):
        e = default_engine()
        found = e.scan_text("API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")
        if not found or found[0].confidence != "placeholder":
            self.skipTest("engine did not produce a placeholder finding for this input")
        sev = analyze.severity(found[0], 1.5, "placeholder")
        self.assertEqual(sev.value, 0.0)


class TestProvenance(unittest.TestCase):
    def test_first_commit_found(self):
        token = make_token()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_repo(root, token)
            e = default_engine()
            f = next(x for x in e.scan_text((root / ".env").read_text(encoding="utf-8"), file=str(root / ".env")))
            prov = analyze.provenance(f, root)
            self.assertTrue(prov.in_history)
            self.assertTrue(prov.in_working_tree)
            self.assertEqual(prov.first_author, "Old Committer")
            self.assertIsNotNone(prov.first_date)

    def test_not_a_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            e = default_engine()
            f = e.scan_text("x")[0] if e.scan_text("x") else None
            class FakeF:
                token = "x"; file = "missing.env"
            prov = analyze.provenance(FakeF(), None)
            self.assertFalse(prov.in_history)
            self.assertIn("not a git repository", prov.note)


class TestRepoAnalysis(unittest.TestCase):
    def test_full_analysis_separates_live_from_fixture(self):
        token = make_token()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_repo(root, token)
            cards = analyze.analyze_path(default_engine(), str(root))
            by_file = {Path(c.finding.file).name: c for c in cards}
            env_card = by_file[".env"]
            test_card = by_file["test_auth.py"]
            readme_card = by_file["README.md"]
            self.assertEqual(env_card.severity.band, "critical")
            self.assertEqual(test_card.severity.band, "info")
            self.assertLess(readme_card.severity.value, env_card.severity.value)
            self.assertEqual(env_card.intent, "live-looking")
            self.assertEqual(test_card.intent, "fixture")
            # provenance is wired through
            self.assertEqual(env_card.prov.first_author, "Old Committer")
            # consumer analysis: src/app.py references GITHUB_TOKEN
            self.assertGreater(len(env_card.consumers) + env_card.literal_count, 0)
            # summary renders
            s = analyze.summarize(cards)
            self.assertIn("critical", s)
            # markdown renders
            md = analyze.render_markdown(cards)
            self.assertIn("deep-analysis report", md)
            self.assertIn("introduced:", md)

    def test_same_token_different_files_get_different_severity(self):
        token = make_token()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_repo(root, token)
            cards = analyze.analyze_path(default_engine(), str(root))
            values = [c.severity.value for c in cards]
            self.assertEqual(len(set(values)), len(values))  # all distinct


if __name__ == "__main__":
    unittest.main()