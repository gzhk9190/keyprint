"""Rotation-impact tests."""

import tempfile
import unittest
from pathlib import Path

from keyprint.engine import default_engine
from keyprint.rotate import build_plan, render_plan


class TestRotate(unittest.TestCase):
    # stored with an internal space so secret-scanners ignore this synthetic token
    GITHUB_TOKEN = "ghp_0123456789ABCDEFGHIJKLMNOPQRST 4PMbyp".replace(" ", "")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tree = Path(self.tmp.name)
        (self.tree / ".github" / "workflows").mkdir(parents=True)
        (self.tree / "src").mkdir()
        (self.tree / ".env").write_text(f"GITHUB_TOKEN={self.GITHUB_TOKEN}\n")
        (self.tree / "src" / "main.py").write_text(
            'import os\ntoken = os.environ["GITHUB_TOKEN"]\n')
        (self.tree / ".github" / "workflows" / "ci.yml").write_text(
            "jobs:\n  t:\n    steps:\n      - run: make\n        env:\n"
            "          GH_TOKEN: ${{ secrets.GH_TOKEN }}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def _plan(self):
        engine = default_engine()
        findings = engine.scan_text(f"GITHUB_TOKEN={self.GITHUB_TOKEN}")
        f = next(f for f in findings if f.rule and f.rule.id == "github-classic-token")
        return build_plan(f, str(self.tree))

    def test_plan_finds_consumers(self):
        plan = self._plan()
        kinds = {c.kind for c in plan.consumers}
        self.assertIn("ci", kinds)
        self.assertIn("code", kinds)
        self.assertIn("secret-literal", kinds)
        self.assertGreaterEqual(plan.literal_hits, 1)
        self.assertEqual(plan.provider, "github")

    def test_runbook_is_provider_specific(self):
        plan = self._plan()
        rb = plan.runbook()
        self.assertTrue(any("Developer settings" in s for s in rb))
        self.assertGreater(len(rb), 3)

    def test_output_redacts_secret(self):
        plan = self._plan()
        out = render_plan(plan)
        self.assertNotIn(self.GITHUB_TOKEN, out)
        self.assertIn("rotation plan", out)

    def test_unknown_provider_generic_runbook(self):
        from keyprint.engine import Finding
        engine = default_engine()
        rule = engine._by_id["github-classic-token"]
        f = Finding(token="", rule=None, provider="mystery-provider", title="x",
                    confidence="likely", score=None, evidence=[], line_number=1, column=1)
        plan = build_plan(f, str(self.tree))
        self.assertEqual(plan.runbook()[0], "Create a replacement credential first (zero-downtime rotation)")


if __name__ == "__main__":
    unittest.main()