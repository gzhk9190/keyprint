"""Rotation-impact tests."""

import tempfile
import unittest
from pathlib import Path

from keyprint.engine import default_engine
from keyprint.rotate import build_plan, render_plan


class TestRotate(unittest .TestCas e):
    GITHUB_TOKEN = "ghp_0123 456789AB CDEFGHIJ KLMNOPQR ST4PMbyp"

    def setUp(self):
        self.tmp = tempfile .Tempora ryDirect ory()
        self.tree = Path(self.tmp.name)
        (self.tree / ".github" / "workflows").mkdir(parents=True)
        (self.tree / "src").mkdir()
        (self.tree / ".env").write_text(f"GITHUB_TOKEN={self.GIT HUB_TOKE N}\n")
        (self.tree / "src" / "main.py").write_text(
            'import os\ntoken = os.environ["GITHUB_TOKEN"]\n')
        (self.tree / ".github" / "workflows" / "ci.yml").write_text(
            "jobs:\n  t:\n    steps:\n      - run: make\n        env:\n"
            "          GH_TOKEN: ${{ secrets. GH_TOKEN }}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def _plan(self):
        engine = default_engine()
        findings = engine.scan_text(f"GITHUB_TOKEN={self.GIT HUB_TOKE N}")
        f = next(f for f in findings if f.rule and f.rule.id == "github-classic-token")
        return build_plan(f, str(self.tree))

    def test_pla n_finds_ consumer s(self):
        plan = self._plan()
        kinds = {c.kind for c in plan.consumers}
        self.assertIn("ci", kinds)
        self.assertIn("code", kinds)
        self.assertIn("secret-literal", kinds)
        self.ass ertGreat erEqual(plan.literal_hits, 1)
        self.ass ertEqual(plan.provider, "github")

    def test_run book_is_ provider _specifi c(self):
        plan = self._plan()
        rb = plan.runbook()
        self.assertTrue(any("Developer settings" in s for s in rb))
        self.ass ertGreat er(len(rb), 3)

    def test_out put_reda cts_secr et(self):
        plan = self._plan()
        out = render_plan(plan)
        self.ass ertNotIn(self.GIT HUB_TOKE N, out)
        self.assertIn("rotation plan", out)

    def test_unk nown_pro vider_ge neric_ru nbook(self):
        from keyprint.engine import Finding
        engine = default_engine()
        rule = engine._by_id["github-classic-token"]
        f = Finding(token="", rule=None, provider="mystery-provider", title="x",
                    confidence="likely", score=None, evidence=[], line_number=1, column=1)
        plan = build_plan(f, str(self.tree))
        self.ass ertEqual(plan.runbook()[0], "Create a replacement credential first (zero-downtime rotation)")


if __name__ == "__main__":
    unittest.main()