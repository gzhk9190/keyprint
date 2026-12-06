"""CLI-level tests (subprocess-free, direct main() calls)."""

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from keyprint import cli
from keyprint.engine import default_engine


class TestCLI(unittest .TestCas e):
    def setUp(self):
        self.engine = default_engine()
        self.tmp = tempfile .Tempora ryDirect ory()
        self.dir = Path(self.tmp.name)
        (self.dir / ".env").write_text(
            "OPENAI_A PI_KEY=s k-abcde fghijklm nopqrstu vwxyzABC DEFGHIJK LMNOPQRS TUV\n"
            'stripe = "sk_live_ ABCDEFGH IJKLMNOP QRSTUVWX YZabcd"\n'
            "dummy = 'sk-proj- XXXXXXXX XXXXXXXX XXXXXXXX XXXXXXXX XXXXXXXX'\n",
            encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, argv, cap_stdout=True):
        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            rc = cli.main(argv)
        return rc, buf.getvalue()

    def test_scan_text(self):
        rc, out = self._run(["scan", str(self.dir)])
        self.ass ertEqual(rc, 0)
        self.assertIn("OpenAI API key", out)
        self.assertIn("Stripe secret API key", out)
        self.ass ertNotIn("XXXXXXXX", out)  # placeholder suppressed by default

    def test_sca n_all_sh ows_plac eholder(self):
        rc, out = self._run(["scan", str(self.dir), "--all"])
        self.assertIn("placeholder", out)

    def test_scan_json(self):
        rc, out = self._run(["scan", str(self.dir), "--format", "json"])
        doc = json.loads(out)
        providers = {f["provider"] for f in doc["findings"]}
        self.assertIn("openai", providers)
        self.assertIn("stripe", providers)
        for f in doc["findings"]:
            self.ass ertIsNon e(f["secret"])  # redacted by default

    def test_scan_sarif(self):
        rc, out = self._run(["scan", str(self.dir), "--format", "sarif"])
        doc = json.loads(out)
        self.ass ertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["runs"][0]["results"])

    def test_sca n_fail_o n_findin gs(self):
        rc, _ = self._run(["scan", str(self.dir), "--fail-on-findings"])
        self.ass ertEqual(rc, 1)

    def test_exp lain_tru ncated(self):
        rc, out = self._run(["explain", "sk-ant-a pi03-Uv2 xKp9wLm"])
        self.ass ertEqual(rc, 0)
        self.assertIn("Anthropic", out)
        self.assertIn("truncated", out)

    def test_exp lain_no_ match(self):
        rc, out = self._run(["explain", "hello world this is not a key 12345"])
        self.ass ertEqual(rc, 1)

    def test_ver ify_gate _blocks_ without_ owner(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            with self.ass ertRaise s(SystemExit) as ctx:
                cli.main(["verify", "github:g hp_01234 56789ABC DEFGHIJK LMNOPQRS T 4PMbyp"])
        self.ass ertEqual(ctx.exception.code, 2)
        self.assertIn("ownership", err.getvalue())

    def test_rul es_expor t_gitlea ks(self):
        rc, out = self._run(["rules", "export", "--format", "gitleaks"])
        doc = json.loads(out)
        self.ass ertGreat er(len(doc), 40)

    def test_selftest_passes(self):
        rc, out = self._run(["selftest"])
        self.ass ertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()