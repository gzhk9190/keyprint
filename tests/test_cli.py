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


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.engine = default_engine()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        openai_key = "sk-" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV"
        stripe_key = "sk_live_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcd"
        (self.dir / ".env").write_text(
            f"OPENAI_API_KEY={openai_key}\n"
            f'stripe = "{stripe_key}"\n'
            "dummy = 'sk-proj-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX'\n",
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
        self.assertEqual(rc, 0)
        self.assertIn("OpenAI API key", out)
        self.assertIn("Stripe secret API key", out)
        self.assertNotIn("XXXXXXXX", out)  # placeholder suppressed by default

    def test_scan_all_shows_placeholder(self):
        rc, out = self._run(["scan", str(self.dir), "--all"])
        self.assertIn("placeholder", out)

    def test_scan_json(self):
        rc, out = self._run(["scan", str(self.dir), "--format", "json"])
        doc = json.loads(out)
        providers = {f["provider"] for f in doc["findings"]}
        self.assertIn("openai", providers)
        self.assertIn("stripe", providers)
        for f in doc["findings"]:
            self.assertIsNone(f["secret"])  # redacted by default

    def test_scan_sarif(self):
        rc, out = self._run(["scan", str(self.dir), "--format", "sarif"])
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["runs"][0]["results"])

    def test_scan_fail_on_findings(self):
        rc, _ = self._run(["scan", str(self.dir), "--fail-on-findings"])
        self.assertEqual(rc, 1)

    def test_explain_truncated(self):
        rc, out = self._run(["explain", "sk-ant-api03-Uv2xKp9wLm"])
        self.assertEqual(rc, 0)
        self.assertIn("Anthropic", out)
        self.assertIn("truncated", out)

    def test_explain_no_match(self):
        rc, out = self._run(["explain", "hello world this is not a key 12345"])
        self.assertEqual(rc, 1)

    def test_verify_gate_blocks_without_owner(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["verify", "github:ghp_0123456789ABCDEFGHIJKLMNOPQRST 4PMbyp"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("ownership", err.getvalue())

    def test_rules_export_gitleaks(self):
        rc, out = self._run(["rules", "export", "--format", "gitleaks"])
        doc = json.loads(out)
        self.assertGreater(len(doc), 40)

    def test_selftest_passes(self):
        rc, out = self._run(["selftest"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()