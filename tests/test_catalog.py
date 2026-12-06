"""Tests for the generated provider catalog (scale + honesty gates)."""

import time
import unittest

from keyprint.engine import default_engine


class TestCatalogScale(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = default_engine()

    def test_provider_count_regression_gate(self):
        providers = {r.provider.lower() for r in self.engine.rules}
        self.assertGreaterEqual(len(providers), 1500,
                                "catalog regressed below the 1500-provider bar")

    def test_rule_count(self):
        self.assertGreaterEqual(len(self.engine.rules), 1400)

    def test_hand_rules_still_loaded(self):
        ids = {r.id for r in self.engine.rules}
        self.assertIn("github-classic-token", ids)
        self.assertIn("stripe-secret-key", ids)

    def test_catalog_rules_flagged(self):
        cat = [r for r in self.engine.rules if r.catalog]
        self.assertGreater(len(cat), 1300)
        for r in cat[:50]:
            self.assertTrue(r.requires_context, "catalog rules must be context-bound")


class TestCatalogAttribution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = default_engine()

    def test_context_bound_attribution(self):
        found = self.engine.scan_text("MAILGUN_API_KEY=a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6\n")
        hit = next((f for f in found if f.rule and f.rule.id == "cat-ctx-mailgun"), None)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.confidence, "likely")
        self.assertTrue(any(ev.signal == "provider-name" for ev in hit.evidence))

    def test_no_attribution_without_context(self):
        found = self.engine.scan_text("random_data = a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6\n")
        cat_hits = [f for f in found if f.rule and f.rule.catalog]
        self.assertEqual(cat_hits, [])

    def test_hand_rule_wins_over_catalog_on_same_span(self):
        from tests.test_engine import make_github_token
        token = make_github_token("0123456789ABCDEFGHIJKLMNOPQRST")
        found = self.engine.scan_text(f"GITHUB_TOKEN={token}\n")
        top = next(f for f in found if f.rule and f.rule.id == "github-classic-token")
        self.assertEqual(top.confidence, "certain")
        # the generic catalog rule must not outrank the hand rule
        cat = [f for f in found if f.rule and f.rule.catalog]
        for f in cat:
            self.assertLess(f.score.value, top.score.value)

    def test_name_specificity(self):
        # TRAVIS_CI must attribute to travis-ci, not plain travis
        found = self.engine.scan_text("TRAVIS_CI=a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6\n")
        hits = [f for f in found if f.rule and f.rule.id == "cat-ctx-travis-ci"]
        self.assertTrue(hits, "travis-ci should fire on TRAVIS_CI")
        travis = [f for f in found if f.rule and f.rule.id == "cat-ctx-travis"]
        if travis:
            self.assertLess(travis[0].score.value, hits[0].score.value)

    def test_prose_words_do_not_fire(self):
        found = self.engine.scan_text(
            "config = load_settings('application_authentication_policy_override')\n")
        cat_hits = [f for f in found if f.rule and f.rule.catalog]
        self.assertEqual(cat_hits, [])


class TestCatalogPerformance(unittest.TestCase):
    def test_scan_speed_at_scale(self):
        e = default_engine()
        lines = []
        for i in range(200):
            lines += ["import os", "DATABASE_URL = postgres://user:pass@host/db",
                      f"VAR_{i} = value_{i}", "# comment", ""]
        text = "\n".join(lines)
        t0 = time.perf_counter()
        e.scan_text(text)
        dt = time.perf_counter() - t0
        self.assertLess(dt, 2.0, f"scan of 1000 lines took {dt:.2f}s - fast-path regressed")


if __name__ == "__main__":
    unittest.main()


class TestIdentifierShapeRejection(unittest.TestCase):
    """Self-scan FPs turned into permanent tests (0.3.1 dogfooding)."""

    def setUp(self):
        self.engine = default_engine()

    def _catalog_hits(self, line):
        return [f for f in self.engine.scan_text(line + chr(10))
                if f.rule and f.rule.catalog]

    def test_alphabet_constant_not_flagged(self):
        # checksum.py L28: a charset alphabet embeds the ordered digit run
        line = ('GITHUB_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'
                'abcdefghijklmnopqrstuvwxyz"')
        self.assertEqual(self._catalog_hits(line), [])

    def test_leading_underscore_identifier_not_flagged(self):
        # checksum.py L52: _base62_bigendian is code, not a key
        line = 'return _base62_bigendian(crc32_github(body.encode()), 6)'
        self.assertEqual(self._catalog_hits(line), [])

    def test_snake_case_identifier_not_flagged(self):
        self.assertEqual(self._catalog_hits('config = database_url_prod'), [])

    def test_uuid_under_context_still_attributed(self):
        hits = self._catalog_hits(
            'SUPABASE_KEY=550e8400-e29b-41d4-a716-446655440000')
        self.assertTrue(hits)

    def test_lowercase_mixed_key_still_attributed(self):
        hits = self._catalog_hits(
            'PUSHOVER_API_TOKEN=a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6')
        self.assertTrue(hits)
