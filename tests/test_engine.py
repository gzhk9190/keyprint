"""Engine and checksum unit tests (stdlib unittest)."""

import base64
import unittest

from keyprint import checksum
from keyprint.context import is_placeholder
from keyprint.engine import default_engine
from keyprint.redact import redact_inline
from keyprint.ruleset import load_rules
from keyprint.scoring import tier_for


def make_github_token(body30: str) -> str:
    return "ghp_" + body30 + checksum.github_token_checksum(body30)


def make_discord_token(ts_ms: int = 1452986400000) -> str:
    snow = ((ts_ms - checksum.DISCORD_EPOCH_MS) << 22) | (1021 << 12) | 5
    p1 = base64.urlsafe_b64encode(snow.to_bytes(8, "big")).rstrip(b"=").decode()
    return f"{p1}.aBcDeFgHiJkLmNoPqRsT.uVwXyZ0123456789aBcDeFgHiJkLm"


class TestChecksums(unittest.TestCase):
    def test_github_roundtrip(self):
        for body in ("0123456789ABCDEFGHIJKLMNOPQRST",
                     "0123456789abcdefghijklmnopqrst",
                     "MySup3rS3cretBodyForTokenTesxx"):
            self.assertTrue(checksum.validate_github_token(make_github_token(body)[4:]))

    def test_github_rejects_bad_checksum(self):
        tok = make_github_token("0123456789ABCDEFGHIJKLMNOPQRST")
        bad = tok[:-1] + ("Q" if tok[-1] != "Q" else "R")
        self.assertFalse(checksum.validate_github_token(bad[4:]))

    def test_discord_timestamp(self):
        tok = make_discord_token(1452986400000)
        self.assertTrue(checksum.validate_discord_token(tok))
        ts = checksum.discord_token_timestamp(tok)
        self.assertEqual(ts, 1452986400000)

    def test_discord_ascii_digit_ids(self):
        # Discord encodes the user id as ASCII digits, base64-wrapped
        user_id = "123456789012345678"
        p1 = base64.b64encode(user_id.encode()).rstrip(b"=").decode()
        tok = f"{p1}.abcdefghij0123456789.kLmNoPqRsTuVwXyZ0123456789aBc"
        self.assertTrue(checksum.validate_discord_token(tok))

    def test_discord_rejects_future_snowflake(self):
        import calendar, datetime as dt
        future_ms = calendar.timegm(dt.datetime.now(dt.UTC).timetuple()) * 1000 + 400 * 86400_000
        snow = (future_ms - checksum.DISCORD_EPOCH_MS) << 22
        p1 = base64.urlsafe_b64encode(snow.to_bytes(8, "big")).rstrip(b"=").decode()
        self.assertFalse(checksum.validate_discord_token(f"{p1}.abcdefghij.kLmNoPqRsTuVwXyZ0123456789aBc"))

    def test_jwt(self):
        good = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
        self.assertTrue(checksum.validate_jwt(good))
        bad = "eyJhbGciOjEwfQ.eyJzdWIiOiJ4In0.c2ln"
        self.assertFalse(checksum.validate_jwt(bad))


class TestEngineBasics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = default_engine()

    def test_rules_load(self):
        rules = load_rules()
        self.assertGreaterEqual(len(rules), 45)
        ids = [r.id for r in rules]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule ids")

    def test_github_certain(self):
        line = f"GITHUB_TOKEN={make_github_token('0123456789ABCDEFGHIJKLMNOPQRST')}"
        f = self._single(line, "github-classic-token")
        self.assertEqual(f.confidence, "certain")
        self.assertIn("checksum", " ".join(e.render() for e in f.evidence))

    def test_github_checksum_failure_downgrades(self):
        tok = make_github_token("0123456789ABCDEFGHIJKLMNOPQRST")
        bad = tok[:-1] + ("Q" if tok[-1] != "Q" else "R")
        line = f"GITHUB_TOKEN={bad}"
        f = self._single(line, "github-classic-token")
        self.assertNotEqual(f.confidence, "certain")

    def test_generic_sk_context_disambiguation(self):
        openai_key = "sk-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2a3b4"
        deepseek_key = "sk-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        f1 = self._single(f"OPENAI_API_KEY={openai_key}", "openai-legacy-key")
        f2 = self._single(f"DEEPSEEK_API_KEY={deepseek_key}", "deepseek-api-key")
        self.assertEqual(f1.provider, "openai")
        self.assertEqual(f2.provider, "deepseek")

    def test_requires_context_suppressed(self):
        # 32-hex string without DeepSeek context: must not be reported
        text = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        findings = [f for f in self.engine.scan_text(text) if f.rule and f.rule.id == "deepseek-api-key"]
        self.assertEqual(findings, [])

    def test_placeholder_suppressed(self):
        text = 'OPENAI_API_KEY=sk-proj-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX'
        findings = self.engine.scan_text(text)
        self.assertTrue(all(f.rule is None or f.confidence == "placeholder" for f in findings))

    def test_placeholder_visible_with_all_flag_cli(self):
        pass  # covered at CLI level

    def test_entropy_fallback_unknown(self):
        text = "Zk9mQ2xP8vR4tWu7yB3nM6jH1cD5fG0aLsE2iQ"
        findings = self.engine.scan_text(text)
        unknown = [f for f in findings if f.provider == "unknown"]
        self.assertTrue(unknown, "high-entropy unmatched string should yield unknown")
        self.assertIn("unknown", unknown[0].confidence)

    def test_truncated_anthropic(self):
        trunc = self.engine.explain_truncated("sk-ant-api03-Uv2xKp9wLm")
        self.assertTrue(any(f.rule and f.rule.id == "anthropic-api-key" for f in trunc))

    def test_truncated_jwt_header(self):
        trunc = self.engine.explain_truncated("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJz")
        self.assertTrue(any(f.rule and f.rule.id == "jwt-oidc-token" for f in trunc))

    def test_google_new_format_aq_token(self):
        f = self._single("GOOGLE_TOKEN=AQ.Ab8RN6J8dOynB1MkhlNnqSw4F3-_EWAv1",
                         "google-oauth-access-token")
        self.assertEqual(f.confidence, "likely")

    def test_google_refresh_token(self):
        f = self._single("GCLOUD=1//04" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ab",
                         "google-oauth-access-token")
        self.assertIn(f.provider, ("google",))
        self.assertIn(f.confidence, ("certain", "likely", "possible"))

    def test_unknown_alternatives_honest(self):
        text = "Zk9mQ2xP8vR4tWu7yB3nM6jH1cD5fG0aLsE2iQ8xY"
        findings = [f for f in self.engine.scan_text(text) if f.provider == "unknown"]
        self.assertTrue(findings)
        alts = findings[0].alternatives
        self.assertTrue(any("no known format fits" in a or "postgres" in a for a in alts),
                        f"alternatives should be shape-filtered, got {alts}")

    def test_truncated_github(self):
        trunc = self.engine.explain_truncated("ghp_9x2KpQ")
        self.assertTrue(any(f.rule and f.rule.id == "github-classic-token" for f in trunc))

    def test_no_false_conflict_between_lines(self):
        # finding on line N must not suppress a finding on line N+1
        tok1 = make_github_token("0123456789ABCDEFGHIJKLMNOPQRST")
        tok2 = make_github_token("0123456789abcdefghijklmnopqrst")
        text = f"a = {tok1}\nb = {tok2}"
        found = [f for f in self.engine.scan_text(text) if f.rule and f.rule.id == "github-classic-token"]
        self.assertEqual(len(found), 2)

    def _single(self, text: str, rule_id: str):
        findings = [f for f in self.engine.scan_text(text) if f.rule and f.rule.id == rule_id]
        self.assertTrue(findings, f"no {rule_id} finding in: {text[:40]}")
        return findings[0]


class TestScoringRedaction(unittest.TestCase):
    def test_tier_boundaries(self):
        self.assertEqual(tier_for(80), "certain")
        self.assertEqual(tier_for(55), "likely")
        self.assertEqual(tier_for(30), "possible")
        self.assertEqual(tier_for(0), "unknown")

    def test_redact(self):
        r = redact_inline("sk-ant-api03-aaaaaaaaaaaaaaaaaaaaX9z8")
        self.assertNotIn("aaaaaaaa", r)
        self.assertTrue(r.endswith("X9z8"))


class TestPlaceholder(unittest.TestCase):
    def test_known_examples(self):
        self.assertTrue(is_placeholder("AKIAIOSFODNN7EXAMPLE"))
        self.assertTrue(is_placeholder("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))

    def test_your_key(self):
        self.assertTrue(is_placeholder("yourapikeyhere"))
        self.assertTrue(is_placeholder("XXXX-XXXX-XXXX"))

    def test_real_looking_not_placeholder(self):
        self.assertFalse(is_placeholder("sk-a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2a3b4"))


if __name__ == "__main__":
    unittest.main()