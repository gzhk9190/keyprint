"""Tests for the fingerprint accuracy program (PLAN.md section 8)."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from keyprint import corpus, fingerprint


class TestSignatures(unittest.TestCase):
    def test_sign_verify_roundtrip(self):
        key = b"test-key-0123456789abcdef"
        row = corpus.make_row(probe="json-strictness", outcome={"score": 1.0},
                              model="gpt-4o", family="openai-gpt", provider="openai",
                              session="s1", request='{"a":1}', response='{"ok":true}')
        signed = corpus.sign_row(row, key)
        self.assertTrue(corpus.verify_row(signed, key))

    def test_tamper_detected(self):
        key = b"test-key-0123456789abcdef"
        row = corpus.sign_row(corpus.make_row(
            probe="json-strictness", outcome={"score": 1.0},
            model="gpt-4o", family="openai-gpt", provider="openai", session="s1"), key)
        row["model"] = "claude-3"          # forge the label
        self.assertFalse(corpus.verify_row(row, key))

    def test_unsigned_row_fails_verification(self):
        row = corpus.make_row(probe="x", outcome={}, model="m", family="f",
                              provider="p", session="s")
        self.assertFalse(corpus.verify_row(row, b"any-key"))


class TestManifest(unittest.TestCase):
    def test_sign_and_verify_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            key = b"manifest-key-0123456789"
            rows = [corpus.sign_row(corpus.make_row(
                probe="logprob-availability", outcome={"honoured": True},
                model="gpt-4o", family="openai-gpt", provider="openai",
                session=f"s{i}"), key) for i in range(3)]
            corpus.save_rows(rows, d, append=False)
            m = corpus.sign_manifest(corpus.load_rows(d), key, d)
            self.assertEqual(m["count"], 3)
            verified, problems = corpus.verify_corpus(d, key)
            self.assertEqual(verified, 3)
            self.assertEqual(problems, [])

    def test_tampered_corpus_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            key = b"manifest-key-0123456789"
            rows = [corpus.sign_row(corpus.make_row(
                probe="metadata", outcome={"status": 200},
                model="gpt-4o", family="openai-gpt", provider="openai",
                session="s1"), key)]
            corpus.save_rows(rows, d, append=False)
            corpus.sign_manifest(corpus.load_rows(d), key, d)
            # attacker appends an unlogged row
            corpus.save_rows([corpus.make_row(
                probe="metadata", outcome={"status": 500},
                model="gpt-4o", family="openai-gpt", provider="openai",
                session="evil")], d, append=True)
            _, problems = corpus.verify_corpus(d, key)
            self.assertTrue(any("digest mismatch" in p for p in problems))


class TestProbeSelection(unittest.TestCase):
    def setUp(self):
        self.rows = corpus.synthetic_corpus(seed=1337)

    def test_uninformative_probe_has_zero_mi(self):
        mi = corpus.mutual_information(self.rows)
        self.assertEqual(mi["metadata"], 0.0)

    def test_self_report_most_discriminative(self):
        mi = corpus.mutual_information(self.rows)
        self.assertEqual(max(mi, key=mi.get), "self-report")

    def test_selection_prunes_weak_probes(self):
        kept = {p for p, _ in corpus.select_probes(self.rows, min_mi=0.1)}
        self.assertNotIn("metadata", kept)
        self.assertIn("refusal-signature", kept)


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.rows = corpus.synthetic_corpus(seed=1337)
        self.bank = corpus.build_bank(self.rows)
        self.sessions = corpus.sessions_from_rows(self.rows)

    def _probe_results(self, session_rows):
        return [fingerprint.ProbeResult(r["probe"], r["outcome"]) for r in session_rows]

    def test_correct_family_high_confidence(self):
        for sid, srows in list(self.sessions.items())[:10]:
            truth = srows[0]["family"]
            v = fingerprint.score_with_bank(self._probe_results(srows), None, self.bank)
            self.assertEqual(v.backend, truth, sid)
            self.assertGreater(v.confidence, 0.9)

    def test_version_identification(self):
        srows = next(iter(self.sessions.values()))
        truth_model = srows[0]["model"]
        v = fingerprint.score_with_bank(self._probe_results(srows), None, self.bank)
        self.assertIn(truth_model, v.signals[0] + v.signals[-1] + json.dumps(v.signals))

    def test_mismatch_detection(self):
        srows = next(iter(self.sessions.values()))
        truth = srows[0]["family"]
        wrong_claim = "gpt-4o" if truth != "openai-gpt" else "claude-3-opus"
        v = fingerprint.score_with_bank(self._probe_results(srows), wrong_claim, self.bank)
        self.assertTrue(v.mismatch)


class TestEval(unittest.TestCase):
    def setUp(self):
        self.rows = corpus.synthetic_corpus(seed=1337)

    def test_closed_world_accuracy_and_calibration(self):
        rep = corpus.eval_closed_world(self.rows)
        self.assertGreaterEqual(rep.top1, 0.85)
        self.assertLessEqual(rep.ece, 0.15)
        self.assertTrue(rep.reliability)

    def test_open_world_rejection(self):
        rep = corpus.eval_open_world(self.rows, "qwen")
        self.assertGreaterEqual(rep.reject_precision, 0.75)
        self.assertLessEqual(rep.false_rejection_rate, 0.10)

    def test_second_family_rejection(self):
        rep = corpus.eval_open_world(self.rows, "deepseek")
        self.assertGreaterEqual(rep.reject_precision, 0.75)


class TestIngest(unittest.TestCase):
    def test_transcript_ingest_hashes_and_signs(self):
        os.environ["KEYPRINT_CORPUS_KEY"] = "ingest-test-key"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                t = Path(tmp) / "transcript.json"
                t.write_text(json.dumps([{
                    "probe": "json-strictness", "observed": {"score": 0.5},
                    "model": "gpt-4o-mini", "provider": "openai",
                    "request": "POST /chat/completions {...}",
                    "response": '{"choices":[{"message":{"content":"{\\"ok\\":true}"}}]}',
                    "request_id": "req_abc123", "temperature": 0, "seed": 7,
                }]), encoding="utf-8")
                rows = corpus.ingest_transcript(t)
                self.assertEqual(len(rows), 1)
                r = rows[0]
                self.assertEqual(r["request_id"], "req_abc123")
                self.assertTrue(r["request_sha256"].startswith("sha") or len(r["request_sha256"]) == 64)
                self.assertTrue(corpus.verify_row(r, b"ingest-test-key"))
                self.assertEqual(r["family"], "openai-gpt")
        finally:
            del os.environ["KEYPRINT_CORPUS_KEY"]

    def test_raw_requests_never_stored(self):
        os.environ["KEYPRINT_CORPUS_KEY"] = "k2"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                t = Path(tmp) / "t.json"
                secret = "sk-super-secret-key-value-1234"
                t.write_text(json.dumps([{
                    "probe": "metadata", "observed": {"status": 200},
                    "model": "gpt-4o", "provider": "openai",
                    "request": f"Authorization: Bearer {secret}",
                    "response": "{}",
                }]), encoding="utf-8")
                rows = corpus.ingest_transcript(t)
                blob = json.dumps(rows)
                self.assertNotIn(secret, blob)   # only the SHA-256 is stored
        finally:
            del os.environ["KEYPRINT_CORPUS_KEY"]


if __name__ == "__main__":
    unittest.main()