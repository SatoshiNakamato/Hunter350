"""Tests for truthful class coverage reporting."""
import os
import unittest
from unittest.mock import patch

from hunter350.capability_audit import build_capability_snapshot


class CapabilityAuditTests(unittest.TestCase):
    def test_every_registered_class_has_explicit_runtime_and_proof_state(self):
        snapshot = build_capability_snapshot()
        self.assertGreater(snapshot["classes_total"], 0)
        self.assertEqual(snapshot["classes_total"], len(snapshot["classes"]))
        for name, row in snapshot["classes"].items():
            self.assertTrue(name)
            self.assertIn("category", row)
            self.assertIn("runtime_ready", row)
            self.assertIn("runtime_status", row)
            self.assertIn("proof_status", row)
            self.assertIn("required_evidence", row)

    def test_fixture_only_classes_are_never_described_as_live_target_proofs(self):
        snapshot = build_capability_snapshot()
        for row in snapshot["classes"].values():
            if row["category"] in {
                "RESEARCHER_OWNED_FIXTURE_ONLY", "APPROVED_FIXTURE_ONLY",
                "NOT_AUTOMATED",
            }:
                self.assertEqual(row["proof_status"], "FIXTURE_EVIDENCE_ONLY"
                                 if row["category"] != "NOT_AUTOMATED" else "NOT_PROVEN")

    def test_live_signal_checks_do_not_upgrade_fixture_proof(self):
        snapshot = build_capability_snapshot()
        sql = snapshot["classes"]["sql_injection"]
        self.assertIn("SQL_SYNTAX_ERROR_CANARY", sql["live_signal_checks"])
        # Live signal execution never upgrades the proof classification.
        self.assertEqual(sql["proof_status"], "FIXTURE_EVIDENCE_ONLY")
        self.assertFalse(sql["runtime_ready"])
        # Classes with no production live path report no live signal checks.
        self.assertEqual(snapshot["classes"]["command_injection"]["live_signal_checks"], [])
        self.assertEqual(snapshot["classes"]["nosql_injection"]["live_signal_checks"], [])

    def test_browser_xss_is_classified_as_live_proof_path_not_reflection_only(self):
        snapshot = build_capability_snapshot()
        xss = snapshot["classes"]["xss"]
        self.assertEqual(xss["category"], "LIVE_TARGET_PROOF_ADAPTER")
        self.assertEqual(xss["proof_status"], "REQUIRES_CAPTURED_CLASS_EVIDENCE")

    def test_invalid_runtime_tuning_values_do_not_crash_capability_audit(self):
        env = {
            "HUNTER350_NUCLEI_RETRIES": "invalid",
            "HUNTER350_NUCLEI_RATE_LIMIT": "invalid",
            "HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE": "invalid",
            "HUNTER350_NUCLEI_CONCURRENCY": "invalid",
            "HUNTER350_NUCLEI_BULK_SIZE": "invalid",
            "HUNTER350_NUCLEI_RESCAN_INTERVAL_SECONDS": "invalid",
        }
        with patch.dict(os.environ, env, clear=False):
            snapshot = build_capability_snapshot()
        self.assertEqual(snapshot["nuclei"]["rate_limit_default"], 10)
        self.assertEqual(snapshot["nuclei"]["max_targets_per_cycle_default"], 250)
        self.assertEqual(snapshot["nuclei"]["concurrency_default"], 1)
        self.assertEqual(snapshot["nuclei"]["bulk_size_default"], 1)
        self.assertEqual(snapshot["nuclei"]["rescan_interval_seconds"], 86400)

    def test_nuclei_capability_reflects_dedicated_default_off_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(build_capability_snapshot()["nuclei"]["enabled"])
        with patch.dict(os.environ, {"HUNTER350_NUCLEI_ENABLED": "true"}, clear=True):
            self.assertFalse(build_capability_snapshot()["nuclei"]["enabled"])
        with patch.dict(os.environ, {"HUNTER350_NUCLEI_LOCAL_ENABLED": "true"}, clear=True):
            self.assertTrue(build_capability_snapshot()["nuclei"]["enabled"])
        with patch.dict(os.environ, {"HUNTER350_NUCLEI_REMOTE_ENABLED": "true"}, clear=True):
            self.assertTrue(build_capability_snapshot()["nuclei"]["enabled"])

    def test_capability_audit_counts_wordlists_without_loading_them(self):
        with patch("hunter350.research_resources.load_wordlists",
                   side_effect=AssertionError("capability audit must use streaming counts")):
            snapshot = build_capability_snapshot()
        self.assertEqual(snapshot["active_discovery"]["wordlist_entries"], 119600)

    def test_readiness_does_not_claim_a_vulnerability_or_submission(self):
        snapshot = build_capability_snapshot()
        self.assertFalse(snapshot["report_submission_enabled"])
        self.assertIn("does not mean", snapshot["meaning"])
        allowed_proof_states = {
            "NOT_REPORT_PROOF", "REQUIRES_CAPTURED_CLASS_EVIDENCE",
            "REQUIRES_VERIFIED_CALLBACK_AND_IMPACT", "FIXTURE_EVIDENCE_ONLY",
            "NOT_PROVEN",
        }
        for row in snapshot["classes"].values():
            self.assertIn(row["proof_status"], allowed_proof_states)


if __name__ == "__main__":
    unittest.main()
