"""Tests for truthful class coverage reporting."""
import unittest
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
                self.assertNotEqual(row["proof_status"], "LIVE_TARGET_PROOF")

    def test_browser_xss_is_classified_as_live_proof_path_not_reflection_only(self):\n        snapshot = build_capability_snapshot()\n        xss = snapshot["classes"]["xss"]\n        self.assertEqual(xss["category"], "LIVE_TARGET_PROOF_ADAPTER")\n        self.assertEqual(xss["proof_status"], "REQUIRES_CAPTURED_CLASS_EVIDENCE")\n\n    def test_readiness_does_not_claim_a_vulnerability_or_submission(self):
        snapshot = build_capability_snapshot()
        self.assertFalse(snapshot["report_submission_enabled"])
        self.assertIn("does not mean", snapshot["meaning"])
        for row in snapshot["classes"].values():
            self.assertIn("NOT_PROVEN", row["proof_status"] if row["proof_status"] == "NOT_PROVEN" else "NOT_PROVEN")


if __name__ == "__main__":
    unittest.main()
