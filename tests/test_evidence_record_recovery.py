"""Evidence-record persistence retries recover after a partial file/ledger write."""
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.evidence_pipeline import _record_validated_evidence
from hunter350.evidence_provenance import verify_provenance


class EvidenceRecordRecoveryTests(unittest.TestCase):
    def test_partial_record_write_is_reused_and_provenance_completed_after_restart(self):
        package = {
            "program": "recovery-demo", "target": "https://app.example.test/fetch",
            "scope_reference": "scope-a", "title": "Verified chain",
            "validator": "ssrf_open_redirect_chain", "impact_type": "ssrf",
            "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "class_proof": {"independent_token_matches": 2,
                            "redirector_scope_reference": "scope-b",
                            "redirector_dependency_verified": True,
                            "combined_impact_reproduced": True,
                            "researcher_callback_owned": True},
            "chain_evidence": {"proof_status": "DEPENDENCY_AND_COMBINED_IMPACT_REPRODUCED",
                "dependency_proven": True, "combined_impact_reproduced": True,
                "dependency": "Verified scope-bound redirect dependency.",
                "combined_impact": "Two distinct callback tokens observed.",
                "evidence_artifact": "sanitized callback event summary",
                "evidence_sha256": "a" * 64,
                "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "components": []},
            "evidence": {"scope_confirmed": True, "policy_allows_test": True,
                "reproducible": True, "actual_security_failure": True,
                "demonstrated_impact": True, "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "sanitized controlled evidence",
                "impact_statement": "Controlled impact only."},
        }
        result = SimpleNamespace(status="VALIDATED_FOR_MANUAL_REVIEW", impact_type="ssrf")
        duplicate = {"fingerprint": "f" * 64}
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "HUNTER350_RESEARCH_STATE": str(Path(directory) / "research.json"),
            "HUNTER350_EVIDENCE_ROOT": str(Path(directory) / "evidence"),
            "HUNTER350_EVIDENCE_PROVENANCE_PATH": str(Path(directory) / "provenance.jsonl"),
        }):
            with patch("hunter350.evidence_provenance.record_evidence_event",
                       side_effect=OSError("simulated ledger interruption")):
                with self.assertRaisesRegex(OSError, "ledger interruption"):
                    _record_validated_evidence(package, result, duplicate)
            root = Path(directory) / "evidence"
            artifact = next(root.rglob("*.json"))
            self.assertTrue(artifact.is_file())
            self.assertFalse((Path(directory) / "provenance.jsonl").exists())

            # Restart/retry must verify the existing normalized file's content
            # hash, append provenance, and return a verifiable record reference.
            recovered = _record_validated_evidence(package, result, duplicate)
            self.assertEqual(recovered["artifact_path"], str(artifact))
            verification = verify_provenance(root, Path(directory) / "provenance.jsonl")
            self.assertEqual(verification["status"], "VERIFIED")
            stored = __import__("json").loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(stored["chain_evidence"]["proof_adapter"],
                             "owned_callback_ssrf_redirect_chain.v1")
            self.assertEqual(stored["class_proof"]["independent_token_matches"], 2)


if __name__ == "__main__":
    unittest.main()
