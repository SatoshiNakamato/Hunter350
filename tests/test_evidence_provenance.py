"""Regression tests for original-evidence hashes and chronology integrity."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from hunter350.evidence_provenance import (
    ProvenanceError,
    record_evidence_event,
    verify_provenance,
)


class EvidenceProvenanceTests(unittest.TestCase):
    def test_hashes_original_file_and_chronology_are_verifiable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            original = root / "response.txt"
            original.write_text("researcher-controlled evidence", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            first = record_evidence_event(root, ["response.txt"], ledger,
                event_type="DISCOVERY", details={"case": "H350-1"})
            second = record_evidence_event(root, ["response.txt"], ledger,
                event_type="VALIDATION", details={"result": "reproduced"})
            self.assertEqual(first["sequence"], 1)
            self.assertEqual(second["sequence"], 2)
            self.assertEqual(second["previous_event_hash"], first["event_hash"])
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "VERIFIED")
            self.assertEqual(result["events_checked"], 2)
            self.assertEqual(result["artifacts_verified"], 2)

    def test_identical_event_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            original = root / "response.txt"
            original.write_text("evidence", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            first = record_evidence_event(
                root, ["response.txt"], ledger,
                event_type="VALIDATION", details={"case": "H350-2"},
            )
            repeated = record_evidence_event(
                root, ["response.txt"], ledger,
                event_type="VALIDATION", details={"case": "H350-2"},
            )
            self.assertEqual(first, repeated)
            self.assertEqual(len(ledger.read_text(encoding="utf-8").splitlines()), 1)

    def test_symbolic_link_ledger_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "response.txt").write_text("evidence", encoding="utf-8")
            real_ledger = Path(tmp) / "real.jsonl"
            link_ledger = Path(tmp) / "linked.jsonl"
            link_ledger.symlink_to(real_ledger)
            with self.assertRaises(ProvenanceError):
                record_evidence_event(
                    root, ["response.txt"], link_ledger, event_type="VALIDATION"
                )

    def test_hardlinked_provenance_ledger_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            artifact = root / "proof.txt"
            artifact.write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            ledger.write_text("preserve", encoding="utf-8")
            os.link(ledger, Path(tmp) / "ledger-copy.jsonl")
            with self.assertRaisesRegex(ProvenanceError, "single-link regular file"):
                record_evidence_event(root, [artifact], ledger, event_type="VALIDATION")

    def test_hardlinked_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            outside = Path(tmp) / "outside.txt"
            outside.write_text("proof", encoding="utf-8")
            os.link(outside, root / "linked-proof.txt")
            with self.assertRaisesRegex(ProvenanceError, "regular file"):
                record_evidence_event(root, ["linked-proof.txt"], Path(tmp) / "ledger.jsonl", event_type="VALIDATION")

    def test_symlink_evidence_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_root = Path(tmp) / "real-evidence"
            real_root.mkdir()
            (real_root / "proof.txt").write_text("proof", encoding="utf-8")
            linked_root = Path(tmp) / "evidence-link"
            linked_root.symlink_to(real_root, target_is_directory=True)
            with self.assertRaisesRegex(ProvenanceError, "Evidence root"):
                record_evidence_event(linked_root, ["proof.txt"], Path(tmp) / "ledger.jsonl", event_type="VALIDATION")

    def test_oversized_provenance_ledger_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "ledger.jsonl"
            ledger.write_bytes(b"x" * (16 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(ProvenanceError, "size limit"):
                record_evidence_event(root, ["proof.txt"], ledger, event_type="VALIDATION")
    def test_modified_original_evidence_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            original = root / "request.txt"
            original.write_text("original", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            record_evidence_event(root, ["request.txt"], ledger, event_type="DISCOVERY")
            original.write_text("changed", encoding="utf-8")
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "INTEGRITY_FAILURE")
            self.assertIn("ARTIFACT_MISMATCH", [item["status"] for item in result["issues"]])

    def test_modified_ledger_event_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            record_evidence_event(root, ["proof.txt"], ledger, event_type="SUBMISSION")
            row = json.loads(ledger.read_text().strip())
            row["event_type"] = "DISCOVERY"
            ledger.write_text(json.dumps(row) + "\n", encoding="utf-8")
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "INTEGRITY_FAILURE")
            self.assertIn("LEDGER_HASH_MISMATCH", [item["status"] for item in result["issues"]])


    def test_corrupt_existing_ledger_cannot_be_extended(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "provenance.jsonl"
            record_evidence_event(root, ["proof.txt"], ledger, event_type="DISCOVERY")
            row = json.loads(ledger.read_text().strip())
            row["event_type"] = "ALTERED"
            ledger.write_text(json.dumps(row) + "\n", encoding="utf-8")
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["proof.txt"], ledger, event_type="VALIDATION")

    def test_sensitive_chronology_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["proof.txt"], Path(tmp) / "ledger.jsonl",
                    event_type="DISCOVERY", details={"api_token": "do-not-store"})

    def test_paths_outside_evidence_root_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            outside = Path(tmp) / "private.txt"
            outside.write_text("private", encoding="utf-8")
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, [outside], Path(tmp) / "ledger.jsonl",
                    event_type="DISCOVERY")

if __name__ == "__main__":
    unittest.main()
