"""Regression tests for original-evidence hashes and chronology integrity."""
import json
import tempfile
import unittest
from pathlib import Path

from hunter350.evidence_provenance import (
    ProvenanceError, record_evidence_event, verify_provenance,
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

    def test_string_file_argument_and_oversized_chronology_key_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "ledger.jsonl"
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, "proof.txt", ledger, event_type="DISCOVERY")
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["proof.txt"], ledger, event_type="DISCOVERY",
                    details={"x" * 81: "value"})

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


    def test_symlink_ledger_is_rejected_for_write_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            real = Path(tmp) / "real-ledger.jsonl"
            real.write_text("", encoding="utf-8")
            link = Path(tmp) / "ledger.jsonl"
            link.symlink_to(real)
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["proof.txt"], link, event_type="DISCOVERY")
            with self.assertRaises(ProvenanceError):
                verify_provenance(root, link)

    def test_intermediate_symlink_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "proof.txt").write_text("proof", encoding="utf-8")
            (root / "linked").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["linked/proof.txt"],
                    Path(tmp) / "ledger.jsonl", event_type="DISCOVERY")

    def test_non_finite_chronology_values_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            with self.assertRaises(ProvenanceError):
                record_evidence_event(root, ["proof.txt"], Path(tmp) / "ledger.jsonl",
                    event_type="DISCOVERY", details={"measurement": float("nan")})


    def test_malformed_artifact_entry_returns_integrity_failure_not_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            (root / "proof.txt").write_text("proof", encoding="utf-8")
            ledger = Path(tmp) / "ledger.jsonl"
            event = {
                "sequence": 1, "recorded_at_utc": "2026-01-01T00:00:00+00:00",
                "event_type": "DISCOVERY", "details": {}, "artifacts": ["not-an-object"],
                "previous_event_hash": "",
            }
            from hunter350.evidence_provenance import _canonical
            event["event_hash"] = __import__("hashlib").sha256(_canonical(event)).hexdigest()
            ledger.write_bytes(_canonical(event) + b"\n")
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "INTEGRITY_FAILURE")
            self.assertIn("MALFORMED_ARTIFACT", [item["status"] for item in result["issues"]])

    def test_invalid_artifact_path_returns_integrity_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            ledger = Path(tmp) / "ledger.jsonl"
            event = {
                "sequence": 1, "recorded_at_utc": "2026-01-01T00:00:00+00:00",
                "event_type": "DISCOVERY", "details": {},
                "artifacts": [{"path": "\\u0000", "sha256": "0" * 64, "size_bytes": 0}],
                "previous_event_hash": "",
            }
            from hunter350.evidence_provenance import _canonical
            event["event_hash"] = __import__("hashlib").sha256(_canonical(event)).hexdigest()
            ledger.write_bytes(_canonical(event) + b"\\n")
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "INTEGRITY_FAILURE")
            self.assertIn("ARTIFACT_UNAVAILABLE_OR_UNSAFE",
                          [item["status"] for item in result["issues"]])

    def test_empty_ledger_is_not_reported_as_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            ledger = Path(tmp) / "ledger.jsonl"
            ledger.write_text("", encoding="utf-8")
            result = verify_provenance(root, ledger)
            self.assertEqual(result["status"], "INTEGRITY_FAILURE")
            self.assertEqual(result["issues"][0]["status"], "EMPTY_LEDGER")

if __name__ == "__main__":
    unittest.main()
