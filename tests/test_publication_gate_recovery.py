"""Operator-controlled publication-gate recovery workflow.

Covers the one-shot cleanup path added after PR #391: validation and
refusal of ambiguous gate states, explicit confirmation, CAS-conflict
protection, verified end-to-end success, and the guarantee that no
worker startup/save path ever clears a gate automatically.
"""
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import gate_recovery
from hunter350.gate_recovery import recover_publication_gate
from hunter350.research_memory import MemoryError as ResearchMemoryError
from hunter350.research_memory import ResearchMemory
from hunter350.state_repository import GitHubEncryptedStateStore, StateConflictError
from tests.test_state_repository import FakeGitHub


class PublicationGateRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        self._key = Fernet.generate_key().decode()
        self.store = self._make_store()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.research_path = self.root / "research.json"
        self.research_bytes = b'{"state": "current-local"}'
        self.research_path.write_bytes(self.research_bytes)
        self.knowledge_path = self.root / "research-knowledge.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def _make_store(self):
        return GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)

    def _seed_manifest(self):
        """Publish generation 1 (also leaves an empty gate tombstone)."""
        self.store.save(b"previous-state")
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")

    def _seed_gate(self, **overrides):
        document = {"owner": "seeded-owner", "kind": "writer",
                    "expires_epoch": 1.0, "operation": "unknown"}
        document.update(overrides)
        _current, revision = self.store.read_document("publication-gate")
        self.store.write_document(
            "publication-gate", document, expected_sha=revision)
        return document

    def _objects(self):
        return {path for path in self.fake.files
                if path.startswith("state/objects/")}

    def _run(self, confirm=True, research_path=None, knowledge_path=None):
        return recover_publication_gate(
            self.store,
            confirm_holder_inactive=confirm,
            research_path=self.research_path if research_path is None else research_path,
            knowledge_path=self.knowledge_path if knowledge_path is None else knowledge_path)

    # -- refusal cases -----------------------------------------------------

    def test_refuses_without_operator_confirmation(self):
        self._seed_manifest()
        seeded = self._seed_gate()
        before = dict(self.fake.files)
        report = self._run(confirm=False)
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "confirmation_required")
        self.assertFalse(report.recovered)
        self.assertFalse(report.success)
        self.assertEqual(self.fake.files, before)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], seeded["owner"])

    def test_refuses_active_gate(self):
        self._seed_manifest()
        self._seed_gate(expires_epoch=time.time() + 600)
        before = dict(self.fake.files)
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "gate_active")
        self.assertFalse(report.success)
        self.assertEqual(self.fake.files, before)

    def test_refuses_malformed_expiry(self):
        self._seed_manifest()
        self._seed_gate(expires_epoch="soon")
        before = dict(self.fake.files)
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "gate_malformed_expiry")
        self.assertFalse(report.success)
        self.assertEqual(self.fake.files, before)

    def test_refuses_malformed_kind(self):
        self._seed_manifest()
        self._seed_gate(kind="bogus")
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "gate_malformed")
        self.assertFalse(report.success)

    def test_refuses_missing_gate(self):
        report = self._run()
        self.assertEqual(report.detail, "gate_missing")
        self.assertFalse(report.success)
        self.assertFalse(report.recovered)

    def test_refuses_unreadable_gate(self):
        self._seed_manifest()
        self._seed_gate()
        gate_path = self.store._document_path("publication-gate")
        self.fake.files[gate_path] = (b"not-fernet-ciphertext", "blob-bogus")
        before = dict(self.fake.files)
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "gate_unreadable")
        self.assertFalse(report.success)
        self.assertEqual(self.fake.files, before)

    def test_refuses_when_gate_already_empty(self):
        self._seed_manifest()
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "gate_already_empty")
        self.assertFalse(report.success)

    def test_refuses_when_manifest_unreadable(self):
        self._seed_manifest()
        self._seed_gate()
        manifest_path = self.store._manifest_path
        self.fake.files[manifest_path] = (b"garbage", "blob-bogus")
        report = self._run()
        self.assertEqual(report.status, "refused")
        self.assertEqual(report.detail, "manifest_unreadable")
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "seeded-owner")

    # -- CAS / race protection ---------------------------------------------

    def test_cas_conflict_race_fails_closed_and_never_reports_success(self):
        # A rival publisher recovers + acquires between our pre-read
        # and our tombstone PUT: the CAS conflicts, recovery reports
        # failure, the rival's gate stays intact, and no backup is
        # published on top of the still-held gate.
        self._seed_manifest()
        self._seed_gate()
        rival = self._make_store()
        held = {}

        def racing(method, url, headers, body):
            if (method == "PUT" and "publication-gate" in url
                    and "lease" not in held):
                self.assertTrue(rival.recover_expired_publication_gate())
                held["lease"] = rival._acquire_gate("writer", 120)
            return self.fake(method, url, headers, body)

        self.store._transport = racing
        try:
            report = self._run()
        finally:
            self.store._transport = self.fake
        self.assertEqual(report.status, "failed")
        self.assertEqual(report.detail, "gate_changed_during_recovery")
        self.assertFalse(report.recovered)
        self.assertFalse(report.success)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], held["lease"]["owner"])
        _payload, info = self.store.load()
        self.assertEqual(info.generation, 1)
        rival._release_gate(held["lease"])

    # -- successful recovery -----------------------------------------------

    def test_successful_cleanup_verifies_backup_and_generation(self):
        self._seed_manifest()
        objects_before = self._objects()
        self._seed_gate()
        report = self._run()
        self.assertEqual(report.status, "success")
        self.assertTrue(report.success)
        self.assertTrue(report.recovered)
        self.assertTrue(report.backup_verified)
        self.assertEqual(report.knowledge_status, "skipped")
        self.assertEqual(report.gate_kind, "writer")
        self.assertEqual(report.generation_before, 1)
        self.assertEqual(report.generation_after, 2)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        # The verifying backup acquired the gate under the new
        # labelled path; its tombstone preserves that label.
        self.assertEqual(document["operation"], "research_memory_backup")
        from hunter350.research_state_sync import decode_remote_snapshot
        payload, info = self.store.load()
        self.assertEqual(info.generation, 2)
        self.assertEqual(decode_remote_snapshot(self.store, payload),
                         self.research_bytes)
        # Cleanup never garbage-collects: pre-existing objects survive.
        self.assertTrue(objects_before <= self._objects())

    def test_recovery_holds_gate_during_backup_verification(self):
        self._seed_manifest()
        self._seed_gate()
        rival = self._make_store()
        real_save = gate_recovery.save_remote_snapshot
        observed = {}

        def verifying_save(store_arg, raw_arg, _gate_lease=None):
            observed["lease_operation"] = (
                None if _gate_lease is None else _gate_lease.get("operation"))
            try:
                rival._acquire_gate("writer", 120)
            except StateConflictError as exc:
                observed["rival_error"] = type(exc).__name__
            return real_save(store_arg, raw_arg, _gate_lease=_gate_lease)

        with patch.object(gate_recovery, "save_remote_snapshot",
                          side_effect=verifying_save):
            report = self._run()
        self.assertEqual(report.status, "success")
        self.assertTrue(report.backup_verified)
        self.assertEqual(report.generation_after, 2)
        self.assertEqual(observed.get("lease_operation"), "research_memory_backup")
        self.assertEqual(observed.get("rival_error"), "StateConflictError")
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        self.assertEqual(document["operation"], "research_memory_backup")

    def test_successful_cleanup_verifies_knowledge_snapshot(self):
        conn = sqlite3.connect(self.knowledge_path)
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, title TEXT)")
        conn.execute("INSERT INTO findings VALUES (1, 'alpha')")
        conn.commit()
        conn.close()
        self._seed_manifest()
        self._seed_gate()
        report = self._run()
        self.assertEqual(report.status, "success")
        self.assertEqual(report.knowledge_status, "verified")
        from hunter350.research_state_migration import (
            KNOWLEDGE_MANIFEST_DOCUMENT,
            verify_staged_snapshot,
        )
        parity = verify_staged_snapshot(
            store=self.store, manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
        self.assertEqual(parity["status"], "VERIFIED")

    # -- verification failures are never success -----------------------------

    def test_missing_local_state_reports_recovered_unverified(self):
        self._seed_manifest()
        self._seed_gate()
        report = self._run(research_path=self.root / "absent.json")
        self.assertEqual(report.status, "recovered_unverified")
        self.assertTrue(report.recovered)
        self.assertFalse(report.success)
        self.assertFalse(report.backup_verified)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")

    def test_readback_mismatch_reports_recovered_unverified(self):
        self._seed_manifest()
        self._seed_gate()
        with patch("hunter350.gate_recovery.decode_remote_snapshot",
                   return_value=b"tampered-bytes"):
            report = self._run()
        self.assertEqual(report.status, "recovered_unverified")
        self.assertTrue(report.recovered)
        self.assertFalse(report.success)
        self.assertFalse(report.backup_verified)
        self.assertEqual(report.detail, "backup_readback_or_generation_mismatch")

    # -- no automatic cleanup anywhere else ----------------------------------

    def test_no_automatic_cleanup_on_startup_or_save(self):
        self._seed_manifest()
        seeded = self._seed_gate()
        clean_env = {k: v for k, v in os.environ.items()
                     if not k.startswith("HUNTER350_STATE_")}
        with patch.dict(os.environ, clean_env, clear=True):
            memory = ResearchMemory(str(self.root / "live-research.json"))
        memory._remote_state_store = self.store
        with patch.dict(os.environ, {
                "HUNTER350_STATE_SYNC_REQUIRED": "true",
                "HUNTER350_KNOWLEDGE_DB": str(self.root / "absent.sqlite3")}):
            with self.assertRaises(ResearchMemoryError):
                memory._sync_remote_snapshot(strict=True)
            memory.save()  # local save + deferred non-strict sync
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], seeded["owner"])

    # -- CLI surface ---------------------------------------------------------

    def test_cli_refuses_without_confirmation_flag(self):
        from hunter350 import __main__ as cli

        self._seed_manifest()
        self._seed_gate()
        before = dict(self.fake.files)
        with patch("hunter350.gate_recovery.build_default_store",
                   return_value=self.store), \
                patch.object(sys, "argv",
                             ["hunter350", "--recover-publication-gate"]):
            with self.assertRaises(SystemExit) as caught:
                cli.main()
        self.assertEqual(caught.exception.code, 1)
        self.assertEqual(self.fake.files, before)

    def test_cli_confirmed_recovery_exits_zero(self):
        from hunter350 import __main__ as cli

        self._seed_manifest()
        self._seed_gate()
        with patch("hunter350.gate_recovery.build_default_store",
                   return_value=self.store), \
                patch("hunter350.gate_recovery.resolve_research_path",
                      return_value=self.research_path), \
                patch("hunter350.gate_recovery.resolve_knowledge_path",
                      return_value=self.root / "absent.sqlite3"), \
                patch.object(sys, "argv",
                             ["hunter350", "--recover-publication-gate",
                              "--confirm-holder-inactive"]):
            with self.assertRaises(SystemExit) as caught:
                cli.main()
        self.assertEqual(caught.exception.code, 0)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        _payload, info = self.store.load()
        self.assertEqual(info.generation, 2)
