"""Tests for bounded, chunked encrypted research-memory backup and restore."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from cryptography.fernet import Fernet

from hunter350 import research_state_sync
from hunter350.research_knowledge import KnowledgeStoreError
from hunter350.research_memory import ResearchMemory
from hunter350.research_state_migration import (
    KNOWLEDGE_MANIFEST_DOCUMENT,
    MANIFEST_DOCUMENT,
    referenced_object_ids,
    restore_staged_snapshot,
    verify_staged_snapshot,
)
from hunter350.state_repository import GitHubEncryptedStateStore, StateRepositoryError
from tests.test_state_repository import FakeGitHub


class FakeStateStore:
    def __init__(self, manifest=None):
        self.objects = {}
        self.manifest = manifest

    def put_object(self, payload, _gate_lease=None):
        object_id = hashlib.sha256(payload).hexdigest()
        self.objects.setdefault(object_id, payload)
        return object_id

    def get_object(self, object_id):
        return self.objects[object_id]

    def save(self, payload, **_kwargs):
        self.manifest = payload
        return object()

    def publication_gate(self, _kind, operation="unknown"):
        # Test double for the store publication gate: single-process
        # fake, no contention to serialize against.
        import contextlib

        return contextlib.nullcontext({"owner": "fake", "kind": _kind})

    def load(self):
        return (self.manifest, object()) if self.manifest is not None else None


class RemoteResearchMemorySyncTests(unittest.TestCase):
    def test_chunked_snapshot_round_trip_and_idempotent_objects(self):
        entropy = b"".join(hashlib.sha256(str(index).encode()).digest() for index in range(30000))
        raw = json.dumps({
            "schema_version": 1, "programs": {"wickr": {"history": entropy.hex()}},
            "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, raw)
        descriptor = json.loads(store.manifest[len(b"H350C1\0"):])
        self.assertGreaterEqual(len(descriptor["chunks"]), 2)
        first_objects = dict(store.objects)
        restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
        self.assertEqual(restored, raw)
        research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(store.objects, first_objects)

    def test_backup_publication_requires_successful_remote_readback(self):
        store = FakeStateStore()
        store.load = mock.Mock(return_value=(b"not-a-valid-envelope", object()))
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.save_remote_snapshot(store, b'{"state":"synthetic"}')

    def test_required_sync_fails_closed_when_credentials_are_missing(self):
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
             }, clear=True):
            path = os.path.join(directory, "research.json")
            with self.assertRaisesRegex(RuntimeError, "missing repository credentials"):
                ResearchMemory(path)
            self.assertFalse(os.path.exists(path))

    def test_required_sync_fails_closed_when_remote_readback_is_missing(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        store.load = mock.Mock(return_value=None)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(raw)
            with self.assertRaisesRegex(RuntimeError, "read-back verification failed"):
                ResearchMemory(path)
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)

    def test_rejects_bad_magic_truncated_and_trailing_data(self):
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), b"not-a-snapshot")
        encoded = research_state_sync.encode_remote_snapshot(b'{"state":true}')
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), encoded[:-2])
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(FakeStateStore(), encoded + b"trailing")

    def test_rejects_oversized_uncompressed_input(self):
        with mock.patch.object(research_state_sync, "MAX_REMOTE_RESTORE_BYTES", 32), self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.encode_remote_snapshot(b"x" * 33)

    def test_rejects_corrupt_or_missing_chunk(self):
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, b'{"schema_version":1}')
        descriptor = json.loads(store.manifest[len(b"H350C1\0"):])
        store.objects[descriptor["chunks"][0]] = b"tampered"
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(store, store.manifest)

    def test_restores_only_when_local_state_and_backup_are_absent(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, raw)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            self.assertEqual(memory.state["schema_version"], 1)
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)

    def test_remote_backup_uses_known_good_backup_after_primary_recovery(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {"recovered": {}},
            "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            backup = path + ".bak"
            with open(path, "wb") as stream:
                stream.write(b"{corrupt-primary")
            with open(backup, "wb") as stream:
                stream.write(raw)
            memory = ResearchMemory(path)
            self.assertTrue(memory._recovered_from_backup)
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertEqual(restored, raw)
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), b"{corrupt-primary")

    def test_existing_local_state_is_never_replaced_by_remote(self):
        local = json.dumps({
            "schema_version": 1, "programs": {"local": {}}, "findings": {}, "runs": []
        }).encode()
        store = FakeStateStore()
        research_state_sync.save_remote_snapshot(store, b'{"schema_version":1,"programs":{"remote":{}},"findings":{},"runs":[]}')
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(local)
            memory = ResearchMemory(path)
            self.assertIn("local", memory.state["programs"])
            self.assertNotIn("remote", memory.state["programs"])
            # Startup migrates the existing Northflank snapshot to encrypted storage.
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertEqual(restored, local)

    def test_remote_restore_failure_fails_closed_without_creating_empty_state(self):
        store = FakeStateStore()
        store.load = mock.Mock(side_effect=OSError("offline"))
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store):
            path = os.path.join(directory, "research.json")
            with self.assertRaisesRegex(RuntimeError, "remote restore failed"):
                ResearchMemory(path)
            self.assertFalse(os.path.exists(path))

    def test_worker_save_is_local_first_and_remote_snapshot_updates_at_interval(self):
        import time

        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "60",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            initial_remote = research_state_sync.decode_remote_snapshot(store, store.manifest)
            memory.state["programs"]["test"] = {"progress": "persisted"}
            memory.save()
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertIn(b'"test"', stream.read())

            # Replication is deliberately coalesced: the durable local write
            # succeeds immediately, while the previous encrypted snapshot stays
            # intact until the configured interval elapses.
            self.assertEqual(
                research_state_sync.decode_remote_snapshot(store, store.manifest),
                initial_remote,
            )
            # Simulate the replication interval having elapsed without
            # replacing the process-wide monotonic clock used by other code.
            with mock.patch(
                "hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC",
                time.monotonic() - 61,
            ):
                memory._sync_remote_snapshot()
            restored = research_state_sync.decode_remote_snapshot(store, store.manifest)
            self.assertIn(b'"test"', restored)

    def test_backup_interval_skips_unchanged_snapshot_across_repeated_saves(self):
        store = FakeStateStore()
        store.save = mock.Mock(wraps=store.save)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "900",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            writes_after_startup = store.save.call_count
            memory.save()
            memory._sync_remote_snapshot()
            self.assertEqual(store.save.call_count, writes_after_startup)

    def test_remote_snapshot_writes_are_rate_limited_even_when_state_changes(self):
        store = FakeStateStore()
        store.save = mock.Mock(wraps=store.save)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "900",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            first_count = store.save.call_count
            memory.state["programs"]["changed"] = {"status": "new"}
            memory.save()
            self.assertEqual(store.save.call_count, first_count)

    def test_required_remote_failure_after_startup_does_not_interrupt_local_save(self):
        store = FakeStateStore()
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
                 "HUNTER350_STATE_SYNC_INTERVAL_SECONDS": "60",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            memory.state["programs"]["local"] = {"status": "durable"}
            store.save = mock.Mock(side_effect=OSError("temporary GitHub outage"))
            with mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0):
                memory.save()
            with open(path, "rb") as stream:
                self.assertIn(b'"durable"', stream.read())

    def test_remote_write_failure_does_not_undo_local_persistence(self):
        store = FakeStateStore()
        store.save = mock.Mock(side_effect=OSError("offline"))
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            memory.state["programs"]["local"] = {}
            memory.save()
            self.assertTrue(os.path.isfile(path))
            with open(path, "rb") as stream:
                self.assertIn(b'"local"', stream.read())
            self.assertEqual(store.save.call_count, 1)

    def test_required_sync_gate_failure_logs_safe_diagnostic(self):
        # On a gate-stage required-backup failure the worker logs
        # publication-gate metadata (booleans/kind/generation only):
        # never the owner id, never claiming a read-back failure,
        # and strict mode still fails closed with local state intact.
        import io
        from contextlib import redirect_stdout

        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="synthetic-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=FakeGitHub())
        store.save(b"prior-state")
        _doc, revision = store.read_document("publication-gate")
        holder = "deadbeef" * 8
        store.write_document(
            "publication-gate",
            {"owner": holder, "kind": "gc", "expires_epoch": 0},
            expected_sha=revision)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(raw)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                with self.assertRaisesRegex(
                        RuntimeError, "operator recovery required"):
                    ResearchMemory(path)
            output = buffer.getvalue()
            self.assertIn("gate_owner_present=True", output)
            self.assertIn("gate_kind=gc", output)
            self.assertIn("gate_operation=unknown", output)
            self.assertIn("gate_expired=True", output)
            self.assertIn("gate_expiry_valid=True", output)
            self.assertIn("manifest_generation=1", output)
            self.assertIn("coordinator_enabled=False", output)
            self.assertNotIn(holder, output)
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)

    def test_throwing_gate_diagnostic_cannot_mask_backup_failure(self):
        # Even if the diagnostic itself explodes, the required-backup
        # failure surfaces unchanged (classified message, strict
        # fail-closed) and no diagnostic line is emitted.
        import io
        from contextlib import redirect_stdout

        from hunter350.state_repository import StateConflictError

        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        conflict = StateConflictError(
            "Publication gate held by gc; publication deferred "
            "until it completes.")
        conflict.gate_kind = "gc"
        conflict.gate_expired = True
        store = FakeStateStore()
        store.publication_gate = mock.Mock(side_effect=conflict)
        store.publication_gate_diagnostic = mock.Mock(
            side_effect=RuntimeError("diagnostic exploded"))
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(raw)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                with self.assertRaisesRegex(
                        RuntimeError, "operator recovery required"):
                    ResearchMemory(path)
            self.assertNotIn("Publication gate diagnostic", buffer.getvalue())
            self.assertNotIn("diagnostic exploded", buffer.getvalue())
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)


class KnowledgeSnapshotSyncTests(unittest.TestCase):
    """Worker save-path dual-write of the knowledge DB (#266 increment)."""

    def _build(self, directory):
        research_path = os.path.join(directory, "research.json")
        knowledge_path = os.path.join(directory, "research-knowledge.sqlite3")
        conn = sqlite3.connect(knowledge_path)
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, title TEXT)")
        conn.executemany("INSERT INTO findings VALUES (?, ?)",
                         [(1, "alpha"), (2, "beta")])
        conn.commit()
        conn.close()
        store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=FakeGitHub())
        return research_path, knowledge_path, store

    def _patches(self, knowledge_path):
        return (
            mock.patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": knowledge_path}),
            mock.patch("hunter350.research_memory._KNOWLEDGE_SYNC_LAST_MONOTONIC", 0.0),
            mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0),
            mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""),
        )

    def test_save_publishes_verified_knowledge_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            research_path, knowledge_path, store = self._build(directory)
            patches = self._patches(knowledge_path)
            for patch in patches:
                patch.start()
            try:
                memory = ResearchMemory(research_path)
                memory._remote_state_store = store
                memory.save()
            finally:
                for patch in reversed(patches):
                    patch.stop()
            parity = verify_staged_snapshot(
                store=store, manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            self.assertEqual(parity["status"], "VERIFIED")
            self.assertEqual([row["kind"] for row in parity["sources"]],
                             ["knowledge-ledger"])
            restored = os.path.join(directory, "restored", "knowledge.sqlite3")
            os.makedirs(os.path.dirname(restored))
            restore_staged_snapshot(
                None, restored, store=store,
                manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            conn = sqlite3.connect(restored)
            rows = conn.execute("SELECT title FROM findings ORDER BY id").fetchall()
            conn.close()
            self.assertEqual(rows, [("alpha",), ("beta",)])
            full, _rev = store.read_document(MANIFEST_DOCUMENT)
            self.assertIsNone(full)
            # GC reference gathering must protect the knowledge snapshot.
            knowledge_chunks = {
                chunk["object_id"]
                for source in parity["sources"] for chunk in []}
            manifest_doc, _rev = store.read_document(KNOWLEDGE_MANIFEST_DOCUMENT)
            knowledge_chunks = {
                chunk["object_id"]
                for source in manifest_doc["latest"]["sources"]
                for chunk in source["chunks"]}
            self.assertTrue(knowledge_chunks)
            self.assertTrue(knowledge_chunks <= referenced_object_ids(store))

    def test_knowledge_sync_failure_defers_without_blocking_local_save(self):
        with tempfile.TemporaryDirectory() as directory:
            research_path, knowledge_path, store = self._build(directory)
            patches = self._patches(knowledge_path)
            for patch in patches:
                patch.start()
            try:
                memory = ResearchMemory(research_path)
                memory._remote_state_store = store
                original_put = store.put_object

                def broken_put(payload, _gate_lease=None):
                    raise StateRepositoryError("injected upload failure")

                store.put_object = broken_put
                try:
                    memory.save()  # must not raise: local save already durable
                finally:
                    store.put_object = original_put
                self.assertTrue(os.path.isfile(research_path))
                document, _rev = store.read_document(KNOWLEDGE_MANIFEST_DOCUMENT)
                self.assertIsNone(document)
                self.assertTrue(os.path.isfile(knowledge_path))
            finally:
                for patch in reversed(patches):
                    patch.stop()

    @staticmethod
    def _validation_results():
        return [
            {"url": "https://example.com/search", "class": "sql_injection",
             "check": "SQL_SYNTAX_ERROR_CANARY", "status": "ERROR_SIGNAL_ONLY",
             "proof_status": "NOT_PROVEN", "database_error_signal": True},
            {"url": "https://example.com/profile", "class": "idor",
             "check": "approved-fixture", "status": "FIXTURE_PROVEN",
             "proof_status": "FIXTURE_PROVEN", "fixture_only": True},
        ]

    def test_snapshot_includes_batch_recorded_by_validation_outcomes(self):
        # F1 ordering: record_validation_outcomes queues to the spool,
        # saves, then drains. The snapshot published inside save() must
        # already include the just-queued batch (drain-before-stage).
        with tempfile.TemporaryDirectory() as directory:
            research_path, knowledge_path, store = self._build(directory)
            patches = self._patches(knowledge_path)
            for patch in patches:
                patch.start()
            try:
                memory = ResearchMemory(research_path)
                memory._remote_state_store = store
                memory.record_validation_outcomes(
                    "program-a", self._validation_results())
            finally:
                for patch in reversed(patches):
                    patch.stop()
            parity = verify_staged_snapshot(
                store=store, manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            self.assertEqual(parity["status"], "VERIFIED")
            restored = os.path.join(directory, "restored", "knowledge.sqlite3")
            os.makedirs(os.path.dirname(restored))
            restore_staged_snapshot(
                None, restored, store=store,
                manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            conn = sqlite3.connect(restored)
            programs = [row[0] for row in conn.execute(
                "SELECT DISTINCT program FROM test_ledger ORDER BY program")]
            conn.close()
            self.assertEqual(programs, ["program-a"])

    def test_snapshot_skipped_while_spool_backlog_unpublished(self):
        # F1 deferred case: if spool replay fails, no snapshot may be
        # published as if current; spool files and the durable local
        # save are preserved, and a later cadence publishes correctly.
        with tempfile.TemporaryDirectory() as directory:
            research_path, knowledge_path, store = self._build(directory)
            patches = self._patches(knowledge_path)
            for patch in patches:
                patch.start()
            try:
                memory = ResearchMemory(research_path)
                memory._remote_state_store = store
                with mock.patch(
                    "hunter350.research_knowledge.KnowledgeStore.record_events",
                    side_effect=KnowledgeStoreError("injected drain failure"),
                ):
                    memory.record_validation_outcomes(
                        "program-a", self._validation_results())
                document, _rev = store.read_document(KNOWLEDGE_MANIFEST_DOCUMENT)
                self.assertIsNone(document)
                self.assertTrue(os.path.isfile(research_path))
                self.assertTrue(any(memory._pending_knowledge_files()))
                # Recovery: drain succeeds; next cadence publishes a
                # snapshot containing the batch.
                with mock.patch(
                    "hunter350.research_memory._KNOWLEDGE_SYNC_LAST_MONOTONIC", 0.0
                ):
                    memory.save()
                parity = verify_staged_snapshot(
                    store=store, manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
                self.assertEqual(parity["status"], "VERIFIED")
                self.assertFalse(any(memory._pending_knowledge_files()))
            finally:
                for patch in reversed(patches):
                    patch.stop()

    def test_knowledge_sync_coalesced_by_cadence(self):
        with tempfile.TemporaryDirectory() as directory:
            research_path, knowledge_path, store = self._build(directory)
            patches = self._patches(knowledge_path)
            for patch in patches:
                patch.start()
            try:
                memory = ResearchMemory(research_path)
                memory._remote_state_store = store
                memory.save()
                first, _rev = store.read_document(KNOWLEDGE_MANIFEST_DOCUMENT)
                memory.save()
                second, _rev = store.read_document(KNOWLEDGE_MANIFEST_DOCUMENT)
                self.assertEqual(second["sequence"], first["sequence"])
            finally:
                for patch in reversed(patches):
                    patch.stop()

    def test_snapshot_failure_stages_are_classified(self):
        from hunter350.state_repository import StateConflictError

        raw = b'{"schema_version":1}'
        # Gate stage, expired holder: operator-recoverable class.
        expired = StateConflictError(
            "Publication gate held by gc; publication deferred "
            "until it completes.")
        expired.gate_kind = "gc"
        expired.gate_expired = True
        store = FakeStateStore()
        store.publication_gate = mock.Mock(side_effect=expired)
        with self.assertRaises(StateConflictError) as caught:
            research_state_sync.save_remote_snapshot(store, raw)
        self.assertIs(caught.exception, expired)
        self.assertEqual(
            research_state_sync.snapshot_failure_class(caught.exception),
            "gate_expired_gc")
        # Gate stage, active holder.
        held = StateConflictError("Publication gate held by writer.")
        held.gate_kind = "writer"
        held.gate_expired = False
        store = FakeStateStore()
        store.publication_gate = mock.Mock(side_effect=held)
        with self.assertRaises(StateConflictError) as caught:
            research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(
            research_state_sync.snapshot_failure_class(caught.exception),
            "gate_held_writer")
        # Publish stage: manifest CAS conflict.
        store = FakeStateStore()
        conflict = StateConflictError(
            "State repository rejected a conflicting write; "
            "reload before retrying.")
        store.save = mock.Mock(side_effect=conflict)
        with self.assertRaises(StateConflictError) as caught:
            research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(
            research_state_sync.snapshot_failure_class(caught.exception),
            "publish_conflict")
        # Publish stage: generic upload/publication failure.
        store = FakeStateStore()
        store.save = mock.Mock(side_effect=RuntimeError("boom"))
        with self.assertRaises(RuntimeError) as caught:
            research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(
            research_state_sync.snapshot_failure_class(caught.exception),
            "publish")
        # Read-back stage: manifest missing after publication.
        store = FakeStateStore()
        store.load = mock.Mock(return_value=None)
        with self.assertRaises(
                research_state_sync.RemoteSnapshotError) as caught:
            research_state_sync.save_remote_snapshot(store, raw)
        self.assertEqual(
            research_state_sync.snapshot_failure_class(caught.exception),
            "readback_verify")
        # Untagged exceptions stay honestly unclassified.
        self.assertEqual(
            research_state_sync.snapshot_failure_class(ValueError("x")),
            "unknown")

    def test_required_sync_expired_gate_message_identifies_operator_recovery(self):
        # An expired gate cannot resolve by retrying; the required
        # backup failure must say so (and must not claim a read-back
        # failure that never happened) while still failing closed.
        from hunter350.state_repository import StateConflictError

        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        conflict = StateConflictError(
            "Publication gate held by gc; publication deferred "
            "until it completes.")
        conflict.gate_kind = "gc"
        conflict.gate_expired = True
        store = FakeStateStore()
        store.publication_gate = mock.Mock(side_effect=conflict)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_SYNC_REQUIRED": "true",
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore", return_value=store), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_MONOTONIC", 0.0), \
             mock.patch("hunter350.research_memory._REMOTE_SYNC_LAST_DIGEST", ""):
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(raw)
            with self.assertRaisesRegex(
                    RuntimeError, "operator recovery required") as caught:
                ResearchMemory(path)
            self.assertIn("StateConflictError", str(caught.exception))
            self.assertNotIn("read-back verification failed",
                             str(caught.exception))
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(), raw)


if __name__ == "__main__":
    unittest.main()
