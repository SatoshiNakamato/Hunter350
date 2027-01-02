"""Staging, parity verification, restore, and rollback semantics (#266)."""
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350.remote_job_coordinator import RemoteJobCoordinator
from hunter350.research_state_migration import (
    MANIFEST_DOCUMENT,
    StateMigrationError,
    collect_unreferenced_objects,
    referenced_object_ids,
    restore_staged_snapshot,
    stage_local_state_snapshot,
    verify_staged_snapshot,
)
from hunter350.state_repository import (
    GitHubEncryptedStateStore,
    StateRepositoryError,
)
from tests.test_remote_job_coordinator import _manifest
from tests.test_state_repository import FakeGitHub


class ResearchStateMigrationTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        self.store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=self.fake,
        )
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.research = self.root / "live" / "research.json"
        self.research.parent.mkdir(parents=True)
        self.research_bytes = json.dumps({"state": "live-v1", "n": 1}).encode()
        self.research.write_bytes(self.research_bytes)
        self.knowledge = self.root / "live" / "research-knowledge.sqlite3"
        conn = sqlite3.connect(self.knowledge)
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, title TEXT)")
        conn.execute("INSERT INTO findings VALUES (1, 'alpha'), (2, 'beta')")
        conn.commit()
        conn.close()

    def tearDown(self):
        self.temp.cleanup()

    def test_gc_cannot_delete_chunks_between_upload_and_manifest(self):
        # Interleave destructive GC after the second chunk upload,
        # before the manifest commit. Staging must retain the gate so
        # GC defers; every referenced chunk survives and parity holds.
        fake = self.fake
        gc_errors = []
        state = {"puts": 0, "done": False}

        def interleaving(method, url, headers, body):
            result = fake(method, url, headers, body)
            if method == "PUT" and "/contents/state/objects/" in url:
                state["puts"] += 1
                if state["puts"] == 2 and not state["done"]:
                    state["done"] = True
                    try:
                        collect_unreferenced_objects(self.store, dry_run=False)
                    except StateRepositoryError as exc:
                        gc_errors.append(exc)
            return result

        self.store._transport = interleaving
        try:
            staged = stage_local_state_snapshot(
                self.research, self.knowledge, store=self.store)
        finally:
            self.store._transport = fake
        self.assertTrue(state["done"])
        self.assertEqual(len(gc_errors), 1)
        self.assertEqual(staged["status"], "STAGED")
        parity = verify_staged_snapshot(store=self.store)
        self.assertEqual(parity["status"], "VERIFIED")

    def test_stage_then_restore_into_fresh_directory(self):
        staged = stage_local_state_snapshot(
            self.research, self.knowledge, store=self.store)
        self.assertEqual(staged["status"], "STAGED")
        destination = self.root / "restored"
        result = restore_staged_snapshot(
            destination / "research.json", destination / "research-knowledge.sqlite3",
            store=self.store)
        self.assertEqual(result["status"], "RESTORED")
        self.assertEqual((destination / "research.json").read_bytes(),
                         self.research_bytes)
        conn = sqlite3.connect(destination / "research-knowledge.sqlite3")
        rows = conn.execute("SELECT title FROM findings ORDER BY id").fetchall()
        conn.close()
        self.assertEqual(rows, [("alpha",), ("beta",)])

    def test_knowledge_staging_renews_past_writer_ttl(self):
        # Knowledge-snapshot staging spanning >120s (fake clock,
        # advanced per chunk upload) must renew the writer lease at
        # checkpoints instead of expiring mid-staging; release must
        # be verified afterwards.
        big = os.urandom(512 * 1024 * 3 + 1024)  # several chunks
        payload = b'{"blob":"' + big.hex().encode() + b'"}'
        self.research.write_bytes(payload)
        clock = [2000.0]
        fake = self.fake
        observed = []

        def advancing(method, url, headers, body):
            if method == "PUT" and "/state/objects/" in url:
                clock[0] += 50.0
                document, _rev = self.store.read_document(
                    "publication-gate")
                observed.append(document["expires_epoch"])
            return fake(method, url, headers, body)

        self.store._transport = advancing
        try:
            with patch("hunter350.state_repository.time.time",
                       lambda: clock[0]):
                staged = stage_local_state_snapshot(
                    self.research, self.knowledge, store=self.store)
        finally:
            self.store._transport = fake
        self.assertEqual(staged["status"], "STAGED")
        self.assertGreater(clock[0] - 2000.0, 120.0)
        self.assertGreaterEqual(len(observed), 4)
        self.assertTrue(
            all(expiry > 2000.0 + 120.0 for expiry in observed[2:]))
        self.assertEqual(self.store.gate_release_outcome, "released")

    def test_knowledge_staging_labels_gate_operation(self):
        # The gate document records which publication path held the
        # lease, so future incidents attribute the holding operation
        # (primary backup vs knowledge snapshot) after the fact.
        stage_local_state_snapshot(
            self.research, self.knowledge, store=self.store)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["operation"], "knowledge_snapshot")
        self.assertEqual(document["owner"], "")  # released tombstone

    def test_staging_never_modifies_sources(self):
        research_before = self.research.read_bytes()
        knowledge_before_map = {
            row[0]: row[1] for row in sqlite3.connect(self.knowledge).execute(
                "SELECT title, id FROM findings")}
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.assertEqual(self.research.read_bytes(), research_before)
        knowledge_after = {
            row[0]: row[1] for row in sqlite3.connect(self.knowledge).execute(
                "SELECT title, id FROM findings")}
        self.assertEqual(knowledge_before_map, knowledge_after)
        # Rollback is simply "keep using local state".
        self.assertTrue(self.research.is_file())

    def test_restage_identical_is_idempotent(self):
        first = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        second = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.assertEqual(first["snapshot_digest"], second["snapshot_digest"])
        self.assertEqual(second["status"], "ALREADY_STAGED")

    def test_verify_detects_tampered_chunk(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        manifest, _revision = self.store.read_document(MANIFEST_DOCUMENT)
        chunk_id = manifest["latest"]["sources"][0]["chunks"][0]["object_id"]
        path = f"state/objects/{chunk_id}.fernet"
        ciphertext, sha = self.fake.files[path]
        self.fake.files[path] = (ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), sha)
        with self.assertRaises(StateMigrationError):
            verify_staged_snapshot(store=self.store)

    def test_verify_detects_tampered_manifest_digest(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        manifest, revision = self.store.read_document(MANIFEST_DOCUMENT)
        manifest["latest"]["sources"][0]["sha256"] = "f" * 64
        self.store.write_document(MANIFEST_DOCUMENT, manifest, expected_sha=revision)
        with self.assertRaisesRegex(StateMigrationError, "parity|digest"):
            verify_staged_snapshot(store=self.store)

    def test_restore_refuses_to_overwrite_existing(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        with self.assertRaisesRegex(StateMigrationError, "overwrite"):
            restore_staged_snapshot(self.research, None, store=self.store)
        result = restore_staged_snapshot(self.research, None, store=self.store,
                                         overwrite=True)
        self.assertEqual(result["status"], "RESTORED")
        self.assertEqual(self.research.read_bytes(), self.research_bytes)

    def test_restore_without_staged_snapshot_fails_closed(self):
        with self.assertRaisesRegex(StateMigrationError, "No staged"):
            restore_staged_snapshot(self.root / "r.json", None, store=self.store)

    def test_stage_research_only_and_missing_source_rejected(self):
        staged = stage_local_state_snapshot(self.research, None, store=self.store)
        self.assertEqual(staged["status"], "STAGED")
        destination = self.root / "restored-r.json"
        restore_staged_snapshot(destination, None, store=self.store)
        self.assertEqual(destination.read_bytes(), self.research_bytes)
        with self.assertRaisesRegex(StateMigrationError, "unavailable"):
            stage_local_state_snapshot(
                self.root / "missing.json", None, store=self.store)

    def test_high_water_marks_recorded_and_tamper_detected(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        manifest, revision = self.store.read_document(MANIFEST_DOCUMENT)
        for source in manifest["latest"]["sources"]:
            self.assertEqual(source["high_water"]["sha256"], source["sha256"])
            self.assertEqual(source["high_water"]["bytes"], source["bytes"])
        knowledge = next(s for s in manifest["latest"]["sources"]
                         if s["kind"] == "knowledge-ledger")
        self.assertEqual(knowledge["high_water"]["sqlite"]["tables"], {"findings": 2})
        manifest["latest"]["sources"][0]["high_water"]["bytes"] += 1
        self.store.write_document(MANIFEST_DOCUMENT, manifest, expected_sha=revision)
        with self.assertRaisesRegex(StateMigrationError, "high-water|parity"):
            verify_staged_snapshot(store=self.store)

    def test_interrupted_chunk_upload_keeps_previous_latest(self):
        first = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.research.write_bytes(json.dumps({"state": "live-v2", "n": 2}).encode())
        original_put = self.store.put_object
        calls = {"count": 0}

        def flaky_put(payload, _gate_lease=None):
            calls["count"] += 1
            if calls["count"] == 2:
                raise StateRepositoryError("injected upload failure")
            return original_put(payload, _gate_lease=_gate_lease)

        self.store.put_object = flaky_put
        try:
            with self.assertRaises(StateMigrationError):
                stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        finally:
            self.store.put_object = original_put
        parity = verify_staged_snapshot(store=self.store)
        self.assertEqual(parity["snapshot_digest"], first["snapshot_digest"])
        restaged = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.assertEqual(restaged["status"], "STAGED")
        self.assertNotEqual(restaged["snapshot_digest"], first["snapshot_digest"])
        self.assertEqual(verify_staged_snapshot(store=self.store)["status"], "VERIFIED")

    def test_interrupted_manifest_commit_orphans_collected_then_restage(self):
        first = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        v2_bytes = json.dumps({"state": "live-v2", "n": 2}).encode()
        self.research.write_bytes(v2_bytes)
        original_write = self.store.write_document
        state = {"injected": False}

        def flaky_write(name, document, *, expected_sha=None, **kwargs):
            if name == MANIFEST_DOCUMENT and not state["injected"]:
                state["injected"] = True
                raise StateRepositoryError("injected commit failure")
            return original_write(name, document, expected_sha=expected_sha, **kwargs)

        self.store.write_document = flaky_write
        try:
            with self.assertRaises(StateMigrationError):
                stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        finally:
            self.store.write_document = original_write
        self.assertEqual(verify_staged_snapshot(store=self.store)["snapshot_digest"],
                         first["snapshot_digest"])
        manifest, _rev = self.store.read_document(MANIFEST_DOCUMENT)
        v1_chunks = {chunk["object_id"]
                     for source in manifest["latest"]["sources"]
                     for chunk in source["chunks"]}
        report = collect_unreferenced_objects(self.store)
        self.assertTrue(report["candidates"])
        self.assertTrue(v1_chunks.isdisjoint(report["candidates"]))
        self.assertEqual(sorted(self.store.list_objects()),
                         sorted(v1_chunks | set(report["candidates"])))
        collect_unreferenced_objects(self.store, dry_run=False)
        self.assertEqual(set(self.store.list_objects()), v1_chunks)
        self.assertEqual(verify_staged_snapshot(store=self.store)["snapshot_digest"],
                         first["snapshot_digest"])
        restaged = stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.assertEqual(restaged["status"], "STAGED")
        destination = self.root / "restored-v2.json"
        restore_staged_snapshot(destination, None, store=self.store)
        self.assertEqual(destination.read_bytes(), v2_bytes)

    def test_failed_restore_leaves_no_partial_destination(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        self.assertEqual(verify_staged_snapshot(store=self.store)["status"], "VERIFIED")
        original_get = self.store.get_object
        armed = {"on": True}

        def flaky_get(object_id):
            if armed["on"]:
                raise StateRepositoryError("injected read failure")
            return original_get(object_id)

        self.store.get_object = flaky_get
        destination = self.root / "restore-fail" / "research.json"
        try:
            with self.assertRaises(StateMigrationError):
                restore_staged_snapshot(destination, self.root / "restore-fail" / "k.sqlite3",
                                        store=self.store)
        finally:
            self.store.get_object = original_get
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.rglob("h350-restore-*")), [])

    def test_garbage_collection_preserves_all_live_references(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        snapshot_info = self.store.save(b"snapshot-state")
        coordinator = RemoteJobCoordinator(self.store)
        manifest = _manifest("gc-job")
        coordinator.enqueue(manifest)
        claimed = coordinator.claim_next("owner", now=1000)
        result_id = self.store.put_object(b"verified-result")
        coordinator.mark_dispatched(manifest.job_id, "owner",
                                    claimed["fencing_token"], run_ref="radio-gc", now=1000)
        coordinator.finish(manifest.job_id, "owner", claimed["fencing_token"],
                           result_object_id=result_id, now=1000)
        orphan = self.store.put_object(b"orphan-chunk")
        refs = referenced_object_ids(self.store)
        self.assertIn(snapshot_info.object_id, refs)
        committed = coordinator.get_job(manifest.job_id)
        self.assertIn(committed["manifest_object_id"], refs)
        self.assertIn(result_id, refs)
        report = collect_unreferenced_objects(self.store)
        self.assertEqual(report["candidates"], [orphan])
        collect_unreferenced_objects(self.store, dry_run=False)
        self.assertNotIn(orphan, self.store.list_objects())
        self.assertEqual(verify_staged_snapshot(store=self.store)["status"], "VERIFIED")
        self.assertEqual(coordinator.get_job(manifest.job_id)["state"], "COMMITTED")
        self.assertEqual(self.store.load()[0], b"snapshot-state")

    def test_compaction_then_gc_collects_only_pruned_refs(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        coordinator = RemoteJobCoordinator(self.store)
        rows = []
        job_objects = []
        for index in range(3):
            manifest_id = self.store.put_object(f"manifest-{index}".encode())
            result_id = self.store.put_object(f"result-{index}".encode())
            job_objects.append((manifest_id, result_id))
            rows.append({
                "job_id": hashlib.sha256(f"gc-compact-{index}".encode()).hexdigest(),
                "state": "COMMITTED",
                "finished_epoch": 100.0 * (index + 1),
                "created_epoch": 100.0 * (index + 1),
                "manifest_object_id": manifest_id,
                "result_object_id": result_id,
            })
        self.store.write_document(
            "remote-jobs", {"schema_version": 1, "sequence": 9, "jobs": rows})
        pruned = coordinator.compact_queue(max_terminal_jobs=1)
        self.assertEqual(len(pruned), 2)
        report = collect_unreferenced_objects(self.store)
        expected_candidates = sorted(job_objects[0] + job_objects[1])
        self.assertEqual(report["candidates"], expected_candidates)
        deleted = collect_unreferenced_objects(self.store, dry_run=False)["deleted"]
        self.assertEqual(sorted(deleted), expected_candidates)
        remaining = self.store.list_objects()
        for object_id in job_objects[2]:
            self.assertIn(object_id, remaining)
        self.assertEqual(verify_staged_snapshot(store=self.store)["status"], "VERIFIED")

    def test_staged_bytes_are_encrypted_at_rest(self):
        stage_local_state_snapshot(self.research, self.knowledge, store=self.store)
        blob = b""
        for path, (content, _sha) in self.fake.files.items():
            if path.startswith("state/objects/"):
                blob += content
        self.assertNotIn(b"live-v1", blob)
        self.assertNotIn(b"alpha", blob)


if __name__ == "__main__":
    unittest.main()
