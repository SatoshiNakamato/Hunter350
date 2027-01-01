"""Staging, parity verification, restore, and rollback semantics (#266)."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

from hunter350.research_state_migration import (
    MANIFEST_DOCUMENT,
    StateMigrationError,
    restore_staged_snapshot,
    stage_local_state_snapshot,
    verify_staged_snapshot,
)
from hunter350.state_repository import GitHubEncryptedStateStore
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
