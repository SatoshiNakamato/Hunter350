"""Tests for bounded encrypted research-memory backup and restore."""
import json
import os
import tempfile
import unittest
from unittest import mock

from hunter350 import research_state_sync
from hunter350.research_memory import ResearchMemory


class RemoteResearchMemorySyncTests(unittest.TestCase):
    def test_compressed_snapshot_round_trip(self):
        raw = json.dumps({"schema_version": 1, "programs": {"wickr": {}}, "findings": {}, "runs": []}).encode()
        self.assertEqual(
            research_state_sync.decode_remote_snapshot(
                research_state_sync.encode_remote_snapshot(raw)
            ),
            raw,
        )

    def test_rejects_bad_magic_truncated_and_trailing_data(self):
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(b"not-a-snapshot")
        encoded = research_state_sync.encode_remote_snapshot(b'{"state":true}')
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(encoded[:-2])
        with self.assertRaises(research_state_sync.RemoteSnapshotError):
            research_state_sync.decode_remote_snapshot(encoded + b"trailing")

    def test_rejects_oversized_uncompressed_input(self):
        with mock.patch.object(research_state_sync, "MAX_REMOTE_RESTORE_BYTES", 32):
            with self.assertRaises(research_state_sync.RemoteSnapshotError):
                research_state_sync.encode_remote_snapshot(b"x" * 33)

    def test_restores_only_when_local_state_and_backup_are_absent(self):
        raw = json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": []
        }).encode()
        compressed = research_state_sync.encode_remote_snapshot(raw)
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore") as store_type:
            store_type.return_value.load.return_value = (compressed, object())
            path = os.path.join(directory, "research.json")
            memory = ResearchMemory(path)
            self.assertEqual(memory.state["schema_version"], 1)
            self.assertTrue(os.path.isfile(path))
            self.assertEqual(open(path, "rb").read(), raw)
            store_type.return_value.load.assert_called_once()

    def test_existing_local_state_is_never_replaced_by_remote(self):
        local = json.dumps({
            "schema_version": 1, "programs": {"local": {}}, "findings": {}, "runs": []
        }).encode()
        remote = research_state_sync.encode_remote_snapshot(json.dumps({
            "schema_version": 1, "programs": {"remote": {}}, "findings": {}, "runs": []
        }).encode())
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore") as store_type:
            path = os.path.join(directory, "research.json")
            with open(path, "wb") as stream:
                stream.write(local)
            store_type.return_value.load.return_value = (remote, object())
            memory = ResearchMemory(path)
            self.assertIn("local", memory.state["programs"])
            store_type.return_value.load.assert_not_called()

    def test_remote_restore_failure_fails_closed_without_creating_empty_state(self):
        with tempfile.TemporaryDirectory() as directory, \
             mock.patch.dict(os.environ, {
                 "HUNTER350_STATE_REPOSITORY": "owner/private-state",
                 "HUNTER350_STATE_GITHUB_TOKEN": "synthetic-token",
                 "HUNTER350_STATE_ENCRYPTION_KEY": "synthetic-key",
             }), \
             mock.patch("hunter350.state_repository.GitHubEncryptedStateStore") as store_type:
            store_type.return_value.load.side_effect = OSError("offline")
            path = os.path.join(directory, "research.json")
            with self.assertRaisesRegex(MemoryError, "remote restore failed"):
                ResearchMemory(path)
            self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
