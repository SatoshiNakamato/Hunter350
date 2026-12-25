"""Contract tests for typed, bounded remote jobs and encrypted GitHub storage."""
import hashlib
import json
import os
import unittest
from unittest import mock

from cryptography.fernet import Fernet

from hunter350 import github_state_store as store
from hunter350 import job_protocol as protocol


class JobProtocolTests(unittest.TestCase):
    def manifest(self, **changes):
        values = {
            "job_id": "a" * 64,
            "idempotency_key": "b" * 64,
            "adapter": "recon.subfinder_passive",
            "adapter_version": "1",
            "program_handle": "wickr",
            "policy_digest": "c" * 64,
            "scope_digest": "d" * 64,
            "targets": ({"url": "https://www.example.com", "scope_reference": "asset-1"},),
            "input_digest": "e" * 64,
        }
        values.update(changes)
        return protocol.JobManifest(**values)

    def test_manifest_round_trip(self):
        manifest = self.manifest().validate()
        self.assertEqual(protocol.JobManifest.from_bytes(manifest.to_bytes()), manifest)

    def test_unknown_adapter_is_rejected(self):
        with self.assertRaises(protocol.JobProtocolError):
            self.manifest(adapter="shell.run").validate()

    def test_target_scope_reference_is_required(self):
        with self.assertRaises(protocol.JobProtocolError):
            self.manifest(targets=({"url": "https://www.example.com"},)).validate()

    def test_oversized_target_inventory_is_rejected(self):
        rows = tuple(
            {"url": f"https://host-{index}.example.com", "scope_reference": "asset"}
            for index in range(protocol.MAX_TARGETS + 1)
        )
        with self.assertRaises(protocol.JobProtocolError):
            self.manifest(targets=rows).validate()

    def test_manifest_rejects_untrusted_json_fields(self):
        payload = json.loads(self.manifest().to_bytes())
        payload["command"] = "echo unsafe"
        with self.assertRaises(protocol.JobProtocolError):
            protocol.JobManifest.from_bytes(json.dumps(payload).encode())

    def test_deterministic_job_identity_is_stable_and_sensitive_to_cursor(self):
        args = {
            "program_handle": "wickr", "adapter": "nuclei.scan",
            "scope_digest": "s" * 64, "policy_digest": "p" * 64,
            "input_digest": "i" * 64, "cursor": "page-1",
        }
        first = protocol.deterministic_job_id(**args)
        self.assertEqual(first, protocol.deterministic_job_id(**args))
        self.assertNotEqual(first, protocol.deterministic_job_id(**{**args, "cursor": "page-2"}))
        self.assertEqual(len(first), 64)


class GitHubStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.key = Fernet.generate_key()
        self.environment = mock.patch.dict(os.environ, {
            "HUNTER350_STATE_GITHUB_TOKEN": "test-state-token",
            "HUNTER350_STATE_REPOSITORY": "SatoshiNakamato/Hunter350-state",
            "HUNTER350_HEAVY_RESULT_KEY": self.key.decode(),
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_configuration_rejects_source_repository_as_state_store(self):
        with mock.patch.dict(os.environ, {"HUNTER350_STATE_REPOSITORY": store.SOURCE_REPOSITORY}):
            with self.assertRaises(store.GitHubStateStoreError):
                store._configuration()

    def test_put_object_is_idempotent_when_existing_ciphertext_matches(self):
        payload = b"small checkpoint"
        object_id = hashlib.sha256(payload).hexdigest()
        encrypted = Fernet(self.key).encrypt(payload)
        with mock.patch.object(store, "_request", side_effect=store.ManifestConflict()), \
             mock.patch.object(store, "_read_ciphertext", return_value=(encrypted, "blob")):
            result = store.put_object(payload)
        self.assertEqual(result.object_id, object_id)

    def test_get_object_authenticates_and_checks_content_address(self):
        payload = b"durable snapshot"
        object_id = hashlib.sha256(payload).hexdigest()
        encrypted = Fernet(self.key).encrypt(payload)
        with mock.patch.object(store, "_read_ciphertext", return_value=(encrypted, "blob")):
            self.assertEqual(store.get_object(object_id), payload)

    def test_get_object_rejects_wrong_content_address(self):
        encrypted = Fernet(self.key).encrypt(b"not the requested content")
        with mock.patch.object(store, "_read_ciphertext", return_value=(encrypted, "blob")):
            with self.assertRaises(store.GitHubStateStoreError):
                store.get_object("a" * 64)

    def test_get_object_rejects_invalid_ciphertext(self):
        with mock.patch.object(store, "_read_ciphertext", return_value=(b"tampered", "blob")):
            with self.assertRaises(store.GitHubStateStoreError):
                store.get_object("a" * 64)

    def test_manifest_compare_and_swap_requires_exact_revision(self):
        manifest = {"schema_version": 1, "sequence": 3}
        with mock.patch.object(store, "_read_ciphertext", return_value=(b"cipher", "new-head")):
            with self.assertRaises(store.ManifestConflict):
                store.compare_and_swap_manifest(manifest, expected_blob_sha="old-head")

    def test_manifest_write_returns_confirmed_blob_sha(self):
        manifest = {"schema_version": 1, "sequence": 4}
        encrypted = Fernet(self.key).encrypt(
            json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode()
        )
        with mock.patch.object(
            store, "_read_ciphertext",
            side_effect=[(b"old-cipher", "current"), (encrypted, "next")],
        ) as read, mock.patch.object(
            store, "_request", return_value={"content": {"sha": "next"}}
        ) as request:
            result = store.compare_and_swap_manifest(manifest, expected_blob_sha="current")
        self.assertEqual(result, "next")
        self.assertEqual(request.call_args.args[0], "PUT")
        self.assertEqual(read.call_count, 2)

    def test_oversized_objects_are_rejected_before_network(self):
        with mock.patch.object(store, "_request") as request:
            with self.assertRaises(store.GitHubStateStoreError):
                store.put_object(b"x" * (store.MAX_PLAINTEXT_BYTES + 1))
        request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
