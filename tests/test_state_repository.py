"""Tests for the opt-in encrypted GitHub state adapter."""
import base64
import json
import unittest

from cryptography.fernet import Fernet

from hunter350.state_repository import GitHubEncryptedStateStore, StateRepositoryError


class FakeGitHub:
    def __init__(self):
        self.files = {}
        self.counter = 0

    def __call__(self, method, url, headers, body):
        path = url.split("/contents/", 1)[1].split("?", 1)[0]
        if method == "GET":
            if path not in self.files:
                return 404, b"{}"
            content, sha = self.files[path]
            response = {"content": base64.b64encode(content).decode(), "sha": sha}
            return 200, json.dumps(response).encode()
        payload = json.loads(body)
        old = self.files.get(path)
        if path == "state/manifest.json" and (
            (old and payload.get("sha") != old[1]) or (not old and payload.get("sha"))
        ):
            return 409, b"{}"
        raw = base64.b64decode(payload["content"])
        self.counter += 1
        sha = "blob-" + str(self.counter)
        self.files[path] = (raw, sha)
        return 201, json.dumps({"sha": sha}).encode()


class EncryptedStateRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeGitHub()
        self.store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=self.fake,
        )

    def test_round_trip_stores_only_ciphertext(self):
        snapshot = b'{"synthetic":"fixture-only"}'
        info = self.store.save(snapshot)
        path = "state/objects/" + info.object_id + ".fernet"
        self.assertNotIn(snapshot, self.fake.files[path][0])
        restored, loaded = self.store.load()
        self.assertEqual(restored, snapshot)
        self.assertEqual(loaded.generation, 1)

    def test_manifest_advances_generations(self):
        self.assertEqual(self.store.save(b"first").generation, 1)
        self.assertEqual(self.store.save(b"second").generation, 2)
        self.assertEqual(self.store.load()[0], b"second")

    def test_missing_manifest_returns_none(self):
        self.assertIsNone(self.store.load())

    def test_tampered_ciphertext_is_rejected(self):
        info = self.store.save(b"fixture")
        path = "state/objects/" + info.object_id + ".fernet"
        self.fake.files[path] = (b"tampered", self.fake.files[path][1])
        with self.assertRaisesRegex(StateRepositoryError, "integrity"):
            self.store.load()

    def test_invalid_repository_is_rejected(self):
        with self.assertRaisesRegex(StateRepositoryError, "owner/repository"):
            GitHubEncryptedStateStore(
                repository="../public", token="x",
                encryption_key=Fernet.generate_key().decode(),
            )

    def test_missing_token_is_rejected(self):
        with self.assertRaisesRegex(StateRepositoryError, "TOKEN"):
            GitHubEncryptedStateStore(
                repository="owner/state", token="",
                encryption_key=Fernet.generate_key().decode(),
            )

    def test_transport_rejects_non_github_and_non_https_urls(self):
        with self.assertRaisesRegex(StateRepositoryError, "non-GitHub or non-HTTPS"):
            self.store._url_transport("GET", "http://evil.example/repos/a/b", {}, None)
        with self.assertRaisesRegex(StateRepositoryError, "non-GitHub or non-HTTPS"):
            self.store._url_transport(
                "GET", "https://evil.example/repos/a/b", {}, None
            )

    def test_empty_and_oversized_snapshots_are_rejected(self):
        with self.assertRaises(ValueError):
            self.store.save(b"")
        with self.assertRaises(ValueError):
            self.store.save(b"x" * (700 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
