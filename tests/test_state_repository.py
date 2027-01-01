"""Tests for the opt-in encrypted GitHub state adapter."""
import base64
import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350.research_state_sync import decode_remote_snapshot, save_remote_snapshot
from hunter350.state_repository import (
    GitHubEncryptedStateStore,
    StateConflictError,
    StateRepositoryError,
    _NoRedirect,
)


class FakeGitHub:
    def __init__(self):
        self.files = {}
        self.counter = 0

    def __call__(self, method, url, headers, body):
        if "/contents/" not in url:
            if method == "GET":
                return 200, json.dumps({
                    "full_name": "owner/private-state",
                    "private": True,
                }).encode()
            return 404, b"{}"
        path = url.split("/contents/", 1)[1].split("?", 1)[0]
        if method == "GET":
            if path == "state/objects":
                listing = [
                    {"name": stored_path.split("/", 2)[2], "sha": stored_sha}
                    for stored_path, (_content, stored_sha) in sorted(self.files.items())
                    if stored_path.startswith("state/objects/")
                ]
                return 200, json.dumps(listing).encode()
            if path not in self.files:
                return 404, b"{}"
            content, sha = self.files[path]
            response = {"content": base64.b64encode(content).decode(), "sha": sha}
            return 200, json.dumps(response).encode()
        payload = json.loads(body)
        if method == "DELETE":
            old = self.files.get(path)
            if not old or payload.get("sha") != old[1]:
                return 409, b"{}"
            del self.files[path]
            return 200, json.dumps({"commit": {"sha": "deleted"}}).encode()
        old = self.files.get(path)
        if path.startswith("state/objects/") and old:
            return 422, b"{}"
        if not path.startswith("state/objects/") and (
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
        self._key = Fernet.generate_key().decode()
        self.store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=self._key,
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

    def test_identical_snapshot_retry_does_not_advance_manifest(self):
        first = self.store.save(b"same-state")
        object_count = len(self.fake.files)
        second = self.store.save(b"same-state")
        self.assertEqual(second.generation, first.generation)
        self.assertEqual(second.object_id, first.object_id)
        self.assertEqual(len(self.fake.files), object_count)

    def test_manifest_advances_generations(self):
        self.assertEqual(self.store.save(b"first").generation, 1)
        self.assertEqual(self.store.save(b"second").generation, 2)
        self.assertEqual(self.store.load()[0], b"second")

    def test_save_refuses_to_overwrite_invalid_manifest(self):
        invalid = {
            "schema_version": True,
            "generation": 1,
            "object": "state/objects/" + ("a" * 64) + ".fernet",
            "ciphertext_sha256": "a" * 64,
            "plaintext_bytes": 10,
        }
        self.fake.files["state/manifest.json"] = (
            json.dumps(invalid).encode(),
            "manifest-invalid",
        )
        files_before = dict(self.fake.files)
        with self.assertRaisesRegex(StateRepositoryError, "manifest failed validation"):
            self.store.save(b"replacement-must-not-overwrite")
        self.assertEqual(self.fake.files, files_before)

    def test_load_rejects_unapproved_manifest_metadata_fields(self):
        invalid = {
            "schema_version": 1,
            "generation": 1,
            "object": "state/objects/" + ("a" * 64) + ".fernet",
            "ciphertext_sha256": "a" * 64,
            "plaintext_bytes": 10,
            "email": "must-not-be-stored@example.invalid",
        }
        self.fake.files["state/manifest.json"] = (
            json.dumps(invalid).encode(),
            "manifest-invalid",
        )
        with self.assertRaisesRegex(StateRepositoryError, "manifest failed validation"):
            self.store.load()

    def test_load_rejects_non_integer_manifest_generation(self):
        invalid = {
            "schema_version": 1,
            "generation": 1.5,
            "object": "state/objects/" + ("a" * 64) + ".fernet",
            "ciphertext_sha256": "a" * 64,
            "plaintext_bytes": 10,
        }
        self.fake.files["state/manifest.json"] = (
            json.dumps(invalid).encode(),
            "manifest-invalid",
        )
        with self.assertRaisesRegex(StateRepositoryError, "manifest failed validation"):
            self.store.load()

    def test_missing_manifest_returns_none(self):
        self.assertIsNone(self.store.load())

    def test_tampered_ciphertext_is_rejected(self):
        info = self.store.save(b"fixture")
        path = "state/objects/" + info.object_id + ".fernet"
        self.fake.files[path] = (b"tampered", self.fake.files[path][1])
        with self.assertRaisesRegex(StateRepositoryError, "integrity"):
            self.store.load()

    def test_rejects_public_repository_before_read_or_write(self):
        def public_transport(method, url, headers, body):
            return 200, json.dumps({
                "full_name": "owner/private-state",
                "private": False,
            }).encode()

        store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=public_transport,
        )
        with self.assertRaisesRegex(StateRepositoryError, "not the expected private"):
            store.save(b"must-not-upload")

    def test_rejects_repository_name_mismatch(self):
        def wrong_repo_transport(method, url, headers, body):
            return 200, json.dumps({
                "full_name": "attacker/other-repo",
                "private": True,
            }).encode()

        store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=wrong_repo_transport,
        )
        with self.assertRaisesRegex(StateRepositoryError, "not the expected private"):
            store.load()

    def test_existing_content_addressed_object_is_verified_not_overwritten(self):
        info = self.store.save(b"first")
        object_path = "state/objects/" + info.object_id + ".fernet"
        stored_before = self.fake.files[object_path]
        self.store._publish_immutable_object(
            object_path, stored_before[0], info.ciphertext_sha256
        )
        self.assertEqual(self.fake.files[object_path], stored_before)

    def test_existing_object_with_wrong_content_is_rejected(self):
        info = self.store.save(b"first")
        object_path = "state/objects/" + info.object_id + ".fernet"
        self.fake.files[object_path] = (b"wrong", self.fake.files[object_path][1])
        with self.assertRaisesRegex(StateRepositoryError, "content-address"):
            self.store._publish_immutable_object(
                object_path, b"wrong", info.ciphertext_sha256
            )

    def test_chunk_objects_round_trip_and_are_idempotent(self):
        payload = b"synthetic encrypted chunk"
        first = self.store.put_object(payload)
        object_count = len(self.fake.files)
        second = self.store.put_object(payload)
        self.assertEqual(first, second)
        self.assertEqual(len(self.fake.files), object_count)
        self.assertEqual(self.store.get_object(first), payload)

    def test_chunked_research_snapshot_round_trips_through_github_adapter(self):
        import hashlib

        entropy = b"".join(
            hashlib.sha256(str(index).encode()).digest()
            for index in range(30000)
        )
        snapshot = b'{"research":"' + entropy.hex().encode() + b'"}'
        save_remote_snapshot(self.store, snapshot)
        loaded, _ = self.store.load()
        self.assertEqual(decode_remote_snapshot(self.store, loaded), snapshot)

    def test_chunk_object_tampering_is_rejected(self):
        object_id = self.store.put_object(b"synthetic chunk")
        path = "state/objects/" + object_id + ".fernet"
        self.fake.files[path] = (b"tampered", self.fake.files[path][1])
        with self.assertRaisesRegex(StateRepositoryError, "authentication"):
            self.store.get_object(object_id)

    def test_chunk_object_size_and_identifier_are_bounded(self):
        with self.assertRaisesRegex(ValueError, "512 KiB"):
            self.store.put_object(b"x" * (512 * 1024 + 1))
        with self.assertRaisesRegex(StateRepositoryError, "identifier"):
            self.store.get_object("../invalid")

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

    def test_github_transport_does_not_follow_redirects(self):
        class RedirectingOpener:
            calls = 0
            def open(self, request, timeout):
                self.calls += 1
                raise urllib.error.HTTPError(
                    request.full_url, 302, "Found",
                    {"Location": "https://evil.example/collect"}, io.BytesIO(b"redirect"),
                )
        opener = RedirectingOpener()
        with patch("hunter350.state_repository.safe_https_opener", return_value=opener) as make_opener:
            status, body = self.store._url_transport(
                "GET", "https://api.github.com/repos/owner/private-state", {}, None
            )
        self.assertEqual(status, 302)
        self.assertEqual(body, b"redirect")
        self.assertEqual(opener.calls, 1)
        self.assertEqual(make_opener.call_args.args[0], "https://api.github.com/repos/owner/private-state")
        self.assertIsInstance(make_opener.call_args.args[1], _NoRedirect)

    def test_github_transport_bounds_response_bytes(self):
        class OversizedResponse:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def read(self, size):
                return b"x" * size
        class OversizedOpener:
            def open(self, _request, timeout):
                return OversizedResponse()
        with patch("hunter350.state_repository.safe_https_opener", return_value=OversizedOpener()), self.assertRaisesRegex(StateRepositoryError, "size limit"):
            self.store._url_transport(
                "GET", "https://api.github.com/repos/owner/private-state", {}, None
            )

    def test_github_transport_error_body_read_failure_is_state_error(self):
        # Regression: a mid-body failure while reading an HTTPError body
        # (dropped connection / chunked IncompleteRead) escaped raw past the
        # StateRepositoryError contract that callers catch.
        import http.client
        import io
        from urllib.error import HTTPError

        class ResetBody(io.BytesIO):
            def read(self, size=-1):
                raise ConnectionResetError("dropped mid-body")

        class IncompleteBody(io.BytesIO):
            def read(self, size=-1):
                raise http.client.IncompleteRead(b"partial")

        for body in (ResetBody(b"x"), IncompleteBody(b"x")):
            class FailingOpener:
                def open(self, _request, timeout, _body=body):
                    raise HTTPError(
                        "https://api.github.com/repos/owner/private-state",
                        500, "Server Error", {}, _body,
                    )
            with patch("hunter350.state_repository.safe_https_opener", return_value=FailingOpener()), \
                 self.assertRaisesRegex(StateRepositoryError, "error response could not be read"):
                self.store._url_transport(
                    "GET", "https://api.github.com/repos/owner/private-state", {}, None
                )

    def test_github_transport_incomplete_success_body_is_state_error(self):
        import http.client

        class IncompleteResponse:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def read(self, size=-1):
                raise http.client.IncompleteRead(b"partial")

        class IncompleteOpener:
            def open(self, _request, timeout):
                return IncompleteResponse()
        with patch("hunter350.state_repository.safe_https_opener", return_value=IncompleteOpener()), \
             self.assertRaisesRegex(StateRepositoryError, "network request failed"):
            self.store._url_transport(
                "GET", "https://api.github.com/repos/owner/private-state", {}, None
            )

    def test_branch_name_rejects_query_and_fragment_injection(self):
        with self.assertRaisesRegex(StateRepositoryError, "branch"):
            GitHubEncryptedStateStore(
                repository="owner/private-state", token="test-token",
                encryption_key=Fernet.generate_key().decode(), branch="main?ref=evil#fragment",
            )
    def test_empty_and_oversized_snapshots_are_rejected(self):
        with self.assertRaises(ValueError):
            self.store.save(b"")
        with self.assertRaises(ValueError):
            self.store.save(b"x" * (700 * 1024 + 1))

    def test_document_round_trip_and_cas_update(self):
        document, sha = self.store.read_document("remote-jobs")
        self.assertEqual((document, sha), (None, None))
        sha1 = self.store.write_document("remote-jobs", {"sequence": 1, "jobs": []})
        document, sha = self.store.read_document("remote-jobs")
        self.assertEqual(document, {"sequence": 1, "jobs": []})
        self.assertEqual(sha, sha1)
        # Stored bytes are ciphertext only.
        stored_ciphertext, _sha = self.fake.files["state/docs/remote-jobs.json.enc"]
        self.assertNotIn(b"sequence", stored_ciphertext)
        sha2 = self.store.write_document(
            "remote-jobs", {"sequence": 2, "jobs": []}, expected_sha=sha1)
        self.assertNotEqual(sha2, sha1)
        document, _sha = self.store.read_document("remote-jobs")
        self.assertEqual(document["sequence"], 2)

    def test_document_stale_revision_and_create_conflict(self):
        self.store.write_document("remote-jobs", {"sequence": 1})
        with self.assertRaises(StateConflictError):
            self.store.write_document(
                "remote-jobs", {"sequence": 99}, expected_sha="stale-sha")
        with self.assertRaises(StateConflictError):
            self.store.write_document("remote-jobs", {"sequence": 99})
        document, _sha = self.store.read_document("remote-jobs")
        self.assertEqual(document, {"sequence": 1})

    def test_document_wrong_key_and_tampering_rejected(self):
        self.store.write_document("remote-jobs", {"sequence": 1})
        wrong_key_store = GitHubEncryptedStateStore(
            repository="owner/private-state",
            token="test-token",
            encryption_key=Fernet.generate_key().decode(),
            transport=self.fake,
        )
        with self.assertRaisesRegex(StateRepositoryError, "authentication failed"):
            wrong_key_store.read_document("remote-jobs")
        path = "state/docs/remote-jobs.json.enc"
        ciphertext, sha = self.fake.files[path]
        self.fake.files[path] = (ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), sha)
        with self.assertRaisesRegex(StateRepositoryError, "authentication failed"):
            self.store.read_document("remote-jobs")

    def test_document_name_and_size_bounds(self):
        for name in ("", "../escape", "Upper", "a/b", "x" * 65):
            with self.subTest(name=name):
                with self.assertRaisesRegex(StateRepositoryError, "Invalid"):
                    self.store.read_document(name)
        with self.assertRaisesRegex(StateRepositoryError, "size limit"):
            self.store.write_document("remote-jobs", {"blob": "x" * (256 * 1024)})

    def test_save_retries_once_on_concurrent_manifest_advance(self):
        self.assertEqual(self.store.save(b"first").generation, 1)
        fake = self.fake

        class ConcurrentAdvanceTransport:
            """On the first manifest PUT, a rival writer advances the
            generation first, forcing the in-flight save into a CAS
            conflict that bounded retry must absorb."""

            def __init__(self):
                self.done = False
                self.rival = None

            def __call__(self, method, url, headers, body):
                if not self.done and method == "PUT" \
                        and "/contents/state/manifest.json" in url:
                    self.done = True
                    self.rival.save(b"rival-state")
                return fake(method, url, headers, body)

        transport = ConcurrentAdvanceTransport()
        transport.rival = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=transport)
        self.store._transport = transport
        info = self.store.save(b"second")
        self.assertTrue(transport.done)
        self.assertEqual(info.generation, 3)
        restored, loaded = self.store.load()
        self.assertEqual((restored, loaded.generation), (b"second", 3))

    def test_list_objects_empty_and_populated(self):
        self.assertEqual(self.store.list_objects(), [])
        info = self.store.save(b"listed-state")
        orphan = self.store.put_object(b"orphan-chunk")
        self.assertEqual(sorted(self.store.list_objects()),
                         sorted([info.object_id, orphan]))

    def test_garbage_collect_dry_run_then_real(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        report = self.store.garbage_collect({info.object_id})
        self.assertEqual(report["candidates"], [orphan])
        self.assertEqual(report["deleted"], [])
        self.assertEqual(sorted(self.store.list_objects()),
                         sorted([info.object_id, orphan]))
        report = self.store.garbage_collect({info.object_id}, dry_run=False)
        self.assertEqual(report["deleted"], [orphan])
        self.assertEqual(self.store.list_objects(), [info.object_id])
        self.assertEqual(self.store.load()[0], b"referenced-state")

    def test_garbage_collect_listing_failure_deletes_nothing(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        fake = self.fake

        def failing_listing(method, url, headers, body):
            # Directory listing only: object GETs use .../objects/<id>.fernet
            if method == "GET" and "/contents/state/objects?" in url:
                return 500, b"{}"
            return fake(method, url, headers, body)

        self.store._transport = failing_listing
        with self.assertRaisesRegex(StateRepositoryError, "HTTP 500"):
            self.store.garbage_collect({info.object_id}, dry_run=False)
        self.store._transport = fake
        self.assertEqual(sorted(self.store.list_objects()),
                         sorted([info.object_id, orphan]))

    def _writer_store(self):
        return GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)

    def test_garbage_collect_quiescence_blocks_concurrent_publication(self):
        # Deterministic interleave: while GC lists candidates (lock
        # held), a writer uploads an object and tries to publish a
        # reference to it. The upload is harmless; the reference
        # publication must be refused until GC completes, so the
        # candidate set cannot grow references underneath deletion.
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        writer = self._writer_store()
        fake = self.fake
        blocked = []
        late_object = {}

        def interleaving(method, url, headers, body):
            result = fake(method, url, headers, body)
            if method == "GET" and "/contents/state/objects?" in url \
                    and not blocked and "late_object" not in late_object:
                late_object["id"] = writer.put_object(b"late-arriving-object")
                try:
                    writer.write_document(
                        "remote-jobs",
                        {"schema_version": 1, "sequence": 1, "jobs": []})
                except StateConflictError as exc:
                    blocked.append(exc)
            return result

        self.store._transport = interleaving
        try:
            report = self.store.garbage_collect({info.object_id}, dry_run=False)
        finally:
            self.store._transport = fake
        self.assertEqual(report["deleted"], [orphan])
        self.assertEqual(len(blocked), 1)
        # The blocked writer resumes after release: upload is idempotent
        # and the reference can now be published and read back.
        self.assertEqual(writer.put_object(b"late-arriving-object"),
                         late_object["id"])
        revision = writer.write_document(
            "remote-jobs", {"schema_version": 1, "sequence": 1, "jobs": []})
        document, _rev = writer.read_document("remote-jobs")
        self.assertEqual(revision is not None, True)
        self.assertEqual(document["sequence"], 1)
        self.assertEqual(self.store.load()[0], b"referenced-state")

    def test_garbage_collect_fails_closed_when_lock_held_by_another_owner(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        owner, revision, _expires = self.store._acquire_gc_lock()
        try:
            with self.assertRaisesRegex(StateRepositoryError, "already in progress"):
                self.store.garbage_collect({info.object_id}, dry_run=False)
            self.assertIn(orphan, self.store.list_objects())
        finally:
            self.store._release_gc_lock(owner, revision)
        report = self.store.garbage_collect({info.object_id}, dry_run=False)
        self.assertEqual(report["deleted"], [orphan])

    def test_gc_lock_malformed_fails_closed_for_gc_and_writers(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        self.store.write_document(
            "gc-lock", {"owner": 5, "expires_epoch": "soon"})
        try:
            with self.assertRaisesRegex(StateRepositoryError, "malformed"):
                self.store.garbage_collect({info.object_id}, dry_run=False)
            with self.assertRaises(StateConflictError):
                self.store.write_document(
                    "remote-jobs",
                    {"schema_version": 1, "sequence": 1, "jobs": []})
            self.assertIn(orphan, self.store.list_objects())
        finally:
            _doc, lock_revision = self.store.read_document("gc-lock")
            self.store.write_document(
                "gc-lock", {"owner": "", "expires_epoch": 0},
                expected_sha=lock_revision)

    def test_garbage_collect_dry_run_needs_no_lock(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        owner, revision, _expires = self.store._acquire_gc_lock()
        try:
            report = self.store.garbage_collect({info.object_id})
            self.assertEqual(report["candidates"], [orphan])
            self.assertEqual(report["deleted"], [])
            self.assertIn(orphan, self.store.list_objects())
        finally:
            self.store._release_gc_lock(owner, revision)

    def test_delete_object_missing_is_noop_and_invalid_id_rejected(self):
        self.store.delete_object("b" * 64)
        with self.assertRaisesRegex(StateRepositoryError, "Invalid"):
            self.store.delete_object("../escape")
        with self.assertRaisesRegex(StateRepositoryError, "Invalid"):
            self.store.garbage_collect({"not-an-id"})


if __name__ == "__main__":
    unittest.main()
