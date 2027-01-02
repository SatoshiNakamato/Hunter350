"""Tests for the opt-in encrypted GitHub state adapter."""
import base64
import hashlib
import io
import json
import math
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
        # Publication-gate semantics supersede the old premise: while
        # our manifest advance holds the gate, a rival writer cannot
        # advance mid-commit at all — it defers with StateConflictError
        # and our commit lands at the next generation. After release
        # the rival's retry succeeds at the following generation.
        self.assertEqual(self.store.save(b"first").generation, 1)
        fake = self.fake

        class ConcurrentAdvanceTransport:
            """On the first manifest PUT, a rival writer attempts its
            own advance mid-commit and must defer on the gate."""

            def __init__(self):
                self.done = False
                self.rival = None
                self.rival_error = None

            def __call__(self, method, url, headers, body):
                if not self.done and method == "PUT" \
                        and "/contents/state/manifest.json" in url:
                    self.done = True
                    try:
                        self.rival.save(b"rival-state")
                    except StateConflictError as exc:
                        self.rival_error = exc
                return fake(method, url, headers, body)

        transport = ConcurrentAdvanceTransport()
        transport.rival = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=transport)
        self.store._transport = transport
        info = self.store.save(b"second")
        self.assertTrue(transport.done)
        self.assertIsInstance(transport.rival_error, StateConflictError)
        self.assertEqual(info.generation, 2)
        restored, loaded = self.store.load()
        self.assertEqual((restored, loaded.generation), (b"second", 2))
        self.store._transport = fake
        rival_info = transport.rival.save(b"rival-state")
        self.assertEqual(rival_info.generation, 3)
        self.assertEqual(self.store.load()[0], b"rival-state")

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

    def test_gc_cannot_delete_snapshot_object_before_manifest(self):
        # Pause the snapshot save right after its object upload, run
        # GC, then let the manifest publish. The object must survive
        # and the committed snapshot must load.
        first = self.store.save(b"first-state")
        fake = self.fake
        rival = self._writer_store()
        gc_errors = []
        state = {"done": False}

        def interleaving(method, url, headers, body):
            result = fake(method, url, headers, body)
            if not state["done"] and method == "PUT" \
                    and "/contents/state/objects/" in url:
                state["done"] = True
                try:
                    rival.garbage_collect({first.object_id}, dry_run=False)
                except StateRepositoryError as exc:
                    gc_errors.append(exc)
            return result

        self.store._transport = interleaving
        try:
            info = self.store.save(b"second-state")
        finally:
            self.store._transport = fake
        self.assertTrue(state["done"])
        self.assertEqual(len(gc_errors), 1)
        restored, loaded = self.store.load()
        self.assertEqual((restored, loaded.generation),
                         (b"second-state", first.generation + 1))
        self.assertIn(info.object_id, self.store.list_objects())

    def test_writer_first_gc_defers_until_writer_commits_and_releases(self):
        # Case A: the writer holds the gate mid-publication (paused
        # before commit). GC must fail/defer, not list or delete; after
        # the writer commits its reference and releases, GC sees the
        # object as referenced and protects it.
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        writer = self._writer_store()
        lease = writer._acquire_gate("writer", 120)
        try:
            with self.assertRaises(StateConflictError):
                self.store.garbage_collect({info.object_id}, dry_run=False)
            self.assertIn(orphan, self.store.list_objects())
        finally:
            writer._release_gate(lease)
        writer.write_document(
            "remote-jobs",
            {"schema_version": 1, "sequence": 1,
             "jobs": [{"manifest_object_id": orphan}]})
        others = self.store.put_object(b"second-orphan")
        report = self.store.garbage_collect({info.object_id, orphan},
                                            dry_run=False)
        self.assertEqual(report["deleted"], [others])
        self.assertIn(orphan, self.store.list_objects())

    def test_gc_first_writer_defers_then_publishes_after_release(self):
        # Case B: GC holds the gate; a writer uploading then attempting
        # to publish a reference must defer at gate acquisition, GC
        # deletes only true orphans, and the writer succeeds after.
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        writer = self._writer_store()
        fake = self.fake
        blocked = []
        late = {}

        def interleaving(method, url, headers, body):
            result = fake(method, url, headers, body)
            if method == "GET" and "/contents/state/objects?" in url \
                    and not blocked and "id" not in late:
                late["id"] = writer.put_object(b"late-arriving-object")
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
        self.assertEqual(writer.put_object(b"late-arriving-object"), late["id"])
        writer.write_document(
            "remote-jobs", {"schema_version": 1, "sequence": 1, "jobs": []})
        document, _rev = writer.read_document("remote-jobs")
        self.assertEqual(document["sequence"], 1)
        self.assertEqual(self.store.load()[0], b"referenced-state")

    def test_simultaneous_gate_acquisition_only_one_owner(self):
        writer = self._writer_store()
        lease = self.store._acquire_gate("gc", 900)
        try:
            with self.assertRaises(StateConflictError):
                writer._acquire_gate("writer", 120)
            with self.assertRaisesRegex(StateConflictError, "already in progress"):
                writer._acquire_gate("gc", 900)
        finally:
            self.store._release_gate(lease)
        lease2 = writer._acquire_gate("writer", 120)
        writer._release_gate(lease2)

    def test_expired_gate_never_auto_stolen_until_operator_recovery(self):
        # An expired gate blocks everyone (no stealing). Recovery is
        # refused while unexpired, allowed once expired, and writers
        # proceed only after explicit operator recovery.
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        lease = self.store._acquire_gate("gc", 900)
        with self.assertRaisesRegex(StateRepositoryError, "still active"):
            self.store.recover_expired_publication_gate()
        # Simulate crash + expiry passage: same owner, expiry in past.
        _doc, revision = self.store.read_document("publication-gate")
        self.store.write_document(
            "publication-gate",
            {"owner": lease["owner"], "kind": "gc", "expires_epoch": 0},
            expected_sha=revision)
        with self.assertRaises(StateConflictError):
            self.store.write_document(
                "remote-jobs",
                {"schema_version": 1, "sequence": 1, "jobs": []})
        with self.assertRaises(StateConflictError):
            self.store.garbage_collect({info.object_id}, dry_run=False)
        self.assertIn(orphan, self.store.list_objects())
        self.assertTrue(self.store.recover_expired_publication_gate())
        self.store.write_document(
            "remote-jobs", {"schema_version": 1, "sequence": 1, "jobs": []})
        report = self.store.garbage_collect({info.object_id}, dry_run=False)
        self.assertEqual(report["deleted"], [orphan])

    def test_recovered_gate_blocks_stale_lease_holder_from_publishing(self):
        # A live writer holding a lease whose gate expired and was
        # recovered by the operator must fail closed at publication:
        # ownership is re-validated and the reference commit refused,
        # so recovery can never resurrect a dangling live reference.
        with self.store.publication_gate("writer") as lease:
            object_id = self.store.put_object(b"stale-writer-object")
            # Simulate crash + expiry: force-expire our own gate, then
            # operator recovery while we still believe we hold it.
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "writer",
                 "expires_epoch": 0},
                expected_sha=revision)
            self.assertTrue(self.store.recover_expired_publication_gate())
            with self.assertRaisesRegex(StateRepositoryError,
                                         "ownership lost"):
                self.store.write_document(
                    "remote-jobs",
                    {"schema_version": 1, "sequence": 1,
                     "jobs": [{"manifest_object_id": object_id}]},
                    _gate_lease=lease)
            document, _rev = self.store.read_document("remote-jobs")
            self.assertIsNone(document)
        # The uploaded object is a harmless orphan, still collectable.
        report = self.store.garbage_collect(set(), dry_run=False)
        self.assertIn(object_id, report["deleted"])

    def test_stale_collector_aborts_before_deleting_newly_referenced(self):
        # GC loses ownership mid-collection (operator recovery after
        # expiry + a writer publishes a reference to a pending
        # candidate). The collector must abort before deleting it.
        info = self.store.save(b"referenced-state")
        orphan_a = self.store.put_object(b"orphan-a")
        orphan_b = self.store.put_object(b"orphan-b")
        writer = self._writer_store()
        fake = self.fake
        state = {"interleaved": False}

        def interleaving(method, url, headers, body):
            result = fake(method, url, headers, body)
            if method == "DELETE" and not state["interleaved"]:
                state["interleaved"] = True
                _doc, revision = self.store.read_document("publication-gate")
                self.store.write_document(
                    "publication-gate",
                    {"owner": _doc["owner"], "kind": "gc",
                     "expires_epoch": 0},
                    expected_sha=revision)
                self.assertTrue(self.store.recover_expired_publication_gate())
                writer.write_document(
                    "remote-jobs",
                    {"schema_version": 1, "sequence": 1,
                     "jobs": [{"manifest_object_id": orphan_b}]})
            return result

        self.store._transport = interleaving
        try:
            with self.assertRaisesRegex(StateRepositoryError, "ownership lost"):
                self.store.garbage_collect({info.object_id}, dry_run=False)
        finally:
            self.store._transport = fake
        remaining = self.store.list_objects()
        self.assertNotIn(orphan_a, remaining)   # deleted before the loss
        self.assertIn(orphan_b, remaining)      # protected after it
        document, _rev = writer.read_document("remote-jobs")
        self.assertEqual(document["jobs"][0]["manifest_object_id"], orphan_b)

    def test_snapshot_manifest_publication_uses_same_gate(self):
        info = self.store.save(b"first-state")
        lease = self.store._acquire_gate("gc", 900)
        try:
            with self.assertRaises(StateConflictError):
                self.store.save(b"second-state")
            restored, loaded = self.store.load()
            self.assertEqual(restored, b"first-state")
            self.assertEqual(loaded.generation, info.generation)
        finally:
            self.store._release_gate(lease)
        advanced = self.store.save(b"second-state")
        self.assertEqual(advanced.generation, info.generation + 1)
        self.assertEqual(self.store.load()[0], b"second-state")

    def test_publication_gate_malformed_fails_closed_for_gc_and_writers(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        _doc, gate_revision = self.store.read_document("publication-gate")
        self.store.write_document(
            "publication-gate", {"owner": 5, "expires_epoch": "soon"},
            expected_sha=gate_revision)
        try:
            with self.assertRaisesRegex(StateRepositoryError, "malformed"):
                self.store.garbage_collect({info.object_id}, dry_run=False)
            with self.assertRaises(StateConflictError):
                self.store.write_document(
                    "remote-jobs",
                    {"schema_version": 1, "sequence": 1, "jobs": []})
            self.assertIn(orphan, self.store.list_objects())
        finally:
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": "", "kind": "gc", "expires_epoch": 0},
                expected_sha=revision)

    def test_garbage_collect_dry_run_needs_no_gate(self):
        info = self.store.save(b"referenced-state")
        orphan = self.store.put_object(b"orphan-chunk")
        lease = self.store._acquire_gate("gc", 900)
        try:
            report = self.store.garbage_collect({info.object_id})
            self.assertEqual(report["candidates"], [orphan])
            self.assertEqual(report["deleted"], [])
            self.assertIn(orphan, self.store.list_objects())
        finally:
            self.store._release_gate(lease)

    def test_delete_object_missing_is_noop_and_invalid_id_rejected(self):
        self.store.delete_object("b" * 64)
        with self.assertRaisesRegex(StateRepositoryError, "Invalid"):
            self.store.delete_object("../escape")
        with self.assertRaisesRegex(StateRepositoryError, "Invalid"):
            self.store.garbage_collect({"not-an-id"})

    def test_held_gate_conflict_classifies_kind_and_expiry(self):
        # A refused acquisition must say (via sanitized attributes)
        # who holds the gate and whether it has merely expired, so
        # callers can distinguish an operator-recoverable expired
        # gate from an active publisher. No stealing either way.
        lease = self.store._acquire_gate("gc", 900)
        try:
            with self.assertRaises(StateConflictError) as caught:
                self.store._acquire_gate("writer", 120)
            self.assertEqual(caught.exception.gate_kind, "gc")
            self.assertFalse(caught.exception.gate_expired)
            # Simulate crash + expiry passage.
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "gc", "expires_epoch": 0},
                expected_sha=revision)
            with self.assertRaises(StateConflictError) as caught:
                self.store._acquire_gate("writer", 120)
            self.assertEqual(caught.exception.gate_kind, "gc")
            self.assertTrue(caught.exception.gate_expired)
            # Still refused: expiry is not ownership transfer.
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["owner"], lease["owner"])
        finally:
            self.store._release_gate(lease)

    def test_release_gate_retries_transient_failure_with_fresh_revision(self):
        # A transient release failure must not strand our own gate
        # until expiry: release re-reads and tombstones iff the gate
        # is still ours.
        lease = self.store._acquire_gate("writer", 120)
        real_write = self.store.write_document
        attempts = {"count": 0}

        def flaky_write(name, document, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise StateRepositoryError("transient failure")
            return real_write(name, document, **kwargs)

        with patch.object(self.store, "write_document", flaky_write):
            self.store._release_gate(lease)
        self.assertEqual(attempts["count"], 2)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        lease2 = self.store._acquire_gate("writer", 120)
        self.store._release_gate(lease2)

    def test_acquire_gate_cleans_up_after_ambiguous_write_failure(self):
        # If the acquisition PUT commits but its read-back fails, the
        # gate document already names us owner. Acquisition must
        # tombstone its own lease best-effort instead of stranding
        # the gate until operator recovery, then surface the error.
        real_put = self.store._put_document
        fired = {"done": False}

        def ambiguous_put(path, name, document, expected_sha):
            result = real_put(path, name, document, expected_sha)
            if name == "publication-gate" and not fired["done"]:
                fired["done"] = True
                raise StateRepositoryError("read-back unavailable")
            return result

        with patch.object(self.store, "_put_document", ambiguous_put):
            with self.assertRaisesRegex(
                    StateRepositoryError, "read-back unavailable"):
                self.store._acquire_gate("writer", 120)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        lease = self.store._acquire_gate("writer", 120)
        self.store._release_gate(lease)

    def test_release_gate_double_failure_is_reported_not_silent(self):
        # If both release attempts fail, our own gate may stay held
        # until expiry. That must be observable (bounded diagnostic +
        # flag) without raising out of the release path, and a later
        # successful release must clear the flag.
        from contextlib import redirect_stdout

        lease = self.store._acquire_gate("writer", 120)

        def always_fail(name, document, **kwargs):
            raise StateRepositoryError("transport down")

        buffer = io.StringIO()
        with patch.object(self.store, "write_document", always_fail), \
                redirect_stdout(buffer):
            self.store._release_gate(lease)  # must not raise
        output = buffer.getvalue()
        self.assertIn("release unresolved", output)
        self.assertIn("kind=writer", output)
        self.assertTrue(self.store.gate_release_unresolved)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], lease["owner"])  # honestly stranded
        self.store._release_gate(lease)
        self.assertFalse(self.store.gate_release_unresolved)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")

    def test_acquire_cleanup_failure_is_reported(self):
        # Acquisition PUT commits, read-back fails, and the cleanup
        # tombstone also fails: the original error still propagates,
        # and the possibly stranded own lease is reported.
        from contextlib import redirect_stdout

        real_put = self.store._put_document
        calls = {"count": 0}

        def flaky_put(path, name, document, expected_sha):
            calls["count"] += 1
            if calls["count"] == 1:
                real_put(path, name, document, expected_sha)
                raise StateRepositoryError("read-back unavailable")
            raise StateRepositoryError("cleanup unavailable")

        buffer = io.StringIO()
        with patch.object(self.store, "_put_document", flaky_put), \
                redirect_stdout(buffer):
            with self.assertRaisesRegex(
                    StateRepositoryError, "read-back unavailable"):
                self.store._acquire_gate("writer", 120)
        self.assertIn("release unresolved", buffer.getvalue())
        self.assertTrue(self.store.gate_release_unresolved)
        document, revision = self.store.read_document("publication-gate")
        self.assertNotEqual(document["owner"], "")
        self.store.write_document(
            "publication-gate",
            {"owner": document["owner"], "kind": "writer",
             "expires_epoch": 0},
            expected_sha=revision)
        self.assertTrue(self.store.recover_expired_publication_gate())
        self.assertFalse(self.store.gate_release_unresolved)

    def test_release_gate_survives_revision_change(self):
        # Lease revision goes stale (gate rewritten under same owner);
        # first tombstone CAS-conflicts, fresh-revision retry succeeds
        # and no unresolved diagnostic is emitted.
        from contextlib import redirect_stdout

        lease = self.store._acquire_gate("writer", 120)
        _doc, revision = self.store.read_document("publication-gate")
        self.store.write_document(
            "publication-gate",
            {"owner": lease["owner"], "kind": "writer",
             "expires_epoch": lease["expires_epoch"] + 1000},
            expected_sha=revision)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.store._release_gate(lease)
        self.assertNotIn("unresolved", buffer.getvalue())
        self.assertFalse(self.store.gate_release_unresolved)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")

    def test_huge_expires_epoch_fails_closed_without_overflow(self):
        # A gate document with an astronomically large expires_epoch
        # must fail closed as "held, not expired" — never escape as
        # OverflowError from float() conversion.
        lease = self.store._acquire_gate("gc", 900)
        try:
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "gc",
                 "expires_epoch": 10 ** 400},
                expected_sha=revision)
            with self.assertRaises(StateConflictError) as caught:
                self.store._acquire_gate("writer", 120)
            self.assertEqual(caught.exception.gate_kind, "gc")
            self.assertFalse(caught.exception.gate_expired)
            with self.assertRaisesRegex(StateRepositoryError, "still active"):
                self.store.recover_expired_publication_gate()
        finally:
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "gc", "expires_epoch": 0},
                expected_sha=revision)
            self.store._release_gate(lease)

    def test_publication_gate_diagnostic_absent_and_tombstone(self):
        diagnostic = self.store.publication_gate_diagnostic()
        self.assertFalse(diagnostic["gate_document_present"])
        self.assertTrue(diagnostic["gate_readable"])
        self.assertFalse(diagnostic["gate_owner_present"])
        self.assertEqual(diagnostic["gate_kind"], "empty")
        self.assertFalse(diagnostic["gate_expired"])
        self.assertFalse(diagnostic["gate_expiry_valid"])
        self.assertFalse(diagnostic["manifest_document_present"])
        self.assertIsNone(diagnostic["manifest_generation"])
        lease = self.store._acquire_gate("writer", 120)
        self.store._release_gate(lease)
        diagnostic = self.store.publication_gate_diagnostic()
        self.assertTrue(diagnostic["gate_document_present"])
        self.assertFalse(diagnostic["gate_owner_present"])
        self.assertEqual(diagnostic["gate_kind"], "empty")
        self.assertFalse(diagnostic["gate_expired"])

    def test_publication_gate_diagnostic_active_and_expired_holders(self):
        lease = self.store._acquire_gate("gc", 900)
        try:
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertTrue(diagnostic["gate_document_present"])
            self.assertTrue(diagnostic["gate_owner_present"])
            self.assertEqual(diagnostic["gate_kind"], "gc")
            self.assertTrue(diagnostic["gate_expiry_valid"])
            self.assertFalse(diagnostic["gate_expired"])
            self.assertNotIn(lease["owner"], json.dumps(diagnostic))
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "gc", "expires_epoch": 0},
                expected_sha=revision)
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertEqual(diagnostic["gate_kind"], "gc")
            self.assertTrue(diagnostic["gate_expired"])
        finally:
            self.store._release_gate(lease)

    def test_publication_gate_diagnostic_malformed_and_huge_expiry(self):
        lease = self.store._acquire_gate("writer", 120)
        try:
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": 5, "expires_epoch": "soon"},
                expected_sha=revision)
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertTrue(diagnostic["gate_document_present"])
            self.assertTrue(diagnostic["gate_readable"])
            self.assertFalse(diagnostic["gate_owner_present"])
            self.assertEqual(diagnostic["gate_kind"], "malformed")
            self.assertFalse(diagnostic["gate_expiry_valid"])
            self.assertIsNone(diagnostic["gate_expired"])
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "writer",
                 "expires_epoch": 10 ** 400},
                expected_sha=revision)
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertTrue(diagnostic["gate_expiry_valid"])
            self.assertFalse(diagnostic["gate_expired"])  # never OverflowError
        finally:
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "writer",
                 "expires_epoch": 0},
                expected_sha=revision)
            self.store._release_gate(lease)

    def test_publication_gate_diagnostic_reports_manifest_generation(self):
        self.store.save(b"diagnostic-state")
        diagnostic = self.store.publication_gate_diagnostic()
        self.assertTrue(diagnostic["manifest_document_present"])
        self.assertTrue(diagnostic["manifest_readable"])
        self.assertEqual(diagnostic["manifest_generation"], 1)
        self.store.save(b"diagnostic-state-two")
        diagnostic = self.store.publication_gate_diagnostic()
        self.assertEqual(diagnostic["manifest_generation"], 2)

    def test_publication_gate_diagnostic_performs_no_writes(self):
        # The diagnostic is read-only by construction: the fake
        # GitHub write counter must not move across absent, held,
        # expired, and manifest-present states.
        self.store.publication_gate_diagnostic()
        self.store.save(b"diagnostic-readonly-state")
        writes = self.fake.counter
        self.store.publication_gate_diagnostic()
        self.assertEqual(self.fake.counter, writes)
        lease = self.store._acquire_gate("writer", 120)
        try:
            writes = self.fake.counter
            self.store.publication_gate_diagnostic()
            self.assertEqual(self.fake.counter, writes)
            # Expired-owner state: same owner, expiry forced into the
            # past via CAS on the current gate revision (direct gate
            # document write — no nested acquisition).
            _doc, revision = self.store.read_document("publication-gate")
            self.store.write_document(
                "publication-gate",
                {"owner": lease["owner"], "kind": "writer",
                 "expires_epoch": 0},
                expected_sha=revision)
            writes = self.fake.counter
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertEqual(self.fake.counter, writes)
            self.assertTrue(diagnostic["gate_owner_present"])
            self.assertEqual(diagnostic["gate_kind"], "writer")
            self.assertTrue(diagnostic["gate_expiry_valid"])
            self.assertTrue(diagnostic["gate_expired"])
        finally:
            self.store._release_gate(lease)

    def test_nonfinite_expiry_is_malformed_and_never_recoverable(self):
        # NaN/+inf/-inf expires_epoch must fail closed everywhere:
        # _read_gate rejects it, the diagnostic reports invalid
        # expiry (never a valid expired lease), recovery refuses
        # without writing, and the seeded document stays untouched.
        # Seeded directly into the fake transport because the
        # production write path's read-back equality itself rejects
        # NaN (NaN != NaN) — this simulates externally malformed data.
        path = self.store._document_path("publication-gate")

        def seed(document, sha):
            self.fake.files[path] = (
                self.store._fernet.encrypt(json.dumps(document).encode()),
                sha)

        try:
            for label, bad in (("nan", float("nan")),
                               ("posinf", float("inf")),
                               ("neginf", float("-inf"))):
                with self.subTest(malformed_expiry=label):
                    seed({"owner": "seeded-owner", "kind": "writer",
                          "expires_epoch": bad}, "blob-" + label)
                    with self.assertRaisesRegex(
                            StateRepositoryError, "malformed"):
                        self.store._read_gate()
                    writes = self.fake.counter
                    diagnostic = self.store.publication_gate_diagnostic()
                    self.assertEqual(self.fake.counter, writes)
                    self.assertTrue(diagnostic["gate_document_present"])
                    self.assertTrue(diagnostic["gate_owner_present"])
                    self.assertEqual(diagnostic["gate_kind"], "writer")
                    self.assertFalse(diagnostic["gate_expiry_valid"])
                    self.assertIsNone(diagnostic["gate_expired"])
                    with self.assertRaisesRegex(
                            StateRepositoryError, "malformed"):
                        self.store.recover_expired_publication_gate()
                    self.assertEqual(self.fake.counter, writes)
                    document, _rev = self.store.read_document(
                        "publication-gate")
                    self.assertEqual(document["owner"], "seeded-owner")
            # Controls: valid expired leases remain recoverable, and
            # huge-magnitude integer expiries never overflow float.
            seed({"owner": "seeded-owner", "kind": "writer",
                  "expires_epoch": 0}, "blob-valid-expired")
            self.assertTrue(self.store.recover_expired_publication_gate())
            seed({"owner": "seeded-owner", "kind": "writer",
                  "expires_epoch": -(10 ** 400)}, "blob-huge-negative")
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertTrue(diagnostic["gate_expiry_valid"])
            self.assertTrue(diagnostic["gate_expired"])
            self.assertTrue(self.store.recover_expired_publication_gate())
            seed({"owner": "seeded-owner", "kind": "writer",
                  "expires_epoch": 10 ** 400}, "blob-huge-positive")
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertTrue(diagnostic["gate_expiry_valid"])
            self.assertFalse(diagnostic["gate_expired"])
            with self.assertRaisesRegex(StateRepositoryError, "still active"):
                self.store.recover_expired_publication_gate()
        finally:
            self.fake.files.pop(path, None)

    def test_nonfinite_expiry_blocks_acquisition_without_writes(self):
        # Acquisition paths must refuse a malformed (non-finite
        # expiry) gate before attempting any write: writer raises
        # the "unreadable" conflict, GC raises malformed, the fake
        # transport write counter never moves, and the seeded
        # document stays byte-for-byte untouched.
        path = self.store._document_path("publication-gate")

        def seed(document, sha):
            self.fake.files[path] = (
                self.store._fernet.encrypt(json.dumps(document).encode()),
                sha)

        try:
            for label, bad in (("nan", float("nan")),
                               ("posinf", float("inf")),
                               ("neginf", float("-inf"))):
                with self.subTest(malformed_expiry=label):
                    seed({"owner": "seeded-owner", "kind": "writer",
                          "expires_epoch": bad}, "blob-acq-" + label)
                    original_entry = self.fake.files[path]
                    writes = self.fake.counter
                    with self.assertRaisesRegex(
                            StateConflictError, "unreadable"):
                        self.store._acquire_gate("writer", 120)
                    self.assertEqual(self.fake.counter, writes)
                    with self.assertRaisesRegex(
                            StateRepositoryError, "malformed"):
                        self.store._acquire_gate("gc", 900)
                    self.assertEqual(self.fake.counter, writes)
                    document, _rev = self.store.read_document(
                        "publication-gate")
                    self.assertEqual(document["owner"], "seeded-owner")
                    self.assertEqual(document["kind"], "writer")
                    if label == "nan":
                        self.assertTrue(
                            math.isnan(document["expires_epoch"]))
                    else:
                        self.assertEqual(
                            document["expires_epoch"], bad)
                    # Complete stored entry identical: ciphertext
                    # bytes and blob revision both untouched.
                    self.assertEqual(self.fake.files[path], original_entry)
            # Valid controls unchanged: an expired-but-valid gate
            # still blocks acquisition without writes (no stealing),
            # and recovery + acquisition work again afterwards.
            seed({"owner": "seeded-owner", "kind": "writer",
                  "expires_epoch": 0}, "blob-acq-valid-expired")
            writes = self.fake.counter
            with self.assertRaises(StateConflictError):
                self.store._acquire_gate("writer", 120)
            self.assertEqual(self.fake.counter, writes)
            self.assertTrue(self.store.recover_expired_publication_gate())
            lease = self.store._acquire_gate("writer", 120)
            self.store._release_gate(lease)
        finally:
            self.fake.files.pop(path, None)

    def test_writer_lease_renewed_at_checkpoint_before_expiry(self):
        # A checkpoint (put_object under lease) inside the renewal
        # window CAS-renews to a fresh expiry; outside the window no
        # renewal write happens.
        clock = [1000.0]
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            try:
                self.assertEqual(lease["expires_epoch"], 1120.0)
                clock[0] = 1100.0  # 20s left: inside renewal window
                writes = self.fake.counter
                self.store.put_object(
                    b"chunk-in-renewal-window", _gate_lease=lease)
                self.assertGreater(self.fake.counter, writes)
                document, _rev = self.store.read_document(
                    "publication-gate")
                self.assertEqual(document["owner"], lease["owner"])
                self.assertEqual(document["expires_epoch"], 1220.0)
                self.assertEqual(lease["expires_epoch"], 1220.0)
                clock[0] = 1110.0  # 110s left: no renewal needed
                self.store.put_object(
                    b"chunk-outside-window", _gate_lease=lease)
                document, _rev = self.store.read_document(
                    "publication-gate")
                self.assertEqual(document["expires_epoch"], 1220.0)
            finally:
                self.store._release_gate(lease)

    def test_long_primary_publication_renews_past_writer_ttl(self):
        # Primary backup publication spanning >120s of (fake) wall
        # clock across many chunks: every checkpoint observes a
        # live (unexpired) lease and read-back verification passes.
        clock = [1000.0]
        store = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)
        entropy = b"".join(
            hashlib.sha256(b"chunk-seed-" + str(i).encode()).digest()
            for i in range(90000))
        observed = []
        real_put = store.put_object

        def advancing_put(payload, _gate_lease=None):
            clock[0] += 50.0
            document, _rev = store.read_document("publication-gate")
            observed.append((clock[0], document["expires_epoch"],
                             document.get("operation")))
            return real_put(payload, _gate_lease=_gate_lease)

        store.put_object = advancing_put
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            info = save_remote_snapshot(store, entropy)
        self.assertGreater(clock[0] - 1000.0, 120.0)
        self.assertGreaterEqual(len(observed), 5)
        for now, expiry, operation in observed:
            self.assertGreater(expiry, now)
            self.assertEqual(operation, "research_memory_backup")
        manifest_payload, loaded = store.load()
        restored = decode_remote_snapshot(store, manifest_payload)
        self.assertEqual(restored, entropy)
        self.assertEqual(loaded.generation, info.generation)
        self.assertEqual(store.gate_release_outcome, "released")

    def test_paused_holder_resumed_after_expiry_is_fenced(self):
        # Holder A pauses past expiry; operator recovery + holder B
        # take over. A resumed must be fenced from object uploads
        # AND manifest publication, with zero writes from A.
        clock = [1000.0]
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease_a = self.store._acquire_gate("writer", 120)
            clock[0] = 1200.0  # paused beyond expiry (1120)
            rival = self._writer_store()
            self.assertTrue(rival.recover_expired_publication_gate())
            lease_b = rival._acquire_gate("writer", 120)
            try:
                writes = self.fake.counter
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    self.store.put_object(
                        b"stale-chunk", _gate_lease=lease_a)
                self.assertEqual(self.fake.counter, writes)
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    self.store.save(b"stale-manifest",
                                     _gate_lease=lease_a)
                self.assertEqual(self.fake.counter, writes)
                # A's stale release attempt must not clear B's gate.
                self.store._release_gate(lease_a)
                self.assertEqual(
                    self.store.gate_release_outcome, "conflict")
                document, _rev = self.store.read_document(
                    "publication-gate")
                self.assertEqual(document["owner"], lease_b["owner"])
            finally:
                rival._release_gate(lease_b)

    def test_renewal_cas_conflict_fails_closed(self):
        # Lease revision moved under us (owner field still names
        # us, e.g. a competing renewal landed): the renewal CAS
        # conflicts and the checkpoint must fail closed as
        # ownership lost instead of publishing on a stale revision.
        clock = [1000.0]
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            try:
                document, revision = self.store.read_document(
                    "publication-gate")
                self.store.write_document(
                    "publication-gate",
                    {**document, "expires_epoch": 1300.0},
                    expected_sha=revision)
                clock[0] = 1100.0  # inside our renewal window
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    self.store.put_object(
                        b"chunk-after-conflict", _gate_lease=lease)
                # Nothing was uploaded for the fenced chunk.
                self.assertNotIn(
                    "state/objects/" + hashlib.sha256(
                        b"chunk-after-conflict").hexdigest() + ".fernet",
                    self.fake.files)
            finally:
                self.store._release_gate(lease)

    def test_ambiguous_renewal_outcome_adopted_from_read(self):
        # Renewal PUT lands remotely but the response is lost
        # (timeout). The checkpoint re-reads, verifies it still
        # owns the gate, adopts the new revision/expiry, and the
        # upload proceeds — without ever reporting a blind success.
        clock = [1000.0]
        lease = None
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            clock[0] = 1100.0  # renewal window
            real_transport = self.fake
            state = {"armed": True}

            def flaky_transport(method, url, headers, body):
                result = real_transport(method, url, headers, body)
                if (state["armed"] and method == "PUT"
                        and "publication-gate" in url):
                    state["armed"] = False
                    raise TimeoutError("response lost after write")
                return result

            self.store._transport = flaky_transport
            try:
                self.store.put_object(
                    b"chunk-after-ambiguous-renewal",
                    _gate_lease=lease)
            finally:
                self.store._transport = real_transport
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["owner"], lease["owner"])
            self.assertEqual(document["expires_epoch"], 1220.0)
            self.assertEqual(lease["expires_epoch"], 1220.0)
            self.store._release_gate(lease)
            self.assertEqual(self.store.gate_release_outcome, "released")

    def test_renewal_put_failing_before_commit_retries_cas(self):
        # Renewal PUT fails BEFORE committing (fresh read still
        # shows our owner and the OLD expiry). Owner-match alone
        # must not be accepted: the checkpoint retries the CAS
        # renewal once against the freshly read revision and only
        # then proceeds to upload.
        clock = [1000.0]
        successor_transport = self.fake
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            clock[0] = 1100.0
            attempts = {"gate_puts": 0}

            def flaky(method, url, headers, body):
                if method == "PUT" and "publication-gate" in url:
                    attempts["gate_puts"] += 1
                    if attempts["gate_puts"] == 1:
                        raise TimeoutError("failed before commit")
                return successor_transport(method, url, headers, body)

            self.store._transport = flaky
            try:
                self.store.put_object(
                    b"chunk-after-failed-renewal", _gate_lease=lease)
            finally:
                self.store._transport = successor_transport
            self.assertEqual(attempts["gate_puts"], 2)
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["expires_epoch"], 1220.0)
            self.assertEqual(lease["expires_epoch"], 1220.0)
            object_path = ("state/objects/" + hashlib.sha256(
                b"chunk-after-failed-renewal").hexdigest() + ".fernet")
            self.assertIn(object_path, self.fake.files)
            self.store._release_gate(lease)

    def test_unverified_renewal_fails_closed_without_writes(self):
        # Renewal PUT never lands and the fresh read keeps showing
        # the old expiry inside the renewal window: after one
        # bounded CAS retry the checkpoint must fail closed - no
        # object upload and no manifest publication may occur.
        clock = [1000.0]
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            clock[0] = 1100.0
            attempts = {"gate_puts": 0}

            def broken(method, url, headers, body):
                if method == "PUT" and "publication-gate" in url:
                    attempts["gate_puts"] += 1
                    raise TimeoutError("never lands")
                return self.fake(method, url, headers, body)

            self.store._transport = broken
            try:
                with self.assertRaisesRegex(
                        StateRepositoryError, "could not be verified"):
                    self.store.save(
                        b"never-published", _gate_lease=lease)
            finally:
                self.store._transport = self.fake
            self.assertEqual(attempts["gate_puts"], 2)
            self.assertNotIn("state/manifest.json", self.fake.files)
            self.assertFalse(any(
                path.startswith("state/objects/")
                for path in self.fake.files))
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["owner"], lease["owner"])
            self.assertEqual(document["expires_epoch"], 1120.0)
            self.store._release_gate(lease)

    def test_renewal_fresh_read_different_owner_fails_closed(self):
        # Renewal outcome ambiguous AND a fresh read shows a
        # different owner (operator recovery + successor meanwhile):
        # fail closed, upload nothing, successor gate intact.
        clock = [1000.0]
        successor = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)
        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            clock[0] = 1100.0
            held = {}

            def takeover(method, url, headers, body):
                if method == "PUT" and "publication-gate" in url \
                        and "lease" not in held:
                    clock[0] = 1300.0  # holder lease now expired
                    self.assertTrue(
                        successor.recover_expired_publication_gate())
                    held["lease"] = successor._acquire_gate("writer", 120)
                    raise TimeoutError("renewal response lost")
                return self.fake(method, url, headers, body)

            self.store._transport = takeover
            try:
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    self.store.put_object(
                        b"chunk-never-uploaded", _gate_lease=lease)
            finally:
                self.store._transport = self.fake
            self.assertNotIn(
                "state/objects/" + hashlib.sha256(
                    b"chunk-never-uploaded").hexdigest() + ".fernet",
                self.fake.files)
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["owner"], held["lease"]["owner"])
            successor._release_gate(held["lease"])
            self.store._release_gate(lease)

    def test_manifest_checkpoint_blocks_after_ownership_loss(self):
        # Primary backup path: ownership is lost during the object
        # uploads (operator recovery + successor acquire after the
        # envelope object lands). The checkpoint immediately
        # before the manifest PUT must stop the reference commit:
        # no manifest write reaches the transport or the store.
        clock = [1000.0]
        successor = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)
        payload = b"".join(
            hashlib.sha256(b"manifest-seed-" + str(i).encode()).digest()
            for i in range(64))
        log = []
        state = {"objects": 0, "lease": None}

        def recording(method, url, headers, body):
            result = self.fake(method, url, headers, body)
            if method == "PUT" and "/state/objects/" in url:
                state["objects"] += 1
                log.append("object")
                if state["objects"] == 2:
                    # chunk + envelope uploaded; holder now loses
                    # the gate before its manifest checkpoint.
                    clock[0] += 200.0
                    self.assertTrue(
                        successor.recover_expired_publication_gate())
                    state["lease"] = successor._acquire_gate("writer", 120)
            elif method == "PUT" and "publication-gate" in url:
                log.append("gate")
            elif method == "PUT" and "state/manifest.json" in url:
                log.append("manifest")
            return result

        self.store._transport = recording
        try:
            with patch("hunter350.state_repository.time.time",
                       lambda: clock[0]):
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    save_remote_snapshot(self.store, payload)
        finally:
            self.store._transport = self.fake
        self.assertEqual(state["objects"], 2)
        self.assertNotIn("manifest", log)
        self.assertNotIn("state/manifest.json", self.fake.files)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], state["lease"]["owner"])
        successor._release_gate(state["lease"])

    def test_manifest_checkpoint_renews_and_commits(self):
        # Primary backup path: the clock advances into the renewal
        # window during the envelope upload. The checkpoint before
        # the manifest PUT renews the lease (recorded gateted PUT
        # between the envelope upload and the manifest PUT) and
        # the manifest actually commits and reads back.
        clock = [1000.0]
        payload = b"".join(
            hashlib.sha256(b"manifest-renew-seed-" + str(i).encode()).digest()
            for i in range(64))
        log = []
        state = {"objects": 0}

        def advancing(method, url, headers, body):
            if method == "PUT" and "/state/objects/" in url:
                state["objects"] += 1
                log.append("object")
                if state["objects"] == 2:
                    clock[0] += 70.0  # 50s left: inside window
            elif method == "PUT" and "publication-gate" in url:
                log.append("gate")
            elif method == "PUT" and "state/manifest.json" in url:
                log.append("manifest")
            return self.fake(method, url, headers, body)

        self.store._transport = advancing
        try:
            with patch("hunter350.state_repository.time.time",
                       lambda: clock[0]):
                info = save_remote_snapshot(self.store, payload)
        finally:
            self.store._transport = self.fake
        self.assertEqual(state["objects"], 2)
        envelope_at = [i for i, entry in enumerate(log) if entry == "object"][1]
        gate_at = [i for i, entry in enumerate(log) if entry == "gate"]
        manifest_at = log.index("manifest")
        self.assertTrue(any(envelope_at < g < manifest_at for g in gate_at))
        manifest_payload, loaded = self.store.load()
        self.assertEqual(decode_remote_snapshot(self.store, manifest_payload),
                         payload)
        self.assertEqual(loaded.generation, info.generation)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        self.assertEqual(document["operation"], "research_memory_backup")

    def test_pause_between_fence_and_object_put_orphans_inertly(self):
        # The fence check and the object PUT are separate API
        # operations (no atomicity). Simulate the worst pause:
        # holder passes its fence, then is paused; operator
        # recovery + a successor publish a generation; holder
        # resumes and its object PUT lands as an orphan. Prove:
        # referenced state is the successor's (never replaced),
        # the orphan is unreferenced, and GC collects it safely.
        clock = [1000.0]
        successor = GitHubEncryptedStateStore(
            repository="owner/private-state", token="test-token",
            encryption_key=self._key, transport=self.fake)
        state = {"done": False}

        def pausing(method, url, headers, body):
            if (not state["done"] and method == "PUT"
                    and "/state/objects/" in url):
                state["done"] = True
                clock[0] = 1300.0  # holder lease expired while paused
                self.assertTrue(
                    successor.recover_expired_publication_gate())
                s_lease = successor._acquire_gate("writer", 120)
                try:
                    successor.save(
                        b"successor-state", _gate_lease=s_lease)
                finally:
                    successor._release_gate(s_lease)
                # Holder resumes: its stale object PUT now lands.
            return self.fake(method, url, headers, body)

        with patch("hunter350.state_repository.time.time",
                   lambda: clock[0]):
            lease = self.store._acquire_gate("writer", 120)
            self.store._transport = pausing
            try:
                with self.assertRaisesRegex(
                        StateRepositoryError, "ownership lost"):
                    self.store.save(
                        b"stale-holder-state", _gate_lease=lease)
            finally:
                self.store._transport = self.fake
            self.assertTrue(state["done"])
            plaintext, info = self.store.load()
            self.assertEqual(plaintext, b"successor-state")
            self.assertEqual(info.generation, 1)
            objects = sorted(
                path for path in self.fake.files
                if path.startswith("state/objects/"))
            self.assertEqual(len(objects), 2)
            referenced_path = "state/objects/" + info.object_id + ".fernet"
            orphan_path = next(p for p in objects if p != referenced_path)
            orphan_id = orphan_path.split("/")[-1].removesuffix(".fernet")
            result = self.store.garbage_collect(
                {info.object_id}, dry_run=False)
            self.assertIn(orphan_id, result["deleted"])
            self.assertNotIn(orphan_path, self.fake.files)
            plaintext, info = self.store.load()
            self.assertEqual(plaintext, b"successor-state")
            self.store._release_gate(lease)

    def test_release_timeout_then_fresh_retry_succeeds(self):
        # First tombstone attempt times out before landing; the
        # fresh-revision retry releases and outcome is "released"
        # (verified remotely), never assumed.
        lease = self.store._acquire_gate("writer", 120)
        real_transport = self.fake
        state = {"armed": True}

        def flaky_transport(method, url, headers, body):
            if (state["armed"] and method == "PUT"
                    and "publication-gate" in url):
                state["armed"] = False
                raise TimeoutError("tombstone response lost")
            return real_transport(method, url, headers, body)

        self.store._transport = flaky_transport
        try:
            self.store._release_gate(lease)
        finally:
            self.store._transport = real_transport
        self.assertEqual(self.store.gate_release_outcome, "released")
        self.assertFalse(self.store.gate_release_unresolved)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")

    def test_publication_exception_still_releases_gate(self):
        # The guarded operation raising must not strand the gate:
        # release runs in the finally path and tombstones our lease.
        store = self.store
        with self.assertRaisesRegex(StateRepositoryError, "injected"):
            with store.publication_gate(
                    "writer", operation="knowledge_snapshot"):
                raise StateRepositoryError("injected failure")
        self.assertEqual(store.gate_release_outcome, "released")
        document, _rev = store.read_document("publication-gate")
        self.assertEqual(document["owner"], "")
        self.assertEqual(document["operation"], "knowledge_snapshot")

    def test_unresolved_release_never_claims_success(self):
        # Both release attempts raising transport errors: the
        # outcome must report "unresolved", never claim release.
        state = {"fail": False}
        fake = self.fake

        def flaky(method, url, headers, body):
            if state["fail"] and "publication-gate" in url and method == "PUT":
                raise TimeoutError("simulated timeout")
            return fake(method, url, headers, body)

        self.store._transport = flaky
        try:
            with self.store.publication_gate(
                    "writer", operation="research_memory_backup") as lease:
                state["fail"] = True
        finally:
            self.store._transport = fake
        self.assertEqual(self.store.gate_release_outcome, "unresolved")
        self.assertTrue(self.store.gate_release_unresolved)
        document, _rev = self.store.read_document("publication-gate")
        self.assertEqual(document["owner"], lease["owner"])  # still ours

    def test_operation_label_persisted_and_reported_by_diagnostic(self):
        # The (additive, backward-compatible) operation field lets
        # future incidents attribute the holding publication path;
        # legacy documents without it report "unknown".
        with self.store.publication_gate(
                "writer", operation="research_memory_backup") as lease:
            document, _rev = self.store.read_document("publication-gate")
            self.assertEqual(document["operation"],
                             "research_memory_backup")
            self.assertEqual(lease["operation"],
                             "research_memory_backup")
            diagnostic = self.store.publication_gate_diagnostic()
            self.assertEqual(diagnostic["gate_operation"],
                             "research_memory_backup")
            self.assertNotIn(lease["owner"], json.dumps(diagnostic))
        diagnostic = self.store.publication_gate_diagnostic()
        self.assertEqual(diagnostic["gate_operation"],
                         "research_memory_backup")  # tombstone retains label


if __name__ == "__main__":
    unittest.main()
