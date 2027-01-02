"""Opt-in encrypted immutable snapshots in a private GitHub repository."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from urllib.request import HTTPRedirectHandler

from cryptography.fernet import InvalidToken

from .safe_http import safe_https_opener

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_DOCUMENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_MAX_SNAPSHOT_BYTES = 700 * 1024
_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_DOCUMENT_BYTES = 256 * 1024
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
# Reference publication and destructive garbage collection are
# serialized through a single CAS-controlled publication gate (the
# encrypted ``publication-gate`` document). Every writer that can make
# an object referenced — document commits and the snapshot-manifest
# advance — must hold the gate across its commit; GC holds the same
# gate across candidate listing and deletion. Acquisition is a
# compare-and-swap on the gate document, so a writer and a collector
# can never both believe they own it: whichever loses defers with
# StateConflictError. A read-then-publish check would NOT close the
# race (the writer can pause between check and commit while GC
# acquires); holding the gate across the commit does. Object upload
# and reference publication are ONE critical section: writers acquire
# the gate BEFORE uploading and hold it across the manifest/document
# commit that references the object — gating only the commit would
# leave an upload-to-reference window where GC could list the fresh
# upload as an orphan and delete it. Callers already holding a lease
# pass it to ``write_document(_gate_lease=...)`` / ``save(...)``;
# ownership is re-validated at publication, never re-acquired.
#
# Expiry is NOT ownership transfer. An expired gate whose owner may
# still be alive (paused process) must never be stolen automatically —
# a stale GC resuming after a steal could delete a newly referenced
# object, and no per-delete recheck can fence that without atomic
# cross-document operations. Expired gates therefore fail closed for
# everyone until an operator runs ``recover_expired_publication_gate``
# after confirming the previous holder is inactive. GC additionally
# re-validates ownership before every delete and renews its lease, so
# a live collector keeps its expiry ahead of any recovery.
_GATE_DOCUMENT = "publication-gate"
_GATE_WRITER_TTL_SECONDS = 120
_GATE_GC_TTL_SECONDS = 900
_GATE_RENEW_BEFORE_SECONDS = 180
# Writer leases renew when half their TTL remains; GC keeps the
# historical 180-second window. Renewal checkpoints run before
# every gated object write / reference publication, so a bounded
# step (one chunk upload, one document commit) can never let the
# lease lapse mid-publication no matter how long the whole
# operation runs.
_GATE_WRITER_RENEW_BEFORE_SECONDS = _GATE_WRITER_TTL_SECONDS // 2
# Additive gate-document field identifying which publication path
# holds the lease. Old documents without it read as "unknown";
# unknown strings from newer writers also read as "unknown"
# (forward-compatible), never as a different known operation.
_GATE_OPERATIONS = frozenset({
    "research_memory_backup", "knowledge_snapshot",
    "garbage_collection", "unknown",
})


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None

class StateRepositoryError(RuntimeError):
    """Raised when remote state cannot be safely read or written."""


class StateConflictError(StateRepositoryError):
    """The stored revision changed since the caller's last read (CAS conflict)."""


def _finite_expiry_number(value: object) -> bool:
    """True iff ``value`` is a usable ``expires_epoch`` number.

    Integers of any magnitude pass without float conversion (no
    OverflowError). Floats must be finite: NaN/infinity expiry data
    is malformed and must fail closed — comparisons against NaN are
    always False, which would otherwise misread NaN as "expired"
    and authorize cleanup of malformed gate state.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _gate_operation_label(value: object) -> str:
    """Allow-listed gate operation label; anything else is "unknown"."""
    if isinstance(value, str) and value in _GATE_OPERATIONS:
        return value
    return "unknown"


def _gate_ttl_and_window(kind: object) -> tuple[int, int]:
    """(TTL, renew-inside-last-N-seconds window) for a gate kind."""
    if kind == "gc":
        return _GATE_GC_TTL_SECONDS, _GATE_RENEW_BEFORE_SECONDS
    return _GATE_WRITER_TTL_SECONDS, _GATE_WRITER_RENEW_BEFORE_SECONDS


def _gate_conflict(message: str, *, gate_kind=None, gate_expired=False):
    """StateConflictError for a refused gate acquisition.

    ``gate_kind``/``gate_expired`` are sanitized classification
    attributes (kind is the allow-listed holder label from the gate
    document, never the owner id) so callers can distinguish an
    active publisher from an expired gate that only operator
    recovery may clear. They carry no secret material.
    """
    conflict = StateConflictError(message)
    conflict.gate_kind = gate_kind
    conflict.gate_expired = gate_expired
    return conflict


@dataclass(frozen=True)
class SnapshotInfo:
    object_id: str
    ciphertext_sha256: str
    plaintext_bytes: int
    generation: int


class GitHubEncryptedStateStore:
    """Encrypt snapshots locally; store immutable ciphertext and a versioned manifest."""

    def __init__(self, *, repository: str | None = None, token: str | None = None,
                 encryption_key: str | None = None, branch: str = "main",
                 transport: Callable | None = None):
        self.repository = (repository or os.getenv("HUNTER350_STATE_REPOSITORY", "")).strip()
        self.token = token if token is not None else os.getenv("HUNTER350_STATE_GITHUB_TOKEN", "")
        key = encryption_key if encryption_key is not None else os.getenv("HUNTER350_STATE_ENCRYPTION_KEY", "")
        self.branch = branch
        self._transport = transport or self._url_transport
        # True after a best-effort gate cleanup fails twice, i.e.
        # our own lease may remain held until expiry/recovery.
        self.gate_release_unresolved = False
        # "not_attempted" | "released" (verified no longer ours) |
        # "conflict" (ownership had moved) | "unresolved" (unknown).
        self.gate_release_outcome = "not_attempted"
        repo_parts = self.repository.split("/")
        if (not _REPO_RE.fullmatch(self.repository) or len(repo_parts) != 2
                or any(part in {"", ".", ".."} for part in repo_parts)
                or any(part.startswith(".") or part.endswith(".") for part in repo_parts)):
            raise StateRepositoryError("A valid owner/repository state target is required.")
        if not self.token.strip():
            raise StateRepositoryError("HUNTER350_STATE_GITHUB_TOKEN is not configured.")
        if not isinstance(self.branch, str) or not _BRANCH_RE.fullmatch(self.branch) or self.branch in {".", ".."}:
            raise StateRepositoryError("Invalid state repository branch.")
        try:
            from cryptography.fernet import Fernet
            self._fernet = Fernet(key.encode("ascii"))
        except Exception as exc:
            raise StateRepositoryError("A valid dedicated state encryption key is required.") from exc
        self._api_base = "https://api.github.com/repos/" + self.repository
        self._base = self._api_base + "/contents"
        self._manifest_path = "state/manifest.json"

    def _url_transport(self, method: str, url: str, headers: dict, body: bytes | None):
        try:
            parsed = urllib.parse.urlsplit(url)
            port = parsed.port
        except (TypeError, ValueError):
            raise StateRepositoryError("Refusing a malformed state repository URL.") from None
        if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
                or parsed.username is not None or parsed.password is not None
                or port not in (None, 443) or not parsed.path.startswith("/repos/")):
            raise StateRepositoryError("Refusing a non-GitHub or non-HTTPS state repository URL.") from None
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            # Every HTTP status is converted into a normal (status, body)
            # result below (404 = missing object), so HTTP responses must
            # not be logged as transport failures. Genuine DNS/TLS/
            # connection failures still emit via the diagnostic opener.
            opener = safe_https_opener(url, _NoRedirect(), emit_http_errors=False)
            with opener.open(request, timeout=20) as response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise StateRepositoryError("State repository response exceeded the configured size limit.")
                return response.status, raw
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    raw = exc.read(_MAX_RESPONSE_BYTES + 1)
                except (OSError, TimeoutError, http.client.HTTPException) as read_exc:
                    raise StateRepositoryError("State repository error response could not be read.") from read_exc
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise StateRepositoryError("State repository error response exceeded the configured size limit.") from exc
                return exc.code, raw
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            raise StateRepositoryError("State repository network request failed.") from exc

    def _request_url(self, method: str, url: str, payload: dict | None = None):
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + self.token,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Hunter350-encrypted-state",
        }
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":")).encode()
        status, raw = self._transport(method, url, headers, body)
        if status == 404 and method == "GET":
            return None
        if status in (409, 422):
            raise StateConflictError(
                "State repository rejected a conflicting write; reload before retrying."
            )
        if status not in (200, 201):
            raise StateRepositoryError(
                "State repository request failed (HTTP " + str(status) + ")."
            )
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateRepositoryError("State repository returned an invalid response.") from exc

    def _request(self, method: str, path: str, payload: dict | None = None):
        return self._request_url(method, self._base + "/" + path, payload)

    def _ensure_private_repository(self) -> None:
        metadata = self._request_url("GET", self._api_base)
        if (
            not isinstance(metadata, dict)
            or metadata.get("private") is not True
            or str(metadata.get("full_name") or "").casefold()
            != self.repository.casefold()
        ):
            raise StateRepositoryError(
                "Configured state repository is not the expected private repository."
            )

    def _read_file(self, path: str):
        result = self._request("GET", path + "?ref=" + self.branch)
        if result is None:
            return None
        try:
            encoded = result["content"]
            blob_sha = result["sha"]
            if not isinstance(encoded, str) or not isinstance(blob_sha, str) or not blob_sha:
                raise ValueError("invalid content metadata")
            encoded = re.sub(r"\s+", "", encoded)
            return base64.b64decode(encoded, validate=True), blob_sha
        except (KeyError, TypeError, ValueError) as exc:
            raise StateRepositoryError("State repository file metadata is invalid.") from exc

    def _publish_immutable_object(self, path: str, ciphertext: bytes, digest: str,
                                  _gate_lease: dict | None = None) -> None:
        existing = self._read_file(path)
        if existing is not None:
            if hashlib.sha256(existing[0]).hexdigest() != digest or existing[0] != ciphertext:
                raise StateRepositoryError(
                    "Existing immutable state object failed its content-address check."
                )
            # Already stored verbatim: this call writes nothing, so
            # no fence checkpoint is needed (or performed) here.
            return
        payload = {
            "message": "Store encrypted state object " + digest[:16],
            "content": base64.b64encode(ciphertext).decode("ascii"),
            "branch": self.branch,
        }
        if _gate_lease is not None:
            # Final checkpoint, as close to the object PUT as the
            # API allows: after the preliminary read and encryption,
            # immediately before the PUT is issued. This check and
            # the PUT remain *separate* API operations - no
            # cross-resource atomicity exists. A holder paused
            # between this checkpoint and the PUT can therefore
            # still upload an orphaned object after losing the
            # gate. Orphans are content-addressed and inert (never
            # referenced: every reference-committing write rechecks
            # ownership immediately before its own PUT and is
            # CAS-protected), and GC can collect them only under
            # the gate. Referenced state can never be corrupted or
            # replaced by such an orphan.
            self._assert_gate_owned(_gate_lease)
            self._renew_lease_if_needed(_gate_lease)
        try:
            self._request("PUT", path, payload)
        except StateRepositoryError:
            # Concurrent workers may both observe a missing object. Accept the
            # winner only after reading back and verifying the exact ciphertext.
            raced = self._read_file(path)
            if (
                raced is None
                or raced[0] != ciphertext
                or hashlib.sha256(raced[0]).hexdigest() != digest
            ):
                raise

    def _parse_manifest(self, raw: bytes) -> dict:
        if len(raw) > _MAX_MANIFEST_BYTES:
            raise StateRepositoryError("State manifest exceeds the configured size limit.")
        try:
            manifest = json.loads(raw.decode("utf-8"))
            if not isinstance(manifest, dict):
                raise TypeError("manifest must be an object")
            schema_version = manifest["schema_version"]
            generation = manifest["generation"]
            object_path = manifest["object"]
            digest = manifest["ciphertext_sha256"]
            size = manifest["plaintext_bytes"]
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise StateRepositoryError("State manifest is invalid.") from exc
        if (
            set(manifest) != {
                "schema_version",
                "generation",
                "object",
                "ciphertext_sha256",
                "plaintext_bytes",
            }
            or type(schema_version) is not int or schema_version != 1
            or type(generation) is not int or generation < 1
            or not isinstance(object_path, str)
            or not isinstance(digest, str)
            or type(size) is not int or not 0 < size <= _MAX_SNAPSHOT_BYTES
            or not re.fullmatch(r"state/objects/[0-9a-f]{64}\.fernet", object_path)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or object_path != "state/objects/" + digest + ".fernet"
        ):
            raise StateRepositoryError("State manifest failed validation.")
        return manifest

    def _load_manifest(self, current):
        manifest = self._parse_manifest(current[0])
        object_path = manifest["object"]
        digest = manifest["ciphertext_sha256"]
        size = manifest["plaintext_bytes"]
        stored = self._read_file(object_path)
        if stored is None:
            raise StateRepositoryError("Manifest references a missing encrypted state object.")
        ciphertext = stored[0]
        if hashlib.sha256(ciphertext).hexdigest() != digest:
            raise StateRepositoryError("Encrypted state object integrity check failed.")
        try:
            plaintext = self._fernet.decrypt(ciphertext)
        except Exception as exc:
            raise StateRepositoryError("Encrypted state object authentication failed.") from exc
        if len(plaintext) != size:
            raise StateRepositoryError("Decrypted state size does not match the manifest.")
        info = SnapshotInfo(digest, digest, size, manifest["generation"])
        return plaintext, info

    def put_object(self, payload: bytes,
                   _gate_lease: dict | None = None) -> str:
        """Publish one bounded immutable encrypted chunk, idempotent by plaintext hash."""
        if not isinstance(payload, bytes) or not payload or len(payload) > 512 * 1024:
            raise ValueError("State object must be non-empty and no larger than 512 KiB.")
        # When _gate_lease is given, ownership is asserted and the
        # lease renewed inside _publish_immutable_object,
        # immediately before the object PUT (see the non-atomicity
        # note there). Preliminary work here performs no writes.
        self._ensure_private_repository()
        object_id = hashlib.sha256(payload).hexdigest()
        path = "state/objects/" + object_id + ".fernet"
        existing = self._read_file(path)
        if existing is not None:
            try:
                clear = self._fernet.decrypt(existing[0])
            except InvalidToken:
                raise StateRepositoryError("Existing encrypted state object authentication failed.") from None
            if clear != payload:
                raise StateRepositoryError("Existing immutable state object failed its content-address check.")
            return object_id
        ciphertext = self._fernet.encrypt(payload)
        digest = hashlib.sha256(ciphertext).hexdigest()
        try:
            self._publish_immutable_object(
                path, ciphertext, digest, _gate_lease=_gate_lease)
        except StateRepositoryError:
            # A concurrent writer may have encrypted the same plaintext with a
            # different Fernet nonce. Accept only an authenticated equal payload.
            raced = self._read_file(path)
            if raced is None:
                raise
            try:
                clear = self._fernet.decrypt(raced[0])
            except InvalidToken:
                raise StateRepositoryError("Concurrent encrypted state object failed authentication.") from None
            if clear != payload:
                raise StateRepositoryError("Concurrent immutable state object content did not match.") from None
        return object_id

    def get_object(self, object_id: str) -> bytes:
        """Fetch and authenticate one immutable encrypted chunk."""
        if not isinstance(object_id, str) or not re.fullmatch(r"[0-9a-f]{64}", object_id):
            raise StateRepositoryError("Invalid encrypted state object identifier.")
        self._ensure_private_repository()
        path = "state/objects/" + object_id + ".fernet"
        stored = self._read_file(path)
        if stored is None:
            raise StateRepositoryError("Encrypted state object is missing.")
        try:
            plaintext = self._fernet.decrypt(stored[0])
        except InvalidToken:
            raise StateRepositoryError("Encrypted state object authentication failed.") from None
        if (not plaintext or len(plaintext) > 512 * 1024
                or hashlib.sha256(plaintext).hexdigest() != object_id):
            raise StateRepositoryError("Decrypted state object integrity check failed.")
        return plaintext

    def list_objects(self) -> list[str]:
        """List immutable object ids present in the state repository."""
        self._ensure_private_repository()
        result = self._request("GET", "state/objects?ref=" + self.branch)
        if result is None:
            return []
        if not isinstance(result, list):
            raise StateRepositoryError("State object listing is invalid.")
        object_ids = []
        for row in result:
            if not isinstance(row, dict):
                raise StateRepositoryError("State object listing is invalid.")
            match = re.fullmatch(r"([0-9a-f]{64})\.fernet", str(row.get("name") or ""))
            if match is None:
                raise StateRepositoryError("State object listing is invalid.")
            object_ids.append(match.group(1))
        return object_ids

    def delete_object(self, object_id: str) -> None:
        """Delete one immutable object by id; a missing object is a no-op."""
        if not isinstance(object_id, str) or not re.fullmatch(r"[0-9a-f]{64}", object_id):
            raise StateRepositoryError("Invalid encrypted state object identifier.")
        self._ensure_private_repository()
        path = "state/objects/" + object_id + ".fernet"
        current = self._read_file(path)
        if current is None:
            return
        payload = {
            "message": "Remove unreferenced encrypted state object " + object_id[:16],
            "sha": current[1],
            "branch": self.branch,
        }
        self._request("DELETE", path, payload)


    # -- publication gate ---------------------------------------------------

    def _read_gate(self):
        """Read the publication gate; malformed state fails closed."""
        document, revision = self.read_document(_GATE_DOCUMENT)
        if document is None:
            return None, None
        owner = document.get("owner")
        kind = document.get("kind")
        expires = document.get("expires_epoch")
        if not isinstance(owner, str) \
                or kind not in ("writer", "gc", "") \
                or not _finite_expiry_number(expires) \
                or ("operation" in document
                    and not isinstance(document.get("operation"), str)):
            raise StateRepositoryError(
                "Publication gate document is malformed.")
        return document, revision

    def _acquire_gate(self, kind: str, ttl_seconds: int,
                      operation: str = "unknown"):
        """CAS-acquire the publication gate or raise StateConflictError.

        An expired-but-unrecovered gate blocks everyone (no stealing):
        only ``recover_expired_publication_gate`` may clear it, after
        an operator confirms the previous holder is inactive.
        """
        owner = uuid.uuid4().hex
        for _attempt in range(3):
            try:
                document, revision = self._read_gate()
            except StateRepositoryError as exc:
                if kind == "writer":
                    raise _gate_conflict(
                        "Publication gate state is unreadable; "
                        "publication deferred.") from exc
                raise
            if document is not None and document.get("owner"):
                held_kind = document.get("kind") or "unknown"
                expired = document["expires_epoch"] <= time.time()
                if kind == "gc":
                    raise _gate_conflict(
                        "Garbage collection already in progress in this "
                        "state repository (publication gate held); "
                        "refusing concurrent collection or publication.",
                        gate_kind=held_kind, gate_expired=expired)
                raise _gate_conflict(
                    "Publication gate held by "
                    f"{held_kind}; publication "
                    "deferred until it completes.",
                    gate_kind=held_kind, gate_expired=expired)
            expires = time.time() + ttl_seconds
            try:
                label = _gate_operation_label(operation)
                new_revision = self.write_document(
                    _GATE_DOCUMENT,
                    {"owner": owner, "kind": kind, "expires_epoch": expires,
                     "operation": label},
                    expected_sha=revision)
                self.gate_release_unresolved = False
                self.gate_release_outcome = "not_attempted"
                if label != "unknown":
                    print(
                        "Publication gate acquired "
                        f"(kind={kind}, operation={label}).",
                        flush=True)
                return {"owner": owner, "kind": kind,
                        "revision": new_revision, "expires_epoch": expires,
                        "operation": label}
            except StateConflictError:
                continue
            except StateRepositoryError:
                # The acquisition PUT may have committed before a
                # read-back failure, leaving the gate naming us
                # owner. Tombstone our own lease best-effort so a
                # transient error cannot strand the gate until
                # operator recovery, then surface the real error.
                try:
                    self._tombstone_gate_if_owned(owner, kind, operation)
                except Exception:  # noqa: BLE001 - best-effort cleanup only
                    self._note_gate_release_unresolved(
                        kind, _gate_operation_label(operation))
                raise
        raise _gate_conflict(
            "Publication gate changed repeatedly; acquisition deferred.")

    def _tombstone_gate_if_owned(self, owner: str, kind: str,
                                 operation: str = "unknown") -> bool:
        """Clear the gate iff a fresh read still names ``owner`` the holder.

        The owner check plus CAS on the freshly read revision make
        this safe against clobbering a successor: if ownership moved,
        nothing is written. Returns True iff this call tombstoned.
        """
        document, revision = self._read_gate()
        if document is None or document.get("owner") != owner:
            self.gate_release_unresolved = False
            return False
        self.write_document(
            _GATE_DOCUMENT,
            {"owner": "", "kind": kind, "expires_epoch": 0,
             "operation": _gate_operation_label(operation)},
            expected_sha=revision)
        self.gate_release_unresolved = False
        return True

    def _note_gate_release_unresolved(self, kind,
                                      operation: str = "unknown") -> None:
        """Report that our own gate lease may remain held.

        Called only after best-effort cleanup has already failed, so
        operators are not misled into believing the gate was freed.
        The line is a fixed bounded string (allow-listed kind only,
        never the owner id) and must never raise into publication.
        """
        self.gate_release_unresolved = True
        label = kind if kind in ("writer", "gc") else "unknown"
        op_label = _gate_operation_label(operation)
        try:
            print(
                "Publication gate release unresolved; the gate may remain "
                f"held by this process until expiry (kind={label}, "
                f"operation={op_label}). After "
                "expiry, operator recovery (recover_expired_publication_gate) "
                "may be required. Publication safety is unaffected.",
                flush=True,
            )
        except Exception:  # noqa: BLE001 - diagnostics must never break publication
            pass

    def _release_gate(self, lease: dict) -> None:
        """Tombstone the gate iff we still own it at our last revision.

        CAS on the revision makes release safe against clobbering a
        successor: if ownership already moved, the tombstone write
        conflicts and is ignored (expiry/recovery is the backstop).
        A transient first-attempt failure gets one retry against a
        freshly read revision, still only while the gate is ours, so
        a flaky release cannot strand our own gate until expiry.
        """
        operation = _gate_operation_label(lease.get("operation"))
        tombstone = {"owner": "", "kind": lease["kind"],
                     "expires_epoch": 0, "operation": operation}
        conflict_seen = False
        try:
            self.write_document(
                _GATE_DOCUMENT, tombstone,
                expected_sha=lease["revision"])
            self.gate_release_unresolved = False
            self.gate_release_outcome = "released"
            return
        except StateConflictError:
            conflict_seen = True
        except Exception:  # noqa: BLE001 - retry below; expiry/recovery is the backstop
            pass
        try:
            tombstoned = self._tombstone_gate_if_owned(
                lease["owner"], lease["kind"], operation)
        except Exception:  # noqa: BLE001 - expiry/recovery is the backstop
            # Both attempts failed: remote state is unknown and our
            # lease may remain held until expiry. Never claim a
            # release that was not verified; say so instead.
            self.gate_release_outcome = "unresolved"
            self._note_gate_release_unresolved(lease["kind"], operation)
            return
        # Fresh read verified the gate is no longer ours: either we
        # tombstoned it just now (possibly an earlier ambiguous
        # attempt had already landed) or ownership had moved.
        self.gate_release_outcome = (
            "conflict" if conflict_seen and not tombstoned else "released")

    def _renew_gate(self, lease: dict) -> dict:
        """CAS-extend the lease iff it is within its renewal window.

        GC leases keep the historical 900s TTL / 180s window; writer
        leases renew inside the last half of their 120s TTL. The
        CAS revision (`expected_sha`) plus the owner recorded in
        the write mean a vanished/replaced lease conflicts instead
        of being renewed (never renews another owner's gate). The
        passed lease dict is updated in place and returned, so
        holders sharing the dict observe the fresh revision.
        """
        ttl, renew_before = _gate_ttl_and_window(lease.get("kind"))
        if lease["expires_epoch"] - time.time() >= renew_before:
            return lease
        expires = time.time() + ttl
        revision = self.write_document(
            _GATE_DOCUMENT,
            {"owner": lease["owner"], "kind": lease["kind"],
             "expires_epoch": expires,
             "operation": _gate_operation_label(lease.get("operation"))},
            expected_sha=lease["revision"])
        lease["revision"] = revision
        lease["expires_epoch"] = expires
        return lease

    def _renew_lease_if_needed(self, lease: dict) -> dict:
        """Renewal checkpoint called immediately before gated writes.

        Ambiguity rule: after a renewal exception, a fresh read
        showing our owner is NOT proof of renewal - the PUT may
        have failed before committing, leaving the old expiry.
        Acceptance requires the fresh read to prove a safely valid
        lease (expiry inside the renewal window is never enough:
        remaining time must be at least the renewal window), which
        holds when the renewal demonstrably landed (expiry
        extended) or the pre-existing expiry is still safely
        valid. Otherwise the CAS renewal is retried exactly once
        against the freshly read revision; still-unproven after
        that fails closed. A CAS conflict at any point means
        ownership moved and also fails closed. No heartbeat
        thread exists, so renewal can never race release: release
        runs only after the guarded operation returns or raises.
        """
        operation = _gate_operation_label(lease.get("operation"))
        _ttl, renew_before = _gate_ttl_and_window(lease.get("kind"))
        verifications = 0
        while True:
            try:
                before = lease["expires_epoch"]
                renewed = self._renew_gate(lease)
                if renewed["expires_epoch"] != before:
                    print(
                        "Publication gate renewed "
                        f"(operation={operation}); lease extended.",
                        flush=True)
                return renewed
            except StateConflictError as exc:
                print(
                    "Publication gate ownership lost during renewal "
                    f"(operation={operation}); publication fenced.",
                    flush=True)
                raise StateRepositoryError(
                    "Publication gate ownership lost; renewal aborted "
                    "before further publication.") from exc
            except Exception as exc:  # ambiguous: verify by fresh read
                verifications += 1
                document, revision = self._read_gate()
                if document is None or document.get("owner") != lease["owner"]:
                    print(
                        "Publication gate ownership lost during renewal "
                        f"(operation={operation}); publication fenced.",
                        flush=True)
                    raise StateRepositoryError(
                        "Publication gate ownership lost; renewal aborted "
                        "before further publication.") from exc
                extended = document["expires_epoch"] > lease["expires_epoch"]
                lease["revision"] = revision
                lease["expires_epoch"] = document["expires_epoch"]
                if lease["expires_epoch"] - time.time() >= renew_before:
                    print(
                        "Publication gate renewal ambiguous; "
                        + ("extension verified" if extended
                           else "lease still safely valid")
                        + f" (operation={operation}).",
                        flush=True)
                    return lease
                if verifications >= 2:
                    print(
                        "Publication gate renewal unverified "
                        f"(operation={operation}); publication fenced.",
                        flush=True)
                    raise StateRepositoryError(
                        "Publication gate renewal could not be verified; "
                        "publication aborted before further writes.") from exc
                # The renewal demonstrably did not leave a safely
                # valid lease (PUT failed before committing, or
                # landed so long ago it is already back inside the
                # window). Loop once more: _renew_gate retries the
                # CAS against the freshly read revision adopted
                # above. Owner match alone was not accepted.

    def _assert_gate_owned(self, lease: dict) -> None:
        """Fail closed if the gate is no longer ours (lost/stolen/recovered)."""
        document, _revision = self._read_gate()
        if document is None or document.get("owner") != lease["owner"]:
            raise StateRepositoryError(
                "Publication gate ownership lost; operation aborted "
                "before any further deletion.")

    @contextlib.contextmanager
    def _publication_gate(self, kind: str, ttl_seconds: int,
                          operation: str = "unknown"):
        """Hold the publication gate across one commit (writer) or lease."""
        lease = self._acquire_gate(kind, ttl_seconds, operation)
        try:
            yield lease
        finally:
            self._release_gate(lease)

    @contextlib.contextmanager
    def publication_gate(self, kind: str, operation: str = "unknown"):
        """Public gate lease for multi-step upload-then-publish writers.

        Hold across ALL object uploads and the reference commit;
        pass the yielded lease to ``write_document(_gate_lease=...)``
        / ``save(_gate_lease=...)`` so nested publication validates
        ownership instead of re-acquiring.

        Guarantee boundary: the gate-check and each PUT are
        separate GitHub API operations and are NOT atomic across
        resources. Checkpoints sit immediately before their PUTs
        and every reference commit is additionally CAS-protected,
        so a holder paused at the worst moment can at most leave
        an unreferenced orphan object - never corrupted or
        replaced referenced state. See ``_publish_immutable_object``.
        """
        ttl = _GATE_GC_TTL_SECONDS if kind == "gc" else _GATE_WRITER_TTL_SECONDS
        with self._publication_gate(kind, ttl, operation) as lease:
            yield lease

    def recover_expired_publication_gate(self) -> bool:
        """Operator recovery for a crashed holder's expired gate.

        Fails closed while any unexpired gate is present. Only after
        the gate has expired AND an operator has confirmed the previous
        holder process is inactive may it be cleared; clearing makes
        the next acquisition CAS-clean. A merely paused (alive) holder
        must never be recovered this way — its per-operation ownership
        rechecks are the only fence, and recovery under a live
        collector reopens the deletion race.
        """
        document, revision = self._read_gate()
        if document is None or not document.get("owner"):
            return False
        if document["expires_epoch"] > time.time():
            raise StateRepositoryError(
                "Publication gate is still active; recovery refused. "
                "Confirm the holder is inactive and retry after expiry.")
        self.write_document(
            _GATE_DOCUMENT,
            {"owner": "", "kind": document.get("kind") or "gc",
             "expires_epoch": 0,
             "operation": _gate_operation_label(document.get("operation"))},
            expected_sha=revision)
        self.gate_release_unresolved = False
        return True

    def publication_gate_diagnostic(self) -> dict:
        """Read-only, secret-free gate/manifest metadata for operator logs.

        Decrypts in memory through the existing authenticated reads
        and reports only booleans, the allow-listed holder kind (or
        "empty"/"malformed"), expiry validity, and the manifest
        generation. The owner id, ciphertext, and document contents
        are never included, and nothing is written. This method
        never raises: an unreadable section reports readable=False
        so diagnostics degrade instead of masking the real failure.
        ``gate_expired`` is None only when a present owner has a
        malformed expiry (unknown), False when no owner is present.
        """
        diagnostic = {
            "gate_document_present": False,
            "gate_readable": False,
            "gate_owner_present": False,
            "gate_kind": "empty",
            "gate_operation": "unknown",
            "gate_expired": False,
            "gate_expiry_valid": False,
            "manifest_document_present": False,
            "manifest_readable": False,
            "manifest_generation": None,
        }
        try:
            document, _revision = self.read_document(_GATE_DOCUMENT)
            diagnostic["gate_readable"] = True
        except Exception:  # noqa: BLE001 - diagnostics must degrade, not fail
            document = None
        if document is not None:
            diagnostic["gate_document_present"] = True
            raw_owner = document.get("owner")
            kind = document.get("kind")
            expires = document.get("expires_epoch")
            owner_ok = isinstance(raw_owner, str)
            valid = bool(
                owner_ok
                and kind in ("writer", "gc", "")
                and _finite_expiry_number(expires)
            )
            diagnostic["gate_expiry_valid"] = valid
            diagnostic["gate_owner_present"] = bool(owner_ok and raw_owner)
            diagnostic["gate_operation"] = _gate_operation_label(
                document.get("operation"))
            if diagnostic["gate_owner_present"]:
                diagnostic["gate_kind"] = (
                    kind if kind in ("writer", "gc") else "malformed")
            elif raw_owner:
                diagnostic["gate_kind"] = "malformed"
            if diagnostic["gate_owner_present"] and valid:
                diagnostic["gate_expired"] = expires <= time.time()
            elif raw_owner and not valid:
                diagnostic["gate_expired"] = None
        try:
            current = self._read_file(self._manifest_path)
            diagnostic["manifest_readable"] = True
        except Exception:  # noqa: BLE001 - diagnostics must degrade, not fail
            current = None
        if current is not None:
            diagnostic["manifest_document_present"] = True
            try:
                diagnostic["manifest_generation"] = self._parse_manifest(
                    current[0])["generation"]
            except Exception:  # noqa: BLE001 - present but unparseable
                diagnostic["manifest_readable"] = False
        return diagnostic

    def garbage_collect(self, referenced_ids, *, dry_run: bool = True) -> dict:
        """Delete objects not in ``referenced_ids`` (dry-run by default).

        Fails closed: any listing or validation error aborts before
        anything is deleted. Callers must supply every live reference
        (snapshot manifest, coordinator documents, migration manifests);
        this method never deletes a referenced object. A CAS conflict
        during an individual delete (concurrent rewrite) keeps that
        object rather than failing the whole collection.

        Destructive runs hold the publication gate exclusively across
        reference resolution, listing, and deletion: writers cannot
        publish new references meanwhile (they defer with
        StateConflictError), so candidates cannot become referenced
        between listing and deletion. ``referenced_ids`` may be a set
        or a zero-argument callable; a callable is evaluated only
        after the gate is held, so the reference set is computed
        inside the same exclusion. Ownership is re-validated before
        every delete; losing it aborts before further deletion.
        Operationally, run destructive GC with the worker stopped —
        a collector crash leaves an expired gate that only explicit
        operator recovery (``recover_expired_publication_gate`` after
        confirming the collector is inactive) can clear. Dry runs
        take no gate and publish nothing.
        """

        def _validated(refs) -> set:
            validated = set()
            for object_id in refs:
                if not isinstance(object_id, str) \
                        or not re.fullmatch(r"[0-9a-f]{64}", object_id):
                    raise StateRepositoryError(
                        "Invalid referenced state object identifier.")
                validated.add(object_id)
            return validated

        if dry_run:
            referenced = _validated(
                referenced_ids() if callable(referenced_ids) else referenced_ids)
            listed = self.list_objects()
            return {
                "dry_run": True,
                "candidates": sorted(set(listed) - referenced),
                "deleted": [],
                "kept": sorted(set(listed) & referenced),
            }
        with self._publication_gate(
                "gc", _GATE_GC_TTL_SECONDS, "garbage_collection") as lease:
            referenced = _validated(
                referenced_ids() if callable(referenced_ids) else referenced_ids)
            listed = self.list_objects()
            candidates = sorted(set(listed) - referenced)
            deleted = []
            for object_id in candidates:
                self._assert_gate_owned(lease)
                lease = self._renew_lease_if_needed(lease)
                try:
                    self.delete_object(object_id)
                    deleted.append(object_id)
                except StateConflictError:
                    continue
            return {
                "dry_run": False,
                "candidates": candidates,
                "deleted": deleted,
                "kept": sorted(set(listed) & referenced),
            }

    def save(self, snapshot: bytes, *, _gate_lease: dict | None = None) -> SnapshotInfo:
        """Encrypt and publish an immutable object, then advance the manifest.

        Manifest compare-and-swap conflicts (a concurrent writer advanced
        the generation first) are retried a bounded number of times with a
        freshly authenticated manifest; authentication or integrity
        failures are never retried.
        """
        if not isinstance(snapshot, bytes) or not snapshot:
            raise ValueError("Snapshot must be non-empty bytes.")
        for attempt in range(3):
            try:
                return self._save_attempt(snapshot, _gate_lease=_gate_lease)
            except StateConflictError:
                if attempt == 2:
                    raise
        raise StateRepositoryError("State manifest changed repeatedly during save.")

    def _save_attempt(self, snapshot: bytes,
                      _gate_lease: dict | None = None) -> SnapshotInfo:
        if len(snapshot) > _MAX_SNAPSHOT_BYTES:
            raise ValueError("Snapshot exceeds the configured size limit.")
        self._ensure_private_repository()
        current = self._read_file(self._manifest_path)
        generation = 0
        previous_sha = None
        if current is not None:
            # Validate and authenticate the current snapshot before replacing it.
            # A malformed or damaged manifest must never be overwritten by save().
            existing_plaintext, existing_info = self._load_manifest(current)
            if existing_plaintext == snapshot:
                return existing_info
            prior_manifest = self._parse_manifest(current[0])
            generation = prior_manifest["generation"]
            previous_sha = current[1]
        ciphertext = self._fernet.encrypt(snapshot)
        if len(ciphertext) > 900 * 1024:
            raise ValueError("Encrypted snapshot exceeds the GitHub Contents API read limit.")
        digest = hashlib.sha256(ciphertext).hexdigest()
        object_path = "state/objects/" + digest + ".fernet"
        manifest = {
            "schema_version": 1,
            "generation": generation + 1,
            "object": object_path,
            "ciphertext_sha256": digest,
            "plaintext_bytes": len(snapshot),
        }
        payload = {
            "message": "Advance encrypted state manifest to generation " + str(generation + 1),
            "content": base64.b64encode(
                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
            ).decode(),
            "branch": self.branch,
        }
        if previous_sha:
            payload["sha"] = previous_sha
        # Object upload AND manifest advance are one critical section:
        # the gate is held from before the upload until after the
        # reference-committing PUT, so GC can never observe (and
        # delete) the fresh object in the upload-to-reference gap.
        if _gate_lease is not None:
            self._publish_immutable_object(
                object_path, ciphertext, digest, _gate_lease=_gate_lease)
            # Reference-committing checkpoint: ownership asserted
            # and lease renewed (if inside the window) immediately
            # before the manifest PUT - catching ownership loss
            # and expiry that occurred during the object upload.
            # The manifest PUT additionally carries previous_sha
            # as its CAS revision, so a manifest advanced by a
            # successor in the remaining check-to-PUT gap still
            # conflicts instead of being overwritten.
            self._assert_gate_owned(_gate_lease)
            self._renew_lease_if_needed(_gate_lease)
            self._request("PUT", self._manifest_path, payload)
        else:
            with self._publication_gate(
                    "writer", _GATE_WRITER_TTL_SECONDS) as lease:
                self._publish_immutable_object(
                    object_path, ciphertext, digest, _gate_lease=lease)
                self._assert_gate_owned(lease)
                self._renew_lease_if_needed(lease)
                self._request("PUT", self._manifest_path, payload)
        return SnapshotInfo(digest, digest, len(snapshot), generation + 1)

    def load(self):
        """Load and authenticate the snapshot referenced by the current manifest."""
        self._ensure_private_repository()
        current = self._read_file(self._manifest_path)
        if current is None:
            return None
        return self._load_manifest(current)

    def _document_path(self, name) -> str:
        if not isinstance(name, str) or not _DOCUMENT_NAME_RE.fullmatch(name):
            raise StateRepositoryError("Invalid encrypted state document name.")
        return "state/docs/" + name + ".json.enc"

    def _decrypt_document(self, ciphertext: bytes) -> dict:
        try:
            raw = self._fernet.decrypt(ciphertext)
        except InvalidToken:
            raise StateRepositoryError(
                "Encrypted state document authentication failed."
            ) from None
        if not raw or len(raw) > _MAX_DOCUMENT_BYTES:
            raise StateRepositoryError("Encrypted state document exceeds its size limit.")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateRepositoryError("Encrypted state document is malformed.") from exc
        if not isinstance(document, dict):
            raise StateRepositoryError("Encrypted state document is malformed.")
        return document

    def read_document(self, name: str):
        """Read one encrypted JSON document and its blob revision.

        Returns ``(document, blob_sha)`` or ``(None, None)`` when absent.
        The revision is the compare-and-swap handle for ``write_document``.
        """
        path = self._document_path(name)
        self._ensure_private_repository()
        stored = self._read_file(path)
        if stored is None:
            return None, None
        return self._decrypt_document(stored[0]), stored[1]

    def write_document(self, name: str, document: dict, *,
                       expected_sha: str | None = None,
                       _gate_lease: dict | None = None) -> str:
        """Create or compare-and-swap one encrypted JSON document.

        With ``expected_sha=None`` the document must not already exist.
        With a revision from ``read_document`` the write succeeds only if
        that revision is still current; otherwise ``StateConflictError``
        is raised and nothing is overwritten. The committed document is
        read back and authenticated before the new revision is returned.
        """
        path = self._document_path(name)
        if not isinstance(document, dict):
            raise StateRepositoryError("Encrypted state document must be a JSON object.")
        try:
            raw = json.dumps(document, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise StateRepositoryError(
                "Encrypted state document is not JSON serializable."
            ) from exc
        if not raw or len(raw) > _MAX_DOCUMENT_BYTES:
            raise StateRepositoryError("Encrypted state document exceeds its size limit.")
        self._ensure_private_repository()
        if name == _GATE_DOCUMENT:
            return self._put_document(path, name, document, expected_sha)
        if _gate_lease is not None:
            # Caller holds the gate across upload+commit: validate
            # ownership (and renew inside the window), never
            # recursively acquire.
            self._assert_gate_owned(_gate_lease)
            self._renew_lease_if_needed(_gate_lease)
            return self._put_document(path, name, document, expected_sha)
        # Hold the publication gate across the whole commit (PUT +
        # authenticated read-back): GC acquires the same gate
        # exclusively, so a reference can never become visible while a
        # collector is listing/deleting — the pre-check race this
        # replaces allowed exactly that pause-then-publish window.
        with self._publication_gate("writer", _GATE_WRITER_TTL_SECONDS):
            return self._put_document(path, name, document, expected_sha)

    def _put_document(self, path, name, document, expected_sha) -> str:
        ciphertext = self._fernet.encrypt(
            json.dumps(document, sort_keys=True,
                       separators=(",", ":")).encode("utf-8"))
        payload = {
            "message": "Write encrypted state document " + name,
            "content": base64.b64encode(ciphertext).decode("ascii"),
            "branch": self.branch,
        }
        if expected_sha:
            payload["sha"] = expected_sha
        self._request("PUT", path, payload)
        stored = self._read_file(path)
        if stored is None:
            raise StateRepositoryError(
                "Encrypted state document read-back is missing after publication."
            )
        if self._decrypt_document(stored[0]) != document:
            raise StateRepositoryError(
                "Encrypted state document read-back does not match the committed document."
            )
        return stored[1]
