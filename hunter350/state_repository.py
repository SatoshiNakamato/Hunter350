"""Opt-in encrypted immutable snapshots in a private GitHub repository."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_MAX_SNAPSHOT_BYTES = 700 * 1024
_MAX_MANIFEST_BYTES = 64 * 1024


class StateRepositoryError(RuntimeError):
    """Raised when remote state cannot be safely read or written."""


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
        repo_parts = self.repository.split("/")
        if (not _REPO_RE.fullmatch(self.repository) or len(repo_parts) != 2
                or any(part in {"", ".", ".."} for part in repo_parts)
                or any(part.startswith(".") or part.endswith(".") for part in repo_parts)):
            raise StateRepositoryError("A valid owner/repository state target is required.")
        if not self.token.strip():
            raise StateRepositoryError("HUNTER350_STATE_GITHUB_TOKEN is not configured.")
        if not self.branch or "/" in self.branch or self.branch in {".", ".."}:
            raise StateRepositoryError("Invalid state repository branch.")
        try:
            from cryptography.fernet import Fernet
            self._fernet = Fernet(key.encode("ascii"))
        except Exception as exc:
            raise StateRepositoryError("A valid dedicated state encryption key is required.") from exc
        self._base = "https://api.github.com/repos/" + self.repository + "/contents"
        self._manifest_path = "state/manifest.json"

    def _url_transport(self, method: str, url: str, headers: dict, body: bytes | None):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
                or parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443) or not parsed.path.startswith("/repos/")):
            raise StateRepositoryError("Refusing a non-GitHub or non-HTTPS state repository URL.")
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            # nosec B310: the exact HTTPS GitHub API origin is allowlisted above.
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except (OSError, TimeoutError) as exc:
            raise StateRepositoryError("State repository network request failed.") from exc

    def _request(self, method: str, path: str, payload: dict | None = None):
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
        status, raw = self._transport(method, self._base + "/" + path, headers, body)
        if status == 404 and method == "GET":
            return None
        if status in (409, 422):
            raise StateRepositoryError("State manifest changed concurrently; retry from the latest version.")
        if status not in (200, 201):
            raise StateRepositoryError("State repository request failed (HTTP " + str(status) + ").")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateRepositoryError("State repository returned an invalid response.") from exc

    def _read_file(self, path: str):
        result = self._request("GET", path + "?ref=" + self.branch)
        if result is None:
            return None
        try:
            return base64.b64decode(result["content"]), str(result["sha"])
        except (KeyError, TypeError, ValueError) as exc:
            raise StateRepositoryError("State repository file metadata is invalid.") from exc

    def save(self, snapshot: bytes) -> SnapshotInfo:
        """Encrypt and publish an immutable object, then advance the manifest."""
        if not isinstance(snapshot, bytes) or not snapshot:
            raise ValueError("Snapshot must be non-empty bytes.")
        if len(snapshot) > _MAX_SNAPSHOT_BYTES:
            raise ValueError("Snapshot exceeds the configured size limit.")
        ciphertext = self._fernet.encrypt(snapshot)
        if len(ciphertext) > 900 * 1024:
            raise ValueError("Encrypted snapshot exceeds the GitHub Contents API read limit.")
        digest = hashlib.sha256(ciphertext).hexdigest()
        object_path = "state/objects/" + digest + ".fernet"
        self._request("PUT", object_path, {
            "message": "Store encrypted state object " + digest[:16],
            "content": base64.b64encode(ciphertext).decode("ascii"),
            "branch": self.branch,
        })
        current = self._read_file(self._manifest_path)
        previous_sha = current[1] if current else None
        generation = 0
        if current:
            try:
                prior = json.loads(current[0].decode("utf-8"))
                generation = int(prior["generation"])
                if generation < 1:
                    raise ValueError("generation")
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                raise StateRepositoryError("Existing state manifest is invalid; refusing to overwrite it.") from exc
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
        self._request("PUT", self._manifest_path, payload)
        return SnapshotInfo(digest, digest, len(snapshot), generation + 1)

    def load(self):
        """Load and authenticate the snapshot referenced by the current manifest."""
        current = self._read_file(self._manifest_path)
        if current is None:
            return None
        if len(current[0]) > _MAX_MANIFEST_BYTES:
            raise StateRepositoryError("State manifest exceeds the configured size limit.")
        try:
            manifest = json.loads(current[0].decode("utf-8"))
            generation, object_path = int(manifest["generation"]), str(manifest["object"])
            digest, size = str(manifest["ciphertext_sha256"]), int(manifest["plaintext_bytes"])
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise StateRepositoryError("State manifest is invalid.") from exc
        if (manifest.get("schema_version") != 1 or generation < 1
                or not re.fullmatch(r"state/objects/[0-9a-f]{64}\.fernet", object_path)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or object_path != "state/objects/" + digest + ".fernet"
                or not 0 < size <= _MAX_SNAPSHOT_BYTES):
            raise StateRepositoryError("State manifest failed validation.")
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
        return plaintext, SnapshotInfo(digest, digest, size, generation)
