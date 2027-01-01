"""Encrypted, bounded object storage using a dedicated private GitHub repository.

Actions artifacts are temporary transport. This module stores durable encrypted
objects in a separate private repository and never stores plaintext sensitive data.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

API = "https://api.github.com"
SOURCE_REPOSITORY = "SatoshiNakamato/Hunter350"
MAX_PLAINTEXT_BYTES = 512_000
MAX_CIPHERTEXT_BYTES = 750_000
MAX_RESPONSE_BYTES = 1_000_000
_OBJECT_ID = re.compile(r"^[a-f0-9]{64}$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubStateStoreError(RuntimeError):
    """Safe failure at the encrypted GitHub state-store boundary."""


class ManifestConflict(GitHubStateStoreError):
    """Manifest changed since the caller's last read; reload and reconcile."""


@dataclass(frozen=True)
class StoredObject:
    object_id: str
    path: str
    ciphertext_bytes: int


def _configuration() -> tuple[str, str, Fernet]:
    token = os.getenv("HUNTER350_STATE_GITHUB_TOKEN", "").strip()
    repository = os.getenv("HUNTER350_STATE_REPOSITORY", "").strip()
    key = os.getenv("HUNTER350_HEAVY_RESULT_KEY", "").strip().encode("ascii", "ignore")
    if not token or not repository or not key:
        raise GitHubStateStoreError("GitHub durable storage is not configured; set a state-repository-scoped token.")
    if not _REPOSITORY.fullmatch(repository) or repository.lower() == SOURCE_REPOSITORY.lower():
        raise GitHubStateStoreError("Durable storage must use a separate private repository.")
    try:
        cipher = Fernet(key)
    except (ValueError, TypeError):
        raise GitHubStateStoreError("Durable storage encryption key is invalid.") from None
    return token, repository, cipher


def _request(method: str, path: str, token: str, payload: dict | None = None) -> dict:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        API + path, data=body, method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            **({"Content-Type": "application/json"} if body is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # nosec B310: fixed api.github.com HTTPS origin; repository/path are validated.
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GitHubStateStoreError("GitHub storage response exceeded byte limit.")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise FileNotFoundError(path) from None
        if exc.code in {409, 422}:
            raise ManifestConflict("GitHub storage revision conflict; reload before retrying.") from None
        raise GitHubStateStoreError(f"GitHub storage request failed (HTTP {exc.code}).") from None
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        if isinstance(exc, GitHubStateStoreError):
            raise
        raise GitHubStateStoreError(f"GitHub storage request failed ({type(exc).__name__}).") from None


def _content_path(repository: str, path: str) -> str:
    parts = path.split("/")
    if not parts or any(not part or part in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) for part in parts):
        raise GitHubStateStoreError("Invalid durable object path.")
    return f"/repos/{repository}/contents/" + urllib.parse.quote(path, safe="/")


def _read_ciphertext(repository: str, path: str, token: str) -> tuple[bytes, str]:
    result = _request("GET", _content_path(repository, path), token)
    if result.get("encoding") != "base64" or not isinstance(result.get("content"), str):
        raise GitHubStateStoreError("GitHub object encoding is invalid.")
    try:
        ciphertext = base64.b64decode(result["content"], validate=False)
    except (ValueError, TypeError):
        raise GitHubStateStoreError("GitHub object encoding is malformed.") from None
    if not ciphertext or len(ciphertext) > MAX_CIPHERTEXT_BYTES:
        raise GitHubStateStoreError("GitHub encrypted object exceeds byte limit.")
    return ciphertext, str(result.get("sha") or "")


def put_object(payload: bytes, *, namespace: str = "objects") -> StoredObject:
    """Encrypt and write one immutable content-addressed object."""
    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_PLAINTEXT_BYTES:
        raise GitHubStateStoreError("Durable object payload is empty or exceeds byte limit.")
    token, repository, cipher = _configuration()
    object_id = hashlib.sha256(payload).hexdigest()
    ciphertext = cipher.encrypt(payload)
    if len(ciphertext) > MAX_CIPHERTEXT_BYTES:
        raise GitHubStateStoreError("Encrypted durable object exceeds byte limit.")
    path = f"{namespace}/{object_id[:2]}/{object_id}.enc"
    api_path = _content_path(repository, path)
    request_payload = {
        "message": f"store encrypted object {object_id[:12]}",
        "content": base64.b64encode(ciphertext).decode("ascii"),
    }
    try:
        _request("PUT", api_path, token, request_payload)
    except ManifestConflict:
        # An existing path is acceptable only when its authenticated content matches.
        pass
    existing, _ = _read_ciphertext(repository, path, token)
    try:
        clear = cipher.decrypt(existing)
    except InvalidToken:
        raise GitHubStateStoreError("Stored immutable object failed authentication.") from None
    if hashlib.sha256(clear).hexdigest() != object_id or clear != payload:
        raise GitHubStateStoreError("Stored immutable object failed read-back verification.")
    return StoredObject(object_id, path, len(existing))


def get_object(object_id: str, *, namespace: str = "objects") -> bytes:
    """Fetch, authenticate, decrypt and hash-check one bounded object."""
    if not isinstance(object_id, str) or not _OBJECT_ID.fullmatch(object_id):
        raise GitHubStateStoreError("Invalid durable object identifier.")
    token, repository, cipher = _configuration()
    path = f"{namespace}/{object_id[:2]}/{object_id}.enc"
    ciphertext, _ = _read_ciphertext(repository, path, token)
    try:
        clear = cipher.decrypt(ciphertext)
    except InvalidToken:
        raise GitHubStateStoreError("Durable object authentication failed.") from None
    if len(clear) > MAX_PLAINTEXT_BYTES or hashlib.sha256(clear).hexdigest() != object_id:
        raise GitHubStateStoreError("Durable object integrity check failed.")
    return clear


def read_manifest(name: str = "state") -> tuple[dict[str, Any] | None, str | None]:
    """Read the encrypted manifest and return its Git blob SHA for compare-and-swap."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", name or ""):
        raise GitHubStateStoreError("Invalid manifest name.")
    token, repository, cipher = _configuration()
    path = f"manifests/{name}.json.enc"
    try:
        ciphertext, blob_sha = _read_ciphertext(repository, path, token)
    except FileNotFoundError:
        return None, None
    try:
        clear = cipher.decrypt(ciphertext)
        manifest = json.loads(clear)
    except (InvalidToken, ValueError, TypeError):
        raise GitHubStateStoreError("Durable manifest authentication or JSON validation failed.") from None
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise GitHubStateStoreError("Durable manifest schema is invalid.")
    return manifest, blob_sha


def compare_and_swap_manifest(manifest: dict[str, Any], *, expected_blob_sha: str | None,
                              name: str = "state") -> str:
    """Write encrypted manifest only against the exact revision previously read."""
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise GitHubStateStoreError("Manifest must be a version-1 object.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", name or ""):
        raise GitHubStateStoreError("Invalid manifest name.")
    raw = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw) > 256_000:
        raise GitHubStateStoreError("Manifest exceeds byte limit.")
    token, repository, cipher = _configuration()
    path = f"manifests/{name}.json.enc"
    api_path = _content_path(repository, path)
    current_sha = None
    try:
        _, current_sha = _read_ciphertext(repository, path, token)
    except FileNotFoundError:
        pass
    if current_sha != expected_blob_sha:
        raise ManifestConflict("Manifest head changed; reload and merge before writing.")
    ciphertext = cipher.encrypt(raw)
    if len(ciphertext) > MAX_CIPHERTEXT_BYTES:
        raise GitHubStateStoreError("Encrypted manifest exceeds byte limit.")
    payload = {
        "message": "update encrypted Hunter350 state manifest",
        "content": base64.b64encode(ciphertext).decode("ascii"),
    }
    if current_sha:
        payload["sha"] = current_sha
    result = _request("PUT", api_path, token, payload)
    new_sha = result.get("content", {}).get("sha")
    if not isinstance(new_sha, str) or not new_sha:
        raise GitHubStateStoreError("GitHub did not confirm the manifest revision.")
    stored, verified_sha = _read_ciphertext(repository, path, token)
    if verified_sha != new_sha:
        raise GitHubStateStoreError("Manifest read-back revision did not match the write.")
    try:
        verified = cipher.decrypt(stored)
    except InvalidToken:
        raise GitHubStateStoreError("Manifest read-back authentication failed.") from None
    if verified != raw:
        raise GitHubStateStoreError("Manifest read-back content did not match the write.")
    return new_sha
