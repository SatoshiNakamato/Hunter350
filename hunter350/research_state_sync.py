"""Chunked, bounded compression envelope for encrypted research-memory backups."""
from __future__ import annotations

import contextlib
import hashlib
import json
import zlib

MAX_REMOTE_RESTORE_BYTES = 8 * 1024 * 1024
CHUNK_BYTES = 512 * 1024
MAX_COMPRESSED_BYTES = MAX_REMOTE_RESTORE_BYTES + 64 * 1024
MAX_CHUNKS = (MAX_COMPRESSED_BYTES + CHUNK_BYTES - 1) // CHUNK_BYTES
_MAGIC = b"H350Z1\0"
_CHUNK_MAGIC = b"H350C1\0"


class RemoteSnapshotError(ValueError):
    """A compressed remote research snapshot is malformed or oversized."""


def encode_remote_snapshot(raw: bytes) -> bytes:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_REMOTE_RESTORE_BYTES:
        raise RemoteSnapshotError("Research snapshot is empty or exceeds the 8 MiB remote backup limit.")
    return _MAGIC + zlib.compress(raw, level=6)


def decode_remote_snapshot(store, payload: bytes) -> bytes:
    if not isinstance(payload, bytes):
        raise RemoteSnapshotError("Remote research snapshot envelope is invalid.")
    if payload.startswith(_CHUNK_MAGIC):
        try:
            descriptor = json.loads(payload[len(_CHUNK_MAGIC):].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RemoteSnapshotError("Remote chunk manifest is malformed.") from None
        if (not isinstance(descriptor, dict)
                or set(descriptor) != {"schema_version", "raw_bytes", "compressed_bytes", "compressed_sha256", "chunks"}
                or type(descriptor["schema_version"]) is not int or descriptor["schema_version"] != 1
                or type(descriptor["raw_bytes"]) is not int
                or not 0 < descriptor["raw_bytes"] <= MAX_REMOTE_RESTORE_BYTES
                or type(descriptor["compressed_bytes"]) is not int
                or not 0 < descriptor["compressed_bytes"] <= MAX_COMPRESSED_BYTES
                or not isinstance(descriptor["compressed_sha256"], str)
                or len(descriptor["compressed_sha256"]) != 64
                or any(c not in "0123456789abcdef" for c in descriptor["compressed_sha256"])
                or not isinstance(descriptor["chunks"], list)
                or not 1 <= len(descriptor["chunks"]) <= MAX_CHUNKS + 1
                or any(not isinstance(item, str) or len(item) != 64
                       or any(c not in "0123456789abcdef" for c in item)
                       for item in descriptor["chunks"])):
            raise RemoteSnapshotError("Remote chunk manifest failed validation.")
        compressed_parts = [store.get_object(item) for item in descriptor["chunks"]]
        if any(len(part) > CHUNK_BYTES for part in compressed_parts):
            raise RemoteSnapshotError("Remote research chunk exceeds its byte limit.")
        compressed = b"".join(compressed_parts)
        if (len(compressed) != descriptor["compressed_bytes"]
                or hashlib.sha256(compressed).hexdigest() != descriptor["compressed_sha256"]):
            raise RemoteSnapshotError("Remote research chunks failed integrity verification.")
        expected_size = descriptor["raw_bytes"]
    elif payload.startswith(_MAGIC):
        compressed = payload[len(_MAGIC):]
        expected_size = None
    else:
        raise RemoteSnapshotError("Remote research snapshot envelope is invalid.")

    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(compressed, MAX_REMOTE_RESTORE_BYTES + 1)
        if len(raw) > MAX_REMOTE_RESTORE_BYTES or decoder.unconsumed_tail:
            raise RemoteSnapshotError("Remote research snapshot exceeds the restore limit.")
        raw += decoder.flush()
    except zlib.error:
        raise RemoteSnapshotError("Remote research snapshot compression is corrupt.") from None
    if (len(raw) > MAX_REMOTE_RESTORE_BYTES or not decoder.eof or decoder.unused_data
            or (expected_size is not None and len(raw) != expected_size)):
        raise RemoteSnapshotError("Remote research snapshot is truncated, oversized, or has trailing data.")
    return raw


def _tag_snapshot_stage(exc: BaseException, stage: str) -> None:
    """Record which publication phase failed, without masking it."""
    try:
        if getattr(exc, "h350_stage", None) is None:
            exc.h350_stage = stage
    except Exception:  # noqa: BLE001 - tagging must never mask the real failure
        pass


def snapshot_failure_class(exc: BaseException) -> str:
    """Bounded, secret-free classification of a snapshot publish failure.

    Returns one of a small fixed label set so operator logs can say
    WHICH phase failed — gate acquisition (and whether the holder
    merely expired, which only operator recovery may clear), chunk
    upload/manifest publication, or read-back verification — instead
    of mislabeling every failure as a read-back failure. Labels are
    derived only from the internal stage tag and the sanitized
    gate attributes; no exception text is copied.
    """
    from .state_repository import StateConflictError

    stage = getattr(exc, "h350_stage", None)
    if stage == "gate_acquire":
        kind = getattr(exc, "gate_kind", None)
        if kind not in ("writer", "gc"):
            kind = "unknown"
        if getattr(exc, "gate_expired", None) is True:
            return f"gate_expired_{kind}"
        if getattr(exc, "gate_kind", None) in ("writer", "gc", "unknown"):
            return f"gate_held_{kind}"
        return "gate_acquire"
    if stage == "publish":
        return "publish_conflict" if isinstance(exc, StateConflictError) else "publish"
    if stage == "readback_verify":
        return "readback_verify"
    return "unknown"


def save_remote_snapshot(store, raw: bytes, *, _gate_lease=None):
    """Store compressed research memory as immutable encrypted chunks plus a manifest.

    ``_gate_lease`` is for callers that already hold the writer gate across
    a larger operator-verified critical section (publication-gate recovery);
    the caller retains responsibility for releasing that lease.
    """
    envelope = encode_remote_snapshot(raw)
    compressed = envelope[len(_MAGIC):]
    if len(compressed) > MAX_COMPRESSED_BYTES:
        raise RemoteSnapshotError("Compressed research snapshot exceeds the remote byte limit.")
    # Upload-to-reference is one critical section: hold the
    # publication gate from the first chunk upload until the manifest
    # save that references every chunk, so GC cannot delete a fresh
    # chunk as an orphan mid-sync.
    stage = "gate_acquire"
    try:
        gate_context = (
            contextlib.nullcontext(_gate_lease)
            if _gate_lease is not None
            else store.publication_gate(
                "writer", operation="research_memory_backup")
        )
        with gate_context as gate_lease:
            stage = "publish"
            chunks = [
                store.put_object(
                    compressed[offset:offset + CHUNK_BYTES],
                    _gate_lease=gate_lease)
                for offset in range(0, len(compressed), CHUNK_BYTES)
            ]
            if not chunks or len(chunks) > MAX_CHUNKS + 1:
                raise RemoteSnapshotError("Compressed research snapshot exceeds the chunk-count limit.")
            descriptor = {
                "schema_version": 1,
                "raw_bytes": len(raw),
                "compressed_bytes": len(compressed),
                "compressed_sha256": hashlib.sha256(compressed).hexdigest(),
                "chunks": chunks,
            }
            manifest_payload = _CHUNK_MAGIC + json.dumps(
                descriptor, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            info = store.save(manifest_payload, _gate_lease=gate_lease)
    except Exception as exc:
        _tag_snapshot_stage(exc, stage)
        raise
    # A successful Contents API write is not proof that the committed object can
    # be read back, decrypted, decompressed, and reconstructed byte-for-byte.
    # Verify the committed manifest and every encrypted chunk before reporting
    # this backup as complete.
    stage = "readback_verify"
    try:
        loaded = store.load()
        if loaded is None:
            raise RemoteSnapshotError("Remote research backup manifest is missing after publication.")
        restored = decode_remote_snapshot(store, loaded[0])
        if restored != raw:
            raise RemoteSnapshotError("Remote research backup read-back does not match the Northflank snapshot.")
    except Exception as exc:
        _tag_snapshot_stage(exc, stage)
        raise
    return info
