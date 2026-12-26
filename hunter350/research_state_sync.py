"""Bounded compression envelope for encrypted long-term research-memory backups."""
from __future__ import annotations

import zlib

MAX_REMOTE_RESTORE_BYTES = 256 * 1024 * 1024
_MAGIC = b"H350Z1\0"


class RemoteSnapshotError(ValueError):
    """A compressed remote research snapshot is malformed or oversized."""


def encode_remote_snapshot(raw: bytes) -> bytes:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_REMOTE_RESTORE_BYTES:
        raise RemoteSnapshotError("Research snapshot is empty or exceeds the remote backup limit.")
    return _MAGIC + zlib.compress(raw, level=6)


def decode_remote_snapshot(payload: bytes) -> bytes:
    if not isinstance(payload, bytes) or not payload.startswith(_MAGIC):
        raise RemoteSnapshotError("Remote research snapshot envelope is invalid.")
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(payload[len(_MAGIC):], MAX_REMOTE_RESTORE_BYTES + 1)
        if len(raw) > MAX_REMOTE_RESTORE_BYTES or decoder.unconsumed_tail:
            raise RemoteSnapshotError("Remote research snapshot exceeds the restore limit.")
        raw += decoder.flush()
    except zlib.error:
        raise RemoteSnapshotError("Remote research snapshot compression is corrupt.") from None
    if len(raw) > MAX_REMOTE_RESTORE_BYTES or not decoder.eof or decoder.unused_data:
        raise RemoteSnapshotError("Remote research snapshot is truncated, oversized, or has trailing data.")
    return raw
