"""Stage a bounded encrypted snapshot of local research and SQLite state.

This is a migration rehearsal/export primitive. It does not switch the live
worker to remote authority or delete local state; cutover requires parity and
restart verification in a separate change.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
from pathlib import Path

from . import github_state_store

MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
CHUNK_BYTES = github_state_store.MAX_PLAINTEXT_BYTES
MAX_CHUNKS = MAX_SNAPSHOT_BYTES // CHUNK_BYTES


class StateMigrationError(RuntimeError):
    """A local state snapshot could not be staged safely."""


def _stage_file(path: Path, label: str) -> dict:
    if not path.is_file():
        raise StateMigrationError(f"{label} snapshot source is unavailable.")
    total = 0
    digest = hashlib.sha256()
    chunks = []
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SNAPSHOT_BYTES or len(chunks) >= MAX_CHUNKS:
                raise StateMigrationError(f"{label} snapshot exceeds the migration byte limit.")
            digest.update(chunk)
            stored = github_state_store.put_object(chunk, namespace="snapshots")
            chunks.append({
                "object_id": stored.object_id,
                "bytes": len(chunk),
                "ciphertext_bytes": stored.ciphertext_bytes,
            })
    return {
        "kind": label,
        "sha256": digest.hexdigest(),
        "bytes": total,
        "chunk_bytes": CHUNK_BYTES,
        "chunks": chunks,
    }


def stage_local_state_snapshot(research_path: str | os.PathLike[str],
                               knowledge_path: str | os.PathLike[str] | None = None,
                               *, manifest_name: str = "migration") -> dict:
    """Upload encrypted, content-addressed chunks and CAS a compact snapshot manifest.

    The SQLite database is copied with SQLite's backup API before chunking, so
    the staged file is a consistent database image. Original files are untouched.
    """
    research = Path(research_path)
    if not research.is_file():
        raise StateMigrationError("Research snapshot source is unavailable.")
    with tempfile.TemporaryDirectory(prefix="hunter350-state-export-") as temp:
        stable_research = Path(temp) / "research.json"
        with research.open("rb") as source, stable_research.open("wb") as target:
            remaining = MAX_SNAPSHOT_BYTES + 1
            while remaining:
                chunk = source.read(min(CHUNK_BYTES, remaining))
                if not chunk:
                    break
                target.write(chunk)
                remaining -= len(chunk)
            if remaining == 0 and source.read(1):
                raise StateMigrationError("Research snapshot exceeds the migration byte limit.")
            target.flush()
            os.fsync(target.fileno())
        research_entry = _stage_file(stable_research, "research-state")
        entries = [research_entry]

        if knowledge_path is not None:
            source_path = Path(knowledge_path)
            if source_path.exists():
                stable_db = Path(temp) / "knowledge.sqlite3"
                try:
                    source_db = sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True)
                    target_db = sqlite3.connect(stable_db)
                    try:
                        source_db.backup(target_db, pages=256)
                    finally:
                        target_db.close()
                        source_db.close()
                    entries.append(_stage_file(stable_db, "knowledge-ledger"))
                except sqlite3.Error as exc:
                    raise StateMigrationError(
                        f"Knowledge database snapshot failed ({type(exc).__name__})."
                    ) from None

    snapshot_digest = hashlib.sha256(
        "|".join(f"{entry['kind']}:{entry['sha256']}:{entry['bytes']}" for entry in entries).encode()
    ).hexdigest()
    current, current_sha = github_state_store.read_manifest(manifest_name)
    if current and current.get("latest", {}).get("snapshot_digest") == snapshot_digest:
        return {"status": "ALREADY_STAGED", "snapshot_digest": snapshot_digest,
                "manifest_revision": current_sha, "objects": sum(len(x["chunks"]) for x in entries)}
    history = list(current.get("history", [])) if isinstance(current, dict) else []
    sequence = int(current.get("sequence", 0)) + 1 if isinstance(current, dict) else 1
    latest = {
        "sequence": sequence,
        "snapshot_digest": snapshot_digest,
        "sources": entries,
    }
    updated = {
        "schema_version": 1,
        "sequence": sequence,
        "latest": latest,
        "history": (history + [latest])[-8:],
    }
    revision = github_state_store.compare_and_swap_manifest(
        updated, expected_blob_sha=current_sha, name=manifest_name
    )
    return {
        "status": "STAGED",
        "snapshot_digest": snapshot_digest,
        "manifest_revision": revision,
        "objects": sum(len(entry["chunks"]) for entry in entries),
        "source_bytes": sum(entry["bytes"] for entry in entries),
    }
