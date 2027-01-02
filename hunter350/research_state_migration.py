"""Stage, verify, and restore local research state via the canonical store.

Reconciled replacement for the PR #268 staging utility: chunks and the
snapshot manifest now live in the existing encrypted
``GitHubEncryptedStateStore`` (``HUNTER350_STATE_ENCRYPTION_KEY``,
content-addressed ``put_object`` chunks, CAS document manifest) instead
of PR #268's duplicate store. Staging is non-destructive: source files
are copied (SQLite via the backup API for a consistent image) and never
modified, so rollback is simply "keep using local state". Restore is
verification-gated and refuses to overwrite existing destinations
unless explicitly requested, installing via temp-file + fsync + link.
Local Northflank state remains authoritative throughout; there is no
automatic cutover.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tempfile
import time
from pathlib import Path

from .remote_job_coordinator import QUEUE_DOCUMENT
from .state_repository import (
    GitHubEncryptedStateStore,
    StateConflictError,
    StateRepositoryError,
)

MANIFEST_DOCUMENT = "migration-snapshot"
# Knowledge-only snapshots published by the worker's dual-write sync live
# under their own manifest so they never clobber a full staged snapshot.
KNOWLEDGE_MANIFEST_DOCUMENT = "knowledge-snapshot"
CHUNK_BYTES = 512 * 1024
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_TABLES = 100
_MAX_CAS_RETRIES = 4


class StateMigrationError(RuntimeError):
    """A local state snapshot could not be staged, verified, or restored safely."""


def _store_or_raise(store: GitHubEncryptedStateStore | None) -> GitHubEncryptedStateStore:
    if store is not None:
        return store
    try:
        return GitHubEncryptedStateStore()
    except StateRepositoryError as exc:
        raise StateMigrationError(
            "Encrypted state store is not configured.") from exc


def _copy_bounded(source: Path, target: Path, label: str) -> None:
    remaining = MAX_SOURCE_BYTES + 1
    with source.open("rb") as src, target.open("wb") as dst:
        while remaining:
            chunk = src.read(min(CHUNK_BYTES, remaining))
            if not chunk:
                break
            dst.write(chunk)
            remaining -= len(chunk)
        if remaining == 0 and src.read(1):
            raise StateMigrationError(f"{label} snapshot exceeds the migration byte limit.")
        dst.flush()
        os.fsync(dst.fileno())


def _sqlite_facts(path: Path) -> dict:
    """Integrity and per-table row counts for one SQLite database image."""
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            integrity = [str(row[0]) for row in
                         connection.execute("PRAGMA integrity_check").fetchall()]
            tables = [str(row[0]) for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()]
            if len(tables) > MAX_TABLES:
                raise StateMigrationError("Knowledge database exceeds the table-count limit.")
            counts = {}
            for table in tables:
                # Table names come from sqlite_master itself (not caller
                # input); restrict them to plain SQL identifiers and
                # quote-escape before interpolating into the count query.
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table):
                    raise StateMigrationError(
                        "Knowledge database contains a non-identifier table name.")
                quoted = '"' + table.replace('"', '""') + '"'
                counts[table] = int(connection.execute(
                    f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])  # nosec B608
            return {"integrity": integrity, "tables": counts}
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise StateMigrationError(
            f"Knowledge database check failed ({type(exc).__name__}).") from None


def _stage_file(store: GitHubEncryptedStateStore, path: Path, label: str,
                _gate_lease: dict | None = None) -> dict:
    total = 0
    digest = hashlib.sha256()
    chunks = []
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SOURCE_BYTES or len(chunks) >= MAX_SOURCE_BYTES // CHUNK_BYTES + 1:
                raise StateMigrationError(f"{label} snapshot exceeds the migration byte limit.")
            digest.update(chunk)
            try:
                object_id = store.put_object(
                    chunk, _gate_lease=_gate_lease)
            except StateRepositoryError as exc:
                raise StateMigrationError(
                    f"{label} chunk could not be staged remotely.") from exc
            chunks.append({"object_id": object_id, "bytes": len(chunk)})
    if not chunks:
        raise StateMigrationError(f"{label} snapshot source is empty.")
    # High-water mark: the exact verified frontier of this source at
    # staging time. Parity verification recomputes and compares against
    # it, so any later divergence (tampered chunk, edited manifest, or a
    # source that changed after staging) fails closed.
    high_water = {"sha256": digest.hexdigest(), "bytes": total}
    if label == "knowledge-ledger":
        high_water["sqlite"] = _sqlite_facts(path)
    return {"kind": label, "sha256": digest.hexdigest(),
            "bytes": total, "chunks": chunks, "high_water": high_water}


def _stable_sources(research_path: Path | None, knowledge_path: Path | None,
                    temp_dir: str) -> list[tuple[Path, str]]:
    staged: list[tuple[Path, str]] = []
    if research_path is not None:
        research = Path(research_path)
        if not research.is_file():
            raise StateMigrationError("Research snapshot source is unavailable.")
        stable_research = Path(temp_dir) / "research.json"
        _copy_bounded(research, stable_research, "Research")
        staged.append((stable_research, "research-state"))
    if knowledge_path is not None:
        source_path = Path(knowledge_path)
        if source_path.exists():
            stable_db = Path(temp_dir) / "knowledge.sqlite3"
            try:
                source_db = sqlite3.connect(
                    source_path.resolve().as_uri() + "?mode=ro", uri=True)
                target_db = sqlite3.connect(stable_db)
                try:
                    source_db.backup(target_db, pages=256)
                finally:
                    target_db.close()
                    source_db.close()
            except sqlite3.Error as exc:
                raise StateMigrationError(
                    f"Knowledge database snapshot failed ({type(exc).__name__})."
                ) from None
            staged.append((stable_db, "knowledge-ledger"))
    return staged


def _snapshot_digest(entries: list[dict]) -> str:
    return hashlib.sha256("|".join(
        f"{entry['kind']}:{entry['sha256']}:{entry['bytes']}"
        for entry in entries).encode("utf-8")).hexdigest()


def stage_local_state_snapshot(research_path: str | os.PathLike[str] | None = None,
                               knowledge_path: str | os.PathLike[str] | None = None,
                               *, store: GitHubEncryptedStateStore | None = None,
                               manifest_document: str = MANIFEST_DOCUMENT) -> dict:
    """Upload encrypted content-addressed chunks; CAS the snapshot manifest.

    Source files are never modified. Re-staging identical content is
    idempotent (``ALREADY_STAGED``), and the committed manifest is read
    back and parity-verified before success is reported. Either source
    may be staged alone; ``manifest_document`` selects the manifest
    (full snapshots vs the worker's knowledge-only dual-write).
    """
    if research_path is None and knowledge_path is None:
        raise StateMigrationError("No snapshot source was supplied.")
    active_store = _store_or_raise(store)
    with tempfile.TemporaryDirectory(prefix="hunter350-state-export-") as temp:
        staged = _stable_sources(Path(research_path) if research_path else None,
                                 Path(knowledge_path) if knowledge_path else None,
                                 temp)
        # Upload-to-reference is one critical section: hold the
        # publication gate from the first chunk upload until the
        # manifest commit that references every chunk, so destructive
        # GC can never list a fresh chunk as an orphan mid-staging.
        with active_store.publication_gate(
                "writer", operation="knowledge_snapshot") as gate_lease:
            entries = [_stage_file(active_store, path, label, gate_lease)
                       for path, label in staged]
            snapshot_digest = _snapshot_digest(entries)
            for _attempt in range(_MAX_CAS_RETRIES):
                try:
                    current, revision = active_store.read_document(manifest_document)
                except StateRepositoryError as exc:
                    raise StateMigrationError(
                        "Migration manifest could not be read.") from exc
                latest = (current or {}).get("latest") if isinstance(current, dict) else None
                if latest and latest.get("snapshot_digest") == snapshot_digest:
                    return {"status": "ALREADY_STAGED", "snapshot_digest": snapshot_digest,
                            "manifest_revision": revision,
                            "objects": sum(len(item["chunks"]) for item in entries)}
                sequence = int((current or {}).get("sequence", 0)) + 1
                history = list((current or {}).get("history", [])) \
                    if isinstance(current, dict) else []
                latest = {"sequence": sequence, "snapshot_digest": snapshot_digest,
                          "created_epoch": time.time(), "sources": entries}
                updated = {"schema_version": 1, "sequence": sequence, "latest": latest,
                           "history": ([*history, latest])[-8:]}
                try:
                    new_revision = active_store.write_document(
                        manifest_document, updated, expected_sha=revision,
                        _gate_lease=gate_lease)
                except StateConflictError:
                    continue
                except StateRepositoryError as exc:
                    raise StateMigrationError(
                        "Migration manifest could not be written.") from exc
                break
            else:
                raise StateMigrationError(
                    "Migration manifest changed repeatedly; staging deferred.")
    parity = verify_staged_snapshot(store=active_store,
                                    manifest_document=manifest_document)
    if parity["status"] != "VERIFIED" \
            or parity["snapshot_digest"] != snapshot_digest:
        raise StateMigrationError("Staged snapshot failed read-back parity verification.")
    return {"status": "STAGED", "snapshot_digest": snapshot_digest,
            "manifest_revision": new_revision,
            "objects": sum(len(item["chunks"]) for item in entries),
            "source_bytes": sum(item["bytes"] for item in entries)}


def _load_latest(store: GitHubEncryptedStateStore,
                 manifest_document: str = MANIFEST_DOCUMENT) -> dict:
    try:
        manifest, _revision = store.read_document(manifest_document)
    except StateRepositoryError as exc:
        raise StateMigrationError("Migration manifest could not be read.") from exc
    latest = (manifest or {}).get("latest") if isinstance(manifest, dict) else None
    if not isinstance(latest, dict) or not isinstance(latest.get("sources"), list) \
            or not latest["sources"]:
        raise StateMigrationError("No staged migration snapshot is available.")
    return latest


def verify_staged_snapshot(*, store: GitHubEncryptedStateStore | None = None,
                           manifest_document: str = MANIFEST_DOCUMENT) -> dict:
    """Reassemble every staged source remotely and check parity.

    Recomputes each source digest/byte count and, for the knowledge
    ledger, SQLite integrity plus per-table row counts against the
    values recorded at staging time.
    """
    active_store = _store_or_raise(store)
    latest = _load_latest(active_store, manifest_document)
    sources = []
    for entry in latest["sources"]:
        digest = hashlib.sha256()
        total = 0
        try:
            for chunk in entry["chunks"]:
                data = active_store.get_object(str(chunk["object_id"]))
                if len(data) != int(chunk["bytes"]):
                    raise StateMigrationError(
                        "Staged chunk size does not match the manifest.")
                digest.update(data)
                total += len(data)
        except StateRepositoryError as exc:
            raise StateMigrationError("Staged chunk could not be read back.") from exc
        if digest.hexdigest() != entry.get("sha256") or total != int(entry.get("bytes", -1)):
            raise StateMigrationError("Staged source failed digest parity verification.")
        high_water = entry.get("high_water")
        if not isinstance(high_water, dict) \
                or high_water.get("sha256") != digest.hexdigest() \
                or high_water.get("bytes") != total:
            raise StateMigrationError("Staged source failed high-water mark verification.")
        report = {"kind": entry["kind"], "bytes": total,
                  "sha256": digest.hexdigest(), "chunks": len(entry["chunks"])}
        if entry["kind"] == "knowledge-ledger":
            # Reassemble to a temp file for the SQLite checks.
            with tempfile.TemporaryDirectory(prefix="hunter350-state-verify-") as temp:
                image = Path(temp) / "knowledge.sqlite3"
                with image.open("wb") as stream:
                    for chunk in entry["chunks"]:
                        stream.write(active_store.get_object(str(chunk["object_id"])))
                facts = _sqlite_facts(image)
            if facts != (entry.get("high_water") or {}).get("sqlite"):
                raise StateMigrationError(
                    "Staged knowledge database failed parity verification.")
            report["sqlite_tables"] = len(facts["tables"])
        sources.append(report)
    return {"status": "VERIFIED", "snapshot_digest": latest.get("snapshot_digest"),
            "sequence": latest.get("sequence"), "sources": sources}


def restore_staged_snapshot(research_path: str | os.PathLike[str] | None,
                            knowledge_path: str | os.PathLike[str] | None = None,
                            *, store: GitHubEncryptedStateStore | None = None,
                            overwrite: bool = False,
                            manifest_document: str = MANIFEST_DOCUMENT) -> dict:
    """Restore staged state into absent destinations (or explicit overwrite).

    Parity is verified before anything is installed. Files are written
    to a temporary sibling, fsynced, and linked into place; existing
    destinations are refused unless ``overwrite=True`` is explicit, in
    which case installation is an atomic replace of the verified bytes.
    """
    active_store = _store_or_raise(store)
    parity = verify_staged_snapshot(store=active_store,
                                    manifest_document=manifest_document)
    if parity["status"] != "VERIFIED":
        raise StateMigrationError("Staged snapshot parity verification failed.")
    latest = _load_latest(active_store, manifest_document)
    destinations = {}
    if research_path is not None:
        destinations["research-state"] = Path(research_path)
    if knowledge_path is not None:
        destinations["knowledge-ledger"] = Path(knowledge_path)
    restored = []
    for entry in latest["sources"]:
        destination = destinations.get(entry["kind"])
        if destination is None:
            continue
        if destination.exists() and not overwrite:
            raise StateMigrationError(
                f"Refusing to overwrite existing {entry['kind']} state.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(
            prefix="h350-restore-", suffix=".tmp", dir=str(destination.parent))
        try:
            digest = hashlib.sha256()
            with os.fdopen(fd, "wb") as stream:
                for chunk in entry["chunks"]:
                    data = active_store.get_object(str(chunk["object_id"]))
                    stream.write(data)
                    digest.update(data)
                stream.flush()
                os.fsync(stream.fileno())
            if digest.hexdigest() != entry["sha256"]:
                raise StateMigrationError("Restored bytes failed digest verification.")
            if overwrite:
                os.replace(temporary, destination)
            else:
                try:
                    os.link(temporary, destination)
                except FileExistsError:
                    raise StateMigrationError(
                        f"Refusing to overwrite existing {entry['kind']} state.") from None
                os.unlink(temporary)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise
        restored.append({"kind": entry["kind"], "path": str(destination),
                         "bytes": int(entry["bytes"])})
    return {"status": "RESTORED", "snapshot_digest": latest.get("snapshot_digest"),
            "restored": restored}


def referenced_object_ids(store: GitHubEncryptedStateStore) -> set[str]:
    """Collect every live object reference across all state documents.

    Fail-closed: an unreadable or malformed snapshot manifest, queue
    document, or migration manifest aborts collection (and therefore
    garbage collection) instead of risking deletion of referenced
    objects. References cover the current snapshot generation, every
    coordinator manifest/result object, and all retained migration
    history (the rollback window).
    """
    refs: set[str] = set()

    def _add(value: object) -> None:
        if isinstance(value, str) and value:
            if not re.fullmatch(r"[0-9a-f]{64}", value):
                raise StateMigrationError(
                    "Stored state references an invalid object identifier.")
            refs.add(value)

    try:
        loaded = store.load()
    except StateRepositoryError as exc:
        raise StateMigrationError(
            "Snapshot manifest could not be read for garbage collection.") from exc
    if loaded is not None:
        _add(loaded[1].object_id)
    try:
        queue, _revision = store.read_document(QUEUE_DOCUMENT)
    except StateRepositoryError as exc:
        raise StateMigrationError(
            "Job queue document could not be read for garbage collection.") from exc
    if queue is not None:
        if not isinstance(queue, dict) or not isinstance(queue.get("jobs"), list):
            raise StateMigrationError(
                "Job queue document is malformed; garbage collection aborted.")
        for row in queue["jobs"]:
            if not isinstance(row, dict):
                raise StateMigrationError(
                    "Job queue document is malformed; garbage collection aborted.")
            _add(row.get("manifest_object_id"))
            _add(row.get("result_object_id"))
    for document_name in (MANIFEST_DOCUMENT, KNOWLEDGE_MANIFEST_DOCUMENT):
        try:
            manifest, _revision = store.read_document(document_name)
        except StateRepositoryError as exc:
            raise StateMigrationError(
                "Migration manifest could not be read for garbage collection.") from exc
        if manifest is None:
            continue
        if not isinstance(manifest, dict):
            raise StateMigrationError(
                "Migration manifest is malformed; garbage collection aborted.")
        snapshots = []
        if isinstance(manifest.get("latest"), dict):
            snapshots.append(manifest["latest"])
        for entry in manifest.get("history") or []:
            if isinstance(entry, dict):
                snapshots.append(entry)
        for snapshot in snapshots:
            sources = snapshot.get("sources")
            if not isinstance(sources, list):
                raise StateMigrationError(
                    "Migration manifest is malformed; garbage collection aborted.")
            for source in sources:
                if not isinstance(source, dict) \
                        or not isinstance(source.get("chunks"), list):
                    raise StateMigrationError(
                        "Migration manifest is malformed; garbage collection aborted.")
                for chunk in source["chunks"]:
                    if isinstance(chunk, dict):
                        _add(chunk.get("object_id"))
    return refs


def collect_unreferenced_objects(store: GitHubEncryptedStateStore, *,
                                 dry_run: bool = True) -> dict:
    """Garbage-collect objects unreferenced by any live state document.

    Dry-run by default; deletion is explicit. Interrupted uploads leave
    orphan chunks that this reclaims, while every referenced object
    (snapshot, coordinator, migration history) is always kept.
    """
    # Callable form: references are resolved after the GC gate is
    # held, inside the same exclusion as listing/deletion.
    return store.garbage_collect(
        lambda: referenced_object_ids(store), dry_run=dry_run)
