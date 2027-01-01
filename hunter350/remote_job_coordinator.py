"""Lease-safe, single-slot coordinator queue backed by the encrypted GitHub manifest."""
from __future__ import annotations

import copy
import time
from typing import Any

from . import github_state_store
from .job_protocol import JobManifest, JobProtocolError

MANIFEST_NAME = "jobs"
MAX_QUEUE_ITEMS = 500
MAX_CAS_RETRIES = 4
DEFAULT_LEASE_SECONDS = 900


class JobQueueError(RuntimeError):
    """Safe queue or lease protocol failure."""


class LeaseConflict(JobQueueError):
    """A stale owner or fencing token attempted to mutate a job."""


def _load() -> tuple[dict[str, Any], str | None]:
    manifest, revision = github_state_store.read_manifest(MANIFEST_NAME)
    if manifest is None:
        return {"schema_version": 1, "sequence": 0, "jobs": []}, None
    jobs = manifest.get("jobs")
    if manifest.get("schema_version") != 1 or not isinstance(jobs, list):
        raise JobQueueError("Remote job queue manifest is malformed.")
    if len(jobs) > MAX_QUEUE_ITEMS:
        raise JobQueueError("Remote job queue exceeds its configured bound.")
    return manifest, revision


def _commit(manifest: dict, revision: str | None) -> str:
    manifest["sequence"] = int(manifest.get("sequence", 0)) + 1
    return github_state_store.compare_and_swap_manifest(
        manifest, expected_blob_sha=revision, name=MANIFEST_NAME
    )


def enqueue(manifest: JobManifest) -> dict:
    """Insert one typed job; a repeated idempotency key returns the existing row."""
    try:
        manifest.validate()
    except JobProtocolError as exc:
        raise JobQueueError("Remote job manifest failed validation.") from exc
    for _ in range(MAX_CAS_RETRIES):
        current, revision = _load()
        rows = current["jobs"]
        existing = next(
            (row for row in rows if row.get("idempotency_key") == manifest.idempotency_key),
            None,
        )
        if existing is not None:
            return {"status": "DUPLICATE", "job": copy.deepcopy(existing)}
        if len(rows) >= MAX_QUEUE_ITEMS:
            raise JobQueueError("Remote job queue is full.")
        stored_manifest = github_state_store.put_object(
            manifest.to_bytes(), namespace="job-manifests"
        )
        row = {
            "job_id": manifest.job_id,
            "idempotency_key": manifest.idempotency_key,
            "manifest_object_id": stored_manifest.object_id,
            "state": "PENDING",
            "attempt": manifest.attempt,
            "created_epoch": time.time(),
            "lease_owner": "",
            "lease_until": 0,
            "fencing_token": 0,
            "result_object_id": "",
        }
        current["jobs"].append(row)
        try:
            _commit(current, revision)
            return {"status": "ENQUEUED", "job": copy.deepcopy(row)}
        except github_state_store.ManifestConflict:
            continue
    raise JobQueueError("Queue manifest changed repeatedly; enqueue deferred.")


def claim_next(owner: str, *, now: float | None = None,
               lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict | None:
    """Claim the oldest pending/expired lease, with a monotonically increasing fence."""
    if not isinstance(owner, str) or not owner or len(owner) > 80 or any(ord(c) < 33 for c in owner):
        raise JobQueueError("Invalid coordinator identity.")
    current_time = time.time() if now is None else float(now)
    duration = max(30, min(int(lease_seconds), 3_600))
    for _ in range(MAX_CAS_RETRIES):
        current, revision = _load()
        rows = current["jobs"]
        active = next(
            (row for row in rows if row.get("state") == "LEASED"
             and float(row.get("lease_until", 0) or 0) > current_time),
            None,
        )
        if active is not None:
            return None
        candidate = next(
            (row for row in rows if row.get("state") == "PENDING"
             or (row.get("state") == "LEASED"
                 and float(row.get("lease_until", 0) or 0) <= current_time)),
            None,
        )
        if candidate is None:
            return None
        candidate["state"] = "LEASED"
        candidate["lease_owner"] = owner
        candidate["lease_until"] = current_time + duration
        candidate["fencing_token"] = int(candidate.get("fencing_token", 0)) + 1
        candidate["attempt"] = int(candidate.get("attempt", 0)) + 1
        try:
            _commit(current, revision)
            return copy.deepcopy(candidate)
        except github_state_store.ManifestConflict:
            continue
    raise JobQueueError("Queue manifest changed repeatedly; claim deferred.")


def renew_lease(job_id: str, owner: str, fencing_token: int, *,
                now: float | None = None, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict:
    """Renew only the current, unexpired lease holder."""
    current_time = time.time() if now is None else float(now)
    duration = max(30, min(int(lease_seconds), 3_600))
    for _ in range(MAX_CAS_RETRIES):
        current, revision = _load()
        row = next((item for item in current["jobs"] if item.get("job_id") == job_id), None)
        if (row is None or row.get("state") != "LEASED"
                or row.get("lease_owner") != owner
                or row.get("fencing_token") != fencing_token
                or float(row.get("lease_until", 0) or 0) <= current_time):
            raise LeaseConflict("Lease owner or fencing token is stale.")
        row["lease_until"] = current_time + duration
        try:
            _commit(current, revision)
            return copy.deepcopy(row)
        except github_state_store.ManifestConflict:
            continue
    raise JobQueueError("Queue manifest changed repeatedly; lease renewal deferred.")


def finish(job_id: str, owner: str, fencing_token: int, *,
           result_object_id: str, now: float | None = None) -> dict:
    """Commit a verified result reference exactly once under the active fencing token."""
    if (not isinstance(result_object_id, str) or len(result_object_id) != 64
            or any(c not in "0123456789abcdef" for c in result_object_id)):
        raise JobQueueError("Result object reference is invalid.")
    current_time = time.time() if now is None else float(now)
    for _ in range(MAX_CAS_RETRIES):
        current, revision = _load()
        row = next((item for item in current["jobs"] if item.get("job_id") == job_id), None)
        if row is not None and row.get("state") == "COMMITTED":
            if row.get("result_object_id") == result_object_id:
                return copy.deepcopy(row)
            raise LeaseConflict("A different result is already committed for this job.")
        if (row is None or row.get("state") != "LEASED"
                or row.get("lease_owner") != owner
                or row.get("fencing_token") != fencing_token
                or float(row.get("lease_until", 0) or 0) <= current_time):
            raise LeaseConflict("Lease owner or fencing token is stale.")
        row["state"] = "COMMITTED"
        row["result_object_id"] = result_object_id
        row["lease_owner"] = ""
        row["lease_until"] = 0
        try:
            _commit(current, revision)
            return copy.deepcopy(row)
        except github_state_store.ManifestConflict:
            continue
    raise JobQueueError("Queue manifest changed repeatedly; result commit deferred.")


def release_for_retry(job_id: str, owner: str, fencing_token: int, *,
                      now: float | None = None) -> dict:
    """Release a failed lease to PENDING without discarding its idempotent identity."""
    current_time = time.time() if now is None else float(now)
    for _ in range(MAX_CAS_RETRIES):
        current, revision = _load()
        row = next((item for item in current["jobs"] if item.get("job_id") == job_id), None)
        if (row is None or row.get("state") != "LEASED"
                or row.get("lease_owner") != owner
                or row.get("fencing_token") != fencing_token
                or float(row.get("lease_until", 0) or 0) <= current_time):
            raise LeaseConflict("Lease owner or fencing token is stale.")
        row["state"] = "PENDING"
        row["lease_owner"] = ""
        row["lease_until"] = 0
        try:
            _commit(current, revision)
            return copy.deepcopy(row)
        except github_state_store.ManifestConflict:
            continue
    raise JobQueueError("Queue manifest changed repeatedly; retry release deferred.")
