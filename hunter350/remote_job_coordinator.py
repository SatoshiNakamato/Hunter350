"""Lease-safe, single-slot remote job coordinator on the canonical store.

Reconciled from the PR #268 blueprint: the queue document lives in the
existing encrypted ``GitHubEncryptedStateStore`` (dedicated
``HUNTER350_STATE_ENCRYPTION_KEY``) via its document compare-and-swap
API — PR #268's duplicate store (which used the heavy-result key and raw
``urllib``) is intentionally not reused. One active lease/dispatch is
allowed at a time, matching the single-concurrency GitHub Actions
executor; expired leases and missed dispatch deadlines are reclaimed
with bounded attempts and retry backoff so no job is lost or stuck.
"""
from __future__ import annotations

import copy
import math
import time
from typing import Any

from .job_protocol import JobManifest, JobProtocolError
from .state_repository import (
    GitHubEncryptedStateStore,
    StateConflictError,
    StateRepositoryError,
)

QUEUE_DOCUMENT = "remote-jobs"
MAX_QUEUE_ITEMS = 500
# Bounded terminal history: at most this many COMMITTED/FAILED_FINAL rows
# are retained (most recent first). Without compaction, terminal rows
# accumulate until MAX_QUEUE_ITEMS permanently blocks enqueue, and GC
# would pin their manifest/result objects forever.
MAX_RETAINED_TERMINAL_JOBS = 100
MAX_CAS_RETRIES = 4
MAX_CLAIMS = 5
DEFAULT_LEASE_SECONDS = 900
DISPATCH_GRACE_SECONDS = 600

_JOB_STATES = {"PENDING", "LEASED", "DISPATCHED", "COMMITTED", "FAILED_FINAL"}
_TERMINAL_STATES = {"COMMITTED", "FAILED_FINAL"}


class JobQueueError(RuntimeError):
    """Safe queue or lease protocol failure."""


class LeaseConflict(JobQueueError):
    """A stale owner or fencing token attempted to mutate a job."""


def _retry_backoff_seconds(claim_attempts: int) -> int:
    return min(3600, 60 * (2 ** min(max(claim_attempts, 1), 6)))


def _epoch_value(value: Any) -> float:
    """Persisted epoch fields are JSON numbers. Anything else —
    strings, bools, nulls, NaN/inf from a literal — is malformed and
    reads as 0 (expired), so corrupt rows fail closed: they never
    grant or extend a lease, never wedge expiry, and never crash
    callers with bare ValueError/TypeError from float()."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        result = float(value)
    except OverflowError:
        # Arbitrary-precision JSON integers (e.g. 10**400) are valid
        # JSON numbers but unrepresentable as float; malformed here,
        # so they read as expired rather than crashing the caller.
        return 0.0
    return result if math.isfinite(result) else 0.0


def _int_or_none(value: Any) -> int | None:
    """Strict persisted-integer read: ints and integral finite floats
    only. Bools (True == 1), numeric strings, nulls, and non-integral
    values are malformed and never match a real fencing token."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) \
            and not (math.isfinite(value) and value.is_integer()):
        return None
    return int(value)


def _int_value(value: Any) -> int:
    parsed = _int_or_none(value)
    return parsed if parsed is not None else 0


class RemoteJobCoordinator:
    """Durable queue over one encrypted CAS document in the state store."""

    def __init__(self, store: GitHubEncryptedStateStore):
        self._store = store

    @property
    def store(self) -> GitHubEncryptedStateStore:
        return self._store

    # -- document plumbing -------------------------------------------------
    def _load(self) -> tuple[dict[str, Any], str | None]:
        try:
            document, revision = self._store.read_document(QUEUE_DOCUMENT)
        except StateRepositoryError as exc:
            raise JobQueueError(
                "Remote job queue could not be read.") from exc
        if document is None:
            return {"schema_version": 1, "sequence": 0, "jobs": []}, None
        jobs = document.get("jobs")
        if (document.get("schema_version") != 1 or not isinstance(jobs, list)
                or len(jobs) > MAX_QUEUE_ITEMS
                or any(not isinstance(row, dict)
                       or row.get("state") not in _JOB_STATES
                       or not isinstance(row.get("job_id"), str)
                       for row in jobs)):
            raise JobQueueError("Remote job queue manifest is malformed.")
        return document, revision

    def _commit(self, document: dict[str, Any], revision: str | None,
                gate_lease: dict | None = None) -> str:
        document["sequence"] = _int_value(document.get("sequence")) + 1
        try:
            return self._store.write_document(
                QUEUE_DOCUMENT, document, expected_sha=revision,
                _gate_lease=gate_lease)
        except StateConflictError:
            raise
        except StateRepositoryError as exc:
            raise JobQueueError(
                "Remote job queue could not be written.") from exc

    @staticmethod
    def _find(jobs: list[dict], job_id: str) -> dict | None:
        return next((row for row in jobs if row.get("job_id") == job_id), None)

    @staticmethod
    def _check_lease(row: dict | None, owner: str, fencing_token: int,
                     current_time: float, allowed: tuple[str, ...]) -> dict:
        if (row is None or row.get("state") not in allowed
                or row.get("lease_owner") != owner
                or _int_or_none(row.get("fencing_token")) != fencing_token
                or _epoch_value(row.get("lease_until")) <= current_time):
            raise LeaseConflict("Lease owner or fencing token is stale.")
        return row

    # -- queue operations --------------------------------------------------
    def enqueue(self, manifest: JobManifest) -> dict:
        """Insert one typed job; a repeated idempotency key returns the row."""
        try:
            manifest.validate()
        except JobProtocolError as exc:
            raise JobQueueError("Remote job manifest failed validation.") from exc
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            rows = current["jobs"]
            existing = next(
                (row for row in rows
                 if row.get("idempotency_key") == manifest.idempotency_key),
                None,
            )
            if existing is not None:
                return {"status": "DUPLICATE", "job": copy.deepcopy(existing)}
            # job_id uniqueness is independent of the idempotency key:
            # two rows sharing a job_id would shadow each other in
            # _find() (get/claim/finish resolve the first match), so a
            # reused job_id under a different key is rejected here,
            # inside the CAS retry loop, before any upload/commit.
            if any(row.get("job_id") == manifest.job_id for row in rows):
                raise JobQueueError(
                    "A job with this job ID already exists under a "
                    "different idempotency key.")
            if len(rows) >= MAX_QUEUE_ITEMS:
                raise JobQueueError("Remote job queue is full.")
            # Upload-to-reference is one critical section: hold the
            # publication gate from the manifest upload until the
            # queue commit that references it, so GC can never delete
            # the fresh manifest object mid-enqueue.
            with self._store.publication_gate("writer") as gate_lease:
                try:
                    object_id = self._store.put_object(
                        manifest.to_bytes(), _gate_lease=gate_lease)
                except StateRepositoryError as exc:
                    raise JobQueueError(
                        "Job manifest object could not be stored.") from exc
                row = {
                    "job_id": manifest.job_id,
                    "idempotency_key": manifest.idempotency_key,
                    "manifest_object_id": object_id,
                    "adapter": manifest.adapter,
                    "program_handle": manifest.program_handle,
                    "state": "PENDING",
                    "attempt": manifest.attempt,
                    "claim_attempts": 0,
                    "created_epoch": time.time(),
                    "not_before_epoch": 0,
                    "lease_owner": "",
                    "lease_until": 0,
                    "fencing_token": 0,
                    "dispatched_epoch": 0,
                    "finished_epoch": 0,
                    "deadline_epoch": 0,
                    "run_ref": "",
                    "result_object_id": "",
                    "timeout_seconds": manifest.timeout_seconds,
                }
                rows.append(row)
                try:
                    self._commit(current, revision, gate_lease=gate_lease)
                    return {"status": "ENQUEUED", "job": copy.deepcopy(row)}
                except StateConflictError:
                    continue
        raise JobQueueError("Queue manifest changed repeatedly; enqueue deferred.")

    def get_job(self, job_id: str) -> dict | None:
        current, _revision = self._load()
        row = self._find(current["jobs"], job_id)
        return copy.deepcopy(row) if row is not None else None

    def find_by_idempotency_key(self, idempotency_key: str) -> dict | None:
        current, _revision = self._load()
        row = next((item for item in current["jobs"]
                    if item.get("idempotency_key") == idempotency_key), None)
        return copy.deepcopy(row) if row is not None else None

    def manifest_for_row(self, row: dict) -> JobManifest:
        try:
            raw = self._store.get_object(str(row.get("manifest_object_id") or ""))
            return JobManifest.from_bytes(raw)
        except (StateRepositoryError, JobProtocolError) as exc:
            raise JobQueueError("Stored job manifest could not be loaded.") from exc

    def claim_job(self, job_id: str, owner: str, *,
                  now: float | None = None,
                  lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict:
        """Claim one specific pending job with a fresh fencing token."""
        self._validate_owner(owner)
        current_time = time.time() if now is None else float(now)
        duration = max(30, min(int(lease_seconds), 3_600))
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            row = self._find(current["jobs"], job_id)
            if row is None:
                raise JobQueueError("Job does not exist.")
            if row.get("state") != "PENDING":
                raise LeaseConflict("Job is not pending.")
            if _epoch_value(row.get("not_before_epoch")) > current_time:
                raise LeaseConflict("Job retry backoff has not elapsed.")
            active = next(
                (other for other in current["jobs"]
                 if other is not row
                 and other.get("state") in {"LEASED", "DISPATCHED"}
                 and _epoch_value(other.get("lease_until")) > current_time),
                None,
            )
            if active is not None:
                raise LeaseConflict("Another job holds the single active slot.")
            row["state"] = "LEASED"
            row["lease_owner"] = owner
            row["lease_until"] = current_time + duration
            row["fencing_token"] = _int_value(row.get("fencing_token")) + 1
            row["claim_attempts"] = _int_value(row.get("claim_attempts")) + 1
            try:
                self._commit(current, revision)
                return copy.deepcopy(row)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; claim deferred.")

    def claim_next(self, owner: str, *, now: float | None = None,
                   lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict | None:
        """Claim the oldest eligible pending job (single active slot)."""
        self._validate_owner(owner)
        current_time = time.time() if now is None else float(now)
        duration = max(30, min(int(lease_seconds), 3_600))
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            rows = current["jobs"]
            active = next(
                (row for row in rows
                 if row.get("state") in {"LEASED", "DISPATCHED"}
                 and _epoch_value(row.get("lease_until")) > current_time),
                None,
            )
            if active is not None:
                return None
            candidate = next(
                (row for row in rows
                 if (row.get("state") == "PENDING"
                     and _epoch_value(row.get("not_before_epoch")) <= current_time)
                 or (row.get("state") == "LEASED"
                     and _epoch_value(row.get("lease_until")) <= current_time)),
                None,
            )
            if candidate is None:
                return None
            candidate["state"] = "LEASED"
            candidate["lease_owner"] = owner
            candidate["lease_until"] = current_time + duration
            candidate["fencing_token"] = (
                _int_value(candidate.get("fencing_token")) + 1)
            candidate["claim_attempts"] = (
                _int_value(candidate.get("claim_attempts")) + 1)
            candidate["dispatched_epoch"] = 0
            candidate["deadline_epoch"] = 0
            candidate["run_ref"] = ""
            try:
                self._commit(current, revision)
                return copy.deepcopy(candidate)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; claim deferred.")

    def renew_lease(self, job_id: str, owner: str, fencing_token: int, *,
                    now: float | None = None,
                    lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict:
        """Renew only the current, unexpired lease holder."""
        current_time = time.time() if now is None else float(now)
        duration = max(30, min(int(lease_seconds), 3_600))
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            row = self._check_lease(
                self._find(current["jobs"], job_id), owner, fencing_token,
                current_time, ("LEASED",))
            row["lease_until"] = current_time + duration
            try:
                self._commit(current, revision)
                return copy.deepcopy(row)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; lease renewal deferred.")

    def mark_dispatched(self, job_id: str, owner: str, fencing_token: int, *,
                        run_ref: str, now: float | None = None) -> dict:
        """Record the external run reference under the active lease.

        The dispatch deadline is the job timeout plus a bounded grace
        window; ``expire_stale`` reclaims jobs that pass it, so a lost
        or stuck remote run cannot block the queue forever.
        """
        if not isinstance(run_ref, str) or not run_ref or len(run_ref) > 120 \
                or any(ord(char) <= 32 or ord(char) == 127 for char in run_ref):
            raise JobQueueError("External run reference is invalid.")
        current_time = time.time() if now is None else float(now)
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            row = self._check_lease(
                self._find(current["jobs"], job_id), owner, fencing_token,
                current_time, ("LEASED",))
            timeout = _int_value(row.get("timeout_seconds"))
            if timeout <= 0:
                timeout = DEFAULT_LEASE_SECONDS
            row["state"] = "DISPATCHED"
            row["run_ref"] = run_ref
            row["dispatched_epoch"] = current_time
            row["deadline_epoch"] = current_time + timeout + DISPATCH_GRACE_SECONDS
            row["lease_until"] = row["deadline_epoch"]
            try:
                self._commit(current, revision)
                return copy.deepcopy(row)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; dispatch deferred.")

    def finish(self, job_id: str, owner: str, fencing_token: int, *,
               result_object_id: str, now: float | None = None,
               _gate_lease: dict | None = None) -> dict:
        """Commit a verified result reference exactly once under the fence."""
        if (not isinstance(result_object_id, str) or len(result_object_id) != 64
                or any(c not in "0123456789abcdef" for c in result_object_id)):
            raise JobQueueError("Result object reference is invalid.")
        current_time = time.time() if now is None else float(now)
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            row = self._find(current["jobs"], job_id)
            if row is not None and row.get("state") == "COMMITTED":
                if row.get("result_object_id") == result_object_id:
                    return copy.deepcopy(row)
                raise LeaseConflict("A different result is already committed for this job.")
            row = self._check_lease(row, owner, fencing_token, current_time,
                                    ("LEASED", "DISPATCHED"))
            row["state"] = "COMMITTED"
            row["finished_epoch"] = current_time
            row["result_object_id"] = result_object_id
            row["lease_owner"] = ""
            row["lease_until"] = 0
            try:
                self._commit(current, revision, gate_lease=_gate_lease)
                return copy.deepcopy(row)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; result commit deferred.")

    def release_for_retry(self, job_id: str, owner: str, fencing_token: int, *,
                          delay_seconds: int = 0,
                          now: float | None = None) -> dict:
        """Release a failed lease to PENDING with bounded backoff."""
        current_time = time.time() if now is None else float(now)
        delay = max(0, min(int(delay_seconds), 86_400))
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            row = self._check_lease(
                self._find(current["jobs"], job_id), owner, fencing_token,
                current_time, ("LEASED", "DISPATCHED"))
            self._reset_to_pending(row, current_time,
                                   not_before=current_time + delay)
            try:
                self._commit(current, revision)
                return copy.deepcopy(row)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; retry release deferred.")

    def expire_stale(self, *, now: float | None = None) -> list[dict]:
        """Reclaim expired leases and missed dispatch deadlines.

        Expired jobs return to PENDING with retry backoff, or to
        FAILED_FINAL once the bounded claim budget is exhausted.
        """
        current_time = time.time() if now is None else float(now)
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            expired = []
            for row in current["jobs"]:
                state = row.get("state")
                if state == "LEASED" and \
                        _epoch_value(row.get("lease_until")) <= current_time:
                    expired.append(row)
                elif state == "DISPATCHED" and \
                        _epoch_value(row.get("deadline_epoch")) <= current_time:
                    expired.append(row)
            if not expired:
                return []
            for row in expired:
                if _int_value(row.get("claim_attempts")) >= MAX_CLAIMS:
                    row["state"] = "FAILED_FINAL"
                    row["finished_epoch"] = current_time
                    row["lease_owner"] = ""
                    row["lease_until"] = 0
                    row["run_ref"] = ""
                else:
                    self._reset_to_pending(
                        row, current_time,
                        not_before=current_time + _retry_backoff_seconds(
                            _int_value(row.get("claim_attempts"))))
            try:
                self._commit(current, revision)
                return copy.deepcopy(expired)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; expiry deferred.")

    def compact_queue(self, *,
                      max_terminal_jobs: int = MAX_RETAINED_TERMINAL_JOBS) -> list[dict]:
        """Prune terminal history beyond the bounded retention count.

        Only COMMITTED/FAILED_FINAL rows are eligible, oldest first by
        finished_epoch (falling back to created_epoch); PENDING, LEASED,
        and DISPATCHED rows are always preserved regardless of count, so
        active leases, fencing, and retry state can never be compacted
        away. Pruned rows' manifest/result objects become unreferenced
        and therefore GC-eligible. CAS-retried like every mutation; a
        malformed document fails closed via _load.
        """
        if isinstance(max_terminal_jobs, bool) \
                or not isinstance(max_terminal_jobs, int) \
                or not 0 <= max_terminal_jobs <= MAX_QUEUE_ITEMS:
            raise JobQueueError("Terminal retention limit is invalid.")
        for _attempt in range(MAX_CAS_RETRIES):
            current, revision = self._load()
            rows = current["jobs"]
            terminal = [row for row in rows
                        if row.get("state") in _TERMINAL_STATES]
            excess = len(terminal) - max_terminal_jobs
            if excess <= 0:
                return []

            def _finish_key(row: dict) -> tuple[float, str]:
                finished = row.get("finished_epoch") \
                    or row.get("created_epoch")
                return (_epoch_value(finished),
                        str(row.get("job_id") or ""))

            terminal.sort(key=_finish_key)
            pruned = terminal[:excess]
            pruned_ids = {id(row) for row in pruned}
            current["jobs"] = [row for row in rows if id(row) not in pruned_ids]
            try:
                self._commit(current, revision)
                return copy.deepcopy(pruned)
            except StateConflictError:
                continue
        raise JobQueueError("Queue manifest changed repeatedly; compaction deferred.")

    @staticmethod
    def _validate_owner(owner: Any) -> None:
        if not isinstance(owner, str) or not owner or len(owner) > 80 \
                or any(ord(char) < 33 or ord(char) == 127 for char in owner):
            raise JobQueueError("Invalid coordinator identity.")

    @staticmethod
    def _reset_to_pending(row: dict, current_time: float, *,
                          not_before: float) -> None:
        row["state"] = "PENDING"
        row["lease_owner"] = ""
        row["lease_until"] = 0
        row["dispatched_epoch"] = 0
        row["deadline_epoch"] = 0
        row["run_ref"] = ""
        row["not_before_epoch"] = not_before
