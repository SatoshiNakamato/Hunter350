"""Coordinator integration for the worker's remote Nuclei jobs.

The pre-existing cursor-based Nuclei flow in ``autonomous.py`` remains
the execution mechanism (dispatch/poll/cursor advancement). This service
mirrors that flow into the durable remote coordinator when explicitly
enabled (``HUNTER350_REMOTE_COORDINATOR_ENABLED=true`` and the canonical
encrypted state store is configured), providing:

* an idempotent, restart-safe record of dispatched jobs keyed by the
  deterministic job identity (adoption after local cursor loss),
* fencing-token-protected result commits, and
* retry release with backoff on remote failure.

Every entry point is fail-soft by design: when disabled or unavailable
it returns ``None``/``""`` and prints only the exception type, so the
existing Nuclei flow and Northflank operation are never blocked or
altered by coordinator outages. Local research state stays
authoritative; the coordinator never dispatches work by itself.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time

from .job_protocol import JobManifest, deterministic_job_id
from .remote_job_coordinator import JobQueueError, LeaseConflict, RemoteJobCoordinator

OWNER = "northflank-worker"
ADAPTER = "nuclei.scan"
ADAPTER_VERSION = "1"
NUCLEI_TIMEOUT_SECONDS = 5400


def _enabled() -> bool:
    return os.getenv(
        "HUNTER350_REMOTE_COORDINATOR_ENABLED", "").strip().lower() in {
            "1", "true", "yes", "on"}


def coordinator_from_env() -> RemoteJobCoordinator | None:
    """Build the coordinator from the canonical state-store config, or None."""
    if not _enabled():
        return None
    try:
        from .state_repository import GitHubEncryptedStateStore

        return RemoteJobCoordinator(GitHubEncryptedStateStore())
    except Exception as exc:  # noqa: BLE001 - coordinator is opt-in mirror layer
        print(f"Remote job coordinator unavailable; existing Nuclei flow "
              f"continues ({type(exc).__name__}).", flush=True)
        return None


def nuclei_manifest(*, handle: str, targets: list[dict], scan_digest: str,
                    scope_digest: str, policy_digest: str,
                    start_offset: int, attempt: int) -> JobManifest:
    input_digest = hashlib.sha256(json.dumps({
        "targets": [[row.get("url"), row.get("scope_reference")]
                    for row in targets],
        "scan_digest": scan_digest,
        "start_offset": int(start_offset),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    job_id = deterministic_job_id(
        program_handle=handle, adapter=ADAPTER, scope_digest=scope_digest,
        policy_digest=policy_digest, input_digest=input_digest,
        cursor=f"nuclei:{int(start_offset)}")
    return JobManifest(
        job_id=job_id,
        idempotency_key=job_id,
        adapter=ADAPTER,
        adapter_version=ADAPTER_VERSION,
        program_handle=handle,
        policy_digest=policy_digest,
        scope_digest=scope_digest,
        targets=tuple({"url": str(row["url"]),
                       "scope_reference": str(row["scope_reference"])}
                      for row in targets),
        input_digest=input_digest,
        attempt=max(0, min(int(attempt), 100)),
        timeout_seconds=NUCLEI_TIMEOUT_SECONDS,
    )


def _soft_failure(operation: str, exc: Exception) -> None:
    print(f"Remote job coordinator {operation} deferred "
          f"({type(exc).__name__}); existing Nuclei flow continues.",
          flush=True)


def _persisted_epoch(value: object) -> float:
    """Persisted epoch fields are JSON numbers; anything else (strings,
    bools, nulls, NaN/inf) is malformed and reads as 0 instead of
    raising ValueError into the worker cycle (mirrors the
    coordinator's persisted-number rule)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        result = float(value)
    except OverflowError:
        # Oversized JSON integers are unrepresentable as float;
        # malformed here, so they read as 0 (see coordinator rule).
        return 0.0
    return result if math.isfinite(result) else 0.0


def _persisted_token(value: object) -> int | None:
    """Strict fencing-token read: ints and integral finite floats only;
    anything else is malformed and reported as None (never a match)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) \
            and not (math.isfinite(value) and value.is_integer()):
        return None
    return int(value)


def adopt_dispatched_nuclei(coordinator: RemoteJobCoordinator | None,
                            manifest: JobManifest) -> tuple[str, float]:
    """Return ``(run_ref, dispatched_epoch)`` for an already-dispatched job."""
    if coordinator is None:
        return "", 0
    try:
        row = coordinator.find_by_idempotency_key(manifest.idempotency_key)
    except Exception as exc:  # noqa: BLE001 - mirror layer stays fail-soft
        _soft_failure("adoption lookup", exc)
        return "", 0
    if row is None or row.get("state") != "DISPATCHED" or not row.get("run_ref"):
        return "", 0
    return str(row["run_ref"]), _persisted_epoch(row.get("dispatched_epoch"))


def record_nuclei_dispatch(coordinator: RemoteJobCoordinator | None,
                           manifest: JobManifest, request_id: str) -> None:
    """Enqueue/claim/mark one dispatched Nuclei job (best-effort mirror)."""
    if coordinator is None or not request_id:
        return
    try:
        existing = coordinator.find_by_idempotency_key(manifest.idempotency_key)
        if existing is not None and existing.get("state") == "DISPATCHED" \
                and existing.get("run_ref") == request_id:
            return
        if existing is None:
            coordinator.enqueue(manifest)
        row = coordinator.claim_job(
            manifest.job_id, OWNER, lease_seconds=NUCLEI_TIMEOUT_SECONDS)
        coordinator.mark_dispatched(
            manifest.job_id, OWNER, int(row["fencing_token"]),
            run_ref=request_id)
    except Exception as exc:  # noqa: BLE001 - mirror layer stays fail-soft
        _soft_failure("dispatch record", exc)


def record_nuclei_result(coordinator: RemoteJobCoordinator | None,
                         manifest: JobManifest, result_package: dict) -> None:
    """Store the verified result object and fence-commit it (best-effort)."""
    if coordinator is None:
        return
    try:
        row = coordinator.find_by_idempotency_key(manifest.idempotency_key)
        if row is None or row.get("state") not in {"LEASED", "DISPATCHED", "COMMITTED"}:
            return
        result_bytes = json.dumps(
            result_package, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(result_bytes) > 512 * 1024:
            _soft_failure("result record", ValueError("result exceeds object bound"))
            return
        token = _persisted_token(row.get("fencing_token"))
        if token is None:
            _soft_failure("result record", ValueError(
                "persisted fencing token is malformed"))
            return
        # Upload-to-reference is one critical section: hold the
        # publication gate from the result upload until the
        # fence-protected finish() commit references it.
        with coordinator.store.publication_gate("writer") as gate_lease:
            object_id = coordinator.store.put_object(
                result_bytes, _gate_lease=gate_lease)
            coordinator.finish(
                manifest.job_id, OWNER, token,
                result_object_id=object_id, _gate_lease=gate_lease)
    except (JobQueueError, LeaseConflict,) as exc:
        _soft_failure("result record", exc)
    except Exception as exc:  # noqa: BLE001 - mirror layer must never break the flow
        _soft_failure("result record", exc)


def expire_stale_jobs(coordinator: RemoteJobCoordinator | None) -> None:
    """Reclaim expired leases/deadlines in the durable queue (best-effort)."""
    if coordinator is None:
        return
    try:
        coordinator.expire_stale()
    except Exception as exc:  # noqa: BLE001 - mirror layer stays fail-soft
        _soft_failure("lease expiry", exc)


def compact_coordinator_queue(coordinator: RemoteJobCoordinator | None) -> None:
    """Bound terminal job history so the queue can never fill permanently."""
    if coordinator is None:
        return
    try:
        coordinator.compact_queue()
    except Exception as exc:  # noqa: BLE001 - mirror layer stays fail-soft
        _soft_failure("queue compaction", exc)


def record_nuclei_failure(coordinator: RemoteJobCoordinator | None,
                          manifest: JobManifest, *,
                          delay_seconds: int = 300) -> None:
    """Release a failed dispatched job back to PENDING with backoff."""
    if coordinator is None:
        return
    try:
        row = coordinator.find_by_idempotency_key(manifest.idempotency_key)
        if row is None or row.get("state") not in {"LEASED", "DISPATCHED"}:
            return
        token = _persisted_token(row.get("fencing_token"))
        if token is None:
            _soft_failure("failure record", ValueError(
                "persisted fencing token is malformed"))
            return
        coordinator.release_for_retry(
            manifest.job_id, OWNER, token,
            delay_seconds=delay_seconds, now=time.time())
    except Exception as exc:  # noqa: BLE001 - mirror layer stays fail-soft
        _soft_failure("failure record", exc)
