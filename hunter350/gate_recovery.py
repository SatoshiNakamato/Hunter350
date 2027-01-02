"""Operator-controlled, one-shot recovery of a stranded publication gate.

An expired-but-owned publication gate blocks every encrypted backup
until an operator clears it; expiry alone never transfers ownership
and no worker path may clear it automatically. This module is the
single, deliberate exception path:

1. Read and validate gate metadata (secret-free diagnostic). Active,
   malformed, unreadable, or missing gate states are refused.
2. Require the operator's explicit confirmation that the previous
   holder is inactive and no competing publisher is operating.
3. Clear the expired lease through the existing CAS-protected
   ``recover_expired_publication_gate`` (exactly one attempt).
4. Verify the gate is empty afterwards.
5. Verify the blocked workflows actually work again: hold the writer
   gate across publishing the local research snapshot through the
   normal verified backup path (read-back must match and the manifest
   generation must advance), then stage/verify the knowledge snapshot
   when a knowledge database is present. Holding the gate across the
   research-backup verification prevents a competing publisher from
   interleaving between the tombstone and the verified read-back.

Garbage collection is never performed here. A cleanup that could not
be verified is reported as such, never as success. Reports carry only
bounded, secret-free metadata (gate kind/operation labels, booleans,
generations) - never owner ids, credentials, ciphertext, or contents.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .research_state_migration import (
    KNOWLEDGE_MANIFEST_DOCUMENT,
    stage_local_state_snapshot,
    verify_staged_snapshot,
)
from .research_state_sync import decode_remote_snapshot, save_remote_snapshot
from .state_repository import (
    GitHubEncryptedStateStore,
    StateConflictError,
    StateRepositoryError,
)


@dataclass(frozen=True)
class GateRecoveryReport:
    """Secret-free outcome of one operator recovery attempt."""

    status: str  # "success" | "recovered_unverified" | "refused" | "failed"
    detail: str
    recovered: bool = False
    gate_kind: str = "unknown"
    gate_operation: str = "unknown"
    generation_before: int | None = None
    generation_after: int | None = None
    backup_verified: bool = False
    knowledge_status: str = "skipped"  # "verified" | "skipped" | "failed"
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def success(self) -> bool:
        """True only when cleanup *and* verification both passed."""
        return self.status == "success"

    def summary_lines(self) -> list[str]:
        lines = [
            "Publication gate recovery: "
            f"status={self.status}; detail={self.detail}; "
            f"recovered={str(self.recovered).lower()}; "
            f"gate_kind={self.gate_kind}; gate_operation={self.gate_operation}; "
            f"manifest_generation_before={self.generation_before}; "
            f"manifest_generation_after={self.generation_after}; "
            f"backup_verified={str(self.backup_verified).lower()}; "
            f"knowledge={self.knowledge_status}."
        ]
        lines.extend(self.notes)
        return lines


def build_default_store() -> GitHubEncryptedStateStore:
    """Build the store from operator environment configuration.

    Raises ``StateRepositoryError`` when the state repository, token,
    or encryption key is missing/invalid - callers must surface only
    the exception type, never configuration values.
    """
    return GitHubEncryptedStateStore()


def resolve_research_path() -> Path:
    """Local authoritative research-state path (worker's default)."""
    from .research_memory import DEFAULT_PATH

    return Path(os.getenv("HUNTER350_RESEARCH_STATE", "") or DEFAULT_PATH)


def resolve_knowledge_path() -> Path:
    """Local knowledge database path (worker's default)."""
    from .research_knowledge import default_database_path

    return default_database_path()


def _refusal(detail: str, diagnostic: dict, notes: tuple[str, ...] = ()) -> GateRecoveryReport:
    return GateRecoveryReport(
        status="refused",
        detail=detail,
        gate_kind=str(diagnostic.get("gate_kind") or "unknown"),
        gate_operation=str(diagnostic.get("gate_operation") or "unknown"),
        generation_before=diagnostic.get("manifest_generation"),
        notes=notes,
    )


def recover_publication_gate(store, *,
                             confirm_holder_inactive: bool,
                             research_path: Path | None,
                             knowledge_path: Path | None) -> GateRecoveryReport:
    """Attempt the one-shot operator recovery described in the module docstring.

    ``confirm_holder_inactive`` is the operator's explicit attestation
    that the previous holder process is inactive and no competing
    publisher is operating. Without it the gate is only inspected and
    reported, never touched. Verification (backup publish/read-back,
    knowledge staging) runs only after a verified-empty gate and uses
    the ordinary publication paths, so a failure there can never be
    reported as a successful cleanup.
    """
    diagnostic = store.publication_gate_diagnostic()
    base_kind = str(diagnostic.get("gate_kind") or "unknown")
    base_operation = str(diagnostic.get("gate_operation") or "unknown")
    generation_before = diagnostic.get("manifest_generation")
    if not isinstance(generation_before, int):
        generation_before = None

    if not confirm_holder_inactive:
        return _refusal(
            "confirmation_required", diagnostic,
            notes=("Re-run with --confirm-holder-inactive only after confirming "
                   "the previous holder is inactive and no competing publisher "
                   "is operating.",))

    # Validate the gate state before attempting any cleanup.
    if not diagnostic.get("gate_readable"):
        return _refusal("gate_unreadable", diagnostic)
    if not diagnostic.get("gate_document_present"):
        return _refusal("gate_missing", diagnostic)
    if not diagnostic.get("gate_owner_present"):
        return _refusal("gate_already_empty", diagnostic)
    if base_kind not in ("writer", "gc"):
        return _refusal("gate_malformed", diagnostic)
    if not diagnostic.get("gate_expiry_valid"):
        return _refusal("gate_malformed_expiry", diagnostic)
    if diagnostic.get("gate_expired") is not True:
        return _refusal("gate_active", diagnostic)
    if (not diagnostic.get("manifest_document_present")
            or not diagnostic.get("manifest_readable")
            or generation_before is None):
        return _refusal("manifest_unreadable", diagnostic)

    # Exactly one CAS-protected recovery attempt via the existing path.
    try:
        recovered = store.recover_expired_publication_gate()
    except StateConflictError:
        return GateRecoveryReport(
            status="failed", detail="gate_changed_during_recovery",
            gate_kind=base_kind, gate_operation=base_operation,
            generation_before=generation_before)
    except StateRepositoryError:
        return GateRecoveryReport(
            status="failed", detail="gate_no_longer_expired",
            gate_kind=base_kind, gate_operation=base_operation,
            generation_before=generation_before)
    if not recovered:
        return GateRecoveryReport(
            status="failed", detail="gate_no_longer_held",
            gate_kind=base_kind, gate_operation=base_operation,
            generation_before=generation_before)

    after = store.publication_gate_diagnostic()
    if after.get("gate_owner_present"):
        return GateRecoveryReport(
            status="failed", detail="gate_not_empty_after_recovery",
            recovered=True, gate_kind=base_kind, gate_operation=base_operation,
            generation_before=generation_before)

    # The gate is verifiably empty. Now prove the blocked workflows
    # work again through their ordinary verified paths.
    notes: list[str] = []
    backup_verified = False
    generation_after = generation_before
    detail = "recovered_and_verified"
    raw: bytes | None = None
    if research_path is not None and research_path.is_file():
        try:
            raw = research_path.read_bytes()
        except OSError:
            raw = None
    if raw:
        try:
            # Hold the writer gate across publish + read-back so no
            # competing publisher can interleave after the tombstone.
            # The lease is released before knowledge staging, which
            # acquires the gate through its normal path.
            with store.publication_gate(
                    "writer", operation="research_memory_backup") as gate_lease:
                info = save_remote_snapshot(store, raw, _gate_lease=gate_lease)
                loaded = store.load()
                generation_after = info.generation
                backup_verified = bool(
                    loaded is not None
                    and loaded[1].generation == info.generation
                    and decode_remote_snapshot(store, loaded[0]) == raw
                    and generation_before is not None
                    and info.generation > generation_before)
            if not backup_verified:
                detail = "backup_readback_or_generation_mismatch"
        except Exception as exc:  # noqa: BLE001 - type name only, never message/secret
            detail = f"backup_verification_failed:{type(exc).__name__}"
    else:
        detail = "backup_verification_skipped_no_local_state"

    knowledge_status = "skipped"
    if knowledge_path is not None and knowledge_path.is_file():
        try:
            stage_local_state_snapshot(
                research_path if raw else None,
                knowledge_path, store=store,
                manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            parity = verify_staged_snapshot(
                store=store, manifest_document=KNOWLEDGE_MANIFEST_DOCUMENT)
            knowledge_status = (
                "verified" if parity.get("status") == "VERIFIED" else "failed")
            if knowledge_status == "failed" and detail == "recovered_and_verified":
                detail = "knowledge_verification_failed"
        except Exception as exc:  # noqa: BLE001 - type name only, never message/secret
            knowledge_status = "failed"
            if detail == "recovered_and_verified":
                detail = f"knowledge_verification_failed:{type(exc).__name__}"

    if backup_verified and knowledge_status != "failed":
        status = "success"
        detail = "recovered_and_verified"
        notes.append(
            "Backup publication and remote read-back verified; manifest "
            "generation advanced. Worker cycles should now resume; confirm "
            "in worker logs.")
    else:
        status = "recovered_unverified"
        notes.append(
            "Gate cleared and verified empty, but end-to-end verification "
            "did not fully pass; inspect worker logs before relying on backups.")
    return GateRecoveryReport(
        status=status, detail=detail, recovered=True,
        gate_kind=base_kind, gate_operation=base_operation,
        generation_before=generation_before,
        generation_after=generation_after,
        backup_verified=backup_verified,
        knowledge_status=knowledge_status,
        notes=tuple(notes))
