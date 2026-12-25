"""Versioned, fail-closed protocol for bounded GitHub-hosted research jobs."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 48_000
MAX_TARGETS = 200
MAX_TARGET_URL_BYTES = 2_048
MAX_SCOPE_REFERENCE_BYTES = 256
ADAPTERS = {
    "nuclei.scan": {"activity": "active_validation", "resource": "HEAVY"},
    "recon.subfinder_passive": {"activity": "passive_recon", "resource": "MEDIUM_BATCH"},
    "recon.amass_passive": {"activity": "passive_recon", "resource": "MEDIUM_BATCH"},
    "recon.katana_scoped": {"activity": "active_validation", "resource": "HEAVY"},
    "recon.httpx_scoped": {"activity": "active_validation", "resource": "MEDIUM_BATCH"},
    "recon.tlsx_scoped": {"activity": "passive_recon", "resource": "MEDIUM_BATCH"},
    "browser.recon_scoped": {"activity": "active_validation", "resource": "HEAVY"},
    "validation.fixture_batch": {"activity": "fixture_validation", "resource": "HEAVY"},
    "validation.chain_revalidation": {"activity": "active_validation", "resource": "HEAVY"},
}
TERMINAL_STATES = {
    "BLOCKED_POLICY", "REJECTED_SCOPE", "FAILED_RETRYABLE", "FAILED_FINAL",
    "EXPIRED", "CANCELLED", "COMMITTED",
}
_ID = re.compile(r"^[a-f0-9]{32,64}$")
_HANDLE = re.compile(r"^[A-Za-z0-9_-]{1,120}$")


class JobProtocolError(ValueError):
    """Invalid or unsafe remote job manifest."""


def _bounded_text(value: Any, field: str, limit: int, *, pattern=None) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > limit:
        raise JobProtocolError(f"invalid {field}")
    if pattern is not None and not pattern.fullmatch(value):
        raise JobProtocolError(f"invalid {field}")
    return value


@dataclass(frozen=True)
class JobManifest:
    job_id: str
    idempotency_key: str
    adapter: str
    adapter_version: str
    program_handle: str
    policy_digest: str
    scope_digest: str
    targets: tuple[dict[str, str], ...]
    input_digest: str
    attempt: int = 0
    timeout_seconds: int = 600
    output_limit_bytes: int = 2_000_000
    schema_version: int = SCHEMA_VERSION

    def validate(self) -> "JobManifest":
        if self.schema_version != SCHEMA_VERSION:
            raise JobProtocolError("unsupported schema version")
        _bounded_text(self.job_id, "job_id", 64, pattern=_ID)
        _bounded_text(self.idempotency_key, "idempotency_key", 64, pattern=_ID)
        if self.adapter not in ADAPTERS:
            raise JobProtocolError("adapter is not allow-listed")
        _bounded_text(self.adapter_version, "adapter_version", 40)
        _bounded_text(self.program_handle, "program_handle", 120, pattern=_HANDLE)
        for name in ("policy_digest", "scope_digest", "input_digest"):
            _bounded_text(getattr(self, name), name, 64, pattern=re.compile(r"^[a-f0-9]{64}$"))
        if not isinstance(self.targets, tuple) or len(self.targets) > MAX_TARGETS:
            raise JobProtocolError("target inventory exceeds limit")
        for row in self.targets:
            if not isinstance(row, dict) or set(row) != {"url", "scope_reference"}:
                raise JobProtocolError("target record schema is invalid")
            url = _bounded_text(row["url"], "target url", MAX_TARGET_URL_BYTES)
            scope = _bounded_text(row["scope_reference"], "scope reference", MAX_SCOPE_REFERENCE_BYTES)
            if not url.startswith(("https://", "http://")) or any(c in url for c in "\r\n\x00"):
                raise JobProtocolError("target URL is invalid")
            if any(c in scope for c in "\r\n\x00"):
                raise JobProtocolError("scope reference is invalid")
        if not isinstance(self.attempt, int) or not 0 <= self.attempt <= 100:
            raise JobProtocolError("attempt is outside allowed range")
        if not isinstance(self.timeout_seconds, int) or not 5 <= self.timeout_seconds <= 5_400:
            raise JobProtocolError("timeout is outside allowed range")
        if not isinstance(self.output_limit_bytes, int) or not 1_024 <= self.output_limit_bytes <= 8_000_000:
            raise JobProtocolError("output limit is outside allowed range")
        if len(self.to_bytes()) > MAX_MANIFEST_BYTES:
            raise JobProtocolError("manifest exceeds byte limit")
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version, "job_id": self.job_id,
            "idempotency_key": self.idempotency_key, "adapter": self.adapter,
            "adapter_version": self.adapter_version, "program_handle": self.program_handle,
            "policy_digest": self.policy_digest, "scope_digest": self.scope_digest,
            "targets": list(self.targets), "input_digest": self.input_digest,
            "attempt": self.attempt, "timeout_seconds": self.timeout_seconds,
            "output_limit_bytes": self.output_limit_bytes,
        }

    def to_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes) -> "JobManifest":
        if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST_BYTES:
            raise JobProtocolError("manifest payload exceeds byte limit")
        try:
            value = json.loads(raw)
            if not isinstance(value, dict) or set(value) != {
                "schema_version", "job_id", "idempotency_key", "adapter",
                "adapter_version", "program_handle", "policy_digest", "scope_digest",
                "targets", "input_digest", "attempt", "timeout_seconds", "output_limit_bytes",
            }:
                raise JobProtocolError("manifest fields do not match schema")
            targets = value["targets"]
            if not isinstance(targets, list):
                raise JobProtocolError("targets must be an array")
            result = cls(**{**value, "targets": tuple(targets)})
            return result.validate()
        except JobProtocolError:
            raise
        except (TypeError, ValueError, UnicodeDecodeError) as exc:
            raise JobProtocolError("manifest JSON is invalid") from exc


def deterministic_job_id(*, program_handle: str, adapter: str, scope_digest: str,
                         policy_digest: str, input_digest: str, cursor: str) -> str:
    """Stable identity for one logical unit of work; retries reuse this identity."""
    if adapter not in ADAPTERS or not _HANDLE.fullmatch(str(program_handle or "")):
        raise JobProtocolError("invalid job identity fields")
    fields = (program_handle, adapter, scope_digest, policy_digest, input_digest, cursor)
    if any(not isinstance(value, str) or not value for value in fields):
        raise JobProtocolError("job identity fields must be non-empty strings")
    return hashlib.sha256("\n".join(fields).encode("utf-8")).hexdigest()


def adapter_policy(adapter: str) -> dict[str, str]:
    """Return a copy of immutable adapter policy metadata."""
    try:
        return dict(ADAPTERS[adapter])
    except KeyError as exc:
        raise JobProtocolError("adapter is not allow-listed") from exc
