"""Versioned, fail-closed protocol for bounded GitHub-hosted research jobs.

Reconciled from the PR #268 blueprint onto current ``main``: the adapter
allow-list distinguishes *declared* adapters (blueprint roadmap) from
*implemented* adapters. ``JobManifest.validate`` accepts only implemented
adapters, so a manifest for a future browser/recon adapter fails closed
instead of being dispatched into a void. Target URLs mirror the heavy
executor's ``_validated_target`` policy (no userinfo/fragment, no
sensitive query names) by importing its shared pattern rather than
duplicating security-sensitive checks.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .heavy_executor import SENSITIVE_QUERY_NAME

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 48_000
MAX_TARGETS = 200
MAX_TARGET_URL_BYTES = 2_048
MAX_SCOPE_REFERENCE_BYTES = 256
# Declared in docs/architecture/github-worker-offload.md. Declared is not
# implemented: validation below rejects every adapter that has no real
# GitHub Actions executor yet (browser, fixture, chain, and recon
# offloads remain local until measured and individually rolled out).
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
IMPLEMENTED_ADAPTERS = frozenset({"nuclei.scan"})
TERMINAL_STATES = {
    "BLOCKED_POLICY", "REJECTED_SCOPE", "FAILED_RETRYABLE", "FAILED_FINAL",
    "EXPIRED", "CANCELLED", "COMMITTED",
}
_ID = re.compile(r"^[a-f0-9]{32,64}$")
_HANDLE = re.compile(r"^[A-Za-z0-9_-]{1,120}$")
_DIGEST = re.compile(r"^[a-f0-9]{64}$")


class JobProtocolError(ValueError):
    """Invalid or unsafe remote job manifest."""


def _bounded_text(value: Any, field: str, limit: int, *, pattern=None) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > limit:
        raise JobProtocolError(f"invalid {field}")
    if pattern is not None and not pattern.fullmatch(value):
        raise JobProtocolError(f"invalid {field}")
    return value


def _validate_target(row: Any) -> dict[str, str]:
    if not isinstance(row, dict) or set(row) != {"url", "scope_reference"}:
        raise JobProtocolError("target record schema is invalid")
    url = _bounded_text(row["url"], "target url", MAX_TARGET_URL_BYTES)
    scope = _bounded_text(row["scope_reference"], "scope reference",
                          MAX_SCOPE_REFERENCE_BYTES)
    if any(ord(char) <= 32 or ord(char) == 127 for char in url + scope):
        raise JobProtocolError("target record contains unsafe characters")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise JobProtocolError("target URL is invalid") from None
    sensitive_query = any(
        SENSITIVE_QUERY_NAME.search(name)
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
    )
    if (parsed.scheme.lower() not in {"https", "http"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or port == 0
            or parsed.fragment
            or sensitive_query):
        raise JobProtocolError("target URL is unsafe")
    return {"url": url, "scope_reference": scope}


def _bounded_int(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) \
            or not minimum <= value <= maximum:
        raise JobProtocolError(f"{field} is outside allowed range")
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

    def validate(self) -> JobManifest:
        if self.schema_version != SCHEMA_VERSION:
            raise JobProtocolError("unsupported schema version")
        _bounded_text(self.job_id, "job_id", 64, pattern=_ID)
        _bounded_text(self.idempotency_key, "idempotency_key", 64, pattern=_ID)
        if self.adapter not in ADAPTERS:
            raise JobProtocolError("adapter is not allow-listed")
        if self.adapter not in IMPLEMENTED_ADAPTERS:
            raise JobProtocolError("adapter is declared but not implemented")
        _bounded_text(self.adapter_version, "adapter_version", 40)
        _bounded_text(self.program_handle, "program_handle", 120, pattern=_HANDLE)
        for name in ("policy_digest", "scope_digest", "input_digest"):
            _bounded_text(getattr(self, name), name, 64, pattern=_DIGEST)
        if not isinstance(self.targets, tuple) or len(self.targets) > MAX_TARGETS:
            raise JobProtocolError("target inventory exceeds limit")
        if not self.targets:
            # An empty inventory can never produce findings for any
            # supported adapter (nuclei.scan iterates explicit
            # targets); enqueueing it would burn a dispatch on a no-op.
            raise JobProtocolError("target inventory must not be empty")
        for row in self.targets:
            _validate_target(row)
        _bounded_int(self.attempt, "attempt", 0, 100)
        _bounded_int(self.timeout_seconds, "timeout", 5, 5_400)
        _bounded_int(self.output_limit_bytes, "output limit", 1_024, 8_000_000)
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
        return json.dumps(self.to_dict(), separators=(",", ":"),
                          sort_keys=True).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes) -> JobManifest:
        if not isinstance(raw, bytes) or len(raw) > MAX_MANIFEST_BYTES:
            raise JobProtocolError("manifest payload exceeds byte limit")
        try:
            value = json.loads(raw)
            if not isinstance(value, dict) or set(value) != {
                "schema_version", "job_id", "idempotency_key", "adapter",
                "adapter_version", "program_handle", "policy_digest", "scope_digest",
                "targets", "input_digest", "attempt", "timeout_seconds",
                "output_limit_bytes",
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
    if adapter not in IMPLEMENTED_ADAPTERS or not _HANDLE.fullmatch(str(program_handle or "")):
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
