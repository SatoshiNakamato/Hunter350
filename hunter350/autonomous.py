"""Sequential autonomous research over operator-supplied program folders."""
from __future__ import annotations

import copy
import gc
import hashlib
import logging
import os
import re
import shutil
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

from . import research_memory
from .account_access import account_request_summary, retained_auth_request_tasks
from .adaptive_research import rotate_due_programs, sanitize_validation_feedback
from .ai_analysis import _redact_provider_detail, analyze_surface
from .alerts import send_account_setup_request
from .approved_fixture_validators import run_approved_fixture_validators
from .autonomous_validation import (
    run_autonomous_live_checks,
    run_autonomous_ssrf_chain_checks,
)
from .browser import run_browser_recon
from .chain_edge_evidence import assess_chain_edges
from .chain_executor import execute_chain_revalidation
from .chain_fixture_adapter import run_approved_chain_edge_fixtures
from .chain_planner import build_chain_validation_queue
from .engine import scan_program
from .evidence_pipeline import process_live_evidence_results
from .lead_research import followup_scan_result, lead_chain_tasks
from .log_context import emit as emit_log
from .log_context import set_fields as set_log_fields
from .poc_intelligence import public_poc_patterns, refresh_public_poc_intelligence
from .policy import activity_policy_allows, automation_policy_status
from .program_library import (
    fetch_program_details,
    fetch_structured_scopes,
    load_programs,
)
from .rate_policy import request_delay_seconds
from .research_intelligence import prioritize_tasks, summarize_evidence_states
from .resource_guard import (
    heavy_stage_deferred,
    memory_floor_mb,
    memory_snapshot,
    raw_memory_floor_mb,
    serialized_memory_stage,
)
from .safe_http import failure_diagnostic_fields, sanitize_failure_detail
from .scope import scope_asset_from_api, url_is_in_scope
from .validation_engine import build_validation_queue

_LOG = logging.getLogger(__name__)

# Discovery and other bounded services share slots; Chromium owns the exclusive slot.
scan_program = serialized_memory_stage("surface_discovery")(scan_program)
execute_chain_revalidation = serialized_memory_stage("chain_revalidation")(execute_chain_revalidation)
run_approved_fixture_validators = serialized_memory_stage("approved_fixture_validation")(
    run_approved_fixture_validators
)



def _safe_browser_error_detail(value: object) -> str:
    """Keep useful browser failure diagnostics without logging target URLs."""
    detail = re.sub(r"https?://[^\s\"'<>]+", "<url>", str(value or ""))
    return " ".join(detail.replace("\r", " ").replace("\n", " ").split())[:160]


def _release_exception_frames(error: BaseException) -> tuple[str, str]:
    """Capture a minimal location, then release every traceback reference."""
    error_type = type(error).__name__
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    error_at = (
        f"{trace.tb_frame.f_code.co_filename.rsplit('/', 1)[-1]}:{trace.tb_lineno}"
        if trace is not None else "unknown"
    )
    # The local traceback reference itself retains the frame and its locals.
    del trace
    try:
        error.__traceback__ = None
        error.__context__ = None
        error.__cause__ = None
    except Exception as exc:  # noqa: BLE001 - traceback release is best-effort
        _LOG.debug("Traceback release failed: error_type=%s", type(exc).__name__)
    try:
        gc.collect()
    except Exception as exc:  # noqa: BLE001 - cleanup must not mask the original failure
        _LOG.debug("Garbage collection after research failure failed: error_type=%s", type(exc).__name__)
    return error_type, error_at


_FAILURE_STAGE_BY_FILE = {
    "engine.py": "surface_discovery",
    "surface.py": "surface_discovery",
    "resource_guard.py": "surface_discovery",
    "browser.py": "browser_recon",
    "ai_analysis.py": "ai_analysis",
    "evidence_pipeline.py": "validation_or_evidence",
    "autonomous_validation.py": "validation_or_evidence",
    "validation_engine.py": "validation_or_evidence",
    "validation.py": "validation_or_evidence",
    "validators.py": "validation_or_evidence",
    "chain_executor.py": "validation_or_evidence",
    "chain_planner.py": "validation_or_evidence",
    "upstream_tools.py": "subprocess_tool",
    "terminal.py": "subprocess_tool",
    "nuclei_runner.py": "subprocess_tool",
    "research_memory.py": "state_persistence",
    "safe_http.py": "transport",
    "request.py": "transport",
    "connection.py": "transport",
    "http_client.py": "transport",
    "socket.py": "transport",
    "ssl.py": "transport",
    "scope_guard.py": "scope_or_policy",
    "program_library.py": "scope_or_policy",
    "policy.py": "scope_or_policy",
    "scope.py": "scope_or_policy",
}


def _capture_failure_diagnostic(error: BaseException) -> dict:
    """Capture bounded stage/category/detail from an exception before frame release.

    Runs while tracebacks and the cause chain are intact. The result is
    small and sanitized (no URLs, hostnames, or credentials) so callers can
    persist it in research memory and replay it after restarts.
    """
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    filename = (
        trace.tb_frame.f_code.co_filename.rsplit("/", 1)[-1]
        if trace is not None else "unknown"
    )
    del trace
    try:
        fields = failure_diagnostic_fields(error)
    except Exception:  # noqa: BLE001 - diagnostics must never mask the failure
        fields = {"error_class": "other", "exception_type": type(error).__name__}
    fields["exception_type"] = type(error).__name__
    stage = _FAILURE_STAGE_BY_FILE.get(filename, "research_orchestration")
    fields["stage"] = stage
    if type(error).__name__ == "MemoryError" and stage != "state_persistence":
        fields["error_class"] = "memory_pressure"
    detail = fields.get("detail")
    if isinstance(detail, str) and detail:
        # safe_http sanitizer (not the provider redactor) keeps this commit
        # independent of provider-diagnostic helpers; detail was already
        # sanitized by failure_diagnostic_fields, this is a second pass.
        fields["detail"] = sanitize_failure_detail(detail, limit=200)
    return fields


def _failure_print_suffix(diagnostic: object) -> str:
    """Render bounded stage/category/detail for operator logs."""
    if not isinstance(diagnostic, dict):
        return ""
    parts = []
    for key in ("stage", "error_class"):
        value = diagnostic.get(key)
        if isinstance(value, str) and value:
            parts.append(f"{key}={value[:80]}")
    detail = diagnostic.get("detail")
    if isinstance(detail, str) and detail:
        parts.append(f"detail={detail[:200]}")
    return ("; " + "; ".join(parts)) if parts else ""


def _schedule_memory_pressure_retry(
    memory, selected: dict, error_type: str, error_at: str,
    diagnostic: dict | None = None,
) -> dict:
    """Schedule a retry without recursively serializing state under pressure.

    The last completed checkpoint is already durable. ``record_failure``
    journals the retry marker with a small fsynced append, so it survives
    cycles and restarts even when the full snapshot save below is gated by
    measured cgroup headroom. Attempt one normal atomic state save only
    when headroom exceeds the configured reserve; otherwise leave the
    durable snapshot untouched.
    """
    fallback = {
        "failure_attempts": 0, "retry_after_minutes": 60, "error_at": error_at,
    }
    try:
        retry = memory.record_failure(
            selected, error_type, base_delay_minutes=60, max_delay_minutes=360,
            diagnostic=diagnostic,
        )
    except Exception as exc:  # noqa: BLE001 - even the small in-memory marker may fail
        _LOG.error("Research retry marker could not be recorded: error_type=%s", type(exc).__name__)
        return fallback
    try:
        pressure = memory_snapshot()
        raw_available = pressure.get("available_mb")
        effective_available = pressure.get("effective_available_mb")
        if effective_available is None:
            effective_available = raw_available
        if (
            effective_available is not None
            and effective_available >= memory_floor_mb()
            and raw_available is not None
            and raw_available >= raw_memory_floor_mb()
        ):
            memory.save()
    except Exception as exc:  # noqa: BLE001 - journaled retry remains durable; never overwrite last valid snapshot
        _LOG.warning("Full state save deferred; journaled retry marker remains durable: error_type=%s", type(exc).__name__)
    return {**retry, "error_at": error_at}


def _persist_research_failure_after_unwind(
    memory, selected: dict, outcome: dict, sequence_number: int
) -> dict:
    """Persist a small retry after the research frame has released large locals.

    ``record_failure`` journals the retry marker (with sanitized stage /
    category diagnostics) via a small fsynced append before any full
    snapshot save, so the marker and its diagnostics survive deferred or
    failed saves, later cycles, and worker restarts. A failed full save
    never re-records the failure (no double backoff increment) and never
    propagates out of this boundary.
    """
    gc.collect()
    handle = str(selected.get("handle") or "")
    error_type = str(outcome.get("error_type") or "ResearchError")
    error_at = str(outcome.get("error_at") or "unknown")
    raw_diagnostic = outcome.get("failure")
    diagnostic = (
        {**raw_diagnostic, "error_at": error_at}
        if isinstance(raw_diagnostic, dict) else {"error_at": error_at}
    )
    suffix = _failure_print_suffix(diagnostic)
    if outcome.get("status") == "MEMORY_PRESSURE_PENDING":
        retry = _schedule_memory_pressure_retry(
            memory, selected, error_type, error_at, diagnostic=diagnostic
        )
        print(
            f"Research memory pressure for @{handle}: {error_type}; error_at={error_at}{suffix}; "
            f"retry_in_minutes={retry['retry_after_minutes']}; "
            "last durable checkpoint preserved; retry marker journaled durably.",
            flush=True,
        )
        return {"status": "MEMORY_PRESSURE_RETRY", "target_requests": 0}
    try:
        retry = memory.record_failure(selected, error_type, diagnostic=diagnostic)
    except Exception as exc:  # noqa: BLE001 - fall back to the pressure scheduler
        _LOG.error(
            "Research failure marker could not be recorded directly: error_type=%s",
            type(exc).__name__,
        )
        retry = _schedule_memory_pressure_retry(
            memory, selected, error_type, error_at, diagnostic=diagnostic
        )
        print(
            f"Research recovery bookkeeping hit memory pressure for @{handle}; "
            f"original_error={error_type}; error_at={error_at}{suffix}; "
            f"retry_in_minutes={retry['retry_after_minutes']}; "
            "last durable checkpoint preserved.",
            flush=True,
        )
        return {"status": "MEMORY_PRESSURE_RETRY", "target_requests": 0}
    try:
        memory.save()
    except (MemoryError, research_memory.MemoryError, OSError) as exc:
        print(
            f"Research failed for @{handle} (sequence {sequence_number}): "
            f"{error_type}; error_at={error_at}{suffix}; "
            f"retry_in_minutes={retry['retry_after_minutes']}; "
            f"full state save deferred ({type(exc).__name__}); retry marker journaled durably.",
            flush=True,
        )
        return {"status": "RETRY_SCHEDULED", "target_requests": 0}
    print(
        f"Research failed for @{handle} (sequence {sequence_number}): "
        f"{error_type}; error_at={error_at}{suffix}; "
        f"retry_in_minutes={retry['retry_after_minutes']}.",
        flush=True,
    )
    return {"status": "RETRY_SCHEDULED", "target_requests": 0}


def _redact_bounded_error_entry(entry):
    """Redact one persisted/logged provider-error entry, preserving clean text."""
    if isinstance(entry, str):
        return _redact_provider_detail(entry, limit=500)
    return entry


def _bounded_provider_errors(value, limit: int = 10):
    """Bound and redact provider diagnostics without assuming their container type."""
    if isinstance(value, dict):
        return {
            _redact_provider_detail(str(provider), limit=80): (
                [_redact_bounded_error_entry(entry) for entry in errors[:limit]]
                if isinstance(errors, (list, tuple))
                else [_redact_bounded_error_entry(errors)]
            )
            for provider, errors in list(value.items())[:limit]
        }
    if isinstance(value, (list, tuple)):
        return [_redact_bounded_error_entry(entry) for entry in value[:limit]]
    if value is None:
        return []
    return [_redact_provider_detail(str(value), limit=500)]


def _browser_evidence_row(package: dict, canary: dict) -> dict | None:
    """Bind browser proof metadata to the exact evidence package in both passes."""
    if not isinstance(package, dict):
        return None
    return {
        "url": str(package.get("target") or ""),
        "check": "ISOLATED_BROWSER_XSS_CANARY",
        "proof_adapter": "isolated_browser_dom_canary.v1",
        "proof_origin": str(package.get("proof_origin") or ""),
        "scope_reference": str(package.get("scope_reference") or ""),
        "proof_status": str(canary.get("proof_status") or "NOT_PROVEN"),
        "evidence_package": package,
    }


def _nuclei_executor_readiness() -> tuple[bool, str]:
    """Prefer the already-provisioned remote executor over stale legacy switches.

    Northflank offloads Nuclei to GitHub Actions. A legacy
    HUNTER350_NUCLEI_ENABLED=false must not silently disable a remote executor
    whose dedicated credentials are present; the explicit remote switch is the
    remote kill switch. Local execution remains separately opt-in.
    """
    truthy = {"1", "true", "yes", "on"}
    remote_value = os.getenv("HUNTER350_NUCLEI_REMOTE_ENABLED")
    remote_enabled = (
        remote_value.strip().lower() in truthy
        if remote_value is not None else True
    )
    missing = [
        name for name in ("HUNTER350_GITHUB_TOKEN", "HUNTER350_HEAVY_RESULT_KEY")
        if not os.getenv(name, "").strip()
    ]
    if remote_enabled and not missing:
        return True, "REMOTE_GITHUB_ACTIONS_READY"
    if remote_enabled and missing:
        local_enabled = os.getenv(
            "HUNTER350_NUCLEI_LOCAL_ENABLED", "false"
        ).strip().lower() in truthy
        if local_enabled and shutil.which("nuclei") is not None:
            return True, "LOCAL_NUCLEI_READY"
        return False, "BLOCKED_MISSING_REMOTE_CREDENTIALS:" + ",".join(missing)

    master_enabled = os.getenv(
        "HUNTER350_NUCLEI_ENABLED", "true"
    ).strip().lower() in truthy
    local_enabled = (
        master_enabled
        and os.getenv("HUNTER350_NUCLEI_LOCAL_ENABLED", "false").strip().lower() in truthy
    )
    if local_enabled:
        if shutil.which("nuclei") is not None:
            return True, "LOCAL_NUCLEI_READY"
        return False, "BLOCKED_LOCAL_BINARY_MISSING"
    return False, "BLOCKED_REMOTE_EXECUTOR_EXPLICITLY_DISABLED"


def _nuclei_stage_enabled() -> bool:
    """Whether a configured Nuclei executor is ready to accept a scoped batch."""
    return _nuclei_executor_readiness()[0]


# Remote Nuclei deadline: the GitHub workflow itself times out at 90
# minutes (5400s); allow a bounded grace for result propagation before
# the pending job is reclaimed and retried instead of blocking forever.
REMOTE_NUCLEI_JOB_DEADLINE_SECONDS = 5400 + 600


def _remote_nuclei_deadline_expired(cursor_state: dict, now: float | None = None) -> bool:
    """Whether a dispatched remote Nuclei job exceeded its deadline.

    Legacy cursors without ``remote_dispatched_epoch`` never expire on
    age alone (their dispatch time is unknown); cursors stamped at
    dispatch expire after the workflow timeout plus grace.
    """
    try:
        dispatched = float(cursor_state.get("remote_dispatched_epoch") or 0)
    except (TypeError, ValueError, AttributeError):
        return False
    if dispatched <= 0:
        return False
    current = time.time() if now is None else float(now)
    return current - dispatched > REMOTE_NUCLEI_JOB_DEADLINE_SECONDS


def _mirror_cycle_event_to_stdout(event_type: str, **fields: object) -> None:
    """Mirror a durable trail event to structured stdout logs (best-effort).

    The JSONL trail is the durable record; this mirror makes the same
    sanitized facts (actual handle, cycle ID from log context, decision
    or defer reason, retry deadline, remaining seconds) greppable in live
    logs next to the existing cycle events. Logging failures are swallowed
    so diagnostics can never interrupt research.
    """
    try:
        from .cycle_events import sanitize_cycle_fields

        emit_log(event_type, **sanitize_cycle_fields(fields))
    except Exception:  # noqa: BLE001 - diagnostics must never interrupt research
        return


class _NucleiStageError(RuntimeError):
    """Sanitized stage marker for Nuclei wrapper failures."""

    def __init__(self, stage: str, cause: Exception):
        self.stage = str(stage)
        self.cause_type = getattr(cause, "cause_type", type(cause).__name__)
        self.errno = getattr(cause, "errno", None)
        self.filename = getattr(cause, "filename", None)
        self.strerror = getattr(cause, "strerror", None)
        super().__init__(f"Nuclei stage {self.stage} failed ({self.cause_type}).")


def _nuclei_stage(stage: str, operation):
    try:
        return operation()
    except Exception as exc:
        raise _NucleiStageError(getattr(exc, "stage", stage), exc) from exc


def _ai_work_cycle_complete(*outcomes: dict) -> bool:
    """Do not advance a scope page while provider-backed AI work is deferred or failed.

    A cooldown is temporary, not a completed work item. Keeping the scope cursor
    on this page guarantees the same endpoint inventory is offered again after
    provider retry_at expires, instead of moving to a new page and invalidating
    the AI inventory digest/cursor.
    """
    terminal_without_provider_work = {
        "SKIPPED_NO_API_KEY", "SKIPPED_UNSUPPORTED_PROVIDER",
        "SKIPPED_NO_ENDPOINTS",
    }
    return all(
        isinstance(outcome, dict) and (
            outcome.get("coverage_complete") is True
            or str(outcome.get("status") or "").upper() in terminal_without_provider_work
        )
        for outcome in outcomes
    )


def _browser_work_cycle_complete(
    browser_result: dict, adaptive_browser_result: dict, adaptive_browser_required: bool,
) -> bool:
    """Finish non-retryable browser gaps without claiming full coverage or skipping adaptive work."""
    non_retryable_statuses = {
        "DISABLED", "BLOCKED_POLICY", "SCOPE_RECHECK_INCOMPLETE",
        "BROWSER_ERROR", "BROWSER_UNAVAILABLE",
        "BROWSER_LAUNCH_OR_RUNTIME_FAILED",
        "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS", "NO_ELIGIBLE_PAGES",
    }

    def phase_complete(result: dict) -> bool:
        result = result if isinstance(result, dict) else {}
        inventory_complete = (
            result.get("coverage_complete") is True
            and not bool(result.get("page_inventory_truncated"))
            and not bool(result.get("browser_endpoint_inventory_truncated"))
        )
        terminal = (
            not bool(result.get("rate_limited"))
            and str(result.get("status") or "").upper() in non_retryable_statuses
        )
        return inventory_complete or terminal

    return phase_complete(browser_result) and (
        not adaptive_browser_required or phase_complete(adaptive_browser_result)
    )


def _discover_program_inventory() -> list[dict]:
    """Load only operator-supplied program folders; no external platform discovery."""
    programs = load_programs()
    if not isinstance(programs, list):
        raise TypeError("Manual program library returned an invalid inventory.")
    return copy.deepcopy(programs)


def _program_request_delay(program: dict) -> float:
    """Apply the strictest program or per-asset request ceiling."""
    configured_rate = _positive_int(
        "HUNTER350_REQUEST_RATE_LIMIT",
        _positive_int("HUNTER350_NUCLEI_RATE_LIMIT", 10, 1),
        1,
    )
    policy_text = " ".join(
        value for value in (
            program.get("policy_text") if isinstance(program.get("policy_text"), str) else "",
            program.get("policy") if isinstance(program.get("policy"), str) else "",
        ) if value
    )
    instructions = [
        str((row.get("attributes") or {}).get("instruction") or "")
        for row in (program.get("_scope") or [])
        if isinstance(row, dict) and isinstance(row.get("attributes"), dict)
    ] or [""]
    delays = [
        request_delay_seconds(policy_text, instruction, configured_rate)
        for instruction in instructions
    ]
    policy_delay = max(0.1, max(delays, default=0.1))
    operator_delay = _bounded_float("HUNTER350_REQUEST_DELAY", 0.1, 0.1, 60.0)
    return max(policy_delay, operator_delay)


def _positive_int(name: str, default: int, low: int) -> int:
    """Parse positive throughput settings; apply a ceiling only when explicitly supplied."""
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    value = max(low, value)
    return value


def _chain_components_per_cycle() -> int:
    """Per-cycle chain-component revalidation budget (env-tunable, hard cap 40).

    Default 12: at the previous default of 5, a 237-component inventory
    needed ~48 cycles to drain one pass. Each component is still a single
    bounded validator call, and the resumable cursor advances per component.
    """
    return min(_positive_int("HUNTER350_MAX_CHAIN_COMPONENTS_PER_CYCLE", 12, 1), 40)


def _account_request_cooldown_hours() -> int:
    """Hours between test-account setup notifications per program (bounded 1-720)."""
    return max(1, min(_positive_int("HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS", 168, 1), 720))


def _account_setup_skip_enabled(program_handle: str) -> bool:
    """Operator opt-out: skip account provisioning and setup requests.

    Accepts a global switch (H350_ACCT_SETUP_SKIP) and a sanitized per-program
    suffix. Skipped programs keep every other validation path running;
    account-dependent checks stay deferred fail-closed.
    """
    truthy = {"true", "1", "yes"}
    if os.getenv("H350_ACCT_SETUP_SKIP", "").strip().lower() in truthy:
        return True
    sanitized = re.sub(r"[^A-Z0-9]+", "_", str(program_handle or "").upper()).strip("_")
    if sanitized and os.getenv(
        f"H350_ACCT_SETUP_SKIP_{sanitized}", ""
    ).strip().lower() in truthy:
        return True
    try:
        from .registration import _program_env_handle
        suffixed = _program_env_handle(program_handle)
    except Exception:  # noqa: BLE001 - naming helper must never break the cycle
        return False
    return os.getenv(
        f"H350_ACCT_SETUP_SKIP_{suffixed}", ""
    ).strip().lower() in truthy


# Process-local notification ledger. A flaky SMTP send or a research-state save
# failure must never turn the account-setup request into per-cycle email spam.
_ACCOUNT_NOTIFICATION_LAST_ATTEMPT: dict[str, float] = {}


def _local_account_notification_due(handle: str, cooldown_hours: int) -> bool:
    last = _ACCOUNT_NOTIFICATION_LAST_ATTEMPT.get(handle)
    return last is None or (time.time() - last) >= cooldown_hours * 3600


def _provisioning_readiness_line(handle: str, memory) -> str:
    """One-line readiness matrix for account provisioning inputs.

    Answers 'what is missing?' directly in the logs whenever provisioning is
    attempted: opt-in, operator authorization, vault health, emails, endpoint
    source, and field-map mode. Never includes secret values.
    """
    from .registration import (
        _program_env_handle,
        _registration_opted_in,
        operator_authorization,
    )
    env_handle = _program_env_handle(handle)
    opted_in = _registration_opted_in(env_handle)
    operator_auth = "loaded" if operator_authorization() else "absent"
    try:
        from .account_vault import AccountVault
        vault_status = AccountVault().health_status().get("status") or "UNKNOWN"
        vault = f"ready({vault_status})" if vault_status == "READY" else f"NOT_READY({vault_status})"
    except Exception as exc:  # noqa: BLE001 - readiness reporting never raises
        vault = f"NOT_READY({type(exc).__name__})"
    emails = ",".join(
        label for label in ("A", "B")
        if os.getenv(f"H350_REG_{env_handle}_{label}_EMAIL", "").strip()
    ) or "none"
    endpoint_env = os.getenv(f"H350_REG_{env_handle}_ENDPOINT", "").strip()
    if endpoint_env:
        endpoint = "env"
    elif memory.registration_discovery_cache(handle).get("endpoint"):
        endpoint = "discovered-cache"
    else:
        endpoint = "none(discovery-will-run)"
    fields = ("env" if os.getenv(f"H350_REG_{env_handle}_A_FIELDS_JSON", "").strip()
              else "auto-from-emails")
    return (
        f"Provisioning readiness @{handle}: opt_in={opted_in}; operator_auth={operator_auth}; "
        f"vault={vault}; emails={emails}; endpoint={endpoint}; field_maps={fields}."
    )


def _ai_phase_key(coverage: dict) -> str:
    """Key resumable AI cursors by scope identity only, not by scope page.

    The scope page (page_start) advances independently of the AI sub-queue
    (see _scope_page_can_advance). Embedding page_start in the AI phase
    fragmented its cursor on every page advance, restarting endpoint
    pagination from zero so AI coverage could never complete and the
    pending task stayed PARTIAL_ANALYSIS_PENDING despite successful
    provider requests. Genuine inventory changes still reset safely via
    the cursor digest comparison in analyze_surface.
    """
    return str((coverage or {}).get("scope_digest") or "unknown")[:20]


def _scope_page_can_advance(coverage: dict) -> bool:
    """Advance scope pagination once this asset page is scanned.

    Surface wordlists, validation, AI and chain work have their own durable
    cursors. Waiting for every sub-queue before advancing the top-level scope
    cursor can pin the worker to one asset for hundreds of cycles.
    """
    return isinstance(coverage, dict) and coverage.get("page_complete") is True


def _persist_scope_cursor(memory, handle: str, coverage: dict) -> dict | None:
    """Persist the scope-page frontier so every eligible asset is reached.

    scan_program returns a durable continuation token, but failing to write it
    made every worker cycle start at page zero and starved later scope rows.
    """
    if not isinstance(coverage, dict):
        return None
    digest = str(coverage.get("scope_digest") or "").strip()
    if not digest:
        return None
    try:
        next_offset = int(coverage.get("next_offset", 0) or 0)
        total_assets = int(coverage.get("total_eligible_targets", 0) or 0)
    except (TypeError, ValueError):
        return None
    return memory.set_scope_cursor(
        handle, digest, next_offset, total_assets,
        cycle_complete=coverage.get("cycle_complete") is True,
    )


def _provisioning_needed(account_request: dict) -> bool:
    """True when an authorization-dependent program still lacks credentials.

    Applies to every auth-dependent program, not just two-account classes:
    csrf-only programs previously never reached provisioning because
    requires_two_accounts was False, so registration and autonomous discovery
    never ran for them. The vault pair satisfies both one-account and
    two-account readiness; the two-account cap stays enforced by the vault
    labels.
    """
    return bool(account_request.get("needed")) and not bool(
        account_request.get("credentials_ready"))


def _account_setup_email_suppressed(account_request: dict) -> bool:
    """Honor an explicit notification opt-out; operator authorization is not an opt-out.

    A standing operator authorization permits autonomous work inside policy, but
    it must not silence requests for human account setup or manual testing help.
    The broader H350_ACCT_SETUP_SKIP switch remains the full provisioning+email
    opt-out handled by the caller.
    """
    truthy = {"true", "1", "yes"}
    if os.getenv("H350_ACCT_EMAIL_SKIP", "").strip().lower() in truthy:
        return True
    handle = str(account_request.get("program") or "").strip()
    if not handle:
        return False
    sanitized = re.sub(r"[^A-Z0-9]+", "_", handle.upper()).strip("_")
    return bool(sanitized and os.getenv(
        f"H350_ACCT_EMAIL_SKIP_{sanitized}", ""
    ).strip().lower() in truthy)


def _discover_registration_configuration(handle: str, account_request: dict,
                                         memory=None, program: dict | None = None) -> dict:
    """Discover non-creating signup metadata only on scanner-authorized exact origins."""
    origins = [str(o) for o in (account_request.get("origins") or [])[:10] if str(o).strip()]
    if not origins:
        return {"status": "DISCOVERY_NO_ORIGINS", "endpoint": "", "fields": []}
    try:
        current_program = program if isinstance(program, dict) else fetch_program_details(handle)
        if str(current_program.get("handle") or "") != handle:
            raise ValueError("manual program identity mismatch")
        if current_program.get("research_eligible") is not True:
            raise ValueError("manual program is not research eligible")
        policy_text = str(current_program.get("policy") or "")
        raw_scope = current_program.get("_scope") or fetch_structured_scopes(handle)
        assets = [
            asset for raw in raw_scope
            if (asset := scope_asset_from_api(raw, handle)) is not None
            and asset.eligible_for_submission
        ]
        allowed_origins = set()
        for origin in origins:
            candidate = origin if "://" in origin else "https://" + origin
            parsed = urlsplit(candidate)
            if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username
                    or parsed.password or parsed.query or parsed.fragment
                    or parsed.path not in {"", "/"} or parsed.port not in (None, 443)):
                continue
            asset = next((
                item for item in assets
                if item.asset_type == "DOMAIN" and url_is_in_scope(candidate, item)
                and activity_policy_allows(policy_text, item.instruction, activity="scanner")
            ), None)
            if asset is not None:
                allowed_origins.add(parsed.hostname.encode("idna").decode("ascii").lower())
        if not allowed_origins:
            return {"status": "DISCOVERY_NOT_AUTHORIZED", "endpoint": "", "fields": [], "requests": 0}
    except Exception as exc:  # noqa: BLE001 - fail-closed manual scope/policy boundary
        return {"status": "DISCOVERY_AUTHORIZATION_UNAVAILABLE", "endpoint": "",
                "fields": [], "requests": 0, "error": type(exc).__name__}
    raw_budget = str(os.getenv("H350_DISCOVERY_MAX_REQUESTS", "") or "").strip()
    budget = max(8, min(int(raw_budget), 96)) if raw_budget.isdigit() else 96
    seeds: list[dict] = []
    if memory is not None:
        try:
            seeds = memory.registration_candidates(handle)
        except Exception:  # noqa: BLE001 - seeds are an optimization, never a blocker
            seeds = []
    try:
        from .registration_discovery import discover_signup_config
        probe_delay = max(1.0, _program_request_delay(current_program))
        result = discover_signup_config(allowed_origins, max_requests=budget,
                                        probe_delay=probe_delay, seed_candidates=seeds)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "DISCOVERY_ERROR", "endpoint": "", "fields": [],
                "error": type(exc).__name__}
    print(f"Signup endpoint discovery @{handle}: {result.get('status')} "
          f"http_status={result.get('http_status', 'none')} "
          f"block_type={result.get('block_type', 'none')} "
          f"requests={result.get('requests', 0)}/{budget} "
          f"endpoint={str(result.get('endpoint') or '')[:120]}", flush=True)
    return result


def _run_verification_enforcement_probe(handle: str, registration_result: dict,
                                        memory, account_request: dict) -> None:
    """Research whether 'verification required' is actually enforced server-side.

    Registration responses that report verification (or that created an
    account without issuing a token) leave the operator's own account in a
    state worth testing: does the application still issue a working session
    to the unverified account? One single login attempt with the account's
    own credentials answers that. Nothing is bypassed or retried; the
    credentials exist in memory only and are dropped immediately; the
    evidence (never the credentials) is recorded in the research state.
    """
    probe = registration_result.get("probe")
    if not isinstance(probe, dict) or not probe.get("username"):
        return
    if registration_result.get("status") not in {"CREATED_NO_TOKEN", "VERIFICATION_REQUIRED"}:
        registration_result.pop("probe", None)
        return
    try:
        registration_result.pop("probe", None)
        cached = memory.registration_discovery_cache(handle)
        login_candidates = [str(x) for x in (cached.get("login_candidates") or [])[:2]
                            if str(x).startswith("https://")]
        if not login_candidates:
            print(f"Verification-enforcement probe @{handle}: no discovered login endpoint; skipped.", flush=True)
            return
        from .registration_discovery import probe_verification_enforcement
        origins = {str(o) for o in (account_request.get("origins") or [])[:10] if str(o).strip()}
        outcome = probe_verification_enforcement(
            login_candidates[0], str(probe.get("username")), str(probe.get("password")),
            allowed_origins=origins)
        enforced = outcome.get("enforced")
        verdict = {True: "ENFORCED (control is real)", False: "NOT_ENFORCED (vulnerability candidate)",
                   None: "INCONCLUSIVE"}[enforced]
        print(f"Verification-enforcement probe @{handle}: {verdict} "
              f"(HTTP {outcome.get('status')}; {outcome.get('reason')})", flush=True)
        cached["verification_enforcement"] = verdict
        cached.setdefault("evidence", []).append(
            f"verification probe {login_candidates[0]}: {verdict}")
        memory.record_registration_discovery(handle, cached)
    except Exception as exc:  # noqa: BLE001 - research probe must never break provisioning
        print(f"Verification-enforcement probe @{handle} stopped safely: {type(exc).__name__}.", flush=True)


def _dispatch_account_setup_email(memory, handle: str, account_request: dict) -> None:
    """Persist the notification attempt BEFORE sending, then email once.

    Recording the ledger entry first means a crash or SMTP failure between
    cycles can never turn into a resend loop (previously the ledger was only
    updated after a successful send, so every worker restart re-emailed).
    """
    try:
        memory.record_account_setup_request(account_request)
    except Exception as ledger_exc:  # noqa: BLE001 - a broken state ledger must not cause email spam
        print(f"Account-setup notification ledger update failed for @{handle}: {type(ledger_exc).__name__}; notifications remain rate-limited in this process.", flush=True)
    try:
        send_account_setup_request(account_request)
        print(f"Researcher test-account credentials requested for @{handle}; unauthenticated research continues.", flush=True)
    except Exception as account_alert_exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        print(f"Test-account request email failed for @{handle}: {type(account_alert_exc).__name__}; it will retry after the notification cooldown.", flush=True)


def _bounded_float(name: str, default: float, low: float, high: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _knowledge_feedback(program: dict, inventory: dict) -> list[dict]:
    """Retrieve only this program's prior test history, traps, and relevant scenario cards."""
    from .research_knowledge import KnowledgeStore, KnowledgeStoreError
    handle = str(program.get("handle") or "").strip()
    if not handle or not isinstance(inventory, dict):
        return []
    store = KnowledgeStore()
    # The worker seeds the store at startup. Avoid creating an empty DB in test
    # runs or treating a missing knowledge volume as an empty research history.
    if not store.path.exists():
        return []
    classes = []
    for observation in inventory.get("observations", []):
        if not isinstance(observation, dict):
            continue
        manifest = observation.get("surface_manifest") or {}
        for endpoint in manifest.get("endpoints", []):
            if not isinstance(endpoint, dict):
                continue
            hints = endpoint.get("class_hints", [])
            if isinstance(hints, list):
                classes.extend(str(item)[:100] for item in hints if item)
    try:
        return store.prompt_context(handle, classes)
    except KnowledgeStoreError:
        return []




@serialized_memory_stage("ai_provider_analysis")
def _run_resumable_ai_provider_analysis(memory: research_memory.ResearchMemory, program: dict,
                                         inventory: dict, *, phase: str,
                                         provider: str) -> dict:
    """Run one independent provider over resumable endpoint pages."""
    handle = str(program.get("handle") or "")
    provider_phase = phase + "_" + provider
    cursor = memory.work_cursor_for(handle, provider_phase)
    analysis_inventory = dict(inventory)
    # FreePI receives the sanitized inventory for this resumable research task.
    analysis_inventory["ai_usage_policy"] = "always"
    analysis_inventory["program_policy_context"] = {
        "handle": handle[:120],
        "program_url": str(program.get("url") or "")[:500],
        "snapshot_at": datetime.now(UTC).isoformat(),
        "offers_bounties": program.get("offers_bounties") is True,
        "policy": str(program.get("policy") or "")[:12000],
    }
    pending_phase = (
        "PRIMARY_ANALYSIS_PENDING" if phase.startswith("ai_triage_")
        else "FEEDBACK_ANALYSIS_PENDING"
    )
    analysis_inventory["force_ai_analysis"] = any(
        row.get("program") == handle and row.get("phase") == pending_phase
        for row in memory.pending_ai_tasks()
        if isinstance(row, dict)
    )
    existing_feedback = analysis_inventory.get("validation_feedback", [])
    if not isinstance(existing_feedback, list):
        existing_feedback = []
    analysis_inventory["validation_feedback"] = (
        existing_feedback + _knowledge_feedback(program, inventory)
    )[:60]
    outcome = analyze_surface(
        analysis_inventory, provider=provider,
        start_offset=int(cursor.get("next_offset", 0) or 0),
        cursor_digest=str(cursor.get("inventory_digest") or ""),
    )
    digest = str(outcome.get("inventory_digest") or "")
    if digest:
        memory.set_work_cursor(
            handle, provider_phase, digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_endpoints", 0) or 0),
            cycle_complete=outcome.get("cycle_complete") is True,
        )
    return outcome


@serialized_memory_stage("ai_analysis")
def _run_resumable_ai_analysis(memory: research_memory.ResearchMemory, program: dict,
                                inventory: dict, *, phase: str = "ai_triage") -> dict:
    """Run all autonomous AI research through the single FreePI provider."""
    providers = [
        name for name, variable in (
            ("freepi", "FREEPI_API_KEY"),
        ) if os.getenv(variable, "").strip()
    ]
    if not providers:
        return {
            "status": "SKIPPED_NO_API_KEY", "provider": "none",
            "recommendations": [], "providers_attempted": [],
            "coverage_complete": True, "cycle_complete": True,
            "endpoint_count": 0, "candidate_endpoints": 0,
            "network_actions_from_model": 0,
        }

    outcomes = {}
    for name in providers:
        provider_inventory = dict(inventory)
        outcomes[name] = _run_resumable_ai_provider_analysis(
            memory, program, provider_inventory, phase=phase, provider=name,
        )
    recommendations = []
    seen = set()
    for name, outcome in outcomes.items():
        for recommendation in outcome.get("recommendations", []):
            if not isinstance(recommendation, dict):
                continue
            row = {**recommendation, "research_provider": name}
            signature = (
                str(row.get("endpoint") or ""),
                str(row.get("scope_reference") or ""),
                str(row.get("class") or ""),
                " ".join(str(row.get("root_cause_hypothesis") or "").lower().split()),
            )
            if signature in seen:
                continue
            seen.add(signature)
            recommendations.append(row)

    terminal_without_provider_work = {
        "SKIPPED_NO_API_KEY", "SKIPPED_UNSUPPORTED_PROVIDER", "SKIPPED_NO_ENDPOINTS",
    }
    complete = {
        name: (
            outcome.get("coverage_complete") is True
            or str(outcome.get("status") or "").upper() in terminal_without_provider_work
        )
        for name, outcome in outcomes.items()
    }
    coverage_complete = all(complete.values())
    if coverage_complete:
        status = "ANALYZED"
    elif any(outcome.get("status") == "ANALYZED" for outcome in outcomes.values()):
        status = "PARTIAL_ANALYSIS_PENDING"
    elif all(outcome.get("status") == "ALL_PROVIDERS_COOLDOWN" for outcome in outcomes.values()):
        status = "ALL_PROVIDERS_COOLDOWN"
    elif all(outcome.get("status") == "ALL_PROVIDERS_CONFIGURATION_BLOCKED" for outcome in outcomes.values()):
        status = "ALL_PROVIDERS_CONFIGURATION_BLOCKED"
    else:
        status = "ALL_PROVIDERS_FAILED"

    return {
        "status": status,
        "provider": "+".join(providers),
        "recommendations": recommendations,
        "providers_attempted": [
            name for name, outcome in outcomes.items()
            if outcome.get("providers_attempted")
        ],
        "provider_attempts": {
            name: outcome.get("provider_attempts", {}) for name, outcome in outcomes.items()
        },
        "provider_errors": {
            name: outcome.get("errors", outcome.get("provider_errors", []))
            for name, outcome in outcomes.items()
        },
        "providers_skipped_cooldown": [
            row for outcome in outcomes.values()
            for row in outcome.get("providers_skipped_cooldown", [])
        ],
        "providers_blocked_configuration": [
            row for outcome in outcomes.values()
            for row in outcome.get("providers_blocked_configuration", [])
        ],
        "provider_results": {
            name: {
                "status": outcome.get("status"),
                "coverage_complete": complete[name],
                "next_offset": outcome.get("next_offset", 0),
                "candidate_endpoints": outcome.get("candidate_endpoints", 0),
            } for name, outcome in outcomes.items()
        },
        "coverage_complete": coverage_complete,
        "cycle_complete": coverage_complete,
        "candidate_endpoints": max(
            (int(outcome.get("candidate_endpoints", 0) or 0) for outcome in outcomes.values()),
            default=0,
        ),
        "endpoint_count": max(
            (int(outcome.get("endpoint_count", 0) or 0) for outcome in outcomes.values()),
            default=0,
        ),
        "next_offset": min(
            (int(outcome.get("next_offset", 0) or 0) for name, outcome in outcomes.items()
             if not complete[name]),
            default=0,
        ),
        "network_actions_from_model": 0,
    }


@serialized_memory_stage("live_validation")
def _run_resumable_live_checks(memory: research_memory.ResearchMemory, program: dict, inventory: dict,
                                  *, phase: str, max_checks: int, delay: float) -> dict:
    """Resume live validation while isolating server backoffs to the affected origin/asset."""
    handle = str(program.get("handle") or "")
    deferred, reason = heavy_stage_deferred(f"validation:{phase}")
    if deferred:
        memory.record_stage_deferral(handle, phase, reason)
        return {
            "status": "RESOURCE_GUARD_DEFERRED", "reason": reason,
            "checks_run": 0, "results": [], "coverage_complete": False,
            "cycle_complete": False, "candidate_endpoints": 0,
            "processed_endpoints": 0,
        }
    if memory.work_rate_limited(handle, phase):
        return {
            "status": "DEFERRED_PHASE_SERVER_RATE_LIMIT", "checks_run": 0,
            "results": [], "coverage_complete": False, "cycle_complete": False,
            "candidate_endpoints": 0, "processed_endpoints": 0,
        }
    memory.clear_stage_deferral(handle, phase)
    filtered = {**inventory, "observations": []}
    blocked_assets = 0
    for observation in inventory.get("observations", []):
        if not isinstance(observation, dict):
            continue
        scope_ref = str(observation.get("scope_reference") or "")
        manifest = observation.get("surface_manifest") or {}
        endpoints = []
        for endpoint in list(manifest.get("endpoints", [])) + list(manifest.get("wordlist_candidates", [])):
            if not isinstance(endpoint, dict):
                continue
            url = str(endpoint.get("url") or "")
            if not url:
                continue
            if memory.work_rate_limited(handle, phase, asset=url, scope_reference=scope_ref):
                blocked_assets += 1
                continue
            # Wordlist entries are first-class validation queue items, but remain
            # limited to non-mutating HEAD/OPTIONS checks until stronger endpoint
            # semantics are discovered. Every URL is rechecked against live scope
            # by _safe_endpoints immediately before each request.
            if endpoint.get("source") == "hunter350_wordlist":
                endpoint = {
                    **endpoint, "query_parameter_names": [],
                    "class_hints": [], "declared_methods": ["GET", "HEAD"],
                    "wordlist_candidate": True,
                }
            endpoints.append(endpoint)
        if endpoints:
            filtered["observations"].append({
                **observation, "surface_manifest": {**manifest, "endpoints": endpoints},
            })
        elif not manifest.get("endpoints") and not manifest.get("wordlist_candidates"):
            filtered["observations"].append(observation)
    if not filtered["observations"]:
        return {
            "status": "DEFERRED_AFFECTED_ASSETS_RATE_LIMITED" if blocked_assets else "NO_ELIGIBLE_ENDPOINTS",
            "checks_run": 0, "results": [], "coverage_complete": not bool(blocked_assets),
            "cycle_complete": not bool(blocked_assets), "candidate_endpoints": blocked_assets,
            "processed_endpoints": 0, "rate_limited_assets": blocked_assets,
        }
    cursor = memory.work_cursor_for(handle, phase)
    outcome = run_autonomous_live_checks(
        program, filtered, max_checks=max_checks, delay=delay,
        start_offset=int(cursor.get("next_offset", 0) or 0),
        cursor_digest=str(cursor.get("inventory_digest") or ""),
    )
    if blocked_assets:
        # Do not acknowledge this surface page while any candidate is deferred
        # by a target-specific backoff. The next cycle must revisit it.
        outcome["cycle_complete"] = False
        outcome["coverage_complete"] = False
        outcome["deferred_endpoints"] = int(outcome.get("deferred_endpoints", 0) or 0) + blocked_assets
        outcome["rate_limited_assets"] = blocked_assets
    if outcome.get("rate_limited") is True:
        rate_row = next((
            row for row in outcome.get("results", [])
            if isinstance(row, dict) and row.get("status") == "RATE_LIMITED_STOP"
        ), {})
        rate_status = rate_row.get("http_status", 429)
        rate_url = str(rate_row.get("url") or rate_row.get("target_url") or "")
        scope_ref = str(rate_row.get("scope_reference") or "")
        if rate_url and not scope_ref:
            scope_ref = next((
                str(obs.get("scope_reference") or "")
                for obs in filtered.get("observations", [])
                if isinstance(obs, dict)
                and any(str(ep.get("url") or "") == rate_url
                        for ep in (obs.get("surface_manifest") or {}).get("endpoints", [])
                        if isinstance(ep, dict))
            ), "")
        retry_after = int(outcome.get("retry_after_seconds", 60) or 60)
        if rate_url:
            memory.set_work_rate_limit(
                handle, phase, retry_after, "HTTP_" + str(rate_status),
                asset=rate_url, scope_reference=scope_ref,
            )
        else:
            # Missing endpoint attribution: conservatively pause only this phase.
            memory.set_work_rate_limit(handle, phase, retry_after, "HTTP_" + str(rate_status))
    digest = str(outcome.get("inventory_digest") or "")
    if digest:
        memory.set_work_cursor(
            handle, phase, digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_endpoints", 0) or 0),
            cycle_complete=outcome.get("coverage_complete") is True,
        )
    return outcome




def _process_chain_component_evidence(results: list[dict], program: dict) -> dict:
    """Use the same current-policy/current-scope report gate for chain components."""
    handle = str(program.get("handle") or "")
    return process_live_evidence_results(results, handle, program=program)


def _ensure_scope_root_validation_endpoints(scan_result: dict) -> int:
    """Keep each exact in-scope URL root in the deterministic passive validation queue.

    Browser and surface discovery can legitimately return zero route links for a
    sparse or script-rendered page. Without this root candidate, every downstream
    live validator exits early even though the worker has a freshly revalidated
    in-scope URL. The endpoint is metadata only; execution still rechecks scope.
    """
    added = 0
    for observation in scan_result.get("observations", []):
        if not isinstance(observation, dict):
            continue
        url = str(observation.get("url") or "").strip()
        scope_ref = str(observation.get("scope_reference") or "").strip()
        if (not scope_ref or not url.startswith("https://")
                or "?" in url or "#" in url or "@" in url):
            continue
        manifest = observation.setdefault("surface_manifest", {})
        if not isinstance(manifest, dict):
            manifest = {}
            observation["surface_manifest"] = manifest
        endpoints = manifest.setdefault("endpoints", [])
        if not isinstance(endpoints, list):
            endpoints = []
            manifest["endpoints"] = endpoints
        if any(isinstance(row, dict) and str(row.get("url") or "") == url
               for row in endpoints):
            continue
        endpoints.append({
            "url": url,
            "source": "scope_root_fallback",
            "query_parameter_names": [],
            "class_hints": [],
            "declared_methods": ["GET", "HEAD", "OPTIONS"],
            "browser_discovered": False,
        })
        added += 1
    return added


def _nuclei_target_inventory(scan_result: dict) -> list[dict]:
    """Include each observed scope root alongside discovered endpoint candidates.

    run_nuclei_batch re-fetches current structured scope and independently
    rejects candidates outside their exact eligible scope record.
    """
    targets = []
    seen = set()
    for observation in scan_result.get("observations", []):
        if not isinstance(observation, dict):
            continue
        scope_ref = str(observation.get("scope_reference") or "")
        manifest = observation.get("surface_manifest") or {}
        candidates = [observation.get("url")]
        candidates.extend(
            endpoint.get("url")
            for endpoint in manifest.get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("source") != "hunter350_wordlist"
        )
        for raw_url in candidates:
            url = str(raw_url or "").strip()
            key = (url, scope_ref)
            if url and scope_ref and key not in seen:
                seen.add(key)
                targets.append({"url": url, "scope_reference": scope_ref})
    return sorted(targets, key=lambda row: (row["scope_reference"], row["url"]))


def nuclei_template_fingerprint():
    """Load the optional Nuclei adapter only when its stage is explicitly run."""
    from .nuclei_runner import nuclei_template_fingerprint as fingerprint

    return fingerprint()


def nuclei_scope_fingerprint(program):
    """Load the optional Nuclei scope fingerprint only when its stage runs."""
    from .nuclei_runner import nuclei_scope_fingerprint as fingerprint

    return fingerprint(program)


def run_nuclei_batch(program, targets, **kwargs):
    """Load the optional Nuclei executor only when its stage is explicitly run."""
    from .nuclei_runner import run_nuclei_batch as run_batch

    return run_batch(program, targets, **kwargs)


@serialized_memory_stage("nuclei")
def _run_resumable_nuclei(memory: research_memory.ResearchMemory, program: dict,
                          scan_result: dict, *, max_targets: int = 5) -> dict:
    """Resume target pages and rescan when templates change or the refresh interval expires."""
    # Keep the optional scanner and PyYAML out of the normal worker import path.
    # The gate in _research_program() calls this function only after explicit opt-in.
    from .nuclei_runner import (
        owned_interactsh_url,
    )
    handle = str(program.get("handle") or "")
    targets = _nuclei_stage("target_inventory", lambda: _nuclei_target_inventory(scan_result))
    targets.sort(key=lambda item: (item["scope_reference"], item["url"]))
    target_digest = hashlib.sha256("\n".join(
        item["scope_reference"] + "|" + item["url"] for item in targets
    ).encode("utf-8")).hexdigest()
    template_state = _nuclei_stage("template_fingerprint", nuclei_template_fingerprint)
    scope_state = _nuclei_stage("scope_fingerprint", lambda: nuclei_scope_fingerprint(program))
    interactsh = _nuclei_stage("interactsh_configuration", owned_interactsh_url)
    interactsh_token = os.getenv("HUNTER350_NUCLEI_INTERACTSH_TOKEN", "").strip()
    oast_fingerprint = hashlib.sha256((interactsh + "|" + interactsh_token).encode()).hexdigest()
    policy_fingerprint = hashlib.sha256(
        (str(program.get("policy") or "") + "|"
         + str(program.get("research_eligible") is True)).encode("utf-8")
    ).hexdigest()
    # Keep the established cursor digest stable across this policy-metadata
    # addition. Current policy is re-fetched before work is dispatched and again
    # by the remote executor; changing the digest here would invalidate every
    # recent completed cursor even when its target/template/scope inventory is unchanged.
    scan_digest = hashlib.sha256(
        (target_digest + "|" + str(template_state.get("digest") or "")
         + "|" + str(scope_state.get("digest") or "") + "|" + oast_fingerprint).encode("utf-8")
    ).hexdigest()
    cursor = _nuclei_stage(
        "persistent_cursor_read", lambda: memory.work_cursor_for(handle, "nuclei_validation")
    )
    cursor_matches = cursor.get("inventory_digest") == scan_digest
    cursor_complete = cursor.get("cycle_complete") is True
    updated_at = str(cursor.get("updated_at") or "")
    try:
        completed_at = datetime.fromisoformat(updated_at)
        if completed_at.tzinfo is None:
            completed_at = completed_at.replace(tzinfo=UTC)
        age_seconds = max(0.0, (datetime.now(UTC) - completed_at).total_seconds())
    except (TypeError, ValueError):
        age_seconds = float("inf")
    try:
        rescan_interval = max(60, int(os.getenv(
            "HUNTER350_NUCLEI_RESCAN_INTERVAL_SECONDS", "86400"
        )))
    except (TypeError, ValueError):
        rescan_interval = 86400
    if cursor_matches and cursor_complete and age_seconds < rescan_interval:
        return {
            "status": "INVENTORY_ALREADY_SCANNED", "results": [], "checks_run": 0,
            "candidate_endpoints": len(targets), "processed_endpoints": 0,
            "next_offset": 0, "inventory_digest": target_digest,
            "cycle_complete": True, "coverage_complete": True,
            "rescan_due_in_seconds": int(rescan_interval - age_seconds),
            "template_fingerprint_status": template_state.get("status"),
        }
    start_offset = (
        int(cursor.get("next_offset", 0) or 0) if cursor_matches and not cursor_complete else 0
    )

    # Offload heavy Nuclei work to GitHub Actions. Northflank only dispatches,
    # polls and commits verified results into its existing durable cursor.
    # Remote dispatch requires executor readiness to identify the remote
    # executor explicitly; credential presence alone never dispatches, so an
    # explicit HUNTER350_NUCLEI_REMOTE_ENABLED=false kill switch cannot be
    # bypassed by a locally ready stage (LOCAL_NUCLEI_READY takes the local
    # batch path below).
    if _nuclei_executor_readiness()[1] == "REMOTE_GITHUB_ACTIONS_READY":
        from .heavy_executor import (
            HeavyExecutorError,
            dispatch_nuclei_job,
            poll_nuclei_job,
        )
        saved_state = cursor.get("cursor_state", {}) if cursor_matches else {}
        saved_state = saved_state if isinstance(saved_state, dict) else {}
        pending_id = str(saved_state.get("remote_job_id") or "")
        retry_attempt = max(0, min(int(saved_state.get("remote_retry_attempt", 0) or 0), 1000000))
        # Opt-in durable coordinator mirror (never blocks this flow):
        # adoption recovers a dispatched job after local cursor loss,
        # records fence result commits, and releases failures for retry.
        coordinator = None
        coord_manifest = None
        try:
            from .remote_job_service import (
                adopt_dispatched_nuclei,
                compact_coordinator_queue,
                coordinator_from_env,
                expire_stale_jobs,
                nuclei_manifest,
                record_nuclei_dispatch,
                record_nuclei_failure,
                record_nuclei_result,
            )
            coordinator = coordinator_from_env()
            if coordinator is not None:
                coord_manifest = nuclei_manifest(
                    handle=handle, targets=targets, scan_digest=scan_digest,
                    scope_digest=str(scope_state.get("digest") or ""),
                    policy_digest=str(policy_fingerprint or ""),
                    start_offset=start_offset, attempt=retry_attempt)
        except Exception as exc:  # noqa: BLE001 - coordinator mirror is opt-in
            print(f"Remote job coordinator disabled this cycle ({type(exc).__name__}).", flush=True)
            coordinator = None
            coord_manifest = None
        if coordinator is not None:
            # Lifecycle maintenance: reclaim expired leases/deadlines so a
            # crashed worker's job cannot squat the single slot forever,
            # and bound terminal history so the queue cannot fill up.
            expire_stale_jobs(coordinator)
            compact_coordinator_queue(coordinator)
        if coordinator is not None and coord_manifest is not None and not pending_id:
            adopted_id, adopted_epoch = adopt_dispatched_nuclei(
                coordinator, coord_manifest)
            if adopted_id:
                pending_id = adopted_id
                saved_state = {
                    **saved_state,
                    "remote_job_id": adopted_id,
                    "remote_dispatched_epoch": adopted_epoch or time.time(),
                }
                memory.set_work_cursor(
                    handle, "nuclei_validation", scan_digest, start_offset,
                    len(targets), cycle_complete=False,
                    cursor_state={
                        "remote_job_id": adopted_id,
                        "remote_retry_attempt": retry_attempt,
                        "remote_status": "DISPATCHED",
                        "remote_dispatched_epoch": saved_state["remote_dispatched_epoch"],
                        "target_inventory_digest": target_digest,
                        "template_digest": str(template_state.get("digest") or ""),
                        "scope_digest": str(scope_state.get("digest") or ""),
                    },
                )
        try:
            retry_after = float(saved_state.get("remote_retry_after_epoch", 0) or 0)
        except (TypeError, ValueError):
            retry_after = 0
        if not pending_id and retry_after > time.time():
            return {
                "status": "GITHUB_JOB_RETRY_BACKOFF", "results": [],
                "checks_run": 0, "candidate_endpoints": len(targets),
                "processed_endpoints": 0, "next_offset": start_offset,
                "cycle_complete": False, "coverage_complete": False,
                "retry_after_seconds": int(retry_after - time.time()),
            }
        if pending_id:
            if _remote_nuclei_deadline_expired(saved_state):
                memory.set_work_cursor(
                    handle, "nuclei_validation", scan_digest, start_offset,
                    len(targets), cycle_complete=False,
                    cursor_state={
                        "remote_retry_attempt": retry_attempt + 1,
                        "remote_retry_after_epoch": time.time() + min(3600, 60 * (2 ** min(retry_attempt, 6))),
                        "remote_last_status": "EXPIRED_TIMEOUT",
                    },
                )
                if coordinator is not None and coord_manifest is not None:
                    record_nuclei_failure(coordinator, coord_manifest)
                return {
                    "status": "GITHUB_JOB_FAILED_RETRY_SCHEDULED", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            if coordinator is not None and coord_manifest is not None:
                # Reconcile: if the dispatch-time coordinator record failed
                # transiently, record it now from the authoritative cursor
                # pending_id. No-op when the row is already DISPATCHED with
                # this run_ref; fail-soft on any conflict.
                record_nuclei_dispatch(
                    coordinator, coord_manifest, pending_id)
            try:
                remote = poll_nuclei_job(pending_id)
            except HeavyExecutorError as exc:
                print(f"Remote Nuclei result retrieval deferred: {type(exc).__name__}.", flush=True)
                return {
                    "status": "GITHUB_JOB_RETRIEVAL_DEFERRED", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            if remote.get("status") in {"QUEUED", "RUNNING", "RESULT_NOT_READY"}:
                return {
                    "status": "GITHUB_JOB_" + str(remote.get("status")),
                    "results": [], "checks_run": 0,
                    "candidate_endpoints": len(targets), "processed_endpoints": 0,
                    "next_offset": start_offset, "cycle_complete": False,
                    "coverage_complete": False,
                    "remote_job_id": pending_id,
                }
            if remote.get("status") in {"FAILED", "EXPIRED"}:
                memory.set_work_cursor(
                    handle, "nuclei_validation", scan_digest, start_offset,
                    len(targets), cycle_complete=False,
                    cursor_state={
                        "remote_retry_attempt": retry_attempt + 1,
                        "remote_retry_after_epoch": time.time() + min(3600, 60 * (2 ** min(retry_attempt, 6))),
                        "remote_last_status": str(remote.get("status") or "FAILED")[:40],
                    },
                )
                if coordinator is not None and coord_manifest is not None:
                    record_nuclei_failure(coordinator, coord_manifest)
                return {
                    "status": "GITHUB_JOB_FAILED_RETRY_SCHEDULED", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            result_package = remote.get("result", {})
            if result_package.get("scan_digest") != scan_digest:
                return {
                    "status": "GITHUB_RESULT_DIGEST_MISMATCH", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            outcome = result_package.get("outcome")
            if not isinstance(outcome, dict):
                return {
                    "status": "GITHUB_RESULT_INVALID", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            policy_blocked = outcome.get("status") in {
                "BLOCKED_POLICY", "PROGRAM_NOT_RESEARCH_ELIGIBLE",
            }
            memory.set_work_cursor(
                handle, "nuclei_validation", scan_digest,
                int(outcome.get("next_offset", start_offset) or start_offset),
                int(outcome.get("candidate_endpoints", len(targets)) or len(targets)),
                cycle_complete=(outcome.get("coverage_complete") is True or policy_blocked),
                cursor_state={
                    "target_inventory_digest": target_digest,
                    "template_digest": str(result_package.get("template_digest") or ""),
                    "scope_digest": str(scope_state.get("digest") or ""),
                    "policy_digest": policy_fingerprint,
                    "template_fingerprint_status": "REMOTE_FINGERPRINTED" if result_package.get("template_digest") else "REMOTE_FINGERPRINT_UNAVAILABLE",
                    "oast_configuration_digest": oast_fingerprint,
                    "status": str(outcome.get("status") or "")[:80],
                    "remote_job_id": "",
                    "remote_retry_attempt": retry_attempt + 1,
                },
            )
            if coordinator is not None and coord_manifest is not None:
                record_nuclei_result(coordinator, coord_manifest, result_package)
            return outcome
        try:
            request_id = dispatch_nuclei_job(
                handle, targets, start_offset=start_offset,
                target_digest=target_digest, scan_digest=scan_digest,
                max_targets=max_targets, attempt=retry_attempt,
            )
            if not request_id:
                return {
                    "status": "GITHUB_HEAVY_SLOT_BUSY", "results": [],
                    "checks_run": 0, "candidate_endpoints": len(targets),
                    "processed_endpoints": 0, "next_offset": start_offset,
                    "cycle_complete": False, "coverage_complete": False,
                }
            memory.set_work_cursor(
                handle, "nuclei_validation", scan_digest, start_offset,
                len(targets), cycle_complete=False,
                cursor_state={
                    "remote_job_id": request_id,
                    "remote_retry_attempt": retry_attempt,
                    "remote_status": "DISPATCHED",
                    "remote_dispatched_epoch": time.time(),
                    "target_inventory_digest": target_digest,
                    "template_digest": str(template_state.get("digest") or ""),
                    "scope_digest": str(scope_state.get("digest") or ""),
                },
            )
            if coordinator is not None and coord_manifest is not None:
                record_nuclei_dispatch(coordinator, coord_manifest, request_id)
            return {
                "status": "GITHUB_JOB_DISPATCHED", "results": [],
                "checks_run": 0, "candidate_endpoints": len(targets),
                "processed_endpoints": 0, "next_offset": start_offset,
                "cycle_complete": False, "coverage_complete": False,
                "remote_job_id": request_id,
            }
        except HeavyExecutorError as exc:
            print(f"Remote Nuclei dispatch deferred: {type(exc).__name__}.", flush=True)
            memory.set_work_cursor(
                handle, "nuclei_validation", scan_digest, start_offset,
                len(targets), cycle_complete=False,
                cursor_state={
                    "remote_retry_attempt": retry_attempt + 1,
                    "remote_retry_after_epoch": time.time() + min(3600, 60 * (2 ** min(retry_attempt, 6))),
                    "remote_last_status": "DISPATCH_FAILED",
                },
            )
            return {
                "status": "GITHUB_JOB_DISPATCH_FAILED", "results": [],
                "checks_run": 0, "candidate_endpoints": len(targets),
                "processed_endpoints": 0, "next_offset": start_offset,
                "cycle_complete": False, "coverage_complete": False,
            }
    outcome = _nuclei_stage("batch_execution", lambda: run_nuclei_batch(
        program, targets, start_offset=start_offset,
        cursor_digest=target_digest, max_targets=max_targets,
        template_fingerprint=template_state,
    ))
    if outcome.get("status") not in {
        "NUCLEI_BINARY_UNAVAILABLE", "NUCLEI_TEMPLATE_DIRECTORY_MISSING",
        "DISABLED_BY_CONFIGURATION", "BLOCKED_POLICY",
    }:
        memory.set_work_cursor(
            handle, "nuclei_validation", scan_digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_endpoints", 0) or 0),
            cycle_complete=outcome.get("coverage_complete") is True,
            cursor_state={
                "target_inventory_digest": target_digest,
                "template_digest": str(template_state.get("digest") or ""),
                "scope_digest": str(scope_state.get("digest") or ""),
                "template_fingerprint_status": str(template_state.get("status") or ""),
                "oast_configuration_digest": oast_fingerprint,
                "status": str(outcome.get("status") or "")[:80],
            },
        )
    return outcome


@serialized_memory_stage("ssrf_chain_validation")
def _run_resumable_ssrf_checks(memory: research_memory.ResearchMemory, program: dict,
                                  scan_result: dict, redirector_results: list[dict],
                                  *, max_checks: int, delay: float) -> dict:
    """Resume callback-verified SSRF checks and reuse only previously observed redirectors."""
    handle = str(program.get("handle") or "")
    if memory.work_rate_limited(handle, "ssrf_chain"):
        return {
            "status": "DEFERRED_SERVER_RATE_LIMIT", "checks_run": 0,
            "results": [], "coverage_complete": False, "cycle_complete": False,
            "candidate_fetchers": 0, "processed_fetchers": 0,
        }
    cursor = memory.work_cursor_for(handle, "ssrf_chain")
    retained_redirectors = [
        {
            "url": str(row.get("target_url") or ""),
            "scope_reference": str(row.get("scope_reference") or ""),
            "parameter": str(row.get("parameter") or ""),
            "latest_status": str(row.get("latest_status") or ""),
        }
        for row in memory.open_leads(handle)
        if str(row.get("check") or row.get("class") or "").lower() == "open_redirect_canary"
        and str(row.get("latest_status") or "").upper() == "REDIRECT_SIGNAL_OWNED_CALLBACK"
    ]
    outcome = run_autonomous_ssrf_chain_checks(
        program, scan_result, redirector_results, retained_redirectors,
        max_checks=max_checks, delay=delay,
        start_offset=int(cursor.get("next_offset", 0) or 0),
        cursor_digest=str(cursor.get("inventory_digest") or ""),
    )
    if outcome.get("rate_limited") is True:
        memory.set_work_rate_limit(
            handle, "ssrf_chain", int(outcome.get("retry_after_seconds", 60) or 60),
            "HTTP_SSRF_RATE_LIMIT",
        )
    digest = str(outcome.get("inventory_digest") or "")
    if digest:
        memory.set_work_cursor(
            handle, "ssrf_chain", digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_fetchers", 0) or 0),
            cycle_complete=outcome.get("cycle_complete") is True,
        )
    return outcome


def _run_resumable_fixture_validators(memory: research_memory.ResearchMemory, program: dict,
                                       tasks: list[dict] | None, *, limit: int) -> dict:
    """Resume every configured owned-fixture class across worker cycles."""
    handle = str(program.get("handle") or "")
    # Fixture validators are bounded HTTPS requests to a researcher-owned
    # service, not memory-dominant browser/Nuclei work. Schedule them in a
    # shared low-memory slot so the heavy-stage admission threshold cannot
    # starve fixture evidence indefinitely; concurrency remains capped at two.
    cursor = memory.work_cursor_for(handle, "approved_class_fixtures")
    outcome = run_approved_fixture_validators(
        program, tasks, limit=limit,
        start_offset=int(cursor.get("next_offset", 0) or 0),
        cursor_digest=str(cursor.get("inventory_digest") or ""),
    )
    if outcome.get("rate_limited") is True:
        memory.set_work_rate_limit(
            handle, "approved_class_fixtures", int(outcome.get("retry_after_seconds", 60) or 60),
            "HTTP_APPROVED_FIXTURE_RATE_LIMIT",
        )
    digest = str(outcome.get("inventory_digest") or "")
    if digest:
        memory.set_work_cursor(
            handle, "approved_class_fixtures", digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_classes", 0) or 0),
            cycle_complete=outcome.get("cycle_complete") is True,
        )
    return outcome


def _browser_memory_abort_deferral_seconds(attempts: int) -> int:
    """Bounded escalating deferral after zero-page browser memory aborts.

    300s doubling per consecutive abort, capped at one hour. This never
    raises any memory limit; it only stops immediately relaunching Chromium
    into the same 488 MB cgroup pressure that just aborted it.
    """
    exponent = max(0, min(int(attempts) - 1, 4))
    return min(3600, 300 * (2 ** exponent))


def _run_resumable_browser_recon(memory: research_memory.ResearchMemory, program: dict,
                                   scan_result: dict, *, max_pages: int,
                                   phase: str = "browser_recon") -> dict:
    """Resume browser page coverage without silently skipping failed pages."""
    handle = str(program.get("handle") or "")
    cursor = memory.work_cursor_for(handle, phase)
    outcome = run_browser_recon(
        program, scan_result, max_pages=max_pages,
        start_offset=int(cursor.get("next_offset", 0) or 0),
        cursor_digest=str(cursor.get("inventory_digest") or ""),
    )
    if outcome.get("rate_limited") is True:
        memory.set_work_rate_limit(
            handle, phase, int(outcome.get("retry_after_seconds", 60) or 60),
            "HTTP_" + str(next((
                row.get("http_status") for row in outcome.get("pages", [])
                if isinstance(row, dict) and row.get("status") == "BROWSER_RATE_LIMITED"
            ), 429)),
        )
    digest = str(outcome.get("inventory_digest") or "")
    cursor_state = None
    processed_pages = outcome.get("processed_pages", outcome.get("pages_rendered", 0))
    try:
        processed_pages = max(0, int(processed_pages or 0))
    except (TypeError, ValueError):
        processed_pages = 0
    if outcome.get("status") == "BROWSER_MEMORY_PRESSURE_ABORTED" and processed_pages == 0:
        # The watchdog aborted before any page completed (typically during
        # Chromium launch under cgroup pressure). Idle admission will pass
        # again next cycle and relaunch into the identical spike unless a
        # deferral is recorded, so escalate through the existing work
        # rate-limit mechanism instead. The attempt count rides in the
        # cursor_state so it survives restarts but resets on any outcome
        # that makes progress (cursor_state is rebuilt each set_work_cursor).
        prior_attempts = 0
        prior_state = cursor.get("cursor_state") if isinstance(cursor, dict) else None
        if (digest and isinstance(prior_state, dict)
                and str(cursor.get("inventory_digest") or "") == digest):
            try:
                prior_attempts = max(0, int(prior_state.get("memory_abort_attempts", 0) or 0))
            except (TypeError, ValueError):
                prior_attempts = 0
        attempts = prior_attempts + 1
        deferral_seconds = _browser_memory_abort_deferral_seconds(attempts)
        memory.set_work_rate_limit(handle, phase, deferral_seconds, "BROWSER_MEMORY_PRESSURE")
        outcome = {
            **outcome,
            "memory_abort_attempts": attempts,
            "memory_abort_deferral_seconds": deferral_seconds,
        }
        cursor_state = {"memory_abort_attempts": attempts}
    if digest:
        # On a zero-page abort the browser outcome's next_offset is the
        # unprocessed seed offset, so this preserves the cursor exactly.
        memory.set_work_cursor(
            handle, phase, digest,
            int(outcome.get("next_offset", 0) or 0),
            int(outcome.get("candidate_pages", 0) or 0),
            cycle_complete=outcome.get("coverage_complete") is True,
            cursor_state=cursor_state,
        )
    return outcome


# Consecutive persisted guard deferrals after which a heavy stage earns an
# early, low-memory attempt at cycle start (browser recon, chain components).
# The guard thresholds themselves are unchanged: the early attempt is simply
# measured before surface discovery and the rest of the cycle inflate the
# working set, which is what deterministically starved these stages before.
_STARVED_STAGE_DEFERRAL_THRESHOLD = 2


def _stage_deferral_count(memory, handle: str, phase: str) -> int:
    """Consecutive persisted guard deferrals for a phase (0 when unavailable)."""
    try:
        row = memory.stage_deferral(handle, phase)
        return max(0, int(row.get("count", 0) or 0))
    except (AttributeError, TypeError, ValueError):
        return 0


def _run_chain_component_stage(memory, handle, selected, *, delay, record_deferral=True):
    """Build the chain frontier from persisted candidates and revalidate components.

    Shared by the normal late-cycle path and the starved early-window path;
    both read the same persisted candidate/frontier state, so an early
    execution and a late execution are indistinguishable to cursors. The
    chain_components cursor is persisted here exactly as the former inline
    block did: a guard deferral preserves next_offset and records a durable
    deferral reason so a later cycle can retry at cycle start, when the
    working set is smallest. Server rate limits stay governed by the
    work_rate_limits ledger and never count as resource deferrals.
    """
    program_chain_candidates = memory.chain_candidates(handle)
    program_contextual_dependencies = memory.contextual_dependencies_for(handle)
    hypothesis_cursor = memory.work_cursor_for(handle, "chain_hypotheses")
    chain_queue = build_chain_validation_queue(
        program_chain_candidates,
        max_plans=_positive_int("HUNTER350_MAX_CHAIN_HYPOTHESES_PER_CYCLE", 500, 1),
        start_offset=int(hypothesis_cursor.get("next_offset", 0) or 0),
        cursor_digest=str(hypothesis_cursor.get("inventory_digest") or ""),
        cursor_state=hypothesis_cursor.get("cursor_state"),
        context_nodes=program_contextual_dependencies,
    )
    chain_plans = (chain_queue or {}).get("plans", [])
    component_cursor = memory.work_cursor_for(handle, "chain_components")
    component_inventory = chain_queue.get("component_inventory", [])
    component_digest = str(chain_queue.get("candidate_digest") or "")
    prior_component_state = component_cursor.get("cursor_state") or {}
    prior_executor_state = (
        prior_component_state.get("executor_cursor_state")
        if isinstance(prior_component_state, dict) else None
    )
    prior_executor_digest = (
        str(prior_component_state.get("executor_inventory_digest") or "")
        if isinstance(prior_component_state, dict) else ""
    )
    component_start_offset = (
        int(component_cursor.get("next_offset", 0) or 0)
        if str(component_cursor.get("inventory_digest") or "") == component_digest
        else 0
    )
    if memory.work_rate_limited(handle, "chain_components"):
        chain_execution = {
            "status": "DEFERRED_SERVER_RATE_LIMIT", "results": [],
            "components_revalidated": 0,
            "candidate_components": len(component_inventory),
            "pending_components": component_inventory,
            "next_offset": component_start_offset,
            "cycle_complete": False, "coverage_complete": False,
        }
    else:
        chain_deferred, chain_guard_reason = heavy_stage_deferred("chain_component_revalidation")
        if chain_deferred:
            if record_deferral:
                memory.record_stage_deferral(
                    handle, "chain_component_revalidation", chain_guard_reason,
                )
            chain_execution = {
                "status": "RESOURCE_GUARD_DEFERRED", "reason": chain_guard_reason,
                "results": [], "components_revalidated": 0,
                "components_processed": 0,
                "candidate_components": len(component_inventory),
                "pending_components": component_inventory,
                "next_offset": component_start_offset,
                "cycle_complete": False, "coverage_complete": False,
            }
        else:
            memory.clear_stage_deferral(handle, "chain_component_revalidation")
            chain_execution = execute_chain_revalidation(
                selected, chain_plans, run_autonomous_live_checks,
                delay=delay,
                component_inventory=component_inventory,
                start_offset=component_start_offset,
                cursor_digest=prior_executor_digest,
                cursor_state=prior_executor_state,
                max_components=_chain_components_per_cycle(),
                rate_limit_checker=lambda url, scope_ref: memory.work_rate_limited(
                    handle, "chain_components", asset=url, scope_reference=scope_ref
                ),
            )
    if chain_execution.get("rate_limited") is True:
        limited_component = next((
            row for row in chain_execution.get("results", [])
            if isinstance(row, dict) and row.get("status") == "COMPONENT_REVALIDATION_INCOMPLETE"
            and row.get("validator_status") == "RATE_LIMITED_STOP"
        ), {})
        limited_endpoint = str(limited_component.get("endpoint") or "")
        if limited_endpoint:
            memory.set_work_rate_limit(
                handle, "chain_components",
                int(chain_execution.get("retry_after_seconds", 60) or 60),
                "HTTP_CHAIN_COMPONENT_RATE_LIMIT",
                asset=limited_endpoint,
                scope_reference=str(limited_component.get("scope_reference") or ""),
            )
        else:
            memory.set_work_rate_limit(
                handle, "chain_components",
                int(chain_execution.get("retry_after_seconds", 60) or 60),
                "HTTP_CHAIN_COMPONENT_RATE_LIMIT",
            )
    executor_inventory_digest = str(
        chain_execution.get("inventory_digest") or prior_executor_digest
    )
    executor_cursor_state = chain_execution.get("cursor_state")
    if not isinstance(executor_cursor_state, dict):
        executor_cursor_state = prior_executor_state if isinstance(prior_executor_state, dict) else {}
    memory.set_work_cursor(
        handle, "chain_components", str(chain_queue.get("candidate_digest") or ""),
        int(chain_execution.get("next_offset", component_start_offset) or 0),
        int(chain_execution.get("candidate_components", 0) or 0),
        cycle_complete=chain_execution.get("cycle_complete") is True,
        cursor_state={
            "coverage_complete": chain_execution.get("coverage_complete") is True,
            "components_revalidated": int(chain_execution.get("components_revalidated", 0) or 0),
            "historical_components_revalidated": int(
                chain_execution.get("historical_components_revalidated",
                                    (component_cursor.get("cursor_state") or {}).get(
                                        "historical_components_revalidated",
                                        (component_cursor.get("cursor_state") or {}).get("components_revalidated", 0)
                                    )) or 0
            ),
            "status": str(chain_execution.get("status") or "")[:80],
            "executor_inventory_digest": executor_inventory_digest,
            "executor_cursor_state": executor_cursor_state,
        },
    )
    return chain_queue, chain_execution


def _research_program(memory: research_memory.ResearchMemory, selected: dict, sequence_number: int,
                      discovered_count: int, due_count: int) -> dict:
    """Process one program; return a compact outcome for the cycle summary."""
    handle = str(selected.get("handle") or "")
    # Policy labels are metadata for activity-level decisions, never a reason
    # to discard an otherwise research-eligible program from the research cycle.
    status = _program_policy_status(selected)
    print(
        f"Researching @{handle}; policy_classification={status}; "
        "activity decisions are evaluated at their execution boundary.",
        flush=True,
    )

    delay = _program_request_delay(selected)
    try:
        previous_checkpoint = memory.checkpoint_for(handle)
        previous_phase = str(previous_checkpoint.get("phase") or "")
        memory.record_checkpoint(handle, "PROGRAM_STARTED", {
            "sequence_number": sequence_number,
            "discovered_programs": discovered_count,
            "previous_phase": previous_phase,
            "recovery_mode": "FRESH_SCOPE_AND_POLICY_REDISCOVERY" if previous_phase and previous_phase != "PROGRAM_COMPLETED" else "NEW_INVESTIGATION",
        })
        asset_cursor = memory.scope_cursor_for(handle)
        # Fair-scheduling early windows. A heavy stage deferred by the memory
        # guard on consecutive cycles previously re-decided at the same
        # memory-polluted point every cycle and could starve indefinitely.
        # Once deferrals are persisted, the stage earns an attempt here --
        # before surface discovery inflates the working set -- using only
        # persisted inputs (browser seeds / chain candidates). Admission
        # limits are unchanged: a still-deferred stage records its reason,
        # keeps its cursor, and every other stage proceeds normally.
        early_browser_result = None
        browser_deferral_recorded_early = False
        if (
            _stage_deferral_count(memory, handle, "browser_recon")
            >= _STARVED_STAGE_DEFERRAL_THRESHOLD
            and not memory.work_rate_limited(handle, "browser_recon")
            and os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true"
            and memory.browser_seeds(handle)
        ):
            early_deferred, early_reason = heavy_stage_deferred("browser_recon")
            if early_deferred:
                memory.record_stage_deferral(handle, "browser_recon", early_reason)
                browser_deferral_recorded_early = True
                print(
                    f"Resource guard deferred early-window browser recon @{handle}: "
                    f"{early_reason}; it retries next cycle.",
                    flush=True,
                )
            else:
                try:
                    early_browser_result = _run_resumable_browser_recon(
                        memory, selected,
                        {"observations": memory.browser_seeds(handle)},
                        max_pages=_positive_int("HUNTER350_BROWSER_MAX_PAGES", 10, 1),
                    )
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    early_browser_result = {"status": "BROWSER_ERROR", "error_type": type(exc).__name__,
                                            "error": str(exc)[:180],
                                            "pages_rendered": 0, "endpoints_discovered": 0}
                memory.clear_stage_deferral(handle, "browser_recon")
                print(
                    f"Early-window browser recon @{handle}: "
                    f"status={early_browser_result.get('status')}; "
                    f"pages={early_browser_result.get('pages_rendered', 0)}.",
                    flush=True,
                )
        early_chain_queue = None
        early_chain_execution = None
        chain_deferral_recorded_early = False
        if (
            _stage_deferral_count(memory, handle, "chain_component_revalidation")
            >= _STARVED_STAGE_DEFERRAL_THRESHOLD
            and not memory.work_rate_limited(handle, "chain_components")
            and memory.chain_candidates(handle)
        ):
            candidate_queue, candidate_execution = _run_chain_component_stage(
                memory, handle, selected, delay=delay,
            )
            if candidate_execution.get("status") == "RESOURCE_GUARD_DEFERRED":
                chain_deferral_recorded_early = True
            else:
                early_chain_queue, early_chain_execution = candidate_queue, candidate_execution
                print(
                    f"Early-window chain component revalidation @{handle}: "
                    f"status={candidate_execution.get('status')}; "
                    f"components={candidate_execution.get('components_revalidated', 0)}.",
                    flush=True,
                )
        if memory.work_rate_limited(handle, "surface_discovery"):
            scan_result = {
                "status": "SURFACE_DISCOVERY_DEFERRED_SERVER_RATE_LIMIT",
                "scanned": [], "observations": [],
                "scope_coverage": {"coverage_complete": False, "cycle_complete": False,
                                   "wildcard_discovery_complete": False},
                "rate_limited": True,
            }
        else:
            scan_result = scan_program(
                selected,
                max_assets=MAX_SCOPE_ASSETS_PER_CYCLE,
                delay=delay,
                asset_offset=int(asset_cursor.get("next_offset", 0) or 0),
                asset_cursor_digest=str(asset_cursor.get("scope_digest") or ""),
                surface_cursors=memory.surface_cursors_for(handle),
                wildcard_cursors=memory.wildcard_cursors_for(handle),
                wildcard_inventory=memory.wildcard_inventory_for(handle),
                rate_limit_checker=lambda url, scope_ref: memory.work_rate_limited(
                    handle, "surface_discovery", asset=url, scope_reference=scope_ref
                ),
            )
        for surface_row in scan_result.get("observations", []):
            if isinstance(surface_row, dict) and surface_row.get("rate_limited") is True:
                memory.set_work_rate_limit(
                    handle, "surface_discovery",
                    int(surface_row.get("retry_after_seconds", 60) or 60),
                    "HTTP_SURFACE_RATE_LIMIT",
                    asset=str(surface_row.get("url") or ""),
                    scope_reference=str(surface_row.get("scope_reference") or ""),
                )
        coverage = scan_result.get("scope_coverage") or {}
        _persist_scope_cursor(memory, handle, coverage)
        for scope_ref, cursor_row in (coverage.get("wildcard_cursor_updates") or {}).items():
            if isinstance(cursor_row, dict):
                memory.set_wildcard_cursor(handle, scope_ref, cursor_row)
        for scope_ref, discovered_hosts in (coverage.get("wildcard_inventory_updates") or {}).items():
            if isinstance(discovered_hosts, list):
                memory.merge_wildcard_inventory(handle, scope_ref, discovered_hosts)
        print(
            f"Scope pagination @{handle}: page={coverage.get('page_start', 0)}:"
            f"{coverage.get('page_end_exclusive', 0)}/"
            f"{coverage.get('total_eligible_targets', 0)} eligible targets; "
            f"cycle_complete={coverage.get('cycle_complete', False)}; "
            f"wildcard_ct_caught_up={coverage.get('wildcard_discovery_complete', True)}; "
            f"wildcard_coverage={coverage.get('wildcard_coverage_status', 'NOT_APPLICABLE')}.",
            flush=True,
        )
        memory.record_checkpoint(handle, "SURFACE_DISCOVERED", {
            "scanned_assets": len(scan_result.get("scanned", [])),
            "scope_coverage": scan_result.get("scope_coverage", {}),
            "observations": len(scan_result.get("observations", [])),
        })
        if scan_result.get("observations"):
            # Persist bounded (url, scope_reference) seeds so a starved browser
            # stage can attempt its next page at cycle start next cycle.
            # Scope is re-verified against freshly fetched assets inside
            # browser recon on every run; seeds alone authorize nothing.
            memory.record_browser_seeds(handle, scan_result.get("observations", []))
        browser_result = {"status": "DISABLED", "pages_rendered": 0, "endpoints_discovered": 0}
        if early_browser_result is not None:
            browser_result = early_browser_result
        elif memory.work_rate_limited(handle, "browser_recon"):
            browser_result = {"status": "DEFERRED_SERVER_RATE_LIMIT",
                              "pages_rendered": 0, "endpoints_discovered": 0,
                              "coverage_complete": False, "cycle_complete": False}
        elif os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true":
            browser_deferred, browser_guard_reason = heavy_stage_deferred("browser_recon")
            pressure = memory_snapshot()
            print(
                f"Resource guard memory @{handle}: "
                f"raw={pressure.get('current_mb', 'unknown')}MB/"
                f"limit={pressure.get('limit_mb', 'unknown')}MB; "
                f"effective={pressure.get('effective_current_mb', pressure.get('current_mb', 'unknown'))}MB; "
                f"reclaimable={pressure.get('reclaimable_mb', 0)}MB; "
                f"raw_available={pressure.get('available_mb', 'unknown')}MB; "
                f"effective_available={pressure.get('effective_available_mb', pressure.get('available_mb', 'unknown'))}MB; "
                f"working_set={pressure.get('working_set_mb', 'unknown')}MB; peak={pressure.get('memory_peak_mb', 'unknown')}MB.",
                flush=True,
            )
            if browser_deferred:
                if not browser_deferral_recorded_early:
                    memory.record_stage_deferral(handle, "browser_recon", browser_guard_reason)
                browser_result = {"status": "RESOURCE_GUARD_DEFERRED",
                                  "reason": browser_guard_reason,
                                  "pages_rendered": 0, "endpoints_discovered": 0,
                                  "coverage_complete": False, "cycle_complete": False}
                print(
                    f"Resource guard deferred browser recon @{handle}: "
                    f"{browser_guard_reason}; it resumes next cycle.",
                    flush=True,
                )
            else:
                try:
                    browser_result = _run_resumable_browser_recon(
                        memory, selected, scan_result,
                        max_pages=_positive_int("HUNTER350_BROWSER_MAX_PAGES", 10, 1),
                    )
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    browser_result = {"status": "BROWSER_ERROR", "error_type": type(exc).__name__,
                                      "error": str(exc)[:180],
                                      "pages_rendered": 0, "endpoints_discovered": 0}
                memory.clear_stage_deferral(handle, "browser_recon")
        if browser_result.get("rate_limited") is True:
            memory.set_work_rate_limit(
                handle, "browser_recon", int(browser_result.get("retry_after_seconds", 60) or 60),
                "HTTP_BROWSER_RATE_LIMIT", 
            )
        root_validation_candidates = _ensure_scope_root_validation_endpoints(scan_result)
        if root_validation_candidates:
            print(
                f"Deterministic validation inventory @{handle}: "
                f"scope_root_candidates_added={root_validation_candidates}; "
                "execution still requires fresh exact-scope authorization.",
                flush=True,
            )
        memory.record_checkpoint(handle, "BROWSER_RECON_COMPLETED", {
            "status": str(browser_result.get("status") or "UNKNOWN"),
            "pages_rendered": int(browser_result.get("pages_rendered", 0) or 0),
            "endpoints_discovered": int(browser_result.get("endpoints_discovered", 0) or 0),
            "registration_candidates": sum(
                len(row.get("registration_candidates", []))
                for row in (browser_result.get("pages", []) or [])
                if isinstance(row, dict) and isinstance(row.get("registration_candidates", []), list)
            ),
            "registration_submissions": 0,
        })
        # Persist sanitized browser-observed signup candidates (URL + field NAMES
        # only) so signup-endpoint discovery can verify them directly next cycle
        # instead of burning the probe budget on blind path sweeps.
        memory.record_registration_candidates(handle, [
            {"endpoint": str(candidate.get("action_url") or ""),
             "fields": [str(f) for f in (candidate.get("field_names") or [])[:10]]}
            for row in (browser_result.get("pages", []) or [])
            if isinstance(row, dict)
            for candidate in (row.get("registration_candidates") or [])
            if isinstance(candidate, dict)
        ])
        # Feed retained leads back into reasoning so previous discoveries influence
        # new hypotheses, rather than being stored and forgotten.
        prior_leads = memory.open_leads(handle)
        followup_inventory = followup_scan_result(prior_leads)
        research_inventory = {
            **scan_result,
            "observations": list(scan_result.get("observations", []))
                + list(followup_inventory.get("observations", [])),
        }
        research_inventory["contextual_dependencies"] = [
            {**node, "program": handle}
            for observation in research_inventory.get("observations", [])
            if isinstance(observation, dict)
            for node in ((observation.get("surface_manifest") or {}).get("external_references") or [])
            if isinstance(node, dict)
        ]
        research_inventory["validation_feedback"] = sanitize_validation_feedback(prior_leads)
        research_inventory["public_poc_patterns"] = public_poc_patterns(limit=30)
        ai_phase_key = _ai_phase_key(coverage)
        ai_result = _run_resumable_ai_analysis(
            memory, selected, research_inventory,
            phase="ai_triage_" + ai_phase_key,
        )
        memory.record_ai_hypotheses(handle, ai_result.get("recommendations", []))
        if ai_result.get("coverage_complete") is True:
            memory.complete_ai_pending(handle, "PRIMARY_ANALYSIS_PENDING")
        elif str((ai_result or {}).get("status", "")).upper() in {
            "ANALYZED", "PARTIAL_ANALYSIS_PENDING", "ALL_PROVIDERS_COOLDOWN", "ALL_PROVIDERS_CONFIGURATION_BLOCKED",
            "ALL_PROVIDERS_FAILED", "SKIPPED_NO_API_KEY", "SKIPPED_UNSUPPORTED_PROVIDER",
        }:
            memory.record_ai_pending(handle, "PRIMARY_ANALYSIS_PENDING", {
                "status": (ai_result or {}).get("status"),
                "endpoint_count": (ai_result or {}).get("endpoint_count", 0),
                "resume_strategy": "resume_endpoint_page_from_persistent_ai_cursor",
                "next_offset": ai_result.get("next_offset", 0),
                "candidate_endpoints": ai_result.get("candidate_endpoints", 0),
            })
            print(
                f"AI analysis for @{handle} deferred; status={ai_result.get('status')}; "
                f"provider={ai_result.get('provider', 'none')}; "
                f"attempts={ai_result.get('provider_attempts', {})}; "
                f"errors={_redact_provider_detail(str(ai_result.get('provider_errors', ai_result.get('errors', []))), limit=240)}; "
                f"cooldown_state={_redact_provider_detail(str(ai_result.get('providers_skipped_cooldown', [])), limit=500)}; "
                f"configuration_state={_redact_provider_detail(str(ai_result.get('providers_blocked_configuration', [])), limit=500)}; "
                "deterministic validation continues and the AI task is queued for retry.",
                flush=True,
            )
        memory.record_checkpoint(handle, "PRIMARY_AI_TRIAGE_COMPLETED", {
            "status": str((ai_result or {}).get("status") or "UNKNOWN"),
            "provider": str((ai_result or {}).get("provider") or "none"),
            "endpoint_count": int((ai_result or {}).get("endpoint_count", 0) or 0),
            "recommendations": len((ai_result or {}).get("recommendations", [])),
        })
        validation_queue = build_validation_queue(selected, research_inventory, ai_result)
        raw_tasks = memory.enrich_tasks_with_application_context(
            handle, (validation_queue or {}).get("tasks", [])
        )
        tasks = prioritize_tasks(raw_tasks, prior_leads,
                                 class_stats=memory.class_research_stats(handle),
                                 contextual_stats=memory.contextual_research_stats(handle))
        # AI/retained class hypotheses are hints only; merge them into the exact
        # discovered route so the appropriate owned-fixture validator can run.
        task_hints = {}
        for task in tasks:
            if isinstance(task, dict):
                key = (str(task.get("endpoint") or ""),
                       str(task.get("scope_reference") or ""))
                if key[0] and key[1] and task.get("class"):
                    task_hints.setdefault(key, set()).add(str(task["class"]).lower())
        for observation in scan_result.get("observations", []):
            if not isinstance(observation, dict):
                continue
            scope_ref = str(observation.get("scope_reference") or "")
            manifest = observation.get("surface_manifest") or {}
            for endpoint in manifest.get("endpoints", []):
                if not isinstance(endpoint, dict):
                    continue
                key = (str(endpoint.get("url") or ""), scope_ref)
                hints = {str(value).lower() for value in endpoint.get("class_hints", [])}
                hints.update(task_hints.get(key, set()))
                endpoint["class_hints"] = sorted(hints)
        # Ask for program-scoped credentials when authorization research needs them.
        # Secrets are never persisted in research memory or included in the email.
        # When the per-cycle task list is empty (for example the selective-AI
        # policy deferred triage), retained chain components, leads (which carry
        # check labels, not canonical classes), and the merged surface hints
        # still represent the program's authorization-relevant surface.
        request_tasks = tasks
        if not request_tasks:
            hint_pairs = [
                (hint, str(endpoint.get("url") or ""))
                for observation in scan_result.get("observations", [])
                if isinstance(observation, dict)
                for endpoint in (observation.get("surface_manifest") or {}).get("endpoints", [])
                if isinstance(endpoint, dict)
                for hint in (endpoint.get("class_hints", []) or [])
            ]
            request_tasks = retained_auth_request_tasks(
                chain_rows=memory.chain_candidates(handle),
                lead_rows=prior_leads,
                hint_pairs=hint_pairs,
            )[:40]
        account_request = account_request_summary(selected, request_tasks)
        registration_result = {"status": "NOT_ATTEMPTED"}
        if _account_setup_skip_enabled(handle):
            # Operator opt-out (H350_ACCT_SETUP_SKIP[_HANDLE]): no provisioning
            # attempts and no setup-request emails for this program. Account-
            # dependent live checks stay deferred fail-closed; every other
            # validation path and the fair queue keep moving.
            account_request = {**account_request, "needed": False,
                               "skipped_by_operator": True,
                               "registration_status": "SKIPPED_BY_OPERATOR"}
            registration_result = {"status": "SKIPPED_BY_OPERATOR"}
            print(
                f"Account setup for @{handle} skipped by operator; provisioning and "
                "setup emails are disabled. Account-dependent checks stay deferred; "
                "other research continues.",
                flush=True,
            )
        elif memory.program_rate_limited(handle):
            registration_result = {"status": "DEFERRED_SERVER_RATE_LIMIT"}
        elif _provisioning_needed(account_request):
            try:
                print(_provisioning_readiness_line(handle, memory), flush=True)
            except Exception as readiness_exc:  # noqa: BLE001 - readiness reporting never blocks
                print(f"Provisioning readiness line unavailable: {type(readiness_exc).__name__}.", flush=True)
            # Any authorization-dependent program attempts provisioning, not
            # just two-account classes. One-account checks must also reach this
            # readiness path; the vault pair satisfies both one- and two-account
            # readiness, while the two-account cap remains enforced by labels.
            try:
                from .registration import (
                    _program_env_handle,
                    provision_configured_program_accounts,
                )
                # Autonomous discovery first (operator standing authorization):
                # if no endpoint is configured, discover one in live scope with
                # non-creating probes and cache the configuration on /data.
                discovered = memory.registration_discovery_cache(handle)
                env_handle = _program_env_handle(handle)
                configured_endpoint = os.getenv(
                    f"H350_REG_{env_handle}_ENDPOINT", ""
                ).strip()
                if not configured_endpoint and not discovered.get("endpoint"):
                    # Endpoint research is non-creating and remains useful even
                    # when the published program policy has not granted signup.
                    discovery_backoff = memory.work_rate_limit_info(handle, "signup_discovery")
                    if discovery_backoff.get("reason") in {
                        "ABORTED_BLOCKED", "BUDGET_EXHAUSTED"
                    }:
                        memory.clear_work_rate_limit(handle, "signup_discovery")
                        discovery_backoff = {"rate_limited": False}
                    if discovery_backoff.get("rate_limited"):
                        discovered = {"status": "DISCOVERY_BACKOFF_ACTIVE"}
                        registration_result = {
                            "status": "DISCOVERY_BACKOFF_ACTIVE", "created": 0,
                            "hint": f"retry in {discovery_backoff['retry_after_seconds']}s",
                        }
                    else:
                        discovered = _discover_registration_configuration(
                            handle, account_request, memory, program=selected)
                        if discovered.get("status") == "DISCOVERED":
                            memory.record_registration_discovery(handle, discovered)
                        else:
                            discovery_status = str(
                                discovered.get("status") or "DISCOVERY_NO_CANDIDATE"
                            )
                            if discovery_status == "RATE_LIMITED":
                                retry_seconds = max(60, min(
                                    int(discovered.get("retry_after_seconds") or 900), 3600
                                ))
                                memory.set_work_rate_limit(
                                    handle, "signup_discovery", retry_seconds,
                                    reason="HTTP_429",
                                )
                            elif discovery_status == "ACCESS_DENIED":
                                # A target-side 403/WAF denial is a hard stop,
                                # not a challenge to retry or work around. Keep
                                # this origin dormant for 24h and continue other
                                # independently authorized research paths.
                                memory.set_work_rate_limit(
                                    handle, "signup_discovery", 86400,
                                    reason="HTTP_403_ACCESS_DENIED_OR_WAF",
                                )
                                registration_result["hint"] = (
                                    "Target returned HTTP 403/access-denied; signup discovery "
                                    "paused for 24 hours. No bypass, retry, or account creation."
                                )
                            elif discovery_status == "TRANSIENT_NETWORK_FAILURE":
                                memory.set_work_rate_limit(
                                    handle, "signup_discovery", 120,
                                    reason="TRANSIENT_NETWORK_FAILURE",
                                )
                            registration_result = {
                                "status": discovery_status, "created": 0,
                                "hint": "non-creating discovery found no verified in-scope endpoint",
                            }
                if discovered.get("endpoint") or configured_endpoint:
                    # The provisioning function independently re-fetches
                    # current policy and scope before any account submission.
                    registration_result = provision_configured_program_accounts(
                        selected, discovered=discovered or None
                    )
                _run_verification_enforcement_probe(handle, registration_result, memory, account_request)
                if registration_result.get("status") != "REGISTRATION_NOT_ENABLED":
                    hint = str(registration_result.get("hint") or "")
                    limit_note = ""
                    if "permitted_max_accounts" in registration_result:
                        limit_note = (f"; permitted_max_accounts="
                                      f"{registration_result.get('permitted_max_accounts')}")
                    print(
                        f"Target test-account provisioning @{handle}: "
                        f"{registration_result.get('status')}; created={registration_result.get('created', 0)}{limit_note}."
                        + (f" {hint}" if hint else ""),
                        flush=True,
                    )
            except Exception as registration_exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                registration_result = {"status": "PROVISIONING_ERROR", "error_type": type(registration_exc).__name__}
                print(f"Target test-account provisioning @{handle} stopped safely: {type(registration_exc).__name__}.", flush=True)
            # Re-check the encrypted vault after provisioning; never infer readiness from an HTTP success alone.
            account_request = account_request_summary(selected, request_tasks)
            account_request["registration_status"] = registration_result.get("status")
        if not account_request.get("needed"):
            memory.complete_account_setup_request(handle)
        cooldown_hours = _account_request_cooldown_hours()
        if (account_request.get("needed")
                and _local_account_notification_due(handle, cooldown_hours)
                and memory.account_setup_request_due(handle, cooldown_hours=cooldown_hours)):
            _ACCOUNT_NOTIFICATION_LAST_ATTEMPT[handle] = time.time()
            if _account_setup_email_suppressed(account_request):
                print(
                    f"Account setup for @{handle}: operator opt-in is loaded, but "
                    f"program signup permission={account_request.get('signup_permission')}; "
                    "account provisioning was attempted separately; no setup-request "
                    "email sent because operator authorization suppresses that notification; "
                    "unauthenticated research continues.",
                    flush=True,
                )
            else:
                _dispatch_account_setup_email(memory, handle, account_request)
        # The validator refreshes structured scope and policy before every follow-up probe.
        followup_validation = {"status": "NO_RETAINED_ENDPOINTS", "checks_run": 0, "results": [],
                               "coverage_complete": True}
        if memory.work_rate_limited(handle, "followup_validation"):
            followup_validation = {"status": "DEFERRED_SERVER_RATE_LIMIT",
                                   "checks_run": 0, "results": [],
                                   "coverage_complete": False, "cycle_complete": False}
        elif followup_inventory.get("observations"):
            followup_validation = _run_resumable_live_checks(
                memory, selected, followup_inventory, phase="followup_validation",
                max_checks=_positive_int("HUNTER350_MAX_FOLLOWUP_CHECKS", 100, 1),
                delay=delay,
            )
        if memory.work_rate_limited(handle, "live_validation"):
            live_validation = {"status": "DEFERRED_SERVER_RATE_LIMIT",
                               "checks_run": 0, "results": [],
                               "coverage_complete": False, "cycle_complete": False}
        else:
            live_validation = _run_resumable_live_checks(
                memory, selected, scan_result, phase="live_validation",
                max_checks=_positive_int("HUNTER350_MAX_LIVE_CHECKS", 100, 1),
                delay=delay,
            )
        if _nuclei_stage_enabled():
            try:
                nuclei_candidate_count = len(_nuclei_target_inventory(scan_result))
            except Exception:  # noqa: BLE001 - diagnostics must never mask the original failure
                nuclei_candidate_count = 0
            nuclei_deferred, nuclei_guard_reason = heavy_stage_deferred("nuclei")
            if nuclei_deferred:
                memory.record_stage_deferral(handle, "nuclei", nuclei_guard_reason)
                nuclei_validation = {
                    "status": "RESOURCE_GUARD_DEFERRED", "reason": nuclei_guard_reason,
                    "results": [], "checks_run": 0,
                    "candidate_endpoints": nuclei_candidate_count,
                    "processed_endpoints": 0, "cycle_complete": False,
                    "coverage_complete": False,
                }
                print(
                    f"Resource guard deferred Nuclei @{handle}: {nuclei_guard_reason}; "
                    "it resumes next cycle.",
                    flush=True,
                )
            else:
                try:
                    nuclei_validation = _run_resumable_nuclei(
                        memory, selected, scan_result,
                        max_targets=_positive_int("HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE", 250, 1),
                    )
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    nuclei_validation = {
                        "status": "NUCLEI_RUNTIME_ERROR",
                        "error_type": getattr(exc, "cause_type", type(exc).__name__),
                        "error_stage": getattr(exc, "stage", "unclassified"),
                        "error_errno": getattr(exc, "errno", None),
                        "error_filename": getattr(exc, "filename", None),
                        "error_strerror": getattr(exc, "strerror", None),
                        "results": [], "checks_run": 0,
                        "candidate_endpoints": nuclei_candidate_count,
                        "processed_endpoints": 0, "cycle_complete": False,
                        "coverage_complete": False,
                    }
                memory.clear_stage_deferral(handle, "nuclei")
            print(
                f"Nuclei validation for @{handle}: status={nuclei_validation.get('status')}; "
                f"targets={nuclei_validation.get('processed_endpoints', 0)}/"
                f"{nuclei_validation.get('candidate_endpoints', 0)}; "
                f"matches={nuclei_validation.get('template_matches', 0)}; "
                f"error_type={nuclei_validation.get('error_type', 'none')}; "
                f"error_stage={nuclei_validation.get('error_stage', 'none')}; "
                f"error_errno={nuclei_validation.get('error_errno', 'none')}; "
                f"error_filename={nuclei_validation.get('error_filename', 'none')}; "
                f"error_detail={nuclei_validation.get('error_strerror', 'none')}; "
                f"returncode={nuclei_validation.get('returncode', 'none')}; "
                f"error_diagnostic={str(nuclei_validation.get('error_diagnostic', ''))[:600] or 'none'}; "
                f"templates={nuclei_validation.get('templates_accepted', 'unknown')}/"
                f"{nuclei_validation.get('templates_discovered', 'unknown')}; "
                f"template_rejections={nuclei_validation.get('template_rejection_count', 'unknown')}; "
                f"template_filter={nuclei_validation.get('template_filter', {})}; "
                f"template_validation_error={(nuclei_validation.get('template_validation_diagnostics') or {}).get('validation_error', 'none')}; "
                f"template_validation_progress="
                f"{(nuclei_validation.get('template_validation_diagnostics') or {}).get('validation_progress_validated', 'unknown')}/"
                f"{(nuclei_validation.get('template_validation_diagnostics') or {}).get('validation_progress_total', 'unknown')}; "
                f"template_validation_diagnostic={str((nuclei_validation.get('template_validation_diagnostics') or {}).get('validation_diagnostic', ''))[:300] or 'none'}; "
                f"template_update_status={(nuclei_validation.get('template_update') or {}).get('status', 'unknown')}; "
                f"template_update_returncode={(nuclei_validation.get('template_update') or {}).get('returncode', 'none')}; "
                f"template_update_available={(nuclei_validation.get('template_update') or {}).get('templates_available', 'unknown')}; "
                f"template_update_diagnostic={str((nuclei_validation.get('template_update') or {}).get('diagnostic', ''))[:600] or 'none'}.",
                flush=True,
            )
        else:
            nuclei_validation = {
                "status": "DISABLED_BY_CONFIGURATION", "results": [],
                "checks_run": 0, "candidate_endpoints": 0,
                "processed_endpoints": 0, "cycle_complete": True,
                "coverage_complete": False,
            }
            _, nuclei_readiness = _nuclei_executor_readiness()
            print(
                f"Nuclei validation: {nuclei_readiness}; no Nuclei requests were made. "
                "Remote execution requires HUNTER350_GITHUB_TOKEN (Actions access to "
                "Hunter350) and HUNTER350_HEAVY_RESULT_KEY; the private state-repository "
                "token is not a substitute. Local execution requires an installed binary.",
                flush=True,
            )
        if memory.work_rate_limited(handle, "ssrf_chain"):
            ssrf_chain_validation = {"status": "DEFERRED_SERVER_RATE_LIMIT",
                                     "checks_run": 0, "results": [],
                                     "coverage_complete": False, "cycle_complete": False}
        else:
            ssrf_chain_validation = _run_resumable_ssrf_checks(
                memory, selected, scan_result,
                list(followup_validation.get("results", []))
                + list(live_validation.get("results", [])),
                max_checks=_positive_int("HUNTER350_MAX_SSRF_CHAIN_CHECKS", 10, 1),
                delay=delay,
            )
        retained_lead_count = 0
        browser_evidence_rows = []
        for page_result in (browser_result or {}).get("pages", []):
            if not isinstance(page_result, dict):
                continue
            canary = page_result.get("xss_canary") if isinstance(page_result.get("xss_canary"), dict) else {}
            package = canary.get("evidence_package")
            row = _browser_evidence_row(package, canary)
            if row:
                browser_evidence_rows.append(row)
        combined_live_results = (
            list(followup_validation.get("results", []))
            + list(live_validation.get("results", []))
            + list(nuclei_validation.get("results", []))
            + list(ssrf_chain_validation.get("results", []))
            + browser_evidence_rows
        )
        memory.record_application_context(handle, combined_live_results)
        memory.record_validation_outcomes(handle, combined_live_results)
        contextual_learning = memory.record_contextual_outcomes(handle, combined_live_results)
        # Self-evolution: coverage visibility, proven-technique tip drafting,
        # and daily scope-change watching. Each capability is isolated - a
        # failure here never breaks the research cycle.
        try:
            from .self_evolution import (
                coverage_heatmap,
                draft_tips_from_proven_findings,
            )
            auto_tips = draft_tips_from_proven_findings(memory, handle, combined_live_results)
            if auto_tips:
                print(f"Self-evolution @{handle}: drafted {auto_tips} technique tip(s) "
                      "from captured evidence into the runtime tips library.", flush=True)
            coverage_metrics = coverage_heatmap(memory, handle, research_inventory)
            variant_summary = coverage_metrics.get("method_variant_summary") or {}
            print(
                f"Coverage @{handle}: endpoints={coverage_metrics.get('endpoints', 0)} "
                f"tested={coverage_metrics.get('tested', 0)} ({coverage_metrics.get('coverage_pct', 0)}%); "
                f"ledger_tests={coverage_metrics.get('ledger_tests', 0)}; "
                f"classes={len(coverage_metrics.get('by_class', {}))}; "
                f"method_variant_review_candidates(advisory)="
                f"{variant_summary.get('method_variant_review_candidates', 0)} "
                f"versioned={variant_summary.get('versioned_endpoints', 0)} "
                f"bulk={variant_summary.get('bulk_endpoints', 0)} "
                f"graphql_rest_hosts={variant_summary.get('graphql_rest_overlap_hosts', 0)}.",
                flush=True,
            )
        except Exception as evolution_exc:  # noqa: BLE001 - self-evolution is optional
            print(f"Self-evolution step skipped safely: {type(evolution_exc).__name__}.", flush=True)
        try:
            from .self_evolution import watch_scope_changes
            scope_watch = watch_scope_changes(
                memory, handle, program_policy=str(selected.get("policy") or ""))
            if scope_watch.get("changed"):
                print(f"Scope watch @{handle}: {scope_watch.get('summary')}", flush=True)
            elif scope_watch.get("first_snapshot"):
                print(f"Scope watch @{handle}: baseline captured; future scope "
                      "changes will be reported here.", flush=True)
            elif scope_watch.get("error"):
                print(f"Scope watch @{handle} skipped safely: {scope_watch.get('error')}.", flush=True)
        except Exception as scope_watch_exc:  # noqa: BLE001 - scope watch is optional
            print(f"Scope watch skipped safely: {type(scope_watch_exc).__name__}.", flush=True)
        # Adaptive reasoning pass: feed only sanitized outcomes back to the configured
        # AI provider. It may revise hypotheses and remediation, never authorize probes.
        feedback_inventory = {
            **research_inventory,
            "validation_feedback": sanitize_validation_feedback(combined_live_results),
        }
        feedback_ai_result = _run_resumable_ai_analysis(
            memory, selected, feedback_inventory,
            phase="ai_feedback_" + ai_phase_key,
        )
        memory.record_ai_hypotheses(handle, feedback_ai_result.get("recommendations", []))
        if feedback_ai_result.get("coverage_complete") is True:
            memory.complete_ai_pending(handle, "FEEDBACK_ANALYSIS_PENDING")
        elif str((feedback_ai_result or {}).get("status", "")).upper() in {
            "ANALYZED", "PARTIAL_ANALYSIS_PENDING", "ALL_PROVIDERS_COOLDOWN", "ALL_PROVIDERS_CONFIGURATION_BLOCKED",
            "ALL_PROVIDERS_FAILED", "SKIPPED_NO_API_KEY", "SKIPPED_UNSUPPORTED_PROVIDER",
        }:
            memory.record_ai_pending(handle, "FEEDBACK_ANALYSIS_PENDING", {
                "status": (feedback_ai_result or {}).get("status"),
                "endpoint_count": (feedback_ai_result or {}).get("endpoint_count", 0),
                "resume_strategy": "resume_feedback_endpoint_page_from_persistent_ai_cursor",
                "next_offset": feedback_ai_result.get("next_offset", 0),
                "candidate_endpoints": feedback_ai_result.get("candidate_endpoints", 0),
            })
            print(
                f"AI feedback analysis for @{handle} deferred; status={feedback_ai_result.get('status')}; "
                f"provider={feedback_ai_result.get('provider', 'none')}; "
                f"attempts={feedback_ai_result.get('provider_attempts', {})}; "
                f"errors={_redact_provider_detail(str(feedback_ai_result.get('provider_errors', feedback_ai_result.get('errors', []))), limit=240)}; "
                f"cooldown_state={_redact_provider_detail(str(feedback_ai_result.get('providers_skipped_cooldown', [])), limit=500)}; "
                f"configuration_state={_redact_provider_detail(str(feedback_ai_result.get('providers_blocked_configuration', [])), limit=500)}; "
                "evidence processing continues and the task remains queued.",
                flush=True,
            )
        memory.record_checkpoint(handle, "FEEDBACK_AI_TRIAGE_COMPLETED", {
            "status": str((feedback_ai_result or {}).get("status") or "UNKNOWN"),
            "provider": str((feedback_ai_result or {}).get("provider") or "none"),
            "recommendations": len((feedback_ai_result or {}).get("recommendations", [])),
        })
        feedback_queue = build_validation_queue(selected, research_inventory, feedback_ai_result)
        raw_feedback_tasks = memory.enrich_tasks_with_application_context(
            handle, (feedback_queue or {}).get("tasks", [])
        )
        feedback_tasks = prioritize_tasks(raw_feedback_tasks, prior_leads,
                                          class_stats=memory.class_research_stats(handle),
                                          contextual_stats=memory.contextual_research_stats(handle))
        known_endpoints = {
            (str(endpoint.get("url") or ""), str(observation.get("scope_reference") or ""))
            for observation in research_inventory.get("observations", [])
            if isinstance(observation, dict)
            for endpoint in (observation.get("surface_manifest") or {}).get("endpoints", [])
            if isinstance(endpoint, dict)
        }
        existing_task_keys = {
            (str(row.get("endpoint") or ""), str(row.get("scope_reference") or ""),
             str(row.get("class") or ""))
            for row in tasks if isinstance(row, dict)
        }
        from .adaptive_research import select_feedback_tasks
        adaptive_tasks = select_feedback_tasks(
            feedback_tasks, known_endpoints=known_endpoints,
            already_queued=existing_task_keys,
            limit=_positive_int("HUNTER350_MAX_ADAPTIVE_TASKS", 100, 1),
        )
        for task in list(feedback_tasks) + list(adaptive_tasks):
            if not isinstance(task, dict):
                continue
            key = (str(task.get("endpoint") or ""),
                   str(task.get("scope_reference") or ""))
            if key not in task_hints or task.get("class"):
                task_hints.setdefault(key, set()).add(str(task.get("class") or "").lower())
        for observation in scan_result.get("observations", []):
            if not isinstance(observation, dict):
                continue
            scope_ref = str(observation.get("scope_reference") or "")
            manifest = observation.get("surface_manifest") or {}
            for endpoint in manifest.get("endpoints", []):
                if not isinstance(endpoint, dict):
                    continue
                key = (str(endpoint.get("url") or ""), scope_ref)
                hints = {str(value).lower() for value in endpoint.get("class_hints", [])}
                hints.update(task_hints.get(key, set()))
                endpoint["class_hints"] = sorted(hints)
        initial_browser_evidence_count = len(browser_evidence_rows)
        # If adaptive reasoning identifies an XSS hypothesis on a route not yet
        # browser-tested, schedule one additional isolated browser proof pass.
        browser_tested_urls = {
            str((row.get("xss_canary") or {}).get("endpoint") or "")
            for row in (browser_result or {}).get("pages", [])
            if isinstance(row, dict) and isinstance(row.get("xss_canary"), dict)
        }
        adaptive_xss_urls = {
            str(task.get("endpoint") or "") for task in adaptive_tasks
            if str(task.get("class") or "").lower() == "xss"
        }
        adaptive_browser_result = {
            "status": "NO_ADAPTIVE_XSS_TASKS", "pages_rendered": 0,
            "endpoints_discovered": 0, "pages": [], "xss_proof_packages": 0,
            "allowed_requests": 0, "blocked_requests": 0,
            "coverage_complete": True, "cycle_complete": True,
        }
        adaptive_browser_deferred, adaptive_browser_guard_reason = (
            heavy_stage_deferred("browser_recon") if adaptive_xss_urls else (False, "")
        )
        if adaptive_xss_urls and adaptive_browser_deferred:
            memory.record_stage_deferral(
                handle, "adaptive_browser_recon", adaptive_browser_guard_reason,
            )
        if (adaptive_xss_urls and not adaptive_browser_deferred
                and not memory.work_rate_limited(handle, "adaptive_browser_recon")
                and os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true"):
            adaptive_browser_observations = []
            for observation in research_inventory.get("observations", []):
                manifest = observation.get("surface_manifest") or {}
                filtered = [
                    endpoint for endpoint in manifest.get("endpoints", [])
                    if isinstance(endpoint, dict) and str(endpoint.get("url") or "") in adaptive_xss_urls
                ]
                if filtered:
                    adaptive_browser_observations.append({
                        **observation,
                        "surface_manifest": {**manifest, "endpoints": filtered},
                    })
            if adaptive_browser_observations:
                try:
                    adaptive_browser_result = _run_resumable_browser_recon(
                        memory, selected,
                        {"status": "ADAPTIVE_XSS_REASSESSMENT", "scanned": [],
                         "observations": adaptive_browser_observations},
                        max_pages=1, phase="adaptive_browser_recon",
                    )
                except Exception as browser_exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    adaptive_browser_result = {
                        "status": "BROWSER_ERROR", "error_type": type(browser_exc).__name__,
                        "pages_rendered": 0, "endpoints_discovered": 0,
                        "pages": [], "xss_proof_packages": 0,
                        "allowed_requests": 0, "blocked_requests": 0,
                    }
                memory.clear_stage_deferral(handle, "adaptive_browser_recon")
                if adaptive_browser_result.get("rate_limited") is True:
                    memory.set_work_rate_limit(
                        handle, "adaptive_browser_recon", int(adaptive_browser_result.get("retry_after_seconds", 60) or 60),
                        "HTTP_BROWSER_RATE_LIMIT",
                    )
                for page_result in adaptive_browser_result.get("pages", []):
                    if not isinstance(page_result, dict):
                        continue
                    canary = page_result.get("xss_canary") if isinstance(page_result.get("xss_canary"), dict) else {}
                    package = canary.get("evidence_package")
                    row = _browser_evidence_row(package, canary)
                    if row:
                        browser_evidence_rows.append(row)
                        combined_live_results.append(row)
                browser_result["pages"] = list(browser_result.get("pages", [])) + list(adaptive_browser_result.get("pages", []))
                browser_result["pages_rendered"] = int(browser_result.get("pages_rendered", 0) or 0) + int(adaptive_browser_result.get("pages_rendered", 0) or 0)
                browser_result["endpoints_discovered"] = int(browser_result.get("endpoints_discovered", 0) or 0) + int(adaptive_browser_result.get("endpoints_discovered", 0) or 0)
                browser_result["xss_proof_packages"] = int(browser_result.get("xss_proof_packages", 0) or 0) + int(adaptive_browser_result.get("xss_proof_packages", 0) or 0)
                browser_result["allowed_requests"] = int(browser_result.get("allowed_requests", 0) or 0) + int(adaptive_browser_result.get("allowed_requests", 0) or 0)
                browser_result["blocked_requests"] = int(browser_result.get("blocked_requests", 0) or 0) + int(adaptive_browser_result.get("blocked_requests", 0) or 0)
        tasks = prioritize_tasks(list(tasks) + adaptive_tasks, prior_leads,
                                 class_stats=memory.class_research_stats(handle),
                                 contextual_stats=memory.contextual_research_stats(handle))
        # Spend remaining validation budget on adaptive hypotheses whose endpoints
        # did not receive an active check in the first pass. This avoids blindly
        # repeating probes while allowing the reasoning pass to advance untouched
        # in-scope routes.
        actively_checked = set()
        for result_row in combined_live_results:
            if not isinstance(result_row, dict):
                continue
            result_url = str(result_row.get("url") or result_row.get("target_url") or "")
            result_status = str(result_row.get("status") or "")
            if result_url and (
                result_row.get("http_status") is not None
                or result_status not in {
                    "SKIPPED_SCOPE_OR_REQUEST_BUDGET", "BLOCKED_SCOPE_RECHECK",
                    "SKIPPED_NO_OWNED_FIXTURE", "BLOCKED_IDENTITIES_NOT_CONFIGURED",
                    "OPENAPI_PATH_TEMPLATE",
                }
            ):
                actively_checked.add(result_url)
        adaptive_urls = {
            str(task.get("endpoint") or "") for task in adaptive_tasks
            if str(task.get("endpoint") or "") not in actively_checked
        }
        adaptive_validation = {
            "status": "NO_UNCHECKED_ADAPTIVE_ENDPOINTS", "checks_run": 0, "results": [],
            "coverage_complete": True,
        }
        if adaptive_urls and memory.work_rate_limited(handle, "adaptive_validation"): 
            adaptive_validation = {
                "status": "DEFERRED_SERVER_RATE_LIMIT", "checks_run": 0,
                "results": [], "coverage_complete": False, "cycle_complete": False,
            }
        elif adaptive_urls:
            adaptive_observations = []
            for observation in research_inventory.get("observations", []):
                manifest = observation.get("surface_manifest") or {}
                filtered = [
                    endpoint for endpoint in manifest.get("endpoints", [])
                    if isinstance(endpoint, dict) and str(endpoint.get("url") or "") in adaptive_urls
                ]
                if filtered:
                    adaptive_observations.append({
                        **observation,
                        "surface_manifest": {**manifest, "endpoints": filtered},
                    })
            if adaptive_observations:
                adaptive_validation = _run_resumable_live_checks(
                    memory, selected,
                    {"status": "ADAPTIVE_UNCHECKED_ENDPOINT_PASS", "scanned": [],
                     "observations": adaptive_observations},
                    phase="adaptive_validation",
                    max_checks=min(
                        _positive_int("HUNTER350_MAX_ADAPTIVE_CHECKS", 100, 1),
                        max(1, len(adaptive_urls)),
                    ),
                    delay=delay,
                )
                combined_live_results.extend(adaptive_validation.get("results", []))
        # Advance a surface source cursor only after every validation pass for
        # its current endpoint page has completed. This keeps route pages resumable.
        all_live_phase_pages_traversed = all(
            (
                (
                    result.get("cycle_complete") is True
                    and result.get("rate_limited") is not True
                    and result.get("response_incomplete") is not True
                    and result.get("request_budget_exhausted") is not True
                )
                or (
                    result.get("coverage_complete") is True
                    and int(result.get("candidate_endpoints", 0) or 0) == 0
                )
            )
            for result in (followup_validation, live_validation, adaptive_validation, ssrf_chain_validation)
            if isinstance(result, dict)
        )
        for observation in scan_result.get("observations", []):
            if not isinstance(observation, dict):
                continue
            asset_key = str(observation.get("surface_cursor_key") or "")
            digest = str(observation.get("surface_cursor_digest") or "")
            if not asset_key or not digest:
                continue
            next_cursor = observation.get("surface_cursor_next") or {}
            start_cursor = observation.get("surface_cursor_start") or {}
            # A surface page is acknowledged only after its complete candidate
            # inventory has traversed the active validation queue. This prevents
            # advancing past untested wordlist candidates when the validator's
            # per-cycle request budget requires several worker cycles.
            if all_live_phase_pages_traversed:
                # Preserve the terminal wordlist offset as a completed
                # checkpoint; resetting it here would restart the 119k scan
                # from entry zero on every later worker cycle.
                memory.set_surface_cursor(
                    handle, asset_key, digest, next_cursor, complete=False,
                )
        # Retain every candidate discovered on every scope page for fixture and chain planning.
        retained_tasks = (
            lead_chain_tasks(handle, memory.open_leads(handle))
            + memory.ai_hypothesis_tasks(handle)
        )
        # Advanced vulnerability classes run only against explicitly configured,
        # current-scope approved fixture URLs. Never dispatch these payload profiles
        # to the discovered production endpoint in the task.
        if memory.work_rate_limited(handle, "approved_class_fixtures"):
            approved_fixture_validation = {
                "status": "DEFERRED_SERVER_RATE_LIMIT", "checks_run": 0,
                "results": [], "coverage_complete": False, "cycle_complete": False,
            }
        else:
            # The configured fixture service is researcher-controlled and synthetic.
            # Run every ready adapter profile against that service; do not require
            # a production-endpoint hypothesis to happen to match its class catalogue.
            approved_fixture_validation = _run_resumable_fixture_validators(
                memory, selected, None,
                limit=min(_positive_int("HUNTER350_MAX_APPROVED_FIXTURE_CHECKS", 6, 1), 8),
            )
        fixture_readiness = approved_fixture_validation.get("readiness", {})
        fixture_status_counts = {}
        fixture_failures = []
        for fixture_row in approved_fixture_validation.get("results", []):
            fixture_status = str(fixture_row.get("status") or "UNKNOWN")
            fixture_status_counts[fixture_status] = fixture_status_counts.get(fixture_status, 0) + 1
            if fixture_status != "FIXTURE_PROOF_CAPTURED":
                fixture_failures.append({
                    "class": str(fixture_row.get("class") or "unknown")[:80],
                    "status": fixture_status,
                    "error_type": str(fixture_row.get("error_type") or "none")[:80],
                    "http_status": fixture_row.get("http_status", "none"),
                })
        print(
            f"Approved fixture validation for @{handle}: "
            f"status={approved_fixture_validation.get('status')}; "
            f"configured={fixture_readiness.get('configured') is True}; "
            f"ready_classes={len(fixture_readiness.get('ready_classes', []))}; "
            f"classes_attempted={len(approved_fixture_validation.get('classes_attempted', []))}; "
            f"fixture_requests={approved_fixture_validation.get('fixture_requests', 0)}; "
            f"evidence_captured={approved_fixture_validation.get('proven_count', 0)}; "
            f"authorization_reasons={approved_fixture_validation.get('authorization_reason_counts', {}) or 'none'}; "
            f"result_statuses={fixture_status_counts or 'none'}; "
            f"blocked_reasons={approved_fixture_validation.get('reason_counts', {}) or 'none'}; "
            f"failure_details={fixture_failures[:10] or 'none'}."
        , flush=True)
        adaptive_evidence_results = list(adaptive_validation.get("results", []))
        adaptive_evidence_results.extend(browser_evidence_rows[initial_browser_evidence_count:])
        if adaptive_evidence_results:
            memory.record_validation_outcomes(handle, adaptive_evidence_results)
            adaptive_contextual_learning = memory.record_contextual_outcomes(handle, adaptive_evidence_results)
        else:
            adaptive_contextual_learning = {"recorded": 0, "contexts": 0}
        fixture_results = list(approved_fixture_validation.get("results", []))
        combined_live_results.extend(fixture_results)
        # Persist context learned from every validation phase, including adaptive
        # follow-up endpoints that ran after the first AI feedback pass.
        memory.record_application_context(handle, combined_live_results)
        if fixture_results:
            memory.record_validation_outcomes(handle, fixture_results)
            fixture_contextual_learning = memory.record_contextual_outcomes(handle, fixture_results)
        else:
            fixture_contextual_learning = {"recorded": 0, "contexts": 0}
        memory.record_checkpoint(handle, "VALIDATION_COMPLETED", {
            "live_checks": int(live_validation.get("checks_run", 0) or 0),
            "followup_checks": int(followup_validation.get("checks_run", 0) or 0),
            "adaptive_checks": int(adaptive_validation.get("checks_run", 0) or 0),
            "adaptive_hypotheses": len(adaptive_tasks),
            "approved_fixture_checks": int(approved_fixture_validation.get("checks_run", 0) or 0),
        })
        for observation in combined_live_results:
            if not isinstance(observation, dict):
                continue
            if isinstance(observation.get("evidence_package"), dict):
                # Report-grade packages are stored in the finding ledger, not
                # duplicated as unproven retained leads.
                continue
            check = str(observation.get("check") or "").strip().upper()
            # Generic response-header posture (missing CSP/HSTS/frame headers,
            # banners, cookie flags) is not a vulnerability lead and must not
            # pollute the retained-lead ledger or chain planner.
            if check in {"PASSIVE_HTTP_SECURITY_POSTURE", "PASSIVE_HTTP_POSTURE"}:
                continue
            signals = observation.get("signals")
            has_signal = (
                (isinstance(signals, list) and bool(signals))
                or observation.get("marker_reflected") is True
                or observation.get("database_error_signal") is True
                or observation.get("arithmetic_result_observed") is True
                or observation.get("external_location") is True
                or observation.get("typename_returned") is True
                or observation.get("callback_observed") is True
                or bool(observation.get("observation"))
                or observation.get("proof_status") == "EVIDENCE_CAPTURED"
            )
            # CORS headers alone are not a lead: retain only an actual reflected
            # reserved origin with credentials enabled, or a stronger observation.
            if check == "CORS_PREFLIGHT":
                has_signal = bool(
                    observation.get("allow_origin") == "https://hunter350.invalid"
                    and observation.get("allow_credentials") is True
                    and observation.get("observation")
                )
            if not has_signal or not str(observation.get("url") or "").strip():
                continue
            summary_parts = []
            if isinstance(signals, list):
                summary_parts.extend(str(value)[:100] for value in signals[:6])
            for field in ("observation", "status", "http_status"):
                if observation.get(field) not in (None, ""):
                    summary_parts.append(f"{field}={str(observation[field])[:120]}")
            memory.record_lead({
                "program": handle,
                "target": str(observation.get("url") or ""),
                "scope_reference": str(observation.get("scope_reference") or ""),
                "class": str(observation.get("check") or "live_signal"),
                "check": str(observation.get("check") or "live_signal"),
                "parameter": str(observation.get("parameter") or ""),
                "status": str(observation.get("status") or "OBSERVED"),
                "proof_status": str(observation.get("proof_status") or "NOT_PROVEN"),
                "signal_summary": "; ".join(summary_parts),
            })
            retained_lead_count += 1
    except (MemoryError, research_memory.MemoryError) as exc:
        # Capture sanitized diagnostics while the cause chain is intact,
        # then release frames. Return only small metadata; the caller
        # persists retry state after this function unwinds.
        diagnostic = _capture_failure_diagnostic(exc)
        error_type, error_at = _release_exception_frames(exc)
        return {
            "status": "MEMORY_PRESSURE_PENDING", "error_type": error_type,
            "error_at": error_at, "failure": diagnostic, "target_requests": 0,
        }
    except Exception as exc:  # noqa: BLE001 - caller persists after this frame unwinds
        diagnostic = _capture_failure_diagnostic(exc)
        error_type, error_at = _release_exception_frames(exc)
        return {
            "status": "RESEARCH_ERROR_PENDING", "error_type": error_type,
            "error_at": error_at, "failure": diagnostic, "target_requests": 0,
        }

    final_status = str(scan_result.get("status", "SCAN_COMPLETED"))
    recon_requests = sum(
        2 + int((item.get("surface_manifest") or {}).get("requests", 0))
        + len((item.get("terminal_recon") or {}).get("commands", []))
        for item in scan_result.get("observations", [])
    )
    browser_requests = int((browser_result or {}).get("allowed_requests", 0) or 0)
    live_requests = (
        int(live_validation.get("checks_run", 0) or 0)
        + int(adaptive_validation.get("checks_run", 0) or 0)
    )
    # Passive external references are contextual graph nodes only. They are
    # never added to the active component inventory or dispatched to validators.
    contextual_dependencies = list(research_inventory.get("contextual_dependencies", []))
    memory.record_contextual_dependencies(handle, contextual_dependencies)

    # Reuse retained_tasks prepared before approved-fixture validation.
    current_chain_candidates = (
        list(tasks) + list(adaptive_tasks) + list(feedback_tasks) + retained_tasks
    )
    memory.record_chain_candidates(handle, current_chain_candidates)
    # Page the complete program-wide chain-combination frontier and component
    # inventory independently. Per-cycle budgets are continuation budgets only.
    # If a starved chain stage already executed at the low-memory cycle-start
    # window from persisted candidates, reuse that result instead of spending
    # the per-cycle component budget twice; the fresh candidates recorded
    # above join the persisted frontier next cycle.
    if early_chain_execution is not None:
        chain_queue = early_chain_queue
        chain_execution = early_chain_execution
    else:
        chain_queue, chain_execution = _run_chain_component_stage(
            memory, handle, selected, delay=delay,
            record_deferral=not chain_deferral_recorded_early,
        )
    chain_plans = (chain_queue or {}).get("plans", [])
    component_inventory = chain_queue.get("component_inventory", [])
    component_digest = str(chain_queue.get("candidate_digest") or "")
    chain_component_results = [
        {**item, "chain_component_revalidation": True}
        for row in chain_execution.get("results", []) if isinstance(row, dict)
        for item in row.get("results", []) if isinstance(item, dict)
    ]
    if chain_component_results:
        combined_live_results.extend(chain_component_results)
        memory.record_validation_outcomes(handle, chain_component_results)
        memory.record_contextual_outcomes(handle, chain_component_results)
        memory.record_application_context(handle, chain_component_results)
    # Preserve independent component proof hashes so a chain whose
    # components were validated on different scope pages can still be correlated.
    memory.record_component_proofs(handle, chain_execution.get("results", []))
    persisted_component_proofs = memory.component_proofs_for(handle)
    edge_cursor = memory.work_cursor_for(handle, "chain_edge_fixtures")
    if memory.work_rate_limited(handle, "chain_edge_fixtures"):
        chain_edge_fixture_validation = {
            "status": "DEFERRED_SERVER_RATE_LIMIT", "checks_run": 0,
            "results": [], "coverage_complete": False, "cycle_complete": False,
        }
    elif chain_execution.get("cycle_complete") is not True:
        chain_edge_fixture_validation = {
            "status": "WAITING_FOR_FULL_COMPONENT_REVALIDATION_CYCLE",
            "checks_run": 0, "results": [], "coverage_complete": False,
            "cycle_complete": False,
        }
    else:
        edge_deferred, edge_guard_reason = heavy_stage_deferred("chain_edge_fixtures")
        if edge_deferred:
            memory.record_stage_deferral(handle, "chain_edge_fixtures", edge_guard_reason)
            chain_edge_fixture_validation = {
                "status": "RESOURCE_GUARD_DEFERRED", "reason": edge_guard_reason,
                "checks_run": 0, "results": [], "coverage_complete": False,
                "cycle_complete": False,
                "next_offset": int(edge_cursor.get("next_offset", 0) or 0),
            }
        else:
            memory.clear_stage_deferral(handle, "chain_edge_fixtures")
            chain_edge_fixture_validation = run_approved_chain_edge_fixtures(
                selected, chain_plans, persisted_component_proofs,
                limit=min(
                    _positive_int("HUNTER350_MAX_CHAIN_EDGE_FIXTURE_CHECKS", 5, 1), 8
                ),
                start_offset=int(edge_cursor.get("next_offset", 0) or 0),
                cursor_digest=str(edge_cursor.get("inventory_digest") or ""),
            )
    if chain_edge_fixture_validation.get("rate_limited") is True:
        memory.set_work_rate_limit(
            handle, "chain_edge_fixtures", int(chain_edge_fixture_validation.get("retry_after_seconds", 60) or 60),
            "HTTP_CHAIN_EDGE_FIXTURE_RATE_LIMIT",
        )
    edge_digest = str(chain_edge_fixture_validation.get("inventory_digest") or "")
    if edge_digest:
        memory.set_work_cursor(
            handle, "chain_edge_fixtures", edge_digest,
            int(chain_edge_fixture_validation.get("next_offset", 0) or 0),
            int(chain_edge_fixture_validation.get("candidate_edges", 0) or 0),
            cycle_complete=chain_edge_fixture_validation.get("cycle_complete") is True,
        )
    has_independent_component_proofs = any(
        isinstance(row, dict)
        and row.get("proof_status") == "EVIDENCE_CAPTURED"
        and row.get("fixture_only") is not True
        and isinstance(row.get("evidence_package"), dict)
        for row in combined_live_results
    )
    chain_edge_fixture_complete = (
        chain_edge_fixture_validation.get("coverage_complete") is True
        or not has_independent_component_proofs
    )
    # Hypothesis traversal is independent of whether an optional owned edge
    # fixture is configured. Missing proof infrastructure keeps coverage
    # incomplete, but must not pin the hypothesis cursor or starve other programs.
    edge_queue_complete = chain_edge_fixture_validation.get("cycle_complete") is True
    hypothesis_cycle_complete = (
        chain_queue.get("hypothesis_cycle_complete") is True
        and edge_queue_complete
    )
    hypothesis_next_offset = int(
        chain_queue.get("next_hypothesis_offset", 0)
        if hypothesis_cycle_complete
        else chain_queue.get("hypothesis_offset", 0)
    )
    memory.set_work_cursor(
        handle, "chain_hypotheses", str(chain_queue.get("candidate_digest") or ""),
        hypothesis_next_offset,
        int(chain_queue.get("total_hypotheses", 0) or 0),
        cycle_complete=hypothesis_cycle_complete,
        total_items_known=chain_queue.get("total_hypotheses_known") is True,
        cursor_state=chain_queue.get("next_cursor_state"),
    )
    if hypothesis_cycle_complete:
        # All hypotheses represented by the current component inventory have
        # completed their edge-fixture pass. Start a fresh component proof cycle
        # before the next complete hypothesis traversal.
        memory.set_work_cursor(
            handle, "chain_components", component_digest, 0,
            len(component_inventory), cycle_complete=False,
            cursor_state=None,
        )
    chain_fixture_status_counts = {}
    for edge_row in chain_edge_fixture_validation.get("results", []):
        edge_status = str(edge_row.get("status") or "UNKNOWN")
        chain_fixture_status_counts[edge_status] = chain_fixture_status_counts.get(edge_status, 0) + 1
    chain_authorization_reasons = {}
    for edge_row in chain_edge_fixture_validation.get("results", []):
        if edge_row.get("status") == "BLOCKED_AUTHORIZATION":
            auth_reason = str(edge_row.get("authorization_reason") or "AUTHORIZATION_REASON_NOT_REPORTED")
            chain_authorization_reasons[auth_reason] = chain_authorization_reasons.get(auth_reason, 0) + 1

    # Distinguish a configured synthetic fixture from an adapter that can
    # independently prove a production-target issue and pass the report gate.
    from .class_validators import coverage_catalog
    capability_catalog = coverage_catalog(handle)
    report_proof_ready_classes = sorted(
        name for name, item in capability_catalog.items()
        if item.get("report_proof_ready") is True
    )
    report_proof_capable_classes = sorted(
        name for name, item in capability_catalog.items()
        if item.get("report_proof_capable") is True
    )
    fixture_configured_classes = sorted(
        name for name, item in capability_catalog.items()
        if item.get("mode") == "approved_fixture" and item.get("runtime_ready") is True
    )
    capability_gaps = [
        f"{name}:{item.get('capability_gap') or 'UNKNOWN'}"
        for name, item in sorted(capability_catalog.items())
        if item.get("report_proof_ready") is not True
    ]
    print(
        f"Live proof capability inventory for @{handle}: "
        f"classes={len(capability_catalog)}; "
        f"report_proof_capable={len(report_proof_capable_classes)}; "
        f"report_proof_ready={len(report_proof_ready_classes)}; "
        f"fixture_classes_configured={len(fixture_configured_classes)}; "
        f"ready_classes={report_proof_ready_classes or 'none'}; "
        f"gaps={capability_gaps or 'none'}.",
        flush=True,
    )
    print(
        f"Chain component inventory for @{handle}: "
        f"plans={len(chain_plans)}; "
        f"candidate_components={chain_execution.get('candidate_components', 0)}; "
        f"component_cycle_complete={chain_execution.get('cycle_complete') is True}; "
        f"component_revalidation={chain_execution.get('status', 'none')}; "
        f"components_revalidated_this_cycle={chain_execution.get('components_revalidated', 0)}; "
        f"historical_components_revalidated={chain_execution.get('historical_components_revalidated', 0)}; "
        f"components_processed_this_cycle={chain_execution.get('components_processed', 0)}; "
        f"current_cycle_executed={chain_execution.get('current_cycle_executed', int(chain_execution.get('components_with_executed_checks', 0) or 0) > 0)}; "
        f"components_with_executed_checks={chain_execution.get('components_with_executed_checks', 0)}; "
        f"components_without_executed_checks={chain_execution.get('components_without_executed_checks', 0)}; "
        f"pending_components={len(chain_execution.get('pending_components') or [])}; "
        f"validator_statuses={chain_execution.get('validator_status_counts') or 'none'}; "
        f"nested_statuses={chain_execution.get('nested_status_counts') or 'none'}; "
        f"proof_package_candidates={chain_execution.get('evidence_package_candidates', 0)}; "
        f"live_validation={live_validation.get('status', 'none')}; "
        f"persisted_independent_proofs={len(persisted_component_proofs)}.",
        flush=True,
    )
    print(
        f"Approved chain-edge fixture validation for @{handle}: "
        f"status={chain_edge_fixture_validation.get('status')}; "
        f"reason={chain_edge_fixture_validation.get('reason', 'none')}; "
        f"policy_status={chain_edge_fixture_validation.get('policy_status', 'none')}; "
        f"ready={chain_edge_fixture_validation.get('readiness', {}).get('ready') is True}; "
        f"fixture_requests={chain_edge_fixture_validation.get('checks_run', 0)}; "
        f"authorization_reasons={chain_authorization_reasons or 'none'}; "
        f"result_statuses={chain_fixture_status_counts or 'none'}."
    , flush=True)
    combined_live_results.extend(chain_edge_fixture_validation.get("results", []))
    try:
        chain_evidence_report = (
            _process_chain_component_evidence(chain_component_results, selected)
            if chain_component_results else
            {"validated": 0, "pending": 0, "email_sent": False, "external_submissions": 0}
        )
    except Exception as chain_evidence_exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        chain_evidence_report = {
            "validated": 0, "pending": 0, "email_sent": False,
            "error_type": type(chain_evidence_exc).__name__, "external_submissions": 0,
        }
    print(
        f"Chain evidence hand-off @{handle}: validated={chain_evidence_report.get('validated', 0)}; "
        f"pending={chain_evidence_report.get('pending', 0)}; "
        f"email_sent={chain_evidence_report.get('email_sent') is True}; "
        f"delivery_error={chain_evidence_report.get('error_type', 'none')}; "
        "external_submissions=0.",
        flush=True,
    )
    chain_edge_assessment = assess_chain_edges(selected, chain_plans, combined_live_results, combined_live_results)
    # Persist proven edges so the evidence pipeline can correlate them with
    # validated findings across cycles; unproven claims are never stored.
    if chain_edge_assessment.get("proven_edges"):
        memory.record_chain_edges(handle, chain_edge_assessment["proven_edges"])
    # Evidence processing runs after proven-edge persistence so chains proven
    # this cycle are delivered in the same cycle (no one-cycle lag).
    try:
        evidence_report = process_live_evidence_results(combined_live_results, handle, program=selected)
    except Exception as evidence_exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        evidence_report = {"validated": 0, "pending": 0, "email_sent": False,
                           "error_type": type(evidence_exc).__name__,
                           "external_submissions": 0}
    memory.record_checkpoint(handle, "EVIDENCE_GATE_COMPLETED", {
        "validated_packages": int(evidence_report.get("validated", 0) or 0),
        "pending_packages": int(evidence_report.get("pending", 0) or 0),
        "email_sent": evidence_report.get("email_sent") is True,
    })
    print(
        f"Evidence hand-off @{handle}: validated={evidence_report.get('validated', 0)}; "
        f"pending_live={evidence_report.get('pending', 0)}; "
        f"fixture_only_withheld={evidence_report.get('fixture_only_withheld', 0)}; "
        f"email_sent={evidence_report.get('email_sent') is True}; "
        f"delivery_error={evidence_report.get('error_type', 'none')}; "
        f"external_submissions=0.",
        flush=True,
    )
    evidence_summary = summarize_evidence_states(combined_live_results)
    validated_report_count = (
        int(evidence_report.get("validated", 0) or 0)
        + int(chain_evidence_report.get("validated", 0) or 0)
    )
    scope_cycle_complete = (scan_result.get("scope_coverage") or {}).get("coverage_complete") is True
    ai_triage_complete = (
        ai_result.get("coverage_complete") is True
        and feedback_ai_result.get("coverage_complete") is True
    )
    ai_work_cycle_complete = _ai_work_cycle_complete(ai_result, feedback_ai_result)
    evidence_gate_complete = (
        not bool(evidence_report.get("error_type"))
        and not bool(chain_evidence_report.get("error_type"))
        and int(evidence_report.get("pending", 0) or 0) == 0
        and int(chain_evidence_report.get("pending", 0) or 0) == 0
    )
    chain_rows = [row for row in (chain_execution.get("results") or []) if isinstance(row, dict)]
    chain_candidate_count = int(chain_execution.get("candidate_components", 0) or 0)
    chain_research_complete = (
        (chain_candidate_count == 0 or chain_execution.get("cycle_complete") is True)
        and hypothesis_cycle_complete
        and chain_edge_fixture_complete
        and not any(str(row.get("status") or "").upper()
                    in {"REVALIDATION_ERROR", "COMPONENT_REVALIDATION_INCOMPLETE",
                        "ERROR", "FAILED"} for row in chain_rows)
    )
    live_validation_complete = all(
        result.get("coverage_complete") is True
        for result in (followup_validation, live_validation, adaptive_validation, ssrf_chain_validation)
        if isinstance(result, dict)
    )
    surface_inventory_complete = all(
        isinstance(observation.get("surface_manifest"), dict)
        and (observation.get("surface_manifest") or {}).get("surface_complete") is True
        and (observation.get("surface_manifest") or {}).get("wordlist_complete") is True
        and not bool((observation.get("surface_manifest") or {}).get("inventory_truncated"))
        for observation in scan_result.get("observations", [])
        if isinstance(observation, dict)
    )
    surface_work_cycle_complete = all(
        isinstance(observation.get("surface_manifest"), dict)
        and (observation.get("surface_manifest") or {}).get("surface_cycle_complete") is True
        for observation in scan_result.get("observations", [])
        if isinstance(observation, dict)
    )
    adaptive_browser_complete = (
        not adaptive_xss_urls
        or adaptive_browser_result.get("coverage_complete") is True
    )
    browser_inventory_complete = (
        (browser_result or {}).get("coverage_complete") is True
        and not bool((browser_result or {}).get("page_inventory_truncated"))
        and not bool((browser_result or {}).get("browser_endpoint_inventory_truncated"))
        and adaptive_browser_complete
    )
    browser_work_cycle_complete = _browser_work_cycle_complete(
        browser_result, adaptive_browser_result, bool(adaptive_xss_urls),
    )
    candidate_classes = {
        str(row.get("class") or "").lower()
        for row in list(tasks) + list(adaptive_tasks) + list(feedback_tasks) + list(retained_tasks)
        if isinstance(row, dict) and row.get("class")
    }
    class_coverage = (validation_queue or {}).get("class_coverage", {})
    class_coverage_complete = all(
        isinstance(class_coverage.get(kind), dict)
        and class_coverage[kind].get("runtime_ready") is True
        and class_coverage[kind].get("mode") != "approved_fixture"
        for kind in candidate_classes
    )
    fixture_only_candidate_classes = sorted(
        kind for kind in candidate_classes
        if isinstance(class_coverage.get(kind), dict)
        and class_coverage[kind].get("mode") == "approved_fixture"
    )
    needs_approved_fixture = any(
        isinstance(class_coverage.get(kind), dict)
        and class_coverage[kind].get("mode") == "approved_fixture"
        for kind in candidate_classes
    )
    fixture_validation_complete = (
        not needs_approved_fixture
        or approved_fixture_validation.get("coverage_complete") is True
    )
    coverage_status = (
        "IN_SCOPE_COVERAGE_COMPLETE" if (
            scope_cycle_complete and ai_triage_complete
            and evidence_gate_complete and chain_research_complete
            and live_validation_complete and surface_inventory_complete
            and browser_inventory_complete and class_coverage_complete
            and fixture_validation_complete
        ) else "IN_SCOPE_COVERAGE_INCOMPLETE"
    )
    research_disposition = (
        "EVIDENCE_BACKED_FINDING" if validated_report_count
        else ("NO_REPORTABLE_FINDING" if coverage_status == "IN_SCOPE_COVERAGE_COMPLETE"
              else "RESEARCH_INCOMPLETE_NO_CONCLUSION")
    )
    # The top-level asset page advances independently of its resumable sub-queues.
    # Each surface, validation, AI and chain cursor is persisted separately, so
    # holding the scope cursor here would starve every later in-scope asset when
    # one asset has a long wordlist or a capability gap.
    if coverage.get("scope_digest"):
        page_done = _scope_page_can_advance(coverage)
        memory.set_scope_cursor(
            handle,
            str(coverage["scope_digest"]),
            int(coverage.get("next_offset", 0) if page_done else coverage.get("page_start", 0)),
            int(coverage.get("total_eligible_targets", 0) or 0),
            cycle_complete=bool(page_done and coverage.get("cycle_complete") is True),
        )
    memory.record_program(
        selected, research_disposition, len(scan_result.get("scanned", [])),
        # This call site runs only for a PROCESSED cycle (genuine failures
        # unwind to RESEARCH_ERROR_PENDING before reaching it). Incomplete
        # coverage is resumable progress: expire any stale retry deadline
        # while preserving failure_attempts/last_failure history, instead of
        # re-arming backoff forever (production: attempts=1054, immediate
        # RETRY_WAITING after every deploy). Complete coverage keeps the
        # existing reset behavior (both flags false).
        resume_failure_backoff=coverage_status != "IN_SCOPE_COVERAGE_COMPLETE",
    )
    memory.record_checkpoint(handle, "CHAIN_RESEARCH_COMPLETED", {
        "chain_plans": len(chain_plans),
        "components_revalidated_this_cycle": int(chain_execution.get("components_revalidated", 0) or 0),
        "historical_components_revalidated": int(
            chain_execution.get("historical_components_revalidated", 0) or 0
        ),
        "current_cycle_executed": chain_execution.get("current_cycle_executed") is True,
        "approved_chain_edge_fixture_checks": int(chain_edge_fixture_validation.get("checks_run", 0) or 0),
        "approved_chain_edges_proven": len(chain_edge_assessment.get("proven_edges", [])),
        "report_packages_validated": int(evidence_report.get("validated", 0) or 0),
    })
    memory.record_checkpoint(
        handle,
        "PROGRAM_COMPLETED" if coverage_status == "IN_SCOPE_COVERAGE_COMPLETE"
        else "PROGRAM_CYCLE_INCOMPLETE",
        {
            "scan_status": final_status,
            "target_requests": recon_requests + browser_requests + live_requests
                + int(ssrf_chain_validation.get("checks_run", 0) or 0),
            "scope_coverage": scan_result.get("scope_coverage", {}),
            "validated_reports": validated_report_count,
            "chains_candidate_count": len(chain_plans),
            "research_disposition": research_disposition,
            "coverage_status": coverage_status,
            "scope_cycle_complete": scope_cycle_complete,
            "ai_triage_complete": ai_triage_complete,
            "chain_research_complete": chain_research_complete,
            "live_validation_complete": live_validation_complete,
            "surface_inventory_complete": surface_inventory_complete,
            "surface_work_cycle_complete": surface_work_cycle_complete,
            "browser_inventory_complete": browser_inventory_complete,
            "browser_work_cycle_complete": browser_work_cycle_complete,
            "ai_work_cycle_complete": ai_work_cycle_complete,
            "adaptive_browser_complete": adaptive_browser_complete,
            "candidate_class_count": len(candidate_classes),
            "fixture_only_candidate_classes": fixture_only_candidate_classes,
            "class_coverage_complete": class_coverage_complete,
            "fixture_validation_complete": fixture_validation_complete,
            "chain_hypothesis_combinations_truncated": bool((chain_queue or {}).get("hypothesis_combinations_truncated")),
            "chain_hypotheses_processed": int((chain_queue or {}).get("hypotheses_processed", 0) or 0),
            "chain_hypotheses_total": int((chain_queue or {}).get("total_hypotheses", 0) or 0),
            "chain_component_cursor_complete": chain_execution.get("cycle_complete") is True,
            "chain_component_inventory_count": int(chain_execution.get("candidate_components", 0) or 0),
            "chain_edge_fixture_complete": chain_edge_fixture_complete,
            "ssrf_chain_validation_complete": ssrf_chain_validation.get("coverage_complete") is True,
            "ssrf_fetcher_candidates": int(ssrf_chain_validation.get("candidate_fetchers", 0) or 0),
            "browser_recon_deferrals": _stage_deferral_count(memory, handle, "browser_recon"),
            "chain_component_deferrals": _stage_deferral_count(
                memory, handle, "chain_component_revalidation"),
        },
    )
    if coverage_status == "IN_SCOPE_COVERAGE_COMPLETE" and coverage.get("scope_digest"):
        eligible_targets = int(coverage.get("total_eligible_targets", 0) or 0)
        no_findings = research_disposition == "NO_REPORTABLE_FINDING" and eligible_targets > 0
        try:
            memory.mark_program_completed(handle, {
                "policy_digest": _program_policy_digest(selected),
                "scope_digest": str(coverage.get("scope_digest") or ""),
                "disposition": research_disposition,
                "coverage_status": coverage_status,
                "program_name": str(selected.get("name") or handle),
                "program_url": str(selected.get("url") or ""),
                "eligible_targets": eligible_targets,
                "validated_reports": validated_report_count,
                "no_findings": no_findings,
                "scope_checked_epoch": time.time(),
            })
            print(
                f"Program research terminally complete @{handle}: "
                f"no_findings={no_findings}; repeat scans paused until policy or scope changes.",
                flush=True,
            )
            queued = _queue_completed_program_notifications(memory)
            if queued:
                from .email_outbox import deliver_pending
                delivery = deliver_pending(limit=3)
                print(f"Completed-program notification delivery: {delivery}.", flush=True)
        except Exception as completion_exc:  # noqa: BLE001 - completion bookkeeping must not hide research results
            print(
                f"Completed-program state/notification update failed @{handle}: "
                f"{type(completion_exc).__name__}.",
                flush=True,
            )
    memory.record_run("SEQUENTIAL_PROGRAM_RESEARCHED", {
        "discovered_programs": discovered_count, "due_programs": due_count,
        "sequence_number": sequence_number, "selected_program": handle,
        "policy_status": status, "scan_status": final_status,
        "target_requests": recon_requests + browser_requests + live_requests + int(followup_validation.get("checks_run", 0) or 0) + sum(int(row.get("checks_run", 0) or 0) for row in chain_execution.get("results", []) if isinstance(row, dict)),
        "research_intelligence": {"prioritized_task_count": len(tasks), "top_tasks": tasks[:15],
                                   "adaptive_hypotheses": len(adaptive_tasks),
                                   "feedback_ai_status": (feedback_ai_result or {}).get("status", "NOT_RUN"),
                                   "evidence_summary": evidence_summary},
        "evidence_report_gate": evidence_report,
        "research_disposition": research_disposition,
        "coverage_status": coverage_status,
        "ai_status": (ai_result or {}).get("status", "NOT_RUN"),
        "ai_provider": (ai_result or {}).get("provider"), "ai_model": (ai_result or {}).get("model"),
        "ai_provider_attempts": (ai_result or {}).get("provider_attempts", {}),
        "ai_provider_errors": _bounded_provider_errors(
            (ai_result or {}).get("provider_errors", (ai_result or {}).get("errors", []))
        ),
        "ai_endpoint_count": (ai_result or {}).get("endpoint_count", 0),
        "ai_recommendation_count": len((ai_result or {}).get("recommendations", [])),
        "hypotheses": (ai_result or {}).get("recommendations", [])[:20],
        "validation_tasks": tasks[:20], "validation_task_count": len(tasks),
        # Full chain plans are persisted in the resumable queue already. Keep
        # run-history telemetry bounded; duplicating the plans here made each
        # state rewrite retain large copies for hundreds of cycles.
        "chain_validation_plans": [
            {
                "plan_id": str(plan.get("plan_id") or plan.get("id") or "")[:100],
                "status": str(plan.get("status") or "")[:40],
                "component_count": len(plan.get("components", []))
                if isinstance(plan.get("components"), list) else 0,
            }
            for plan in chain_plans[:12] if isinstance(plan, dict)
        ], "chain_validation_plan_count": len(chain_plans),
        "chain_execution_status": chain_execution.get("status"),
        "chain_edge_assessment": chain_edge_assessment,
        "chain_edge_fixture_validation": chain_edge_fixture_validation,
        "contextual_learning": {
            **(contextual_learning if "contextual_learning" in locals() else {"recorded": 0}),
            "fixture_recorded": fixture_contextual_learning.get("recorded", 0),
            "adaptive_recorded": adaptive_contextual_learning.get("recorded", 0),
        },
        "chain_components_revalidated_this_cycle": chain_execution.get("components_revalidated", 0),
        "chain_components_historical_revalidated": chain_execution.get("historical_components_revalidated", 0),
        "chain_current_cycle_executed": chain_execution.get("current_cycle_executed", int(chain_execution.get("components_with_executed_checks", 0) or 0) > 0),
        "chain_component_results": chain_execution.get("results", [])[:30],
        "chain_execution_note": chain_execution.get("note"),
        "browser_status": browser_result.get("status"),
        "browser_pages_rendered": browser_result.get("pages_rendered", 0),
        "browser_endpoints_discovered": browser_result.get("endpoints_discovered", 0),
        "browser_proof_adapters": browser_result.get("proof_adapters", []),
        "browser_xss_proof_packages": browser_result.get("xss_proof_packages", 0),
        "browser_requests_allowed": browser_requests,
        "browser_blocked_requests": browser_result.get("blocked_requests", 0),
        "terminal_assets_checked": sum(bool(item.get("terminal_recon")) for item in scan_result.get("observations", [])),
        "terminal_recon": [item.get("terminal_recon") for item in scan_result.get("observations", [])][:10],
        "live_validation_status": live_validation.get("status"),
        "live_validation_checks_run": live_requests,
        "followup_validation_status": followup_validation.get("status"),
        "followup_validation_checks_run": followup_validation.get("checks_run", 0),
        "followup_validation_results": followup_validation.get("results", [])[:30],
        "live_validation_results": live_validation.get("results", [])[:50],
        "adaptive_browser_status": adaptive_browser_result.get("status"),
        "adaptive_browser_pages_rendered": adaptive_browser_result.get("pages_rendered", 0),
        "adaptive_browser_xss_proof_packages": adaptive_browser_result.get("xss_proof_packages", 0),
        "adaptive_validation_status": adaptive_validation.get("status"),
        "adaptive_validation_checks_run": adaptive_validation.get("checks_run", 0),
        "adaptive_validation_results": adaptive_validation.get("results", [])[:30],
        "approved_fixture_validation": approved_fixture_validation,
        "evidence_state_summary": evidence_summary,
        "live_validation_adapters": live_validation.get("adapters", []),
        "live_validation_limitations": live_validation.get("limitations", {}),
        "retained_leads": len(memory.open_leads(handle)),
        "new_leads_retained_this_cycle": retained_lead_count,
        "chain_test_execution": "Components are revalidated; dependency edges are assessed only from explicit artifact-backed proof. No AI-generated chain claim is promoted.",
        "chain_edge_status": chain_edge_assessment.get("status"),
        "external_submissions": 0,
    })
    # Emit actionable failure classes without logging target URLs, response bodies,
    # query strings, cookies, or other potentially sensitive request data.
    browser_page_failures = [
        "{}:{}{}".format(
            str(row.get("status", "unknown")),
            str(row.get("error_type", "unknown")),
            (":" + _safe_browser_error_detail(row.get("error"))
             if _safe_browser_error_detail(row.get("error")) else ""),
        )
        for row in (browser_result.get("pages", []) or [])[:5]
        if isinstance(row, dict) and (
            row.get("status") in {
                "BROWSER_NAVIGATION_FAILED", "BROWSER_MEMORY_PRESSURE_ABORTED",
                "BROWSER_RATE_LIMITED", "BLOCKED_AUTHORIZATION",
            } or row.get("error_type")
        )
    ]
    live_validation_status_counts = {}
    for row in (live_validation.get("results", []) or []):
        if isinstance(row, dict):
            status = str(row.get("status") or row.get("check") or "UNKNOWN")[:80]
            live_validation_status_counts[status] = live_validation_status_counts.get(status, 0) + 1
    live_validation_deferred_reasons = ",".join(
        key for key, enabled in (
            ("request_budget", live_validation.get("request_budget_exhausted") is True),
            ("inventory_truncated", live_validation.get("inventory_truncated") is True),
            ("response_incomplete", live_validation.get("response_incomplete") is True),
            ("rate_limited", live_validation.get("rate_limited") is True),
            ("deferred_endpoints", int(live_validation.get("deferred_endpoints", 0) or 0) > 0),
            ("coverage_incomplete", live_validation.get("coverage_complete") is False),
        ) if enabled
    ) or "none"
    print(
        f"Processed program {sequence_number}/{discovered_count} @{handle}; "
        f"scan={final_status}; browser={browser_result.get('status')} "
        f"({browser_result.get('pages_rendered', 0)} pages; candidates={browser_result.get('candidate_pages', 'unknown')}; "
        f"processed={browser_result.get('processed_pages', 'unknown')}; "
        f"page_failures={','.join(browser_page_failures) or 'none'}; "
        f"page_statuses={','.join(str(row.get('status', 'unknown')) for row in browser_result.get('pages', [])[:5] if isinstance(row, dict)) or 'none'}; "
        f"policy_status={browser_result.get('policy_status', 'none')}; "
        f"reason={browser_result.get('reason', 'none')}; error_type={browser_result.get('error_type', 'none')}; "
        f"error={str(browser_result.get('error', ''))[:180]}); terminal assets="
        f"{sum(bool(item.get('terminal_recon')) for item in scan_result.get('observations', []))}; "
        f"validation tasks={len(tasks)}; live checks={live_requests}; "
        f"live_validation_status={live_validation.get('status', 'UNKNOWN')}; "
        f"live_policy_status={live_validation.get('policy_status', 'none')}; "
        f"live_deferred_reasons={live_validation_deferred_reasons}; "
        f"live_result_statuses={live_validation_status_counts}; "
        f"live_http_skipped_https_required={live_validation.get('http_endpoints_skipped_https_required', 0)}; "
        f"live_unsafe_method_skips={live_validation.get('unsafe_method_endpoint_count', 0)}; "
        f"live_safe_https_candidates={live_validation.get('safe_https_endpoint_count', 0)}; "
        f"live_inventory_truncation_reasons={live_validation.get('inventory_truncation_reasons', [])}; "
        f"chain hypotheses={len(chain_plans)}; disposition={research_disposition}; "
        f"coverage={coverage_status}; isolated XSS PoCs={int((browser_result or {}).get('xss_proof_packages', 0) or 0)}. "
        "No reportable finding means no issue was proven in the completed in-scope coverage; retained leads remain eligible for continued research. "
        "Only independently evidenced impact findings are emailed; no external platform submission."
    )
    return {"status": "PROCESSED", "disposition": research_disposition,
            "coverage_status": coverage_status,
            "target_requests": (
        recon_requests + browser_requests + live_requests
        + int(followup_validation.get("checks_run", 0) or 0)
        + sum(int(row.get("checks_run", 0) or 0)
              for row in chain_execution.get("results", []) if isinstance(row, dict))
    )}


def _program_policy_status(program: dict) -> str:
    """Return a diagnostic policy label; it never controls program queue eligibility."""
    return automation_policy_status(str(program.get("policy") or ""))


def _research_eligible_programs(programs: list[dict]) -> list[dict]:
    """Queue every open, research-eligible program; policy is activity-scoped.

    A classification must not suppress passive intelligence, scope inventory,
    or research planning for an otherwise eligible program.
    """
    eligible = [
        program for program in (programs or [])
        if isinstance(program, dict) and program.get("research_eligible") is True
    ]
    return eligible


def _program_policy_digest(program: dict) -> str:
    """Fingerprint the exact current public program policy text."""
    policy = str(program.get("policy") or "")
    return hashlib.sha256(policy.encode("utf-8")).hexdigest()


def _current_program_scope_digest(program: dict) -> str:
    """Fetch and fingerprint structured scope using engine.scan_program's digest contract."""
    from .scope import observation_targets, safe_scope_identifier, scope_asset_from_api

    handle = str(program.get("handle") or "")
    context_assets = []
    scope_inventory_gaps = []
    for raw in fetch_structured_scopes(handle):
        asset = scope_asset_from_api(raw, handle)
        if asset is None:
            attrs = raw.get("attributes") if isinstance(raw, dict) else {}
            attrs = attrs if isinstance(attrs, dict) else {}
            scope_inventory_gaps.append({
                "asset_type": str(attrs.get("asset_type") or "unknown")[:40],
                "asset_identifier": safe_scope_identifier(attrs.get("asset_identifier")),
                "reason": "UNSUPPORTED_OR_MALFORMED_SCOPE_ASSET",
            })
            continue
        if not asset.eligible_for_submission:
            continue
        context_assets.append(asset)
        if asset.asset_type != "WILDCARD":
            try:
                observation_targets(asset)
            except ValueError:
                scope_inventory_gaps.append({
                    "scope_reference": asset.scope_reference,
                    "asset_type": asset.asset_type,
                    "asset_identifier": asset.identifier,
                    "reason": "UNSCANNABLE_SCOPE_ASSET",
                    "active_requests_made": 0,
                })
    material = "\n".join(
        sorted(
            f"{asset.scope_reference}|{asset.asset_type}|{asset.identifier}|"
            f"{asset.eligible_for_submission}|{asset.eligible_for_bounty}|{asset.instruction}"
            for asset in context_assets
        )
        + sorted(
            f"GAP|{row.get('asset_type', '')}|{row.get('asset_identifier', '')}|{row.get('reason', '')}"
            for row in scope_inventory_gaps
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _completed_scope_recheck_interval_seconds() -> int:
    """Revalidate completed-program scope periodically without repeating target scans."""
    return min(
        604800,
        _positive_int("HUNTER350_COMPLETED_SCOPE_RECHECK_SECONDS", 21600, 3600),
    )


def _filter_completed_programs(
    memory: research_memory.ResearchMemory, programs: list[dict], *, now: float | None = None,
) -> tuple[list[dict], int, int]:
    """Skip terminal programs until their published policy or structured scope changes."""
    timestamp = time.time() if now is None else float(now)
    interval = _completed_scope_recheck_interval_seconds()
    active = []
    completed_count = 0
    deferred_count = 0
    for program in programs or []:
        if not isinstance(program, dict):
            continue
        handle = str(program.get("handle") or "")
        marker = memory.program_completion(handle)
        if not marker:
            active.append(program)
            continue
        if marker.get("policy_digest") != _program_policy_digest(program):
            memory.clear_program_completion(handle)
            print(f"Completed research reopened @{handle}: published policy changed.", flush=True)
            active.append(program)
            continue
        try:
            last_check = float(marker.get("scope_checked_epoch") or 0)
        except (TypeError, ValueError):
            last_check = 0.0
        if last_check and timestamp - last_check < interval:
            completed_count += 1
            continue
        try:
            current_scope_digest = _current_program_scope_digest(program)
        except Exception as exc:  # noqa: BLE001 - never assume a failed refresh means unchanged scope
            deferred_count += 1
            print(
                f"Completed research scope recheck deferred @{handle}: "
                f"{type(exc).__name__}; no repeated target scan will run until scope can be verified.",
                flush=True,
            )
            continue
        if current_scope_digest != marker.get("scope_digest"):
            memory.clear_program_completion(handle)
            print(f"Completed research reopened @{handle}: structured scope changed.", flush=True)
            active.append(program)
            continue
        memory.update_program_completion(handle, {"scope_checked_epoch": timestamp})
        completed_count += 1
    return active, completed_count, deferred_count


def _queue_completed_program_notifications(memory: research_memory.ResearchMemory) -> int:
    """Queue one durable no-findings email per completed coverage fingerprint."""
    from .email_outbox import enqueue_report

    queued = 0
    for handle, row in memory.completed_program_records().items():
        if row.get("no_findings") is not True or row.get("notification_key"):
            continue
        name = str(row.get("program_name") or handle)[:160]
        url = str(row.get("program_url") or f"programs/{handle}")[:500]
        eligible_targets = int(row.get("eligible_targets", 0) or 0)
        completed_at = str(row.get("completed_at") or "unknown")
        scope_digest = str(row.get("scope_digest") or "")[:16]
        subject = f"[Hunter-350] No reportable bugs found — @{handle}"
        body = "\n".join([
            "HUNTER-350 — COMPLETED PROGRAM RESEARCH",
            "",
            f"Program: {name} (@{handle})",
            f"Program page: {url}",
            f"Completed at: {completed_at}",
            f"Eligible in-scope targets covered: {eligible_targets}",
            f"Scope fingerprint: {scope_digest}",
            "",
            "Result: No reportable vulnerability was independently validated in the completed current in-scope coverage.",
            "",
            "This is not a guarantee that the program has no vulnerabilities. It means the worker completed its configured research and validation coverage without proving a reportable issue.",
            "Hunter-350 has paused repeated scans of this unchanged completed program so it does not keep cycling through the same work.",
            "",
            "NEXT STEP: Add another enabled program folder under programs/ with program.json, policy.md, and scope.json, then redeploy.",
            "",
            "No report was submitted to any external platform.",
        ])
        try:
            key = enqueue_report(subject, body)
            memory.update_program_completion(handle, {"notification_key": key})
            queued += 1
            print(f"Completed-program no-findings notification queued @{handle}.", flush=True)
        except Exception as exc:  # noqa: BLE001 - keep retryable when outbox is unavailable
            print(
                f"Completed-program notification could not be queued @{handle}: "
                f"{type(exc).__name__}; it will retry without repeating target research.",
                flush=True,
            )
    return queued


MAX_PROGRAMS_PER_CYCLE = 1
MAX_SCOPE_ASSETS_PER_CYCLE = 5


def _program_outcome_failed(outcome: dict) -> bool:
    """True only when the cycle failed to produce resumable research progress.

    A PROCESSED cycle -- even one whose coverage is still incomplete -- made
    genuine progress (work cursors advanced, findings/bindings persisted);
    treating it as a failure re-armed failure backoff every cycle and pinned
    the program in RETRY_WAITING at attempt 1054 in production. Incompleteness
    is reported honestly in the outcome/coverage fields and the cycle trail;
    failure backoff is reserved for cycles that did not process (errors,
    persistence failures, explicit error statuses).
    """
    return outcome.get("status") != "PROCESSED"


def _select_due_programs(memory: research_memory.ResearchMemory, programs: list[dict]) -> tuple[list[dict], list[dict], list[str]]:
    """Select one due program per cycle in persisted rotating order.

    The complete due list is retained for diagnostics, but only its first
    entry is processed. The queue cursor advances after each attempt so every
    due program receives a turn without accumulating multiple inventories,
    AI results, browser sessions, and validation plans in RAM.
    """
    ranked = memory.rank_programs(programs)
    rotated = rotate_due_programs(ranked, memory.program_queue_cursor())
    rate_limited = [
        str(row.get("handle") or "") for row in rotated
        if memory.program_rate_limited(str(row.get("handle") or ""))
    ]
    retry_info = getattr(memory, "program_retry_info", None)
    retry_waiting = {
        str(row.get("handle") or "") for row in rotated
        if callable(retry_info)
        and retry_info(str(row.get("handle") or "")).get("retry_pending") is True
    }
    due = [
        row for row in rotated
        if not memory.program_rate_limited(str(row.get("handle") or ""))
        and str(row.get("handle") or "") not in retry_waiting
    ]
    return due[:MAX_PROGRAMS_PER_CYCLE], due, rate_limited

def _run_autonomous_hunt_impl() -> tuple[int, float | None]:
    """Process one due program and one scoped asset per cycle; cursors resume remaining work.

    Returns ``(exit_code, next_wakeup_seconds)``. The wake-up is set only
    for a deferred cycle and is the earliest retry/rate-limit deadline,
    in seconds from evaluation, so the worker can schedule its next cycle
    at the actual deadline instead of a fixed recheck interval. Eligibility,
    backoff deadlines, and selection are unchanged by this reporting.
    """
    _cycle_started_at = time.monotonic()
    memory = research_memory.ResearchMemory()
    # Durable diagnostic trail (best-effort; never affects research flow).
    memory.append_cycle_event("cycle_started")
    storage = memory.storage_status()
    print(
        f"Research storage: path={storage['path']}; writable={storage['writable']}; "
        f"/data mount active={storage['data_mount_active'] if storage['requires_data_mount'] else 'not required'}."
    )
    if not storage["ready"]:
        print("Research paused: persistent storage is unavailable or /data is not mounted. No program discovered or target contacted.")
        memory.append_cycle_event(
            "cycle_finished", outcome="STORAGE_UNAVAILABLE", exit_code=0,
            duration_seconds=time.monotonic() - _cycle_started_at)
        return 0, None

    # Recover any completion notice whose previous queue attempt was interrupted.
    _queue_completed_program_notifications(memory)
    # Retry only definitely-undelivered report emails from the durable outbox.
    # Ambiguous SMTP outcomes are quarantined and never resent automatically.
    try:
        from .email_outbox import deliver_pending
        email_delivery = deliver_pending(limit=3)
        if any(email_delivery.values()):
            print("Report email outbox: " + str(email_delivery), flush=True)
    except Exception as exc:  # noqa: BLE001 - optional notification subsystem is isolated from research
        print("Report email outbox unavailable: " + type(exc).__name__, flush=True)
    try:
        learning = refresh_public_poc_intelligence()
        print("Public PoC intelligence: " + str(learning.get("status")) +
              "; checked=" + str(learning.get("sources_checked", 0)) +
              "; indexed_records=" + str(learning.get("records", 0)) +
              "; retry_in_seconds=" + str(learning.get("retry_in_seconds", 0)) +
              "; public references guide hypotheses only, never proof.", flush=True)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        trace = exc.__traceback__
        while trace is not None and trace.tb_next is not None:
            trace = trace.tb_next
        error_at = (
            f"{trace.tb_frame.f_code.co_filename.rsplit(chr(47), 1)[-1]}:{trace.tb_lineno}"
            if trace is not None else "unknown"
        )
        print("Public PoC intelligence refresh unavailable: " + type(exc).__name__ +
              "; error_at=" + error_at +
              "; existing research continues without external learning context.", flush=True)
    try:
        from .research_tips import refresh_public_research_tips
        tips_learning = refresh_public_research_tips()
        print("Public technique tips: " + str(tips_learning.get("status")) +
              "; checked=" + str(tips_learning.get("sources_checked", 0)) +
              "; ingested=" + str(tips_learning.get("ingested", 0)) +
              "; library=" + str(tips_learning.get("tips", 0)) + " tips" +
              "; retry_in_seconds=" + str(tips_learning.get("retry_in_seconds", 0)) + ".", flush=True)
    except Exception as exc:  # noqa: BLE001 - optional learning subsystem is isolated from research
        print(f"Public technique-tips refresh failed safely: {type(exc).__name__}.", flush=True)
    # Program inputs are operator-managed files. No external bounty-platform
    # discovery, policy retrieval, or account API is contacted.
    programs = _discover_program_inventory()
    if not programs:
        memory.record_run("NO_MANUAL_PROGRAMS_CONFIGURED", {
            "configured_programs": 0, "target_requests": 0,
        })
        print(
            "Manual program library is empty or contains no enabled programs; "
            "add a program folder under programs/ to begin scoped research.",
            flush=True,
        )
        memory.append_cycle_event(
            "cycle_finished", outcome="NO_PROGRAMS_CONFIGURED", exit_code=0,
            duration_seconds=time.monotonic() - _cycle_started_at)
        return 0, None

    # Queue every currently research-eligible program. Policy interpretation
    # is deferred to the individual activity: scope inventory and passive recon
    # continue, while scanner/active-validation adapters check their own rules.
    researchable_programs = _research_eligible_programs(programs)
    active_programs, completed_program_count, completion_recheck_deferred = (
        _filter_completed_programs(memory, researchable_programs)
    )
    selected_batch, due, rate_limited_handles = _select_due_programs(
        memory, active_programs,
    )
    _due_handles = {str(row.get("handle") or "") for row in due}
    _rate_limited_set = {str(handle) for handle in rate_limited_handles}
    for _candidate in active_programs:
        _candidate_handle = str(_candidate.get("handle") or "")
        _candidate_row = (memory.state.get("programs") or {}).get(_candidate_handle) or {}
        _candidate_retry = memory.program_retry_info(_candidate_handle)
        if _candidate_handle in _due_handles:
            _decision = "DUE"
            _decision_reason = "due"
        elif _candidate_handle in _rate_limited_set:
            _decision = "SERVER_RATE_LIMITED"
            _decision_reason = "server_rate_limit_window"
        elif _candidate_retry.get("retry_pending"):
            _decision = "RETRY_WAITING"
            _decision_reason = "failure_retry_backoff"
        else:
            _decision = "DUE"
            _decision_reason = "due"
        memory.append_cycle_event(
            "program_selection_evaluated", handle=_candidate_handle,
            decision=_decision, decision_reason=_decision_reason,
            previous_status=str(_candidate_row.get("last_status") or ""),
            retry_at=str(_candidate_row.get("retry_at") or ""),
            retry_after_seconds=int(_candidate_retry.get("retry_after_seconds", 0) or 0),
            rate_limit_until=str(_candidate_row.get("rate_limit_until") or ""),
            rate_limit_reason=str(_candidate_row.get("rate_limit_reason") or ""),
        )
        _mirror_cycle_event_to_stdout(
            "program_selection_evaluated", program_handle=_candidate_handle,
            decision=_decision, decision_reason=_decision_reason,
            previous_status=str(_candidate_row.get("last_status") or ""),
            retry_at=str(_candidate_row.get("retry_at") or ""),
            retry_after_seconds=int(_candidate_retry.get("retry_after_seconds", 0) or 0),
            rate_limit_until=str(_candidate_row.get("rate_limit_until") or ""),
            rate_limit_reason=str(_candidate_row.get("rate_limit_reason") or ""),
        )
    selection_reason = "FAIR_ROTATING_DUE_QUEUE"
    retry_waiting_count = max(0, len(active_programs) - len(due) - len(rate_limited_handles))
    if not due:
        if not active_programs and completed_program_count and not completion_recheck_deferred:
            waiting_status = "ALL_CONFIGURED_PROGRAMS_COMPLETED"
        elif not active_programs and completion_recheck_deferred:
            waiting_status = "COMPLETED_PROGRAM_SCOPE_RECHECK_DEFERRED"
        elif rate_limited_handles:
            waiting_status = "WAITING_FOR_SERVER_RATE_LIMIT"
        elif retry_waiting_count:
            waiting_status = "WAITING_FOR_RESEARCH_RETRY"
        else:
            waiting_status = "NO_DUE_RESEARCH_PROGRAMS"
        # Per-program retry diagnostics: aggregate counts alone cannot
        # identify which program is waiting, until when, or why (the
        # cycle log context stays program_handle="none" by design here).
        # Emit the persisted retry/rate-limit state per waiting program —
        # handle, deadline, remaining seconds, attempts, and the sanitized
        # original failure category — without changing any eligibility.
        _retry_waiting_handles: list[str] = []
        _rate_limited_waiting_handles: list[str] = []
        # Earliest deadline among waiting programs, reported to the worker
        # so its next cycle wakes at the deadline instead of a fixed
        # recheck interval. Reporting only; deadlines are unchanged.
        _next_wakeup_seconds: float | None = None
        for _candidate in active_programs:
            _candidate_handle = str(_candidate.get("handle") or "")
            if not _candidate_handle:
                continue
            _candidate_row = (memory.state.get("programs") or {}).get(
                _candidate_handle) or {}
            _candidate_diag = _candidate_row.get("last_failure")
            if not isinstance(_candidate_diag, dict):
                _candidate_diag = {}
            _candidate_attempts = research_memory._persisted_nonnegative_int(
                _candidate_row.get("failure_attempts", 0))
            _rate_info = memory.program_rate_limit_info(_candidate_handle)
            _retry_info = memory.program_retry_info(_candidate_handle)
            if _rate_info.get("rate_limited"):
                _remaining = int(_rate_info.get("retry_after_seconds", 0) or 0)
                _next_wakeup_seconds = (
                    _remaining if _next_wakeup_seconds is None
                    else min(_next_wakeup_seconds, _remaining))
                _rate_limited_waiting_handles.append(_candidate_handle)
                # Same sanitization as the trail mirrors: persisted status
                # and reason strings must never leak URLs/secrets to stdout.
                from .cycle_events import sanitize_cycle_fields as _sanitize_diag

                emit_log("program_rate_limited_waiting", **_sanitize_diag({
                    "program_handle": _candidate_handle,
                    "rate_limit_until": str(_candidate_row.get("rate_limit_until") or ""),
                    "rate_limit_reason": str(_candidate_row.get("rate_limit_reason") or ""),
                    "retry_after_seconds": int(_rate_info.get("retry_after_seconds", 0) or 0),
                    "failure_attempts": _candidate_attempts,
                    "last_status": str(_candidate_row.get("last_status") or ""),
                    "waiting_status": waiting_status,
                }))
            elif _retry_info.get("retry_pending"):
                _remaining = int(_retry_info.get("retry_after_seconds", 0) or 0)
                _next_wakeup_seconds = (
                    _remaining if _next_wakeup_seconds is None
                    else min(_next_wakeup_seconds, _remaining))
                _retry_waiting_handles.append(_candidate_handle)
                _http_status = _candidate_diag.get("http_status")
                from .cycle_events import sanitize_cycle_fields as _sanitize_diag

                emit_log("program_retry_waiting", **_sanitize_diag({
                    "program_handle": _candidate_handle,
                    "retry_at": str(_candidate_row.get("retry_at") or ""),
                    "retry_after_seconds": int(_retry_info.get("retry_after_seconds", 0) or 0),
                    "failure_attempts": _candidate_attempts,
                    "last_status": str(_candidate_row.get("last_status") or ""),
                    "failure_stage": str(_candidate_diag.get("stage") or ""),
                    "failure_error_class": str(_candidate_diag.get("error_class") or ""),
                    "failure_exception_type": str(
                        _candidate_diag.get("exception_type") or ""),
                    "failure_error_at": str(_candidate_diag.get("error_at") or ""),
                    "failure_http_status": (
                        _http_status
                        if isinstance(_http_status, int)
                        and not isinstance(_http_status, bool)
                        else ""),
                    "waiting_status": waiting_status,
                }))
        memory.record_run(waiting_status, {
            "discovered_programs": len(programs),
            "researchable_programs": len(researchable_programs),
            "active_programs": len(active_programs),
            "completed_programs": completed_program_count,
            "completion_scope_rechecks_deferred": completion_recheck_deferred,
            "rate_limited_programs": len(rate_limited_handles),
            "research_retry_programs": retry_waiting_count,
            "target_requests": 0, "external_submissions": 0,
        })
        if waiting_status == "ALL_CONFIGURED_PROGRAMS_COMPLETED":
            print(
                f"All {completed_program_count} configured eligible program(s) have completed coverage. "
                "No repeat scans will run; add another enabled program folder under programs/ "
                "and redeploy to continue research.",
                flush=True,
            )
        elif waiting_status == "COMPLETED_PROGRAM_SCOPE_RECHECK_DEFERRED":
            print("Completed program scope could not be refreshed; target scans remain paused until a safe recheck succeeds.", flush=True)
        elif rate_limited_handles:
            print(f"{len(rate_limited_handles)} eligible program(s) are waiting for their server rate-limit window; no targets contacted.")
        elif retry_waiting_count:
            emit_log("program_retries_waiting", program_count=retry_waiting_count,
                     program_handles=_retry_waiting_handles)
        else:
            print("No due research programs; no targets contacted.")
        deferred = bool(rate_limited_handles or retry_waiting_count)
        emit_log(
            "research_cycle_deferred" if deferred else "research_cycle_idle",
            cycle_status="DEFERRED" if deferred else "IDLE",
            retry_waiting_programs=retry_waiting_count,
            server_rate_limited_programs=len(rate_limited_handles),
            retry_waiting_handles=_retry_waiting_handles,
            server_rate_limited_handles=_rate_limited_waiting_handles,
        )
        for _candidate in active_programs:
            _candidate_handle = str(_candidate.get("handle") or "")
            _candidate_row = (memory.state.get("programs") or {}).get(_candidate_handle) or {}
            _candidate_retry = memory.program_retry_info(_candidate_handle)
            if _candidate_handle in _rate_limited_set:
                _defer_reason = "SERVER_RATE_LIMITED"
            elif _candidate_retry.get("retry_pending"):
                _defer_reason = "RETRY_WAITING"
            else:
                continue
            memory.append_cycle_event(
                "program_deferred", handle=_candidate_handle,
                defer_reason=_defer_reason, waiting_status=waiting_status,
                previous_status=str(_candidate_row.get("last_status") or ""),
                retry_at=str(_candidate_row.get("retry_at") or ""),
                retry_after_seconds=int(_candidate_retry.get("retry_after_seconds", 0) or 0),
                rate_limit_until=str(_candidate_row.get("rate_limit_until") or ""),
                rate_limit_reason=str(_candidate_row.get("rate_limit_reason") or ""),
            )
            _mirror_cycle_event_to_stdout(
                "program_deferred", program_handle=_candidate_handle,
                defer_reason=_defer_reason, waiting_status=waiting_status,
                previous_status=str(_candidate_row.get("last_status") or ""),
                retry_at=str(_candidate_row.get("retry_at") or ""),
                retry_after_seconds=int(_candidate_retry.get("retry_after_seconds", 0) or 0),
                rate_limit_until=str(_candidate_row.get("rate_limit_until") or ""),
                rate_limit_reason=str(_candidate_row.get("rate_limit_reason") or ""),
            )
        memory.append_cycle_event(
            "cycle_finished",
            outcome="DEFERRED" if deferred else "IDLE",
            waiting_status=waiting_status, exit_code=2 if deferred else 0,
            retry_waiting_programs=retry_waiting_count,
            server_rate_limited_programs=len(rate_limited_handles),
            duration_seconds=time.monotonic() - _cycle_started_at)
        return (2 if deferred else 0), _next_wakeup_seconds
    pending_ai = memory.pending_ai_tasks()
    if pending_ai:
        print(f"Deferred AI work retained: {len(pending_ai)} program task(s); retrying as providers become available.")

    # Process every currently due program in this cycle. Per-program asset,
    # endpoint, browser, Nuclei and chain cursors remain resumable; no program-count
    # ceiling silently defers the rest of the eligible queue.
    selected_handles = [str(row.get("handle") or "") for row in selected_batch]
    print(
        "Program queue state: "
        f"discovered={len(programs)}; researchable={len(researchable_programs)}; "
        f"active={len(active_programs)}; completed={completed_program_count}; "
        f"completion_recheck_deferred={completion_recheck_deferred}; "
        f"rate_limited={len(rate_limited_handles)}; due={len(due)}; "
        f"selected={len(selected_batch)}; remaining_after_selection={max(0, len(due) - len(selected_batch))}; "
        f"selection_reason={selection_reason}; "
        f"cursor={memory.program_queue_cursor() or 'START'}; "
        f"selected_handles={selected_handles[:10]}"
        + ("..." if len(selected_handles) > 10 else ""),
        flush=True,
    )
    outcomes = []
    for selected in selected_batch:
        # Persist before processing: an interrupted attempt advances
        # the queue, so the same first batch cannot starve every later program.
        selected_handle = str(selected.get("handle") or "")
        set_log_fields(program_handle=selected_handle or "unknown")
        emit_log("program_research_started", sequence_number=programs.index(selected) + 1)
        memory.append_cycle_event(
            "program_selected", handle=selected_handle,
            sequence_number=programs.index(selected) + 1)
        memory.append_cycle_event(
            "program_research_started", handle=selected_handle,
            sequence_number=programs.index(selected) + 1)
        memory.mark_program_attempted(selected_handle)
        memory.set_program_queue_cursor(selected_handle)
        sequence_number = programs.index(selected) + 1
        _research_started_at = time.monotonic()
        outcome = _research_program(
            memory, selected, sequence_number, len(programs), len(due),
        )
        if outcome.get("status") in {
            "MEMORY_PRESSURE_PENDING", "RESEARCH_ERROR_PENDING",
        }:
            outcome = _persist_research_failure_after_unwind(
                memory, selected, outcome, sequence_number
            )
        # NOTE: a PROCESSED cycle never reaches a failure branch above:
        # resumable incomplete coverage is progress persisted via work
        # cursors, so it neither increments failure_attempts nor re-arms
        # retry_at. Genuine errors keep the RESEARCH_ERROR_PENDING path.
        outcomes.append(outcome)
        memory.append_cycle_event(
            "program_research_finished", handle=selected_handle,
            status=str(outcome.get("status", "unknown")),
            disposition=str(outcome.get("disposition", "unavailable")),
            retry_after_minutes=int(outcome.get("retry_after_minutes", 0) or 0),
            previous_status=str(outcome.get("previous_status") or ""),
            duration_seconds=time.monotonic() - _research_started_at)
        emit_log(
            "program_research_finished", status=outcome.get("status", "unknown"),
            disposition=outcome.get("disposition", "unavailable"),
            retry_after_minutes=outcome.get("retry_after_minutes", 0),
        )
        set_log_fields(program_handle="none")

    summary = {
        "discovered_programs": len(programs),
        "researchable_programs": len(researchable_programs),
        "active_programs": len(active_programs),
        "completed_programs": completed_program_count,
        "completion_scope_rechecks_deferred": completion_recheck_deferred,
        "due_programs": len(due),
        "processed_this_cycle": len(selected_batch), "remaining_due": max(0, len(due) - len(selected_batch)),
        "program_batch_limit": MAX_PROGRAMS_PER_CYCLE,
        "scope_asset_batch_limit": MAX_SCOPE_ASSETS_PER_CYCLE,
        "outcomes": [
            {"program_handle": str(program.get("handle") or "unknown"),
             "status": row.get("status", "unknown"),
             "disposition": row.get("disposition", "unavailable")}
            for program, row in zip(selected_batch, outcomes, strict=True)
        ],
        "dispositions": [row.get("disposition", row["status"]) for row in outcomes],
        "target_requests": sum(row["target_requests"] for row in outcomes),
        "external_submissions": 0,
    }
    cycle_failed = any(_program_outcome_failed(row) for row in outcomes)
    try:
        memory.record_run(
            "SEQUENTIAL_PROGRAM_BATCH_FAILED" if cycle_failed
            else "SEQUENTIAL_PROGRAM_BATCH_COMPLETED", summary,
        )
    except (MemoryError, research_memory.MemoryError) as exc:
        diagnostic = _capture_failure_diagnostic(exc)
        error_type, error_at = _release_exception_frames(exc)
        print(
            f"Cycle summary persistence deferred after {error_type}; error_at={error_at}"
            f"{_failure_print_suffix(diagnostic)}; "
            "last durable research checkpoint remains intact; worker continues.",
            flush=True,
        )
    emit_log(
        "research_cycle_summary", cycle_status="FAILED" if cycle_failed else "SUCCEEDED",
        selected_program_count=len(selected_batch),
        failed_program_count=sum(_program_outcome_failed(row) for row in outcomes),
        program_outcomes=summary["outcomes"],
        remaining_due=summary["remaining_due"],
    )
    memory.append_cycle_event(
        "cycle_finished",
        outcome="FAILED" if cycle_failed else "SUCCEEDED",
        exit_code=1 if cycle_failed else 0,
        processed_programs=len(selected_batch),
        failed_program_count=sum(_program_outcome_failed(row) for row in outcomes),
        duration_seconds=time.monotonic() - _cycle_started_at)
    return (1 if cycle_failed else 0), None


def run_autonomous_hunt() -> int:
    """Run one research cycle and return its exit code (CLI contract)."""
    result, _next_wakeup = _run_autonomous_hunt_impl()
    return result


def run_autonomous_hunt_detailed() -> tuple[int, float | None]:
    """Run one research cycle, reporting any deferred-cycle wake-up deadline.

    The worker uses ``next_wakeup_seconds`` to schedule its next cycle at
    the earliest retry/rate-limit deadline. A bare ``int``-returning
    hunter remains supported by the worker with its historical fallback.
    """
    return _run_autonomous_hunt_impl()
