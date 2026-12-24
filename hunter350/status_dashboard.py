"""Read-only operational dashboard for Hunter350 persistent research state."""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from .ai_analysis import provider_runtime_status
from .approved_fixture_validators import fixture_readiness
from .branding import AGENT_NAME
from .capability_audit import build_capability_snapshot
from .class_validators import coverage_catalog
from .research_memory import DEFAULT_PATH


def build_status_snapshot(path: str | None = None) -> dict:
    raw_path = (path if path is not None else os.getenv("HUNTER350_RESEARCH_STATE", "")).strip()
    state_path = Path(raw_path or DEFAULT_PATH)
    if not state_path.exists():
        return {"status": "NO_STATE_FILE", "state_path": str(state_path),
                "programs": 0, "open_leads": 0, "runs": 0,
                "report_submission_enabled": False}
    try:
        with state_path.open("r", encoding="utf-8") as stream:
            state = json.load(stream)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"status": "STATE_UNREADABLE", "state_path": str(state_path),
                "error_type": type(exc).__name__, "report_submission_enabled": False}
    if not isinstance(state, dict):
        return {"status": "STATE_INVALID", "state_path": str(state_path),
                "report_submission_enabled": False}
    programs = state.get("programs") if isinstance(state.get("programs"), dict) else {}
    leads = state.get("leads") if isinstance(state.get("leads"), dict) else {}
    runs = state.get("runs") if isinstance(state.get("runs"), list) else []
    try:
        from .state_store import ResearchStateStore
        store = ResearchStateStore(state_path)
        if store.db_path.exists():
            db_runs = store.recent_runs(limit=200)
            if db_runs:
                runs = db_runs
    except Exception:  # noqa: BLE001 - dashboard remains readable even if sidecar DB is unavailable
        pass
    program_statuses = Counter(str(row.get("last_status") or "UNKNOWN")
                               for row in programs.values() if isinstance(row, dict))
    lead_classes = Counter(str(row.get("class") or "unknown")
                           for row in leads.values() if isinstance(row, dict))
    open_leads = [row for row in leads.values() if isinstance(row, dict)
                  and row.get("investigation_status") != "CLOSED_FALSE_POSITIVE"]
    pending_ai = state.get("ai_pending") if isinstance(state.get("ai_pending"), dict) else {}
    checkpoints = state.get("checkpoints") if isinstance(state.get("checkpoints"), dict) else {}
    checkpoint_events = state.get("checkpoint_events") if isinstance(state.get("checkpoint_events"), list) else []
    terminal_phases = {"PROGRAM_COMPLETED", "PROGRAM_SKIPPED_POLICY"}
    incomplete_checkpoints = [
        {"program": str(program), "phase": str(row.get("phase") or "UNKNOWN"),
         "at": str(row.get("at") or "")}
        for program, row in checkpoints.items()
        if isinstance(row, dict) and str(row.get("phase") or "") not in terminal_phases
    ]
    provider_health = provider_runtime_status()
    recent = []
    for row in runs[-10:]:
        if not isinstance(row, dict):
            continue
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        report_gate = details.get("evidence_report_gate") if isinstance(details.get("evidence_report_gate"), dict) else {}
        chain_gate = details.get("chain_evidence_report") if isinstance(details.get("chain_evidence_report"), dict) else {}
        recent.append({
            "at": str(row.get("at") or ""),
            "status": str(row.get("status") or ""),
            "program": str(details.get("selected_program") or ""),
            "target_requests": int(details.get("target_requests", 0) or 0),
            "adaptive_validation_checks": int(details.get("adaptive_validation_checks_run", 0) or 0),
            "browser_xss_proof_packages": int(details.get("browser_xss_proof_packages", 0) or 0),
            "report_packages_validated": int(report_gate.get("validated", 0) or 0),
            "chain_evidence_validated": int(chain_gate.get("validated", 0) or 0),
            "hackerone_submissions": 0,
        })
    coverage = coverage_catalog()
    fixture_status = fixture_readiness()
    coverage_statuses = Counter(str(row.get("status") or "UNKNOWN") for row in coverage.values())
    runtime_ready_classes = sum(row.get("runtime_ready") is True for row in coverage.values())
    typed_contract_classes = sum(bool(row.get("typed_proof_contract_fields")) for row in coverage.values())
    fixture_required_classes = sum(
        str(row.get("runtime_status") or "").startswith("FIXTURE")
        or str(row.get("runtime_status") or "").endswith("MISSING")
        for row in coverage.values()
    )
    return {
        "status": "READY",
        "agent_name": AGENT_NAME,
        "capability_audit": build_capability_snapshot(),
        "validator_coverage": {
            "classes": len(coverage),
            "approved_fixture_ready_classes": fixture_status.get("ready_classes", []),
            "approved_fixture_blocked_classes": fixture_status.get("blocked_classes", {}), "by_status": dict(coverage_statuses),
            "runtime_ready_classes": runtime_ready_classes,
            "typed_proof_contract_classes": typed_contract_classes,
            "fixture_or_configuration_required_classes": fixture_required_classes,
        },
        "state_path": str(state_path),
        "programs": len(programs),
        "program_statuses": dict(program_statuses.most_common(20)),
        "open_leads": len(open_leads),
        "lead_classes": dict(lead_classes.most_common(25)),
        "runs": len(runs),
        "ai_provider_health": provider_health,
        "pending_ai_tasks": len(pending_ai),
        "pending_ai_phases": dict(Counter(
            str(row.get("phase") or "UNKNOWN")
            for row in pending_ai.values() if isinstance(row, dict)
        )),
        "incomplete_investigations": len(incomplete_checkpoints),
        "incomplete_investigation_details": incomplete_checkpoints[-20:],
        "checkpoint_events_retained": len(checkpoint_events),
        "adaptive_validation_checks_total": sum(
            int((row.get("details") or {}).get("adaptive_validation_checks_run", 0) or 0)
            for row in runs if isinstance(row, dict)
        ),
        "report_packages_validated_total": sum(
            int(((row.get("details") or {}).get("evidence_report_gate") or {}).get("validated", 0) or 0)
            for row in runs if isinstance(row, dict)
        ),
        "chain_evidence_validated_total": sum(
            int(((row.get("details") or {}).get("chain_evidence_report") or {}).get("validated", 0) or 0)
            for row in runs if isinstance(row, dict)
            and isinstance((row.get("details") or {}).get("chain_evidence_report"), dict)
        ),
        "recent_runs": recent,
        "report_submission_enabled": False,
        "note": "Provider health is read-only and sends no inference requests. Lead counts are observations/hypotheses, not confirmed vulnerabilities. Interrupted programs restart with fresh scope/policy discovery; stale target inventories are not replayed. Reports require a separately validated evidence package and manual review.",
    }


def print_status(path: str | None = None) -> int:
    snapshot = build_status_snapshot(path)
    print(json.dumps(snapshot, indent=2, sort_keys=True))
    return 0 if snapshot.get("status") == "READY" else 1
