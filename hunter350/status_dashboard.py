"""Read-only operational dashboard for Hunter350 persistent research state."""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from .research_memory import DEFAULT_PATH
from .class_validators import coverage_catalog
from .approved_fixture_validators import fixture_readiness


def build_status_snapshot(path: str | None = None) -> dict:
    state_path = Path(path or os.getenv("HUNTER350_RESEARCH_STATE", DEFAULT_PATH))
    if not state_path.exists():
        return {"status": "NO_STATE_FILE", "state_path": str(state_path),
                "programs": 0, "open_leads": 0, "runs": 0,
                "report_submission_enabled": False}
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "STATE_UNREADABLE", "state_path": str(state_path),
                "error_type": type(exc).__name__, "report_submission_enabled": False}
    if not isinstance(state, dict):
        return {"status": "STATE_INVALID", "state_path": str(state_path),
                "report_submission_enabled": False}
    programs = state.get("programs") if isinstance(state.get("programs"), dict) else {}
    leads = state.get("leads") if isinstance(state.get("leads"), dict) else {}
    runs = state.get("runs") if isinstance(state.get("runs"), list) else []
    program_statuses = Counter(str(row.get("last_status") or "UNKNOWN")
                               for row in programs.values() if isinstance(row, dict))
    lead_classes = Counter(str(row.get("class") or "unknown")
                           for row in leads.values() if isinstance(row, dict))
    open_leads = [row for row in leads.values() if isinstance(row, dict)
                  and row.get("investigation_status") != "CLOSED_FALSE_POSITIVE"]
    recent = []
    for row in runs[-10:]:
        if not isinstance(row, dict):
            continue
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        recent.append({
            "at": str(row.get("at") or ""),
            "status": str(row.get("status") or ""),
            "program": str(details.get("selected_program") or ""),
            "target_requests": int(details.get("target_requests", 0) or 0),
            "adaptive_validation_checks": int(details.get("adaptive_validation_checks_run", 0) or 0),
            "browser_xss_proof_packages": int(details.get("browser_xss_proof_packages", 0) or 0),
            "report_packages_validated": int((details.get("evidence_report_gate") or {}).get("validated", 0) or 0),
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
        "adaptive_validation_checks_total": sum(
            int((row.get("details") or {}).get("adaptive_validation_checks_run", 0) or 0)
            for row in runs if isinstance(row, dict)
        ),
        "report_packages_validated_total": sum(
            int(((row.get("details") or {}).get("evidence_report_gate") or {}).get("validated", 0) or 0)
            for row in runs if isinstance(row, dict)
        ),
        "recent_runs": recent,
        "report_submission_enabled": False,
        "note": "Lead counts are observations/hypotheses, not confirmed vulnerabilities. Reports require a separately validated evidence package and manual review.",
    }


def print_status(path: str | None = None) -> int:
    snapshot = build_status_snapshot(path)
    print(json.dumps(snapshot, indent=2, sort_keys=True))
    return 0 if snapshot.get("status") == "READY" else 1
