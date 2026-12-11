"""Sequential HackerOne program selection and autonomous scope-bound research."""
from __future__ import annotations

import os

from .hackerone import discover_programs
from .research_memory import ResearchMemory
from .policy import automation_policy_status
from .engine import scan_program
from .ai_analysis import analyze_surface
from .validation_engine import build_validation_queue
from .chain_planner import build_chain_validation_queue
from .autonomous_validation import run_autonomous_live_checks


def run_autonomous_hunt() -> int:
    """Process the first due program; generate and execute supported validators autonomously."""
    memory = ResearchMemory()
    storage = memory.storage_status()
    print(
        f"Research storage: path={storage['path']}; writable={storage['writable']}; "
        f"/data mount active={storage['data_mount_active'] if storage['requires_data_mount'] else 'not required'}."
    )
    if not storage["ready"]:
        print("Research paused: persistent storage is unavailable or /data is not mounted. No program discovered or target contacted.")
        return 0
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "").strip().lower() != "true":
        memory.record_run("WAITING_FOR_RESEARCHER_APPROVAL", {"target_requests": 0})
        print("Autonomous research paused: HUNTER350_AUTOMATION_APPROVED is not true.")
        return 0

    programs = discover_programs(
        max_pages=max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5")))),
        page_size=100,
    )
    if not programs:
        memory.record_run("NO_ELIGIBLE_PUBLIC_BOUNTY_PROGRAMS", {"target_requests": 0})
        print("No public, open-submission bounty programs matched discovery filters.")
        return 0

    cooldown_hours = max(1, min(168, int(os.getenv("HUNTER350_PROGRAM_COOLDOWN_HOURS", "24"))))
    due = [p for p in programs if memory.program_due(str(p.get("handle") or ""), cooldown_hours)]
    if not due:
        memory.record_run("PROGRAM_COOLDOWN_NO_DUE_PROGRAMS", {
            "discovered_programs": len(programs), "cooldown_hours": cooldown_hours, "target_requests": 0,
        })
        print(f"All {len(programs)} discovered programs are inside the {cooldown_hours}-hour cooldown.")
        return 0

    selected = due[0]
    sequence_number = programs.index(selected) + 1
    status = automation_policy_status(str(selected.get("policy") or ""))
    if status not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}:
        memory.record_program(selected, f"SKIPPED_{status}", 0)
        memory.record_run("PROGRAM_SKIPPED_POLICY", {
            "discovered_programs": len(programs), "sequence_number": sequence_number,
            "selected_program": selected.get("handle"), "policy_status": status, "target_requests": 0,
        })
        print(f"Skipped program {sequence_number}/{len(programs)} @{selected.get('handle')}: policy={status}; no target contacted.")
        return 0

    try:
        scan_result = scan_program(
            selected,
            max_assets=max(1, min(5, int(os.getenv("HUNTER350_MAX_ASSETS", "5")))),
            delay=max(2.0, min(10.0, float(os.getenv("HUNTER350_REQUEST_DELAY", "3")))),
        )
        ai_result = analyze_surface(scan_result)
        validation_queue = build_validation_queue(selected, scan_result, ai_result)
        tasks = (validation_queue or {}).get("tasks", [])
        chain_queue = build_chain_validation_queue(tasks)
        live_validation = run_autonomous_live_checks(
            selected, scan_result,
            max_checks=max(1, min(10, int(os.getenv("HUNTER350_MAX_LIVE_CHECKS", "10")))),
            delay=max(2.0, min(10.0, float(os.getenv("HUNTER350_REQUEST_DELAY", "3")))),
        )
    except Exception as exc:
        retry = memory.record_failure(selected, type(exc).__name__)
        memory.record_run("PROGRAM_RESEARCH_ERROR_RETRY_SCHEDULED", {
            "sequence_number": sequence_number, "selected_program": selected.get("handle"),
            "error_type": type(exc).__name__, "failure_attempts": retry["failure_attempts"],
            "retry_after_minutes": retry["retry_after_minutes"], "target_requests": 0,
        })
        print(f"Research failed for @{selected.get('handle')}: {type(exc).__name__}; retry in {retry['retry_after_minutes']} minutes.")
        return 0

    final_status = str(scan_result.get("status", "SCAN_COMPLETED"))
    target_requests = sum(2 + int((item.get("surface_manifest") or {}).get("requests", 0))
                          for item in scan_result.get("observations", []))
    chain_plans = (chain_queue or {}).get("plans", [])
    memory.record_program(selected, f"SEQUENTIALLY_SELECTED_{final_status}", len(scan_result.get("scanned", [])))
    memory.record_run("SEQUENTIAL_PROGRAM_RESEARCHED", {
        "discovered_programs": len(programs), "due_programs": len(due),
        "sequence_number": sequence_number, "selected_program": selected.get("handle"),
        "policy_status": status, "scan_status": final_status, "target_requests": target_requests,
        "ai_status": (ai_result or {}).get("status", "NOT_RUN"),
        "ai_provider": (ai_result or {}).get("provider"), "ai_model": (ai_result or {}).get("model"),
        "ai_provider_attempts": (ai_result or {}).get("provider_attempts", {}),
        "ai_provider_errors": (ai_result or {}).get("provider_errors", (ai_result or {}).get("errors", []))[:10],
        "ai_endpoint_count": (ai_result or {}).get("endpoint_count", 0),
        "ai_recommendation_count": len((ai_result or {}).get("recommendations", [])),
        "hypotheses": (ai_result or {}).get("recommendations", [])[:20],
        "validation_tasks": tasks[:20], "validation_task_count": len(tasks),
        "chain_validation_plans": chain_plans, "chain_validation_plan_count": len(chain_plans),
        "live_validation_status": live_validation.get("status"),
        "live_validation_checks_run": live_validation.get("checks_run", 0),
        "live_validation_results": live_validation.get("results", [])[:10],
        "live_validation_note": live_validation.get("note"),
        "live_validation_adapters": live_validation.get("adapters", []),
        "live_validation_limitations": live_validation.get("limitations", {}),
        "chain_test_execution": "Only independently proven findings may enter evidence-backed chain assessment; AI chain plans are hypotheses, not executed proof.",
        "hackerone_submissions": 0,
    })
    print(
        f"Processed program {sequence_number}/{len(programs)} @{selected.get('handle')}; "
        f"scan={final_status}; endpoints={len(tasks)} validation tasks={len(tasks)}; "
        f"live checks={live_validation.get('checks_run', 0)}; adapters={len(live_validation.get('adapters', []))}; chain plans={len(chain_plans)}. "
        "No unproven report emailed and no HackerOne submission made."
    )
    return 0
