"""Sequential, multi-program autonomous HackerOne research."""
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
from .browser import run_browser_recon
from .coverage_assessment import build_coverage_assessment


def _bounded_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _bounded_float(name: str, default: float, low: float, high: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _research_program(memory: ResearchMemory, selected: dict, sequence_number: int,
                      discovered_count: int, due_count: int) -> str:
    """Process one program; return a compact outcome for the cycle summary."""
    handle = str(selected.get("handle") or "")
    status = automation_policy_status(str(selected.get("policy") or ""))
    if status not in {"AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED"}:
        memory.record_program(selected, f"SKIPPED_{status}", 0)
        memory.record_run("PROGRAM_SKIPPED_POLICY", {
            "discovered_programs": discovered_count, "sequence_number": sequence_number,
            "selected_program": handle, "policy_status": status, "target_requests": 0,
        })
        print(f"Skipped program {sequence_number}/{discovered_count} @{handle}: policy={status}; no target contacted.")
        return {"status": "SKIPPED_POLICY", "target_requests": 0}

    delay = _bounded_float("HUNTER350_REQUEST_DELAY", 3.0, 2.0, 10.0)
    try:
        scan_result = scan_program(
            selected, max_assets=_bounded_int("HUNTER350_MAX_ASSETS", 5, 1, 5), delay=delay,
        )
        browser_result = {"status": "DISABLED", "pages_rendered": 0, "endpoints_discovered": 0}
        if os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() == "true":
            try:
                browser_result = run_browser_recon(
                    selected, scan_result,
                    max_pages=_bounded_int("HUNTER350_BROWSER_MAX_PAGES", 2, 1, 2),
                )
            except Exception as exc:
                browser_result = {"status": "BROWSER_ERROR", "error_type": type(exc).__name__,
                                  "pages_rendered": 0, "endpoints_discovered": 0}
        ai_result = analyze_surface(scan_result)
        validation_queue = build_validation_queue(selected, scan_result, ai_result)
        tasks = (validation_queue or {}).get("tasks", [])
        chain_queue = build_chain_validation_queue(tasks)
        live_validation = run_autonomous_live_checks(
            selected, scan_result,
            max_checks=_bounded_int("HUNTER350_MAX_LIVE_CHECKS", 10, 1, 10),
            delay=delay,
        )
    except Exception as exc:
        retry = memory.record_failure(selected, type(exc).__name__)
        memory.record_run("PROGRAM_RESEARCH_ERROR_RETRY_SCHEDULED", {
            "sequence_number": sequence_number, "selected_program": handle,
            "error_type": type(exc).__name__, "failure_attempts": retry["failure_attempts"],
            "retry_after_minutes": retry["retry_after_minutes"], "target_requests": 0,
        })
        print(f"Research failed for @{handle}: {type(exc).__name__}; retry in {retry['retry_after_minutes']} minutes.")
        return {"status": "RETRY_SCHEDULED", "target_requests": 0}

    final_status = str(scan_result.get("status", "SCAN_COMPLETED"))
    recon_requests = sum(
        2 + int((item.get("surface_manifest") or {}).get("requests", 0))
        + len((item.get("terminal_recon") or {}).get("commands", []))
        for item in scan_result.get("observations", [])
    )
    browser_requests = int((browser_result or {}).get("allowed_requests", 0) or 0)
    live_requests = int(live_validation.get("checks_run", 0) or 0)
    chain_plans = (chain_queue or {}).get("plans", [])
    coverage_assessment = build_coverage_assessment(
        fixture_status="STARTUP_SELF_TEST_ONLY",
        browser_status=str((browser_result or {}).get("status", "NOT_RUN")),
        storage_ready=bool(memory.storage_status().get("ready")),
    )
    memory.record_program(selected, f"SEQUENTIALLY_SELECTED_{final_status}",
                           len(scan_result.get("scanned", [])))
    memory.record_run("SEQUENTIAL_PROGRAM_RESEARCHED", {
        "discovered_programs": discovered_count, "due_programs": due_count,
        "sequence_number": sequence_number, "selected_program": handle,
        "policy_status": status, "scan_status": final_status,
        "target_requests": recon_requests + browser_requests + live_requests,
        "ai_status": (ai_result or {}).get("status", "NOT_RUN"),
        "ai_provider": (ai_result or {}).get("provider"), "ai_model": (ai_result or {}).get("model"),
        "ai_provider_attempts": (ai_result or {}).get("provider_attempts", {}),
        "ai_provider_errors": (ai_result or {}).get("provider_errors", (ai_result or {}).get("errors", []))[:10],
        "ai_endpoint_count": (ai_result or {}).get("endpoint_count", 0),
        "ai_recommendation_count": len((ai_result or {}).get("recommendations", [])),
        "hypotheses": (ai_result or {}).get("recommendations", [])[:20],
        "validation_tasks": tasks[:20], "validation_task_count": len(tasks),
        "coverage_assessment": coverage_assessment,
        "chain_validation_plans": chain_plans, "chain_validation_plan_count": len(chain_plans),
        "browser_status": browser_result.get("status"),
        "browser_pages_rendered": browser_result.get("pages_rendered", 0),
        "browser_endpoints_discovered": browser_result.get("endpoints_discovered", 0),
        "browser_requests_allowed": browser_requests,
        "browser_blocked_requests": browser_result.get("blocked_requests", 0),
        "terminal_assets_checked": sum(bool(item.get("terminal_recon")) for item in scan_result.get("observations", [])),
        "terminal_recon": [item.get("terminal_recon") for item in scan_result.get("observations", [])][:10],
        "live_validation_status": live_validation.get("status"),
        "live_validation_checks_run": live_requests,
        "live_validation_results": live_validation.get("results", [])[:10],
        "live_validation_adapters": live_validation.get("adapters", []),
        "live_validation_limitations": live_validation.get("limitations", {}),
        "chain_test_execution": "Only independently proven findings may enter evidence-backed chain assessment; AI chain plans are hypotheses, not executed proof.",
        "hackerone_submissions": 0,
    })
    print(
        f"Processed program {sequence_number}/{discovered_count} @{handle}; "
        f"scan={final_status}; browser={browser_result.get('status')} "
        f"({browser_result.get('pages_rendered', 0)} pages); terminal assets="
        f"{sum(bool(item.get('terminal_recon')) for item in scan_result.get('observations', []))}; "
        f"validation tasks={len(tasks)}; live checks={live_requests}; "
        f"chain hypotheses={len(chain_plans)}; report-grade proof capability="
        f"{coverage_assessment['vulnerability_coverage']['report_grade_proof_capability_count']}. "
        "Infrastructure coverage is not vulnerability coverage. No unproven report emailed; no HackerOne submission."
    )
    return {"status": "PROCESSED", "target_requests": recon_requests + browser_requests + live_requests}


def run_autonomous_hunt() -> int:
    """Process several due programs in discovery order; no per-target plans are required."""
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
        max_pages=_bounded_int("HACKERONE_MAX_PAGES", 5, 1, 10), page_size=100,
    )
    if not programs:
        memory.record_run("NO_ELIGIBLE_PUBLIC_BOUNTY_PROGRAMS", {"target_requests": 0})
        print("No public, open-submission bounty programs matched discovery filters.")
        return 0

    cooldown_hours = _bounded_int("HUNTER350_PROGRAM_COOLDOWN_HOURS", 24, 1, 168)
    due = [p for p in programs if memory.program_due(str(p.get("handle") or ""), cooldown_hours)]
    if not due:
        memory.record_run("PROGRAM_COOLDOWN_NO_DUE_PROGRAMS", {
            "discovered_programs": len(programs), "cooldown_hours": cooldown_hours, "target_requests": 0,
        })
        print(f"All {len(programs)} discovered programs are inside the {cooldown_hours}-hour cooldown.")
        return 0

    # A single worker cycle advances through the ordered queue instead of sleeping
    # an hour after each program. A strict cap protects worker memory, API quotas,
    # and target request budgets; the next cycle resumes at the next due program.
    batch_size = _bounded_int("HUNTER350_MAX_PROGRAMS_PER_CYCLE", 5, 1, 10)
    selected_batch = due[:batch_size]
    outcomes = []
    for selected in selected_batch:
        sequence_number = programs.index(selected) + 1
        outcomes.append(_research_program(
            memory, selected, sequence_number, len(programs), len(due),
        ))

    summary = {
        "discovered_programs": len(programs), "due_programs": len(due),
        "processed_this_cycle": len(selected_batch), "remaining_due": max(0, len(due) - len(selected_batch)),
        "batch_limit": batch_size, "outcomes": [row["status"] for row in outcomes],
        "target_requests": sum(row["target_requests"] for row in outcomes),
        "hackerone_submissions": 0,
    }
    memory.record_run("SEQUENTIAL_PROGRAM_BATCH_COMPLETED", summary)
    print(
        f"Sequential queue cycle complete: {len(selected_batch)}/{len(due)} due programs processed; "
        f"{summary['remaining_due']} remain for the next cycle."
    )
    return 0
