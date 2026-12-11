"""Autonomous HackerOne selection, policy gate, and bounded scoped research."""
from __future__ import annotations
import os
import secrets

from .alerts import send_program_digest
from .hackerone import discover_programs
from .research_memory import ResearchMemory
from .policy import automation_policy_status
from .engine import scan_program, format_scan_digest
from .ai_analysis import analyze_surface
from .validation_engine import build_validation_queue


def _selection_digest(program: dict, status: str, scan_result: dict | None = None,
                      ai_result: dict | None = None, validation_queue: dict | None = None) -> str:
    policy = str(program.get("policy") or "").strip()
    lines = [
        "HUNTER-350 — AUTONOMOUS PROGRAM RESEARCH", "",
        f"Selected program: {program.get('name') or program.get('handle')}",
        f"Handle: @{program.get('handle')}",
        f"Program: {program.get('url')}",
        f"Policy gate: {status}", "",
        "Published policy excerpt:",
        policy[:5000] if policy else "No policy text was returned by the API.", "",
    ]
    if scan_result is not None:
        lines.extend([format_scan_digest(scan_result), ""])
    else:
        lines.extend([
            "No target application was contacted.",
            "The policy did not explicitly permit automated testing, or required prior approval.",
            "Random selection does not create authorization.", "",
        ])
    if ai_result is not None:
        lines.extend(["", "GEMINI SURFACE TRIAGE — HYPOTHESES ONLY",
                      f"Gemini status: {ai_result.get('status', 'UNKNOWN')}"])
        recommendations = ai_result.get("recommendations", [])
        if recommendations:
            for item in recommendations:
                lines.extend([
                    f"- {item['priority']} {item['class']} ({item['confidence']}): {item['endpoint']}",
                    f"  Rationale: {item['rationale']}",
                    f"  Status: HYPOTHESIS_ONLY — no test was run and no vulnerability is confirmed.",
                ])
        else:
            lines.append("- No Gemini recommendations were produced.")
        lines.append("Gemini output cannot authorize targets or trigger network requests.")
    if validation_queue is not None:
        lines += ["", "CONTROLLED VALIDATION WORK QUEUE",
                  f"Queue status: {validation_queue.get('status', 'UNKNOWN')}",
                  f"Research tasks prepared: {len(validation_queue.get('tasks', []))}"]
        for task in validation_queue.get("tasks", []):
            lines += [
                f"- {task['priority']} {task['class']} — {task['endpoint']}",
                f"  Scope reference: {task['scope_reference']}",
                f"  Research plan: {task['validation_plan']}",
                "  Status: MANUAL_CONTROLLED_VALIDATION_REQUIRED; no endpoint request was made.",
            ]
        lines.append(str(validation_queue.get("note") or ""))
    lines.extend([
        "", "No vulnerability is claimed unless independently reproduced with concrete impact.",
        "No HackerOne report was submitted. This email is for researcher review only.",
    ])
    return "\n".join(lines)


def run_autonomous_hunt() -> int:
    memory = ResearchMemory()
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
            "discovered_programs": len(programs), "cooldown_hours": cooldown_hours,
            "target_requests": 0,
        })
        send_program_digest(
            "HUNTER-350 — PROGRAM COOLDOWN\n\n"
            f"Discovered {len(programs)} eligible public programs, but all were researched "
            f"within the last {cooldown_hours} hours. No program was selected and no target was contacted.\n"
            "The next scheduled run will check again."
        )
        print("All discovered programs are inside the research cooldown; no target requests made.")
        return 0

    selected = secrets.choice(due)
    status = automation_policy_status(str(selected.get("policy") or ""))
    scan_result = None
    ai_result = None
    validation_queue = None
    target_requests = 0
    if status == "AUTOMATION_ALLOWED":
        scan_result = scan_program(
            selected,
            max_assets=max(1, min(5, int(os.getenv("HUNTER350_MAX_ASSETS", "5")))),
            delay=max(2.0, min(10.0, float(os.getenv("HUNTER350_REQUEST_DELAY", "3")))),
        )
        target_requests = sum(
            2 + int((item.get("surface_manifest") or {}).get("requests", 0))
            for item in scan_result.get("observations", [])
        )
        ai_result = analyze_surface(scan_result)
        validation_queue = build_validation_queue(selected, scan_result, ai_result)
    else:
        final_status = status

    final_status = scan_result.get("status", "SCAN_COMPLETED") if scan_result else status
    memory.record_program(selected, f"RANDOMLY_SELECTED_{final_status}",
                           len(scan_result.get("scanned", [])) if scan_result else 0)
    memory.record_run("RANDOM_PROGRAM_RESEARCHED" if scan_result else "RANDOM_PROGRAM_POLICY_BLOCKED", {
        "discovered_programs": len(programs),
        "due_programs": len(due),
        "selected_program": selected.get("handle"),
        "policy_status": status,
        "scan_status": final_status,
        "target_requests": target_requests,
        "validation_tasks": len((validation_queue or {}).get("tasks", [])),
        "second_hackerone_account_required": False,
    })
    send_program_digest(_selection_digest(selected, status, scan_result, ai_result, validation_queue))
    print(
        f"Selected @{selected.get('handle')} from {len(due)} due programs; "
        f"policy={status}; scan={final_status}; target requests={target_requests}; "
        f"validation tasks={len((validation_queue or {}).get('tasks', []))}; no report submitted."
    )
    return 0
