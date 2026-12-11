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


def _selection_digest(program: dict, status: str, scan_result: dict | None = None, ai_result: dict | None = None) -> str:
    policy = str(program.get("policy") or "").strip()
    lines = [
        "HUNTER-350 — AUTONOMOUS PROGRAM RESEARCH",
        "",
        f"Selected program: {program.get('name') or program.get('handle')}",
        f"Handle: @{program.get('handle')}",
        f"Program: {program.get('url')}",
        f"Policy gate: {status}",
        "",
        "Published policy excerpt:",
        policy[:5000] if policy else "No policy text was returned by the API.",
        "",
    ]
    if scan_result is not None:
        lines.extend([format_scan_digest(scan_result), ""])
    else:
        lines.extend([
            "No target application was contacted.",
            "The policy did not explicitly permit automated testing, or required prior approval.",
            "Random selection does not create authorization.",
            "",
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
                    f"  Manual validation plan: {item['manual_validation_plan']}",
                    "  Status: HYPOTHESIS_ONLY — no test was run and no vulnerability is confirmed.",
                ])
        else:
            lines.append("- No Gemini recommendations were produced.")
        lines.append("Gemini output cannot authorize targets or trigger network requests.")
    lines.extend([
        "",
        "No vulnerability is claimed unless independently reproduced with concrete impact.",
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

    selected = secrets.choice(programs)
    status = automation_policy_status(str(selected.get("policy") or ""))
    scan_result = None
    ai_result = None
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
        final_status = scan_result.get("status", "SCAN_COMPLETED")
    else:
        final_status = status

    memory.record_program(selected, f"RANDOMLY_SELECTED_{final_status}",
                           len(scan_result.get("scanned", [])) if scan_result else 0)
    memory.record_run("RANDOM_PROGRAM_RESEARCHED" if scan_result else "RANDOM_PROGRAM_POLICY_BLOCKED", {
        "discovered_programs": len(programs),
        "selected_program": selected.get("handle"),
        "policy_status": status,
        "scan_status": final_status,
        "target_requests": target_requests,
        "second_hackerone_account_required": False,
    })
    send_program_digest(_selection_digest(selected, status, scan_result, ai_result))
    print(
        f"Selected @{selected.get('handle')} from {len(programs)} programs; "
        f"policy={status}; scan={final_status}; target requests={target_requests}; no report submitted."
    )
    return 0
