"""Scheduled single-researcher research coordinator.

This mode never performs active target requests and never requires a second
target account. It discovers/rechecks program eligibility and policy, then
waits for researcher-collected, controlled evidence to enter the evidence
pipeline. The separate legacy two-account validator is opt-in/manual only.
"""
from __future__ import annotations
import os
from .hackerone import discover_programs
from .research_memory import ResearchMemory
from .policy import automation_policy_status


def run_autonomous_hunt() -> int:
    memory = ResearchMemory()
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "").strip().lower() != "true":
        memory.record_run("WAITING_FOR_RESEARCHER_APPROVAL", {"target_requests": 0})
        print("Single-researcher mode idle: review the program policy and set HUNTER350_AUTOMATION_APPROVED=true to enable program monitoring. No target contacted.")
        return 0

    allowlist = {part.strip() for part in os.getenv("HUNTER350_PROGRAM_ALLOWLIST", "").split(",") if part.strip()}
    if not allowlist:
        memory.record_run("WAITING_FOR_PROGRAM_ALLOWLIST", {"target_requests": 0})
        print("Single-researcher mode idle: set an exact HUNTER350_PROGRAM_ALLOWLIST. No target contacted.")
        return 0

    programs = discover_programs(
        max_pages=max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5")))),
        page_size=100,
    )
    selected = [p for p in programs if p.get("handle") in allowlist]
    if not selected:
        memory.record_run("NO_ALLOWLISTED_ELIGIBLE_PROGRAMS", {"target_requests": 0})
        print("No allowlisted public, open-submission, bounty-eligible programs found. No target contacted.")
        return 0

    ready, blocked = [], []
    for program in selected:
        status = automation_policy_status(str(program.get("policy") or ""))
        item = {"program": program.get("handle"), "policy_status": status}
        if status in ("POLICY_MISSING", "AUTOMATION_PROHIBITED", "PRIOR_APPROVAL_REQUIRED"):
            blocked.append(item)
            memory.record_program(program, "POLICY_REVIEW_REQUIRED", 0)
        else:
            ready.append(item)
            memory.record_program(program, "SINGLE_RESEARCHER_EVIDENCE_MODE_READY", 0)

    memory.record_run("SINGLE_RESEARCHER_EVIDENCE_MODE", {
        "programs_ready": len(ready), "programs_blocked": len(blocked),
        "target_requests": 0, "second_target_account_required": False,
    })
    print(f"Single-researcher mode complete: {len(ready)} programs ready for researcher-collected evidence; {len(blocked)} require policy review. Target requests: 0. No second target account or second HackerOne account required.")
    return 0
