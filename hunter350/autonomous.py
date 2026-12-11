"""Scheduled, impact-first Hunter350 coordinator.

No posture-only target scanning is scheduled. The runner requires an explicit
researcher-approved program allowlist and a private controlled validation plan.
"""
from __future__ import annotations
import json
import os
import tempfile
from .hackerone import discover_programs
from .research_memory import ResearchMemory
from .validation import run_validation_plan

def run_autonomous_hunt() -> int:
    memory = ResearchMemory()
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "").strip().lower() != "true":
        memory.record_run("WAITING_FOR_RESEARCHER_APPROVAL", {"targets_contacted": 0})
        print("No targets contacted: set repository variable HUNTER350_AUTOMATION_APPROVED=true only after reviewing the program's automation policy.")
        return 0
    raw_plan = os.getenv("HUNTER350_VALIDATION_PLAN_JSON", "").strip()
    if not raw_plan:
        memory.record_run("WAITING_FOR_PRIVATE_VALIDATION_PLAN", {"targets_contacted": 0})
        print("No targets contacted: add the private HUNTER350_VALIDATION_PLAN_JSON secret and the two researcher-owned account token secrets.")
        return 0
    try:
        plan = json.loads(raw_plan)
    except json.JSONDecodeError:
        raise RuntimeError("Private validation plan secret is not valid JSON; no targets contacted.")
    if not isinstance(plan, dict) or not isinstance(plan.get("program_handle"), str):
        raise RuntimeError("Private validation plan must be an object with program_handle; no targets contacted.")
    allowlist = {part.strip() for part in os.getenv("HUNTER350_PROGRAM_ALLOWLIST", "").split(",") if part.strip()}
    if plan["program_handle"] not in allowlist:
        memory.record_run("PROGRAM_NOT_ALLOWLISTED", {"program": plan["program_handle"], "targets_contacted": 0})
        print("No targets contacted: program_handle is not in HUNTER350_PROGRAM_ALLOWLIST.")
        return 0

    programs = discover_programs(
        max_pages=max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5")))),
        page_size=100,
    )
    program = next((p for p in programs if p["handle"] == plan["program_handle"]), None)
    if not program:
        memory.record_run("PROGRAM_NOT_ELIGIBLE", {"program": plan["program_handle"], "targets_contacted": 0})
        print("No targets contacted: program is not currently public, open-submission, and bounty-eligible.")
        return 0
    policy = str(program.get("policy") or "")
    from .policy import automation_policy_status
    policy_status = automation_policy_status(policy)
    if policy_status in ("POLICY_MISSING", "AUTOMATION_PROHIBITED"):
        memory.record_run("POLICY_BLOCKED", {"program": plan["program_handle"], "policy_status": policy_status, "targets_contacted": 0})
        print("No targets contacted: current program policy is missing or prohibits automated testing.")
        return 0
    if policy_status == "PRIOR_APPROVAL_REQUIRED" and os.getenv("HUNTER350_PRIOR_APPROVAL_CONFIRMED", "").strip().lower() != "true":
        memory.record_run("WAITING_FOR_PRIOR_APPROVAL", {"program": plan["program_handle"], "targets_contacted": 0})
        print("No targets contacted: the program requires prior approval; confirm it through the program's authorized channel before enabling this plan.")
        return 0

    # The existing validator re-fetches current structured scope immediately
    # before its two controlled-account GETs, disables redirects, and limits
    # evidence to a synthetic researcher-owned marker.
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
        json.dump(plan, handle)
        handle.flush()
        result = run_validation_plan(handle.name)
    memory.record_program(program, "VALIDATION_PLAN_EXECUTED", 1)
    memory.record_run("VALIDATION_PLAN_EXECUTED", {
        "program": program["handle"], "validation_exit": result,
        "targets_contacted": 1,
    })
    print("Hunter350 controlled validation run complete; no HackerOne submission was made.")
    return result
