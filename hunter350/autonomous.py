"""Scheduled autonomous HackerOne program selection and policy triage.

This coordinator selects one discovered public bounty program at random,
records its policy status, and emails the selection for review. Selection is
not authorization: this stage makes zero requests to target applications.
"""
from __future__ import annotations

import os
import secrets

from .alerts import send_program_digest
from .hackerone import discover_programs
from .research_memory import ResearchMemory
from .policy import automation_policy_status


def _selection_digest(program: dict, policy_status: str) -> str:
    policy = str(program.get("policy") or "").strip()
    return "\n".join([
        "HUNTER-350 — AUTONOMOUS PROGRAM SELECTION",
        "",
        f"Selected program: {program.get('name') or program.get('handle')}",
        f"Handle: @{program.get('handle')}",
        f"Program: {program.get('url')}",
        f"Policy triage: {policy_status}",
        "",
        "Published policy excerpt:",
        policy[:5000] if policy else "No policy text was returned by the API.",
        "",
        "IMPORTANT: Random selection is not permission to test.",
        "This run made ZERO requests to the selected target application.",
        "Before any target-side testing, verify current program policy, safe-harbor terms, asset scope, asset-specific instructions, exclusions, and researcher eligibility.",
        "No vulnerability is claimed, no PoC was generated, and no HackerOne report was submitted.",
        "",
        "The next development stage must add class-specific, policy-gated validation before this coordinator can perform vulnerability testing.",
    ])


def run_autonomous_hunt() -> int:
    memory = ResearchMemory()
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "").strip().lower() != "true":
        memory.record_run("WAITING_FOR_RESEARCHER_APPROVAL", {"target_requests": 0})
        print("Autonomous selection is paused. Set HUNTER350_AUTOMATION_APPROVED=true to enable program discovery and random selection. No target contacted.")
        return 0

    programs = discover_programs(
        max_pages=max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5")))),
        page_size=100,
    )
    if not programs:
        memory.record_run("NO_ELIGIBLE_PUBLIC_BOUNTY_PROGRAMS", {"target_requests": 0})
        print("No public, open-submission bounty programs matched discovery filters. No target contacted.")
        return 0

    # Selection is independent of bounty size, program name, and prior allowlists.
    selected = secrets.choice(programs)
    status = automation_policy_status(str(selected.get("policy") or ""))
    memory.record_program(selected, f"RANDOMLY_SELECTED_{status}", 0)
    memory.record_run("RANDOM_PROGRAM_SELECTED", {
        "discovered_programs": len(programs),
        "selected_program": selected.get("handle"),
        "policy_status": status,
        "target_requests": 0,
        "second_hackerone_account_required": False,
    })
    send_program_digest(_selection_digest(selected, status))
    print(
        f"Randomly selected @{selected.get('handle')} from {len(programs)} eligible public bounty programs. "
        f"Policy triage: {status}. Target requests: 0. No report submitted."
    )
    return 0
