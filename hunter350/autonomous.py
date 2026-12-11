"""Scheduled, scope-bound Hunter350 run coordinator."""
from __future__ import annotations
import os
from .hackerone import discover_programs, fetch_structured_scopes
from .engine import scan_program
from .scope import scope_asset_from_api
from .research_memory import ResearchMemory
from .alerts import send_program_digest

def _policy_blocks(policy: str) -> bool:
    from .engine import _automation_prohibited
    text = (policy or "").lower()
    return (not text.strip() or _automation_prohibited(text)
            or "automated testing requires prior approval" in text
            or "prior written approval for automated" in text
            or "no automated security testing" in text)

def run_autonomous_hunt() -> int:
    """Run one bounded program pass per scheduled execution.

    Program discovery is automatic. Target requests occur only for current
    structured-scope assets marked eligible for submission and bounty, and
    programs whose published policy does not prohibit automated testing.
    This scheduled pass is reconnaissance; class-specific active validators
    require a separate researcher-controlled evidence plan.
    """
    memory = ResearchMemory()
    programs = discover_programs(
        max_pages=max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5")))),
        page_size=100,
    )
    if not programs:
        memory.record_run("NO_ELIGIBLE_PROGRAMS", {"discovered": 0})
        print("No public open-submission bounty programs found.")
        return 0
    # Round-robin by least recently checked; avoid repeatedly selecting one program.
    ordered = sorted(programs, key=lambda p: memory.state["programs"].get(
        p["handle"], {}).get("last_checked", ""))
    max_programs = max(1, min(3, int(os.getenv("HUNTER350_MAX_PROGRAMS_PER_RUN", "1"))))
    max_assets = max(1, min(8, int(os.getenv("HUNTER350_MAX_ASSETS_PER_PROGRAM", "5"))))
    attempted = 0
    outcomes = []
    for program in ordered:
        if attempted >= max_programs:
            break
        if _policy_blocks(program.get("policy", "")):
            memory.record_program(program, "SKIPPED_POLICY", 0)
            outcomes.append(f"{program['handle']}: skipped (policy missing or prohibits automation)")
            continue
        try:
            raw = fetch_structured_scopes(program["handle"])
            eligible = [scope_asset_from_api(row, program["handle"]) for row in raw]
            eligible = [a for a in eligible if a and a.eligible_for_submission and a.eligible_for_bounty]
            if not eligible:
                memory.record_program(program, "NO_ELIGIBLE_STRUCTURED_SCOPE", 0)
                outcomes.append(f"{program['handle']}: no eligible structured assets")
                continue
            result = scan_program(program, max_assets=max_assets)
            lead_count = 0
            for observed in result.get("observations", []):
                for signal in observed.get("observations", []):
                    memory.record_finding({
                        "program": program["handle"], "target": observed.get("url", ""),
                        "root_cause": signal.get("type", "unknown"),
                        "impact_type": "unknown", "status": "POSTURE_LEAD_ONLY",
                    })
                    lead_count += 1
            memory.record_program(program, result.get("status", "UNKNOWN"), len(eligible))
            outcomes.append(f"{program['handle']}: {result.get('status')}; {len(result.get('scanned', []))} URLs; {lead_count} low-confidence leads fingerprinted")
            attempted += 1
        except Exception as exc:
            memory.record_program(program, "ERROR_" + type(exc).__name__, 0)
            outcomes.append(f"{program['handle']}: error ({type(exc).__name__})")
            attempted += 1
    memory.record_run("COMPLETED", {"programs_attempted": attempted, "outcomes": outcomes})
    print("Hunter350 scheduled run complete.")
    for line in outcomes:
        print("- " + line)
    print("No low-confidence posture email was sent; only validated evidence packages may trigger PoC email.")
    return 0
