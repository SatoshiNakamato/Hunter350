"""Hunter-350 discovery, scope recon, controlled validation, and manual-only reporting."""
from __future__ import annotations
import argparse
import os
from .alerts import send_detailed_report, send_program_digest, send_test_email
from .hackerone import discover_programs, format_digest
from .reporting import build_report
from .engine import run_scan
from .validation import run_validation_plan

def run_discovery() -> int:
    try:
        pages = max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5"))))
        programs = discover_programs(max_pages=pages, page_size=100)
        print(f"HackerOne discovery complete: {len(programs)} open public bounty programs.")
        for index, program in enumerate(programs[:20], 1):
            minimum = program["minimum_bounty"]
            bounty = f'{program["currency"]} {minimum:g}' if minimum is not None else "not disclosed"
            print(f'{index}. {program["name"]} (@{program["handle"]}) — minimum bounty: {bounty}')
        send_program_digest(format_digest(programs))
        return 0
    except Exception as exc:
        print(f"Discovery blocked: {type(exc).__name__}: {exc}")
        return 1

def main() -> None:
    parser = argparse.ArgumentParser(description="Hunter-350 HackerOne discovery, validation, and manual-only reporting")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", "--discover", dest="discover", action="store_true",
                      help="Discover and email open public HackerOne programs")
    mode.add_argument("--scan", action="store_true",
                      help="Run bounded low-impact checks on eligible structured-scope assets")
    mode.add_argument("--validate-plan", metavar="JSON_PATH",
                      help="Run a controlled two-account synthetic-resource authorization check and email evidence")
    mode.add_argument("--test-email", action="store_true", help="Send a Gmail SMTP test")
    mode.add_argument("--report", metavar="JSON_PATH",
                      help="Validate a detailed finding/chain JSON file and email it; never submits it")
    parser.add_argument("--scan-assets", type=int, default=12, help="Maximum scoped URLs to observe in one run (1–20)")
    args = parser.parse_args()
    if args.test_email:
        send_test_email()
    elif args.report:
        try:
            send_detailed_report(build_report(args.report))
        except Exception as exc:
            raise SystemExit(f"Report blocked: {type(exc).__name__}: {exc}")
    elif args.validate_plan:
        try:
            raise SystemExit(run_validation_plan(args.validate_plan))
        except Exception as exc:
            raise SystemExit(f"Validation blocked: {type(exc).__name__}: {exc}")
    elif args.scan:
        try:
            raise SystemExit(run_scan(max_assets=max(1, min(args.scan_assets, 20))))
        except Exception as exc:
            raise SystemExit(f"Recon blocked: {type(exc).__name__}: {exc}")
    else:
        raise SystemExit(run_discovery())

if __name__ == "__main__":
    main()
