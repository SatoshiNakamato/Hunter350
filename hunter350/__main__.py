"""Hunter-350 discovery, scope recon, controlled validation, and manual-only reporting."""
from __future__ import annotations
import argparse
import os
from .alerts import send_detailed_report, send_test_email
from .hackerone import discover_programs
from .reporting import build_report
from .engine import run_scan
from .validation import run_validation_plan, run_auth_plan
from .autonomous import run_autonomous_hunt
from .evidence_pipeline import process_evidence_package
from .operations import send_run_failure
from .validation_coordinator import run_validation_batch_from_env
from .ssrf_validation import run_ssrf_plan
from .worker import run_worker

def run_discovery() -> int:
    """Print discovery results to logs; never email program lists or policy text."""
    try:
        pages = max(1, min(10, int(os.getenv("HACKERONE_MAX_PAGES", "5"))))
        programs = discover_programs(max_pages=pages, page_size=100)
        print(f"HackerOne discovery complete: {len(programs)} open public bounty programs.")
        for index, program in enumerate(programs[:50], 1):
            minimum = program["minimum_bounty"]
            bounty = f'{program["currency"]} {minimum:g}' if minimum is not None else "not disclosed"
            print(f'{index}. {program["name"]} (@{program["handle"]}) — minimum bounty: {bounty}')
        return 0
    except Exception as exc:
        print(f"Discovery blocked: {type(exc).__name__}: {exc}")
        return 1

def main() -> None:
    parser = argparse.ArgumentParser(description="Hunter-350 HackerOne discovery, validation, and manual-only reporting")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", "--discover", dest="discover", action="store_true",
                      help="Discover and list open public HackerOne programs in logs only")
    mode.add_argument("--scan", action="store_true",
                      help="Run bounded low-impact checks on eligible structured-scope assets")
    mode.add_argument("--validate-ssrf-plan", metavar="JSON_PATH",
                      help="Run one scoped SSRF check using a researcher-owned public callback service")
    mode.add_argument("--validate-auth-plan", metavar="JSON_PATH",
                      help="Run a bounded anonymous-vs-owner check for one researcher-owned synthetic API resource")
    mode.add_argument("--validate-plan", metavar="JSON_PATH",
                      help="Run a controlled two-account synthetic-resource authorization check and email evidence")
    mode.add_argument("--test-email", action="store_true", help="Send a Gmail SMTP test")
    mode.add_argument("--hunt", action="store_true",
                      help="Run one sequential, scope-bound Hunter350 research pass")
    mode.add_argument("--worker", action="store_true",
                      help="Run continuous hourly research cycles until the container stops")
    mode.add_argument("--validate-batch-env", action="store_true",
                      help="Run configured live validation plans from HUNTER350_VALIDATION_BATCH_JSON")
    mode.add_argument("--evidence-package", metavar="JSON_PATH",
                      help="Validate evidence packages, deduplicate, chain proven issues, and email validated PoCs")
    mode.add_argument("--ops-alert", action="store_true",
                      help="Email an operational failure notice from GitHub Actions")
    mode.add_argument("--report", metavar="JSON_PATH",
                      help="Validate a detailed finding/chain JSON file and email it; never submits it")
    parser.add_argument("--scan-assets", type=int, default=12, help="Maximum scoped URLs to observe in one run (1–20)")
    args = parser.parse_args()
    if args.test_email:
        send_test_email()
    elif args.hunt:
        raise SystemExit(run_autonomous_hunt())
    elif args.worker:
        raise SystemExit(run_worker())
    elif args.validate_batch_env:
        try:
            raise SystemExit(run_validation_batch_from_env())
        except Exception as exc:
            raise SystemExit(f"Validation batch blocked: {type(exc).__name__}: {exc}")
    elif args.evidence_package:
        raise SystemExit(process_evidence_package(args.evidence_package))
    elif args.ops_alert:
        send_run_failure(os.getenv("HUNTER350_RUN_STATUS", "failure"),
                         os.getenv("HUNTER350_RUN_URL", ""),
                         os.getenv("GITHUB_SHA", ""))
    elif args.report:
        try:
            send_detailed_report(build_report(args.report))
        except Exception as exc:
            raise SystemExit(f"Report blocked: {type(exc).__name__}: {exc}")
    elif args.validate_ssrf_plan:
        try:
            raise SystemExit(run_ssrf_plan(args.validate_ssrf_plan))
        except Exception as exc:
            raise SystemExit(f"SSRF validation blocked: {type(exc).__name__}: {exc}")
    elif args.validate_auth_plan:
        try:
            raise SystemExit(run_auth_plan(args.validate_auth_plan))
        except Exception as exc:
            raise SystemExit(f"Authentication validation blocked: {type(exc).__name__}: {exc}")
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
