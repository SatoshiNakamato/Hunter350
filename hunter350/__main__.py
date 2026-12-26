"""Hunter-350 autonomous bounty research and manual-only report delivery."""
from __future__ import annotations

import argparse
import os


def run_discovery() -> int:
    """Print discovery results to logs; never email program lists or policy text."""
    if os.getenv("HUNTER350_HACKERONE_ENABLED", "false").strip().lower() in {"0", "false", "no", "off"}:
        print("HackerOne discovery is PAUSED by HUNTER350_HACKERONE_ENABLED.")
        return 0
    try:
        from .hackerone import discover_programs

        programs = discover_programs(page_size=100)
        eligible = sum(program.get("research_eligible") is True for program in programs)
        print(f"HackerOne discovery complete: {len(programs)} API-visible programs; {eligible} currently open for submissions.")
        for index, program in enumerate(programs[:50], 1):
            minimum = program["minimum_bounty"]
            bounty = f'{program["currency"]} {minimum:g}' if minimum is not None else "not disclosed"
            print(f'{index}. {program["name"]} (@{program["handle"]}) — minimum bounty: {bounty}')
        return 0
    # Discovery is an external boundary; fail closed without crashing the CLI.
    except Exception as exc:  # noqa: BLE001
        print(f"Discovery blocked: {type(exc).__name__}: {exc}")
        return 1


def main() -> None:
    # Keep module imports inside their command branches. Docker runs --health
    # every minute; eager imports used to load the full browser/research stack
    # for this tiny heartbeat probe, competing with the 512 MB worker.
    parser = argparse.ArgumentParser(
        description="Hotd0g (Hunter350): autonomous HackerOne research and manual-only reporting"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", "--discover", dest="discover", action="store_true",
                      help="Discover and list open public HackerOne programs in logs only")
    mode.add_argument("--scan", action="store_true",
                      help="Run bounded low-impact checks on eligible structured-scope assets")
    mode.add_argument("--test-email", action="store_true", help="Send a Gmail SMTP test")
    mode.add_argument("--test-ai", action="store_true", help="Make one minimal live request to the configured AI provider to verify key and model access")
    mode.add_argument("--hunt", action="store_true",
                      help="Run one sequential, scope-bound Hunter350 research pass")
    mode.add_argument("--worker", action="store_true",
                      help="Run continuous sequential autonomous research cycles until the container stops")
    mode.add_argument("--evidence-package", metavar="JSON_PATH",
                      help="Validate evidence packages, deduplicate, chain proven issues, and email validated PoCs")
    mode.add_argument("--health", action="store_true", help="Check worker heartbeat and persistent-volume readiness")
    mode.add_argument("--status", action="store_true",
                      help="Print a read-only dashboard of persistent research state")
    mode.add_argument("--ops-alert", action="store_true",
                      help="Email an operational failure notice from GitHub Actions")
    mode.add_argument("--heavy-executor", metavar="JSON_PATH",
                      help="Execute one bounded GitHub Actions Nuclei request and write only an encrypted result")
    mode.add_argument("--report", metavar="JSON_PATH",
                      help="Validate a detailed finding/chain JSON file and email it; never submits it")
    parser.add_argument("--scan-assets", type=int, default=12, help="Maximum scoped URLs to observe in one run (1–20)")
    args = parser.parse_args()

    if args.health:
        from .runtime_health import main as run_healthcheck

        raise SystemExit(run_healthcheck())
    elif args.status:
        from .status_dashboard import print_status

        raise SystemExit(print_status())
    elif args.test_email:
        from .alerts import send_test_email

        send_test_email()
    elif args.test_ai:
        from .ai_analysis import test_ai_provider_connections

        try:
            print(test_ai_provider_connections())
        except Exception as exc:
            raise SystemExit(f"AI provider test failed: {type(exc).__name__}: {exc}") from exc
    elif args.hunt:
        from .autonomous import run_autonomous_hunt

        raise SystemExit(run_autonomous_hunt())
    elif args.worker:
        from .worker import run_worker

        raise SystemExit(run_worker())
    elif args.evidence_package:
        from .evidence_pipeline import process_evidence_package

        try:
            exit_code = process_evidence_package(args.evidence_package)
        except Exception as exc:  # fail closed with a clear reason, like --report
            raise SystemExit(f"Evidence package blocked: {type(exc).__name__}: {exc}") from exc
        raise SystemExit(exit_code)
    elif args.ops_alert:
        from .operations import send_run_failure

        send_run_failure(os.getenv("HUNTER350_RUN_STATUS", "failure"),
                         os.getenv("HUNTER350_RUN_URL", ""),
                         os.getenv("GITHUB_SHA", ""))
    elif args.report:
        from .alerts import send_detailed_report
        from .reporting import build_report

        try:
            send_detailed_report(build_report(args.report))
        except Exception as exc:
            raise SystemExit(f"Report blocked: {type(exc).__name__}: {exc}") from exc
    elif args.scan:
        from .engine import run_scan

        try:
            raise SystemExit(run_scan(max_assets=max(1, min(args.scan_assets, 20))))
        except Exception as exc:
            raise SystemExit(f"Recon blocked: {type(exc).__name__}: {exc}") from exc
    else:
        raise SystemExit(run_discovery())


if __name__ == "__main__":
    main()
