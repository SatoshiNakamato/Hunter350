"""Hunter-350 autonomous bounty research and manual-only report delivery."""
from __future__ import annotations

import argparse
import os


def run_discovery() -> int:
    """List operator-supplied program folders without contacting external platforms."""
    try:
        from .program_library import load_programs

        programs = load_programs()
        print(f"Manual program library: {len(programs)} enabled program(s).")
        for index, program in enumerate(programs, 1):
            print(f'{index}. {program["name"]} ({program["handle"]}) — policy and scope loaded locally.')
        if not programs:
            print("No enabled program folders found under programs/.")
        return 0
    except Exception as exc:  # noqa: BLE001 - local configuration boundary
        print(f"Manual program library blocked: {type(exc).__name__}: {exc}")
        return 1


def main() -> None:
    # Keep module imports inside their command branches. Docker runs --health
    # every minute; eager imports used to load the full browser/research stack
    # for this tiny heartbeat probe, competing with the 512 MB worker.
    parser = argparse.ArgumentParser(
        description="Hotd0g (Hunter350): autonomous research from manually supplied program folders"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", "--discover", dest="discover", action="store_true",
                      help="List enabled local program folders in logs only")
    mode.add_argument("--scan", action="store_true",
                      help="Run bounded low-impact checks on manually supplied in-scope assets")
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
    mode.add_argument("--stage-state-snapshot", metavar="RESEARCH_PATH",
                      help="Stage and parity-verify an encrypted remote snapshot of local research state; local files are never modified")
    mode.add_argument("--recover-publication-gate", action="store_true",
                      help="Operator-only one-shot recovery of an expired stranded publication gate (never automatic; requires --confirm-holder-inactive)")
    mode.add_argument("--report", metavar="JSON_PATH",
                      help="Validate a detailed finding/chain JSON file and email it; never submits it")
    mode.add_argument("--enroll-sso", nargs=2, metavar=("PROGRAM_HANDLE", "ACCOUNT_AB"),
                      help="Enroll one operator-authenticated SSO session (A or B) into the encrypted vault via a headed browser")
    mode.add_argument("--sso-status", metavar="PROGRAM_HANDLE",
                      help="Print value-free SSO session readiness for a program")
    mode.add_argument("--enroll-sso-file", nargs=3, metavar=("PROGRAM_HANDLE", "ACCOUNT_AB", "JSON_PATH"),
                      help="Import an operator-exported browser storage-state JSON file into the vault for one SSO slot")
    mode.add_argument("--verify-sso", metavar="PROGRAM_HANDLE",
                      help="Server-verify enrolled SSO sessions now and print value-free validity")
    mode.add_argument("--probe-sso-identity", metavar="PROGRAM_HANDLE",
                      help="Discover which candidate identity endpoints return an authenticated identity for enrolled sessions (value-free)")
    mode.add_argument("--clear-sso-session", nargs=2, metavar=("PROGRAM_HANDLE", "ACCOUNT_AB"),
                      help="Remove one slot's enrolled SSO session from the vault")
    parser.add_argument("--scan-assets", type=int, default=12, help="Maximum scoped URLs to observe in one run (1–20)")
    parser.add_argument("--confirm-holder-inactive", action="store_true",
                        help="Confirm the previous publication-gate holder is inactive and no competing publisher is operating (required by --recover-publication-gate)")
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
        from .ai_analysis import _redact_provider_detail, test_ai_provider_connections

        try:
            print(test_ai_provider_connections())
        except Exception as exc:
            raise SystemExit(
                f"AI provider test failed: {type(exc).__name__}: "
                f"{_redact_provider_detail(str(exc), limit=300)}"
            ) from exc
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
    elif args.enroll_sso:
        from .sso_enrollment import run_enrollment_cli

        raise SystemExit(run_enrollment_cli(args.enroll_sso[0], args.enroll_sso[1]))
    elif args.sso_status:
        from .sso_enrollment import print_sso_status

        raise SystemExit(print_sso_status(args.sso_status))
    elif args.enroll_sso_file:
        from .sso_enrollment import run_enrollment_file_cli

        raise SystemExit(run_enrollment_file_cli(
            args.enroll_sso_file[0], args.enroll_sso_file[1], args.enroll_sso_file[2]))
    elif args.verify_sso:
        from .sso_enrollment import run_verify_cli

        raise SystemExit(run_verify_cli(args.verify_sso))
    elif args.probe_sso_identity:
        from .sso_enrollment import run_probe_cli

        raise SystemExit(run_probe_cli(args.probe_sso_identity))
    elif args.clear_sso_session:
        from .sso_enrollment import run_clear_cli

        raise SystemExit(run_clear_cli(args.clear_sso_session[0], args.clear_sso_session[1]))
    elif args.heavy_executor:
        from .heavy_executor import HeavyExecutorError, execute_nuclei_request

        try:
            raise SystemExit(execute_nuclei_request(args.heavy_executor))
        except HeavyExecutorError as exc:
            raise SystemExit(
                f"Heavy executor blocked: {type(exc).__name__}") from exc
    elif args.stage_state_snapshot:
        from .research_knowledge import default_database_path
        from .research_state_migration import stage_local_state_snapshot

        knowledge_path = default_database_path()
        try:
            staged = stage_local_state_snapshot(
                args.stage_state_snapshot,
                knowledge_path if knowledge_path.is_file() else None)
        except Exception as exc:
            raise SystemExit(
                f"State snapshot staging blocked: {type(exc).__name__}") from exc
        print(f"State snapshot {staged['status']} digest="
              f"{str(staged['snapshot_digest'])[:16]} "
              f"objects={staged['objects']}", flush=True)
    elif args.recover_publication_gate:
        from .gate_recovery import (
            build_default_store,
            recover_publication_gate,
            resolve_knowledge_path,
            resolve_research_path,
        )

        try:
            store = build_default_store()
        except Exception as exc:  # type name only, never configuration values
            raise SystemExit(
                f"Publication gate recovery blocked: {type(exc).__name__}") from exc
        report = recover_publication_gate(
            store,
            confirm_holder_inactive=args.confirm_holder_inactive,
            research_path=resolve_research_path(),
            knowledge_path=resolve_knowledge_path())
        for line in report.summary_lines():
            print(line, flush=True)
        raise SystemExit(0 if report.success else 1)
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
