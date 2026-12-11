"""Hunter-350: read-only HackerOne program discovery and email digests."""
from __future__ import annotations

import argparse
import os

from .alerts import send_detailed_report, send_program_digest, send_test_email\nfrom .reporting import build_report
from .hackerone import discover_programs, format_digest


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
        # Never expose credentials or request headers in workflow logs.
        print(f"Discovery blocked: {type(exc).__name__}: {exc}")
        return 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Hunter-350 read-only HackerOne discovery")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", "--discover", dest="discover", action="store_true",
                      help="Discover and email open public HackerOne bounty programs")
    mode.add_argument("--test-email", action="store_true", help="Send a Gmail SMTP test")\n    mode.add_argument("--report", metavar="JSON_PATH", help="Validate a finding/chain JSON file and email the detailed report; never submits it")
    args = parser.parse_args()
    if args.test_email:
        send_test_email()
    else:
        raise SystemExit(run_discovery())


if __name__ == "__main__":
    main()
