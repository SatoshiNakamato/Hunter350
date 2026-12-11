"""Operational failure notification helpers."""
from __future__ import annotations
import os
from .alerts import send_detailed_report

def send_run_failure(status: str, run_url: str, commit: str = "") -> None:
    body = "\n".join([
        "HUNTER350 AUTOMATION FAILURE",
        "",
        "The scheduled GitHub Actions run did not complete successfully.",
        "Status: " + str(status)[:80],
        "Workflow run: " + str(run_url)[:500],
        "Commit: " + str(commit)[:80],
        "",
        "No HackerOne report was submitted. Review the Actions logs before retrying.",
    ])
    send_detailed_report(body, subject="[Hunter350] Automation needs attention")
