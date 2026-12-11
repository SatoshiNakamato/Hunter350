"""Email alerts and HackerOne program discovery digests."""
from __future__ import annotations

import os
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage


def _smtp_settings():
    host = os.getenv("SMTP_HOST", "")
    user = os.getenv("SMTP_USER", "")
    password = os.getenv("SMTP_APP_PASSWORD", "")
    port = int(os.getenv("SMTP_PORT", "587"))
    if not all((host, user, password)):
        raise RuntimeError("SMTP is not configured. Add SMTP_HOST, SMTP_USER and SMTP_APP_PASSWORD as GitHub Actions secrets.")
    return host, port, user, password


def _send(msg: EmailMessage) -> None:
    host, port, user, password = _smtp_settings()
    msg["From"] = user
    msg["To"] = os.getenv("ALERT_TO", "Ineed2pnaga@gmail.com")
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)


def send_test_email() -> None:
    msg = EmailMessage()
    msg["Subject"] = "[Hunter-350] SMTP test successful"
    msg.set_content(
        "Hunter-350 SMTP test\n\n"
        f"Sent at: {datetime.now(timezone.utc).isoformat()}\n"
        "This confirms GitHub Actions can send email through the configured SMTP account.\n"
    )
    _send(msg)
    print("SMTP test email sent.")


def send_program_digest(body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = "[Hunter-350] HackerOne program discovery"
    msg.set_content(body)
    _send(msg)
    print("HackerOne program digest email sent.")


def send_alert(finding: dict) -> None:
    """Legacy helper retained for manually supplied, sanitized potential findings."""
    msg = EmailMessage()
    msg["Subject"] = f"[Hunter-350] Potential finding: {finding.get('title', 'Review required')}"
    msg.set_content(
        "HUNTER-350 POTENTIAL FINDING — MANUAL VERIFICATION REQUIRED\n\n"
        f"Title: {finding.get('title')}\nTarget: {finding.get('target')}\n"
        f"Observed: {finding.get('observed_at')}\nConfidence: {finding.get('confidence', 'low')}\n"
        f"Status: {finding.get('status', 'UNVERIFIED')}\n\n"
        f"Observation:\n{finding.get('description', '')}\n\n"
        f"Evidence (sanitized):\n{finding.get('evidence', '')}\n\n"
        f"PoC / reproduction notes:\n{finding.get('poc_steps', 'Not yet available')}\n\n"
        "This is a potential finding, not a confirmed vulnerability. Verify only within current, explicitly authorized program scope.\n"
    )
    _send(msg)
    print("Finding alert email sent.")


def send_detailed_report(body: str, subject: str = "[Hunter-350] Validated vulnerability report — manual review") -> None:
    """Email a complete PoC/evidence report; never submits it to HackerOne."""
    msg = EmailMessage()
    msg["Subject"] = subject[:180]
    msg.set_content(body + "\n\nNOT SUBMITTED: this report was emailed to the researcher for manual review only.\n")
    _send(msg)
    print("Detailed vulnerability report emailed to researcher; nothing submitted to HackerOne.")


def send_scan_digest(body: str) -> None:
    """Email bounded recon observations to the researcher; never submit to HackerOne."""
    msg = EmailMessage()
    msg["Subject"] = "[Hunter-350] Authorized-scope reconnaissance — manual review"
    msg.set_content(body + "\n\nNOT SUBMITTED: no HackerOne report was created or sent.\n")
    _send(msg)
    print("Recon digest emailed to researcher; no HackerOne submission was made.")
