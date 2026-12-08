"""Email alerts with sanitized reproduction notes."""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

RECIPIENT = os.getenv("ALERT_TO", "Ineed2pnaga@gmail.com")


def send_alert(finding: dict) -> None:
    host = os.getenv("SMTP_HOST", "")
    user = os.getenv("SMTP_USER", "")
    password = os.getenv("SMTP_APP_PASSWORD", "")
    port = int(os.getenv("SMTP_PORT", "587"))
    if not all((host, user, password)):
        print("SMTP is not configured; alert retained locally.")
        return
    msg = EmailMessage()
    msg["Subject"] = f"[Hunter-350] Potential finding: {finding.get('title', 'Review required')}"
    msg["From"] = user
    msg["To"] = RECIPIENT
    msg.set_content(
        "HUNTER-350 POTENTIAL FINDING — MANUAL VERIFICATION REQUIRED\n\n"
        f"Title: {finding.get('title')}\nTarget: {finding.get('target')}\n"
        f"Observed: {finding.get('observed_at')}\nConfidence: {finding.get('confidence', 'low')}\n"
        f"Status: {finding.get('status', 'UNVERIFIED')}\n\n"
        f"Observation:\n{finding.get('description', '')}\n\n"
        f"Evidence (sanitized):\n{finding.get('evidence', '')}\n\n"
        f"PoC / reproduction notes:\n{finding.get('poc_steps', 'Not yet available')}\n\n"
        "This is a potential finding, not a confirmed vulnerability. Verify using only enrolled "
        "accounts, organizations, resources and synthetic data you control. Demonstrate actual "
        "security impact before submitting.\n"
    )
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)
