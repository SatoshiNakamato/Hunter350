"""Email alerts and HackerOne program discovery digests."""
from __future__ import annotations

import os
import smtplib
import ssl
import time
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import parseaddr


def alert_recipient() -> str:
    """Return exactly one validated researcher email destination."""
    recipient = os.getenv("ALERT_TO", "").strip()
    if not recipient:
        raise RuntimeError("ALERT_TO must be configured; no personal-email fallback is permitted.")
    _display_name, parsed = parseaddr(recipient)
    if (parsed != recipient or recipient.count("@") != 1
            or any(char.isspace() for char in recipient)
            or "," in recipient or ";" in recipient
            or recipient.startswith("@") or recipient.endswith("@")
            or "." not in recipient.rsplit("@", 1)[-1]):
        raise RuntimeError("ALERT_TO must contain exactly one valid email address.")
    return recipient


def _smtp_settings():
    host, user, password = os.getenv("SMTP_HOST", ""), os.getenv("SMTP_USER", ""), os.getenv("SMTP_APP_PASSWORD", "")
    port = int(os.getenv("SMTP_PORT", "587"))
    if not all((host, user, password)):
        raise RuntimeError("SMTP is not configured. Add SMTP_HOST, SMTP_USER and SMTP_APP_PASSWORD as GitHub Actions secrets.")
    return host, port, user, password

class SMTPDeliveryUncertain(RuntimeError):
    """SMTP disconnected after transmission began; automatic resend could duplicate mail."""


def _send(msg: EmailMessage) -> None:
    """Deliver mail with bounded retries for transient connection failures only.

    Authentication, recipient, and message errors are permanent and are surfaced
    immediately. A retry is never treated as proof of delivery; the durable report
    outbox owns retry state and quarantines ambiguous send outcomes.
    """
    host, port, user, password = _smtp_settings()
    if not 1 <= port <= 65535:
        raise RuntimeError("SMTP_PORT must be between 1 and 65535.")
    msg["From"] = user
    msg["To"] = alert_recipient()
    try:
        attempts = max(1, min(int(os.getenv("HUNTER350_SMTP_ATTEMPTS", "3")), 5))
    except (TypeError, ValueError):
        attempts = 3
    last_error = None
    for attempt in range(attempts):
        send_started = False
        try:
            with smtplib.SMTP(host, port, timeout=15) as server:
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
                server.login(user, password)
                # Do not retry an ambiguous send failure: the server may already
                # have accepted the message, and a retry could create duplicate reports.
                send_started = True
                server.send_message(msg)
            return
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPHeloError, smtplib.SMTPNotSupportedError):
            raise
        except (OSError, TimeoutError, smtplib.SMTPServerDisconnected,
                smtplib.SMTPConnectError) as exc:
            # SMTP authentication/recipient exceptions also inherit OSError;
            # the permanent cases above must never enter the retry branch.
            if send_started:
                raise SMTPDeliveryUncertain(
                    "SMTP disconnected after message transmission began; delivery outcome is unknown."
                ) from exc
            if isinstance(exc, smtplib.SMTPConnectError) and int(exc.smtp_code) >= 500:
                raise
            last_error = exc
            if send_started or attempt + 1 >= attempts:
                raise
            time.sleep(min(2 ** attempt, 8))
    if last_error is not None:
        raise last_error

def smtp_healthcheck() -> dict:
    """Verify SMTP transport and authentication without sending an email."""
    host, port, user, password = _smtp_settings()
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(user, password)
        return {"status": "SMTP_AUTHENTICATED", "host": host, "port": port,
                "message_sent": False}


def send_test_email() -> None:
    msg = EmailMessage()
    msg["Subject"] = "[Hunter-350] SMTP test successful"
    msg.set_content("Hunter-350 SMTP test\n\n" + f"Sent at: {datetime.now(UTC).isoformat()}\n" + "This confirms GitHub Actions can send email through the configured SMTP account.\n")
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
    msg.set_content("HUNTER-350 POTENTIAL FINDING — MANUAL VERIFICATION REQUIRED\n\n" + f"Title: {finding.get('title')}\nTarget: {finding.get('target')}\n" + f"Observed: {finding.get('observed_at')}\nConfidence: {finding.get('confidence', 'low')}\n" + f"Status: {finding.get('status', 'UNVERIFIED')}\n\n" + f"Observation:\n{finding.get('description', '')}\n\n" + f"Evidence (sanitized):\n{finding.get('evidence', '')}\n\n" + f"PoC / reproduction notes:\n{finding.get('poc_steps', 'Not yet available')}\n\n" + "This is a potential finding, not a confirmed vulnerability. Verify only within current, explicitly authorized program scope.\n")
    _send(msg)
    print("Finding alert email sent.")

def _send_detailed_report_now(
    body: str,
    subject: str = "[Hunter-350] Validated vulnerability report — manual review",
) -> None:
    """Send one already-queued, sanitized report email through SMTP."""
    msg = EmailMessage()
    msg["Subject"] = subject[:180]
    msg.set_content(
        body + "\n\nNOT SUBMITTED: this report was emailed to the researcher for manual review only.\n"
    )
    _send(msg)
    print("Detailed vulnerability report emailed to researcher; nothing submitted to HackerOne.")


def _split_report_body(body: str, max_chars: int = 60000) -> list[str]:
    """Split oversized reports on paragraph boundaries below the outbox byte cap."""
    paragraphs = str(body or "").split("\n\n")
    chunks, current = [], ""
    for paragraph in paragraphs:
        parts = [paragraph[i:i + max_chars] for i in range(0, len(paragraph), max_chars)] or [""]
        for part in parts:
            candidate = part if not current else current + "\n\n" + part
            if current and len(candidate) > max_chars:
                chunks.append(current)
                current = part
            else:
                current = candidate
    if current:
        chunks.append(current)
    return chunks or [""]


def send_detailed_report(
    body: str,
    subject: str = "[Hunter-350] Validated vulnerability report — manual review",
    *,
    idempotency_material: str | None = None,
) -> dict:
    """Persist bounded report batches before attempting SMTP delivery."""
    from .email_outbox import queue_and_deliver

    chunks = _split_report_body(body)
    outcomes = []
    for index, chunk in enumerate(chunks, start=1):
        chunk_subject = subject if len(chunks) == 1 else f"{subject} [{index}/{len(chunks)}]"
        material = (
            f"{idempotency_material}:{index}/{len(chunks)}"
            if idempotency_material else None
        )
        outcomes.append(queue_and_deliver(
            chunk_subject, chunk, idempotency_material=material,
        ))
    states = [str(row.get("state") or "UNKNOWN") for row in outcomes]
    status = "SENT" if all(value == "SENT" for value in states) else (
        "FAILED" if any(value == "FAILED" for value in states) else "PENDING"
    )
    return {
        "state": status,
        "batches": len(outcomes),
        "last_error_type": next((str(row.get("last_error_type") or "") for row in outcomes
                                 if row.get("last_error_type")), ""),
    }

def send_scan_digest(body: str) -> None:
    """Suppress low-confidence posture-only digests; these are not report candidates."""
    print("Low-confidence posture digest suppressed; no email sent and no HackerOne report created.")

def send_account_setup_request(request: dict) -> None:
    """Ask the researcher for target-app setup; never email credentials."""
    program = str(request.get("program") or "unknown")
    origins = request.get("origins") or []
    classes = request.get("classes") or []
    names = request.get("secret_names") or {}
    lines = [
        "Hunter-350 needs researcher-owned target-application setup for authorization research.",
        "",
        f"HackerOne program: {program}",
        f"Program page: {request.get('program_url') or ''!s}",
        "In-scope application origins observed:",
        *[f"  - {str(origin)[:180]}" for origin in origins],
        "",
        "Relevant classes: " + (", ".join(str(x) for x in classes) or "authorization"),
        "Signup policy assessment: " + str(request.get("signup_permission") or "ACCOUNT_CREATION_PERMISSION_UNCLEAR"),
        "",
    ]
    if request.get("registration_status"):
        lines.append("Automatic registration status: " + str(request.get("registration_status"))[:100])
    if request.get("credentials_ready") is True:
        lines.append("Program-scoped target-application account credentials are already available in the encrypted account vault.")
    elif request.get("requires_two_accounts"):
        lines.extend([
            "One-time secure import: add the two program-scoped Bearer tokens as secrets to the existing Northflank WORKER service (not GitHub variables):",
            f"  Account A bootstrap token: {names.get('account_a', '')}",
            f"  Account B bootstrap token: {names.get('account_b', '')}",
            "With HUNTER350_ACCOUNT_VAULT_KEY configured, Hunter350 imports a complete distinct A/B pair into the encrypted persistent vault on its next research cycle and removes the values from its process environment.",
            "After the email/log confirms encrypted-vault readiness, remove the two bootstrap token variables from Northflank; the persistent /data vault is then the credential source.",
            f"  Optional owner-only token (not part of the two-account vault import): {names.get('owner', '')}",
        ])
    else:
        lines.extend([
            "One-time secure import: add the program-scoped owner Bearer token as a secret to the existing Northflank WORKER service (not GitHub variables):",
            f"  Owner bootstrap token: {names.get('owner', '')}",
            "The observed research classes need one researcher-owned account; a distinct A/B pair is NOT required for this program right now.",
            f"  Optional A/B pair for future two-account classes (imported into the encrypted vault only as a complete distinct pair): {names.get('account_a', '')} / {names.get('account_b', '')}",
        ])
    lines.extend([
        f"  Researcher-owned synthetic resource ID: {names.get('resource_id', '')}",
        f"  Unique harmless marker stored in that resource: {names.get('marker', '')}",
        f"  Exact in-scope API path template: {names.get('target_template', '')}",
        "",
        "Create a private synthetic object under Account B (or the owner account), store a unique harmless marker in it, and configure its resource ID and exact API path template. For two-account checks the template must contain {{resource_id_b}}; for owner-only anonymous checks it must contain {{resource_id}}.",
        "The registration adapter supports only explicitly configured REST JSON signup endpoints that return an access token. Browser forms, OAuth discovery, and OpenAPI discovery do not submit registrations.",
        "CAPTCHA, MFA, email/phone verification, rate limits and program restrictions are never bypassed. Interrupted registration is held for manual reconciliation to avoid duplicate accounts.",
        "",
        "Never email credentials or put them in GitHub source, research.json, logs or report content. Runtime token variables are bootstrap inputs only; when the vault key is configured, the worker imports the complete pair into the encrypted persistent vault. Remove bootstrap variables after confirming import.",
        "These are accounts on the target application, NOT additional HackerOne accounts.",
    ])

    msg = EmailMessage()
    msg["Subject"] = f"[Hunter-350] Target test-account setup required — @{program}"[:180]
    msg.set_content("\n".join(lines))
    _send(msg)
    print("Researcher test-account setup request emailed; no credentials included.")
