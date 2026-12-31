"""Email alerts and manual program library digests."""
from __future__ import annotations

import os
import smtplib
import ssl
import time
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import parseaddr

DEFAULT_ALERT_RECIPIENT = "Ineed2pnaga@gmail.com"
RESEARCHER_REVIEW_RECIPIENT = "Ineed2pnaga@gmail.com"


def _validated_recipient(recipient: str) -> str:
    """Validate exactly one email destination before SMTP is opened."""
    _display_name, parsed = parseaddr(recipient)
    if parsed.casefold() in {"support@hcaptcha.com", "security@hcaptcha.com"}:
        raise RuntimeError("hCaptcha reporting addresses are blocked; all Hunter350 email must go to the researcher.")
    if (parsed != recipient or recipient.count("@") != 1
            or any(char.isspace() for char in recipient)
            or "," in recipient or ";" in recipient
            or recipient.startswith("@") or recipient.endswith("@")
            or "." not in recipient.rsplit("@", 1)[-1]):
        raise RuntimeError("ALERT_TO must contain exactly one valid email address.")
    return recipient


def alert_recipient() -> str:
    """Return the configurable destination for non-report operational alerts."""
    recipient = os.getenv("ALERT_TO", "").strip() or DEFAULT_ALERT_RECIPIENT
    return _validated_recipient(recipient)


def _smtp_settings():
    host, user, password = os.getenv("SMTP_HOST", ""), os.getenv("SMTP_USER", ""), os.getenv("SMTP_APP_PASSWORD", "")
    port = int(os.getenv("SMTP_PORT", "587"))
    if not all((host, user, password)):
        raise RuntimeError("SMTP is not configured. Add SMTP_HOST, SMTP_USER and SMTP_APP_PASSWORD as GitHub Actions secrets.")
    return host, port, user, password

class SMTPDeliveryUncertain(RuntimeError):
    """SMTP disconnected after transmission began; automatic resend could duplicate mail."""


def _send(msg: EmailMessage, *, recipient: str | None = None) -> None:
    """Deliver mail with bounded retries for transient connection failures only.

    Authentication, recipient, and message errors are permanent and are surfaced
    immediately. A retry is never treated as proof of delivery; the durable report
    outbox owns retry state and quarantines ambiguous send outcomes.
    """
    host, port, user, password = _smtp_settings()
    if not 1 <= port <= 65535:
        raise RuntimeError("SMTP_PORT must be between 1 and 65535.")
    msg["From"] = user
    msg["To"] = _validated_recipient(recipient) if recipient else alert_recipient()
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
                smtplib.SMTPSenderRefused, smtplib.SMTPDataError,
                smtplib.SMTPHeloError, smtplib.SMTPNotSupportedError,
                smtplib.SMTPConnectError):
            raise
        except (OSError, TimeoutError, smtplib.SMTPServerDisconnected) as exc:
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
        server.starttls(context=ssl.create_default_context())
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
    msg["Subject"] = "[Hunter-350] manual program library"
    msg.set_content(body)
    _send(msg)
    print("manual program digest email sent.")

def send_alert(finding: dict) -> None:
    """Legacy helper retained for manually supplied, sanitized potential findings."""
    msg = EmailMessage()
    msg["Subject"] = f"[Hunter-350] Potential finding: {finding.get('title', 'Review required')}"
    msg.set_content("HUNTER-350 POTENTIAL FINDING — MANUAL VERIFICATION REQUIRED\n\n" + f"Title: {finding.get('title')}\nTarget: {finding.get('target')}\n" + f"Observed: {finding.get('observed_at')}\nConfidence: {finding.get('confidence', 'low')}\n" + f"Status: {finding.get('status', 'UNVERIFIED')}\n\n" + f"Observation:\n{finding.get('description', '')}\n\n" + f"Evidence (sanitized):\n{finding.get('evidence', '')}\n\n" + f"PoC / reproduction notes:\n{finding.get('poc_steps', 'Not yet available')}\n\n" + "This is a potential finding, not a confirmed vulnerability. Verify only within current, explicitly authorized program scope.\n")
    _send(msg, recipient=RESEARCHER_REVIEW_RECIPIENT)
    print("Finding alert emailed to researcher for manual review.")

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
    _send(msg, recipient=RESEARCHER_REVIEW_RECIPIENT)
    print("Detailed vulnerability report emailed to researcher; nothing submitted to an external platform.")


def send_detailed_report(
    body: str,
    subject: str = "[Hunter-350] Validated vulnerability report — manual review",
    *,
    idempotency_key: str | None = None,
    finding_keys=(),
) -> dict:
    """Persist a deduplicated report before attempting SMTP delivery."""
    from .email_outbox import queue_and_deliver

    return queue_and_deliver(subject, body, idempotency_key=idempotency_key,
                             finding_keys=finding_keys)

def send_scan_digest(body: str) -> None:
    """Suppress low-confidence posture-only digests; these are not report candidates."""
    print("Low-confidence posture digest suppressed; no email sent and no external platform report created.")

def send_account_setup_request(request: dict) -> None:
    """Ask the researcher for the specific human action needed; never email credentials."""
    program = str(request.get("program") or "unknown")
    origins = request.get("origins") or []
    classes = request.get("classes") or []
    names = request.get("secret_names") or {}
    permission = str(request.get("signup_permission") or "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
    status = str(request.get("registration_status") or "NOT_ATTEMPTED")
    lines = [
        "Hunter-350 needs your help with a program-scoped account or manual-testing task.",
        "",
        f"Manual program: {program}",
        f"Program page: {request.get('program_url') or ''!s}",
        "In-scope application origins observed:",
        *[f"  - {str(origin)[:180]}" for origin in origins],
        "",
        "Relevant research classes: " + (", ".join(str(x) for x in classes) or "authorization"),
        "Signup policy assessment: " + permission,
        "Automatic registration status: " + status[:100],
        "",
    ]
    if permission == "ACCOUNT_CREATION_PROHIBITED":
        lines.extend([
            "IMPORTANT: Do NOT create or register additional test accounts. The published hCaptcha Terms of Service state that users must not register for more than one account without written authorization. The two-account authorization-testing workflow is therefore blocked until written authorization is documented. This clause does not itself grant permission to create a single researcher account.",
            "No signup is needed now. Hotd0g will continue only research that is independently authorized and does not require account creation or challenge completion. The hCaptcha bounty policy says AI bots must not email hCaptcha with clarifying questions, so do not send an automated permission enquiry.",
            "Never use bots, scripts, or AI to solve, pass, or bypass CAPTCHA challenges, MFA, or email/phone verification; respect all access denials, rate limits, and program restrictions.",
        ])
    elif permission != "ACCOUNT_CREATION_EXPLICITLY_ALLOWED":
        lines.extend([
            "IMPORTANT: Do NOT create or register a new account yet. The current published program policy does not explicitly establish permission for researcher-created accounts.",
            "What I need from you: review the current official program rules and provide the relevant policy wording or an updated manually supplied policy snapshot. If account creation is not explicitly permitted, no account is needed; Hotd0g will continue other authorized unauthenticated research.",
            "Do not bypass CAPTCHA, MFA, email/phone verification, access denials, rate limits, or any program restriction.",
        ])
    else:
        if request.get("credentials_ready") is True:
            lines.append("Program-scoped account credentials are already available in the encrypted account vault.")
        elif request.get("requires_two_accounts"):
            lines.extend([
                "The program policy permits researcher-created accounts, and this research class requires two distinct researcher-owned test accounts.",
                "If you prefer manual setup, create the accounts through the official signup flow and import their tokens only through the configured Northflank secrets/vault process.",
                f"  Account A bootstrap token secret name: {names.get('account_a', '')}",
                f"  Account B bootstrap token secret name: {names.get('account_b', '')}",
            ])
        else:
            lines.extend([
                "The program policy permits researcher-created accounts, and this research class needs one researcher-owned test account.",
                "If you prefer manual setup, create the account through the official signup flow and import its token only through the configured Northflank secret/vault process.",
                f"  Owner bootstrap token secret name: {names.get('owner', '')}",
            ])
        lines.extend([
            "If automated registration cannot complete because the site requires human verification, finish that verification yourself in the normal browser flow; Hotd0g will not automate or bypass it.",
        ])
    if (permission == "ACCOUNT_CREATION_EXPLICITLY_ALLOWED"
            and request.get("resource_ready") is not True):
        lines.extend([
            "",
            "Manual testing setup (only after account use is permitted): create a private synthetic object in your own test account, store a unique harmless marker, and configure its resource ID and exact in-scope API path template.",
            f"  Resource ID secret name: {names.get('resource_id', '')}",
            f"  Marker secret name: {names.get('marker', '')}",
            f"  Exact API path template secret name: {names.get('target_template', '')}",
            "For two-account checks the path template must contain {{resource_id_b}}; for one-account checks it must contain {{resource_id}}.",
        ])
    lines.extend([
        "",
        "Reply with the action completed or the policy clarification. Hotd0g will resume only the affected authenticated/manual-testing task; other authorized research continues.",
        "Public references and FreePi/DeepSeek suggestions are research leads only, never proof of permission or vulnerability. Every endpoint and test remains subject to current scope and program policy.",
        "No credentials should be emailed or placed in GitHub source, research.json, logs, or report content. No bounty-platform accounts are requested.",
    ])

    msg = EmailMessage()
    msg["Subject"] = f"[Hunter-350] Target test-account setup required — @{program}"[:180]
    msg.set_content("\n".join(lines))
    _send(msg, recipient=RESEARCHER_REVIEW_RECIPIENT)
    print("Researcher test-account setup request emailed to researcher; no credentials included.")
