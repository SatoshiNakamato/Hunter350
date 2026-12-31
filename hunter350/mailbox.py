"""Operator mailbox access for registration e-mail verification.

Reads verification messages delivered to the operator's own configured
registration addresses (IMAP, e.g. Gmail with an app password) so the
account lifecycle can complete supported verification without operator
intervention. Everything is bounded: at most a handful of recent messages,
each capped in size, and message bodies are never logged or persisted —
only extracted confirmation links / one-time codes are used in memory.

Configuration (deployment secrets only, never the repository):
- ``HUNTER350_MAILBOX_{A,B}_USER`` / ``HUNTER350_MAILBOX_{A,B}_PASSWORD``
  per registration-address slot, or a single
  ``HUNTER350_MAILBOX_USER`` / ``HUNTER350_MAILBOX_PASSWORD`` used when it
  matches the registration address.
- ``HUNTER350_MAILBOX_HOST`` (default ``imap.gmail.com``) and
  ``HUNTER350_MAILBOX_PORT`` (default 993).
"""
from __future__ import annotations

import imaplib
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser

MAX_MESSAGES = 10
MAX_RAW_MESSAGE_BYTES = 512 * 1024
MAX_TEXT_CHARS = 64 * 1024
MAX_LINKS = 10

_KEYWORDS = (
    "verify", "confirm", "activate", "verification code", "one-time",
    "one time code", "security code", "otp",
)
_LINK_RE = re.compile(r"https?://[^\s\"'<>\]]+")
_LINK_TRAILING = ".,;:!?)]}\"'"
_OTP_NEAR_KEYWORD_RE = re.compile(
    r"(?:verification\s+code|one[-\s]time\s+(?:code|password)|security\s+code|otp|code)"
    r"[^0-9]{0,30}([0-9]{4,8})",
    re.IGNORECASE,
)
_OTP_STANDALONE_RE = re.compile(r"(?<![0-9])([0-9]{6})(?![0-9])")


class MailboxUnavailable(RuntimeError):
    """Mailbox is not configured or could not be read; never carries secrets."""


@dataclass(frozen=True)
class MailboxMessage:
    message_id: str
    subject: str
    sender: str
    recipients: tuple[str, ...]
    date_epoch: float | None
    text: str


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data):
        piece = data.strip()
        if piece:
            self.parts.append(piece)


def _message_text(message) -> str:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            if content_type not in {"text/plain", "text/html"}:
                continue
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:  # noqa: BLE001 - malformed part is skipped
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, "replace")
            except (LookupError, UnicodeDecodeError):
                decoded = payload.decode("utf-8", "replace")
            if content_type == "text/plain":
                plain_parts.append(decoded)
            else:
                html_parts.append(decoded)
    else:
        try:
            payload = message.get_payload(decode=True) or b""
            charset = message.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, "replace")
        except Exception:  # noqa: BLE001 - malformed mail must not fail parsing
            decoded = str(message.get_payload() or "")
        if message.get_content_type() == "text/html":
            html_parts.append(decoded)
        else:
            plain_parts.append(decoded)
    if plain_parts:
        return "\n".join(plain_parts)[:MAX_TEXT_CHARS]
    extractor = _TextExtractor()
    try:
        extractor.feed("\n".join(html_parts)[:MAX_RAW_MESSAGE_BYTES])
    except Exception:  # noqa: BLE001 - malformed HTML must not fail parsing
        return ""
    return "\n".join(extractor.parts)[:MAX_TEXT_CHARS]


def parse_raw_message(raw: bytes) -> MailboxMessage:
    """Parse one RFC822 message into the bounded in-memory shape."""
    message = BytesParser(policy=policy.default).parsebytes(bytes(raw[:MAX_RAW_MESSAGE_BYTES]))
    recipients = []
    for header in ("To", "Cc", "Delivered-To", "X-Original-To"):
        for _name, address in getaddresses(message.get_all(header, [])):
            lowered = str(address or "").strip().lower()
            if lowered and "@" in lowered:
                recipients.append(lowered)
    date_epoch = None
    raw_date = message.get("Date")
    if raw_date:
        try:
            parsed = parsedate_to_datetime(str(raw_date))
            if parsed is not None:
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                date_epoch = parsed.timestamp()
        except (TypeError, ValueError, OverflowError):
            date_epoch = None
    return MailboxMessage(
        message_id=str(message.get("Message-ID") or "").strip(),
        subject=str(message.get("Subject") or "")[:300],
        sender=str(message.get("From") or "")[:300],
        recipients=tuple(dict.fromkeys(recipients)),
        date_epoch=date_epoch,
        text=_message_text(message),
    )


def _slot_credentials(address: str) -> tuple[str, str] | None:
    """Resolve (user, password) for a registration address from env secrets."""
    lowered = str(address or "").strip().lower()
    if not lowered:
        return None
    for label in ("A", "B"):
        user = os.getenv(f"HUNTER350_MAILBOX_{label}_USER", "").strip()
        password = os.getenv(f"HUNTER350_MAILBOX_{label}_PASSWORD", "")
        if user and user.lower() == lowered and password:
            return user, password
    user = os.getenv("HUNTER350_MAILBOX_USER", "").strip()
    password = os.getenv("HUNTER350_MAILBOX_PASSWORD", "")
    if user and user.lower() == lowered and password:
        return user, password
    return None


def mailbox_configured(address: str) -> bool:
    """True only when usable mailbox credentials exist for this address."""
    return _slot_credentials(address) is not None


def _host_port() -> tuple[str, int]:
    host = os.getenv("HUNTER350_MAILBOX_HOST", "").strip() or "imap.gmail.com"
    try:
        port = int(os.getenv("HUNTER350_MAILBOX_PORT", "993"))
    except ValueError:
        port = 993
    return host, max(1, min(port, 65535))


class ImapMailboxTransport:
    """Bounded IMAP reads: latest messages for one address, capped sizes."""

    def fetch(self, *, user: str, password: str, host: str, port: int,
              since_epoch: float, limit: int = MAX_MESSAGES) -> list[MailboxMessage]:
        connection = None
        try:
            connection = imaplib.IMAP4_SSL(host, port, timeout=20)
            connection.login(user, password)
            connection.select("INBOX", readonly=True)
            since = datetime.fromtimestamp(max(0.0, since_epoch - 86400), UTC)
            criteria = f'(SINCE "{since.strftime("%d-%b-%Y")}")'
            status, data = connection.search(None, criteria)
            ids = []
            if status == "OK" and data and data[0]:
                ids = data[0].split()
            if not ids:
                status, data = connection.search(None, "ALL")
                if status == "OK" and data and data[0]:
                    ids = data[0].split()
            messages: list[MailboxMessage] = []
            for message_id in ids[-max(1, min(int(limit), MAX_MESSAGES)):]:
                status, fetched = connection.fetch(message_id, "(RFC822)")
                if status != "OK" or not fetched:
                    continue
                raw = b""
                for item in fetched:
                    if isinstance(item, tuple) and len(item) > 1 and isinstance(item[1], bytes):
                        raw = item[1]
                        break
                if not raw or len(raw) > MAX_RAW_MESSAGE_BYTES:
                    continue
                messages.append(parse_raw_message(raw))
            return messages
        except (imaplib.IMAP4.error, OSError, TimeoutError) as exc:
            raise MailboxUnavailable(
                f"Mailbox read failed ({type(exc).__name__}).") from exc
        finally:
            if connection is not None:
                try:
                    connection.logout()
                except Exception:  # noqa: BLE001 - logout is best-effort cleanup
                    pass


def fetch_messages_for(address: str, *, since_epoch: float,
                       transport=None) -> list[MailboxMessage]:
    """Fetch recent mail for one configured registration address."""
    credentials = _slot_credentials(address)
    if credentials is None:
        raise MailboxUnavailable("Mailbox is not configured for this address.")
    user, password = credentials
    host, port = _host_port()
    active = transport or ImapMailboxTransport()
    return active.fetch(user=user, password=password, host=host, port=port,
                        since_epoch=since_epoch, limit=MAX_MESSAGES)


def _ranked_links(text: str) -> list[str]:
    seen: list[str] = []
    for match in _LINK_RE.finditer(text):
        link = match.group(0).rstrip(_LINK_TRAILING)
        if link and link not in seen:
            seen.append(link)

    def score(link: str) -> int:
        lowered = link.lower()
        return sum(1 for word in ("verify", "confirm", "activate", "token", "auth")
                   if word in lowered)

    seen.sort(key=score, reverse=True)
    return seen[:MAX_LINKS]


def _extract_otp(text: str) -> str | None:
    near = {m.group(1) for m in _OTP_NEAR_KEYWORD_RE.finditer(text)}
    if len(near) == 1:
        return next(iter(near))
    standalone = {m.group(1) for m in _OTP_STANDALONE_RE.finditer(text)}
    if len(standalone) == 1:
        return next(iter(standalone))
    return None


def extract_verification_action(messages, *, address: str,
                                not_before_epoch: float = 0.0,
                                processed_ids=()) -> dict:
    """Newest unprocessed verification action for this registration attempt.

    A message matches when it was addressed to the registration address
    (when recipient headers are present), is not older than the attempt,
    and looks like a verification message. Returns ``{}`` when nothing
    actionable matches; never fabricates links or codes.
    """
    lowered = str(address or "").strip().lower()
    processed = {str(x) for x in (processed_ids or ())}
    candidates = []
    for message in messages or ():
        if message.message_id and message.message_id in processed:
            continue
        if message.recipients and lowered not in message.recipients:
            continue
        if (not_before_epoch and message.date_epoch is not None
                and message.date_epoch < not_before_epoch - 300):
            continue
        haystack = (message.subject + "\n" + message.text[:8000]).lower()
        if not any(keyword in haystack for keyword in _KEYWORDS):
            continue
        candidates.append(message)
    candidates.sort(key=lambda m: (m.date_epoch is not None, m.date_epoch or 0.0),
                    reverse=True)
    for message in candidates:
        links = _ranked_links(message.text)
        otp = _extract_otp(message.text)
        if links or otp:
            return {"message_id": message.message_id, "links": links, "otp": otp}
    return {}
