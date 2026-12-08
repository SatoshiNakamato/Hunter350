"""Fail-closed scope and blackout policy checks."""
from __future__ import annotations

import re
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

POLICY_URL = "https://hookdeck.com/bug-bounty"
ALLOWED_HOSTS = {
    "dashboard.hookdeck.com",
    "api.hookdeck.com",
    "console.hookdeck.com",
    "outpost.hookdeck.com",
    "api.outpost.hookdeck.com",
}
EXCLUDED_HOSTS = {"mcp.hookdeck.com"}
POLICY_MAX_AGE_SECONDS = 24 * 60 * 60


class ScopeError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyStatus:
    checked_at: str
    blackout_active: bool
    effective_text_seen: bool


def validate_target(value: str) -> str:
    """Accept an exact hostname or HTTPS URL; reject wildcards and lookalikes."""
    raw = value.strip()
    if not raw or "*" in raw or "://" not in raw:
        if "://" not in raw and raw:
            host = raw.lower().rstrip(".")
        else:
            raise ScopeError("Target must be an exact hostname or HTTPS URL.")
    else:
        parsed = urlparse(raw)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ScopeError("Only HTTPS targets without embedded credentials are allowed.")
        host = parsed.hostname.lower().rstrip(".")
        if parsed.port not in (None, 443):
            raise ScopeError("Non-standard ports are not in the configured scope.")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ScopeError("Configure hostnames only; endpoint paths are discovered separately.")
    if host in EXCLUDED_HOSTS or host not in ALLOWED_HOSTS:
        raise ScopeError(f"Host is not explicitly allowlisted: {host}")
    return host


def fetch_policy(timeout: int = 12) -> tuple[str, PolicyStatus]:
    request = urllib.request.Request(
        POLICY_URL,
        headers={"User-Agent": "Hunter-350/0.1 (bug-bounty policy monitor)", "Accept": "text/html"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise RuntimeError(f"Policy returned HTTP {response.status}")
        body = response.read(1_000_000).decode("utf-8", errors="replace")
    if "Systems you may test" not in body or "Test safely" not in body:
        raise RuntimeError("Could not parse expected policy sections; failing closed.")
    now = datetime.now(timezone.utc)
    blackout_active = False
    # Current policy lists explicit UTC blackout ranges. Parse date/time rows conservatively.
    blackout_section = re.search(r"Testing blackout windows(.*?)(?:Findings we prioritize|$)", body, re.I | re.S)
    if blackout_section:
        section = blackout_section.group(1)
        for start, end in re.findall(
            r"([A-Z][a-z]+\s+\d{1,2},\s+\d{4},\s+\d{2}:\d{2})\s+to\s+"
            r"([A-Z][a-z]+\s+\d{1,2},\s+\d{4},\s+\d{2}:\d{2})",
            section,
        ):
            try:
                a = datetime.strptime(start, "%B %d, %Y, %H:%M").replace(tzinfo=timezone.utc)
                b = datetime.strptime(end, "%B %d, %Y, %H:%M").replace(tzinfo=timezone.utc)
                blackout_active |= a <= now <= b
            except ValueError:
                blackout_active = True
        # Date-range blackout rows are parsed separately. Unknown formats fail closed.
        if re.search(r"\d{4}.*?through.*?\d{4}", section, re.I):
            date_ranges = re.findall(
                r"([A-Z][a-z]+\s+\d{1,2},\s+\d{4})\s+through\s+([A-Z][a-z]+\s+\d{1,2},\s+\d{4})",
                section,
            )
            for start, end in date_ranges:
                a = datetime.strptime(start, "%B %d, %Y").replace(tzinfo=timezone.utc)
                b = datetime.strptime(end, "%B %d, %Y").replace(tzinfo=timezone.utc).replace(hour=23, minute=59, second=59)
                blackout_active |= a <= now <= b
    return body, PolicyStatus(now.isoformat(), blackout_active, True)
