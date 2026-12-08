"""Fail-closed scope and blackout policy checks."""
from __future__ import annotations

import re
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlparse

POLICY_URL = "https://hookdeck.com/bug-bounty"
ALLOWED_HOSTS = {
    "dashboard.hookdeck.com", "api.hookdeck.com", "console.hookdeck.com",
    "outpost.hookdeck.com", "api.outpost.hookdeck.com",
}
EXCLUDED_HOSTS = {"mcp.hookdeck.com"}


class ScopeError(ValueError):
    pass


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def text(self):
        return " ".join(self.parts)


@dataclass(frozen=True)
class PolicyStatus:
    checked_at: str
    blackout_active: bool
    effective_text_seen: bool


def validate_target(value: str) -> str:
    """Accept an exact hostname or HTTPS root URL; reject wildcards/lookalikes."""
    raw = value.strip()
    if not raw or "*" in raw:
        raise ScopeError("Target must be an exact hostname.")
    if "://" not in raw:
        host = raw.lower().rstrip(".")
    else:
        parsed = urlparse(raw)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ScopeError("Only HTTPS targets without embedded credentials are allowed.")
        host = parsed.hostname.lower().rstrip(".")
        if parsed.port not in (None, 443) or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ScopeError("Configure exact hostnames only, without paths or custom ports.")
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
        raw = response.read(1_000_000).decode("utf-8", errors="replace")
    parser = _TextExtractor()
    parser.feed(raw)
    body = re.sub(r"\s+", " ", parser.text()).strip()
    if "Systems you may test" not in body or "Test safely" not in body:
        raise RuntimeError("Could not parse expected policy sections; failing closed.")
    section_match = re.search(
        r"Testing blackout windows(.*?)(?:Findings we prioritize|$)", body, re.I
    )
    if not section_match:
        raise RuntimeError("Blackout section missing; failing closed.")
    section = section_match.group(1)
    now = datetime.now(timezone.utc)
    found = 0
    blackout_active = False

    # Format: November 20, 2026, 15:00 to 16:00 (UTC).
    for month, day, year, start_time, end_time in re.findall(
        r"([A-Z][a-z]+)\s+(\d{1,2}),\s+(\d{4}),\s+(\d{2}:\d{2})\s+to\s+(\d{2}:\d{2})",
        section,
    ):
        start = datetime.strptime(
            f"{month} {day} {year} {start_time}", "%B %d %Y %H:%M"
        ).replace(tzinfo=timezone.utc)
        end = datetime.strptime(
            f"{month} {day} {year} {end_time}", "%B %d %Y %H:%M"
        ).replace(tzinfo=timezone.utc)
        if end < start:
            end = end.replace(day=end.day + 1)
        blackout_active |= start <= now <= end
        found += 1

    # Format: November 22, 2026 through December 7, 2026.
    for start_text, end_text in re.findall(
        r"([A-Z][a-z]+\s+\d{1,2},\s+\d{4})\s+through\s+"
        r"([A-Z][a-z]+\s+\d{1,2},\s+\d{4})",
        section,
    ):
        start = datetime.strptime(start_text, "%B %d, %Y").replace(tzinfo=timezone.utc)
        end = datetime.strptime(end_text, "%B %d, %Y").replace(
            tzinfo=timezone.utc, hour=23, minute=59, second=59
        )
        blackout_active |= start <= now <= end
        found += 1

    if found == 0:
        raise RuntimeError("Could not understand blackout dates; failing closed.")
    return body, PolicyStatus(now.isoformat(), blackout_active, True)
