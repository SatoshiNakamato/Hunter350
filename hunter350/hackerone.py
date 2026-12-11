"""Read-only HackerOne public program discovery and ranking."""
from __future__ import annotations

import json
import os
import time
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API = "https://api.hackerone.com/v1/hackers/programs"
USER_AGENT = "Hunter-350/1.0 (read-only public program discovery)"


class HackerOneError(RuntimeError):
    pass


def _credentials():
    username = os.getenv("HACKERONE_USERNAME", "").strip()
    token = os.getenv("HACKERONE_API_TOKEN", "").strip()
    if not username or not token:
        raise HackerOneError(
            "Missing HACKERONE_USERNAME or HACKERONE_API_TOKEN GitHub Actions secret."
        )
    return username, token


def _get_json(url: str, timeout: int = 20) -> dict:
    import base64
    username, token = _credentials()
    auth = base64.b64encode(f"{username}:{token}".encode()).decode()
    request = Request(url, headers={
        "Authorization": f"Basic {auth}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    })
    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise HackerOneError(f"HackerOne API returned HTTP {response.status}")
            payload = response.read(2_000_000).decode("utf-8")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise HackerOneError("Unexpected HackerOne API response.")
        return data
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise HackerOneError(
                f"HackerOne API authentication/permission failed (HTTP {exc.code}); "
                "check the username and API token secrets."
            ) from exc
        if exc.code == 429:
            raise HackerOneError("HackerOne API rate limit reached; retry on the next scheduled run.") from exc
        raise HackerOneError(f"HackerOne API request failed (HTTP {exc.code}).") from exc
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise HackerOneError(f"HackerOne API unavailable or invalid response: {type(exc).__name__}") from exc


def _minimum_bounty(attrs: dict, relationships: dict):
    """Return an explicitly published minimum if the API response contains one."""
    candidates = [
        attrs.get("minimum_bounty"),
        attrs.get("min_bounty"),
        attrs.get("minimum_bounty_amount"),
    ]
    bounty = relationships.get("bounty_table", {}).get("data")
    if isinstance(bounty, dict):
        candidates.extend((bounty.get("attributes", {}).get("low"), bounty.get("attributes", {}).get("minimum")))
    elif isinstance(bounty, list):
        for row in bounty:
            row_attrs = row.get("attributes", {}) if isinstance(row, dict) else {}
            candidates.extend((row_attrs.get("low"), row_attrs.get("minimum")))
    for value in candidates:
        try:
            if value is not None and float(value) >= 0:
                return float(value)
        except (TypeError, ValueError):
            continue
    return None


def _program(item: dict) -> dict | None:
    attrs = item.get("attributes") or {}
    rel = item.get("relationships") or {}
    handle = str(attrs.get("handle") or "").strip()
    if not handle:
        return None
    state = str(attrs.get("state") or "").lower()
    submission = str(attrs.get("submission_state") or "").lower()
    if state and state != "public_mode":
        return None
    if submission != "open":
        return None
    if attrs.get("open_scope") is not True:
        return None
    if attrs.get("offers_bounties") is not True:
        return None
    minimum = _minimum_bounty(attrs, rel)
    return {
        "handle": handle,
        "name": str(attrs.get("name") or handle),
        "currency": str(attrs.get("currency") or "USD").upper(),
        "offers_bounties": bool(attrs.get("offers_bounties")),
        "open_scope": bool(attrs.get("open_scope")),
        "minimum_bounty": minimum,
        "policy": str(attrs.get("policy") or ""),
        "url": f"https://hackerone.com/{handle}",
        "submission_state": submission,
    }


def discover_programs(max_pages: int = 5, page_size: int = 100) -> list[dict]:
    """Fetch a bounded number of API pages; never tests any program assets."""
    max_pages = max(1, min(int(max_pages), 10))
    page_size = max(1, min(int(page_size), 100))
    programs = {}
    for page in range(1, max_pages + 1):
        query = urlencode({"page[number]": page, "page[size]": page_size})
        payload = _get_json(f"{API}?{query}")
        rows = payload.get("data", [])
        if not isinstance(rows, list):
            raise HackerOneError("Unexpected program list format.")
        for row in rows:
            if isinstance(row, dict):
                parsed = _program(row)
                if parsed:
                    programs[parsed["handle"]] = parsed
        links = payload.get("links") or {}
        if not rows or (not links.get("next") and len(rows) < page_size):
            break
        time.sleep(1.0)
    results = list(programs.values())
    # Do not bias target selection by bounty size; selection is independent of reward.
    results.sort(key=lambda p: p["name"].casefold())
    return results


def format_digest(programs: list[dict]) -> str:
    lines = [
        "HUNTER-350 — HACKERONE PROGRAM DISCOVERY",
        "",
        f"Open public bounty programs found: {len(programs)}",
        "Program list is alphabetical; automated program selection is random and independent of bounty size.",
        "A missing minimum means NOT DISCLOSED, not zero.",
        "",
        "DISCOVERY ONLY: no target was scanned, no account was accessed, and no report was submitted.",
        "Before any testing, open the program policy and verify current scope, exclusions, safe-harbor terms, and your eligibility.",
        "",
    ]
    for index, program in enumerate(programs[:50], 1):
        minimum = program["minimum_bounty"]
        bounty_text = f'{program["currency"]} {minimum:g}' if minimum is not None else "Minimum not disclosed"
        lines.extend([
            f"{index}. {program['name']} (@{program['handle']})",
            f"   Minimum bounty: {bounty_text}",
            f"   Offers bounty: {'yes' if program['offers_bounties'] else 'not confirmed'}",
            f"   Open scope: {'yes' if program['open_scope'] else 'not confirmed'}",
            f"   Program: {program['url']}",
            f"   Policy: {program['policy'][:1200] or 'Open the program page to review the current policy.'}",
            "",
        ])
    if not programs:
        lines.append("No programs matched the API's public, open-submission, open-scope filters.")
    lines.append("Reminder: low bounty thresholds do not mean a program is easy or that any issue will qualify.")
    return "\n".join(lines)


def fetch_structured_scopes(handle: str, max_pages: int = 10) -> list[dict]:
    """Fetch current program asset scope. Never infer scope from the open_scope flag."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", handle):
        raise HackerOneError("Invalid HackerOne program handle.")
    max_pages = max(1, min(int(max_pages), 10))
    assets = []
    for page in range(1, max_pages + 1):
        query = urlencode({"page[number]": page, "page[size]": 100})
        payload = _get_json(f"https://api.hackerone.com/v1/hackers/programs/{handle}/structured_scopes?{query}")
        rows = payload.get("data", [])
        if not isinstance(rows, list):
            raise HackerOneError(f"Unexpected structured scope response for {handle}.")
        assets.extend(row for row in rows if isinstance(row, dict))
        links = payload.get("links") or {}
        if not rows or (not links.get("next") and len(rows) < 100):
            break
        time.sleep(1.25)
    return assets
