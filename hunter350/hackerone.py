"""Read-only HackerOne public program discovery and ranking."""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener

API = "https://api.hackerone.com/v1/hackers/programs"
USER_AGENT = "Hunter-350/1.0 (read-only public program discovery)"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HackerOneError(RuntimeError):
    pass


def _credentials():
    username = (
        os.getenv("HACKERONE_USERNAME", "").strip()
        or os.getenv("HACKERONE_API_USERNAME", "").strip()
    )
    token = os.getenv("HACKERONE_API_TOKEN", "").strip()
    if not username:
        raise HackerOneError(
            "Missing HackerOne username: set HACKERONE_USERNAME to your HackerOne account username."
        )
    if not token:
        raise HackerOneError(
            "Missing HackerOne API token: set HACKERONE_API_TOKEN to your personal API token value."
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
        with safe_https_opener(url, _NoRedirect()).open(request, timeout=timeout) as response:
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
        "program_state": state,
        "submission_state": submission,
        "research_eligible": state in {"public_mode", "private_mode"} and submission == "open",
    }


def fetch_program_details(handle: str) -> dict:
    """Fetch one program's current policy/state; fail closed on malformed responses."""
    normalized = str(handle or "").strip()
    if not normalized or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", normalized):
        raise HackerOneError("Invalid HackerOne program handle.")
    payload = _get_json(
        "https://api.hackerone.com/v1/hackers/programs/" + quote(normalized, safe="")
    )
    item = payload.get("data")
    if not isinstance(item, dict):
        # Log only response shape metadata; never include the body or headers.
        top_level_keys = sorted(str(key)[:40] for key in payload.keys())[:12]
        data_type = type(item).__name__ if "data" in payload else "missing"
        raise HackerOneError(
            "Unexpected HackerOne program response "
            "(data_type={}; top_level_keys={}).".format(
                data_type, ",".join(top_level_keys) or "none"
            )
        )
    program = _program(item)
    if not program or program.get("handle") != normalized:
        raise HackerOneError("HackerOne returned a mismatched program.")
    return program


def configured_program_handles(path: str | Path | None = None) -> list[str]:
    """Read explicit HackerOne program URL seeds; accept only canonical team URLs."""
    source = Path(path) if path is not None else (
        Path(__file__).resolve().parent.parent / "config" / "hackerone_program_urls.txt"
    )
    if not source.exists():
        return []
    handles = []
    for line_number, raw in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        parsed = urlsplit(value)
        match = re.fullmatch(r"/([A-Za-z0-9_-]{1,120})/?", parsed.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if (
            parsed.scheme != "https"
            or parsed.netloc.lower() != "hackerone.com"
            or parsed.fragment
            or not match
            or (query and query != {"type": ["team"]})
        ):
            raise HackerOneError(
                f"Invalid HackerOne program URL seed at {source.name}:{line_number}."
            )
        handles.append(match.group(1))
    return list(dict.fromkeys(handles))


def discover_programs(max_pages: int | None = None, page_size: int = 100) -> list[dict]:
    """Enumerate every API-visible program page; never tests target assets."""
    if max_pages is not None:
        max_pages = max(1, int(max_pages))
    page_size = max(1, min(int(page_size), 100))
    programs = {}
    seeded_handles = configured_program_handles()
    page = 1
    seen_page_signatures = set()
    while max_pages is None or page <= max_pages:
        query = urlencode({"page[number]": page, "page[size]": page_size})
        try:
            payload = _get_json(f"{API}?{query}")
        except HackerOneError as exc:
            # A configured URL is a targeted discovery seed, not authorization.
            # If the broad index is unavailable, try only its explicit handles
            # through the authenticated per-program API endpoint.
            if page == 1 and seeded_handles:
                seeded = []
                for handle in seeded_handles:
                    try:
                        program = fetch_program_details(handle)
                    except HackerOneError:
                        continue
                    program["discovery_source"] = "configured_hackerone_url"
                    seeded.append(program)
                if seeded:
                    return sorted(seeded, key=lambda item: item["name"].casefold())
            raise exc
        rows = payload.get("data", [])
        if not isinstance(rows, list):
            raise HackerOneError("Unexpected program list format.")
        signature = tuple(
            str((row.get("attributes") or {}).get("handle") or row.get("id") or "")
            for row in rows if isinstance(row, dict)
        )
        if signature and signature in seen_page_signatures:
            raise HackerOneError("HackerOne program pagination repeated a page; refusing an incomplete inventory.")
        if signature:
            seen_page_signatures.add(signature)
        for row in rows:
            if isinstance(row, dict):
                parsed = _program(row)
                if parsed:
                    programs[parsed["handle"]] = parsed
        links = payload.get("links") or {}
        if not rows or (not links.get("next") and len(rows) < page_size):
            break
        page += 1
        time.sleep(1.0)
    # Ensure explicitly configured programs are considered even when the broad
    # account-visible listing omits them. Details still come from the authenticated
    # HackerOne API; the public URL itself never grants eligibility or scope.
    for handle in seeded_handles:
        if handle not in programs:
            program = fetch_program_details(handle)
            program["discovery_source"] = "configured_hackerone_url"
            programs[handle] = program
    results = list(programs.values())
    results.sort(key=lambda p: p["name"].casefold())
    return results


def format_digest(programs: list[dict]) -> str:
    lines = [
        "HUNTER-350 — HACKERONE PROGRAM DISCOVERY",
        "",
        f"API-visible HackerOne programs found: {len(programs)}",
        "Inventory includes public/private records returned to this API account, including closed and non-bounty programs.",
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
            f"   Scope mode: {'open scope' if program['open_scope'] else 'defined structured scope'}",
            f"   Program: {program['url']}",
            f"   Policy: {program['policy'][:1200] or 'Open the program page to review the current policy.'}",
            "",
        ])
    if not programs:
        lines.append("The HackerOne API returned no visible program records.")
    lines.append("Reminder: low bounty thresholds do not mean a program is easy or that any issue will qualify.")
    return "\n".join(lines)


def fetch_structured_scopes(handle: str, max_pages: int | None = None) -> list[dict]:
    """Fetch every current program scope page; never infer scope from open_scope."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", handle):
        raise HackerOneError("Invalid HackerOne program handle.")
    if max_pages is not None:
        max_pages = max(1, int(max_pages))
    assets = []
    page = 1
    seen_page_signatures = set()
    while max_pages is None or page <= max_pages:
        query = urlencode({"page[number]": page, "page[size]": 100})
        payload = _get_json(f"https://api.hackerone.com/v1/hackers/programs/{handle}/structured_scopes?{query}")
        rows = payload.get("data", [])
        if not isinstance(rows, list):
            raise HackerOneError(f"Unexpected structured scope response for {handle}.")
        signature = tuple(str(row.get("id") or "") for row in rows if isinstance(row, dict))
        if signature and signature in seen_page_signatures:
            raise HackerOneError(f"Structured scope pagination repeated a page for {handle}.")
        if signature:
            seen_page_signatures.add(signature)
        assets.extend(row for row in rows if isinstance(row, dict))
        links = payload.get("links") or {}
        if not rows or (not links.get("next") and len(rows) < 100):
            break
        page += 1
        time.sleep(1.25)
    return assets
