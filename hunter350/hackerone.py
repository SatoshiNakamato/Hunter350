"""Read-only HackerOne public-program discovery through the unauthenticated public GraphQL interface.

No HackerOne username, personal API token, browser cookie, or account session is used.
Private programs are intentionally unavailable through this public-only adapter.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener

GRAPHQL_URL = "https://hackerone.com/graphql"
USER_AGENT = "Hunter-350/1.0 (read-only public program discovery)"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HackerOneError(RuntimeError):
    """Safe, bounded error from public HackerOne program retrieval."""

    def __init__(
        self,
        message: str,
        diagnostic_code: str = "public_lookup_failed",
        diagnostic_detail: str = "",
    ):
        super().__init__(message)
        self.diagnostic_code = (
            diagnostic_code
            if isinstance(diagnostic_code, str)
            and re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_code)
            else "public_lookup_failed"
        )
        self.diagnostic_detail = (
            diagnostic_detail
            if isinstance(diagnostic_detail, str)
            and re.fullmatch(r"[A-Za-z0-9_.:,;-]{1,240}", diagnostic_detail)
            else ""
        )


# Keep this selection to fields confirmed on the anonymous public Team schema.
# Guessing extra fields makes GraphQL reject the entire operation.
TEAM_QUERY = """
query Team($handle: String!) {
  team(handle: $handle) {
    handle name state submission_state offers_bounties policy
  }
}"""

# HackerOne's public scope search is offset-paginated and returns a DocumentUnion.
# The inline fragment is required to select structured-scope document fields.
SCOPES_QUERY = """
query Scopes($handle: String!, $from: Int, $size: Int) {
  team(handle: $handle) {
    structured_scopes_search(
      search_string: ""
      eligible_for_submission: null
      eligible_for_bounty: null
      from: $from
      size: $size
    ) {
      nodes {
        ... on StructuredScopeDocument {
          id identifier asset_type eligible_for_bounty
          eligible_for_submission instruction
        }
      }
      pageInfo { hasNextPage endCursor }
      total_count
    }
  }
}"""


def _graphql(query: str, variables: dict, timeout: int = 20) -> dict:
    """POST a read-only public query with bounded retries for transient outages."""
    body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    request = Request(
        GRAPHQL_URL,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    transient_http = {408, 425, 429, 500, 502, 503, 504}
    raw = None
    for attempt in range(3):
        try:
            with safe_https_opener(GRAPHQL_URL, _NoRedirect()).open(
                request, timeout=timeout
            ) as response:
                if response.status != 200:
                    raise HackerOneError(
                        f"HackerOne public GraphQL returned HTTP {response.status}.",
                        diagnostic_code=f"http_{response.status}"
                    )
                raw = response.read(2_000_000).decode("utf-8")
            break
        except HTTPError as exc:
            if exc.code in transient_http and attempt < 2:
                # Public program data is read-only. Retry gateway/rate-limit
                # failures briefly, without credentials or stale-policy fallback.
                time.sleep(min(attempt + 1, 2))
                continue
            raise HackerOneError(
                f"HackerOne public GraphQL returned HTTP {exc.code}.",
                diagnostic_code=f"http_{exc.code}"
            ) from exc
        except (URLError, TimeoutError) as exc:
            if attempt < 2:
                time.sleep(min(attempt + 1, 2))
                continue
            raise HackerOneError(
                f"HackerOne public GraphQL unavailable ({type(exc).__name__}).",
                diagnostic_code=(
                    "timeout" if isinstance(exc, TimeoutError) else "network_error"
                )
            ) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise HackerOneError(
                f"HackerOne public GraphQL returned invalid data ({type(exc).__name__}).",
                diagnostic_code="invalid_response"
            ) from exc
    if raw is None:
        raise HackerOneError(
            "HackerOne public GraphQL request did not complete.",
            diagnostic_code="request_incomplete",
        )
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HackerOneError(
            "HackerOne public GraphQL returned invalid JSON.",
            diagnostic_code="invalid_json",
        ) from exc
    if not isinstance(payload, dict):
        raise HackerOneError(
            "HackerOne public GraphQL returned a non-object response.",
            diagnostic_code="malformed_response",
        )
    if payload.get("errors"):
        raise HackerOneError(
            "HackerOne public GraphQL rejected the query.",
            diagnostic_code="graphql_rejected",
        )
    data = payload.get("data")
    if not isinstance(data, dict):
        raise HackerOneError(
            "HackerOne public GraphQL response has no data object.",
            diagnostic_code="missing_data",
        )
    return data


def _program(team: dict) -> dict:
    """Normalize the public GraphQL team object into the worker's program contract."""
    if not isinstance(team, dict):
        raise HackerOneError("HackerOne public program response has no team object.")
    handle = str(team.get("handle") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", handle):
        raise HackerOneError("HackerOne public program response has an invalid handle.")
    state = str(team.get("state") or "").lower()
    submission = str(team.get("submission_state") or "").lower()
    policy = team.get("policy")
    if not isinstance(policy, str) or not policy.strip():
        raise HackerOneError(
            f"HackerOne public program '{handle}' has no readable current policy."
        )
    return {
        "handle": handle,
        "name": str(team.get("name") or handle),
        "currency": "USD",  # Public anonymous schema does not expose a verified currency.
        "offers_bounties": team.get("offers_bounties") is True,
        "open_scope": None,  # Never infer open scope from missing public fields.
        "minimum_bounty": None,  # No verified public bounty-table amount is exposed.
        "policy": policy,
        "scope_description": "",
        "url": f"https://hackerone.com/{handle}?type=team",
        "program_state": state,
        "submission_state": submission,
        "research_eligible": state == "public_mode" and submission == "open",
        "discovery_source": "public_hackerone_graphql",
    }


def fetch_program_details(handle: str) -> dict:
    """Fetch current public policy and program state; fail closed on incomplete data."""
    normalized = str(handle or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", normalized):
        raise HackerOneError("Invalid HackerOne program handle.")
    data = _graphql(TEAM_QUERY, {"handle": normalized})
    team = data.get("team")
    if not isinstance(team, dict):
        raise HackerOneError(
            f"HackerOne program '{normalized}' is not publicly readable."
        )
    program = _program(team)
    if program["handle"] != normalized:
        raise HackerOneError("HackerOne returned a mismatched public program.")
    return program


def configured_program_handles(path: str | Path | None = None) -> list[str]:
    """Read explicit canonical public HackerOne program URLs and deduplicate handles."""
    source = Path(path) if path is not None else (
        Path(__file__).resolve().parent.parent
        / "config" / "hackerone_program_urls.txt"
    )
    if not source.exists():
        return []
    handles = []
    for line_number, raw in enumerate(
        source.read_text(encoding="utf-8").splitlines(), 1
    ):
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
                f"Invalid HackerOne public program URL seed at "
                f"{source.name}:{line_number}."
            )
        handles.append(match.group(1))
    deduplicated = {handle.casefold(): handle for handle in handles}
    return sorted(deduplicated.values(), key=str.casefold)


def discover_programs(
    max_pages: int | None = None, page_size: int = 100
) -> list[dict]:
    """Load configured public program seeds; no authenticated account index is used."""
    del max_pages, page_size  # Retained for call compatibility; public seeds are finite.
    handles = configured_program_handles()
    programs = {}
    failures = []
    for handle in handles:
        try:
            program = fetch_program_details(handle)
        except HackerOneError as exc:
            # Keep diagnostics to fixed codes and configured handles; never log
            # remote response bodies, headers, or arbitrary exception strings.
            code = getattr(exc, "diagnostic_code", "public_lookup_failed")
            if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_]{1,48}", code):
                code = "public_lookup_failed"
            failures.append((handle, code))
            print(
                f"HackerOne public discovery: seed=@{handle}; status=FAILED; "
                f"reason={code}; continuing with remaining seeds.",
                flush=True,
            )
            continue
        programs[program["handle"].casefold()] = program
    if handles and not programs:
        failed = ";".join(f"{handle}:{code}" for handle, code in failures)
        raise HackerOneError(
            "Unable to retrieve any configured public HackerOne programs "
            f"(failed: {failed}).",
            diagnostic_code="all_programs_unavailable",
            diagnostic_detail=failed,
        )
    return sorted(programs.values(), key=lambda row: row["handle"].casefold())


def format_digest(programs: list[dict]) -> str:
    lines = [
        "HUNTER-350 — HACKERONE PUBLIC PROGRAM DISCOVERY",
        "",
        f"Configured public programs retrieved: {len(programs)}",
        "Discovery uses HackerOne's public unauthenticated GraphQL interface.",
        "No HackerOne username, API token, cookie, or account session is used.",
        "",
        "DISCOVERY ONLY: no target was scanned, no account was accessed, and no report was submitted.",
        "Before any testing, verify the current program policy, structured scope, exclusions, safe-harbor terms, and applicable restrictions.",
        "",
    ]
    for index, program in enumerate(programs, 1):
        minimum = program["minimum_bounty"]
        bounty_text = (
            f'{program["currency"]} {minimum:g}'
            if minimum is not None else "NOT DISCLOSED"
        )
        lines.extend([
            f'{index}. {program["name"]} (@{program["handle"]})',
            f"   Minimum bounty: {bounty_text}",
            f'   Offers bounty: {"yes" if program["offers_bounties"] else "not confirmed"}',
            f'   Scope mode: {"open scope" if program["open_scope"] is True else "structured scope; open-scope status not inferred"}',
            f'   Program: {program["url"]}',
            f'   Policy: {program["policy"][:1200]}',
            "",
        ])
    if not programs:
        lines.append("No public HackerOne program URLs are configured.")
    return "\n".join(lines)


def fetch_structured_scopes(
    handle: str, max_pages: int | None = None
) -> list[dict]:
    """Fetch every public structured scope using HackerOne's offset-paginated search."""
    normalized_handle = str(handle or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", normalized_handle):
        raise HackerOneError("Invalid HackerOne program handle.")
    if max_pages is not None:
        max_pages = max(1, int(max_pages))

    page_size = 100
    offset = 0
    page = 0
    expected_total = None
    assets_by_id = {}
    while True:
        data = _graphql(
            SCOPES_QUERY,
            {"handle": normalized_handle, "from": offset, "size": page_size},
        )
        team = data.get("team")
        connection = (
            team.get("structured_scopes_search")
            if isinstance(team, dict) else None
        )
        if not isinstance(connection, dict):
            raise HackerOneError(
                f"HackerOne public scope response is incomplete for '{normalized_handle}'."
            )
        nodes = connection.get("nodes")
        page_info = connection.get("pageInfo")
        total_count = connection.get("total_count")
        if (
            not isinstance(nodes, list)
            or not isinstance(page_info, dict)
            or not isinstance(page_info.get("hasNextPage"), bool)
            or isinstance(total_count, bool)
            or not isinstance(total_count, int)
            or total_count < 0
        ):
            raise HackerOneError(
                f"HackerOne public scope page is malformed for '{normalized_handle}'."
            )
        if expected_total is None:
            expected_total = total_count
        elif total_count != expected_total:
            raise HackerOneError(
                f"HackerOne public scope count changed during pagination for '{normalized_handle}'."
            )

        for node in nodes:
            if not isinstance(node, dict):
                raise HackerOneError(
                    f"HackerOne public scope contains a malformed asset for '{normalized_handle}'."
                )
            asset_id = str(node.get("id") or "").strip()
            identifier = node.get("identifier")
            asset_type = node.get("asset_type")
            eligible_bounty = node.get("eligible_for_bounty")
            eligible_submission = node.get("eligible_for_submission")
            if (
                not asset_id
                or not isinstance(identifier, str)
                or not identifier.strip()
                or not isinstance(asset_type, str)
                or not asset_type.strip()
                or not isinstance(eligible_bounty, bool)
                or not isinstance(eligible_submission, bool)
            ):
                raise HackerOneError(
                    f"HackerOne public scope asset is missing required fields for '{normalized_handle}'."
                )
            normalized = {
                "id": asset_id,
                "attributes": {
                    "asset_type": asset_type,
                    "asset_identifier": identifier,
                    "instruction": node.get("instruction") or "",
                    "eligible_for_bounty": eligible_bounty,
                    "eligible_for_submission": eligible_submission,
                    # The public search document does not expose max_severity.
                    "max_severity": "unknown",
                    "reference": asset_id,
                },
            }
            previous = assets_by_id.get(asset_id)
            if previous is not None and previous != normalized:
                raise HackerOneError(
                    f"HackerOne public scope returned conflicting duplicate asset IDs for '{normalized_handle}'."
                )
            assets_by_id[asset_id] = normalized

        has_next = page_info["hasNextPage"]
        if not has_next:
            if len(assets_by_id) != expected_total:
                raise HackerOneError(
                    f"HackerOne public scope pagination ended early for '{normalized_handle}'."
                )
            return list(assets_by_id.values())

        if not nodes:
            raise HackerOneError(
                f"HackerOne public scope pagination made no progress for '{normalized_handle}'."
            )
        if max_pages is not None and page + 1 >= max_pages:
            raise HackerOneError(
                f"HackerOne public scope page limit reached before completion for '{normalized_handle}'."
            )
        offset += page_size
        page += 1
        time.sleep(0.25)
