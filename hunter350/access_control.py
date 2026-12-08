"""Read-only cross-organization access check using only researcher-owned test data."""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

from .findings import report_candidate

API_ROOT = "https://api.hookdeck.com/2026-09-01/requests/"
REQUEST_ID_RE = re.compile(r"^req_[A-Za-z0-9]+$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class ProbeResult:
    status: int
    outcome: str


def _get_status(api_key: str, request_id: str, timeout: int) -> int:
    request = urllib.request.Request(
        API_ROOT + request_id,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": "Hunter-350/0.2 authorized-access-control-check",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def run_owned_org_check(timeout: int = 12) -> ProbeResult | None:
    """Verify a request in Org A, then test only that exact ID with Org B credentials.

    Both API keys must belong to organizations controlled by the researcher and
    every account used must be enrolled. The request must contain synthetic data.
    Response bodies are deliberately never read or stored.
    """
    key_a = os.getenv("HUNTER_ORG_A_API_KEY", "").strip()
    key_b = os.getenv("HUNTER_ORG_B_API_KEY", "").strip()
    request_id = os.getenv("HUNTER_ORG_A_REQUEST_ID", "").strip()

    if not any((key_a, key_b, request_id)):
        return None
    if not all((key_a, key_b, request_id)):
        raise RuntimeError(
            "Cross-org check needs HUNTER_ORG_A_API_KEY, HUNTER_ORG_B_API_KEY "
            "and HUNTER_ORG_A_REQUEST_ID together."
        )
    if key_a == key_b:
        raise RuntimeError("Org A and Org B API keys must be different.")
    if not REQUEST_ID_RE.fullmatch(request_id):
        raise RuntimeError("Request ID must be an exact Hookdeck req_ identifier.")

    owner_status = _get_status(key_a, request_id, timeout)
    if owner_status != 200:
        raise RuntimeError(
            f"Org A could not verify its own synthetic request (HTTP {owner_status}); "
            "cross-org check skipped."
        )

    other_status = _get_status(key_b, request_id, timeout)
    if other_status == 200:
        report_candidate(
            title="Potential cross-organization request data access",
            target="api.hookdeck.com",
            description=(
                "A request ID verified as belonging to the researcher's Org A "
                "returned HTTP 200 when queried using the researcher's separate "
                "Org B API key. Only the exact researcher-created synthetic request "
                "was queried; the response body was not read or retained."
            ),
            evidence=(
                f"Org A owner verification: HTTP {owner_status}; "
                f"Org B cross-org request: HTTP {other_status}; "
                f"resource ID: {request_id}. Response body intentionally not collected."
            ),
            confidence="high",
            poc_steps=(
                "1. Create a synthetic request in enrolled test Organization A. "
                "2. Confirm GET /2026-09-01/requests/{request_id} returns HTTP 200 "
                "with Org A's API key. 3. Repeat the same GET for that exact ID "
                "using the separate API key from enrolled test Organization B. "
                "4. Compare status codes. Do not inspect or retrieve any other data."
            ),
        )
        return ProbeResult(other_status, "potential_cross_org_access")

    if other_status in (401, 403, 404):
        return ProbeResult(other_status, "access_denied_or_not_found")
    return ProbeResult(other_status, "inconclusive_http_status")
