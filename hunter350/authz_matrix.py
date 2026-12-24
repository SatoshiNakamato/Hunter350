"""Generic read-only cross-identity request diffing (authz-matrix style).

Replays ONE caller-supplied, read-only request as anonymous, Account A and
Account B (researcher-owned bearer tokens from the environment) and reports
response divergences as hypothesis-grade observations. The three
*_statuses lists match the typed fields in class_proof_contracts so a
caller can feed candidate evidence; proof decisions stay with the
synthetic-resource validation engine and the evidence pipeline.

Fail-closed by construction: HTTPS only, default port, no user info, no
redirect following (Authorization is never forwarded), GET/HEAD only, the
host must be explicitly allowlisted, tokens are redacted from all captured
output, and identifiers are never enumerated or fuzzed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from .safe_http import safe_https_opener

ALLOWED_METHODS = {"GET", "HEAD"}
MAX_BODY_BYTES = 65536
EXCERPT_CHARS = 400

IDENTITY_TOKEN_ENV = {
    "account_a": "H350_ACCOUNT_A_TOKEN",
    "account_b": "H350_ACCOUNT_B_TOKEN",
}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _validate_target(url: str, allowed_hosts: list[str]) -> tuple[str, str]:
    """Return (clean_url, host) or raise ValueError when the target is not safe."""
    parts = urlsplit((url or "").strip())
    if parts.scheme != "https":
        raise ValueError("BLOCKED_URL_SCHEME")
    if parts.username or parts.password:
        raise ValueError("BLOCKED_URL_USERINFO")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("BLOCKED_URL_HOST")
    if parts.port not in (None, 443):
        raise ValueError("BLOCKED_URL_PORT")
    allow = {str(row).strip().lower().lstrip(".") for row in allowed_hosts if str(row).strip()}
    if host not in allow:
        raise ValueError("BLOCKED_URL_NOT_ALLOWLISTED")
    clean = parts._replace(fragment="").geturl()
    return clean, host


def _redact(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def _capture(response, secrets: list[str]) -> dict:
    body = response.read(MAX_BODY_BYTES + 1) if hasattr(response, "read") else b""
    if not isinstance(body, bytes):
        body = bytes(body or b"")
    truncated = len(body) > MAX_BODY_BYTES
    body = body[:MAX_BODY_BYTES]
    text = body.decode("utf-8", errors="replace")
    return {
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_length": len(body),
        "body_truncated": truncated,
        "excerpt": _redact(text, secrets)[:EXCERPT_CHARS],
        "content_type": _redact(
            str(getattr(response, "headers", {}).get("Content-Type", "") or ""), secrets
        ),
    }


def diff_identities(
    url: str,
    *,
    allowed_hosts: list[str],
    token_a: str = "",
    token_b: str = "",
    method: str = "GET",
    timeout: int = 30,
) -> dict:
    """Replay one read-only request per identity and report divergences."""
    request_method = (method or "GET").strip().upper()
    if request_method not in ALLOWED_METHODS:
        return {"status": "BLOCKED_METHOD", "error": "only GET/HEAD are replayed"}
    try:
        clean_url, _host = _validate_target(url, allowed_hosts)
    except ValueError as exc:
        return {"status": "BLOCKED_URL", "error": str(exc)}

    tokens = {
        "account_a": (token_a or os.getenv(IDENTITY_TOKEN_ENV["account_a"], "")).strip(),
        "account_b": (token_b or os.getenv(IDENTITY_TOKEN_ENV["account_b"], "")).strip(),
    }
    if not (tokens["account_a"] and tokens["account_b"]):
        return {
            "status": "NO_IDENTITIES_CONFIGURED",
            "error": "both researcher-owned account tokens are required",
        }
    if tokens["account_a"] == tokens["account_b"]:
        return {
            "status": "IDENTICAL_IDENTITIES",
            "error": "account_a and account_b tokens must be distinct",
        }

    identities = [
        ("anonymous", {}),
        ("account_a", {"Authorization": "Bearer " + tokens["account_a"]}),
        ("account_b", {"Authorization": "Bearer " + tokens["account_b"]}),
    ]
    secrets = [tokens["account_a"], tokens["account_b"]]
    statuses: dict[str, int] = {}
    captures: dict[str, dict] = {}
    attempted = []
    for name, headers in identities:
        request = Request(clean_url, headers=headers, method=request_method)
        try:
            with safe_https_opener(request.full_url, _NoRedirect()).open(
                request, timeout=timeout
            ) as response:
                status = int(getattr(response, "status", 200) or 200)
                capture = _capture(response, secrets)
        except HTTPError as exc:
            with exc:
                status = int(exc.code)
                capture = _capture(exc, secrets)
        except Exception as exc:  # noqa: BLE001 - transport boundary; report, never crash
            statuses[name] = -1
            captures[name] = {"error": _redact(f"{type(exc).__name__}: {exc}", secrets)[:200]}
            attempted.append(name)
            continue
        statuses[name] = status
        captures[name] = capture
        attempted.append(name)

    divergences = []
    if len(set(statuses.values())) > 1:
        divergences.append({"kind": "status_divergence", "statuses": dict(statuses)})
    hash_a = captures.get("account_a", {}).get("body_sha256")
    hash_b = captures.get("account_b", {}).get("body_sha256")
    if (
        request_method != "HEAD"
        and 200 <= statuses.get("account_a", 0) < 300
        and 200 <= statuses.get("account_b", 0) < 300
        and hash_a
        and hash_b
        and hash_a != hash_b
    ):
        divergences.append({"kind": "body_divergence_account_a_vs_b"})
    hash_anon = captures.get("anonymous", {}).get("body_sha256")
    anon_len = int(captures.get("anonymous", {}).get("body_length") or 0)
    if (
        request_method != "HEAD"
        and 200 <= statuses.get("anonymous", 0) < 300
        and anon_len > 0
        and hash_anon
    ):
        if 200 <= statuses.get("account_a", 0) < 300 and hash_anon == hash_a:
            divergences.append({"kind": "anonymous_receives_account_a_body"})
        if 200 <= statuses.get("account_b", 0) < 300 and hash_anon == hash_b:
            divergences.append({"kind": "anonymous_receives_account_b_body"})

    candidate_class = "none"
    if any(row["kind"] == "body_divergence_account_a_vs_b" for row in divergences):
        candidate_class = "idor_or_exposure"
    elif divergences:
        candidate_class = "authorization"

    return {
        "status": "DIFFED",
        "hypothesis_only": True,
        "read_only": True,
        "third_party_data_requested": False,
        "tokens_exposed": False,
        "url": clean_url,
        "method": request_method,
        "identities_attempted": attempted,
        "statuses_by_identity": statuses,
        "anonymous_statuses": [statuses.get("anonymous", -1)],
        "account_a_statuses": [statuses.get("account_a", -1)],
        "account_b_owner_statuses": [statuses.get("account_b", -1)],
        "body_sha256_by_identity": {
            name: row.get("body_sha256", "") for name, row in captures.items()
        },
        "captures": captures,
        "divergences": divergences,
        "candidate_class": candidate_class,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay one read-only request as anonymous/Account A/Account B and diff the responses."
    )
    parser.add_argument("--url", required=True, help="HTTPS request URL (no identifiers are enumerated)")
    parser.add_argument("--host", action="append", required=True,
                        help="Allowlisted host (repeatable; the URL host must match one)")
    parser.add_argument("--method", default="GET", help="GET or HEAD")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args(argv)
    result = diff_identities(
        args.url, allowed_hosts=args.host, method=args.method, timeout=args.timeout
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") == "DIFFED" else 2


if __name__ == "__main__":
    sys.exit(main())
