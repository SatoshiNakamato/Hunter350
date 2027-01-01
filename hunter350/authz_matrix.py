"""Generic read-only cross-identity request diffing (authz-matrix style).

Replays ONE caller-supplied, read-only request as anonymous, Account A and
Account B (researcher-owned bearer tokens from the environment, or — with
program_handle — the operator-enrolled, server-verified SSO cookie sessions
scoped to the exact URL) and reports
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
    try:
        chunks: list[bytes] = []
        total = 0
        while hasattr(response, "read") and total <= MAX_BODY_BYTES:
            piece = response.read(min(8192, MAX_BODY_BYTES + 1 - total))
            if isinstance(piece, str):
                piece = piece.encode("utf-8", errors="replace")
            elif not isinstance(piece, bytes):
                piece = bytes(piece or b"")
            if not piece:
                break
            chunks.append(piece)
            total += len(piece)
        truncated = total > MAX_BODY_BYTES
        body = b"".join(chunks)[:MAX_BODY_BYTES]
        if not truncated:
            # http.client.read(amt) silently short-reads at premature EOF (a
            # dropped connection with an unfulfilled Content-Length), leaving
            # a positive remaining length: that capture is a partial body,
            # not complete evidence. Chunked premature EOF raises
            # IncompleteRead instead and lands in the except below. HEAD and
            # no-body statuses report length 0; close-delimited bodies report
            # None, where EOF is authoritative.
            remaining = getattr(response, "length", None)
            if isinstance(remaining, int) and remaining > 0:
                raise ValueError("incomplete body at EOF")
        content_type = str(
            (getattr(response, "headers", None) or {}).get("Content-Type", "") or ""
        )
    except Exception:  # noqa: BLE001 - transport boundary; a mid-body drop must not abort the diff
        # Empty hash: divergence checks require a truthy hash, so an unreadable
        # or partial body can never manufacture a false body-divergence.
        return {
            "body_sha256": "",
            "body_length": 0,
            "body_truncated": False,
            "excerpt": "",
            "content_type": "",
            "capture_error": "BODY_READ_FAILED",
        }
    truncated = total > MAX_BODY_BYTES
    text = body.decode("utf-8", errors="replace")
    return {
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_length": len(body),
        "body_truncated": truncated,
        "excerpt": _redact(text[:EXCERPT_CHARS], secrets),
        "content_type": _redact(content_type, secrets),
    }


def diff_identities(
    url: str,
    *,
    allowed_hosts: list[str],
    token_a: str = "",
    token_b: str = "",
    method: str = "GET",
    timeout: int = 30,
    program_handle: str = "",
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
    transport = "bearer"
    cookies = {"account_a": "", "account_b": ""}
    if not (tokens["account_a"] and tokens["account_b"]):
        # SSO-cookie transport: the enrolled operator identities are
        # server-verified browser sessions (the hCaptcha dashboard issues no
        # account bearer token). Cookies load only when both slots are
        # verified, fresh, distinct, and scoped to this exact URL
        # (fail-closed inside load_program_session_cookies). Transports are
        # never mixed across accounts: a partial bearer pair blocks SSO use.
        handle = (program_handle or "").strip()
        if handle and not (tokens["account_a"] or tokens["account_b"]):
            try:
                from .account_access import (
                    ensure_sso_sessions_verified,
                    load_program_session_cookies,
                )

                # Server-verify (or re-verify stale) enrolled sessions first:
                # cookies load only for fresh, distinct, verified identities.
                # On the secret-file enrollment path this also imports any
                # operator-mounted storage states before judging readiness.
                if ensure_sso_sessions_verified(handle):
                    cookie_a, cookie_b = load_program_session_cookies(handle, clean_url)
                else:
                    cookie_a, cookie_b = "", ""
            except Exception:  # noqa: BLE001 - fail-closed external boundary
                cookie_a, cookie_b = "", ""
            if cookie_a and cookie_b and cookie_a != cookie_b:
                cookies = {"account_a": cookie_a, "account_b": cookie_b}
                transport = "sso_cookie"
    if transport == "bearer" and not (tokens["account_a"] and tokens["account_b"]):
        return {
            "status": "NO_IDENTITIES_CONFIGURED",
            "error": "both researcher-owned account tokens (or verified SSO sessions via program_handle) are required",
        }

    if transport == "sso_cookie":
        identities = [
            ("anonymous", {}),
            ("account_a", {"Cookie": cookies["account_a"]}),
            ("account_b", {"Cookie": cookies["account_b"]}),
        ]
        secrets = [cookies["account_a"], cookies["account_b"]]
        # Redact every individual cookie pair and bare value too: a server
        # echoing one pair (or one value) must not leak it via captures.
        for header in (cookies["account_a"], cookies["account_b"]):
            for part in header.split(";"):
                part = part.strip()
                if not part:
                    continue
                secrets.append(part)
                if "=" in part:
                    secrets.append(part.split("=", 1)[1].strip())
    else:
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
    if hash_a and hash_b and hash_a != hash_b:
        divergences.append({"kind": "body_divergence_account_a_vs_b"})
    hash_anon = captures.get("anonymous", {}).get("body_sha256")
    if hash_anon and hash_a and hash_anon == hash_a and statuses.get("anonymous") == 200:
        divergences.append({"kind": "anonymous_receives_account_a_body"})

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
        "identity_transport": transport,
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
    parser.add_argument("--program-handle", default="",
                        help="Program handle whose server-verified SSO sessions (A/B cookies) supply identities when no bearer tokens are configured")
    args = parser.parse_args(argv)
    result = diff_identities(
        args.url, allowed_hosts=args.host, method=args.method, timeout=args.timeout,
        program_handle=args.program_handle,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") == "DIFFED" else 2


if __name__ == "__main__":
    sys.exit(main())
