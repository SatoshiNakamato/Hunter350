"""Cross-identity read-only diffing (authz-matrix) fail-closed behavior."""
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from hunter350 import authz_matrix

TOKEN_A = "token-aaa-111"
TOKEN_B = "token-bbb-222"
ENV_TOKENS = {"H350_ACCOUNT_A_TOKEN": TOKEN_A, "H350_ACCOUNT_B_TOKEN": TOKEN_B}


class _FlakyBody(io.BytesIO):
    """Body stream that fails mid-read, like a dropped connection."""

    def read(self, size=-1):
        raise ConnectionResetError("connection reset by peer mid-body")


class _Resp:
    def __init__(self, status, body, content_type="application/json"):
        self.status = status
        self._body = body
        self._pos = 0
        self.headers = {"Content-Type": content_type}

    def __enter__(self): return self

    def __exit__(self, *_args): return False

    def read(self, size=-1):
        if size == -1:
            chunk = self._body[self._pos:]
        else:
            chunk = self._body[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk


class _PartialResp(_Resp):
    """Short body at EOF with bytes still owed, like http.client after a
    premature close against an unfulfilled Content-Length."""

    def __init__(self, status, body, remaining):
        super().__init__(status, body)
        self.length = remaining


def _opener(dispatch):
    opener = Mock()
    opener.open.side_effect = lambda request, timeout=None: dispatch(request)
    return opener


def _dispatch_by_identity(anon, a_resp, b_resp):
    seen_headers = {}

    def dispatch(request):
        auth = request.get_header("Authorization") or ""
        if not auth:
            seen_headers["anonymous"] = dict(request.header_items())
            return anon(request)
        if auth == "Bearer " + TOKEN_A:
            seen_headers["account_a"] = {"Authorization": auth}
            return a_resp(request)
        seen_headers["account_b"] = {"Authorization": auth}
        return b_resp(request)

    dispatch.seen_headers = seen_headers
    return dispatch


class AuthzMatrixTests(unittest.TestCase):
    def test_body_divergence_between_accounts_is_reported(self):
        dispatch = _dispatch_by_identity(
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"denied"))
            ),
            lambda request: _Resp(200, b'{"invoice":"mine-a"}'),
            lambda request: _Resp(200, b'{"invoice":"leaked-from-b"}'),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/api/invoices/1", allowed_hosts=["app.target.test"]
            )
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["anonymous_statuses"], [401])
        self.assertEqual(result["account_a_statuses"], [200])
        self.assertEqual(result["account_b_owner_statuses"], [200])
        kinds = {row["kind"] for row in result["divergences"]}
        self.assertIn("status_divergence", kinds)
        self.assertIn("body_divergence_account_a_vs_b", kinds)
        self.assertEqual(result["candidate_class"], "idor_or_exposure")
        self.assertTrue(result["hypothesis_only"])
        self.assertTrue(result["read_only"])
        self.assertFalse(result["third_party_data_requested"])

    def test_tokens_are_never_present_in_output(self):
        dispatch = _dispatch_by_identity(
            lambda request: _Resp(200, b'{"echo":"' + TOKEN_A.encode() + b'"}'),
            lambda request: _Resp(200, TOKEN_B.encode()),
            lambda request: _Resp(200, b"same"),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/api/me", allowed_hosts=["app.target.test"]
            )
        serialized = json.dumps(result)
        self.assertNotIn(TOKEN_A, serialized)
        self.assertNotIn(TOKEN_B, serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_fail_closed_url_and_method_rules(self):
        with patch.dict(os.environ, ENV_TOKENS):
            blocked = authz_matrix.diff_identities(
                "http://app.target.test/x", allowed_hosts=["app.target.test"]
            )
            self.assertEqual(blocked["status"], "BLOCKED_URL")
            blocked = authz_matrix.diff_identities(
                "https://evil.test/x", allowed_hosts=["app.target.test"]
            )
            self.assertEqual(blocked["status"], "BLOCKED_URL")
            self.assertEqual(blocked["error"], "BLOCKED_URL_NOT_ALLOWLISTED")
            blocked = authz_matrix.diff_identities(
                "https://app.target.test:8443/x", allowed_hosts=["app.target.test"]
            )
            self.assertEqual(blocked["error"], "BLOCKED_URL_PORT")
            blocked = authz_matrix.diff_identities(
                "https://app.target.test/x",
                allowed_hosts=["app.target.test"], method="POST",
            )
            self.assertEqual(blocked["status"], "BLOCKED_METHOD")

    def test_requires_both_researcher_owned_tokens(self):
        with patch.dict(os.environ, {
            "H350_ACCOUNT_A_TOKEN": "", "H350_ACCOUNT_B_TOKEN": "",
        }):
            result = authz_matrix.diff_identities(
                "https://app.target.test/x", allowed_hosts=["app.target.test"]
            )
        self.assertEqual(result["status"], "NO_IDENTITIES_CONFIGURED")

    def test_anonymous_row_never_carries_authorization(self):
        dispatch = _dispatch_by_identity(
            lambda request: _Resp(200, b"public"),
            lambda request: _Resp(200, b"a"),
            lambda request: _Resp(200, b"b"),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            authz_matrix.diff_identities(
                "https://app.target.test/x", allowed_hosts=["app.target.test"]
            )
        self.assertNotIn("Authorization", dispatch.seen_headers["anonymous"])
        self.assertEqual(
            dispatch.seen_headers["account_a"]["Authorization"], "Bearer " + TOKEN_A
        )

    def test_http_error_with_unreadable_body_still_diffs_all_identities(self):
        # Regression: an HTTPError body that fails mid-read (dropped
        # connection) previously escaped diff_identities entirely, aborting
        # the remaining identities instead of reporting a structured capture.
        dispatch = _dispatch_by_identity(
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 500, "Server Error", {}, _FlakyBody(b"partial"))
            ),
            lambda request: _Resp(200, b'{"invoice":"mine"}'),
            lambda request: _Resp(200, b'{"invoice":"mine"}'),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/api/invoices/1", allowed_hosts=["app.target.test"]
            )
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["identities_attempted"], ["anonymous", "account_a", "account_b"])
        self.assertEqual(result["anonymous_statuses"], [500])
        anonymous = result["captures"]["anonymous"]
        self.assertEqual(anonymous["capture_error"], "BODY_READ_FAILED")
        self.assertEqual(anonymous["body_sha256"], "")
        # Identical A/B bodies: the unreadable anonymous body must not
        # manufacture a body-divergence / IDOR hypothesis.
        self.assertEqual(result["candidate_class"], "authorization")

    def test_failed_account_capture_cannot_manufacture_idor_candidate(self):
        # A failed A capture (empty hash) must be excluded from body
        # comparison: B's successful body alone can never yield a
        # body-divergence / IDOR hypothesis.
        dispatch = _dispatch_by_identity(
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"denied"))
            ),
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 403, "Forbidden", {}, _FlakyBody(b"partial"))
            ),
            lambda request: _Resp(200, b'{"invoice":"theirs"}'),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/api/invoices/1", allowed_hosts=["app.target.test"]
            )
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["identities_attempted"], ["anonymous", "account_a", "account_b"])
        kinds = [row["kind"] for row in result["divergences"]]
        self.assertNotIn("body_divergence_account_a_vs_b", kinds)
        self.assertEqual(result["candidate_class"], "authorization")
        self.assertEqual(result["captures"]["account_a"]["capture_error"], "BODY_READ_FAILED")
        self.assertEqual(result["captures"]["account_a"]["body_sha256"], "")
        self.assertNotIn(TOKEN_A, json.dumps(result))
        self.assertNotIn(TOKEN_B, json.dumps(result))

    def test_successful_empty_body_is_distinguishable_from_failed_capture(self):
        import hashlib

        dispatch = _dispatch_by_identity(
            lambda request: _Resp(200, b""),
            lambda request: _Resp(200, b""),
            lambda request: _Resp(200, b""),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/x", allowed_hosts=["app.target.test"]
            )
        empty_hash = hashlib.sha256(b"").hexdigest()
        for name in ("anonymous", "account_a", "account_b"):
            capture = result["captures"][name]
            self.assertEqual(capture["body_sha256"], empty_hash)
            self.assertNotIn("capture_error", capture)

    def test_incomplete_content_length_body_is_failed_capture_not_evidence(self):
        # http.client.read(amt) silently short-reads at premature EOF with a
        # positive remaining length. The partial body must be discarded as a
        # failed capture, never hashed as complete evidence or diffed.
        dispatch = _dispatch_by_identity(
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"denied"))
            ),
            lambda request: _PartialResp(200, b'{"invoice":"mine","trunc', remaining=730),
            lambda request: _Resp(200, b'{"invoice":"mine","truncated-tail"}'),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/api/invoices/1", allowed_hosts=["app.target.test"]
            )
        self.assertEqual(result["captures"]["account_a"]["capture_error"], "BODY_READ_FAILED")
        self.assertEqual(result["captures"]["account_a"]["body_sha256"], "")
        kinds = [row["kind"] for row in result["divergences"]]
        self.assertNotIn("body_divergence_account_a_vs_b", kinds)
        self.assertNotEqual(result["candidate_class"], "idor_or_exposure")

    def test_cli_prints_json_and_signals_blocked_runs(self):
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener",
                   return_value=_opener(_dispatch_by_identity(
                       lambda request: _Resp(404, b"no"),
                       lambda request: _Resp(200, b"a"),
                       lambda request: _Resp(200, b"a"),
                   ))):
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = authz_matrix.main([
                    "--url", "https://app.target.test/x", "--host", "app.target.test",
                ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(buffer.getvalue())["status"], "DIFFED")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = authz_matrix.main([
                "--url", "https://evil.test/x", "--host", "app.target.test",
            ])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()


COOKIE_A = "session=aaa-cookie-value-111"
COOKIE_B = "session=bbb-cookie-value-222"


def _dispatch_by_cookie(anon, a_resp, b_resp):
    seen_headers = {}

    def dispatch(request):
        cookie = request.get_header("Cookie") or ""
        auth = request.get_header("Authorization") or ""
        if not cookie:
            seen_headers["anonymous"] = dict(request.header_items())
            return anon(request)
        seen_headers["account_a" if cookie == COOKIE_A else "account_b"] = {
            "Cookie": cookie, "Authorization": auth}
        return a_resp(request) if cookie == COOKIE_A else b_resp(request)

    dispatch.seen_headers = seen_headers
    return dispatch


class AuthzMatrixSsoCookieTransportTests(unittest.TestCase):
    """The enrolled operator identities are SSO cookie sessions, not bearer
    tokens (hCaptcha dashboard issues no account bearer token). The matrix
    must be able to drive verified SSO cookies through the same fail-closed,
    read-only diff, without ever mixing transports across accounts."""

    def test_sso_cookie_transport_diffs_and_redacts(self):
        dispatch = _dispatch_by_cookie(
            lambda request: (_ for _ in ()).throw(
                HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b"denied"))
            ),
            lambda request: _Resp(200, b'{"site":"mine-a"}'),
            lambda request: _Resp(200, b'{"site":"owned-by-b"}'),
        )
        with patch.dict(os.environ, {"H350_ACCOUNT_A_TOKEN": "", "H350_ACCOUNT_B_TOKEN": ""}), \
             patch("hunter350.account_access.ensure_sso_sessions_verified",
                   return_value=True) as ensure, \
             patch("hunter350.account_access.load_program_session_cookies",
                   return_value=(COOKIE_A, COOKIE_B)) as loader, \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://dashboard.hcaptcha.com/api/sites",
                allowed_hosts=["dashboard.hcaptcha.com"], program_handle="hcaptcha")
        ensure.assert_called_once_with("hcaptcha")
        loader.assert_called_once_with("hcaptcha", "https://dashboard.hcaptcha.com/api/sites")
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["identity_transport"], "sso_cookie")
        self.assertEqual(result["candidate_class"], "idor_or_exposure")
        self.assertEqual(dispatch.seen_headers["account_a"]["Cookie"], COOKIE_A)
        self.assertEqual(dispatch.seen_headers["account_a"]["Authorization"], "")
        self.assertNotIn("Authorization", dispatch.seen_headers["anonymous"])
        self.assertNotIn("Cookie", dispatch.seen_headers["anonymous"])
        serialized = json.dumps(result)
        self.assertNotIn(COOKIE_A, serialized)
        self.assertNotIn(COOKIE_B, serialized)

    def test_sso_cookie_transport_fails_closed_when_sessions_not_ready(self):
        opener = _opener(lambda request: _Resp(200, b"should-not-run"))
        with patch.dict(os.environ, {"H350_ACCOUNT_A_TOKEN": "", "H350_ACCOUNT_B_TOKEN": ""}), \
             patch("hunter350.account_access.ensure_sso_sessions_verified",
                   return_value=False), \
             patch("hunter350.account_access.load_program_session_cookies",
                   return_value=(COOKIE_A, COOKIE_B)) as loader, \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=opener):
            result = authz_matrix.diff_identities(
                "https://dashboard.hcaptcha.com/api/sites",
                allowed_hosts=["dashboard.hcaptcha.com"], program_handle="hcaptcha")
        self.assertEqual(result["status"], "NO_IDENTITIES_CONFIGURED")
        loader.assert_not_called()  # unverified/stale sessions never reach cookie loading
        opener.open.assert_not_called()

    def test_partial_bearer_never_mixes_with_sso_cookies(self):
        opener = _opener(lambda request: _Resp(200, b"should-not-run"))
        with patch.dict(os.environ, {"H350_ACCOUNT_A_TOKEN": TOKEN_A, "H350_ACCOUNT_B_TOKEN": ""}), \
             patch("hunter350.account_access.ensure_sso_sessions_verified",
                   return_value=True) as ensure, \
             patch("hunter350.account_access.load_program_session_cookies",
                   return_value=(COOKIE_A, COOKIE_B)) as loader, \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=opener):
            result = authz_matrix.diff_identities(
                "https://dashboard.hcaptcha.com/api/sites",
                allowed_hosts=["dashboard.hcaptcha.com"], program_handle="hcaptcha")
        self.assertEqual(result["status"], "NO_IDENTITIES_CONFIGURED")
        ensure.assert_not_called()  # partial bearer blocks SSO before any session access
        loader.assert_not_called()
        opener.open.assert_not_called()

    def test_sso_cookie_single_pair_echo_is_redacted(self):
        cookie_a = "session=aaa-cookie-value-111; theme=dark-a"
        cookie_b = "session=bbb-cookie-value-222; theme=dark-b"

        def dispatch(request):
            cookie = request.get_header("Cookie") or ""
            if cookie == cookie_a:
                return _Resp(200, b"echo theme=dark-a bare aaa-cookie-value-111")
            if cookie == cookie_b:
                return _Resp(200, b"echo theme=dark-b bare bbb-cookie-value-222")
            return _Resp(401, b"denied")

        with patch.dict(os.environ, {"H350_ACCOUNT_A_TOKEN": "", "H350_ACCOUNT_B_TOKEN": ""}), \
             patch("hunter350.account_access.ensure_sso_sessions_verified",
                   return_value=True), \
             patch("hunter350.account_access.load_program_session_cookies",
                   return_value=(cookie_a, cookie_b)), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://dashboard.hcaptcha.com/api/sites",
                allowed_hosts=["dashboard.hcaptcha.com"], program_handle="hcaptcha")
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["identity_transport"], "sso_cookie")
        serialized = json.dumps(result)
        for leaked in (cookie_a, cookie_b, "theme=dark-a", "theme=dark-b",
                       "aaa-cookie-value-111", "bbb-cookie-value-222"):
            self.assertNotIn(leaked, serialized)

    def test_bearer_transport_is_reported(self):
        dispatch = _dispatch_by_identity(
            lambda request: _Resp(200, b"public"),
            lambda request: _Resp(200, b"a"),
            lambda request: _Resp(200, b"b"),
        )
        with patch.dict(os.environ, ENV_TOKENS), \
             patch("hunter350.authz_matrix.safe_https_opener", return_value=_opener(dispatch)):
            result = authz_matrix.diff_identities(
                "https://app.target.test/x", allowed_hosts=["app.target.test"])
        self.assertEqual(result["status"], "DIFFED")
        self.assertEqual(result["identity_transport"], "bearer")
