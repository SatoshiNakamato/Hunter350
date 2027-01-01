"""Operator-assisted SSO session enrollment and two-account cookie research.

Synthetic identities and fake storage states only. The enrollment flow is
operator-driven: Hunter350 never automates Google sign-in, never requires
Google passwords, and never logs session cookie values.
"""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import account_access
from hunter350.account_vault import AccountVault, AccountVaultError
from hunter350.sso_enrollment import enroll_sso_session, filter_storage_state


def _cookie(name, value, domain="app.example.test", expires=-1):
    return {"name": name, "value": value, "domain": domain, "path": "/",
            "expires": expires, "httpOnly": True, "secure": True, "sameSite": "Lax"}


def _state(cookies, origins=None):
    return {"cookies": cookies, "origins": origins or []}


class VaultSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.vault = AccountVault(path=self.path, key=self.key)

    def test_session_round_trip_and_status_hides_values(self):
        future = time.time() + 3600
        self.vault.put_session("sample-program", "A", _state([
            _cookie("session", "a-secret-value", expires=future),
        ]), identity="operator-a@example.test")
        session = self.vault.get_session("sample-program", "A")
        self.assertEqual(session["storage_state"]["cookies"][0]["value"], "a-secret-value")
        self.assertEqual(session["identity"], "operator-a@example.test")
        status = self.vault.session_status("sample-program")
        self.assertTrue(status["A"]["present"])
        self.assertFalse(status["A"]["expired"])
        self.assertNotIn("a-secret-value", str(status))
        self.assertNotIn("operator-a@example.test", str(status))

    def test_expired_session_is_reported_and_kept_distinct(self):
        past = time.time() - 60
        self.vault.put_session("sample-program", "A", _state([
            _cookie("session", "old-value", expires=past),
        ]))
        status = self.vault.session_status("sample-program")
        self.assertTrue(status["A"]["present"])
        self.assertTrue(status["A"]["expired"])

    def test_identical_session_cannot_be_enrolled_for_both_slots(self):
        state = _state([_cookie("session", "same-value")])
        self.vault.put_session("sample-program", "A", state)
        with self.assertRaises(AccountVaultError):
            self.vault.put_session("sample-program", "B", state)

    def test_session_storage_preserves_existing_bearer_token_row(self):
        self.vault.put("sample-program", "A",
                       {"status": "CREATED", "access_token": "token-a"})
        self.vault.put_session("sample-program", "A", _state([
            _cookie("session", "cookie-a"),
        ]))
        self.assertEqual(self.vault.get("sample-program", "A")["access_token"], "token-a")
        self.assertTrue(self.vault.get_session("sample-program", "A")["storage_state"])

    def test_clear_session_removes_cookie_material(self):
        self.vault.put_session("sample-program", "A", _state([_cookie("s", "v")]))
        self.vault.clear_session("sample-program", "A")
        self.assertEqual(self.vault.get_session("sample-program", "A"), {})
        self.assertFalse(self.vault.session_status("sample-program")["A"]["present"])

    def test_invalid_sessions_are_rejected(self):
        with self.assertRaises(AccountVaultError):
            self.vault.put_session("sample-program", "C", _state([_cookie("s", "v")]))
        with self.assertRaises(AccountVaultError):
            self.vault.put_session("sample-program", "A", {"cookies": "nope"})
        with self.assertRaises(AccountVaultError):
            self.vault.put_session("sample-program", "A", _state([
                _cookie("s", "v" * 9000),
            ]))


class FilterStorageStateTests(unittest.TestCase):
    def test_only_program_domains_are_retained(self):
        state = _state([
            _cookie("session", "keep", domain=".hcaptcha.com"),
            _cookie("sid", "drop-google", domain=".google.com"),
            _cookie("other", "drop-other", domain="unrelated.example"),
        ], origins=[
            {"origin": "https://dashboard.hcaptcha.com",
             "localStorage": [{"name": "k", "value": "v"}]},
            {"origin": "https://accounts.google.com",
             "localStorage": [{"name": "g", "value": "v"}]},
        ])
        filtered = filter_storage_state(state, ["hcaptcha.com"])
        names = {cookie["name"] for cookie in filtered["cookies"]}
        self.assertEqual(names, {"session"})
        origins = {item["origin"] for item in filtered["origins"]}
        self.assertEqual(origins, {"https://dashboard.hcaptcha.com"})


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.vault = AccountVault(path=self.path, key=self.key)

    def test_enroll_stores_filtered_session(self):
        def capture(start_url, confirm):
            confirm("done")
            return _state([
                _cookie("session", "keep-me", domain=".hcaptcha.com"),
                _cookie("sid", "drop-me", domain=".google.com"),
            ])

        result = enroll_sso_session(
            "hcaptcha", "A", "https://dashboard.hcaptcha.com/",
            ["hcaptcha.com"], identity="operator@example.test",
            vault=self.vault, capture_session=capture,
            confirm=lambda prompt: None,
            fetcher=_verified_fetcher("operator@example.test"),
        )
        self.assertEqual(result["status"], "ENROLLED")
        self.assertNotIn("keep-me", str(result))
        session = self.vault.get_session("hcaptcha", "A")
        values = [c["value"] for c in session["storage_state"]["cookies"]]
        self.assertEqual(values, ["keep-me"])

    def test_enroll_without_cookies_stores_nothing(self):
        result = enroll_sso_session(
            "hcaptcha", "A", "https://dashboard.hcaptcha.com/",
            ["hcaptcha.com"], vault=self.vault,
            capture_session=lambda url, confirm: _state([]),
            confirm=lambda prompt: None,
        )
        self.assertEqual(result["status"], "NO_SESSION_COOKIES")
        self.assertEqual(self.vault.get_session("hcaptcha", "A"), {})

    def test_enroll_capture_failure_stores_nothing(self):
        def capture(start_url, confirm):
            raise RuntimeError("browser unavailable")

        result = enroll_sso_session(
            "hcaptcha", "A", "https://dashboard.hcaptcha.com/",
            ["hcaptcha.com"], vault=self.vault, capture_session=capture,
            confirm=lambda prompt: None,
        )
        self.assertEqual(result["status"], "ENROLLMENT_FAILED")
        self.assertEqual(self.vault.get_session("hcaptcha", "A"), {})


class SsoReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        env = {"HUNTER350_ACCOUNT_VAULT_KEY": self.key,
               "HUNTER350_ACCOUNT_VAULT_PATH": self.path}
        patcher = patch.dict(os.environ, env, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        # Ensure no process-env bearer tokens leak into readiness checks.
        for name in account_access.credential_env_names("hcaptcha").values():
            os.environ.pop(name, None)

    def _enroll_pair(self, expires_offset=3600):
        vault = AccountVault(path=self.path, key=self.key)
        expires = time.time() + expires_offset
        for label, value in (("A", "cookie-a-value"), ("B", "cookie-b-value")):
            vault.put_session(
                "hcaptcha", label, _state([
                    _cookie("session", value, domain=".hcaptcha.com", expires=expires),
                ]),
                identity_fingerprint=identity_fingerprint(f"{label}@example.test"),
                validity="VERIFIED", verified_epoch=time.time())

    def test_both_unexpired_sessions_mark_two_account_sso_ready(self):
        self._enroll_pair()
        status = account_access.account_credentials_status("hcaptcha")
        self.assertTrue(status["sso_sessions_ready"])
        self.assertTrue(status["program_scoped_two_account_credentials_ready"])
        self.assertTrue(status["distinct_accounts"])
        header_a, header_b = account_access.load_program_session_cookies(
            "hcaptcha", "https://dashboard.hcaptcha.com/")
        self.assertEqual(header_a, "session=cookie-a-value")
        self.assertEqual(header_b, "session=cookie-b-value")
        # No destination URL -> no cookies are ever handed out.
        self.assertEqual(account_access.load_program_session_cookies("hcaptcha"), ("", ""))

    def test_expired_sessions_are_not_ready(self):
        self._enroll_pair(expires_offset=-60)
        status = account_access.account_credentials_status("hcaptcha")
        self.assertFalse(status["sso_sessions_ready"])
        self.assertEqual(account_access.load_program_session_cookies(
            "hcaptcha", "https://dashboard.hcaptcha.com/"), ("", ""))


class CookieTransportTests(unittest.TestCase):
    def test_request_once_sends_cookie_without_bearer(self):
        from hunter350 import validation

        captured = {}

        class FakeResponse:
            status = 200

            def __init__(self):
                self.headers = {}

            def read(self, _n):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_opener(url, handler):
            class Opener:
                def open(self, request, timeout=None):
                    captured["headers"] = dict(request.header_items())
                    return FakeResponse()
            return Opener()

        with patch.object(validation, "safe_https_opener", side_effect=fake_opener):
            result = validation._request_once(
                "https://app.example.test/api/item", "",
                cookie_header="session=abc",
            )
        self.assertEqual(captured["headers"].get("Cookie"), "session=abc")
        self.assertNotIn("Authorization", captured["headers"])
        self.assertTrue(result["cookie_header_present"])

    def test_differential_check_accepts_distinct_cookie_credentials(self):
        from hunter350 import validation

        def fake_request_once(url, token, authorization_check=None, cookie_header=None):
            body = "synthetic-marker-value" if cookie_header else ""
            return {"status": 200, "_body": body, "cookie_header_present": bool(cookie_header)}

        with patch.object(validation, "_request_once", side_effect=fake_request_once):
            result = validation.differential_check(
                "https://app.example.test/api/item", "", "",
                "synthetic-marker-value", cookie_a="session=a", cookie_b="session=b",
            )
        self.assertEqual(result["status"], "CONFIRMED_CROSS_ACCOUNT_READ")


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Corrections: verified identity binding, cookie selection, session validity
# ---------------------------------------------------------------------------
import hashlib as _hashlib

from hunter350.sso_enrollment import (
    enroll_sso_session_from_state,
    extract_identity,
    fetch_identity,
    identity_fingerprint,
    select_cookie_header,
    verify_stored_sessions,
)


def _verified_fetcher(identity):
    def fetch(storage_state, urls):
        return {"status": "VERIFIED", "identity": identity,
                "identity_fingerprint": identity_fingerprint(identity),
                "http_status": 200}
    return fetch


def _status_fetcher(status, identity=""):
    def fetch(storage_state, urls):
        return {"status": status, "identity": identity,
                "identity_fingerprint": identity_fingerprint(identity) if identity else "",
                "http_status": 401 if status == "INVALID" else 404}
    return fetch


class CookieSelectionTests(unittest.TestCase):
    def setUp(self):
        self.state = {"cookies": [
            _cookie("session", "hc-value", domain=".hcaptcha.com", expires=4102444800),
            _cookie("hostonly", "host-value", domain="dashboard.hcaptcha.com", expires=4102444800),
            _cookie("scoped", "path-value", domain=".hcaptcha.com", expires=4102444800),
            _cookie("sid", "google-value", domain=".google.com", expires=4102444800),
            _cookie("old", "expired-value", domain=".hcaptcha.com", expires=10),
            _cookie("sess", "session-value", domain=".hcaptcha.com", expires=-1),
        ]}
        by_name = {c["name"]: c for c in self.state["cookies"]}
        by_name["scoped"]["path"] = "/api"
        by_name["hostonly"]["path"] = "/"

    def test_domain_and_expiry_selection(self):
        header = select_cookie_header(self.state, "https://dashboard.hcaptcha.com/api/item")
        self.assertIn("session=hc-value", header)
        self.assertIn("hostonly=host-value", header)
        self.assertIn("scoped=path-value", header)
        self.assertIn("sess=session-value", header)
        self.assertNotIn("google-value", header)
        self.assertNotIn("expired-value", header)

    def test_host_only_cookie_not_sent_to_sibling_subdomain(self):
        header = select_cookie_header(self.state, "https://www.hcaptcha.com/api")
        self.assertIn("session=hc-value", header)
        self.assertNotIn("host-value", header)

    def test_path_rules(self):
        outside = select_cookie_header(self.state, "https://dashboard.hcaptcha.com/apix")
        self.assertNotIn("path-value", outside)
        inside = select_cookie_header(self.state, "https://dashboard.hcaptcha.com/api")
        self.assertIn("scoped=path-value", inside)

    def test_http_destination_never_receives_cookies(self):
        self.assertEqual(
            select_cookie_header(self.state, "http://dashboard.hcaptcha.com/api"), "")


class IdentityExtractionTests(unittest.TestCase):
    def test_nested_identity_fields(self):
        self.assertEqual(extract_identity({"user": {"email": " A@Test.example "}}),
                         "a@test.example")
        self.assertEqual(extract_identity({"account_id": 12345}), "")
        self.assertEqual(extract_identity({"profile": {"id": "u-123"}}), "u-123")
        self.assertEqual(extract_identity({"email": "x@y.test", "id": "u-9"}), "x@y.test")
        self.assertEqual(extract_identity({"nope": []}), "")


class VerifiedEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.vault = AccountVault(path=self.path, key=self.key)
        self.state = _state([_cookie("session", "v", domain=".hcaptcha.com")])

    def test_enroll_binds_server_identity_not_operator_string(self):
        result = enroll_sso_session_from_state(
            "hcaptcha", "A", self.state, ["hcaptcha.com"],
            operator_label="typed-mismatch@example.test", vault=self.vault,
            fetcher=_verified_fetcher("real-a@example.test"),
        )
        self.assertEqual(result["status"], "ENROLLED")
        session = self.vault.get_session("hcaptcha", "A")
        self.assertEqual(session["identity_fingerprint"],
                         _hashlib.sha256(b"real-a@example.test").hexdigest())
        self.assertEqual(session["validity"], "VERIFIED")

    def test_same_identity_cannot_occupy_both_slots(self):
        enroll_sso_session_from_state(
            "hcaptcha", "A", self.state, ["hcaptcha.com"], vault=self.vault,
            fetcher=_verified_fetcher("same@example.test"))
        other = _state([_cookie("session", "different", domain=".hcaptcha.com")])
        result = enroll_sso_session_from_state(
            "hcaptcha", "B", other, ["hcaptcha.com"], vault=self.vault,
            fetcher=_verified_fetcher("same@example.test"))
        self.assertEqual(result["status"], "ENROLLMENT_REJECTED")
        self.assertEqual(self.vault.get_session("hcaptcha", "B"), {})

    def test_invalid_and_unknown_identities_store_nothing(self):
        for fetcher, expected in ((_status_fetcher("INVALID"), "SESSION_INVALID_NOT_STORED"),
                                  (_status_fetcher("UNKNOWN"), "IDENTITY_UNVERIFIED_NOT_STORED")):
            result = enroll_sso_session_from_state(
                "hcaptcha", "A", self.state, ["hcaptcha.com"], vault=self.vault,
                fetcher=fetcher)
            self.assertEqual(result["status"], expected)
            self.assertEqual(self.vault.get_session("hcaptcha", "A"), {})

    def test_expected_identity_mismatch_rejected(self):
        with patch.dict(os.environ, {"H350_SSO_EXPECTED_IDENTITY_A": "expected@example.test"}):
            result = enroll_sso_session_from_state(
                "hcaptcha", "A", self.state, ["hcaptcha.com"], vault=self.vault,
                fetcher=_verified_fetcher("other@example.test"))
        self.assertEqual(result["status"], "IDENTITY_MISMATCH_NOT_STORED")
        self.assertEqual(self.vault.get_session("hcaptcha", "A"), {})


class SessionValidityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.env = patch.dict(os.environ, {
            "HUNTER350_ACCOUNT_VAULT_KEY": self.key,
            "HUNTER350_ACCOUNT_VAULT_PATH": self.path,
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        for name in account_access.credential_env_names("hcaptcha").values():
            os.environ.pop(name, None)
        self.vault = AccountVault(path=self.path, key=self.key)

    def _store(self, label, value, expires=4102444800):
        self.vault.put_session(
            "hcaptcha", label,
            _state([_cookie("session", value, domain=".hcaptcha.com", expires=expires)]),
            identity_fingerprint=identity_fingerprint(f"{label}@example.test"),
            validity="VERIFIED", verified_epoch=time.time())

    def test_unverified_sessions_are_not_ready(self):
        self.vault.put_session("hcaptcha", "A", _state([_cookie("s", "a", domain=".hcaptcha.com")]))
        self.vault.put_session("hcaptcha", "B", _state([_cookie("s", "b", domain=".hcaptcha.com")]))
        self.assertFalse(account_access.sso_sessions_ready("hcaptcha"))

    def test_stale_verification_is_not_ready(self):
        self._store("A", "va")
        self._store("B", "vb")
        self.vault.record_session_verification("hcaptcha", "A", "VERIFIED",
                                                identity_fingerprint("A@example.test"),
                                                verified_epoch=time.time() - 90000)
        self.assertFalse(account_access.sso_sessions_ready("hcaptcha"))

    def test_server_revocation_marks_invalid_and_blocks(self):
        self._store("A", "va")
        self._store("B", "vb")
        self.assertTrue(account_access.sso_sessions_ready("hcaptcha"))
        summary = verify_stored_sessions(
            "hcaptcha", vault=self.vault, fetcher=_status_fetcher("INVALID"))
        self.assertEqual(summary["A"], "INVALID")
        self.assertFalse(account_access.sso_sessions_ready("hcaptcha"))
        self.assertEqual(account_access.load_program_session_cookies(
            "hcaptcha", "https://dashboard.hcaptcha.com/"), ("", ""))

    def test_ensure_verifies_once_then_loads_scoped_cookies(self):
        self._store("A", "va")
        self._store("B", "vb")
        self.vault.record_session_verification("hcaptcha", "A", "UNVERIFIED")
        headers_after = {}
        with patch("hunter350.sso_enrollment.fetch_identity",
                   side_effect=lambda state, urls=None, fetcher=None: {
                       "status": "VERIFIED",
                       "identity": account_access.__name__ and (
                           "B@example.test" if any(
                               c.get("value") == "vb" for c in state["cookies"]) else "A@example.test"),
                       "identity_fingerprint": identity_fingerprint(
                           "B@example.test" if any(
                               c.get("value") == "vb" for c in state["cookies"]) else "A@example.test"),
                       "http_status": 200}):
            self.assertTrue(account_access.ensure_sso_sessions_verified("hcaptcha"))
        header_a, header_b = account_access.load_program_session_cookies(
            "hcaptcha", "https://dashboard.hcaptcha.com/")
        self.assertEqual(header_a, "session=va")
        self.assertEqual(header_b, "session=vb")
        self.assertTrue(headers_after == {})

    def test_expired_cookies_skip_network_verification(self):
        self.vault.put_session("hcaptcha", "A", _state([
            _cookie("s", "a", domain=".hcaptcha.com", expires=10)]))
        calls = []

        def fetcher(state, urls):
            calls.append(1)
            return {"status": "VERIFIED", "identity": "a@example.test",
                    "identity_fingerprint": identity_fingerprint("a@example.test"),
                    "http_status": 200}

        summary = verify_stored_sessions("hcaptcha", vault=self.vault, fetcher=fetcher)
        self.assertEqual(summary["A"], "EXPIRED")
        self.assertEqual(calls, [])


class FetchIdentityTests(unittest.TestCase):
    def test_fetch_identity_parses_authenticated_response(self):
        from hunter350 import sso_enrollment

        seen = {}

        def fake_get(url, cookie_header):
            seen["url"] = url
            seen["cookie"] = cookie_header
            return 200, {"content-type": "application/json"}, '{"email": "Op@Example.test"}'

        state = _state([
            _cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800),
            _cookie("sid", "google-secret", domain=".google.com", expires=4102444800),
        ])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            result = fetch_identity(state, ["https://dashboard.hcaptcha.com/api/me"])
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["identity"], "op@example.test")
        self.assertIn("session=abc", seen["cookie"])
        self.assertNotIn("google-secret", seen["cookie"])

    def test_fetch_identity_401_is_invalid(self):
        from hunter350 import sso_enrollment

        def fake_get(url, cookie_header):
            return 401, {}, "{}"

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            result = fetch_identity(state, ["https://dashboard.hcaptcha.com/api/me"])
        self.assertEqual(result["status"], "INVALID")

    def test_fetch_identity_login_redirect_is_invalid(self):
        from hunter350 import sso_enrollment

        def fake_get(url, cookie_header):
            return 302, {"location": "https://dashboard.hcaptcha.com/login"}, ""

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            result = fetch_identity(state, ["https://dashboard.hcaptcha.com/api/me"])
        self.assertEqual(result["status"], "INVALID")

    def test_fetch_identity_all_404_is_unknown_not_verified(self):
        from hunter350 import sso_enrollment

        def fake_get(url, cookie_header):
            return 404, {}, "not found"

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            result = fetch_identity(state, ["https://dashboard.hcaptcha.com/api/me"])
        self.assertEqual(result["status"], "UNKNOWN")


class FixtureRunnerSsoTests(unittest.TestCase):
    """The owned-fixture runner must fail closed on unverified sessions."""

    def setUp(self):
        from hunter350.autonomous_validation import _run_owned_auth_fixture

        self.run_fixture = _run_owned_auth_fixture
        self.program = {"handle": "hcaptcha", "url": "https://dashboard.hcaptcha.com"}
        self.endpoint = {
            "url": "https://dashboard.hcaptcha.com/api/item/{resource_id}",
            "scope_reference": "hcaptcha-dashboard",
            "class_hints": ["idor"],
        }
        names = account_access.credential_env_names("hcaptcha")
        env = {
            names["resource_id"]: "res-123",
            names["marker"]: "synthetic-marker-value",
            names["target_template"]: "https://dashboard.hcaptcha.com/api/item/{{resource_id_b}}",
        }
        patcher = patch.dict(os.environ, env, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in ("account_a", "account_b", "owner"):
            os.environ.pop(names[key], None)
        os.environ.pop("HUNTER350_ACCOUNT_VAULT_KEY", None)

    def test_unverified_sessions_block_fixture(self):
        with patch.object(account_access, "sso_sessions_present", return_value=True), \
                patch.object(account_access, "ensure_sso_sessions_verified", return_value=False):
            result = self.run_fixture(self.program, self.endpoint)
        self.assertEqual(result["status"], "BLOCKED_SSO_SESSION_NOT_VERIFIED")
        self.assertEqual(result["proof_status"], "NOT_PROVEN")

    def test_verified_sessions_use_url_scoped_cookies(self):
        from hunter350 import validation

        captured = {}

        def fake_run(plan, **kwargs):
            captured["plan"] = plan
            captured["kwargs"] = kwargs

        def fake_load(handle, url):
            captured["load_url"] = url
            return "session=va", "session=vb"

        with patch.object(account_access, "sso_sessions_present", return_value=True), \
                patch.object(account_access, "ensure_sso_sessions_verified", return_value=True), \
                patch.object(account_access, "load_program_session_cookies", side_effect=fake_load), \
                patch.object(validation, "run_validation_plan_data", side_effect=fake_run):
            result = self.run_fixture(self.program, self.endpoint)
        self.assertEqual(result["status"], "CROSS_ACCOUNT_FIXTURE_PROCESSED")
        self.assertEqual(captured["load_url"], "https://dashboard.hcaptcha.com/api/item/res-123")
        self.assertEqual(captured["kwargs"]["cookie_a_override"], "session=va")
        self.assertEqual(captured["kwargs"]["cookie_b_override"], "session=vb")

    def test_no_identities_returns_distinct_blocked_status(self):
        # Complete fixture configuration (setUp env) with no SSO sessions, no
        # bearer pair and no owner token is a distinct, value-free blocked
        # status -- not the incomplete-configuration SKIPPED path.
        with patch.object(account_access, "sso_sessions_present", return_value=False):
            result = self.run_fixture(self.program, self.endpoint)
        self.assertEqual(result["status"], "BLOCKED_IDENTITIES_NOT_CONFIGURED")
        self.assertEqual(result["proof_status"], "NOT_PROVEN")
        self.assertNotIn("res-123", str(result))
        self.assertNotIn("synthetic-marker-value", str(result))


class EnrollmentFileCliTests(unittest.TestCase):
    def test_file_import_enrolls_verified_session_without_display(self):
        from hunter350 import sso_enrollment

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            state_path = Path(directory) / "state.json"
            state_path.write_text(json.dumps(_state([
                _cookie("session", "file-value", domain=".hcaptcha.com", expires=4102444800),
                _cookie("sid", "google-value", domain=".google.com", expires=4102444800),
            ])), encoding="utf-8")
            vault = AccountVault(path=path, key=key)
            with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_KEY": key,
                                         "HUNTER350_ACCOUNT_VAULT_PATH": path}, clear=False), \
                    patch.object(sso_enrollment, "_program_start_context",
                                 return_value=("https://dashboard.hcaptcha.com/", ["hcaptcha.com"])), \
                    patch.object(sso_enrollment, "fetch_identity",
                                 return_value={"status": "VERIFIED",
                                               "identity": "file@example.test",
                                               "identity_fingerprint": identity_fingerprint("file@example.test"),
                                               "http_status": 200}):
                code = sso_enrollment.run_enrollment_file_cli("hcaptcha", "A", str(state_path))
            self.assertEqual(code, 0)
            session = vault.get_session("hcaptcha", "A")
            values = [c["value"] for c in session["storage_state"]["cookies"]]
            self.assertEqual(values, ["file-value"])  # Google cookie filtered out
            self.assertEqual(session["validity"], "VERIFIED")


# ---------------------------------------------------------------------------
# Phase 1/2 corrections: no guessed identity endpoints; browser-context
# identity; probe discovery; clear-session CLI; enrollment diagnostics.
# ---------------------------------------------------------------------------
from hunter350.browser import _chromium_launch_options
from hunter350.sso_enrollment import (
    identity_urls,
    probe_identity_endpoints,
    resolve_context_identity,
    run_clear_cli,
)


class IdentityEndpointConfigTests(unittest.TestCase):
    def test_no_guessed_default_identity_endpoints(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(identity_urls(), [])
        with patch.dict(os.environ, {"H350_SSO_IDENTITY_URL": "https://dashboard.hcaptcha.com/api/me"}, clear=True):
            self.assertEqual(identity_urls(), ["https://dashboard.hcaptcha.com/api/me"])

    def test_unconfigured_endpoint_fails_closed_without_network(self):
        from hunter350 import sso_enrollment

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(sso_enrollment, "_identity_http_get",
                             side_effect=AssertionError("network must not be called")):
            result = fetch_identity(state)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["reason"], "endpoint_not_configured")

    def test_enroll_unconfigured_reports_reason_and_stores_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = AccountVault(path=str(Path(directory) / "v.bin"),
                                 key=Fernet.generate_key().decode())
            state = _state([_cookie("session", "v", domain=".hcaptcha.com")])
            with patch.dict(os.environ, {}, clear=True):
                result = enroll_sso_session_from_state(
                    "hcaptcha", "A", state, ["hcaptcha.com"], vault=vault)
            self.assertEqual(result["status"], "IDENTITY_UNVERIFIED_NOT_STORED")
            self.assertEqual(result["reason"], "endpoint_not_configured")
            self.assertEqual(vault.get_session("hcaptcha", "A"), {})


class BrowserContextIdentityTests(unittest.TestCase):
    def test_resolve_context_identity_unambiguous_and_expected(self):
        self.assertEqual(resolve_context_identity(["Op@Example.test"], "A"), "op@example.test")
        self.assertEqual(resolve_context_identity(["a@x.test", "b@x.test"], "A"), "")
        with patch.dict(os.environ, {"H350_SSO_EXPECTED_IDENTITY_A": "b@x.test"}):
            self.assertEqual(resolve_context_identity(["a@x.test", "b@x.test"], "A"), "b@x.test")

    def test_enroll_with_browser_context_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = AccountVault(path=str(Path(directory) / "v.bin"),
                                 key=Fernet.generate_key().decode())
            state = _state([_cookie("session", "v", domain=".hcaptcha.com")])
            with patch.dict(os.environ, {}, clear=True):
                result = enroll_sso_session_from_state(
                    "hcaptcha", "A", state, ["hcaptcha.com"], vault=vault,
                    context_identity="person-a@example.test")
            self.assertEqual(result["status"], "ENROLLED")
            self.assertEqual(result["identity_source"], "authenticated_browser_context")
            session = vault.get_session("hcaptcha", "A")
            self.assertEqual(session["validity"], "VERIFIED")
            self.assertEqual(session["identity_fingerprint"],
                             identity_fingerprint("person-a@example.test"))


class ProbeIdentityTests(unittest.TestCase):
    def test_probe_reports_outcomes_without_identity_values(self):
        from hunter350 import sso_enrollment

        def fake_get(url, cookie_header):
            if url.endswith("/api/me"):
                return 200, {"content-type": "application/json"}, '{"email": "secret-person@example.test"}'
            return 404, {}, "nope"

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            outcomes = probe_identity_endpoints(
                state, ["https://dashboard.hcaptcha.com/api/me",
                        "https://dashboard.hcaptcha.com/api/other"])
        self.assertEqual(outcomes["https://dashboard.hcaptcha.com/api/me"], "IDENTITY_FOUND")
        self.assertEqual(outcomes["https://dashboard.hcaptcha.com/api/other"], "HTTP_404")
        self.assertNotIn("secret-person", str(outcomes))


class ClearSessionCliTests(unittest.TestCase):
    def test_clear_cli_removes_slot_material(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "v.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            vault.put_session("hcaptcha", "A", _state([_cookie("s", "v", domain=".hcaptcha.com")]))
            with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_KEY": key,
                                         "HUNTER350_ACCOUNT_VAULT_PATH": path}, clear=False):
                self.assertEqual(run_clear_cli("hcaptcha", "A"), 0)
            self.assertEqual(vault.get_session("hcaptcha", "A"), {})


class EnrollmentBrowserLaunchTests(unittest.TestCase):
    def test_empty_resolver_rules_omit_flag_for_normal_dns(self):
        options = _chromium_launch_options(resolver_rules="")
        self.assertFalse(any(a.startswith("--host-resolver-rules") for a in options["args"]))
        options = _chromium_launch_options(resolver_rules="MAP * ~NOTFOUND,EXCLUDE localhost")
        self.assertTrue(any(a.startswith("--host-resolver-rules=") for a in options["args"]))


# ---------------------------------------------------------------------------
# Production-readiness corrections: strict identity extraction, richer
# browser-context harvest, verify-path crossover, CLI diagnostics.
# ---------------------------------------------------------------------------
from hunter350.sso_enrollment import extract_context_identities


class StrictIdentityExtractionTests(unittest.TestCase):
    def test_error_payload_id_is_not_an_identity(self):
        self.assertEqual(
            extract_identity({"error": {"id": "err-1", "message": "nope"}}), "")
        self.assertEqual(
            extract_identity({"a": {"b": {"c": {"id": "deep-1"}}}}), "")

    def test_account_level_ids_still_verify(self):
        self.assertEqual(extract_identity({"account": {"id": "u-123"}}), "u-123")
        self.assertEqual(extract_identity({"data": {"user_id": "u-9"}}), "u-9")
        self.assertEqual(extract_identity({"user_id": "top-1"}), "top-1")

    def test_200_error_payload_never_verifies(self):
        from hunter350 import sso_enrollment

        def fake_get(url, cookie_header):
            return 200, {"content-type": "application/json"}, '{"error": {"id": "err-1"}}'

        state = _state([_cookie("session", "abc", domain=".hcaptcha.com", expires=4102444800)])
        with patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            result = fetch_identity(state, ["https://dashboard.hcaptcha.com/api/me"])
        self.assertEqual(result["status"], "UNKNOWN")


class ContextHarvestTests(unittest.TestCase):
    def test_extract_context_identities_from_multiple_texts(self):
        found = extract_context_identities([
            "Welcome back, Person <person-a@example.test>",
            '{"email":"person-a@example.test","theme":"dark"}',
            "support@example.test legal@example.test",
        ])
        self.assertEqual(found[0], "person-a@example.test")
        self.assertIn("support@example.test", found)
        self.assertLessEqual(len(found), 10)


class VerifyPathCrossoverTests(unittest.TestCase):
    def test_same_server_identity_for_both_slots_never_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "vault.bin")
            key = Fernet.generate_key().decode()
            vault = AccountVault(path=path, key=key)
            for label, value in (("A", "va"), ("B", "vb")):
                vault.put_session("hcaptcha", label, _state([
                    _cookie("session", value, domain=".hcaptcha.com", expires=4102444800)]))
            summary = verify_stored_sessions(
                "hcaptcha", vault=vault,
                fetcher=_verified_fetcher("same-person@example.test"))
            self.assertEqual(summary, {"A": "VERIFIED", "B": "VERIFIED"})
            with patch.dict(os.environ, {"HUNTER350_ACCOUNT_VAULT_KEY": key,
                                         "HUNTER350_ACCOUNT_VAULT_PATH": path}, clear=False):
                self.assertFalse(account_access.sso_sessions_ready("hcaptcha"))


# ---------------------------------------------------------------------------
# Throughput/integrity: priority-preserving compaction, same-cycle chain
# delivery ordering, verification-age surfacing.
# ---------------------------------------------------------------------------
class SessionStatusAgeTests(unittest.TestCase):
    def test_status_surfaces_verification_age(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = AccountVault(path=str(Path(directory) / "v.bin"),
                                 key=Fernet.generate_key().decode())
            vault.put_session("hcaptcha", "A", _state([_cookie("s", "v", domain=".hcaptcha.com")]),
                              identity_fingerprint=identity_fingerprint("a@example.test"),
                              validity="VERIFIED", verified_epoch=time.time() - 120)
            status = vault.session_status("hcaptcha")
            self.assertIsNotNone(status["A"]["age_seconds"])
            self.assertGreaterEqual(status["A"]["age_seconds"], 119)


def _chain_finding(fid, severity, target="https://app.example.test/x"):
    return {
        "id": fid, "program": "hcaptcha", "target": target,
        "root_cause": "some-class", "severity": severity,
        "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
        "actual_security_failure": True, "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "evidence_artifact": "evidence", "impact_statement": "impact",
        "reproduction_steps": "steps",
    }


class CompactionPriorityTests(unittest.TestCase):
    def test_oldest_critical_survives_over_newer_informational(self):
        from hunter350.research_memory import ResearchMemory

        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            memory.record_validated_chain_findings(
                "hcaptcha", [_chain_finding("critical-1", "critical")])
            bulk = [_chain_finding(f"info-{i}", "informational",
                                   target=f"https://app.example.test/x{i}") for i in range(520)]
            memory.record_validated_chain_findings("hcaptcha", bulk)
            memory.save()  # compaction runs on save
            ids = {row["id"] for row in memory.validated_chain_findings("hcaptcha")}
            self.assertIn("critical-1", ids)
            self.assertLessEqual(len(ids), 500)

    def test_revalidation_refreshes_position_and_seen_count(self):
        from hunter350.research_memory import ResearchMemory

        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            memory.record_validated_chain_findings(
                "hcaptcha", [_chain_finding("keep-me", "low")])
            memory.record_validated_chain_findings(
                "hcaptcha", [_chain_finding("keep-me", "low")])
            rows = memory.validated_chain_findings("hcaptcha")
            self.assertEqual(rows[-1]["id"], "keep-me")
            self.assertEqual(rows[-1]["seen_count"], 2)


class SameCycleChainOrderingTests(unittest.TestCase):
    def test_edges_persisted_before_evidence_processing(self):
        source = Path(__file__).resolve().parent.parent.joinpath(
            "hunter350", "autonomous.py").read_text(encoding="utf-8")
        assess_at = source.index("assess_chain_edges(selected, chain_plans")
        persist_at = source.index("memory.record_chain_edges(handle, chain_edge_assessment")
        evidence_at = source.index("process_live_evidence_results(combined_live_results")
        self.assertLess(assess_at, persist_at)
        self.assertLess(persist_at, evidence_at)
