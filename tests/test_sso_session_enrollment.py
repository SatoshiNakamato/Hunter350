"""Operator-assisted SSO session enrollment and two-account cookie research.

Synthetic identities and fake storage states only. The enrollment flow is
operator-driven: Hunter350 never automates Google sign-in, never requires
Google passwords, and never logs session cookie values.
"""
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
        vault.put_session("hcaptcha", "A", _state([
            _cookie("session", "cookie-a-value", domain=".hcaptcha.com", expires=expires),
        ]))
        vault.put_session("hcaptcha", "B", _state([
            _cookie("session", "cookie-b-value", domain=".hcaptcha.com", expires=expires),
        ]))

    def test_both_unexpired_sessions_mark_two_account_sso_ready(self):
        self._enroll_pair()
        status = account_access.account_credentials_status("hcaptcha")
        self.assertTrue(status["sso_sessions_ready"])
        self.assertTrue(status["program_scoped_two_account_credentials_ready"])
        self.assertTrue(status["distinct_accounts"])
        header_a, header_b = account_access.load_program_session_cookies("hcaptcha")
        self.assertEqual(header_a, "session=cookie-a-value")
        self.assertEqual(header_b, "session=cookie-b-value")

    def test_expired_sessions_are_not_ready(self):
        self._enroll_pair(expires_offset=-60)
        status = account_access.account_credentials_status("hcaptcha")
        self.assertFalse(status["sso_sessions_ready"])
        self.assertEqual(account_access.load_program_session_cookies("hcaptcha"), ("", ""))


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
