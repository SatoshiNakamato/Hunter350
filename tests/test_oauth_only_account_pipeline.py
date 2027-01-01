"""OAuth-only (no password) two-account pipeline regression tests.

The hCaptcha researcher accounts are OAuth-only (GitHub/Google/Microsoft):
no password exists or may be invented. These tests drive the real
production paths — secret-file enrollment import, encrypted-vault
persistence, readiness gating, provisioning recognition, cookie loading,
worker startup reporting — with synthetic identities/storage states only.
No provider sign-in is automated and no secret value may appear in any
report or log assertion.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import account_access, sso_enrollment, worker
from hunter350.account_vault import AccountVault
from hunter350.sso_enrollment import identity_fingerprint

HANDLE = "hcaptcha"
FAR_FUTURE = 4102444800


def _cookie(name, value, domain=".hcaptcha.com", expires=FAR_FUTURE):
    return {"name": name, "value": value, "domain": domain, "path": "/",
            "expires": expires, "httpOnly": True, "secure": True, "sameSite": "Lax"}


def _state(cookies):
    return {"cookies": cookies, "origins": []}


def _identity_fetcher(mapping, calls):
    """fetch_identity stand-in: identity resolved from the session cookie value."""

    def fake(state, urls=None, fetcher=None):
        calls.append(1)
        values = [cookie.get("value") for cookie in (state or {}).get("cookies", [])
                  if isinstance(cookie, dict)]
        identity = next((mapping[v] for v in values if v in mapping), "")
        if not identity:
            return {"status": "INVALID", "identity": "", "identity_fingerprint": "",
                    "http_status": 401, "reason": "unauthenticated_response"}
        return {"status": "VERIFIED", "identity": identity,
                "identity_fingerprint": identity_fingerprint(identity),
                "http_status": 200, "reason": ""}

    return fake


class OAuthOnlyAccountPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.env = patch.dict(os.environ, {
            "HUNTER350_ACCOUNT_VAULT_KEY": self.key,
            "HUNTER350_ACCOUNT_VAULT_PATH": self.path,
            "H350_SSO_ENROLL_FILE_A": "",
            "H350_SSO_ENROLL_FILE_B": "",
            "H350_SSO_IDENTITY_URL": "",
            "H350_SSO_DOMAINS": "hcaptcha.com",
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        for name in account_access.credential_env_names(HANDLE).values():
            os.environ.pop(name, None)
        account_access._SSO_VERIFY_ATTEMPTS.clear()
        self.vault = AccountVault(path=self.path, key=self.key)
        self.mapping = {"a-secret": "alpha@example.test", "b-secret": "bravo@example.test",
                        "a-secret-rotated": "alpha-rotated@example.test"}
        self.calls: list[int] = []

    def _write_state(self, name, value, expires=FAR_FUTURE):
        path = Path(self.temp.name) / name
        path.write_text(json.dumps(_state([_cookie("session", value, expires=expires)])),
                        encoding="utf-8")
        return str(path)

    def _enroll_both_via_files(self):
        path_a = self._write_state("a.json", "a-secret")
        path_b = self._write_state("b.json", "b-secret")
        fetcher = _identity_fetcher(self.mapping, self.calls)
        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a,
                                     "H350_SSO_ENROLL_FILE_B": path_b,
                                     "H350_SSO_IDENTITY_URL": "https://dashboard.hcaptcha.com/api/me"}), \
                patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            self.assertTrue(account_access.ensure_sso_sessions_verified(HANDLE))
        return path_a, path_b

    def test_secret_files_enroll_both_oauth_slots_and_reach_pipeline(self):
        self._enroll_both_via_files()
        for label in ("A", "B"):
            session = self.vault.get_session(HANDLE, label)
            self.assertEqual(session["validity"], "VERIFIED")
            row = self.vault.get(HANDLE, label)
            self.assertIsNone(row.get("password"))  # OAuth-only: no password anywhere
            self.assertNotIn("access_token", row)
        status = self.vault.session_status(HANDLE)
        self.assertTrue(status["A"]["present"] and status["B"]["present"])
        self.assertTrue(status["identity_distinct"])

        credentials = account_access.account_credentials_status(HANDLE)
        self.assertTrue(credentials["sso_sessions_ready"])
        self.assertTrue(credentials["program_scoped_two_account_credentials_ready"])
        self.assertTrue(credentials["distinct_accounts"])

        header_a, header_b = account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/settings")
        self.assertEqual(header_a, "session=a-secret")
        self.assertEqual(header_b, "session=b-secret")

        report = sso_enrollment.sso_enrollment_report(HANDLE)
        self.assertEqual(report["missing_steps"], [])
        self.assertTrue(report["sessions_verified_distinct"])
        for surface in (str(report), str(credentials), str(status)):
            self.assertNotIn("a-secret", surface)
            self.assertNotIn("b-secret", surface)
            self.assertNotIn("alpha@example.test", surface)

    def test_import_is_idempotent_and_rotates_on_file_change(self):
        path_a, path_b = self._enroll_both_via_files()
        fetcher = _identity_fetcher(self.mapping, self.calls)
        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a,
                                     "H350_SSO_ENROLL_FILE_B": path_b}), \
                patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            calls_before = len(self.calls)
            summary = sso_enrollment.import_configured_sso_files(HANDLE)
            self.assertEqual(summary, {"A": "ALREADY_ENROLLED", "B": "ALREADY_ENROLLED"})
            self.assertEqual(len(self.calls), calls_before)  # no network on unchanged files

            Path(path_a).write_text(
                json.dumps(_state([_cookie("session", "a-secret-rotated")])), encoding="utf-8")
            summary = sso_enrollment.import_configured_sso_files(HANDLE)
            self.assertEqual(summary["A"], "ENROLLED")
            self.assertEqual(summary["B"], "ALREADY_ENROLLED")
        session_a = self.vault.get_session(HANDLE, "A")
        self.assertEqual(session_a["storage_state"]["cookies"][0]["value"], "a-secret-rotated")

    def test_provisioning_recognizes_verified_sso_and_creates_nothing(self):
        from hunter350.registration import provision_configured_program_accounts

        self._enroll_both_via_files()
        # No registration opt-in/endpoint/password configuration exists; SSO
        # recognition must short-circuit before any of those gates.
        result = provision_configured_program_accounts(
            {"handle": HANDLE, "policy": "account creation is permitted and allowed",
             "research_eligible": True})
        self.assertEqual(result["status"], "ACCOUNTS_ALREADY_CONFIGURED")
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["auth_mode"], "SSO")

    def test_provisioning_blocks_creation_when_sso_present_but_unverified(self):
        from hunter350.registration import provision_configured_program_accounts

        self.vault.put_session(HANDLE, "A", _state([_cookie("session", "a-secret")]))
        self.vault.put_session(HANDLE, "B", _state([_cookie("session", "b-secret")]))
        fetcher = _identity_fetcher({}, self.calls)  # server rejects both
        with patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            result = provision_configured_program_accounts(
                {"handle": HANDLE, "policy": "account creation is permitted and allowed",
                 "research_eligible": True})
        self.assertEqual(result["status"], "BLOCKED_SSO_SESSION_NOT_VERIFIED")
        self.assertEqual(result["created"], 0)
        self.assertEqual(result["auth_mode"], "SSO")
        self.assertIn("secret file", result["hint"])
        self.assertFalse(self.vault.get(HANDLE, "A").get("access_token"))

        # A single enrolled slot must also stop password provisioning for B.
        other = "partial-oauth-program"
        self.vault.put_session(other, "A", _state([_cookie("session", "a-secret")]))
        account_access._SSO_VERIFY_ATTEMPTS.clear()
        with patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            result = provision_configured_program_accounts(
                {"handle": other, "policy": "account creation is permitted and allowed",
                 "research_eligible": True})
        self.assertEqual(result["status"], "BLOCKED_SSO_SESSION_NOT_VERIFIED")
        self.assertEqual(result["created"], 0)

    def test_restart_recovery_reverifies_from_vault_without_files(self):
        self._enroll_both_via_files()
        for label, identity in (("A", "alpha@example.test"), ("B", "bravo@example.test")):
            self.vault.record_session_verification(
                HANDLE, label, "VERIFIED", identity_fingerprint(identity),
                verified_epoch=time.time() - 90000)  # aged beyond TTL
        self.assertFalse(account_access.sso_sessions_ready(HANDLE))

        account_access._SSO_VERIFY_ATTEMPTS.clear()
        restart_calls: list[int] = []
        fetcher = _identity_fetcher(self.mapping, restart_calls)
        # No secret files configured anymore: recovery must come from the
        # persisted encrypted vault alone (fresh vault object, same file).
        self.vault = AccountVault(path=self.path, key=self.key)
        with patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            self.assertTrue(account_access.ensure_sso_sessions_verified(HANDLE))
        self.assertTrue(restart_calls)  # server re-verification actually ran
        header_a, header_b = account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/settings")
        self.assertEqual((header_a, header_b), ("session=a-secret", "session=b-secret"))

    def test_same_identity_both_slots_rejected_and_blocked(self):
        path_a = self._write_state("a.json", "a-secret")
        path_b = self._write_state("b.json", "b-secret")
        same = {"a-secret": "shared@example.test", "b-secret": "shared@example.test"}
        fetcher = _identity_fetcher(same, self.calls)
        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a,
                                     "H350_SSO_ENROLL_FILE_B": path_b}), \
                patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            self.assertFalse(account_access.ensure_sso_sessions_verified(HANDLE))
        self.assertEqual(account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/"), ("", ""))
        report = sso_enrollment.sso_enrollment_report(HANDLE)
        self.assertTrue(any("Account B" in step for step in report["missing_steps"]))

    def test_expired_sessions_fail_closed_and_are_marked(self):
        path_a = self._write_state("a.json", "a-secret", expires=10)
        path_b = self._write_state("b.json", "b-secret", expires=10)
        fetcher = _identity_fetcher(self.mapping, self.calls)
        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a,
                                     "H350_SSO_ENROLL_FILE_B": path_b}), \
                patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            self.assertFalse(account_access.ensure_sso_sessions_verified(HANDLE))
        self.assertEqual(self.vault.session_status(HANDLE)["A"]["validity"], "EXPIRED")
        self.assertEqual(account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/"), ("", ""))
        report = sso_enrollment.sso_enrollment_report(HANDLE)
        self.assertTrue(any("expired" in step for step in report["missing_steps"]))

    def test_missing_step_report_is_exact_and_value_free(self):
        report = sso_enrollment.sso_enrollment_report(HANDLE)
        joined = " | ".join(report["missing_steps"])
        self.assertIn("H350_SSO_ENROLL_FILE_A", joined)
        self.assertIn("H350_SSO_ENROLL_FILE_B", joined)

        path_a = self._write_state("a.json", "a-secret")
        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a}):
            report = sso_enrollment.sso_enrollment_report(HANDLE)
            self.assertTrue(report["slots"]["A"]["enroll_file_configured"])
            self.assertFalse(report["slots"]["A"]["present"])
        self.assertNotIn("a-secret", str(report))

    def test_stale_verification_reverified_in_status_but_revocation_fails_closed(self):
        self._enroll_both_via_files()

        def age_verifications():
            for label, identity in (("A", "alpha@example.test"), ("B", "bravo@example.test")):
                self.vault.record_session_verification(
                    HANDLE, label, "VERIFIED", identity_fingerprint(identity),
                    verified_epoch=time.time() - 90000)
            account_access._SSO_VERIFY_ATTEMPTS.clear()

        age_verifications()
        self.assertFalse(account_access.sso_sessions_ready(HANDLE))
        fetcher = _identity_fetcher(self.mapping, self.calls)
        with patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            status = account_access.account_credentials_status(HANDLE)
        self.assertTrue(status["sso_sessions_ready"])  # re-verified, not "missing"

        age_verifications()
        revoked = _identity_fetcher({}, self.calls)
        with patch.object(sso_enrollment, "fetch_identity", side_effect=revoked):
            status = account_access.account_credentials_status(HANDLE)
        self.assertFalse(status["sso_sessions_ready"])
        self.assertEqual(self.vault.session_status(HANDLE)["A"]["validity"], "INVALID")
        self.assertEqual(account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/"), ("", ""))

    def test_worker_startup_imports_and_reports_next_step(self):
        path_a = self._write_state("a.json", "a-secret")
        fetcher = _identity_fetcher(self.mapping, self.calls)
        output = StringIO()
        with patch.dict(os.environ, {
                "H350_SSO_ENROLL_FILE_A": path_a,
                "H350_SSO_IDENTITY_URL": "https://dashboard.hcaptcha.com/api/me"}), \
                patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher), \
                patch("hunter350.program_library.load_programs",
                      return_value=[{"handle": HANDLE}]), \
                redirect_stdout(output):
            worker._startup_sso_enrollment()
        text = output.getvalue()
        self.assertIn(f"SSO @{HANDLE}:", text)
        self.assertIn("A=VERIFIED", text)
        self.assertIn("H350_SSO_ENROLL_FILE_B", text)  # exact missing step for B
        self.assertNotIn("a-secret", text)
        self.assertNotIn("alpha@example.test", text)

    def test_endpoint_discovery_from_secret_file_without_terminal(self):
        path_a = self._write_state("a.json", "a-secret")

        def fake_get(url, cookie_header):
            if url.endswith("/api/me"):
                return 200, {}, json.dumps({"email": "alpha@example.test"})
            return 404, {}, "{}"

        with patch.dict(os.environ, {"H350_SSO_ENROLL_FILE_A": path_a}), \
                patch.object(sso_enrollment, "_identity_http_get", side_effect=fake_get):
            found = sso_enrollment.discover_identity_endpoint_candidates(HANDLE)
        self.assertEqual(found, {"A": ["https://dashboard.hcaptcha.com/api/me"]})
        self.assertNotIn("alpha@example.test", str(found))  # URLs only, never identity values
        # Probing stores nothing: enrollment still requires the pinned endpoint.
        self.assertEqual(self.vault.get_session(HANDLE, "A"), {})


class CookieExpiryConsistencyTests(unittest.TestCase):
    """Regression: mixed live/expired cookies must not mark a session expired.

    The canonical predicate lives in account_vault.storage_state_expired;
    sso_enrollment.session_expired delegates to it. Both production paths
    (vault session_status and SSO readiness) must agree on every fixture.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "vault.bin")
        self.key = Fernet.generate_key().decode()
        self.env = patch.dict(os.environ, {
            "HUNTER350_ACCOUNT_VAULT_KEY": self.key,
            "HUNTER350_ACCOUNT_VAULT_PATH": self.path,
            "H350_SSO_ENROLL_FILE_A": "",
            "H350_SSO_ENROLL_FILE_B": "",
            "H350_SSO_IDENTITY_URL": "",
            "H350_SSO_DOMAINS": "hcaptcha.com",
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        for name in account_access.credential_env_names(HANDLE).values():
            os.environ.pop(name, None)
        account_access._SSO_VERIFY_ATTEMPTS.clear()
        self.vault = AccountVault(path=self.path, key=self.key)

    def _mixed_state(self, live_value="live-value"):
        return _state([
            _cookie("session", live_value, expires=-1),
            _cookie("persist", "stale-value", expires=10),
        ])

    def _predicates_agree(self, state):
        from hunter350.account_vault import storage_state_expired

        vault_result = storage_state_expired(state)
        sso_result = sso_enrollment.session_expired(state)
        self.assertEqual(vault_result, sso_result)
        return vault_result

    def test_live_session_cookie_plus_expired_persistent_is_not_expired(self):
        self.assertFalse(self._predicates_agree(self._mixed_state()))
        self.vault.put_session(HANDLE, "A", self._mixed_state())
        self.assertFalse(self.vault.session_status(HANDLE)["A"]["expired"])

    def test_only_expired_persistent_cookies_are_expired(self):
        state = _state([_cookie("a", "1", expires=10), _cookie("b", "2", expires=20)])
        self.assertTrue(self._predicates_agree(state))
        self.vault.put_session(HANDLE, "A", state)
        self.assertTrue(self.vault.session_status(HANDLE)["A"]["expired"])

    def test_empty_malformed_and_unusable_collections_are_expired(self):
        for state in (None, {}, {"cookies": []}, {"cookies": "junk"},
                      {"cookies": ["not-a-dict", 42]}, [], "junk"):
            self.assertTrue(self._predicates_agree(state), repr(state))
        # Unparseable expiry behaves like a session cookie (live), matching
        # outbound header selection; identity verification still decides.
        self.assertFalse(self._predicates_agree(
            _state([_cookie("session", "v", expires="never")])))

    def test_expired_cookies_excluded_from_outgoing_header(self):
        header = sso_enrollment.select_cookie_header(
            self._mixed_state(), "https://dashboard.hcaptcha.com/settings")
        self.assertIn("session=live-value", header)
        self.assertNotIn("stale-value", header)

    def test_verification_remains_mandatory_for_nonexpiring_session(self):
        self.vault.put_session(HANDLE, "A", self._mixed_state("live-a"))
        self.vault.put_session(HANDLE, "B", self._mixed_state("live-b"))
        # Not expired, but unverified: readiness must still fail closed.
        self.assertFalse(account_access.sso_sessions_ready(HANDLE))
        calls: list[int] = []
        fetcher = _identity_fetcher({}, calls)
        with patch.object(sso_enrollment, "fetch_identity", side_effect=fetcher):
            self.assertFalse(account_access.ensure_sso_sessions_verified(HANDLE))
        self.assertEqual(calls, [1, 1])  # both slots actually server-checked
        self.assertFalse(account_access.sso_sessions_ready(HANDLE))

    def test_mixed_verified_sessions_reach_pipeline_without_network(self):
        for label, identity, live in (("A", "alpha@example.test", "live-a"),
                                      ("B", "bravo@example.test", "live-b")):
            self.vault.put_session(HANDLE, label, self._mixed_state(live),
                                   identity_fingerprint=identity_fingerprint(identity),
                                   validity="VERIFIED", verified_epoch=time.time())
        self.assertTrue(account_access.sso_sessions_ready(HANDLE))
        with patch.object(sso_enrollment, "fetch_identity",
                          side_effect=AssertionError("network must not be called")):
            self.assertTrue(account_access.ensure_sso_sessions_verified(HANDLE))
        header_a, header_b = account_access.load_program_session_cookies(
            HANDLE, "https://dashboard.hcaptcha.com/settings")
        self.assertEqual(header_a, "session=live-a")
        self.assertEqual(header_b, "session=live-b")
        self.assertNotIn("stale-value", header_a + header_b)


if __name__ == "__main__":
    unittest.main()
