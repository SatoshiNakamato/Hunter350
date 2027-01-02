"""Autonomous account lifecycle: policy-driven registration and verification.

The bot registers accounts only within the permission the target program
actually publishes (hard maximum two per program, one when the program
permits just one), completes supported email verification through the
operator's configured mailbox, and never guesses codes or bypasses controls.
All transports are faked or loopback-free mocks here: no real accounts, no
real mailbox, no network.
"""
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350.account_vault import AccountVault
from hunter350.registration import RegistrationResult, _program_env_handle

SAMPLE = _program_env_handle("sample-program")
ENDPOINT = "https://app.example/api/register"
LOGIN_ENDPOINT = "https://app.example/api/login"
VERIFY_ENDPOINT = "https://app.example/api/verify-email"
MULTI_POLICY = ("Automated testing is allowed. Account registration is allowed. "
                "Multiple test accounts are allowed.")
SINGLE_POLICY = "Automated testing is allowed. Account registration is permitted for researchers."
CAP_POLICY = "Account registration is permitted; maximum of one test account."
EMAIL_A = "operator-a@example.com"
EMAIL_B = "operator-b@example.com"


def _program(policy):
    return {"handle": "sample-program", "research_eligible": True, "policy": policy}


def _provision(policy, fake_provision, *, extra_env=None, program=None):
    """Run provision_configured_program_accounts with faked scope/adapter."""
    from hunter350 import registration

    calls = []

    def counting_provision(**kwargs):
        calls.append(kwargs)
        return fake_provision(**kwargs)

    directory = tempfile.mkdtemp(prefix="h350-lifecycle-")
    key = Fernet.generate_key().decode()
    vault_path = str(Path(directory) / "vault.bin")
    env = {
        "HUNTER350_ACCOUNT_VAULT_KEY": key,
        "HUNTER350_ACCOUNT_VAULT_PATH": vault_path,
        f"H350_REG_{SAMPLE}_ENABLED": "true",
        f"H350_REG_{SAMPLE}_CONSENT": "true",
        f"H350_REG_{SAMPLE}_ENDPOINT": ENDPOINT,
        f"H350_REG_{SAMPLE}_A_EMAIL": EMAIL_A,
        f"H350_REG_{SAMPLE}_B_EMAIL": EMAIL_B,
        "HUNTER350_MAILBOX_POLL_INTERVAL_SECONDS": "0",
        "HUNTER350_MAILBOX_POLL_ATTEMPTS": "1",
    }
    env.update(extra_env or {})
    asset = SimpleNamespace(identifier="app.example", instruction="")
    with patch.dict(os.environ, env, clear=False), \
         patch("hunter350.program_library.fetch_program_details",
               return_value=program or _program(policy)), \
         patch("hunter350.registration._eligible_registration_assets",
               return_value=[asset]), \
         patch("hunter350.registration._registration_endpoint_is_currently_allowed",
               return_value=True), \
         patch.object(registration.ExplicitRestJsonAdapter, "provision",
                      side_effect=counting_provision):
        result = registration.provision_configured_program_accounts(
            program or _program(policy))
    return result, calls, vault_path, key


def _created(label=None, **kwargs):
    return RegistrationResult("CREATED_EPHEMERAL", "fake", kwargs.get("account_label", label or "A"),
                                token="tok-" + kwargs.get("account_label", label or "A"))


class PolicyLimitTests(unittest.TestCase):
    def test_single_explicit_permission_limits_to_one(self):
        from hunter350.account_access import account_creation_limit
        self.assertEqual(account_creation_limit(SINGLE_POLICY), 1)

    def test_explicit_one_account_cap_limits_to_one_not_zero(self):
        from hunter350.account_access import account_creation_limit
        self.assertEqual(account_creation_limit(CAP_POLICY), 1)
        self.assertEqual(account_creation_limit(
            "Account registration is allowed. One account per researcher."), 1)

    def test_multiple_explicit_permission_limits_to_two(self):
        from hunter350.account_access import account_creation_limit
        self.assertEqual(account_creation_limit(MULTI_POLICY), 2)

    def test_written_authorization_for_multiple_still_permits_single(self):
        from hunter350.account_access import account_creation_limit
        self.assertEqual(account_creation_limit(
            "Account registration is permitted. Registering for more than one "
            "account requires written authorization from the program."), 1)

    def test_written_authorization_for_signup_permits_none(self):
        from hunter350.account_access import account_creation_limit
        self.assertEqual(account_creation_limit(
            "Account registration is allowed only with written authorization."), 0)

    def test_liquid_web_snapshot_permits_none(self):
        # Liquid Web publishes only "Do not mass create accounts or
        # services." for accounts: that prohibits mass creation without
        # explicitly authorizing ordinary registration, so the limit is 0
        # because permission is UNCLEAR — not because the wording is
        # misread as a blanket prohibition on every single account.
        from hunter350 import policy as hunter_policy
        from hunter350.account_access import (
            account_creation_limit,
            signup_permission_status,
        )
        from hunter350.program_library import load_program
        text = load_program("liquid-web")["policy"]
        self.assertIn("Do not mass create accounts or services.", text)
        self.assertEqual(account_creation_limit(text), 0)
        self.assertEqual(
            signup_permission_status(text), "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertFalse(hunter_policy.activity_policy_allows(
            text, activity="account_creation_single"))
        self.assertFalse(hunter_policy.activity_policy_allows(
            text, activity="account_creation"))
        exact = "Do not mass create accounts or services."
        self.assertEqual(account_creation_limit(exact), 0)
        self.assertEqual(
            signup_permission_status(exact), "ACCOUNT_CREATION_PERMISSION_UNCLEAR")

    def test_operator_cap_env_lowers_but_never_raises_above_two(self):
        from hunter350.account_access import account_creation_limit
        with patch.dict(os.environ, {"HUNTER350_MAX_ACCOUNTS_PER_PROGRAM": "1"}):
            self.assertEqual(account_creation_limit(MULTI_POLICY), 1)
        with patch.dict(os.environ, {"HUNTER350_MAX_ACCOUNTS_PER_PROGRAM": "9"}):
            self.assertEqual(account_creation_limit(MULTI_POLICY), 2)
        with patch.dict(os.environ, {"HUNTER350_MAX_ACCOUNTS_PER_PROGRAM": "0"}):
            self.assertEqual(account_creation_limit(MULTI_POLICY), 0)

    def test_malformed_policy_permits_none(self):
        from hunter350.account_access import account_creation_limit
        for policy in (None, "", "no statement about accounts"):
            with self.subTest(policy=policy):
                self.assertEqual(account_creation_limit(policy), 0)


class PolicyDrivenProvisioningTests(unittest.TestCase):
    def test_single_permitted_policy_creates_exactly_one_account(self):
        result, calls, vault_path, key = _provision(SINGLE_POLICY, _created)
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["permitted_max_accounts"], 1)
        self.assertEqual([c["account_label"] for c in calls], ["A"])
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertEqual(row["status"], "CREATED")
        self.assertEqual(row["access_token"], "tok-A")
        self.assertEqual(row["permitted_max_accounts"], 1)

    def test_capped_policy_creates_one_account(self):
        result, calls, _, _ = _provision(CAP_POLICY, _created)
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(result["created"], 1)
        self.assertEqual([c["account_label"] for c in calls], ["A"])

    def test_multiple_permitted_still_creates_two(self):
        result, calls, _, _ = _provision(MULTI_POLICY, _created)
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(result["created"], 2)
        self.assertEqual([c["account_label"] for c in calls], ["A", "B"])

    def test_operator_cap_one_creates_one_despite_multiple_permission(self):
        result, calls, _, _ = _provision(
            MULTI_POLICY, _created,
            extra_env={"HUNTER350_MAX_ACCOUNTS_PER_PROGRAM": "1"})
        self.assertEqual(result["created"], 1)
        self.assertEqual([c["account_label"] for c in calls], ["A"])

    def test_second_run_never_reprovisions(self):
        state = {"count": 0}

        def fake(**kwargs):
            state["count"] += 1
            return _created(**kwargs)

        first, _, vault_path, key = _provision(SINGLE_POLICY, fake)
        self.assertEqual(first["created"], 1)
        # Second run against the same vault: no further adapter calls.
        from hunter350 import registration
        env = {
            "HUNTER350_ACCOUNT_VAULT_KEY": key,
            "HUNTER350_ACCOUNT_VAULT_PATH": vault_path,
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_CONSENT": "true",
            f"H350_REG_{SAMPLE}_ENDPOINT": ENDPOINT,
        }
        asset = SimpleNamespace(identifier="app.example", instruction="")
        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.program_library.fetch_program_details",
                   return_value=_program(SINGLE_POLICY)), \
             patch("hunter350.registration._eligible_registration_assets",
                   return_value=[asset]), \
             patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                   return_value=True), \
             patch.object(registration.ExplicitRestJsonAdapter, "provision",
                          side_effect=fake):
            second = registration.provision_configured_program_accounts(_program(SINGLE_POLICY))
        self.assertEqual(state["count"], 1)
        self.assertEqual(second["accounts"].get("A"), "ALREADY_CREATED")

    def test_global_registration_email_fallback_builds_field_map(self):
        def fake(**kwargs):
            return _created(**kwargs)

        result, calls, _, _ = _provision(
            SINGLE_POLICY, fake,
            extra_env={
                f"H350_REG_{SAMPLE}_A_EMAIL": "",
                f"H350_REG_{SAMPLE}_B_EMAIL": "",
                "HUNTER350_REGISTRATION_EMAIL_A": "global-a@example.com",
                "HUNTER350_REGISTRATION_EMAIL_B": "global-b@example.com",
            })
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(calls[0]["field_map"]["email"],
                         "$ENV:HUNTER350_REGISTRATION_EMAIL_A")

    def test_concurrent_shared_vault_registers_once(self):
        from hunter350 import registration
        directory = tempfile.mkdtemp(prefix="h350-concurrent-")
        key = Fernet.generate_key().decode()
        vault_path = str(Path(directory) / "vault.bin")
        env = {
            "HUNTER350_ACCOUNT_VAULT_KEY": key,
            "HUNTER350_ACCOUNT_VAULT_PATH": vault_path,
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_CONSENT": "true",
            f"H350_REG_{SAMPLE}_ENDPOINT": ENDPOINT,
            f"H350_REG_{SAMPLE}_A_EMAIL": EMAIL_A,
            f"H350_REG_{SAMPLE}_B_EMAIL": EMAIL_B,
        }
        calls = []
        lock = threading.Lock()

        def slow_fake(**kwargs):
            with lock:
                calls.append(kwargs["account_label"])
            import time as _time
            _time.sleep(0.25)
            return _created(**kwargs)

        asset = SimpleNamespace(identifier="app.example", instruction="")
        results = []

        def run():
            results.append(registration.provision_configured_program_accounts(
                _program(SINGLE_POLICY)))

        # Patches are entered once from the main thread (os.environ and
        # module attributes are process-global); worker threads only call
        # the function, so no per-thread patch state can leak afterwards.
        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.program_library.fetch_program_details",
                   return_value=_program(SINGLE_POLICY)), \
             patch("hunter350.registration._eligible_registration_assets",
                   return_value=[asset]), \
             patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                   return_value=True), \
             patch.object(registration.ExplicitRestJsonAdapter, "provision",
                          side_effect=slow_fake):
            threads = [threading.Thread(target=run) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
        self.assertEqual(calls, ["A"])


class VerificationLifecycleTests(unittest.TestCase):
    USERNAME = "h350-a-0123456789abcdef"
    PASSWORD = "generated-password-value-123"

    def _verifying_adapter(self, **kwargs):
        return RegistrationResult(
            "VERIFICATION_REQUIRED", "fake", kwargs["account_label"],
            verification_required=True, username=self.USERNAME,
            password=self.PASSWORD, detail="confirm by email")

    def _mailbox_env(self):
        return {
            "HUNTER350_MAILBOX_A_USER": EMAIL_A,
            "HUNTER350_MAILBOX_A_PASSWORD": "app-password-a",
            f"H350_REG_{SAMPLE}_LOGIN_ENDPOINT": LOGIN_ENDPOINT,
        }

    def test_verification_required_without_mailbox_persists_pending_operator(self):
        result, _, vault_path, key = _provision(SINGLE_POLICY, self._verifying_adapter)
        self.assertEqual(result["status"], "VERIFICATION_PENDING_OPERATOR")
        vault = AccountVault(path=vault_path, key=key)
        row = vault.get("sample-program", "A")
        self.assertEqual(row["status"], "VERIFICATION_PENDING_OPERATOR")
        self.assertEqual(row["username"], self.USERNAME)
        self.assertEqual(row["password"], self.PASSWORD)
        self.assertEqual(row["registration_email"], EMAIL_A)
        self.assertEqual(row["policy_status"], "ACCOUNT_CREATION_PERMITTED_SINGLE")
        vault_bytes = Path(vault_path).read_bytes()
        self.assertNotIn(self.PASSWORD.encode(), vault_bytes)
        self.assertNotIn(EMAIL_A.encode(), vault_bytes)

    def test_mailbox_link_then_login_completes_creation(self):
        from hunter350 import mailbox

        message = mailbox.MailboxMessage(
            message_id="<m1@example.com>", subject="Confirm your account",
            sender="noreply@app.example", recipients=(EMAIL_A,),
            date_epoch=2_000_000_000.0,
            text="Welcome. Confirm your account: "
                 "https://app.example/verify?token=abc123 please.")
        posts = []

        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit=-1):
                return json.dumps({"access_token": "login-token-a"}).encode()

        def fake_opener(url, *handlers):
            class Opener:
                def open(self, request, timeout=0):
                    posts.append((request.full_url, request.data))
                    return FakeResponse()
            return Opener()

        with patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]), \
             patch("hunter350.account_lifecycle.fetch_verification_link",
                   return_value=(200, "Your account is verified. Welcome.")), \
             patch("hunter350.account_lifecycle.safe_https_opener",
                   side_effect=fake_opener):
            result, calls, vault_path, key = _provision(
                SINGLE_POLICY, self._verifying_adapter,
                extra_env=self._mailbox_env())
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(len(calls), 1)  # registered exactly once
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertEqual(row["status"], "CREATED")
        self.assertEqual(row["access_token"], "login-token-a")
        self.assertIn("<m1@example.com>", row["verification_message_ids"])
        self.assertEqual(posts and posts[0][0], LOGIN_ENDPOINT)

    def test_interrupted_verification_resumes_without_reregistering(self):
        from hunter350 import mailbox, registration

        message = mailbox.MailboxMessage(
            message_id="<m2@example.com>", subject="Verify your email",
            sender="noreply@app.example", recipients=(EMAIL_A,),
            date_epoch=2_000_000_000.0,
            text="Verify: https://app.example/confirm?token=xyz789")
        directory = tempfile.mkdtemp(prefix="h350-resume-")
        key = Fernet.generate_key().decode()
        vault_path = str(Path(directory) / "vault.bin")
        vault = AccountVault(path=vault_path, key=key)
        vault.put("sample-program", "A", {
            "status": "VERIFICATION_REQUIRED",
            "username": self.USERNAME, "password": self.PASSWORD,
            "registration_email": EMAIL_A,
            "registration_host": "app.example",
            "policy_status": "ACCOUNT_CREATION_PERMITTED_SINGLE",
            "permitted_max_accounts": 1,
            "created_at": "2026-01-01T00:00:00+00:00",
            "verification_message_ids": [],
        })
        env = {
            "HUNTER350_ACCOUNT_VAULT_KEY": key,
            "HUNTER350_ACCOUNT_VAULT_PATH": vault_path,
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_CONSENT": "true",
            f"H350_REG_{SAMPLE}_ENDPOINT": ENDPOINT,
            f"H350_REG_{SAMPLE}_A_EMAIL": EMAIL_A,
            f"H350_REG_{SAMPLE}_LOGIN_ENDPOINT": LOGIN_ENDPOINT,
            "HUNTER350_MAILBOX_A_USER": EMAIL_A,
            "HUNTER350_MAILBOX_A_PASSWORD": "app-password-a",
            "HUNTER350_MAILBOX_POLL_INTERVAL_SECONDS": "0",
            "HUNTER350_MAILBOX_POLL_ATTEMPTS": "1",
        }
        asset = SimpleNamespace(identifier="app.example", instruction="")

        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit=-1):
                return json.dumps({"access_token": "resumed-token"}).encode()

        def fake_opener(url, *handlers):
            class Opener:
                def open(self, request, timeout=0):
                    return FakeResponse()
            return Opener()

        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.program_library.fetch_program_details",
                   return_value=_program(SINGLE_POLICY)), \
             patch("hunter350.registration._eligible_registration_assets",
                   return_value=[asset]), \
             patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                   return_value=True), \
             patch.object(registration.ExplicitRestJsonAdapter, "provision") as adapter, \
             patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]), \
             patch("hunter350.account_lifecycle.fetch_verification_link",
                   return_value=(200, "Verified")), \
             patch("hunter350.account_lifecycle.safe_https_opener",
                   side_effect=fake_opener):
            result = registration.provision_configured_program_accounts(_program(SINGLE_POLICY))
        adapter.assert_not_called()
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertEqual(row["status"], "CREATED")
        self.assertEqual(row["access_token"], "resumed-token")

    def test_otp_submitted_once_to_configured_endpoint(self):
        from hunter350 import mailbox

        message = mailbox.MailboxMessage(
            message_id="<m3@example.com>", subject="Your verification code",
            sender="noreply@app.example", recipients=(EMAIL_A,),
            date_epoch=2_000_000_000.0,
            text="Your one-time verification code is 482913. It expires soon.")
        bodies = []

        class FakeResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit=-1):
                return json.dumps({"access_token": "otp-login-token"}).encode()

        def fake_opener(url, *handlers):
            class Opener:
                def open(self, request, timeout=0):
                    bodies.append((request.full_url, json.loads(request.data)))
                    return FakeResponse()
            return Opener()

        with patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]), \
             patch("hunter350.account_lifecycle.safe_https_opener",
                   side_effect=fake_opener):
            result, _, vault_path, key = _provision(
                SINGLE_POLICY, self._verifying_adapter,
                extra_env={**self._mailbox_env(),
                           f"H350_REG_{SAMPLE}_A_VERIFY_ENDPOINT": VERIFY_ENDPOINT})
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        verify_posts = [b for b in bodies if b[0] == VERIFY_ENDPOINT]
        self.assertEqual(len(verify_posts), 1)
        self.assertEqual(verify_posts[0][1]["code"], "482913")
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertEqual(row["access_token"], "otp-login-token")
        # The one-time code itself is never persisted.
        self.assertNotIn("482913", json.dumps(row))

    def test_otp_without_endpoint_stays_pending_and_is_never_guessed(self):
        from hunter350 import mailbox

        message = mailbox.MailboxMessage(
            message_id="<m4@example.com>", subject="Your verification code",
            sender="noreply@app.example", recipients=(EMAIL_A,),
            date_epoch=2_000_000_000.0,
            text="Your one-time verification code is 482913.")
        with patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]):
            result, _, vault_path, key = _provision(
                SINGLE_POLICY, self._verifying_adapter,
                extra_env={k: v for k, v in self._mailbox_env().items()
                           if "LOGIN" not in k})
        self.assertEqual(result["status"], "VERIFICATION_PENDING_OPERATOR")
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertNotIn("482913", json.dumps(row))

    def test_expired_link_is_terminal_and_never_reregisters(self):
        from hunter350 import mailbox, registration

        message = mailbox.MailboxMessage(
            message_id="<m5@example.com>", subject="Confirm your account",
            sender="noreply@app.example", recipients=(EMAIL_A,),
            date_epoch=2_000_000_000.0,
            text="Confirm: https://app.example/verify?token=old")
        with patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]), \
             patch("hunter350.account_lifecycle.fetch_verification_link",
                   return_value=(410, "This verification link has expired.")):
            result, _, vault_path, key = _provision(
                SINGLE_POLICY, self._verifying_adapter,
                extra_env=self._mailbox_env())
        self.assertEqual(result["status"], "VERIFICATION_EXPIRED")
        row = AccountVault(path=vault_path, key=key).get("sample-program", "A")
        self.assertEqual(row["status"], "VERIFICATION_EXPIRED")

        env = {
            "HUNTER350_ACCOUNT_VAULT_KEY": key,
            "HUNTER350_ACCOUNT_VAULT_PATH": vault_path,
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_CONSENT": "true",
            f"H350_REG_{SAMPLE}_ENDPOINT": ENDPOINT,
        }
        asset = SimpleNamespace(identifier="app.example", instruction="")
        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.program_library.fetch_program_details",
                   return_value=_program(SINGLE_POLICY)), \
             patch("hunter350.registration._eligible_registration_assets",
                   return_value=[asset]), \
             patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                   return_value=True), \
             patch.object(registration.ExplicitRestJsonAdapter, "provision") as adapter:
            second = registration.provision_configured_program_accounts(_program(SINGLE_POLICY))
        adapter.assert_not_called()
        self.assertEqual(second["status"], "VERIFICATION_EXPIRED")

    def test_unrelated_message_is_ignored(self):
        from hunter350 import mailbox

        message = mailbox.MailboxMessage(
            message_id="<m6@example.com>", subject="Confirm your other account",
            sender="noreply@app.example", recipients=("someone-else@example.com",),
            date_epoch=2_000_000_000.0,
            text="Confirm: https://app.example/verify?token=nope")
        with patch("hunter350.account_lifecycle.fetch_verification_messages",
                   return_value=[message]), \
             patch("hunter350.account_lifecycle.fetch_verification_link") as fetcher:
            result, _, _, _ = _provision(
                SINGLE_POLICY, self._verifying_adapter,
                extra_env=self._mailbox_env())
        fetcher.assert_not_called()
        self.assertEqual(result["status"], "VERIFICATION_PENDING_OPERATOR")

    def test_no_secrets_in_result_or_stdout(self):
        secret_token = "tok-A"

        def fake(**kwargs):
            result = _created(**kwargs)
            return result

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            result, _, _, _ = _provision(SINGLE_POLICY, fake)
        self.assertNotIn(secret_token, buffer.getvalue())
        self.assertNotIn(secret_token, json.dumps(result))
        self.assertNotIn(self.PASSWORD, buffer.getvalue())


class MailboxExtractionTests(unittest.TestCase):
    def _raw(self, *, to=EMAIL_A, subject="Confirm your account", body=""):
        return (
            f"From: noreply@app.example\r\nTo: {to}\r\nSubject: {subject}\r\n"
            "Date: Wed, 01 Jan 2036 00:00:00 +0000\r\nMessage-ID: <raw1@example.com>\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n" + body
        ).encode()

    def test_parse_and_extract_ranked_link(self):
        from hunter350 import mailbox
        message = mailbox.parse_raw_message(self._raw(
            body="Visit https://app.example/home or confirm now: "
                 "https://app.example/verify-email?token=t1. Thanks!"))
        self.assertIn(EMAIL_A, message.recipients)
        action = mailbox.extract_verification_action(
            [message], address=EMAIL_A, not_before_epoch=0)
        self.assertEqual(action["message_id"], "<raw1@example.com>")
        self.assertEqual(action["links"][0],
                         "https://app.example/verify-email?token=t1")

    def test_processed_ids_are_skipped(self):
        from hunter350 import mailbox
        message = mailbox.parse_raw_message(self._raw(
            body="Confirm: https://app.example/verify?token=t2"))
        action = mailbox.extract_verification_action(
            [message], address=EMAIL_A, not_before_epoch=0,
            processed_ids=["<raw1@example.com>"])
        self.assertEqual(action, {})

    def test_otp_extraction(self):
        from hunter350 import mailbox
        message = mailbox.parse_raw_message(self._raw(
            subject="Verification code",
            body="Your verification code is 731204. Do not share it."))
        action = mailbox.extract_verification_action(
            [message], address=EMAIL_A, not_before_epoch=0)
        self.assertEqual(action["otp"], "731204")

    def test_stale_message_ignored(self):
        from hunter350 import mailbox
        message = mailbox.parse_raw_message(self._raw(
            body="Confirm: https://app.example/verify?token=t3"))
        action = mailbox.extract_verification_action(
            [message], address=EMAIL_A, not_before_epoch=2_100_000_000.0)
        self.assertEqual(action, {})


class _FakeElement:
    def __init__(self, attributes):
        self._attributes = attributes

    def get_attribute(self, name):
        return self._attributes.get(name)


class _FakePage:
    def __init__(self, *, initial_html, after_submit_html=""):
        self._html = initial_html
        self._after = after_submit_html
        self.fills = {}
        self.clicks = 0
        self.submitted = False

    def goto(self, url, timeout=0):
        self.url = url

    def content(self):
        return self._after if self.submitted else self._html

    def fill(self, selector, value):
        self.fills[selector] = value

    def click(self, selector, timeout=0):
        self.clicks += 1
        self.submitted = True

    def wait_for_timeout(self, milliseconds):
        return None

    def query_selector_all(self, selector):
        return []


SIGNUP_HTML = (
    "<html><body><form action='/register' method='post'>"
    "<input name='email' type='email'><input name='username' type='text'>"
    "<input name='password' type='password'>"
    "<input name='password_confirmation' type='password'>"
    "<button type='submit'>Create account</button></form></body></html>")


class BrowserFormTests(unittest.TestCase):
    def test_fills_and_submits_once(self):
        from hunter350.browser_registration import provision_with_page
        page = _FakePage(initial_html=SIGNUP_HTML,
                         after_submit_html="<p>Please verify your email to continue.</p>")
        result = provision_with_page(
            page, form_url="https://app.example/signup",
            email=EMAIL_A, username="h350-a-x", password="pw-value-1",
            scope_check=lambda url: url.startswith("https://app.example/"))
        self.assertEqual(result.status, "VERIFICATION_REQUIRED")
        self.assertEqual(result.username, "h350-a-x")
        self.assertEqual(result.password, "pw-value-1")
        self.assertEqual(page.clicks, 1)
        self.assertTrue(any(EMAIL_A in v for v in page.fills.values()))

    def test_captcha_present_aborts_without_submit(self):
        from hunter350.browser_registration import provision_with_page
        html = SIGNUP_HTML.replace(
            "</form>", "<div class='h-captcha'></div></form>")
        page = _FakePage(initial_html=html)
        result = provision_with_page(
            page, form_url="https://app.example/signup",
            email=EMAIL_A, username="h350-a-x", password="pw-value-1",
            scope_check=lambda url: True)
        self.assertEqual(result.status, "OPERATOR_REQUIRED")
        self.assertEqual(page.clicks, 0)
        self.assertEqual(page.fills, {})

    def test_cross_origin_action_blocked(self):
        from hunter350.browser_registration import provision_with_page
        html = SIGNUP_HTML.replace("action='/register'",
                                   "action='https://other.example/register'")
        page = _FakePage(initial_html=html)
        result = provision_with_page(
            page, form_url="https://app.example/signup",
            email=EMAIL_A, username="h350-a-x", password="pw-value-1",
            scope_check=lambda url: True)
        self.assertEqual(page.clicks, 0)
        self.assertNotEqual(result.status, "VERIFICATION_REQUIRED")
        self.assertIn("CROSS_ORIGIN", result.detail)

    def test_unknown_required_field_aborts_without_submit(self):
        from hunter350.browser_registration import provision_with_page
        html = SIGNUP_HTML.replace(
            "<button", "<input name='phone' type='tel'><button")
        page = _FakePage(initial_html=html)
        result = provision_with_page(
            page, form_url="https://app.example/signup",
            email=EMAIL_A, username="h350-a-x", password="pw-value-1",
            scope_check=lambda url: True)
        self.assertEqual(page.clicks, 0)
        self.assertIn("UNSUPPORTED_REQUIRED_FIELD", result.detail)


if __name__ == "__main__":
    unittest.main()


class VerifiedResumeTests(unittest.TestCase):
    """A VERIFIED row (verification done, login pending) must resume at the
    login step — never downgrade to pending-operator or re-poll the mailbox
    as if verification had never happened."""

    def _seed_verified(self, vault):
        vault.put("sample-program", "A", {
            "status": "VERIFIED", "username": "h350-a-x", "password": "pw-value-9",
            "registration_email": EMAIL_A, "registration_host": "app.example",
            "created_at": "2026-01-01T00:00:00+00:00",
            "verification_message_ids": ["<done@example.com>"],
        })

    def _run_complete(self, vault, env):
        from hunter350 import account_lifecycle
        calls = {"mailbox": 0}

        def fake_fetch(address, since_epoch):
            calls["mailbox"] += 1
            return []

        class FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit=-1):
                return json.dumps({"access_token": "tok-after-login"}).encode()

        def fake_opener(url, *handlers):
            class Op:
                def open(self, request, timeout=0):
                    return FakeResp()
            return Op()

        with patch.dict(os.environ, env, clear=False), \
             patch("hunter350.account_lifecycle.fetch_verification_messages",
                   side_effect=fake_fetch), \
             patch("hunter350.account_lifecycle.safe_https_opener",
                   side_effect=fake_opener):
            outcome = account_lifecycle.complete_account_verification(
                vault=vault, handle="sample-program", env_handle=SAMPLE, label="A",
                scope_check=lambda url: True)
        return outcome, calls

    def test_verified_row_resumes_login_without_mailbox_poll(self):
        directory = tempfile.mkdtemp(prefix="h350-verified-")
        key = Fernet.generate_key().decode()
        vault = AccountVault(path=str(Path(directory) / "v.bin"), key=key)
        self._seed_verified(vault)
        env = {
            f"H350_REG_{SAMPLE}_LOGIN_ENDPOINT": LOGIN_ENDPOINT,
            "HUNTER350_MAILBOX_A_USER": EMAIL_A,
            "HUNTER350_MAILBOX_A_PASSWORD": "app-password-a",
            "HUNTER350_MAILBOX_POLL_ATTEMPTS": "1",
            "HUNTER350_MAILBOX_POLL_INTERVAL_SECONDS": "0",
        }
        outcome, calls = self._run_complete(vault, env)
        self.assertEqual(outcome["status"], "CREATED")
        self.assertEqual(calls["mailbox"], 0)
        row = vault.get("sample-program", "A")
        self.assertEqual(row["status"], "CREATED")
        self.assertEqual(row["access_token"], "tok-after-login")

    def test_verified_row_without_login_endpoint_stays_verified(self):
        directory = tempfile.mkdtemp(prefix="h350-verified-")
        key = Fernet.generate_key().decode()
        vault = AccountVault(path=str(Path(directory) / "v.bin"), key=key)
        self._seed_verified(vault)
        outcome, _calls = self._run_complete(vault, {})
        self.assertEqual(outcome["status"], "VERIFIED")
        self.assertEqual(outcome["detail"], "LOGIN_ENDPOINT_NOT_CONFIGURED")
        self.assertEqual(vault.get("sample-program", "A")["status"], "VERIFIED")


class BrowserDnsPinningTests(unittest.TestCase):
    def test_dns_resolution_failure_blocks_before_launch(self):
        from hunter350.browser_registration import provision_browser_registration
        with patch("hunter350.browser_registration.socket.gethostbyname",
                   side_effect=OSError("dns down")), \
             patch("playwright.sync_api.sync_playwright",
                   side_effect=AssertionError("Chromium launch attempted")):
            result = provision_browser_registration(
                form_url="https://app.example/signup", email=EMAIL_A,
                username="h350-a-x", password="pw-value-1",
                scope_check=lambda url: True)
        self.assertEqual(result.status, "REGISTRATION_BLOCKED")
        self.assertIn("DNS_PINNING_UNAVAILABLE", result.detail)
