"""Operator skip for test-account provisioning and setup-request loops."""
import os
import unittest
from unittest.mock import patch

from hunter350.autonomous import _account_setup_skip_enabled
from hunter350.registration import _program_env_handle

SUFFIXED = _program_env_handle("sample-program")


def _env_without_skip():
    return {key: value for key, value in os.environ.items()
            if not key.startswith("H350_ACCT_SETUP_SKIP")}


class AccountSetupSkipTests(unittest.TestCase):
    def test_skip_defaults_to_disabled(self):
        with patch.dict(os.environ, _env_without_skip(), clear=True):
            self.assertFalse(_account_setup_skip_enabled("sample-program"))

    def test_global_plain_and_suffixed_names_enable_the_skip(self):
        cases = (
            ("H350_ACCT_SETUP_SKIP", "true"),
            ("H350_ACCT_SETUP_SKIP_SAMPLE_PROGRAM", "true"),
            (f"H350_ACCT_SETUP_SKIP_{SUFFIXED}", "1"),
            (f"H350_ACCT_SETUP_SKIP_{SUFFIXED}", "yes"),
        )
        for name, value in cases:
            with self.subTest(name=name):
                env = _env_without_skip()
                env[name] = value
                with patch.dict(os.environ, env, clear=True):
                    self.assertTrue(_account_setup_skip_enabled("sample-program"))

    def test_unrelated_skip_names_do_not_enable_the_skip(self):
        env = _env_without_skip()
        env["H350_ACCT_SETUP_SKIP_OTHER_PROGRAM"] = "true"
        with patch.dict(os.environ, env, clear=True):
            self.assertFalse(_account_setup_skip_enabled("sample-program"))

    def test_non_truthy_values_do_not_enable_the_skip(self):
        env = _env_without_skip()
        env["H350_ACCT_SETUP_SKIP"] = "false"
        with patch.dict(os.environ, env, clear=True):
            self.assertFalse(_account_setup_skip_enabled("sample-program"))


if __name__ == "__main__":
    unittest.main()
