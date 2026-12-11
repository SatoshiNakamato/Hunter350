import json
import os
import unittest
from unittest.mock import patch

from hunter350.validation_coordinator import (
    BatchConfigurationError, load_batch, run_validation_batch,
    run_validation_batch_from_env,
)


class ValidationCoordinatorTests(unittest.TestCase):
    def test_rejects_empty_or_invalid_explicit_configuration(self):
        for raw in ("", "not-json", "{}", '{"plans":[]}'):
            with self.subTest(raw=raw), self.assertRaises(BatchConfigurationError):
                load_batch(raw)

    def test_missing_optional_env_configuration_is_a_successful_skip(self):
        with patch.dict(os.environ, {}, clear=True), patch("builtins.print") as output:
            self.assertEqual(run_validation_batch_from_env(), 0)
        self.assertIn("Autonomous HackerOne discovery and scoped research are unaffected.",
                      output.call_args.args[0])

    def test_rejects_unsupported_validator_instead_of_claiming_it_ran(self):
        raw = json.dumps({"plans": [{"type": "injection", "plan": {}}]})
        with self.assertRaises(BatchConfigurationError):
            load_batch(raw)

    def test_enforces_batch_limit(self):
        raw = json.dumps({"plans": [
            {"type": "api_exposure", "plan": {}} for _ in range(6)
        ]})
        with self.assertRaises(BatchConfigurationError):
            load_batch(raw)

    def test_dispatches_only_existing_validator_types(self):
        raw = json.dumps({"plans": [
            {"type": "authorization", "plan": {"program_handle": "a"}},
            {"type": "api_exposure", "plan": {"program_handle": "b"}},
            {"type": "ssrf", "plan": {"program_handle": "c"}},
        ]})
        with (
            patch("hunter350.validation.run_validation_plan") as auth,
            patch("hunter350.validation.run_auth_plan") as api,
            patch("hunter350.ssrf_validation.run_ssrf_plan") as ssrf,
        ):
            result = run_validation_batch(raw)
        auth.assert_called_once()
        api.assert_called_once()
        ssrf.assert_called_once()
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["hackerone_submissions"], 0)
        self.assertEqual(result["email_recipient"], "Ineed2pnaga@gmail.com")

    def test_failure_is_reported_without_leaking_exception_message(self):
        raw = json.dumps({"plans": [
            {"type": "api_exposure", "plan": {"owner_token": "should-not-appear"}}
        ]})
        with patch("hunter350.validation.run_auth_plan", side_effect=RuntimeError("secret-token-value")):
            result = run_validation_batch(raw)
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["results"][0]["status"], "BLOCKED_OR_FAILED")
        self.assertNotIn("secret-token-value", repr(result))


if __name__ == "__main__":
    unittest.main()
