"""Request pacing follows explicit program policy without scanner coupling."""
import os
import unittest
from unittest.mock import patch

from hunter350.rate_policy import (
    effective_rate_limit,
    policy_rate_limit,
    request_delay_seconds,
)


class RatePolicyTests(unittest.TestCase):
    def test_explicit_requests_per_second_limit(self):
        self.assertEqual(policy_rate_limit("Maximum 2 requests per second", 10), (2, "1s"))

    def test_explicit_requests_per_minute_limit(self):
        self.assertEqual(policy_rate_limit("No more than 12 requests per minute", 10), (12, "1m"))

    def test_stricter_of_multiple_policy_limits_wins(self):
        self.assertEqual(
            policy_rate_limit("Maximum 5 requests per second; 12 requests per minute", 10),
            (12, "1m"),
        )

    def test_number_word_rate_limit_is_parsed(self):
        self.assertEqual(
            policy_rate_limit("Scanners must not send more than five requests per second", 10),
            (5, "1s"),
        )

    def test_number_word_requests_per_minute_limit_is_parsed(self):
        self.assertEqual(
            policy_rate_limit("No more than twelve requests per minute", 10),
            (12, "1m"),
        )

    def test_operator_rate_remains_a_ceiling_when_policy_is_looser(self):
        self.assertEqual(policy_rate_limit("Maximum 20 requests per second", 7), (7, "1s"))

    def test_operator_rate_is_fallback_when_policy_has_no_limit(self):
        self.assertEqual(policy_rate_limit("Automated testing is allowed", 7), (7, "1s"))


    def test_decimal_rate_is_rounded_down_conservatively(self):
        self.assertEqual(policy_rate_limit("Maximum 0.5 requests per second", 10), (1, "2s"))

    def test_hourly_rate_is_converted_to_a_conservative_interval(self):
        self.assertEqual(policy_rate_limit("500 requests per hour", 10), (1, "8s"))

    def test_number_word_and_fractional_rate_limits_are_parsed(self):
        self.assertEqual(policy_rate_limit("Scanners must not send more than five requests per second", 10), (5, "1s"))

    def test_worker_delay_honors_stricter_asset_hourly_limit(self):
        from hunter350.autonomous import _program_request_delay

        program = {
            "policy": "Maximum 5 requests per second",
            "_scope": [{"attributes": {"instruction": "1 request per hour"}}],
        }
        with patch.dict(os.environ, {"HUNTER350_REQUEST_DELAY": "0.1", "HUNTER350_REQUEST_RATE_LIMIT": "10"}):
            self.assertEqual(_program_request_delay(program), 3600.0)

    def test_shared_request_spacing_preserves_fractional_and_hourly_limits(self):
        self.assertAlmostEqual(request_delay_seconds("Maximum 5 requests per second", "", 10), 0.2)
        self.assertEqual(request_delay_seconds("1 request per minute", "", 10), 60.0)
        self.assertEqual(request_delay_seconds("1 request per hour", "", 10), 3600.0)
    def test_asset_instruction_can_only_tighten_program_rate(self):
        self.assertEqual(
            effective_rate_limit("Maximum 5 requests per second", "Maximum 1 request per minute", 10),
            (1, "1m"),
        )
if __name__ == "__main__":
    unittest.main()
