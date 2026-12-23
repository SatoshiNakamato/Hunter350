"""Request pacing follows explicit program policy without scanner coupling."""
import unittest

from hunter350.rate_policy import policy_rate_limit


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

    def test_operator_rate_remains_a_ceiling_when_policy_is_looser(self):
        self.assertEqual(policy_rate_limit("Maximum 20 requests per second", 7), (7, "1s"))

    def test_decimal_sub_one_rps_limit_is_never_rounded_up(self):
        self.assertEqual(policy_rate_limit("0.5 requests per second", 10), (1, "2s"))

    def test_hourly_limit_is_respected(self):
        self.assertEqual(policy_rate_limit("500 requests per hour", 10), (500, "60m"))

    def test_comma_separated_hourly_limit_is_parsed(self):
        self.assertEqual(policy_rate_limit("5,000 requests per hour", 10), (5000, "60m"))

    def test_rps_and_rpm_shorthand_are_supported(self):
        self.assertEqual(policy_rate_limit("0.5 rps", 10), (1, "2s"))
        self.assertEqual(policy_rate_limit("30 rpm", 10), (30, "1m"))

    def test_rph_shorthand_and_markdown_policy_are_supported(self):
        self.assertEqual(policy_rate_limit("**5,000 rph**", 10), (5000, "60m"))
        self.assertEqual(policy_rate_limit("`0.5 rps`", 10), (1, "2s"))

    def test_operator_rate_is_fallback_when_policy_has_no_limit(self):
        self.assertEqual(policy_rate_limit("Automated testing is allowed", 7), (7, "1s"))


if __name__ == "__main__":
    unittest.main()
