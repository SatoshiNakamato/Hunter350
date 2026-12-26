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


if __name__ == "__main__":
    unittest.main()
