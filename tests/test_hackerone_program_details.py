"""Tests for current HackerOne program policy retrieval."""
import unittest
from unittest.mock import patch

from hunter350.hackerone import HackerOneError, fetch_program_details


class HackerOneProgramDetailsTests(unittest.TestCase):
    def test_fetches_exact_program_endpoint_and_parses_current_policy(self):
        payload = {"data": {"id": "123", "type": "program", "attributes": {
            "handle": "sample-program", "name": "Sample", "policy": "Automated testing is permitted",
            "state": "public_mode", "submission_state": "open",
            "offers_bounties": True, "open_scope": True,
        }}}
        with patch("hunter350.hackerone._get_json", return_value=payload) as get_json:
            program = fetch_program_details("sample-program")
        get_json.assert_called_once_with(
            "https://api.hackerone.com/v1/hackers/programs/sample-program"
        )
        self.assertEqual(program["policy"], "Automated testing is permitted")
        self.assertTrue(program["research_eligible"])

    def test_invalid_handle_is_rejected_before_api_request(self):
        with patch("hunter350.hackerone._get_json") as get_json:
            with self.assertRaises(HackerOneError):
                fetch_program_details("../other-program")
        get_json.assert_not_called()

    def test_unexpected_data_shape_reports_only_safe_shape_metadata(self):
        payload = {"data": [{"id": "123"}], "links": {}}
        with patch("hunter350.hackerone._get_json", return_value=payload):
            with self.assertRaisesRegex(
                HackerOneError,
                r"data_type=list; top_level_keys=data,links",
            ):
                fetch_program_details("sample-program")

    def test_mismatched_program_response_fails_closed(self):
        payload = {"data": {"id": "123", "type": "program", "attributes": {
            "handle": "different-program", "policy": "Automated testing is permitted",
            "state": "public_mode", "submission_state": "open",
        }}}
        with patch("hunter350.hackerone._get_json", return_value=payload):
            with self.assertRaises(HackerOneError):
                fetch_program_details("sample-program")


if __name__ == "__main__":
    unittest.main()
