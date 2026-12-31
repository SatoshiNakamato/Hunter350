"""Standalone synthetic authorization validators must honor live authorization gates."""
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import URLError

from hunter350.validation import (
    ValidationError,
    _request_once,
    run_auth_plan,
    run_validation_plan_data,
)


class ValidationAuthorizationTests(unittest.TestCase):
    def test_live_validation_uses_program_specific_user_agent(self):
        from hunter350.autonomous_validation import _request

        response = MagicMock()
        response.__enter__.return_value.status = 200
        response.__enter__.return_value.headers = {}
        response.__enter__.return_value.read.return_value = b""
        with patch("hunter350.autonomous_validation.user_agent_for_url",
                   return_value="wickrvrpresearcher_iNeed2p"), \
             patch("hunter350.autonomous_validation.safe_https_opener") as opener:
            opener.return_value.open.return_value = response
            _request("https://admin.wickr.com/api/health", headers={"User-Agent": "unapproved-override"})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "wickrvrpresearcher_iNeed2p")

    def test_request_is_not_sent_when_authorization_is_revoked(self):
        with patch("hunter350.validation.safe_https_opener") as opener, self.assertRaises(ValidationError):
            _request_once("https://example.com/resource", None, lambda: False)
        opener.assert_not_called()

    def test_resolver_failure_becomes_validation_error_not_raw_urlerror(self):
        # safe_https_opener performs DNS preflight at construction; that
        # construction must stay inside _request_once's transport handler
        # (the same pattern surface discovery already fixed) or a resolver
        # URLError escapes instead of the documented ValidationError.
        with patch("hunter350.validation.safe_https_opener",
                   side_effect=URLError("dns failure")), \
             self.assertRaisesRegex(ValidationError, "Target request failed: URLError"):
            _request_once("https://example.com/resource", None, lambda: True)

    def test_auth_plan_ignores_obsolete_global_toggle_but_checks_live_scope(self):
        plan = {
            "program_handle": "sample-program", "scope_reference": "scope-a",
            "target_url": "https://example.com/resource/{{resource_id}}",
            "resource_id": "owned-resource", "owner_token_env": "H350_OWNER_TOKEN",
            "expected_synthetic_marker": "owned-marker",
        }
        program = {
            "handle": "sample-program", "research_eligible": True,
            "policy": "automated testing is permitted",
        }
        with patch("hunter350.validation.load_auth_plan", return_value=plan), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.validation.fetch_program_details", return_value=program) as details, \
             patch("hunter350.validation.fetch_structured_scopes", return_value=[]) as scopes, self.assertRaisesRegex(ValidationError, "current eligible structured scope"):
            run_auth_plan("unused.json")
        details.assert_called_once_with("sample-program")
        scopes.assert_called_once_with("sample-program")

    def test_two_account_plan_ignores_obsolete_global_toggle_but_checks_live_scope(self):
        plan = {
            "program_handle": "sample-program", "scope_reference": "scope-a",
            "target_url": "https://example.com/resource/{{resource_id_b}}",
            "resource_id_b": "owned-resource", "account_a_token_env": "H350_A",
            "account_b_token_env": "H350_B", "expected_synthetic_marker": "owned-marker",
            "vulnerability_class": "idor",
        }
        program = {
            "handle": "sample-program", "research_eligible": True,
            "policy": "automated testing is permitted",
        }
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.validation.fetch_program_details", return_value=program) as details, \
             patch("hunter350.validation.fetch_structured_scopes", return_value=[]) as scopes, self.assertRaisesRegex(ValidationError, "current eligible structured scope"):
            run_validation_plan_data(plan)
        details.assert_called_once_with("sample-program")
        scopes.assert_called_once_with("sample-program")

    def test_differential_requests_receive_live_authorization_callback(self):
        from hunter350.validation import differential_check
        def guard():
            return True
        response = {
            "status": 200, "method": "GET", "authorization_header_present": True,
            "headers": {}, "body_sha256": "a" * 64, "marker_present": False,
            "body_bytes": 0, "redirects_followed": False, "_body": "",
        }
        with patch("hunter350.validation._request_once", side_effect=[dict(response) for _ in range(4)]) as request:
            differential_check("https://example.com/resource", "token-a", "token-b", "marker-123", guard)
        self.assertEqual(request.call_count, 4)
        self.assertTrue(all(call.args[2] is guard for call in request.call_args_list))

    def test_anonymous_requests_receive_live_authorization_callback(self):
        from hunter350.validation import anonymous_access_check
        def guard():
            return True
        response = {
            "status": 200, "method": "GET", "authorization_header_present": False,
            "headers": {}, "body_sha256": "a" * 64, "marker_present": False,
            "body_bytes": 0, "redirects_followed": False, "_body": "",
        }
        with patch("hunter350.validation._request_once", side_effect=[dict(response) for _ in range(4)]) as request:
            anonymous_access_check("https://example.com/resource", "owner-token", "marker-123", guard)
        self.assertEqual(request.call_count, 4)
        self.assertTrue(all(call.args[2] is guard for call in request.call_args_list))


if __name__ == "__main__":
    unittest.main()
