"""Authorization gates for passive wildcard discovery."""
import os
import unittest
from unittest.mock import patch

from hunter350.wildcard_discovery import discover_wildcard_hosts


class WildcardDiscoveryAuthorizationTests(unittest.TestCase):
    def test_global_approval_disabled_prevents_ct_request(self):
        with (
            patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}),
            patch("hunter350.wildcard_discovery.safe_https_opener") as opener,
        ):
            result = discover_wildcard_hosts("*.example.com")
        self.assertEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        opener.assert_not_called()

    def test_revoked_scope_prevents_ct_request(self):
        with (
            patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"}),
            patch("hunter350.wildcard_discovery.safe_https_opener") as opener,
        ):
            result = discover_wildcard_hosts("*.example.com", authorization_check=lambda: False)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
