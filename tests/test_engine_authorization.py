"""Top-level worker scan must not perform any external discovery without approval."""
import os
import unittest
from unittest.mock import patch

from hunter350.engine import scan_program


class EngineAuthorizationTests(unittest.TestCase):
    def test_global_approval_disabled_stops_before_scope_api_access(self):
        program = {
            "handle": "sample-program",
            "policy": "automated security testing is allowed",
            "research_eligible": True,
        }
        with (
            patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}),
            patch("hunter350.engine.fetch_structured_scopes") as scopes,
        ):
            result = scan_program(program)
        self.assertEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        self.assertEqual(result["active_requests_made"], 0)
        scopes.assert_not_called()


if __name__ == "__main__":
    unittest.main()
