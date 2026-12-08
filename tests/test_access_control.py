import os
import unittest
from unittest.mock import patch

from hunter350 import access_control


class AccessControlTests(unittest.TestCase):
    def test_skips_when_not_configured(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(access_control.run_owned_org_check())

    def test_requires_all_three_settings(self):
        with patch.dict(os.environ, {"HUNTER_ORG_A_API_KEY": "a"}, clear=True):
            with self.assertRaises(RuntimeError):
                access_control.run_owned_org_check()

    def test_rejects_same_key_for_both_orgs(self):
        env = {
            "HUNTER_ORG_A_API_KEY": "same",
            "HUNTER_ORG_B_API_KEY": "same",
            "HUNTER_ORG_A_REQUEST_ID": "req_abc123",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError):
                access_control.run_owned_org_check()

    def test_rejects_non_request_id(self):
        env = {
            "HUNTER_ORG_A_API_KEY": "a",
            "HUNTER_ORG_B_API_KEY": "b",
            "HUNTER_ORG_A_REQUEST_ID": "../other",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError):
                access_control.run_owned_org_check()

    def test_owner_must_verify_resource_before_cross_org_request(self):
        env = {
            "HUNTER_ORG_A_API_KEY": "a",
            "HUNTER_ORG_B_API_KEY": "b",
            "HUNTER_ORG_A_REQUEST_ID": "req_abc123",
        }
        with patch.dict(os.environ, env, clear=True), patch.object(
            access_control, "_get_status", return_value=404
        ) as get_status:
            with self.assertRaises(RuntimeError):
                access_control.run_owned_org_check()
            get_status.assert_called_once_with("a", "req_abc123", 12)


if __name__ == "__main__":
    unittest.main()
