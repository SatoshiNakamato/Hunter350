import unittest
from unittest.mock import patch
from hunter350.engine import scan_program


class AutonomousResearchEngineTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "sample",
            "name": "Sample",
            "url": "https://hackerone.com/sample",
            "policy": "Automated security testing is permitted within scope.",
        }

    def test_unclear_program_policy_blocks_before_scope_fetch(self):
        program = dict(self.program, policy="Testing is permitted within scope.")
        with patch("hunter350.engine.fetch_structured_scopes") as fetch:
            result = scan_program(program)
        self.assertEqual(result["status"], "BLOCKED_POLICY_POLICY_PERMISSION_UNCLEAR")
        fetch.assert_not_called()

    def test_explicit_prohibition_blocks_before_scope_fetch(self):
        program = dict(self.program, policy="No automated scanning or testing.")
        with patch("hunter350.engine.fetch_structured_scopes") as fetch:
            result = scan_program(program)
        self.assertEqual(result["status"], "BLOCKED_POLICY_AUTOMATION_PROHIBITED")
        fetch.assert_not_called()

    def test_scanner_rate_limit_permits_bounded_recon_only(self):
        program = dict(self.program, policy="Scanners must be configured to not send more than **5 requests per second** to any particular asset.")
        raw = [{"id": "1", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "allowed.example",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "Use only researcher-owned callback domains for blind testing.",
        }}]
        with patch("hunter350.engine.fetch_structured_scopes", return_value=raw), \
             patch("hunter350.engine.observe_url", return_value={"url": "https://allowed.example/", "observations": []}) as observe, \
             patch("hunter350.engine.time.sleep"), \
             patch("hunter350.engine.discover_surface", return_value={"endpoints": [], "requests": 1}):
            result = scan_program(program, max_assets=1)
        observe.assert_called_once_with("https://allowed.example/")
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["scanned"], ["https://allowed.example/"])

    def test_only_bounty_eligible_assets_without_asset_bans_are_observed(self):
        raw = [
            {"id":"1","attributes":{
                "asset_type":"DOMAIN","asset_identifier":"allowed.example",
                "eligible_for_submission":True,"eligible_for_bounty":True,
                "instruction":"Testing within program policy."}},
            {"id":"2","attributes":{
                "asset_type":"DOMAIN","asset_identifier":"excluded.example",
                "eligible_for_submission":True,"eligible_for_bounty":False,
                "instruction":"Testing within program policy."}},
            {"id":"3","attributes":{
                "asset_type":"DOMAIN","asset_identifier":"no-auto.example",
                "eligible_for_submission":True,"eligible_for_bounty":True,
                "instruction":"No automated testing on this asset."}},
        ]
        with patch("hunter350.engine.fetch_structured_scopes", return_value=raw), \
             patch("hunter350.engine.observe_url", return_value={"url":"https://allowed.example/","observations":[]}) as observe, \
             patch("hunter350.engine.time.sleep"), \
             patch("hunter350.engine.discover_surface", return_value={"endpoints": [], "requests": 1}):
            result = scan_program(self.program, max_assets=5)
        observe.assert_called_once_with("https://allowed.example/")
        self.assertEqual(result["scanned"], ["https://allowed.example/"])
        self.assertEqual(len(result["skipped"]), 2)

    def test_ambiguous_policy_never_sends_target_request(self):
        program = dict(self.program, policy="The program welcomes responsible disclosure.")
        with patch("hunter350.engine.fetch_structured_scopes") as fetch, \
             patch("hunter350.engine.observe_url") as observe:
            result = scan_program(program)
        fetch.assert_not_called()
        observe.assert_not_called()
        self.assertEqual(result["scanned"], [])


if __name__ == "__main__":
    unittest.main()
