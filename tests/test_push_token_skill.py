"""Push-notification token hijacking skill: surface hint, boundary probe, tip."""

import json
import unittest
from unittest.mock import patch

from hunter350.research_tips import load_research_tips
from hunter350.surface import _hints


class SurfaceHintTests(unittest.TestCase):
    def test_push_and_device_paths_get_the_registration_hint(self):
        for path in ("/api/v1/devices", "/webhooks/fcm/token", "/push/register",
                     "/notifications/settings", "/apns/token", "/register-device"):
            self.assertIn("push_token_registration", _hints(path), path)

    def test_unrelated_paths_do_not_match(self):
        for path in ("/api/users", "/orders/subscribe", "/api/newsletter"):
            self.assertNotIn("push_token_registration", _hints(path), path)


class BoundaryProbeTests(unittest.TestCase):
    def _run(self, probe_status, probe_body="{}"):
        from hunter350 import autonomous_validation as av
        from hunter350.scope import ScopedAsset
        program = {"handle": "sample-program", "policy": "allowed",
                   "research_eligible": True}
        asset = ScopedAsset(
            identifier="https://app.example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical",
            scope_reference="scope-a", program_handle="sample-program")
        scan = {"observations": [{
            "url": "https://app.example.com/",
            "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [
                {"url": "https://app.example.com/api/v1/devices",
                 "declared_methods": ["GET", "POST"],
                 "query_parameter_names": [],
                 "class_hints": ["graphql_or_api", "push_token_registration"],
                 "wordlist_candidate": False},
            ]},
        }]}
        captured = {}

        def fake_request(url, *, method="GET", body=None, headers=None, timeout=8):
            captured.update({"url": url, "method": method, "body": body,
                             "headers": headers or {}})
            return {"status": probe_status, "headers": {}, "body": probe_body,
                    "body_bytes": len(probe_body), "body_truncated": False,
                    "has_set_cookie": False}

        with patch("hunter350.autonomous_validation._current_assets",
                   return_value=[asset]), \
             patch("hunter350.autonomous_validation._request", side_effect=fake_request), \
             patch("hunter350.autonomous_validation.time.sleep"), \
             patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                   side_effect=lambda *args, **kwargs: (lambda force=False: True)):
            result = av.run_autonomous_live_checks(program, scan, max_checks=6, delay=0)
        return captured, result.get("results", [])

    def test_anonymous_registration_acceptance_is_a_lead_not_proof(self):
        captured, results = self._run(201, json.dumps(
            {"device_id": "d1", "user_id": "u-9"}))
        rows = [r for r in results if r.get("check") == "PUSH_TOKEN_REGISTRATION_BOUNDARY"]
        self.assertTrue(rows)
        row = rows[0]
        self.assertTrue(row["anonymous_registration_accepted"])
        self.assertIn("ANONYMOUS_DEVICE_REGISTRATION_ACCEPTED", row["signals"])
        self.assertIn("RESPONSE_EXPOSES_IDENTITY_BINDING_FIELDS", row["signals"])
        self.assertIn("user_id", row["binding_fields_observed"])
        self.assertEqual(row["proof_status"], "NOT_PROVEN")
        self.assertFalse(row["credentials_sent"])
        self.assertFalse(row["real_push_sent"])
        self.assertFalse(row["third_party_device_touched"])
        self.assertEqual(captured["method"], "POST")
        self.assertNotIn("Authorization", captured["headers"])
        body = json.loads(captured["body"])
        self.assertTrue(body["device_token"].startswith("H350-SYNTH-"))

    def test_rejection_yields_no_signals(self):
        _, results = self._run(401, '{"error":"unauthorized"}')
        row = next(r for r in results
                   if r.get("check") == "PUSH_TOKEN_REGISTRATION_BOUNDARY")
        self.assertFalse(row["anonymous_registration_accepted"])
        self.assertEqual(row["signals"], [])
        self.assertEqual(row["status"], "NOT_OBSERVED")


class TipEntryTests(unittest.TestCase):
    def test_push_hijacking_tip_is_committed_and_class_tagged(self):
        tips = load_research_tips()
        tip = next(t for t in tips if t["id"] == "TIP-018-push-notification-hijacking-idor")
        self.assertIn("idor", tip["classes"])
        self.assertIn("push_token_registration", tip["classes"])
        self.assertIn("researcher-owned", tip["guardrails"])
        self.assertTrue(any("cross-identity" in s for s in tip["how_to_test"]))

    def test_tip_surfaces_for_push_hinted_endpoints(self):
        from hunter350.research_tips import tips_for_classes
        matched = tips_for_classes(["push_token_registration"], limit=6)
        self.assertTrue(any(t["id"] == "TIP-018-push-notification-hijacking-idor"
                            for t in matched))


if __name__ == "__main__":
    unittest.main()
