import json
import unittest
from urllib.request import Request, urlopen

from hunter350.class_validators import CLASS_SPECS
from hunter350.fixture_service import PATH, start_fixture_service, stop_fixture_service


class FixtureServiceTests(unittest.TestCase):
    def tearDown(self):
        stop_fixture_service()

    def test_health_endpoint_is_loopback_service(self):
        base = start_fixture_service()
        with urlopen(base + "/healthz", timeout=2) as response:
            result = json.loads(response.read())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["mode"], "synthetic_contract_self_test")

    def test_every_registered_class_gets_schema_only_synthetic_response(self):
        base = start_fixture_service()
        for kind, spec in CLASS_SPECS.items():
            token = "h350-fixture-test-" + kind
            payload = {
                "class": kind, "correlation_token": token,
                "data_policy": "synthetic_only",
                "execution_policy": "fixture_local_only",
            }
            request = Request(base + PATH, data=json.dumps(payload).encode(),
                              headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request, timeout=2) as response:
                result = json.loads(response.read())
            self.assertEqual(result["correlation_token"], token)
            self.assertEqual(result["mode"], "synthetic_contract_self_test")
            self.assertEqual(set(result["evidence"]), set(spec.evidence))
            self.assertTrue(all(result["evidence"].values()))
            self.assertIn("no vulnerability", result["impact_statement"])

    def test_unknown_class_and_wrong_policy_are_rejected(self):
        base = start_fixture_service()
        for kind, policy in (("not_a_class", "synthetic_only"), ("sql_injection", "live_target")):
            payload = {
                "class": kind, "correlation_token": "h350-fixture-test",
                "data_policy": policy, "execution_policy": "fixture_local_only",
            }
            request = Request(base + PATH, data=json.dumps(payload).encode(),
                              headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(Exception):
                urlopen(request, timeout=2)


if __name__ == "__main__":
    unittest.main()
