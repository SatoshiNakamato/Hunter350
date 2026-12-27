"""Leaked-credential triage and synthetic-only impact validation tests."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from hunter350 import secret_impact, surface

KEY = "sk_live_" + "a1b2c3d4e5f6a7b8c9d0"
SLACK = "xoxb" + "-" + "123456789012" + "-" + "12345678901234"
ENDPOINT = "https://app.target.test/api/synthetic-resource"
ACK = "I_OWN_OR_HAVE_WRITTEN_PERMISSION"


class _Resp:
    def __init__(self, status):
        self.status = status

    def __enter__(self): return self

    def __exit__(self, *_args): return False

    def read(self, *_args):
        raise AssertionError("credential proof must never read response bodies")


def _opener(dispatch):
    opener = Mock()
    opener.open.side_effect = lambda request, timeout=None: dispatch(request)
    return opener


def _synthetic_env(**extra):
    return {
        "HUNTER350_SECRET_IMPACT_PROOF": "on",
        "HUNTER350_SECRET_IMPACT_SYNTHETIC_FIXTURE_ACK": ACK,
        "HUNTER350_SECRET_IMPACT_SYNTHETIC_ENDPOINTS_JSON": json.dumps([ENDPOINT]),
        **extra,
    }


class SecretImpactTests(unittest.TestCase):
    def test_live_validation_is_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=True), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                KEY, [ENDPOINT], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "SKIPPED_DISABLED")
        self.assertFalse(result["impact_observed"])
        opener.assert_not_called()

    def test_synthetic_fixture_acknowledgement_is_required(self):
        with patch.dict(os.environ, {
            "HUNTER350_SECRET_IMPACT_PROOF": "on",
            "HUNTER350_SECRET_IMPACT_SYNTHETIC_ENDPOINTS_JSON": json.dumps([ENDPOINT]),
        }, clear=True), patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                KEY, [ENDPOINT], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "SKIPPED_SYNTHETIC_FIXTURE_ACK_REQUIRED")
        opener.assert_not_called()

    def test_exact_synthetic_endpoint_allowlist_is_required(self):
        with patch.dict(os.environ, {
            "HUNTER350_SECRET_IMPACT_PROOF": "on",
            "HUNTER350_SECRET_IMPACT_SYNTHETIC_FIXTURE_ACK": ACK,
        }, clear=True), patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                KEY, [ENDPOINT], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "SKIPPED_NO_SYNTHETIC_ENDPOINT_ALLOWLIST")
        opener.assert_not_called()

    def test_tier1_demonstrates_access_only_on_allowlisted_synthetic_endpoint(self):
        seen = []

        def dispatch(request):
            seen.append((request.full_url, request.get_header("Authorization")))
            if request.get_header("Authorization"):
                return _Resp(200)
            return _Resp(401)

        with patch.dict(os.environ, _synthetic_env(), clear=True), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = secret_impact.prove_key_impact(
                KEY, [ENDPOINT], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")
        self.assertTrue(result["impact_observed"])
        self.assertEqual(result["tier1_synthetic_in_scope"]["accepted_endpoints"], [ENDPOINT])
        self.assertEqual(len(seen), 2)
        self.assertFalse(result["key_persisted"])
        self.assertNotIn(KEY, json.dumps(result))
        self.assertEqual(result["third_party_validation"], "DISABLED_OUT_OF_SCOPE")

    def test_non_allowlisted_endpoint_is_never_contacted(self):
        other = "https://app.target.test/api/private"
        with patch.dict(os.environ, _synthetic_env(), clear=True), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                KEY, [other], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "SKIPPED_NO_SYNTHETIC_ENDPOINT_ALLOWLIST")
        opener.assert_not_called()

    def test_third_party_provider_apis_are_never_contacted(self):
        with patch.dict(os.environ, _synthetic_env(
            HUNTER350_SECRET_IMPACT_THIRD_PARTY_PROBES="on"
        ), clear=True), patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                SLACK, [], authorization_check=lambda: True
            )
        self.assertEqual(result["family"], "slack")
        self.assertEqual(result["status"], "SKIPPED_NO_SYNTHETIC_ENDPOINT_ALLOWLIST")
        opener.assert_not_called()

    def test_authorization_is_rechecked_before_each_request(self):
        guard = Mock(return_value=False)
        with patch.dict(os.environ, _synthetic_env(), clear=True), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                "first-party-service-token-value", [ENDPOINT],
                authorization_check=guard,
            )
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")
        opener.assert_not_called()
        self.assertEqual(guard.call_count, 2)

    def test_key_families_are_classified_without_network_calls(self):
        self.assertEqual(secret_impact.classify(KEY), "stripe_live")
        self.assertEqual(secret_impact.classify(SLACK), "slack")
        self.assertEqual(secret_impact.classify("ghp_" + "a" * 24), "github")
        self.assertEqual(secret_impact.classify("AKIA" + "A" * 16), "aws_access_key_id")
        self.assertEqual(secret_impact.classify("sk-ant-" + "a" * 30), "")

    def test_surface_detects_named_secret_without_persisting_value(self):
        captured = []

        def probe(value):
            captured.append(value)
            return {"status": "SKIPPED_DISABLED", "key_persisted": False}

        source = f'var api_key = "{KEY}";'
        rows = surface._javascript_signals(source, "https://app.target.test/app.js", secret_probe=probe)
        secret_rows = [row for row in rows if row["type"] == "possible_client_secret"]
        self.assertEqual(len(secret_rows), 1)
        self.assertEqual(secret_rows[0]["impact_probe"]["status"], "SKIPPED_DISABLED")
        self.assertEqual(captured[0], KEY)
        self.assertNotIn(KEY, json.dumps(rows))

    def test_surface_detects_provider_keys_as_plain_string_literals(self):
        github = "ghp_" + "a" * 24
        aws = "AKIA" + "A" * 16
        source = f'const stripe = "{KEY}"; const gh = "{github}"; const aws = "{aws}";'
        rows = surface._javascript_signals(source, "https://app.target.test/app.js")
        secrets = [row for row in rows if row["type"] == "possible_client_secret"]
        families = {row["credential_family"] for row in secrets}
        self.assertEqual(families, {"stripe_live", "github", "aws_access_key_id"})
        serialized = json.dumps(secrets)
        self.assertNotIn(KEY, serialized)
        self.assertNotIn(github, serialized)
        self.assertNotIn(aws, serialized)

    def test_probe_wrapper_delivers_seed_and_discovered_urls(self):
        captured = []

        def probe(value, urls):
            captured.append((value, urls))
            return {"status": "OK"}

        wrapped = surface._probe_with_urls(
            probe, "https://app.target.test/", {"https://app.target.test/api": {}}
        )
        wrapped("the-value")
        self.assertEqual(captured[0][0], "the-value")
        self.assertEqual(
            captured[0][1], ["https://app.target.test/", "https://app.target.test/api"]
        )
        self.assertIsNone(surface._probe_with_urls(None, "seed", {}))

    def test_kill_switch_disables_validation_even_with_fixture_ack(self):
        with patch.dict(os.environ, _synthetic_env(
            HUNTER350_SECRET_IMPACT_PROOF="off"
        ), clear=True), patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(KEY, [ENDPOINT])
        self.assertEqual(result["status"], "SKIPPED_DISABLED")
        opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
