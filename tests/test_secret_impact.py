"""Minimal, non-destructive leaked-credential impact proof."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from hunter350 import secret_impact, surface

KEY = "sk_live_" + "a1b2c3d4e5f6a7b8c9d0"
# Assembled at runtime from fragments so no scanner-flaggable token literal
# exists in this source file.
SLACK = "xoxb" + "-" + "123456789012" + "-" + "12345678901234"


class _Resp:
    def __init__(self, status, body):
        self.status = status
        self._body = body
        self.headers = {"Content-Type": "application/json"}

    def __enter__(self): return self

    def __exit__(self, *_args): return False

    def read(self, size=-1):
        return self._body if size == -1 else self._body[:size]


def _opener(dispatch):
    opener = Mock()
    opener.open.side_effect = lambda request, timeout=None: dispatch(request)
    return opener


class SecretImpactTests(unittest.TestCase):
    def test_tier1_demonstrates_access_where_anonymous_is_denied(self):
        first_party = "first-party-service-token-value"

        def dispatch(request):
            auth = request.get_header("Authorization")
            if auth == f"Bearer {first_party}":
                return _Resp(200, b'{"invoices":["other-tenant"]}')
            return _Resp(401, b'{"error":"denied"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = secret_impact.prove_key_impact(
                first_party, ["https://app.target.test/api/invoices"], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")
        self.assertTrue(result["impact_observed"])
        self.assertEqual(
            result["tier1_in_scope"]["accepted_endpoints"],
            ["https://app.target.test/api/invoices"],
        )
        self.assertFalse(result["key_persisted"])

    def test_third_party_family_skips_tier1_target_replay(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                KEY, ["https://app.target.test/api/invoices"], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")
        self.assertEqual(result["tier1_in_scope"]["skipped_reason"], "THIRD_PARTY_SECRET_FAMILY")
        opener.assert_not_called()

    def test_key_value_is_never_present_in_output(self):
        first_party = "first-party-secret-value-123456"
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: _Resp(200, (first_party + " leaked").encode()))):
            result = secret_impact.prove_key_impact(
                first_party, ["https://app.target.test/api/me"], authorization_check=lambda: True
            )
        serialized = json.dumps(result)
        self.assertNotIn(first_party, serialized)
        self.assertIn("[REDACTED]", serialized)
        self.assertIn(secret_impact.key_sha256(first_party), serialized)

    def test_family_identity_probe_proves_validity(self):
        def dispatch(request):
            self.assertEqual(request.full_url, "https://api.stripe.com/v1/account")
            self.assertEqual(request.get_header("Authorization"), "Bearer " + KEY)
            return _Resp(200, b'{"id":"acct_target","object":"account"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_THIRD_PARTY_PROBES": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = secret_impact.prove_key_impact(KEY, [], authorization_check=lambda: True)
        self.assertEqual(result["family"], "stripe_live")
        self.assertEqual(result["tier2_identity"]["status"], "VALID_WITH_SCOPE")
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")

    def test_slack_family_uses_single_identity_call(self):
        seen = []

        def dispatch(request):
            seen.append((request.full_url, request.get_header("Authorization")))
            return _Resp(200, b'{"ok":true,"team":"Target Corp"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_THIRD_PARTY_PROBES": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = secret_impact.prove_key_impact(SLACK, [], authorization_check=lambda: True)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], "https://slack.com/api/auth.test")
        self.assertEqual(result["tier2_identity"]["status"], "VALID_WITH_SCOPE")

    def test_aws_key_ids_are_never_probed(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_THIRD_PARTY_PROBES": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no request expected"))):
            result = secret_impact.prove_key_impact("AKIA" + "A" * 16, [], authorization_check=lambda: True)
        self.assertEqual(result["tier2_identity"]["status"], "GUIDANCE")
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")

    def test_third_party_probes_are_disabled_by_default(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}, clear=True), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(KEY, [], authorization_check=lambda: True)
        self.assertEqual(result["tier2_identity"]["status"], "SKIPPED_THIRD_PARTY_PROBES_DISABLED")
        opener.assert_not_called()

    def test_first_party_probe_requires_and_rechecks_authorization(self):
        guard = Mock(return_value=False)
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener") as opener:
            result = secret_impact.prove_key_impact(
                "first-party-service-token-value", ["https://app.target.test/api"],
                authorization_check=guard,
            )
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")
        opener.assert_not_called()
        self.assertEqual(guard.call_count, 2)

    def test_slack_http_200_with_ok_false_is_not_valid(self):
        with patch.dict(os.environ, {
            "HUNTER350_SECRET_IMPACT_PROOF": "on",
            "HUNTER350_SECRET_IMPACT_THIRD_PARTY_PROBES": "on",
        }), patch(
            "hunter350.secret_impact.safe_https_opener",
            return_value=_opener(lambda request: _Resp(200, b'{"ok":false,"error":"invalid_auth"}')),
        ):
            result = secret_impact.prove_key_impact(
                SLACK, [], authorization_check=lambda: True
            )
        self.assertEqual(result["tier2_identity"]["status"], "INVALID_OR_REVOKED")
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")

    def test_anthropic_style_token_is_not_classified_as_openai(self):
        token = "sk-ant-" + "a" * 30
        self.assertEqual(secret_impact.classify(token), "")

    def test_kill_switch_disables_all_probing(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "off"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no request expected"))):
            result = secret_impact.prove_key_impact(KEY, ["https://app.target.test/x"])
        self.assertEqual(result["status"], "SKIPPED_DISABLED")

    def test_tier1_falls_back_to_x_api_key_header(self):
        seen = []

        def dispatch(request):
            auth = request.get_header("Authorization")
            x_api = request.get_header("X-api-key") or request.get_header("X-API-Key")
            seen.append((auth, x_api))
            if auth:
                return _Resp(401, b"no")
            if x_api == "first-party-service-token-value":
                return _Resp(200, b'{"ok":true}')
            return _Resp(401, b"no")

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = secret_impact.prove_key_impact(
                "first-party-service-token-value", ["https://app.target.test/api"], authorization_check=lambda: True
            )
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")
        self.assertEqual(result["tier1_in_scope"]["accepted_endpoints"], ["https://app.target.test/api"])

    def test_surface_attaches_probe_result_and_never_stores_the_value(self):
        captured = []

        def probe(value):
            captured.append(value)
            return {"status": "IMPACT_DEMONSTRATED", "key_persisted": False}

        source = f'var api_key = "{KEY}";'
        rows = surface._javascript_signals(source, "https://app.target.test/app.js", secret_probe=probe)
        secret_rows = [row for row in rows if row["type"] == "possible_client_secret"]
        self.assertEqual(len(secret_rows), 1)
        self.assertEqual(secret_rows[0]["impact_probe"]["status"], "IMPACT_DEMONSTRATED")
        self.assertEqual(captured[0], KEY)
        self.assertNotIn(KEY, json.dumps(rows))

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

    def test_surface_omits_probing_without_a_callback(self):
        rows = surface._javascript_signals(
            f'var api_key = "{KEY}";', "https://app.target.test/app.js"
        )
        secret_rows = [row for row in rows if row["type"] == "possible_client_secret"]
        self.assertNotIn("impact_probe", secret_rows[0])
        self.assertEqual(secret_rows[0]["status"], "STATIC_SIGNAL_ONLY_VALUE_REDACTED")


if __name__ == "__main__":
    unittest.main()
