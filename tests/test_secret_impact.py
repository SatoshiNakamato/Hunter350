"""Minimal, non-destructive leaked-credential impact proof."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from hunter350 import secret_impact, surface

KEY = "first-party-service-token-value"
STRIPE_KEY = "sk_live_" + "a1b2c3d4e5f6a7b8c9d0"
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
    def _prove(self, *args, **kwargs):
        kwargs.setdefault("authorization_check", lambda: True)
        kwargs.setdefault("scope_check", lambda _url: True)
        return secret_impact.prove_key_impact(*args, **kwargs)

    def test_tier1_demonstrates_access_where_anonymous_is_denied(self):
        def dispatch(request):
            if request.get_header("Authorization"):
                return _Resp(200, b'{"invoices":["other-tenant"]}')
            return _Resp(401, b'{"error":"denied"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = self._prove(
                KEY, ["https://app.target.test/api/invoices"]
            )
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")
        self.assertTrue(result["impact_observed"])
        self.assertEqual(
            result["tier1_in_scope"]["accepted_endpoints"],
            ["https://app.target.test/api/invoices"],
        )
        self.assertFalse(result["key_persisted"])

    def test_key_value_is_never_present_in_output(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: _Resp(200, (KEY + " leaked").encode()))):
            result = self._prove(
                KEY, ["https://app.target.test/api/me"]
            )
        serialized = json.dumps(result)
        self.assertNotIn(KEY, serialized)
        self.assertIn("[REDACTED]", serialized)
        self.assertIn(secret_impact.key_sha256(KEY), serialized)

    def test_family_identity_probe_proves_validity(self):
        def dispatch(request):
            self.assertEqual(request.full_url, "https://api.stripe.com/v1/account")
            self.assertEqual(request.get_header("Authorization"), "Bearer " + STRIPE_KEY)
            return _Resp(200, b'{"id":"acct_target","object":"account"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_TIER2": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = self._prove(STRIPE_KEY, [])
        self.assertEqual(result["family"], "stripe_live")
        self.assertEqual(result["tier2_identity"]["status"], "VALID_WITH_SCOPE")
        self.assertEqual(result["status"], "IMPACT_DEMONSTRATED")

    def test_recognized_third_party_key_is_never_replayed_to_target_endpoints(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_TIER2": "off"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("third-party key replayed to target"))):
            result = self._prove(STRIPE_KEY, ["https://app.target.test/api"])
        self.assertEqual(
            result["tier1_in_scope"]["status"],
            "SKIPPED_RECOGNIZED_THIRD_PARTY_CREDENTIAL",
        )
        self.assertEqual(result["requests_made"], 0)

    def test_slack_family_uses_single_identity_call(self):
        seen = []

        def dispatch(request):
            seen.append((request.full_url, request.get_header("Authorization")))
            return _Resp(200, b'{"ok":true,"team":"Target Corp"}')

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_TIER2": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = self._prove(SLACK, [])
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], "https://slack.com/api/auth.test")
        self.assertEqual(result["tier2_identity"]["status"], "VALID_WITH_SCOPE")

    def test_aws_key_ids_are_never_probed(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no request expected"))):
            result = self._prove("AKIA" + "A" * 16, [])
        self.assertEqual(result["tier2_identity"]["status"], "GUIDANCE")
        self.assertEqual(result["status"], "NO_ACCESS_DEMONSTRATED")

    def test_network_proof_requires_explicit_authorization_and_scope_callbacks(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no request expected"))):
            result = secret_impact.prove_key_impact(KEY, ["https://app.target.test/api"])
        self.assertEqual(result["status"], "SKIPPED_AUTHORIZATION")

    def test_tier2_is_disabled_by_default_even_when_tier1_is_enabled(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on", "HUNTER350_SECRET_IMPACT_TIER2": "off"}, clear=False), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no third-party request expected"))):
            result = self._prove(STRIPE_KEY, [])
        self.assertEqual(result["tier1_in_scope"]["status"], "SKIPPED_RECOGNIZED_THIRD_PARTY_CREDENTIAL")
        self.assertEqual(result["tier2_identity"]["status"], "SKIPPED_DISABLED")

    def test_kill_switch_disables_all_probing(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "off"}), \
             patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda request: self.fail("no request expected"))):
            result = self._prove(KEY, ["https://app.target.test/x"])
        self.assertEqual(result["status"], "SKIPPED_DISABLED")

    def test_tier1_falls_back_to_x_api_key_header(self):
        seen = []

        def dispatch(request):
            auth = request.get_header("Authorization")
            x_api = request.get_header("X-api-key") or request.get_header("X-API-Key")
            seen.append((auth, x_api))
            if auth:
                return _Resp(401, b"no")
            if x_api:
                return _Resp(200, b'{"ok":true}')
            return _Resp(401, b"no")

        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}), \
             patch("hunter350.secret_impact.safe_https_opener", return_value=_opener(dispatch)):
            result = self._prove(
                "first-party-service-token-value", ["https://app.target.test/api"]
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

        def probe(value, urls, **_kwargs):
            captured.append((value, urls))
            return {"status": "OK"}

        wrapped = surface._probe_with_urls(
            probe, "https://app.target.test/", {"https://app.target.test/api": {}},
            authorization_check=lambda: True, scope_check=lambda _url: True,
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


    def test_anthropic_key_is_not_classified_as_openai(self):
        self.assertEqual(
            secret_impact.classify("sk-ant-api03-" + "a" * 32),
            "",
        )

    def test_secret_impact_rejects_empty_userinfo(self):
        with self.assertRaises(ValueError):
            secret_impact._safe_read_url("https://@app.target.test/api")

    def test_secret_impact_probes_are_capped_per_javascript_bundle(self):
        calls = []
        source = "\\n".join(
            f'var api_key = "value-{index}-abcdefghijklmnop";'
            for index in range(6)
        )
        rows = surface._javascript_signals(
            source,
            "https://app.target.test/app.js",
            secret_probe=lambda value: calls.append(value) or {"status": "SKIPPED_DISABLED"},
        )
        self.assertEqual(len(calls), surface.MAX_SECRET_PROBES_PER_BUNDLE)
        statuses = [
            row.get("impact_probe", {}).get("status")
            for row in rows if row["type"] == "possible_client_secret"
        ]
        self.assertEqual(statuses.count("SKIPPED_BUNDLE_PROBE_BUDGET"), 3)


    def test_safe_read_url_rejects_empty_userinfo_and_invalid_ports_and_strips_query(self):
        for url in (
            "https://@example.test/",
            "https://example.test:0/",
            "https://example.test:invalid/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                secret_impact._safe_read_url(url)
        self.assertEqual(
            secret_impact._safe_read_url("https://example.test/api?access_token=private#fragment"),
            "https://example.test/api",
        )

    def test_requests_made_counts_anonymous_bearer_and_x_api_key_attempts(self):
        with (
            patch("hunter350.secret_impact._send", side_effect=[
                {"status": 401}, {"status": 403}, {"status": 200},
            ]) as send,
            patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}),
        ):
            result = secret_impact.prove_key_impact(
                KEY,
                ["https://app.target.test/api"],
                authorization_check=lambda: True,
                scope_check=lambda _url: True,
            )
        self.assertEqual(send.call_count, 3)
        self.assertEqual(result["requests_made"], 3)

    def test_secret_is_redacted_before_excerpt_truncation(self):
        body = ("A" * 230 + KEY + " trailing").encode()
        with patch("hunter350.secret_impact.safe_https_opener",
                   return_value=_opener(lambda _request: _Resp(200, body))):
            result = secret_impact._send(
                "https://app.target.test/api",
                "GET",
                KEY,
                "Authorization",
                5,
                authorization_check=lambda: True,
                scope_check=lambda _url: True,
            )
        self.assertNotIn("sk_live_", result["excerpt"])
        self.assertNotIn(KEY[:12], result["excerpt"])


if __name__ == "__main__":
    unittest.main()
