"""Offline tests for the multi-provider AI router."""
import json
import os
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from hunter350 import ai_analysis

SCAN = {"observations": [{
    "scope_reference": "approved-program",
    "surface_manifest": {"endpoints": [{"url": "https://example.test/api", "source": "fixture"}]},
}]}
VALID_RESPONSE = json.dumps({"recommendations": []})


class AIProviderFailoverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {
            "LEBREL_API_KEY": "test-lebrel",
            "GEMINI_API_KEY": "test-gemini",
            "GROQ_API_KEY": "test-groq",
            "FREEPI_API_KEY": "test-freepi",
            "HUNTER350_AI_PROVIDER": "auto",
            "HUNTER350_AI_STATE_PATH": os.path.join(self.temp.name, "provider-state.json"),
        }, clear=True)
        self.env.start()
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        ai_analysis._AI_STATE_CACHE["daily_usage"] = {}
        ai_analysis._AI_PATH_REDACTION_KEY = None

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        ai_analysis._AI_STATE_CACHE["daily_usage"] = {}

    def test_ai_inventory_strips_query_values_fragments_and_code_snippets(self):
        scan = {"observations": [{
            "url": "https://example.test/home?session=private-session#private-fragment",
            "scope_reference": "approved-program",
            "surface_manifest": {
                "endpoints": [{
                    "url": "https://example.test/api?access_token=private-token&email=person@example.test#frag",
                    "query_parameter_names": ["access_token", "email"],
                }],
                "code_signals": [{
                    "type": "secret_like", "line": 12, "key_name": "API_TOKEN",
                    "value_sha256": "a" * 64, "snippet": "private source excerpt",
                }],
            },
        }]}

        endpoint_rows = ai_analysis._endpoint_rows(scan)
        environment_rows = ai_analysis._environment_rows(scan)
        serialized = ai_analysis._prompt(endpoint_rows, environment_rows)

        self.assertEqual(endpoint_rows[0]["url"], "https://example.test/api")
        self.assertTrue(environment_rows[0]["url"].startswith("https://example.test/{redacted:"))
        for private_value in (
            "private-token", "person@example.test", "private-session",
            "private-fragment", "private source excerpt",
        ):
            self.assertNotIn(private_value, serialized)
        self.assertEqual(endpoint_rows[0]["query_parameter_names"], ["access_token", "email"])
        self.assertNotIn("snippet", endpoint_rows[0]["static_code_signals"][0])

    def test_ai_prompt_redacts_sensitive_paths_in_validation_feedback(self):
        feedback = [{
            "endpoint": "https://example.test/api/users/alice%40example.test?access_token=private-token",
            "check": "xss",
            "status": "COMPLETED",
            "proof_status": "NOT_PROVEN",
            "signal_count": 1,
        }]
        serialized = ai_analysis._prompt([], [], feedback=feedback)
        self.assertNotIn("alice%40example.test", serialized)
        self.assertNotIn("private-token", serialized)
        self.assertIn("{redacted:", serialized)

    def test_ai_recommendations_restore_exact_raw_url_for_unique_sanitized_route(self):
        raw_url = "https://example.test/api?access_token=private-token"
        endpoints = ai_analysis._endpoint_rows({"observations": [{
            "scope_reference": "approved-program",
            "surface_manifest": {"endpoints": [{"url": raw_url}]},
        }]})
        cleaned = ai_analysis._clean_recommendations({
            "recommendations": [{
                "endpoint": "https://example.test/api",
                "scope_reference": "approved-program",
                "class": "xss",
                "priority": "P1",
            }],
        }, endpoints)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(cleaned[0]["endpoint"], raw_url)

    def test_ai_recommendations_drop_ambiguous_query_variants(self):
        endpoints = ai_analysis._endpoint_rows({"observations": [{
            "scope_reference": "approved-program",
            "surface_manifest": {"endpoints": [
                {"url": "https://example.test/api?item=one"},
                {"url": "https://example.test/api?item=two"},
            ]},
        }]})
        cleaned = ai_analysis._clean_recommendations({
            "recommendations": [{
                "endpoint": "https://example.test/api",
                "scope_reference": "approved-program",
                "class": "xss",
                "priority": "P1",
            }],
        }, endpoints)
        self.assertEqual(cleaned, [])

    def test_ai_inventory_redacts_unrecognized_path_segments(self):
        raw_url = (
            "https://example.test/api/v1/reset/"
            "private-reset-token/john.smith@example.test/123456789"
        )
        rows = ai_analysis._endpoint_rows({"observations": [{
            "scope_reference": "approved-program",
            "surface_manifest": {"endpoints": [{"url": raw_url}]},
        }]})
        serialized = ai_analysis._prompt(rows)
        self.assertTrue(rows[0]["url"].startswith("https://example.test/api/v1/"))
        self.assertEqual(rows[0]["url"].count("{redacted:"), 4)
        for private_value in ("private-reset-token", "john.smith", "123456789"):
            self.assertNotIn(private_value, serialized)

    def test_ai_recommendations_drop_colliding_redacted_paths(self):
        rows = ai_analysis._endpoint_rows({"observations": [{
            "scope_reference": "approved-program",
            "surface_manifest": {"endpoints": [
                {"url": "https://example.test/api/users/alice"},
                {"url": "https://example.test/api/users/bob"},
            ]},
        }]})
        self.assertNotEqual(rows[0]["url"], rows[1]["url"])
        cleaned = ai_analysis._clean_recommendations({
            "recommendations": [{
                "endpoint": rows[0]["url"],
                "scope_reference": "approved-program",
                "class": "xss",
                "priority": "P1",
            }],
        }, rows)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(cleaned[0]["endpoint"], "https://example.test/api/users/alice")

    def test_private_path_pseudonyms_remain_stable_across_process_restart(self):
        url = "https://example.test/api/users/private-account-id"
        first = ai_analysis._sanitize_ai_url(url)
        ai_analysis._AI_PATH_REDACTION_KEY = None
        second = ai_analysis._sanitize_ai_url(url)
        self.assertEqual(first, second)
        self.assertNotIn("private-account-id", second)

    def test_ai_inventory_rejects_urls_with_embedded_credentials(self):
        self.assertEqual(
            ai_analysis._sanitize_ai_url("https://user:password@example.test/api"),
            "",
        )

    def test_quota_failure_falls_through_to_next_provider(self):
        calls = []

        def call(name, prompt, key, model):
            calls.append(name)
            if name == "gemini":
                raise HTTPError("https://provider.test", 429, "quota", {"Retry-After": "60"}, None)
            return VALID_RESPONSE, 1, {}

        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=call):
            result = ai_analysis.analyze_surface(SCAN)

        self.assertEqual(calls[:2], ["gemini", "groq"])
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "groq")
        self.assertNotIn("lebrel", result["providers_attempted"])

    def test_freepi_is_not_used_in_auto_mode_without_terms_acceptance(self):
        calls = []

        def call(name, prompt, key, model):
            calls.append((name, key, model))
            if name == "gemini":
                raise HTTPError("https://provider.test", 429, "quota", {"Retry-After": "60"}, None)
            if name == "groq":
                raise HTTPError("https://provider.test", 503, "unavailable", {}, None)
            return VALID_RESPONSE, 1, {}

        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=call):
            result = ai_analysis.analyze_surface(SCAN)

        self.assertEqual([row[0] for row in calls], ["gemini", "groq", "lebrel"])
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "lebrel")
        self.assertNotIn("freepi", result["providers_attempted"])

    def test_freepi_request_uses_documented_openai_compatible_endpoint(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _size=-1):
                return json.dumps({"choices": [{"message": {"content": VALID_RESPONSE}}]}).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            self.assertEqual(
                ai_analysis._call_freepi("prompt", "freepi-secret", "deepseek-v4.1-flash"),
                VALID_RESPONSE,
            )
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://inference.freepi.ai/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer freepi-secret")
        self.assertNotIn("freepi-secret", request.full_url)
        payload = json.loads(request.data.decode())
        self.assertEqual(payload["response_format"], {"type": "json_object"})

    def test_freepi_requires_explicit_terms_acceptance_even_when_selected(self):
        candidates, mode = ai_analysis._configured_ai_providers(None, None, None, "freepi")
        self.assertEqual(mode, "freepi")
        self.assertEqual(candidates, [])
        self.assertNotIn("freepi", ai_analysis.configured_ai_provider_status()["configured"])
        with patch.dict(os.environ, {"HUNTER350_FREEPI_TERMS_ACCEPTED": "true"}):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, "freepi")
            self.assertIn("freepi", ai_analysis.configured_ai_provider_status()["configured"])
        self.assertEqual(candidates, [("freepi", "test-freepi", "deepseek-v4.1-flash")])

    def test_all_providers_are_tried_once_when_each_fails(self):
        calls = []

        def call(name, prompt, key, model):
            calls.append(name)
            raise HTTPError("https://provider.test", 503, "unavailable", {}, None)

        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=call):
            result = ai_analysis.analyze_surface(SCAN)

        self.assertEqual(calls, ["gemini", "groq", "lebrel"])
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(len(result["providers_attempted"]), 3)

    def test_cooldown_skips_provider_and_all_cooldown_is_deferred(self):
        retry_at = time.time() + 3600
        ai_analysis._AI_STATE_CACHE["providers"] = {
            name: {"retry_at": retry_at, "last_error": "HTTP_429"}
            for name in ("gemini", "groq", "lebrel")
        }
        with patch.object(ai_analysis, "_provider_available", return_value=False):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_COOLDOWN")
        self.assertEqual(result["providers_attempted"], [])
        self.assertEqual(len(result["providers_skipped_cooldown"]), 3)
        self.assertTrue(all(
            row.get("last_error") == "HTTP_429"
            for row in result["providers_skipped_cooldown"]
        ))

    def test_provider_is_retried_and_recovers_after_persisted_cooldown_expires(self):
        failure = HTTPError(
            "https://provider.test", 429, "quota", {"Retry-After": "60"}, None
        )
        with patch.object(
            ai_analysis, "_call_provider_with_retry", side_effect=failure
        ):
            first = ai_analysis.analyze_surface(SCAN, provider="gemini")
        self.assertEqual(first["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(first["providers_attempted"], ["gemini"])

        # Simulate a process restart: cooldown state must be restored from disk.
        ai_analysis._AI_STATE_CACHE = {"providers": {}, "daily_usage": {}}
        state = ai_analysis._load_provider_state()["providers"]["gemini"]
        self.assertGreater(state["retry_at"], time.time())

        # Expire the persisted deadline, then reload once more before retrying.
        state["retry_at"] = time.time() - 1
        self.assertTrue(ai_analysis._save_provider_state())
        ai_analysis._AI_STATE_CACHE = {"providers": {}, "daily_usage": {}}
        self.assertLess(
            ai_analysis._load_provider_state()["providers"]["gemini"]["retry_at"],
            time.time(),
        )

        with patch.object(
            ai_analysis, "_call_provider_with_retry",
            return_value=(VALID_RESPONSE, 1, {}),
        ) as call:
            recovered = ai_analysis.analyze_surface(SCAN, provider="gemini")

        call.assert_called_once()
        self.assertEqual(recovered["status"], "ANALYZED")
        self.assertEqual(recovered["provider"], "gemini")
        self.assertNotIn("gemini", ai_analysis._load_provider_state()["providers"])

    def test_transport_failure_records_diagnostic_instead_of_claiming_http_quota(self):
        failure = URLError("DNS lookup failed before HTTP dispatch")
        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=failure):
            result = ai_analysis.analyze_surface(SCAN, provider="gemini")
        state = ai_analysis._load_provider_state()["providers"]["gemini"]
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(state["last_error"], "TRANSPORT_ERROR")
        self.assertEqual(state["last_error_type"], "URLError")
        self.assertIn("DNS lookup failed", state["last_error_detail"])
        self.assertNotEqual(state["last_error"], "HTTP_429")

    def test_missing_keys_does_not_make_network_calls(self):
        with patch.dict(os.environ, {"HUNTER350_AI_PROVIDER": "auto"}, clear=True), \
             patch.object(ai_analysis, "_call_provider_with_retry") as call:
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")
        call.assert_not_called()


    def test_lebrel_request_is_not_replayed_after_uncertain_failure(self):
        from urllib.error import URLError
        with patch.object(ai_analysis, "_call_lebrel", side_effect=URLError("connection dropped")) as call:
            with self.assertRaises(URLError):
                ai_analysis._call_provider_with_retry("lebrel", "prompt", "test-lebrel", ai_analysis.LEBREL_MODEL)
        call.assert_called_once()

    def test_lebrel_configuration_uses_exact_model_and_key(self):
        candidates, mode = ai_analysis._configured_ai_providers(None, None, None, "lebrel")
        self.assertEqual(mode, "lebrel")
        self.assertEqual(candidates, [("lebrel", "test-lebrel", "lebrel/deepseek-v4.1-flash-uncensored")])

    def test_lebrel_daily_text_limit_is_persisted_and_enforced(self):
        with patch.dict(os.environ, {"HUNTER350_LEBREL_DAILY_TEXT_LIMIT": "2"}):
            ai_analysis._reserve_lebrel_text_request()
            ai_analysis._reserve_lebrel_text_request()
            status = ai_analysis._lebrel_daily_text_budget_status()
            self.assertEqual(status["used"], 2)
            self.assertEqual(status["remaining"], 0)
            self.assertFalse(ai_analysis._provider_available("lebrel"))
            ai_analysis._AI_STATE_CACHE = {"providers": {}, "daily_usage": {}}
            restarted = ai_analysis._lebrel_daily_text_budget_status()
            self.assertEqual(restarted["used"], 2)
            with self.assertRaises(ai_analysis.LebrelDailyLimitReached):
                ai_analysis._reserve_lebrel_text_request()

    def test_lebrel_daily_limit_cannot_be_raised_above_twenty(self):
        with patch.dict(os.environ, {"HUNTER350_LEBREL_DAILY_TEXT_LIMIT": "999"}):
            self.assertEqual(ai_analysis._lebrel_daily_text_limit(), 20)

    def test_lebrel_is_unavailable_without_persistent_quota_state(self):
        with patch.object(ai_analysis, "_provider_state_path", return_value=""):
            self.assertFalse(ai_analysis._provider_available("lebrel"))

    def test_lebrel_fails_closed_when_quota_state_cannot_be_persisted(self):
        with patch.object(ai_analysis, "_provider_state_path", return_value=""):
            with self.assertRaises(ai_analysis.LebrelQuotaStateUnavailable):
                ai_analysis._reserve_lebrel_text_request()


    def test_provider_http_calls_use_pinned_no_redirect_transport(self):
        class Response:
            status = 200
            def __init__(self, body):
                self.body = json.dumps(body).encode()
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def read(self, _size=-1):
                return self.body

        cases = [
            (
                lambda: ai_analysis._call_gemini("prompt", "gemini-secret", "model"),
                {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
                "X-goog-api-key", "gemini-secret",
            ),
            (
                lambda: ai_analysis._call_groq("prompt", "groq-secret", "model"),
                {"output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}]},
                "Authorization", "Bearer groq-secret",
            ),
            (
                lambda: ai_analysis._call_lebrel(
                    [{"role": "user", "content": "prompt"}], "lebrel-secret", "model"
                ),
                {"choices": [{"message": {"content": "ok"}}], "usage": {}},
                "Authorization", "Bearer lebrel-secret",
            ),
        ]
        for call, body, header, expected in cases:
            with self.subTest(header=header):
                opener = Mock()
                opener.open.return_value = Response(body)
                with patch("hunter350.ai_analysis.safe_https_opener", return_value=opener) as safe:
                    if header == "Authorization" and expected.startswith("Bearer lebrel"):
                        with patch.object(ai_analysis, "_reserve_lebrel_text_request"):
                            call()
                    else:
                        call()
                request = opener.open.call_args.args[0]
                self.assertEqual(request.get_header(header), expected)
                self.assertEqual(type(safe.call_args.args[1]).__name__, "_NoRedirect")
                self.assertNotIn(expected.replace("Bearer ", ""), request.full_url)



    def test_old_persisted_groq_cooldown_is_cleared_once_after_transport_upgrade(self):
        state_path = os.environ["HUNTER350_AI_STATE_PATH"]
        with open(state_path, "w", encoding="utf-8") as handle:
            json.dump({
                "providers": {
                    "groq": {"failures": 2, "retry_at": time.time() + 20000, "last_error": "HTTP_403"},
                    "gemini": {"failures": 1, "retry_at": time.time() + 1000, "last_error": "HTTP_429"},
                },
                "daily_usage": {},
            }, handle)
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        state = ai_analysis._load_provider_state()
        self.assertNotIn("groq", state["providers"])
        self.assertIn("gemini", state["providers"])
        with open(state_path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertEqual(
            persisted["groq_transport_version"],
            ai_analysis._GROQ_TRANSPORT_STATE_VERSION,
        )
        self.assertNotIn("groq", persisted["providers"])

if __name__ == "__main__":
    unittest.main()
