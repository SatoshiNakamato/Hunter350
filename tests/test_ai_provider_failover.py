"""Offline tests for the independent FreePI and FreeAI provider router."""
import json
import os
import tempfile
import time
import unittest
from io import BytesIO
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
            "HUNTER350_FREEPI_TERMS_ACCEPTED": "true",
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

    def test_auto_mode_uses_freepi_only_even_when_groq_key_exists(self):
        candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "freepi")
        self.assertEqual([row[0] for row in candidates], ["freepi"])
        self.assertEqual(
            ai_analysis.configured_ai_provider_status()["configured"],
            ["freepi"],
        )
        self.assertEqual(
            set(ai_analysis.provider_runtime_status()["providers"]),
            {"freepi"},
        )

    def test_explicit_groq_selection_is_safely_redirected_to_freepi(self):
        candidates, mode = ai_analysis._configured_ai_providers(
            None, None, "groq-test-key", "groq"
        )
        self.assertEqual(mode, "freepi")
        self.assertEqual([row[0] for row in candidates], ["freepi"])
        self.assertEqual(candidates[0][1], "test-freepi")

    def test_freepi_preflight_uses_only_the_freepi_api(self):
        with patch("hunter350.ai_analysis._call_freepi", return_value=VALID_RESPONSE) as freepi:
            result = ai_analysis.test_ai_provider_connections()
        self.assertIn("freepi=PASS", result)
        freepi.assert_called_once()

    def test_freepi_uses_documented_openai_compatible_endpoint(self):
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

    def test_freepi_key_is_not_silently_disabled_by_extra_acknowledgement_flag(self):
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": "test-freepi",
            "HUNTER350_FREEPI_TERMS_ACCEPTED": "false",
        }):
            candidates, _mode = ai_analysis._configured_ai_providers(None, None, None, "freepi")
            self.assertEqual([row[0] for row in candidates], ["freepi"])
            self.assertIn("freepi", ai_analysis.configured_ai_provider_status()["configured"])

    def test_freepi_truncated_chat_completion_is_detected(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _size=-1):
                return json.dumps({
                    "choices": [{
                        "message": {"content": '{"recommendations":'},
                        "finish_reason": "length",
                    }]
                }).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch("hunter350.ai_analysis.safe_https_opener", return_value=opener), self.assertRaises(ai_analysis.IncompleteProviderResponse):
            ai_analysis._call_freepi("prompt", "freepi-secret", "deepseek-v4.1-flash")

    def test_freepi_quota_failure_does_not_fall_back_to_groq(self):
        calls = []

        def call(name, prompt, key, model):
            calls.append(name)
            if name == "freepi":
                raise HTTPError("https://provider.test", 429, "quota", {"Retry-After": "60"}, None)
            return VALID_RESPONSE, 1, {}

        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=call):
            result = ai_analysis.analyze_surface(SCAN)

        self.assertEqual(calls, ["freepi"])
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(result["providers_attempted"], ["freepi"])
        self.assertEqual(result["errors"][0].split(":")[0], "freepi")

    def test_all_active_providers_are_tried_once_when_each_fails(self):
        calls = []

        def call(name, prompt, key, model):
            calls.append(name)
            raise HTTPError("https://provider.test", 503, "unavailable", {}, None)

        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=call):
            result = ai_analysis.analyze_surface(SCAN)

        self.assertEqual(calls, ["freepi"])
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(result["providers_attempted"], ["freepi"])

    def test_cooldown_skips_only_active_providers(self):
        retry_at = time.time() + 3600
        ai_analysis._AI_STATE_CACHE["providers"] = {
            name: {"retry_at": retry_at, "last_error": "HTTP_429"}
            for name in ("freepi",)
        }
        with patch.object(ai_analysis, "_provider_available", return_value=False):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_COOLDOWN")
        self.assertEqual(result["providers_attempted"], [])
        self.assertEqual(
            {row["provider"] for row in result["providers_skipped_cooldown"]},
            {"freepi"},
        )

    def test_provider_pool_migration_removes_groq_and_other_retired_state(self):
        state_path = os.environ["HUNTER350_AI_STATE_PATH"]
        with open(state_path, "w", encoding="utf-8") as handle:
            json.dump({
                "providers": {
                    "gemini": {"failures": 2, "retry_at": time.time() + 20000},
                    "lebrel": {"failures": 1, "retry_at": time.time() + 20000},
                    "groq": {"failures": 1, "retry_at": time.time() + 300},
                    "custom": {"failures": 1, "retry_at": time.time() + 300},
                    "kitty": {"failures": 1, "retry_at": time.time() + 300},
                    "freepi": {"failures": 0, "retry_at": 0},
                    "freeai": {"failures": 0, "retry_at": 0},
                },
                "daily_usage": {},
            }, handle)
        ai_analysis._AI_STATE_CACHE["providers"] = {}
        state = ai_analysis._load_provider_state()
        self.assertEqual(set(state["providers"]), {"freepi"})
        with open(state_path, encoding="utf-8") as handle:
            persisted = json.load(handle)
        self.assertEqual(persisted["provider_pool_version"], "freepi-only-v1")
        self.assertEqual(set(persisted["providers"]), {"freepi"})

    def test_auth_error_blocks_only_the_unchanged_key_and_is_not_a_cooldown(self):
        error = HTTPError("https://provider.test", 403, "access denied", {}, None)
        delay = ai_analysis._record_provider_failure(
            "freepi", "HTTP_403", error, key="bad-key", model="model-a"
        )
        self.assertEqual(delay, 0)
        self.assertFalse(ai_analysis._provider_available(
            "freepi", key="bad-key", model="model-a"
        ))
        self.assertTrue(ai_analysis._provider_available(
            "freepi", key="corrected-key", model="model-a"
        ))

    def test_provider_failure_detail_redacts_keys_and_token_shapes(self):
        secret = "provider-secret-123456"
        env_secret = "env-token-123456"
        token = "sk-1234567890abcdef123456"
        body = (
            f"bad key {secret} bearer abcdef123456 token {token} env {env_secret}"
        ).encode()
        error = HTTPError("https://provider.test", 500, "server error", {}, BytesIO(body))
        with patch.dict(os.environ, {"OTHER_TOKEN": env_secret}):
            ai_analysis._record_provider_failure(
                "freepi", "HTTP_500", error, key=secret, model="model-a"
            )
        detail = ai_analysis._AI_STATE_CACHE["providers"]["freepi"]["last_error_detail"]
        for private_value in (secret, env_secret, token, "abcdef123456"):
            self.assertNotIn(private_value, detail)
        self.assertIn("[REDACTED]", detail)

    def _secret_soup(self):
        return {
            "key": "test-freepi",
            "env_secret": "env-token-123456",
            "bearer": "abcdef123456",
            "sk": "sk-1234567890abcdef123456",
            "gh": "ghp_1234567890abcdefghij",
            "google": "AIza1234567890abcdefghij",
        }

    def _assert_no_secrets(self, text, secrets):
        for private_value in secrets.values():
            self.assertNotIn(private_value, text)

    def test_redact_provider_detail_covers_github_and_google_token_shapes(self):
        secrets = self._secret_soup()
        detail = (
            f"failed gh={secrets['gh']} google={secrets['google']} "
            f"sk={secrets['sk']} bearer {secrets['bearer']} end"
        )
        redacted = ai_analysis._redact_provider_detail(detail, key=secrets["key"])
        self._assert_no_secrets(redacted, secrets)
        self.assertIn("failed", redacted)
        self.assertIn("end", redacted)

    def test_analyze_surface_http_reason_is_redacted_in_errors_and_state(self):
        secrets = self._secret_soup()
        error = HTTPError(
            "https://provider.test", 403,
            f"access denied key={secrets['key']} bearer {secrets['bearer']} "
            f"token={secrets['sk']} gh={secrets['gh']} google={secrets['google']} "
            f"env={secrets['env_secret']}",
            {}, BytesIO(b"denied"),
        )
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}), patch.object(
            ai_analysis, "_call_provider_with_retry", side_effect=error
        ):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        entry = result["errors"][0]
        self.assertIn("HTTP_403", entry)
        self.assertIn("configuration_error", entry)
        self.assertIn("access denied", entry)
        self._assert_no_secrets(entry, secrets)
        persisted = ai_analysis._AI_STATE_CACHE["providers"]["freepi"]["last_error_detail"]
        self._assert_no_secrets(persisted, secrets)

    def test_analyze_surface_transport_error_reason_is_redacted(self):
        secrets = self._secret_soup()
        error = URLError(
            f"dial failed key={secrets['key']} bearer {secrets['bearer']} "
            f"token={secrets['sk']} env={secrets['env_secret']}"
        )
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}), patch.object(
            ai_analysis, "_call_provider_with_retry", side_effect=error
        ):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        entry = result["errors"][0]
        self.assertIn("TRANSPORT_ERROR", entry)
        self.assertIn("dial failed", entry)
        self.assertIn("cooldown_", entry)
        self._assert_no_secrets(entry, secrets)

    def test_analyze_surface_incomplete_response_is_redacted(self):
        secrets = self._secret_soup()
        error = ai_analysis.IncompleteProviderResponse(
            f"truncated output key={secrets['key']} bearer {secrets['bearer']}"
        )
        with patch.object(ai_analysis, "_call_provider_with_retry", side_effect=error):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        entry = result["errors"][0]
        self.assertIn("INCOMPLETE_RESPONSE", entry)
        self.assertIn("truncated output", entry)
        self._assert_no_secrets(entry, secrets)

    def test_analyze_surface_invalid_model_output_is_redacted(self):
        secrets = self._secret_soup()
        error = ValueError(
            f"bad model output key={secrets['key']} token={secrets['sk']} "
            f"env={secrets['env_secret']}"
        )
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}), patch.object(
            ai_analysis, "_call_provider_with_retry", side_effect=error
        ):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        entry = result["errors"][0]
        self.assertIn("INVALID_MODEL_OUTPUT:ValueError:", entry)
        self.assertIn("bad model output", entry)
        self._assert_no_secrets(entry, secrets)

    def test_provider_connections_failure_is_redacted(self):
        secrets = self._secret_soup()
        error = URLError(
            f"preflight failed key={secrets['key']} bearer {secrets['bearer']} "
            f"token={secrets['sk']}"
        )
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}), patch.object(
            ai_analysis, "_call_freepi", side_effect=error
        ), self.assertRaises(RuntimeError) as caught:
            ai_analysis.test_ai_provider_connections()
        message = str(caught.exception)
        self.assertIn("freepi=FAIL (URLError:", message)
        self.assertIn("preflight failed", message)
        self._assert_no_secrets(message, secrets)

    def test_provider_runtime_status_redacts_legacy_persisted_detail(self):
        secrets = self._secret_soup()
        ai_analysis._AI_STATE_CACHE["providers"] = {
            "freepi": {
                "retry_at": 0, "configuration_blocked": False, "failures": 2,
                "last_error": f"HTTP_500 {secrets['key']}",
                "last_error_type": "HTTPError",
                "last_error_detail": (
                    f"HTTP 500 key={secrets['key']} bearer {secrets['bearer']} "
                    f"token={secrets['sk']} env={secrets['env_secret']}"
                ),
            }
        }
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}):
            status = ai_analysis.provider_runtime_status(now=time.time())
        row = status["providers"]["freepi"]
        self.assertEqual(row["last_error_type"], "HTTPError")
        self.assertIn("HTTP 500", row["last_error_detail"])
        self._assert_no_secrets(row["last_error"], secrets)
        self._assert_no_secrets(row["last_error_detail"], secrets)

    def test_cooldown_return_detail_redacts_legacy_state(self):
        secrets = self._secret_soup()
        ai_analysis._AI_STATE_CACHE["providers"] = {
            "freepi": {
                "retry_at": time.time() + 3600, "configuration_blocked": False,
                "last_error": f"HTTP_429 {secrets['key']}",
                "last_error_type": "HTTPError",
                "last_error_detail": (
                    f"HTTP 429 key={secrets['key']} bearer {secrets['bearer']} "
                    f"token={secrets['sk']} env={secrets['env_secret']}"
                ),
            }
        }
        with patch.dict(os.environ, {"OTHER_TOKEN": secrets["env_secret"]}), patch.object(
            ai_analysis, "_provider_available", return_value=False
        ):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "ALL_PROVIDERS_COOLDOWN")
        row = result["providers_skipped_cooldown"][0]
        self.assertEqual(row["last_error_type"], "HTTPError")
        self.assertGreater(row["retry_in_seconds"], 0)
        self.assertIn("HTTP 429", row["last_error_detail"])
        self._assert_no_secrets(row["last_error"], secrets)
        self._assert_no_secrets(row["last_error_detail"], secrets)

    def test_invalid_model_output_does_not_create_provider_cooldown(self):
        with patch.object(
            ai_analysis, "_configured_ai_providers",
            return_value=([("freepi", "test-freepi", "deepseek-v4.1-flash")], "freepi"),
        ), patch.object(ai_analysis, "_provider_available", return_value=True), patch.object(
            ai_analysis, "_call_provider_with_retry", return_value=("not-json", 1, {})
        ):
            result = ai_analysis.analyze_surface(SCAN, provider="freepi")
        self.assertEqual(result["status"], "ALL_PROVIDERS_FAILED")
        self.assertEqual(ai_analysis._AI_STATE_CACHE["providers"], {})

    def test_missing_active_keys_does_not_make_network_calls(self):
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": "",
        }):
            result = ai_analysis.analyze_surface(SCAN)
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")
        self.assertEqual(result["providers_attempted"], [])

    def test_stale_retired_provider_selection_falls_back_to_active_pool(self):
        for provider in ("gemini", "lebrel"):
            candidates, _mode = ai_analysis._configured_ai_providers(None, None, None, provider)
            self.assertEqual([row[0] for row in candidates], ["freepi"])
            self.assertEqual(_mode, "freepi")


    def test_freeai_credentials_are_ignored_even_when_configured(self):
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": "primary-key",
            "FREEAI_API_KEY": "secondary-key",
            "HUNTER350_FREEAI_ENABLED": "true",
        }):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
            self.assertEqual([row[0] for row in candidates], ["freepi"])
            self.assertEqual(mode, "freepi")
            selected, selected_mode = ai_analysis._configured_ai_providers(
                None, None, None, "freeai"
            )
            self.assertEqual(selected, [("freepi", "primary-key", ai_analysis.FREEPI_MODEL)])
            self.assertEqual(selected_mode, "freepi")
            status = ai_analysis.provider_runtime_status()
            self.assertEqual(status["configured"], ["freepi"])
            self.assertNotIn("freeai", status["providers"])

    def test_freeai_uses_official_chat_completions_endpoint(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _size=-1):
                return json.dumps({"choices": [{"message": {"content": VALID_RESPONSE}}]}).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            self.assertEqual(
                ai_analysis._call_freeai("prompt", "freeai-secret", "auto/reasoning:free"),
                VALID_RESPONSE,
            )
        request = opener.open.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "https://www.freeai.com/api/v1/chat/completions",
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer freeai-secret")
        self.assertNotIn("freeai-secret", request.full_url)

    def test_freeai_base_url_uses_environment_override(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _size=-1):
                return json.dumps({"choices": [{"message": {"content": VALID_RESPONSE}}]}).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch.dict(os.environ, {"FREEAI_BASE_URL": "https://gateway.example/v2"}), patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            ai_analysis._call_freeai("prompt", "freeai-secret", "auto/reasoning:free")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://gateway.example/v2/chat/completions")

    def test_freeai_base_url_rejects_non_https_and_embedded_credentials(self):
        for value in ("http://freeai.example/v1", "https://user:pass@freeai.example/v1",
                      "https://freeai.example/v1?token=secret"):
            with self.subTest(value=value), patch.dict(os.environ, {"FREEAI_BASE_URL": value}), self.assertRaisesRegex(ValueError, "FREEAI_BASE_URL must be an HTTPS"):
                ai_analysis._freeai_base_url()

    def test_freeai_only_configuration_does_not_pass_preflight(self):
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": "",
            "FREEAI_API_KEY": "secondary-key",
        }), patch("hunter350.ai_analysis._call_freeai") as freeai, self.assertRaisesRegex(RuntimeError, "freepi=NOT_CONFIGURED"):
            ai_analysis.test_ai_provider_connections()
        freeai.assert_not_called()

    def test_freeai_prompt_has_an_independent_research_assignment(self):
        prompt = ai_analysis._prompt(
            [{"url": "https://example.test/api", "scope_reference": "scope-a"}],
            research_track="freeai",
        )
        self.assertIn("independent secondary researcher", prompt)
        self.assertIn("multi-step state transitions", prompt)


if __name__ == "__main__":
    unittest.main()
