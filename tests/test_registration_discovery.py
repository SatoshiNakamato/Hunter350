"""Autonomous signup-endpoint discovery: bounded, non-creating, origin-restricted."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350 import registration_discovery as rd
from hunter350.research_memory import ResearchMemory


class _FakeResponse:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, limit=-1):
        return self._body[:limit] if limit and limit > 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, script):
        self.script = script  # callable(url, method) -> _FakeResponse
        self.requests = []

    def open(self, request, timeout=8):
        url = request.full_url
        self.requests.append({"url": url, "method": request.get_method(), "data": request.data, "user_agent": request.get_header("User-agent")})
        response = self.script(url, request.get_method())
        if isinstance(response, Exception):
            raise response
        return response


def _install_opener(script):
    opener = _FakeOpener(script)
    return (patch("hunter350.registration_discovery.safe_https_opener",
                  return_value=opener), opener)


class DiscoveryTests(unittest.TestCase):
    ORIGINS = frozenset({"admin.example.com"})

    def test_fetch_uses_program_specific_user_agent_for_exact_scoped_asset(self):
        opener = _FakeOpener(lambda _url, _method: _FakeResponse(200, b"{}"))
        with patch("hunter350.registration_discovery.safe_https_opener", return_value=opener), \
             patch("hunter350.registration_discovery.user_agent_for_url",
                   return_value="wickrvrpresearcher_iNeed2p") as user_agent:
            rd._fetch("https://admin.example.com/openapi.json")
        user_agent.assert_called_once()
        self.assertEqual(
            opener.requests[0]["url"], "https://admin.example.com/openapi.json"
        )
        self.assertEqual(
            opener.requests[0]["method"], "GET"
        )
        self.assertEqual(opener.requests[0]["user_agent"], "wickrvrpresearcher_iNeed2p")

    def test_openapi_document_yields_endpoint_and_required_fields(self):
        spec = {"paths": {
            "/api/v1/users": {"post": {
                "operationId": "createUser",
                "requestBody": {"content": {"application/json": {"schema": {
                    "properties": {"email": {}, "password": {}, "username": {}, "newsletter": {}},
                    "required": ["email", "password"],
                }}}},
            }},
            "/api/v1/items": {"post": {"operationId": "listItems"}},
        }}

        def script(url, method):
            if url.endswith("/openapi.json") and method == "GET":
                return _FakeResponse(200, json.dumps(spec).encode())
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://admin.example.com/api/v1/users")
        self.assertEqual(result["fields"][:2], ["email", "password"])
        self.assertEqual(result["fields"], ["email", "password", "username", "newsletter"])

    def test_conventional_path_requires_options_allow_post(self):
        def script(url, method):
            if method == "OPTIONS" and url.endswith("/api/v1/auth/register"):
                return _FakeResponse(204, headers={"Allow": "GET, POST, OPTIONS"})
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://admin.example.com/api/v1/auth/register")
        self.assertEqual(result["fields"], [])

    def test_403_is_access_denied_not_a_program_policy_verdict(self):
        def script(url, method):
            return _FakeResponse(403)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=60)
        self.assertEqual(result["status"], "ACCESS_DENIED")
        self.assertEqual(result["http_status"], 403)
        self.assertEqual(result["block_type"], "HTTP_ACCESS_DENIED_OR_WAF")

    def test_403_stops_only_denied_origin_and_continues_other_in_scope_origins(self):
        spec = {"paths": {
            "/api/v1/users": {"post": {"operationId": "createUser"}}
        }}

        def script(url, method):
            host = urlsplit(url).netloc
            if host == "a.example.com":
                return _FakeResponse(403)
            if url.endswith("/openapi.json") and method == "GET":
                return _FakeResponse(200, json.dumps(spec).encode())
            return _FakeResponse(404)

        patcher, opener = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(
                {"a.example.com", "b.example.com"}, probe_delay=0,
                include_login=False,
            )
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://b.example.com/api/v1/users")
        self.assertEqual(result["blocked_origins"], ["a.example.com"])
        denied_origin_requests = [
            row for row in opener.requests
            if urlsplit(row["url"]).netloc == "a.example.com"
        ]
        self.assertEqual(len(denied_origin_requests), 1)
        self.assertTrue(all(urlsplit(row["url"]).netloc in {
            "a.example.com", "b.example.com"
        } for row in opener.requests))

    def test_429_preserves_bounded_retry_after(self):
        def script(url, method):
            return _FakeResponse(429, headers={"Retry-After": "120"})
        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertEqual(result["status"], "RATE_LIMITED")
        self.assertEqual(result["retry_after_seconds"], 120)

    def test_freepi_path_is_only_accepted_after_options_allows_post(self):
        def script(url, method):
            if method == "OPTIONS" and url.endswith("/api/v9/create-account"):
                return _FakeResponse(204, headers={"Allow": "GET, POST, OPTIONS"})
            return _FakeResponse(404)
        patcher, opener = _install_opener(script)
        with patcher, patch("hunter350.ai_analysis.research_signup_paths",
                            return_value=[{"path": "/api/v9/create-account",
                                           "fields": ["email", "password"]}]):
            result = rd.discover_signup_config(
                self.ORIGINS, probe_delay=0, include_login=False
            )
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["source"], "freepi_research")
        self.assertTrue(any(row["method"] == "OPTIONS" for row in opener.requests))

    def test_transient_network_failures_are_not_mislabeled_as_policy_blocks(self):
        from urllib.error import URLError
        patcher, _ = _install_opener(lambda _url, _method: URLError("temporary DNS failure"))
        with patcher:
            result = rd.discover_signup_config(
                self.ORIGINS, probe_delay=0, include_login=False, max_requests=96
            )
        self.assertEqual(result["status"], "TRANSIENT_NETWORK_FAILURE")

    def test_requests_stay_within_budget(self):
        def script(url, method):
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=6)
        self.assertLessEqual(result["requests"], 6)

    def test_conventional_options_without_allow_post_is_not_accepted(self):
        def script(url, method):
            if method == "POST":
                raise AssertionError("discovery must never send POST")
            return _FakeResponse(204 if method == "OPTIONS" else 404)
        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(
                self.ORIGINS, probe_delay=0, include_login=False
            )
        self.assertFalse(result.get("endpoint"))

    def test_discovery_never_sends_post_or_identity_fields(self):
        patcher, opener = _install_opener(
            lambda _url, _method: _FakeResponse(404)
        )
        with patcher:
            rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertTrue(opener.requests)
        self.assertTrue(all(row["method"] in {"GET", "OPTIONS"}
                            for row in opener.requests))
        self.assertTrue(all(row["data"] is None for row in opener.requests))

    def test_only_allowed_origins_are_ever_contacted(self):
        def script(url, method):
            return _FakeResponse(200, b"{}")

        patcher, opener = _install_opener(script)
        with patcher:
            rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=60)
        contacted = {urlsplit(captured["url"]).netloc for captured in opener.requests}
        self.assertTrue(contacted)
        self.assertTrue(contacted.issubset(self.ORIGINS))

    def test_non_https_or_malformed_origins_are_rejected_before_any_request(self):
        self.assertFalse(rd._origin_allowed("http://admin.example.com/x", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://admin.example.com/x?query=1", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://user:pw@admin.example.com/x", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://other.example.com/x", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://admin.example.com:444/x", self.ORIGINS))
        self.assertTrue(rd._origin_allowed("https://ADMIN.EXAMPLE.COM:443/x", self.ORIGINS))
        self.assertEqual(rd._normalize_allowed_origin("HTTPS://Admin.Example.com:443/"), "admin.example.com")
        self.assertEqual(rd._normalize_allowed_origin("http://admin.example.com"), "")

    def test_verification_probe_reports_missing_enforcement(self):
        def script(url, method):
            if method == "POST":
                return _FakeResponse(200, json.dumps({"access_token": "session-token"}).encode())
            return _FakeResponse(405)

        patcher, _ = _install_opener(script)
        with patcher:
            outcome = rd.probe_verification_enforcement(
                "https://admin.example.com/api/v1/auth/login", "h350-a-x", "pw",
                allowed_origins=self.ORIGINS)
        self.assertFalse(outcome["enforced"])

    def test_verification_probe_reports_enforcement_on_401(self):
        patcher, _ = _install_opener(lambda url, method: _FakeResponse(401, b'{"error":"unverified"}'))
        with patcher:
            outcome = rd.probe_verification_enforcement(
                "https://admin.example.com/api/v1/auth/login", "h350-a-x", "pw",
                allowed_origins=self.ORIGINS)
        self.assertTrue(outcome["enforced"])

    def test_verification_probe_refuses_origins_outside_scope(self):
        outcome = rd.probe_verification_enforcement(
            "https://evil.example.com/login", "u", "p",
            allowed_origins=self.ORIGINS)
        self.assertIsNone(outcome["enforced"])
        self.assertIn("OUT_OF_ALLOWED_ORIGINS", outcome["reason"])


class DiscoveryCacheTests(unittest.TestCase):
    def test_discovery_metadata_roundtrip_and_no_secret_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            self.assertEqual(memory.registration_discovery_cache("wickr"), {})
            memory.record_registration_discovery("wickr", {
                "status": "DISCOVERED",
                "endpoint": "https://admin.example.com/api/v1/users",
                "alternatives": ["https://admin.example.com/register"],
                "source": "openapi",
                "fields": ["email", "password"],
                "login_candidates": ["https://admin.example.com/api/v1/auth/login"],
                "evidence": ["openapi: https://admin.example.com/api/v1/users"],
                "verification_enforcement": "",
            })
            cached = memory.registration_discovery_cache("wickr")
            self.assertEqual(cached["endpoint"], "https://admin.example.com/api/v1/users")
            self.assertEqual(cached["alternatives"], ["https://admin.example.com/register"])
            self.assertEqual(cached["source"], "openapi")
            self.assertEqual(cached["fields"], ["email", "password"])
            # Reload from disk: persistence survives restarts.
            reloaded = ResearchMemory(str(Path(directory) / "state.json"))
            self.assertEqual(reloaded.registration_discovery_cache("wickr")["status"], "DISCOVERED")


if __name__ == "__main__":
    unittest.main()


class SeedCandidateTests(unittest.TestCase):
    """Browser-observed signup candidates are verified first and survive budget exhaustion."""

    ORIGINS = frozenset({"app.example.com"})

    def _seed(self):
        return {"endpoint": "https://app.example.com/signup", "fields": ["email", "password"]}

    def test_verified_seed_wins_with_a_single_request(self):
        opener = _FakeOpener(lambda url, method: _FakeResponse(200))
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0,
                                               seed_candidates=[self._seed()],
                                               include_login=False)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://app.example.com/signup")
        self.assertEqual(result["fields"], ["email", "password"])
        self.assertEqual(result["requests"], 1)
        self.assertTrue(any("browser-observed form verified" in line for line in result["evidence"]))

    def test_post_only_seed_verified_by_options_allow_header(self):
        def script(url, method):
            if method == "GET":
                return _FakeResponse(404)
            return _FakeResponse(204, headers={"Allow": "POST, OPTIONS"})

        opener = _FakeOpener(script)
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config(
                self.ORIGINS, probe_delay=0, seed_candidates=[self._seed()],
                include_login=False)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], self._seed()["endpoint"])
        self.assertEqual(result["requests"], 2)
        self.assertEqual([request["method"] for request in opener.requests], ["GET", "OPTIONS"])
        self.assertIsNone(opener.requests[1]["data"])
        self.assertIn("OPTIONS Allow: POST", result["evidence"][-1])

    def test_seed_options_without_allow_post_is_not_accepted(self):
        opener = _FakeOpener(lambda url, method: _FakeResponse(
            404 if method == "GET" else 204))
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config(
                self.ORIGINS, probe_delay=0, seed_candidates=[self._seed()],
                include_login=False)
        self.assertNotEqual(result.get("endpoint"), self._seed()["endpoint"])

    def test_dead_seed_falls_through_and_budget_holds(self):
        opener = _FakeOpener(lambda url, method: _FakeResponse(404))
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=6,
                                               seed_candidates=[self._seed()],
                                               include_login=False)
        self.assertIn(result["status"], {"BUDGET_EXHAUSTED", "NO_CANDIDATE"})
        self.assertLessEqual(result["requests"], 6)

    def test_out_of_scope_seed_never_contacted(self):
        opener = _FakeOpener(lambda url, method: _FakeResponse(200))
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0,
                                               seed_candidates=[
                                                   {"endpoint": "https://evil.example.net/signup",
                                                    "fields": ["email"]}])
        self.assertTrue(all(urlsplit(c["url"]).netloc in self.ORIGINS
                            for c in opener.requests))
        self.assertNotEqual(urlsplit(result["endpoint"]).netloc, "evil.example.net")

    def test_discovery_honors_a_single_request_budget(self):
        patcher, opener = _install_opener(lambda _url, _method: _FakeResponse(404))
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=1, include_login=False)
        self.assertLessEqual(result["requests"], 1)
        self.assertLessEqual(len(opener.requests), 1)
    def test_candidates_survive_budget_exhaustion(self):
        doc = json.dumps({"paths": {"/api/v1/auth/register": {"post": {"requestBody": {
            "content": {"application/json": {"schema": {"properties": {
                "email": {"type": "string"}, "password": {"type": "string"}}}}}}}}}}).encode()

        def script(url, method):
            parsed = urlsplit(url)
            if parsed.netloc == "a.example.com" and parsed.path.endswith("/openapi.json"):
                return _FakeResponse(200, doc)
            return _FakeResponse(200)

        opener = _FakeOpener(script)
        patcher = patch("hunter350.registration_discovery.safe_https_opener",
                        return_value=opener)
        with patcher:
            result = rd.discover_signup_config({"a.example.com", "b.example.com"},
                                               probe_delay=0, max_requests=7,
                                               include_login=False)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://a.example.com/api/v1/auth/register")

    def test_discovery_helper_uses_persisted_seeds_and_env_budget(self):
        import os

        from hunter350.autonomous import _discover_registration_configuration
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_registration_candidates("sample-program", [
                {"endpoint": "https://seed.example.com/signup", "fields": ["email"]}])
            account_request = {"origins": ["seed.example.com"]}
            program = {
                "handle": "sample-program",
                "research_eligible": True,
                "policy": "Automated scanning is permitted.",
                "_scope": [{
                    "id": "seed-domain",
                    "attributes": {
                        "asset_type": "DOMAIN",
                        "asset_identifier": "seed.example.com",
                        "eligible_for_submission": True,
                        "eligible_for_bounty": False,
                        "reference": "seed-scope",
                        "instruction": "",
                    },
                }],
            }
            opener = _FakeOpener(lambda url, method: _FakeResponse(200))
            patcher = patch("hunter350.registration_discovery.safe_https_opener",
                            return_value=opener)
            with patcher, patch.dict(os.environ, {"H350_DISCOVERY_MAX_REQUESTS": "96"}):
                result = _discover_registration_configuration(
                    "sample-program", account_request, memory, program=program)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://seed.example.com/signup")


class RegistrationCandidatePersistenceTests(unittest.TestCase):
    def test_registration_candidates_are_sorted_by_recent_sighting(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_registration_candidates("sample-program", [
                {"endpoint": "https://a.example.com/old", "fields": ["email"]},
                {"endpoint": "https://a.example.com/new", "fields": ["email"]},
            ])
            root = memory.state["registration_candidates"]["sample-program"]
            rows_by_endpoint = {row["endpoint"]: row for row in root.values()}
            rows_by_endpoint["https://a.example.com/old"]["last_seen"] = "2026-01-01T00:00:00+00:00"
            rows_by_endpoint["https://a.example.com/new"]["last_seen"] = "2026-12-20T00:00:00+00:00"
            rows = memory.registration_candidates("sample-program")
        self.assertEqual(rows[0]["endpoint"], "https://a.example.com/new")

    def test_roundtrip_sanitization_and_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            outcome = memory.record_registration_candidates("sample-program", [
                {"endpoint": "https://a.example.com/signup?next=/x",
                 "fields": ["email", " password ", ""]},
                {"endpoint": "http://a.example.com/insecure", "fields": ["email"]},
                {"endpoint": "https://user:pass@a.example.com/creds", "fields": ["email"]},
                {"endpoint": "https://a.example.com/signup?next=/x", "fields": ["csrf"]},
            ])
            rows = memory.registration_candidates("sample-program")
        self.assertEqual(outcome["recorded"], 1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["endpoint"], "https://a.example.com/signup")
        # Repeated sightings union field knowledge (field NAMES only, never values).
        self.assertEqual(rows[0]["fields"], ["csrf", "email", "password"])
