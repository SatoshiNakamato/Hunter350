"""Regression tests: a transport-refusing host must be deferred, not hammered.

Production evidence (deployment 748b2d5): ~45 consecutive
``SSLV3_ALERT_HANDSHAKE_FAILURE`` transport failures in one live-validation
pass, because every check of every endpoint on the refusing host was
retried with no circuit breaker. Method discovery already blocks a host
after a 403; the main validator loop had no equivalent for transport
failures (status=None), so it burned the pass budget on a host that
cannot answer and multiplied ``http_status: None`` rows.
"""
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350.autonomous_validation import run_autonomous_live_checks
from hunter350.scope import ScopedAsset


def _asset(identifier, scope_reference):
    return ScopedAsset(
        identifier=identifier,
        asset_type="URL",
        eligible_for_submission=True,
        eligible_for_bounty=True,
        instruction="",
        max_severity="critical",
        scope_reference=scope_reference,
        program_handle="sample-program",
    )


def _failure():
    return {"status": None, "error": "URLError", "body_bytes": 0}


def _success():
    return {"status": 200, "headers": {}, "body": "", "has_set_cookie": False}


class HostTransportDeferralTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "sample-program",
            "policy": "allowed",
            "research_eligible": True,
        }
        self.refusing = _asset("https://refusing.example", "scope-a")
        self.healthy = _asset("https://healthy.example", "scope-b")

    def _run(self, scan, request_side_effect, cors_side_effect):
        with patch("hunter350.autonomous_validation._current_assets",
                   return_value=[self.refusing, self.healthy]), \
                patch("hunter350.autonomous_validation._request",
                      side_effect=request_side_effect), \
                patch("hunter350.autonomous_validation.probe_cors",
                      side_effect=cors_side_effect), \
                patch("hunter350.autonomous_validation.time.sleep"), \
                patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                      side_effect=lambda *args, **kwargs: (lambda: True)):
            return run_autonomous_live_checks(self.program, scan)

    def _scan(self, endpoints):
        return {"observations": [{
            "url": "https://refusing.example/",
            "scope_reference": "scope-a",
            "surface_manifest": {
                "inventory_truncated": False,
                "endpoints": endpoints,
            },
        }]}

    def test_refusing_host_is_deferred_after_bounded_probes(self):
        scan = self._scan(
            [{"url": f"https://refusing.example/api/r{i}",
              "declared_methods": ["GET"], "query_parameter_names": [],
              "class_hints": []} for i in range(4)]
            + [{"url": f"https://healthy.example/api/h{i}",
                "declared_methods": ["GET"], "query_parameter_names": [],
                "class_hints": []} for i in range(2)]
        )
        calls = {"refusing": 0, "healthy": 0}

        def request_side_effect(url, **_kwargs):
            host = urlsplit(url).hostname
            calls["refusing" if host == "refusing.example" else "healthy"] += 1
            return _failure() if host == "refusing.example" else _success()

        def cors_side_effect(url, **_kwargs):
            host = urlsplit(url).hostname
            calls["refusing" if host == "refusing.example" else "healthy"] += 1
            if host == "refusing.example":
                return {"status": None, "error": "URLError", "observation": None}
            return {"status": 204}

        outcome = self._run(scan, request_side_effect, cors_side_effect)
        # The breaker bounds real network attempts to the refusing host at
        # the consecutive-failure threshold instead of one attempt per
        # check per endpoint (12 attempts without the breaker).
        self.assertEqual(calls["refusing"], 3)
        # The healthy host is unaffected and fully checked this pass, plus
        # the once-per-host sensitive-path probe (3 bounded GETs).
        self.assertEqual(calls["healthy"], 9)
        results = outcome["results"]
        deferred = [row for row in results
                    if row.get("check") == "HOST_TRANSPORT_DEFERRED"]
        self.assertEqual(len(deferred), 1)
        self.assertEqual(deferred[0]["host"], "refusing.example")
        self.assertEqual(deferred[0]["status"], "DEFERRED_HOST_TRANSPORT")
        healthy_passive = [
            row for row in results
            if row.get("check") == "PASSIVE_HTTP_SECURITY_POSTURE"
            and row.get("http_status") == 200
        ]
        self.assertEqual(len(healthy_passive), 2)
        # Honesty preserved: untested-due-to-transport endpoints still make
        # the pass incomplete; coverage is never claimed over them.
        self.assertIs(outcome["response_incomplete"], True)
        self.assertIs(outcome["coverage_complete"], False)
        self.assertEqual(outcome["status"], "PARTIAL_DEFERRED")

    def test_consecutive_failure_counter_resets_on_success(self):
        # Interleaved successes mean the host is flapping, not refusing:
        # the breaker must never trip and every check reaches the network.
        scan = self._scan(
            [{"url": f"https://refusing.example/api/r{i}",
              "declared_methods": ["GET"], "query_parameter_names": [],
              "class_hints": []} for i in range(2)]
        )
        # Script covers per-endpoint checks (2 each) plus the once-per-host
        # sensitive-path probe (3): successes keep consecutive failures < 3.
        script = iter([_failure(), _failure(), _success(),
                       _failure(), _failure(), _success(),
                       _success(), _success(), _success(), _success()])
        calls = {"count": 0}

        def request_side_effect(_url, **_kwargs):
            calls["count"] += 1
            return next(script)

        def cors_side_effect(_url, **_kwargs):
            return {"status": 204}

        outcome = self._run(scan, request_side_effect, cors_side_effect)
        self.assertEqual(calls["count"], 7)  # 2 endpoint checks x2 + 3 sensitive-path probes
        deferred = [row for row in outcome["results"]
                    if row.get("check") == "HOST_TRANSPORT_DEFERRED"]
        self.assertEqual(deferred, [])

    def test_method_discovery_blocks_host_after_transport_failure(self):
        # Bounded OPTIONS discovery already blocks a host after a 403;
        # a transport failure (no HTTP response at all) must block it too
        # instead of spending the discovery budget per endpoint.
        scan = self._scan(
            [{"url": f"https://refusing.example/assets/app{i}.js",
              "declared_methods": [], "source": "javascript",
              "query_parameter_names": [], "class_hints": []}
             for i in range(5)]
            + [{"url": "https://healthy.example/assets/app.js",
                "declared_methods": [], "source": "javascript",
                "query_parameter_names": [], "class_hints": []}]
        )
        calls = {"refusing": 0, "healthy": 0}

        def request_side_effect(url, **_kwargs):
            host = urlsplit(url).hostname
            calls["refusing" if host == "refusing.example" else "healthy"] += 1
            if host == "refusing.example":
                return _failure()
            return {"status": 200, "headers": {"Allow": "POST"},
                    "body": "", "has_set_cookie": False}

        outcome = self._run(scan, request_side_effect,
                            lambda *_a, **_k: {"status": 204})
        self.assertEqual(calls["refusing"], 1)
        self.assertEqual(calls["healthy"], 1)
        results = outcome["results"]
        unreachable = [row for row in results
                       if row.get("status") == "HOST_TRANSPORT_UNREACHABLE"]
        self.assertEqual(len(unreachable), 1)
        self.assertEqual(unreachable[0]["url"],
                         "https://refusing.example/assets/app0.js")
        # No per-endpoint transport-failure discovery rows multiply.
        status_none_discovery = [
            row for row in results
            if row.get("status") == "NO_SAFE_METHOD_ADVERTISED"
            and row.get("http_status") is None
        ]
        self.assertEqual(status_none_discovery, [])


if __name__ == "__main__":
    unittest.main()
