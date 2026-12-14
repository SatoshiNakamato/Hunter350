"""Regression tests for terminal scope binding and runtime hardening."""
import unittest
from unittest.mock import patch

from hunter350.runtime_health import _health_max_age_seconds
from hunter350.scope import ScopedAsset
from hunter350.terminal import run_terminal_recon
from hunter350.surface import discover_surface
from hunter350.engine import _asset_authorized_now, observe_url, probe_cors
from hunter350.self_maintenance import PROTECTED
from hunter350.upstream_tools import _run, UpstreamToolError


class TerminalScopeBindingTests(unittest.TestCase):
    def _asset(self, identifier, kind="URL"):
        return ScopedAsset(
            identifier=identifier,
            asset_type=kind,
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="high",
            scope_reference="scope-1",
            program_handle="sample",
        )

    def test_revocation_before_terminal_recon_blocks_dns_and_cli(self):
        asset = self._asset("https://example.com/app")
        with patch("hunter350.terminal._resolve_public") as resolve, \
             patch("hunter350.terminal._run") as run:
            result = run_terminal_recon(
                "https://example.com/app/", asset,
                authorization_check=lambda: False,
            )
        self.assertEqual(result["status"], "BLOCKED_SCOPE")
        resolve.assert_not_called()
        run.assert_not_called()

    def test_http_url_scope_never_launches_tls_probe(self):
        asset = self._asset("http://example.com/app")
        with patch("hunter350.terminal._resolve_public", return_value=(["93.184.216.34"], True)), \
             patch("hunter350.terminal._run", side_effect=[(0, "93.184.216.34"), (0, "")]) as run:
            result = run_terminal_recon("http://example.com/app/status", asset)
        self.assertEqual(result["status"], "DNS_ONLY_HTTP_SCOPE")
        self.assertIsNone(result["tls"])
        self.assertEqual(result["commands"], ["dig"])
        self.assertEqual(run.call_count, 2)
        self.assertTrue(all("openssl" not in call.args[0] for call in run.call_args_list))

    def test_https_url_scope_performs_tls_on_authorized_443(self):
        asset = self._asset("https://example.com/app")
        with patch("hunter350.terminal._resolve_public", return_value=(["93.184.216.34"], True)), \
             patch("hunter350.terminal._run", side_effect=[
                 (0, "93.184.216.34"), (0, ""), (0, "Protocol version: TLSv1.3\\nCiphersuite: TEST")
             ]) as run:
            result = run_terminal_recon("https://example.com/app/status", asset)
        self.assertIn("openssl s_client", result["commands"])
        self.assertEqual(run.call_count, 3)
        self.assertIn("93.184.216.34:443", run.call_args_list[-1].args[0])



class HTTPAuthorizationBoundaryTests(unittest.TestCase):
    def test_observe_url_checks_scope_before_first_get(self):
        with patch("hunter350.engine.safe_https_opener") as opener:
            result = observe_url(
                "https://example.com/",
                authorization_check=lambda: False,
            )
        self.assertTrue(result["scope_revoked"])
        self.assertEqual(result["active_requests_made"], 0)
        opener.assert_not_called()

    def test_cors_probe_checks_scope_before_options(self):
        with patch("hunter350.engine.safe_https_opener") as opener:
            result = probe_cors(
                "https://example.com/",
                authorization_check=lambda: False,
            )
        self.assertTrue(result["scope_revoked"])
        self.assertEqual(result["active_requests_made"], 0)
        opener.assert_not_called()


class MidCycleAuthorizationTests(unittest.TestCase):
    def _scope_row(self, kind, identifier, reference="scope-1"):
        return {"id": reference, "attributes": {
            "asset_type": kind, "asset_identifier": identifier,
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "reference": reference,
        }}

    def test_surface_discovery_stops_before_first_request_when_scope_is_revoked(self):
        asset = TerminalScopeBindingTests()._asset("https://example.com/app")
        result = discover_surface(
            "https://example.com/app/", asset,
            authorization_check=lambda: False,
        )
        self.assertEqual(result["status"], "BLOCKED_SCOPE_REVOKED")
        self.assertEqual(result["requests"], 0)

    def test_engine_scope_recheck_rejects_non_submission_eligible_record(self):
        asset = TerminalScopeBindingTests()._asset("https://example.com/app")
        row = self._scope_row("URL", "https://example.com/app")
        row["attributes"]["eligible_for_submission"] = False
        with patch("hunter350.engine.fetch_structured_scopes", return_value=[row]), \
             patch("hunter350.engine._automation_prohibited", return_value=False):
            self.assertFalse(_asset_authorized_now(asset, "allowed"))

    def test_engine_scope_recheck_requires_current_exact_scope_record(self):
        asset = TerminalScopeBindingTests()._asset("https://example.com/app")
        with patch("hunter350.engine.fetch_structured_scopes",
                   return_value=[self._scope_row("URL", "https://example.com/app")]), \
             patch("hunter350.engine._automation_prohibited", return_value=False):
            self.assertTrue(_asset_authorized_now(asset, "allowed"))
        with patch("hunter350.engine.fetch_structured_scopes", return_value=[]):
            self.assertFalse(_asset_authorized_now(asset, "allowed"))

    def test_engine_scope_recheck_accepts_only_child_of_current_wildcard_record(self):
        asset = TerminalScopeBindingTests()._asset("api.example.com", kind="DOMAIN")
        with patch("hunter350.engine.fetch_structured_scopes",
                   return_value=[self._scope_row("WILDCARD", "*.example.com")]), \
             patch("hunter350.engine._automation_prohibited", return_value=False):
            self.assertTrue(_asset_authorized_now(asset, "allowed"))
        outside = TerminalScopeBindingTests()._asset("example.net", kind="DOMAIN")
        with patch("hunter350.engine.fetch_structured_scopes",
                   return_value=[self._scope_row("WILDCARD", "*.example.com")]), \
             patch("hunter350.engine._automation_prohibited", return_value=False):
            self.assertFalse(_asset_authorized_now(outside, "allowed"))


class UpstreamToolRevocationTests(unittest.TestCase):
    def test_authorized_upstream_process_uses_devnull_when_no_input_is_needed(self):
        class CompletedProcess:
            returncode = 0
            def __init__(self):
                self.received_input = "unset"
            def communicate(self, input=None, timeout=None):
                self.received_input = input
                return ("safe output", "")

        process = CompletedProcess()
        with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"), \
             patch("hunter350.upstream_tools.subprocess.Popen", return_value=process), \
             patch("hunter350.upstream_tools.time.monotonic", side_effect=[0, 1]):
            output = _run("httpx", ["-version"], authorization_check=lambda: True)
        self.assertEqual(output, "safe output")
        self.assertIsNone(process.received_input)

    def test_running_upstream_process_is_terminated_when_scope_is_revoked(self):
        class RunningProcess:
            def __init__(self):
                self.signals = []
                self.communicate_calls = 0
            def communicate(self, input=None, timeout=None):
                self.communicate_calls += 1
                if self.communicate_calls == 1:
                    raise __import__("subprocess").TimeoutExpired("katana", timeout)
                return ("partial output", "cancelled")
            def send_signal(self, value):
                self.signals.append(value)
            def kill(self):
                raise AssertionError("process should stop on SIGINT")

        process = RunningProcess()
        with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/katana"), \
             patch("hunter350.upstream_tools.subprocess.Popen", return_value=process), \
             patch("hunter350.upstream_tools.time.monotonic", side_effect=[0, 1]), \
             self.assertRaises(UpstreamToolError):
            _run("katana", ["-u", "https://example.com/"], timeout=30,
                 authorization_check=lambda: True if process.communicate_calls == 0 else False)
        self.assertEqual(len(process.signals), 1)
        self.assertEqual(process.communicate_calls, 2)


class RuntimeHealthConfigurationTests(unittest.TestCase):
    def test_invalid_health_age_uses_default(self):
        self.assertEqual(_health_max_age_seconds("not-an-int"), 180)
        self.assertEqual(_health_max_age_seconds(None), 180)

    def test_health_age_is_clamped(self):
        self.assertEqual(_health_max_age_seconds("-100"), 120)
        self.assertEqual(_health_max_age_seconds("999999"), 3600)
        self.assertEqual(_health_max_age_seconds("240"), 240)


class SelfMaintenanceProtectionTests(unittest.TestCase):
    def test_worker_and_health_orchestration_are_protected(self):
        self.assertIn("worker.py", PROTECTED)
        self.assertIn("runtime_health.py", PROTECTED)
        self.assertIn("status_dashboard.py", PROTECTED)
        self.assertIn("capability_audit.py", PROTECTED)


if __name__ == "__main__":
    unittest.main()
