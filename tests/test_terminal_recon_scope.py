"""Regression tests for terminal reconnaissance authorization boundaries."""
import os
import unittest
from unittest.mock import patch

from hunter350.scope import ScopedAsset, scope_asset_from_api
from hunter350.terminal import run_terminal_recon


class TerminalReconScopeTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)

    def _asset(self, identifier):
        return ScopedAsset(
            identifier=identifier, asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="scope-a",
            program_handle="sample-program",
        )

    def test_global_approval_disabled_stops_before_dns_or_commands(self):
        asset = self._asset("https://example.com/app")
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.terminal._resolve_public") as resolve, \
             patch("hunter350.terminal._run") as run:
            result = run_terminal_recon("https://example.com/app", asset)
        self.assertEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        resolve.assert_not_called()
        run.assert_not_called()

    def test_http_only_url_scope_never_attempts_tls_or_port_443(self):
        asset = self._asset("http://example.com/app")
        with patch("hunter350.terminal._resolve_public", return_value=(["93.184.216.34"], True)) as resolve, \
             patch("hunter350.terminal._run", side_effect=[(0, "93.184.216.34"), (0, "")]) as run:
            result = run_terminal_recon("http://example.com/app", asset)
        resolve.assert_called_once_with("example.com", 80)
        self.assertEqual(run.call_count, 2)
        self.assertTrue(all("openssl" not in call.args[0] for call in run.call_args_list))
        self.assertEqual(result["tls"], None)
        self.assertEqual(result["tls_status"], "NOT_AUTHORIZED_FOR_HTTPS")

    def test_https_scope_runs_tls_only_after_scope_check(self):
        asset = self._asset("https://example.com/app")
        with patch("hunter350.terminal._resolve_public", return_value=(["93.184.216.34"], True)) as resolve, \
             patch("hunter350.terminal._run", side_effect=[
                 (0, "93.184.216.34"), (0, ""), (0, "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n")
             ]) as run:
            result = run_terminal_recon("https://example.com/app", asset)
        resolve.assert_called_once_with("example.com", 443)
        self.assertEqual(run.call_count, 3)
        self.assertIn("openssl", run.call_args.args[0][0])
        self.assertEqual(result["tls"]["protocol"], "TLSv1.3")

    def test_public_ip_tls_uses_ip_san_verification_without_dns_or_sni(self):
        raw = {"id": "ip-scope", "attributes": {
            "asset_type": "IP_ADDRESS", "asset_identifier": "8.8.8.8",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "ip-scope-ref",
        }}
        asset = scope_asset_from_api(raw, "sample-program")
        with patch("hunter350.terminal._run", return_value=(
            0, "Protocol version: TLSv1.3" + chr(10) + "Ciphersuite: TLS_AES_128_GCM_SHA256" + chr(10) + "Verification: OK"
        )) as run:
            result = run_terminal_recon("https://8.8.8.8/", asset)
        self.assertEqual(run.call_count, 1)
        command = run.call_args.args[0]
        self.assertIn("-verify_ip", command)
        self.assertIn("8.8.8.8", command)
        self.assertNotIn("-servername", command)
        self.assertNotIn("-verify_hostname", command)
        self.assertEqual(result["commands"], ["openssl s_client"])
        self.assertEqual(result["tls"]["protocol"], "TLSv1.3")
        self.assertEqual(result["dns_answer_count"], 0)

    def test_public_ip_http_does_not_run_dns_or_tls_commands(self):
        raw = {"id": "ip-scope", "attributes": {
            "asset_type": "IP_ADDRESS", "asset_identifier": "8.8.8.8",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "ip-scope-ref",
        }}
        asset = scope_asset_from_api(raw, "sample-program")
        with patch("hunter350.terminal._run") as run:
            result = run_terminal_recon("http://8.8.8.8/", asset)
        run.assert_not_called()
        self.assertEqual(result["commands"], [])
        self.assertEqual(result["tls_status"], "NOT_AUTHORIZED_FOR_HTTPS")

    def test_out_of_scope_url_runs_no_dns_or_cli_command(self):
        asset = self._asset("http://example.com/app")
        with patch("hunter350.terminal._resolve_public") as resolve, \
             patch("hunter350.terminal._run") as run:
            result = run_terminal_recon("https://example.com/app", asset)
        self.assertEqual(result["status"], "BLOCKED_SCOPE")
        resolve.assert_not_called()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
