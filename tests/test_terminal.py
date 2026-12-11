import unittest
from unittest.mock import patch

from hunter350.terminal import _resolve_public, _run, run_terminal_recon
from hunter350.scope import ScopedAsset


class TerminalReconTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="app.example.test", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="Automated security testing is permitted.",
            max_severity="high", scope_reference="asset-1", program_handle="demo",
        )

    def test_out_of_scope_url_runs_no_commands(self):
        with patch("hunter350.terminal._run") as command:
            result = run_terminal_recon("https://outside.example/", self.asset)
        self.assertEqual(result["status"], "BLOCKED_SCOPE")
        command.assert_not_called()

    def test_private_dns_blocks_tls_terminal_command(self):
        with patch("hunter350.terminal._resolve_public", return_value=(["127.0.0.1"], False)), \
             patch("hunter350.terminal._run") as command:
            result = run_terminal_recon("https://app.example.test/", self.asset)
        self.assertEqual(result["status"], "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS")
        command.assert_not_called()

    def test_tls_command_uses_pinned_public_ip_and_sni(self):
        with patch("hunter350.terminal._resolve_public", return_value=(["203.0.113.10"], True)), \
             patch("hunter350.terminal._run", side_effect=[
                 (0, "203.0.113.10\n"), (0, ""), (0, "Protocol version: TLSv1.3\nCiphersuite: TEST\nVerification: OK\n")
             ]) as command:
            result = run_terminal_recon("https://app.example.test/", self.asset)
        tls_argv = command.call_args_list[2].args[0]
        self.assertIn("203.0.113.10:443", tls_argv)
        self.assertIn("app.example.test", tls_argv)
        self.assertIn("-verify_hostname", tls_argv)
        self.assertEqual(result["tls"]["protocol"], "TLSv1.3")
        self.assertFalse(result["arbitrary_commands_allowed"])

    def test_runner_never_uses_a_shell_and_limits_output(self):
        class Completed:
            returncode = 0
            stdout = b"x" * 10000
        with patch("hunter350.terminal.subprocess.run", return_value=Completed()) as run:
            code, output = _run(["/usr/bin/dig", "+short", "A", "example.test"])
        self.assertEqual(code, 0)
        self.assertLessEqual(len(output), 4096)
        self.assertFalse(run.call_args.kwargs["shell"])


if __name__ == "__main__":
    unittest.main()
