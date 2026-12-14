import os
import unittest
from unittest.mock import patch
from hunter350.scope import ScopedAsset, url_is_in_scope
from hunter350.upstream_tools import _katana_scope_regex, _domain_in_scope, tool_status

class UpstreamToolTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.domain = ScopedAsset("example.com", "DOMAIN", True, True, "", "high", "scope-1", "demo")
        self.path = ScopedAsset("https://example.com/api", "URL", True, True, "", "high", "scope-2", "demo")
        self.wild = ScopedAsset("*.example.com", "WILDCARD", True, True, "", "high", "scope-3", "demo")

    def test_global_approval_disabled_blocks_direct_upstream_target_probe(self):
        from hunter350.upstream_tools import run_httpx_inventory
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.upstream_tools.resolve_public_https_target") as resolve:
            result = run_httpx_inventory(self.domain, ["https://example.com/"])
        self.assertEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        resolve.assert_not_called()

    def test_katana_scope_regex_preserves_exact_url_path(self):
        pattern = _katana_scope_regex(self.path)
        import re
        self.assertRegex("https://example.com/api/v1", pattern)
        self.assertNotRegex("https://example.com/admin", pattern)

    def test_katana_skips_path_scoped_url_assets_to_avoid_redirect_scope_escape(self):
        from hunter350.upstream_tools import run_katana_crawl
        result = run_katana_crawl(self.path, "https://example.com/api")
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY")
        self.assertEqual(result["endpoints"], [])

    def test_domain_crawl_regex_binds_scheme_and_default_port(self):
        import re
        pattern = _katana_scope_regex(self.domain)
        self.assertRegex("https://example.com/", pattern)
        self.assertRegex("http://example.com/", pattern)
        self.assertNotRegex("http://example.com:443/", pattern)
        self.assertNotRegex("https://example.com:80/", pattern)

    def test_wildcard_passive_results_require_subdomain_boundary(self):
        self.assertTrue(_domain_in_scope("api.example.com", self.wild))
        self.assertFalse(_domain_in_scope("notexample.com", self.wild))
        self.assertFalse(_domain_in_scope("example.com", self.wild))

    def test_tlsx_json_subject_an_is_normalized_as_sans_and_connection_is_pinned(self):
        from hunter350.upstream_tools import run_tlsx_inventory
        raw = '{"host":"93.184.216.34","subject_cn":"example.com","subject_an":["example.com","api.example.com"],"tls_version":"tls13","cipher":"TLS_AES_128_GCM_SHA256"}'
        with patch("hunter350.upstream_tools.resolve_public_https_target",
                   return_value=("example.com", "93.184.216.34", 443)), \
             patch("hunter350.upstream_tools._run", return_value=raw) as run:
            result = run_tlsx_inventory(self.domain, ["https://example.com/"])
        args = run.call_args.args[1]
        self.assertEqual(args[args.index("-u") + 1], "93.184.216.34")
        self.assertEqual(args[args.index("-sni") + 1], "example.com")
        self.assertEqual(result["results"][0]["host"], "example.com")
        self.assertEqual(result["results"][0]["sans"], ["example.com", "api.example.com"])
        self.assertEqual(result["results"][0]["tls_version"], "tls13")

    def test_httpx_receives_dns_pinned_jsonl_targets_and_no_redirects(self):
        import json
        from hunter350.upstream_tools import run_httpx_inventory
        output = '{"url":"https://example.com/api","status_code":200,"title":"API","tech":["nginx"]}'
        def fake_run(_name, args, **_kwargs):
            source = args[args.index("-l") + 1]
            row = json.loads(open(source, encoding="utf-8").read().strip())
            self.assertEqual(row, {"ip": "93.184.216.34", "target": "https://example.com/api"})
            self.assertIn("-no-redirect", args)
            self.assertIn("-no-fallback-scheme", args)
            self.assertIn("private-ips", args)
            return output
        with patch("hunter350.upstream_tools.resolve_public_https_target",
                   return_value=("example.com", "93.184.216.34", 443)), \
             patch("hunter350.upstream_tools._run", side_effect=fake_run):
            result = run_httpx_inventory(self.domain, ["https://example.com/api"])
        self.assertEqual(result["results"][0]["url"], "https://example.com/api")

    def test_httpx_rejects_unresolved_or_private_dns_before_launch(self):
        from urllib.error import URLError
        from hunter350.upstream_tools import run_httpx_inventory
        with patch("hunter350.upstream_tools.resolve_public_https_target",
                   side_effect=URLError("blocked")), \
             patch("hunter350.upstream_tools._run") as run:
            result = run_httpx_inventory(self.domain, ["https://example.com/"])
        self.assertEqual(result["status"], "BLOCKED_UNSAFE_OR_UNRESOLVED_DNS")
        run.assert_not_called()

    def test_katana_disables_redirects_and_excludes_private_ip_destinations(self):
        from hunter350.upstream_tools import run_katana_crawl
        with patch("hunter350.upstream_tools._run", return_value="") as run:
            result = run_katana_crawl(self.domain, "https://example.com/")
        args = run.call_args.args[1]
        self.assertIn("-dr", args)
        self.assertEqual(args[args.index("-e") + 1], "private-ips")
        self.assertEqual(result["status"], "COMPLETED")

    def test_tls_inventory_does_not_probe_path_scoped_url_assets(self):
        from hunter350.upstream_tools import run_tlsx_inventory
        result = run_tlsx_inventory(self.path, ["https://example.com/api"])
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_URL_ASSET")
        self.assertEqual(result["results"], [])

    def test_passive_subfinder_is_blocked_when_global_approval_is_disabled(self):
        from hunter350.upstream_tools import run_passive_subfinder
        with (
            patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}),
            patch("hunter350.upstream_tools._run") as run,
        ):
            result = run_passive_subfinder(self.wild, authorization_check=lambda: True)
        self.assertEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        run.assert_not_called()

    def test_passive_subfinder_requires_a_live_scope_guard(self):
        from hunter350.upstream_tools import run_passive_subfinder
        with patch("hunter350.upstream_tools._run") as run:
            result = run_passive_subfinder(self.wild)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION_GUARD_MISSING")
        run.assert_not_called()

    def test_passive_amass_requires_a_live_scope_guard(self):
        from hunter350.upstream_tools import run_passive_amass
        with patch("hunter350.upstream_tools._run") as run:
            result = run_passive_amass(self.wild)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION_GUARD_MISSING")
        run.assert_not_called()

    def test_passive_subfinder_stops_before_launch_when_scope_guard_denies(self):
        from hunter350.upstream_tools import run_passive_subfinder
        with patch("hunter350.upstream_tools._run") as run:
            result = run_passive_subfinder(self.wild, authorization_check=lambda: False)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        run.assert_not_called()

    def test_passive_amass_stops_before_launch_when_scope_guard_denies(self):
        from hunter350.upstream_tools import run_passive_amass
        with patch("hunter350.upstream_tools._run") as run:
            result = run_passive_amass(self.wild, authorization_check=lambda: False)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        run.assert_not_called()

    def test_tool_status_is_inventory_only(self):
        self.assertTrue(all(row["role"] == "SIGNAL_ONLY" for row in tool_status().values()))

    def test_http_scope_rejects_out_of_path(self):
        self.assertTrue(url_is_in_scope("https://example.com/api/v1", self.path))
        self.assertFalse(url_is_in_scope("https://example.com/admin", self.path))

    def test_active_upstream_process_is_interrupted_when_authorization_changes(self):
        import subprocess
        from hunter350.upstream_tools import UpstreamToolError, _run

        checks = {"count": 0, "signals": 0}
        def authorization_check():
            checks["count"] += 1
            return checks["count"] == 1

        class Process:
            returncode = -2
            def __init__(self, *args, **kwargs):
                self.calls = 0
            def communicate(self, input=None, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired("httpx", timeout)
                return "", ""
            def send_signal(self, _sig):
                checks["signals"] += 1
            def kill(self):
                raise AssertionError("process should stop after SIGINT")

        with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"), \
             patch("hunter350.upstream_tools.subprocess.Popen", side_effect=Process):
            with self.assertRaises(UpstreamToolError):
                _run("httpx", ["-version"], timeout=60,
                     authorization_check=authorization_check)
        self.assertEqual(checks["signals"], 1)

if __name__ == "__main__":
    unittest.main()
