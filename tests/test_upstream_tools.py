import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from hunter350.scope import ScopedAsset, url_is_in_scope
from hunter350.upstream_tools import (
    MAX_OUTPUT_BYTES,
    UpstreamToolError,
    _domain_in_scope,
    _katana_scope_regex,
    _run,
    enrich_scoped_asset,
    run_passive_amass,
    tool_status,
)


class UpstreamToolTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.domain = ScopedAsset("example.com", "DOMAIN", True, True, "", "high", "scope-1", "demo")
        self.path = ScopedAsset("https://example.com/api", "URL", True, True, "", "high", "scope-2", "demo")
        self.wild = ScopedAsset("*.example.com", "WILDCARD", True, True, "", "high", "scope-3", "demo")


    def test_external_scanner_child_environment_is_minimal(self):
        from hunter350.upstream_tools import _minimal_child_env
        with patch.dict(os.environ, {
            "PATH": "/usr/bin", "LANG": "C", "GOMEMLIMIT": "128MiB",
            "FREEPI_API_KEY": "provider-secret",
            "GH_TOKEN": "github-secret",
            "SMTP_APP_PASSWORD": "mail-secret",
            "HUNTER350_ACCOUNT_VAULT_KEY": "vault-secret",
            "H350_OWNER_TOKEN": "account-secret",
            "HTTP_PROXY": "http://proxy.invalid",
            "HTTPS_PROXY": "https://proxy.invalid",
        }, clear=True):
            env = _minimal_child_env()
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["LANG"], "C")
        self.assertEqual(env["GOMEMLIMIT"], "128MiB")
        self.assertNotIn("FREEPI_API_KEY", env)
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("SMTP_APP_PASSWORD", env)
        self.assertNotIn("HUNTER350_ACCOUNT_VAULT_KEY", env)
        self.assertNotIn("H350_OWNER_TOKEN", env)
        self.assertNotIn("HTTP_PROXY", env)
        self.assertNotIn("HTTPS_PROXY", env)

    def test_temporary_streams_close_after_successful_child_completion(self):
        real_temporary_file = tempfile.TemporaryFile
        handles = []

        def make_temporary_file(*args, **kwargs):
            handle = real_temporary_file(*args, **kwargs)
            handles.append(handle)
            return handle

        class CompletedProcess:
            pid = 321
            returncode = 0

            def __init__(self, command, **kwargs):
                self.stdin = kwargs["stdin"]
                self.stdout = kwargs["stdout"]
                self.stdout.write(b"bounded result")

            def poll(self):
                return 0

        with (
            patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"),
            patch("hunter350.upstream_tools.tempfile.TemporaryFile", side_effect=make_temporary_file),
            patch("hunter350.upstream_tools.subprocess.Popen", side_effect=CompletedProcess),
        ):
            result = _run("httpx", ["-version"], input_text="scoped target")

        self.assertEqual(result, "bounded result")
        self.assertEqual(len(handles), 2)
        self.assertTrue(all(handle.closed for handle in handles))

    def test_authorization_revocation_is_not_downgraded_to_tool_error(self):
        from hunter350.upstream_tools import AuthorizationRevokedError
        checks = {"count": 0}
        def revoked():
            checks["count"] += 1
            return checks["count"] == 1
        class Process:
            pid = 999
            returncode = None
            def __init__(self, *args, **kwargs):
                pass
            def poll(self):
                return self.returncode
            def wait(self, timeout=None):
                self.returncode = -15
                return self.returncode
        with (
            patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"),
            patch("hunter350.upstream_tools.subprocess.Popen", side_effect=Process),
            patch("hunter350.upstream_tools.os.killpg"),
            patch("hunter350.upstream_tools.time.monotonic", side_effect=[0.0, 2.0]),
            patch("hunter350.upstream_tools.time.sleep"),self.assertRaises(AuthorizationRevokedError)
        ):
            _run("httpx", ["-version"], authorization_check=revoked)

    def test_enrichment_stops_and_reports_authorization_revocation(self):
        from hunter350.upstream_tools import AuthorizationRevokedError
        with (
            patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/tool"),
            patch("hunter350.upstream_tools.run_httpx_inventory",
                  side_effect=AuthorizationRevokedError("policy changed")),
            patch("hunter350.upstream_tools.run_tlsx_inventory", return_value={"status": "COMPLETED", "results": []}),
            patch("hunter350.upstream_tools.run_katana_crawl", return_value={"status": "COMPLETED", "endpoints": []}),
        ):
            result = enrich_scoped_asset(self.domain, {}, delay_seconds=0.2)
        self.assertEqual(result["status"], "BLOCKED_AUTHORIZATION")
        self.assertTrue(result["authorization_revoked"])

    def test_katana_scope_regex_preserves_exact_url_path(self):
        pattern = _katana_scope_regex(self.path)
        self.assertRegex("https://example.com/api/v1", pattern)
        self.assertNotRegex("https://example.com/admin", pattern)

    def test_katana_skips_path_scoped_url_assets_to_avoid_redirect_scope_escape(self):
        from hunter350.upstream_tools import run_katana_crawl
        result = run_katana_crawl(self.path, "https://example.com/api")
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY")
        self.assertEqual(result["endpoints"], [])

    def test_domain_crawl_regex_binds_scheme_and_default_port(self):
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
            result = run_tlsx_inventory(self.domain, ["https://example.com/"], delay_seconds=2.0)
        args = run.call_args.args[1]
        self.assertEqual(args[args.index("-u") + 1], "93.184.216.34")
        self.assertEqual(args[args.index("-sni") + 1], "example.com")
        self.assertEqual(args[args.index("-delay") + 1], "2s")
        self.assertEqual(result["results"][0]["host"], "example.com")
        self.assertEqual(result["results"][0]["sans"], ["example.com", "api.example.com"])
        self.assertEqual(result["results"][0]["tls_version"], "tls13")

    def test_httpx_receives_dns_pinned_jsonl_targets_and_no_redirects(self):
        import json

        from hunter350.upstream_tools import run_httpx_inventory
        output = '{"url":"https://example.com/api","status_code":200,"title":"API","tech":["nginx"]}'
        def fake_run(_name, args, **_kwargs):
            source = args[args.index("-l") + 1]
            with open(source, encoding="utf-8") as handle:
                row = json.loads(handle.read().strip())
            self.assertEqual(row, {"ip": "93.184.216.34", "target": "https://example.com/api"})
            self.assertIn("-no-redirect", args)
            self.assertIn("-no-fallback-scheme", args)
            self.assertIn("private-ips", args)
            self.assertIn("-H", args)
            self.assertTrue(any(value.startswith("User-Agent: ") for value in args))
            self.assertEqual(args[args.index("-delay") + 1], "200ms")
            return output
        with patch("hunter350.upstream_tools.resolve_public_https_target",
                   return_value=("example.com", "93.184.216.34", 443)), \
             patch("hunter350.upstream_tools._run", side_effect=fake_run):
            result = run_httpx_inventory(self.domain, ["https://example.com/api"], rate=5, delay_seconds=0.2)
        self.assertEqual(result["results"][0]["url"], "https://example.com/api")

    def test_manual_program_httpx_uses_policy_rate_without_platform_identity(self):
        from hunter350.upstream_tools import run_httpx_inventory

        asset = ScopedAsset(
            "target.example", "DOMAIN", True, True, "", "high",
            "manual-domain", "manual-program",
        )
        with patch("hunter350.upstream_tools.resolve_public_https_target",
                   return_value=("target.example", "93.184.216.34", 443)), \
             patch("hunter350.upstream_tools._run", return_value="") as run:
            run_httpx_inventory(asset, ["https://target.example/"], rate=1, delay_seconds=2.0)
        args = run.call_args.args[1]
        self.assertEqual(args[args.index("-rate-limit") + 1], "1")
        self.assertEqual(args[args.index("-delay") + 1], "2s")
        self.assertNotIn("H1", " ".join(args))
        self.assertNotIn("User-Agent: wickr", " ".join(args))

    def test_manual_program_katana_uses_policy_rate_without_platform_identity(self):
        from hunter350.upstream_tools import run_katana_crawl

        asset = ScopedAsset(
            "target.example", "DOMAIN", True, True, "", "high",
            "manual-domain", "manual-program",
        )
        with patch("hunter350.upstream_tools._run", return_value="") as run:
            run_katana_crawl(asset, "https://target.example/", rate=1, delay_seconds=1.5)
        args = run.call_args.args[1]
        self.assertEqual(args[args.index("-rl") + 1], "1")
        self.assertEqual(args[args.index("-delay") + 1], "2")
        self.assertNotIn("H1", " ".join(args))
        self.assertNotIn("User-Agent: wickr", " ".join(args))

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
        self.assertIn("-H", args)
        self.assertTrue(any(value.startswith("User-Agent: ") for value in args))
        self.assertEqual(args[args.index("-e") + 1], "private-ips")
        self.assertEqual(result["status"], "COMPLETED")

    def test_tls_inventory_does_not_probe_path_scoped_url_assets(self):
        from hunter350.upstream_tools import run_tlsx_inventory
        result = run_tlsx_inventory(self.path, ["https://example.com/api"])
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_URL_ASSET")
        self.assertEqual(result["results"], [])

    def test_tool_status_is_inventory_only(self):
        self.assertTrue(all(row["role"] == "SIGNAL_ONLY" for row in tool_status().values()))

    def test_http_scope_rejects_out_of_path(self):
        self.assertTrue(url_is_in_scope("https://example.com/api/v1", self.path))
        self.assertFalse(url_is_in_scope("https://example.com/admin", self.path))

    def test_active_upstream_process_is_interrupted_when_authorization_changes(self):
        from hunter350.upstream_tools import UpstreamToolError, _run

        checks = {"count": 0}
        def authorization_check():
            checks["count"] += 1
            return checks["count"] == 1

        class Process:
            pid = 123
            returncode = None
            def __init__(self, *args, **kwargs):
                pass
            def poll(self):
                return self.returncode
            def wait(self, timeout=None):
                self.returncode = -15
                return self.returncode

        with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"), \
             patch("hunter350.upstream_tools.subprocess.Popen", side_effect=Process), \
             patch("hunter350.upstream_tools.os.killpg") as killpg, \
             patch("hunter350.upstream_tools.time.monotonic", side_effect=[0.0, 2.0]), \
             patch("hunter350.upstream_tools.time.sleep"), self.assertRaisesRegex(UpstreamToolError, "authorization changed"):
            _run("httpx", ["-version"], timeout=60,
                 authorization_check=authorization_check)
        killpg.assert_called_once()
        self.assertEqual(checks["count"], 2)

    def test_monitored_tool_output_file_is_bounded_during_execution(self):
        class Process:
            pid = 125
            returncode = None
            def __init__(self, *args, **kwargs):
                pass
            def poll(self):
                return self.returncode
            def wait(self, timeout=None):
                self.returncode = -15
                return self.returncode

        with tempfile.NamedTemporaryFile() as output:
            output.write(b"x" * (MAX_OUTPUT_BYTES + 1))
            output.flush()
            with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/amass"), \
                 patch("hunter350.upstream_tools.subprocess.Popen", side_effect=Process), \
                 patch("hunter350.upstream_tools.os.killpg") as killpg, \
                 patch("hunter350.upstream_tools.time.monotonic", return_value=0.0), \
                 patch("hunter350.upstream_tools.time.sleep"), self.assertRaisesRegex(UpstreamToolError, "output exceeded"):
                _run("amass", ["enum"], monitored_output_path=output.name)
            killpg.assert_called_once()

    def test_bounded_inventory_adapters_run_concurrently(self):
        barrier = threading.Barrier(3)
        def adapter_result(name, **_kwargs):
            barrier.wait(timeout=2)
            return {"status": "COMPLETED", "source": name}

        with (
            patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/tool"),
            patch("hunter350.upstream_tools.run_httpx_inventory",
                  side_effect=lambda *args, **kwargs: adapter_result("httpx", **kwargs)),
            patch("hunter350.upstream_tools.run_tlsx_inventory",
                  side_effect=lambda *args, **kwargs: adapter_result("tlsx", **kwargs)),
            patch("hunter350.upstream_tools.run_katana_crawl",
                  side_effect=lambda *args, **kwargs: adapter_result("katana", **kwargs)),
        ):
            result = enrich_scoped_asset(self.domain, {}, delay_seconds=0.2)

        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(
            {name: row["status"] for name, row in result["tools"].items()},
            {"httpx": "COMPLETED", "tlsx": "COMPLETED", "katana": "COMPLETED"},
        )

    def test_amass_output_file_is_size_checked_before_reading(self):
        def write_oversized_output(_name, args, **_kwargs):
            output_path = args[args.index("-json") + 1]
            with open(output_path, "wb") as handle:
                handle.write(b"x" * (MAX_OUTPUT_BYTES + 1))
            return ""

        with patch("hunter350.upstream_tools._run", side_effect=write_oversized_output), self.assertRaisesRegex(UpstreamToolError, "amass output exceeded"):
            run_passive_amass(self.wild)

    def test_upstream_output_limit_terminates_process_before_reading_output(self):
        from hunter350.upstream_tools import MAX_OUTPUT_BYTES, UpstreamToolError, _run

        class Process:
            pid = 124
            returncode = None
            def __init__(self, *args, **kwargs):
                kwargs["stdout"].write(b"x" * (MAX_OUTPUT_BYTES + 1))
                kwargs["stdout"].flush()
            def poll(self):
                return self.returncode
            def wait(self, timeout=None):
                self.returncode = -15
                return self.returncode

        with patch("hunter350.upstream_tools.shutil.which", return_value="/usr/bin/httpx"), \
             patch("hunter350.upstream_tools.subprocess.Popen", side_effect=Process), \
             patch("hunter350.upstream_tools.os.killpg") as killpg, \
             patch("hunter350.upstream_tools.time.monotonic", return_value=0.0), \
             patch("hunter350.upstream_tools.time.sleep"), self.assertRaisesRegex(UpstreamToolError, "output exceeded"):
            _run("httpx", ["-version"], timeout=60)
        killpg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
