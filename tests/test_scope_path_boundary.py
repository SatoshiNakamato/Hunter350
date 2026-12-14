"""Regression tests for URL scope boundaries and wildcard coverage reporting."""
import os
import unittest
from unittest.mock import call, patch

from hunter350 import engine
from hunter350.scope import ScopedAsset, url_is_in_scope
from hunter350.scope_guard import clear_scope_guard_cache


class ScopePathBoundaryTests(unittest.TestCase):
    def setUp(self):
        clear_scope_guard_cache()
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="high",
            scope_reference="scope-url-app",
            program_handle="sample-program",
        )

    def test_allows_exact_and_nested_paths(self):
        self.assertTrue(url_is_in_scope("https://example.com/app", self.asset))
        self.assertTrue(url_is_in_scope("https://example.com/app/users?id=1", self.asset))

    def test_rejects_prefix_confusion_and_other_hosts(self):
        self.assertFalse(url_is_in_scope("https://example.com/application", self.asset))
        self.assertFalse(url_is_in_scope("https://sub.example.com/app", self.asset))

    def test_malformed_scope_rows_and_missing_scope_references_fail_closed(self):
        self.assertIsNone(engine.scope_asset_from_api(None, "sample-program"))
        self.assertIsNone(engine.scope_asset_from_api({"attributes": []}, "sample-program"))
        self.assertIsNone(engine.scope_asset_from_api({
            "attributes": {
                "asset_type": "URL", "asset_identifier": "https://example.com:invalid/",
                "eligible_for_submission": True, "eligible_for_bounty": True,
            },
        }, "sample-program"))
        self.assertIsNone(engine.scope_asset_from_api({
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "example.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
            },
        }, "sample-program"))

    def test_rejects_literal_and_encoded_dot_segment_traversal(self):
        candidates = (
            "https://example.com/app/../admin",
            "https://example.com/app/%2e%2e/admin",
            "https://example.com/app/%252e%252e/admin",
            "https://example.com/app/%252525252e%252525252e/admin",
            "https://example.com/app/%2f..%2fadmin",
            "https://example.com/app/%5c..%5cadmin",
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                self.assertFalse(url_is_in_scope(candidate, self.asset))

    def test_url_scope_query_and_fragment_are_not_retained_or_requested(self):
        asset = engine.scope_asset_from_api({
            "id": "url-query",
            "attributes": {
                "asset_type": "URL",
                "asset_identifier": "https://example.com/app?access_token=private-value#fragment",
                "eligible_for_submission": True, "eligible_for_bounty": True,
            },
        }, "sample-program")
        self.assertIsNotNone(asset)
        self.assertNotIn("private-value", asset.identifier)
        self.assertEqual(asset.identifier, "https://example.com/app")
        from hunter350.scope import target_url
        self.assertEqual(target_url(asset), "https://example.com/app")

    def test_explicit_http_url_scope_is_scanned_without_becoming_https(self):
        asset = engine.scope_asset_from_api({
            "id": "http-url",
            "attributes": {
                "asset_type": "URL",
                "asset_identifier": "http://example.com/app",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "high",
                "reference": "http-scope-ref",
            },
        }, "sample-program")
        self.assertIsNotNone(asset)
        from hunter350.scope import target_url
        self.assertEqual(target_url(asset), "http://example.com/app")
        self.assertTrue(url_is_in_scope("http://example.com/app/users", asset))
        self.assertFalse(url_is_in_scope("https://example.com/app/users", asset))
        self.assertFalse(url_is_in_scope("http://example.com:8080/app/users", asset))

    def test_domain_scope_observes_both_http_and_https_default_ports(self):
        asset = engine.scope_asset_from_api({
            "id": "domain-both-schemes",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "high",
                "reference": "domain-ref",
            },
        }, "sample-program")
        from hunter350.scope import observation_targets
        self.assertEqual(
            observation_targets(asset),
            ["https://example.com/", "http://example.com/"],
        )
        self.assertTrue(url_is_in_scope("http://example.com/login", asset))
        self.assertFalse(url_is_in_scope("http://example.com:8080/login", asset))

    def test_public_ip_address_scope_allows_only_exact_ip_and_default_web_ports(self):
        from hunter350.scope import observation_targets
        asset = engine.scope_asset_from_api({
            "id": "public-ip",
            "attributes": {
                "asset_type": "IP_ADDRESS", "asset_identifier": "8.8.8.8",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "instruction": "", "max_severity": "high", "reference": "public-ip-ref",
            },
        }, "sample-program")
        self.assertIsNotNone(asset)
        self.assertEqual(asset.identifier, "8.8.8.8")
        self.assertEqual(observation_targets(asset), ["https://8.8.8.8/", "http://8.8.8.8/"])
        self.assertTrue(url_is_in_scope("https://8.8.8.8/admin", asset))
        self.assertTrue(url_is_in_scope("http://8.8.8.8/login", asset))
        self.assertFalse(url_is_in_scope("https://8.8.4.4/", asset))
        self.assertFalse(url_is_in_scope("https://8.8.8.8:8443/", asset))

    def test_ipv6_address_scope_is_normalized_and_bracketed(self):
        from hunter350.scope import observation_targets, target_url
        asset = engine.scope_asset_from_api({
            "id": "public-ipv6",
            "attributes": {
                "asset_type": "IP_ADDRESS", "asset_identifier": "2606:4700:4700:0000:0000:0000:0000:1111",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "instruction": "", "max_severity": "high", "reference": "public-ipv6-ref",
            },
        }, "sample-program")
        self.assertIsNotNone(asset)
        self.assertEqual(target_url(asset), "https://[2606:4700:4700::1111]/")
        self.assertEqual(observation_targets(asset), [
            "https://[2606:4700:4700::1111]/", "http://[2606:4700:4700::1111]/",
        ])
        self.assertTrue(url_is_in_scope("https://[2606:4700:4700::1111]/status", asset))
        self.assertFalse(url_is_in_scope("https://[2606:4700:4700::2222]/", asset))

    def test_private_ip_asset_is_not_sent_to_direct_http_research(self):
        from hunter350.scope import ScopeError, observation_targets
        asset = engine.scope_asset_from_api({
            "id": "private-ip",
            "attributes": {
                "asset_type": "IP_ADDRESS", "asset_identifier": "10.0.0.7",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "instruction": "", "max_severity": "high", "reference": "private-ip-ref",
            },
        }, "sample-program")
        self.assertIsNotNone(asset)
        with self.assertRaises(ScopeError):
            observation_targets(asset)

    def test_http_or_nonstandard_port_domain_scope_is_not_promoted_to_https(self):
        self.assertIsNone(engine.scope_asset_from_api({
            "id": "http-domain",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "http://example.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
            },
        }, "sample-program"))
        self.assertIsNone(engine.scope_asset_from_api({
            "id": "port-domain",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "example.com:80",
                "eligible_for_submission": True, "eligible_for_bounty": True,
            },
        }, "sample-program"))

    def test_unscannable_declared_asset_remains_a_coverage_gap(self):
        raw_scope = {"id": "unsafe-url", "attributes": {
            "asset_type": "URL", "asset_identifier": "https://example.com/app/../admin",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "unsafe-url-ref"}}
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "observe_url") as observe:
            result = engine.scan_program({"handle": "sample-program",
                "policy": "automated testing is permitted", "research_eligible": True})
        observe.assert_not_called()
        self.assertFalse(result["scope_coverage"]["coverage_complete"])
        self.assertEqual(result["scope_coverage"]["scope_inventory_gaps"][0]["reason"],
                         "UNSCANNABLE_SCOPE_ASSET")

    def test_wildcard_scope_normalizes_idn_and_rejects_suffix_confusion(self):
        asset = ScopedAsset(
            identifier="*.xn--bcher-kva.de", asset_type="WILDCARD",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="idn-wildcard",
            program_handle="sample-program",
        )
        self.assertTrue(url_is_in_scope("https://shop.xn--bcher-kva.de/", asset))
        self.assertTrue(url_is_in_scope("https://shop.bücher.de/", asset))
        self.assertFalse(url_is_in_scope("https://shop.xn--bcher-kva.de.evil/", asset))

    def test_wildcard_scope_completes_only_after_passive_index_exhaustion(self):
        raw_scope = {
            "id": "wildcard-1",
            "attributes": {
                "asset_type": "WILDCARD",
                "asset_identifier": "*.example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "",
                "max_severity": "high",
                "reference": "wildcard-scope-ref",
            },
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "_automation_prohibited", return_value=False), \
             patch.object(engine, "discover_wildcard_hosts", return_value={
                 "status": "INDEX_CAUGHT_UP", "hosts": [], "after": "",
                 "page_complete": True, "rate_limited": False,
                 "source": "SSLMATE_CERTSPOTTER_CT",
             }):
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })

        coverage = result["scope_coverage"]
        self.assertTrue(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])
        self.assertTrue(coverage["wildcard_discovery_complete"])
        self.assertFalse(coverage["wildcard_coverage_complete"])
        self.assertEqual(coverage["wildcard_coverage_status"], "PASSIVE_INDEX_CAUGHT_UP_NOT_EXHAUSTIVE")
        self.assertEqual(coverage["unresolved_wildcard_assets"], [])
        self.assertEqual(result["scanned"], [])

    def test_wildcard_discovered_host_is_checked_and_only_that_host_is_queued(self):
        raw_scope = {
            "id": "wildcard-2",
            "attributes": {
                "asset_type": "WILDCARD",
                "asset_identifier": "*.example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "",
                "max_severity": "high",
                "reference": "wildcard-scope-ref-2",
            },
        }
        observation = {
            "url": "https://api.example.com/",
            "status": 200,
            "headers": {},
            "observations": [],
            "elapsed_seconds": 0.1,
            "observed_at": "2026-12-12T00:00:00Z",
        }
        surface = {
            "inventory_digest": "a" * 64,
            "next_surface_cursor": {},
            "surface_complete": True,
            "surface_cycle_complete": True,
            "rate_limited": False,
            "endpoints": [],
            "external_references": [],
        }
        discovery = {
            "status": "PAGE_FETCHED",
            "hosts": ["api.example.com"],
            "after": "123",
            "page_complete": False,
            "rate_limited": False,
            "source": "SSLMATE_CERTSPOTTER_CT",
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "_automation_prohibited", return_value=False), \
             patch.object(engine, "discover_wildcard_hosts", return_value=discovery), \
             patch.object(engine, "observe_url", side_effect=lambda url, **kwargs: {**observation, "url": url}) as observe, \
             patch("hunter350.engine.discover_surface", return_value=surface), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"status": "SKIPPED", "commands": []}):
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })

        self.assertEqual(observe.call_count, 2)
        self.assertEqual([item.args[0] for item in observe.call_args_list],
                         ["https://api.example.com/", "http://api.example.com/"])
        self.assertEqual(result["scanned"], [
            "https://api.example.com/", "http://api.example.com/",
        ])
        self.assertEqual(
            result["scope_coverage"]["wildcard_inventory_updates"]["wildcard-scope-ref-2"],
            ["api.example.com"],
        )
        self.assertFalse(result["scope_coverage"]["coverage_complete"])
        self.assertEqual(
            result["scope_coverage"]["unresolved_wildcard_assets"][0]["reason"],
            "PAGE_FETCHED",
        )


    def test_wildcard_cursor_progress_does_not_reset_declared_asset_queue(self):
        wildcard = {"id": "wildcard-progress", "attributes": {
            "asset_type": "WILDCARD", "asset_identifier": "*.example.com",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "wildcard-progress-ref"}}
        declared = {"id": "declared-api", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "api.other.example",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "declared-api-ref"}}
        observation = {"url": "https://one.example.com/", "status": 200, "headers": {},
            "observations": [], "elapsed_seconds": 0.1, "observed_at": "2026-12-12T00:00:00Z"}
        surface = {"inventory_digest": "b" * 64, "next_surface_cursor": {},
            "surface_complete": True, "surface_cycle_complete": True,
            "rate_limited": False, "endpoints": [], "external_references": []}
        first_discovery = {"status": "PAGE_FETCHED", "hosts": ["one.example.com"], "after": "ct-1",
            "page_complete": False, "rate_limited": False, "source": "SSLMATE_CERTSPOTTER_CT"}
        next_discovery = {"status": "PAGE_FETCHED", "hosts": ["two.example.com"], "after": "ct-2",
            "page_complete": False, "rate_limited": False, "source": "SSLMATE_CERTSPOTTER_CT"}
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[wildcard, declared]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[wildcard, declared]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "_automation_prohibited", return_value=False), \
             patch.object(engine, "observe_url", side_effect=lambda url, **kwargs: {**observation, "url": url}) as observe, \
             patch("hunter350.engine.discover_surface", return_value=surface), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"status": "SKIPPED", "commands": []}):
            with patch.object(engine, "discover_wildcard_hosts", return_value=first_discovery):
                first = engine.scan_program({"handle": "sample-program",
                    "policy": "automated testing is permitted", "research_eligible": True}, max_assets=1)
            with patch.object(engine, "discover_wildcard_hosts", return_value=next_discovery):
                second = engine.scan_program({"handle": "sample-program",
                    "policy": "automated testing is permitted", "research_eligible": True}, max_assets=1,
                    asset_offset=2, asset_cursor_digest=first["scope_coverage"]["scope_digest"],
                    wildcard_cursors={"wildcard-progress-ref": {"after": "ct-1"}},
                    wildcard_inventory={"wildcard-progress-ref": ["one.example.com"]})
        self.assertEqual(first["scope_coverage"]["scope_digest"], second["scope_coverage"]["scope_digest"])
        self.assertEqual(first["scanned"], ["https://api.other.example/"])
        self.assertEqual(second["scanned"], ["https://one.example.com/"])
        self.assertEqual(observe.call_count, 2)

    def test_in_scope_non_bounty_asset_is_still_researched(self):
        raw_scope = {
            "id": "vdp-asset",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "vdp.example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "high",
                "reference": "vdp-scope-ref",
            },
        }
        observation = {
            "url": "https://vdp.example.com/", "status": 200, "headers": {},
            "observations": [], "elapsed_seconds": 0.1,
            "observed_at": "2026-12-13T00:00:00Z",
        }
        surface = {
            "inventory_digest": "c" * 64, "next_surface_cursor": {},
            "surface_complete": True, "wordlist_complete": False,
            "surface_cycle_complete": True, "rate_limited": False,
            "endpoints": [], "external_references": [],
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "observe_url", side_effect=lambda url, **kwargs: {**observation, "url": url}) as observe, \
             patch("hunter350.engine.discover_surface", return_value=surface), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"status": "SKIPPED", "commands": []}):
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })
        self.assertEqual(observe.call_count, 2)
        self.assertEqual([item.args[0] for item in observe.call_args_list],
                         ["https://vdp.example.com/", "http://vdp.example.com/"])
        self.assertEqual(result["scanned"], [
            "https://vdp.example.com/", "http://vdp.example.com/",
        ])

    def test_policy_blocked_scope_entry_never_counts_as_complete_coverage(self):
        raw_scope = {
            "id": "blocked-1",
            "attributes": {
                "asset_type": "WILDCARD",
                "asset_identifier": "*.blocked.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "Automated testing is prohibited",
                "max_severity": "high",
                "reference": "blocked-wildcard-ref",
            },
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.hackerone.fetch_program_details", return_value={"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "_automation_prohibited", return_value=True), \
             patch.object(engine, "discover_wildcard_hosts") as discover:
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })
        discover.assert_not_called()
        coverage = result["scope_coverage"]
        self.assertFalse(coverage["coverage_complete"])
        self.assertFalse(coverage["wildcard_discovery_complete"])
        self.assertEqual(coverage["scope_inventory_gaps"][0]["reason"],
                         "ASSET_POLICY_BLOCKS_AUTOMATION")

    def test_unsupported_scope_entry_never_counts_as_complete_coverage(self):
        raw_scope = {
            "id": "unsupported-1",
            "attributes": {
                "asset_type": "IP",
                "asset_identifier": "https://user:pass@192.0.2.10/admin?access_token=secret-value#session",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
            },
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]):
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })
        coverage = result["scope_coverage"]
        self.assertFalse(coverage["coverage_complete"])
        self.assertEqual(coverage["scope_inventory_gaps"][0]["reason"],
                         "UNSUPPORTED_OR_MALFORMED_SCOPE_ASSET")
        self.assertEqual(coverage["scope_inventory_gaps"][0]["asset_identifier"],
                         "https://192.0.2.10/admin")
        self.assertNotIn("secret-value", repr(coverage["scope_inventory_gaps"]))


    def test_public_ip_http_assets_are_live_scanned_while_cidr_and_mobile_remain_offline(self):
        raw_assets = [
            {"id": "ip-1", "attributes": {"asset_type": "IP_ADDRESS",
             "asset_identifier": "8.8.8.8", "reference": "ip-ref",
             "eligible_for_submission": True, "eligible_for_bounty": True}},
            {"id": "cidr-1", "attributes": {"asset_type": "CIDR",
             "asset_identifier": "192.0.2.0/24", "reference": "cidr-ref",
             "eligible_for_submission": True, "eligible_for_bounty": True}},
            {"id": "apk-1", "attributes": {"asset_type": "ANDROID_APP",
             "asset_identifier": "com.example.app", "reference": "apk-ref",
             "eligible_for_submission": True, "eligible_for_bounty": True}},
        ]
        observation = {"status": 200, "headers": {}, "observations": [],
                       "elapsed_seconds": 0.1, "observed_at": "2026-12-14T00:00:00Z"}
        surface = {"inventory_digest": "d" * 64, "next_surface_cursor": {},
                   "surface_complete": True, "surface_cycle_complete": True,
                   "rate_limited": False, "endpoints": [], "external_references": []}
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=raw_assets), \
             patch("hunter350.engine.ScopeAuthorizationGuard", return_value=lambda: True), \
             patch.object(engine, "observe_url", side_effect=lambda url, **kwargs: {**observation, "url": url}) as observe, \
             patch("hunter350.engine.discover_surface", return_value=surface), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"status": "SKIPPED", "commands": []}):
            result = engine.scan_program({"handle": "sample-program",
                "policy": "automated testing is permitted", "research_eligible": True})
        gaps = result["scope_coverage"]["scope_inventory_gaps"]
        self.assertEqual(len(gaps), 2)
        self.assertTrue(all(row["reason"] == "OFFLINE_WORKFLOW_NOT_ORCHESTRATED" for row in gaps))
        self.assertTrue(all(row["offline_workflow_available"] for row in gaps))
        self.assertEqual(sum(row["active_requests_made"] for row in gaps), 0)
        self.assertEqual(observe.call_count, 2)
        self.assertEqual(result["scanned"], ["https://8.8.8.8/", "http://8.8.8.8/"])
        self.assertFalse(result["scope_coverage"]["coverage_complete"])

if __name__ == "__main__":
    unittest.main()
