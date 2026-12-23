import hashlib
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350.research_resources import (
    count_wordlist_entries,
    load_payload_catalog,
    load_safe_live_payloads,
    load_wordlists,
    safe_payload_marker,
    wordlist_candidate_page,
    wordlist_candidate_urls,
)
from hunter350.scope import ScopedAsset, scope_asset_from_api


class ResearchResourceTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self._database = os.path.join(self._temp.name, "research-knowledge.sqlite3")
        self._env = patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": self._database})
        self._env.start()
        self.addCleanup(self._env.stop)
        self.asset = scope_asset_from_api({
            "id": "scope-1",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "reference": "scope-1",
            },
        }, "test-program")

    def test_wordlists_are_available_without_network(self):
        lists = load_wordlists()
        self.assertIn("api", lists["paths"])
        self.assertEqual(len(lists["raft_large_words"]), 119600)
        self.assertIn("redirect", lists["parameters"])

    def test_wordlist_counts_stream_files_without_materializing_lists(self):
        lists = load_wordlists()
        counts = count_wordlist_entries()
        self.assertEqual(counts["raft_large_words"], len(lists["raft_large_words"]))
        self.assertEqual(counts["paths"], len(lists["paths"]))
        self.assertEqual(counts["parameters"], len(lists["parameters"]))

    def test_wordlist_index_is_disk_backed_and_reused_across_pages(self):
        first = wordlist_candidate_page("https://example.com/", self.asset, limit=10)
        second = wordlist_candidate_page(
            "https://example.com/", self.asset,
            offset=first["next_offset"], limit=10,
        )
        self.assertEqual(first["wordlist_digest"], second["wordlist_digest"])
        self.assertTrue(first["candidates"])
        self.assertTrue(second["candidates"])
        with sqlite3.connect(self._database) as connection:
            mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            count = connection.execute("SELECT COUNT(*) FROM wordlist_entries").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(count, first["total_words"])

    def test_wordlist_digest_matches_legacy_join_algorithm(self):
        lists = load_wordlists()
        words = list(dict.fromkeys(lists["raft_large_words"] + lists["paths"]))
        expected = hashlib.sha256("\n".join(words).encode("utf-8")).hexdigest()
        page = wordlist_candidate_page("https://example.com/", self.asset, limit=1)
        self.assertEqual(page["wordlist_digest"], expected)

    def test_wordlist_candidates_are_scope_bound_and_not_requested(self):
        rows = wordlist_candidate_urls("https://example.com/", self.asset, limit=10)
        self.assertTrue(rows)
        lists = load_wordlists()
        self.assertIn(rows[0]["word"], lists["raft_large_words"])
        self.assertTrue(all(row["url"].startswith("https://example.com/") for row in rows))
        self.assertTrue(all(row["scope_reference"] == "scope-1" for row in rows))
        self.assertTrue(all(row["status"] == "CANDIDATE_NOT_REQUESTED" for row in rows))

    def test_wordlist_pages_resume_without_gaps_or_duplicates(self):
        first = wordlist_candidate_page("https://example.com/", self.asset, offset=0, limit=1000)
        second = wordlist_candidate_page(
            "https://example.com/", self.asset,
            offset=first["next_offset"], limit=1000,
        )
        self.assertGreater(first["next_offset"], 0)
        self.assertGreater(second["next_offset"], first["next_offset"])
        self.assertEqual(first["wordlist_digest"], second["wordlist_digest"])
        first_ids = {row["wordlist_index"] for row in first["candidates"]}
        second_ids = {row["wordlist_index"] for row in second["candidates"]}
        self.assertFalse(first_ids.intersection(second_ids))
        self.assertGreater(min(second_ids), max(first_ids))

    def test_wordlist_cursor_reaches_end_of_full_dictionary(self):
        offset = 0
        visited = []
        while True:
            page = wordlist_candidate_page(
                "https://example.com/", self.asset, offset=offset, limit=500,
            )
            visited.extend(row["wordlist_index"] for row in page["candidates"])
            offset = page["next_offset"]
            if page["complete"]:
                break
        self.assertGreater(len(visited), 10000)
        self.assertEqual(len(visited), len(set(visited)))
        self.assertEqual(offset, page["total_words"])
        self.assertTrue(page["complete"])

    def test_url_asset_wordlist_candidates_stay_under_declared_path_prefix(self):
        asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="critical",
            scope_reference="scope-app",
            program_handle="sample-program",
        )
        page = wordlist_candidate_page(
            "https://example.com/app/index", asset, offset=0, limit=3
        )
        self.assertEqual(len(page["candidates"]), 3)
        for candidate in page["candidates"]:
            path = urlsplit(candidate["url"]).path
            self.assertTrue(path.startswith("/app/"))

    def test_wordlist_candidates_preserve_http_seed_scheme(self):
        http_asset = ScopedAsset(
            identifier="http://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="critical",
            scope_reference="scope-http",
            program_handle="test-program",
        )
        rows = wordlist_candidate_urls("http://example.com/", http_asset, limit=5)
        self.assertTrue(rows)
        self.assertTrue(all(row["url"].startswith("http://example.com/") for row in rows))

    def test_out_of_scope_seed_returns_no_candidates(self):
        self.assertEqual(wordlist_candidate_urls("https://outside.test/", self.asset), [])

    def test_payload_catalog_has_user_extension_point_and_custom_origin(self):
        catalog = load_payload_catalog()
        ids = {row["id"] for row in catalog["entries"]}
        self.assertIn("ssti-arithmetic-marker", ids)
        self.assertIn("host-header-reset-origin-check", ids)
        self.assertIn("cache-deception-private-route-marker", ids)
        self.assertTrue(all(row["catalog_origin"] in {"builtin", "custom"} for row in catalog["entries"]))



    def test_custom_payload_catalog_can_be_reloaded_from_persistent_volume_path(self):
        import json
        import tempfile
        from pathlib import Path

        from hunter350 import research_resources
        with tempfile.TemporaryDirectory() as directory:
            custom = Path(directory) / "custom_payloads.json"
            custom.write_text(json.dumps({"schema_version": 1, "entries": [
                {"id": "volume-custom", "class": "server_side_template_injection",
                 "type": "inert_expression", "marker": "{{8*8}}", "status": "signal_only"}
            ]}), encoding="utf-8")
            catalog = research_resources.load_payload_catalog(custom_path=str(custom))
            self.assertIn("volume-custom", {row["id"] for row in catalog["entries"]})
            safe = research_resources.load_safe_live_payloads(custom_path=str(custom))
            self.assertIn("volume-custom", {row["id"] for row in safe})

    def test_live_payload_selection_uses_only_reviewed_inert_markers(self):
        rows = load_safe_live_payloads()
        ids = {row["id"] for row in rows}
        self.assertIn("ssti-arithmetic-marker", ids)
        self.assertIn("host-header-reset-origin-check", ids)
        self.assertIn("open-redirect-owned-invalid-destination", ids)
        self.assertIn("cors-origin-canary", ids)
        self.assertNotIn("ssrf-owned-callback-proof", ids)
        self.assertEqual(safe_payload_marker("ssti-arithmetic-marker", "fallback"), "{{7*7}}")

    def test_custom_payload_markers_are_filtered_before_live_use(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from hunter350 import research_resources
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "payloads").mkdir()
            (root / "payloads" / "payload_catalog.json").write_text(
                json.dumps({"schema_version": 1, "entries": []}), encoding="utf-8"
            )
            (root / "payloads" / "custom_payloads.json").write_text(json.dumps({
                "schema_version": 1, "entries": [
                    {"id": "safe-custom", "class": "server_side_template_injection",
                     "type": "inert_expression", "marker": "{{9*9}}", "status": "signal_only"},
                    {"id": "unsafe-custom", "class": "sql_injection",
                     "type": "inert_expression", "marker": "x; DROP TABLE users",
                     "status": "signal_only"},
                    {"id": "unknown-type", "class": "xss", "type": "arbitrary",
                     "marker": "plain-marker", "status": "signal_only"},
                    {"id": "crlf-custom", "class": "cross_site_scripting",
                     "type": "inert_reflection_marker", "marker": "ok\r\nHost: evil.example",
                     "status": "signal_only"},
                    {"id": "external-redirect", "class": "open_redirect",
                     "type": "owned_destination_canary", "marker": "https://evil.example/",
                     "status": "signal_only"},
                    {"id": "scheme-less-redirect", "class": "open_redirect",
                     "type": "owned_destination_canary", "marker": "evil.example.com",
                     "status": "signal_only"},
                    {"id": "protocol-relative-redirect", "class": "open_redirect",
                     "type": "owned_destination_canary", "marker": "//attacker.example/steal",
                     "status": "signal_only"},
                    {"id": "empty-userinfo-redirect", "class": "open_redirect",
                     "type": "owned_destination_canary", "marker": "https://@foo.invalid/",
                     "status": "signal_only"},
                    {"id": "query-redirect", "class": "open_redirect",
                     "type": "owned_destination_canary", "marker": "https://foo.invalid/?token=secret",
                     "status": "signal_only"},
                    {"id": "template-object-access", "class": "server_side_template_injection",
                     "type": "inert_expression", "marker": "{{config.__class__}}",
                     "status": "signal_only"},
                    {"id": "active-html", "class": "cross_site_scripting",
                     "type": "inert_reflection_marker", "marker": "<img src=x onload=alert(1)>",
                     "status": "signal_only"},
                    {"id": "invalid-host", "class": "host_header_injection",
                     "type": "controlled_origin_validation", "marker": "invalid",
                     "status": "controlled_signal_only"},
                    {"id": "cache-traversal", "class": "web_cache_deception",
                     "type": "controlled_cache_behavior_check", "marker": "/../../etc/passwd.css",
                     "status": "controlled_signal_only"},
                ]
            }), encoding="utf-8")
            with patch.object(research_resources, "_RESOURCE_ROOT", root):
                selected = research_resources.load_safe_live_payloads()
            self.assertEqual([row["id"] for row in selected], ["safe-custom"])
if __name__ == "__main__":
    unittest.main()
