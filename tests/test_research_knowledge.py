"""Offline tests for persistent research knowledge and provenance."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.research_knowledge import (
    KnowledgeStore,
    prepare_validation_events,
)
from hunter350.research_memory import ResearchMemory


class ResearchKnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "knowledge.sqlite3"
        self.store = KnowledgeStore(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_validation_history_keeps_outcomes_and_hashes_endpoint(self):
        rows = [
            {"class": "xss", "check": "browser_canary", "status": "COMPLETED",
             "proof_status": "EVIDENCE_CAPTURED", "endpoint": "https://private.example/path?token=secret"},
            {"class": "idor", "status": "BLOCKED_SCOPE_RECHECK",
             "proof_status": "NOT_PROVEN", "endpoint": "https://private.example/account/2"},
            {"class": "cors", "status": "COMPLETED", "proof_status": "NOT_PROVEN",
             "signals": [], "endpoint": "https://private.example/api"},
            {"class": "sql_injection", "status": "SKIPPED_POLICY", "endpoint": "https://private.example/login"},
        ]
        events = prepare_validation_events("program-a", rows)
        self.assertEqual([x["outcome"] for x in events],
                         ["evidence_captured", "blocked", "no_signal", "not_tested"])
        self.store.record_events(events)
        prior = self.store.prior_tests("program-a")
        self.assertEqual(len(prior), 4)
        self.assertNotIn("private.example", str(prior))
        self.assertNotIn("secret", str(prior))
        self.assertEqual(self.store.record_events(events), 0)

    def test_fixture_proof_status_cannot_be_classified_as_live_evidence(self):
        events = prepare_validation_events("program-a", [{
            "class": "idor", "status": "COMPLETED",
            "proof_status": "FIXTURE_PROOF_CAPTURED", "signals": ["fixture marker"],
            "endpoint": "https://app.example/resource",
        }])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["channel"], "fixture")
        self.assertEqual(events[0]["outcome"], "hypothesis")
        self.assertEqual(events[0]["evidence_tier"], "hypothesis")
    def test_repeated_same_day_observation_is_deduplicated_even_with_new_event_id(self):
        first = prepare_validation_events("program-a", [{
            "class": "xss", "check": "reflected_parameter", "status": "COMPLETED",
            "proof_status": "NOT_PROVEN", "endpoint": "https://app.example/search",
        }])[0]
        duplicate = dict(first, event_id="a-different-random-event-id")
        self.assertEqual(self.store.record_events([first]), 1)
        self.assertEqual(self.store.record_events([duplicate]), 0)
        self.assertEqual(len(self.store.prior_tests("program-a")), 1)

    def test_ledger_deduplication_is_a_one_time_schema_migration(self):
        import sqlite3

        self.store.initialize()
        connection = sqlite3.connect(self.db)
        try:
            versions = connection.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        finally:
            connection.close()
        self.assertEqual(versions, [(1,)])

        statements = []
        original_connect = self.store._connect

        def traced_connect():
            connection = original_connect()
            connection.set_trace_callback(statements.append)
            return connection

        with patch.object(self.store, "_connect", side_effect=traced_connect):
            self.store.initialize()
            self.store.initialize()

        self.assertFalse(any(
            statement.lstrip().upper().startswith("DELETE FROM TEST_LEDGER")
            for statement in statements
        ))
        connection = sqlite3.connect(self.db)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version=1"
                ).fetchone()[0],
                1,
            )
        finally:
            connection.close()

    def test_same_observation_on_a_later_day_is_retained(self):
        first = prepare_validation_events("program-a", [{
            "class": "xss", "check": "reflected_parameter", "status": "COMPLETED",
            "proof_status": "NOT_PROVEN", "endpoint": "https://app.example/search",
        }])[0]
        later = dict(first, event_id="later-day-event",
                     occurred_at="2099-01-02T00:00:00+00:00")
        first["occurred_at"] = "2099-01-01T00:00:00+00:00"
        self.assertEqual(self.store.record_events([first]), 1)
        self.assertEqual(self.store.record_events([later]), 1)
        self.assertEqual(len(self.store.prior_tests("program-a", limit=10)), 2)

    def test_tested_endpoint_fingerprints_are_distinct_and_channel_scoped(self):
        from hunter350.research_knowledge import _endpoint_fingerprint
        live = prepare_validation_events("program-a", [
            {"class": "xss", "status": "COMPLETED", "endpoint": "https://app.example/api/a"},
            {"class": "cors", "status": "COMPLETED", "endpoint": "https://app.example/api/a"},
        ])
        fixture = prepare_validation_events("program-a", [
            {"class": "xss", "status": "COMPLETED", "check": "approved_fixture_xss",
             "endpoint": "https://app.example/api/b"},
        ])
        blocked = prepare_validation_events("program-a", [
            {"class": "idor", "status": "BLOCKED_SCOPE_RECHECK",
             "endpoint": "https://app.example/api/c"},
        ])
        self.store.record_events(live + fixture + blocked)
        self.assertEqual(
            self.store.tested_endpoint_fingerprints("program-a", channel="live"),
            {_endpoint_fingerprint("https://app.example/api/a")},
        )
        self.assertEqual(
            self.store.tested_endpoint_fingerprints("program-a", channel="fixture"),
            {_endpoint_fingerprint("https://app.example/api/b")},
        )

    def test_fixture_evidence_stays_in_fixture_channel(self):
        events = prepare_validation_events("program-a", [{
            "class": "xxe", "status": "FIXTURE_EVIDENCE_CAPTURED",
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "approved_fixture_xxe",
        }])
        self.assertEqual(events[0]["channel"], "fixture")
        self.store.record_events(events)
        self.assertEqual(self.store.prior_tests("program-a")[0]["channel"], "fixture")

    def test_reference_is_unverified_and_searchable_with_provenance(self):
        result = self.store.add_document(
            "OAuth redirect validation",
            "Compare exact redirect URI matching with suffix and encoded-path variants.",
            vulnerability_class="oauth", source_url="https://example.org/reference",
            source_revision="abc123", trust_tier="unverified",
        )
        self.assertTrue(result["inserted"])
        found = self.store.search("redirect URI", vulnerability_class="oauth")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["trust_tier"], "unverified")
        self.assertEqual(found[0]["source_revision"], "abc123")
        duplicate = self.store.add_document(
            "OAuth redirect validation",
            "Compare exact redirect URI matching with suffix and encoded-path variants.",
            vulnerability_class="oauth", source_url="https://example.org/reference",
            source_revision="abc123", trust_tier="unverified",
        )
        self.assertFalse(duplicate["inserted"])

    def test_builtin_account_deletion_lifecycle_methodology_is_seeded_unverified(self):
        self.store.initialize()
        self.store.initialize()
        found = self.store.search(
            "old session cookies",
            vulnerability_class="account_lifecycle",
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["trust_tier"], "unverified")
        self.assertIn("disposable accounts", found[0]["body"])
        self.assertIn("explicit operator opt-in", found[0]["body"])
        self.assertIn("re-registration", found[0]["body"])
        self.assertNotIn("password", found[0]["body"].lower())
    def test_false_positive_and_anomaly_records_are_retrievable(self):
        self.store.record_false_positive(
            "cors", "wildcard origin without credentials",
            "No authenticated response exposure was demonstrated.",
            program="program-a", provenance="controlled negative comparison",
        )
        self.assertEqual(len(self.store.false_positives(program="program-a")), 1)
        anomaly_id = self.store.record_anomaly(
            "Unexpected response variation", program="program-a",
            vulnerability_class="authorization",
            benign_alternatives="Cache or tenant-independent public object",
            falsifier="Repeat with two owned identities and a synthetic object.",
        )
        self.assertGreater(anomaly_id, 0)

    def test_endpoint_class_test_status_distinguishes_live_and_fixture(self):
        from hunter350.research_memory import ResearchMemory

        state_path = self.root / "research.json"
        db_path = self.root / "memory.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            memory.record_validation_outcomes("program-a", [
                {"url": "https://example.com/search", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "ERROR_SIGNAL_ONLY",
                 "proof_status": "NOT_PROVEN", "database_error_signal": True},
                {"url": "https://example.com/search", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "NOT_OBSERVED",
                 "proof_status": "NOT_PROVEN", "database_error_signal": False},
                {"url": "https://example.com/profile", "class": "idor",
                 "check": "approved-fixture", "status": "FIXTURE_PROVEN",
                 "proof_status": "FIXTURE_PROVEN", "fixture_only": True},
                {"url": "https://example.com/submit", "class": "xss",
                 "check": "isolated_browser_xss_canary", "status": "SKIPPED_POLICY",
                 "proof_status": "NOT_PROVEN"},
            ])
            store = KnowledgeStore(db_path)
            status = store.endpoint_class_test_status("program-a")
            from hunter350.research_knowledge import _endpoint_fingerprint
            search_fp = _endpoint_fingerprint("https://example.com/search")
            profile_fp = _endpoint_fingerprint("https://example.com/profile")
            # Latest live row for the pair wins (EXECUTED after NOT_OBSERVED).
            self.assertEqual(status[(search_fp, "sql_injection")]["status"], "EXECUTED")
            self.assertEqual(status[(search_fp, "sql_injection")]["outcome"], "no_signal")
            # Fixture-channel proof never appears as live completion.
            self.assertNotIn((profile_fp, "idor"), status)
            fixture_status = store.endpoint_class_test_status("program-a", channel="fixture")
            # Fixture execution is EXECUTED in its own channel, never QUEUED
            # and never presented as live CONFIRMED.
            self.assertEqual(fixture_status[(profile_fp, "idor")]["status"], "EXECUTED")
            self.assertEqual(fixture_status[(profile_fp, "idor")]["channel"], "fixture")
            # Skipped rows are recorded but never count as executed.
            submit_fp = _endpoint_fingerprint("https://example.com/submit")
            self.assertEqual(status[(submit_fp, "xss")]["status"], "SKIPPED")

    def test_endpoint_status_vocabulary_and_limit_semantics(self):
        from hunter350.research_knowledge import _endpoint_fingerprint
        from hunter350.research_memory import ResearchMemory

        state_path = self.root / "research2.json"
        db_path = self.root / "memory2.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            base = "https://example.com"
            memory.record_validation_outcomes("program-a", [
                {"url": f"{base}/deferred", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "SKIPPED_REQUEST_BUDGET",
                 "proof_status": "NOT_PROVEN"},
                {"url": f"{base}/skipped", "class": "xss",
                 "check": "isolated_browser_xss_canary", "status": "SKIPPED_POLICY",
                 "proof_status": "NOT_PROVEN"},
                {"url": f"{base}/failed", "class": "cors",
                 "check": "CORS_PREFLIGHT", "status": "VALIDATOR_ERROR",
                 "proof_status": "NOT_PROVEN"},
                {"url": f"{base}/inconclusive", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "INCONCLUSIVE_TRUNCATED",
                 "proof_status": "NOT_PROVEN", "database_error_signal": False},
                {"url": f"{base}/signal", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "ERROR_SIGNAL_ONLY",
                 "proof_status": "NOT_PROVEN", "database_error_signal": True},
                {"url": f"{base}/executed", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "NOT_OBSERVED",
                 "proof_status": "NOT_PROVEN"},
                {"url": f"{base}/confirmed", "class": "xss",
                 "check": "isolated_browser_xss_canary", "status": "COMPLETED",
                 "proof_status": "EVIDENCE_CAPTURED"},
                {"url": f"{base}/fixture", "class": "idor",
                 "check": "approved_fixture_idor", "status": "FIXTURE_PROOF_CAPTURED",
                 "proof_status": "EVIDENCE_CAPTURED"},
                # Executed fixture test whose proof contract is
                # APPROVED_FIXTURE_ONLY: executed in the fixture channel,
                # never relabelled SKIPPED by the proof-origin label.
                {"url": f"{base}/fixture-executed", "class": "idor",
                 "check": "approved_fixture_idor", "status": "COMPLETED",
                 "proof_status": "APPROVED_FIXTURE_ONLY"},
                {"url": f"{base}/fixture-skipped", "class": "xss",
                 "check": "approved_fixture_xss", "status": "SKIPPED_POLICY",
                 "proof_status": "NOT_PROVEN"},
                # Inconclusive with no captured signature: still not EXECUTED.
                {"url": f"{base}/inconclusive-nosig", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "INCONCLUSIVE_RESPONSE",
                 "proof_status": "NOT_PROVEN", "database_error_signal": False},
            ])
            store = KnowledgeStore(db_path)
            status = store.endpoint_class_test_status("program-a")

            def fp(path):
                return _endpoint_fingerprint(f"{base}/{path}")

            self.assertEqual(status[(fp("deferred"), "sql_injection")]["status"], "DEFERRED")
            self.assertEqual(status[(fp("skipped"), "xss")]["status"], "SKIPPED")
            self.assertEqual(status[(fp("failed"), "cors")]["status"], "FAILED")
            self.assertEqual(status[(fp("inconclusive"), "sql_injection")]["status"],
                             "VALIDATION_REQUIRED")
            self.assertEqual(status[(fp("signal"), "sql_injection")]["status"],
                             "SIGNAL_DETECTED")
            self.assertEqual(status[(fp("executed"), "sql_injection")]["status"], "EXECUTED")
            self.assertEqual(status[(fp("confirmed"), "xss")]["status"], "CONFIRMED")
            # Fixture proof never appears in the live view, and is EXECUTED
            # (not QUEUED) in the fixture channel.
            self.assertNotIn((fp("fixture"), "idor"), status)
            fixture_status = store.endpoint_class_test_status("program-a", channel="fixture")
            self.assertEqual(fixture_status[(fp("fixture"), "idor")]["status"], "EXECUTED")
            self.assertEqual(fixture_status[(fp("fixture-executed"), "idor")]["status"],
                             "EXECUTED")
            self.assertEqual(fixture_status[(fp("fixture-skipped"), "xss")]["status"],
                             "SKIPPED")
            self.assertNotIn((fp("fixture-executed"), "idor"), status)
            self.assertEqual(status[(fp("inconclusive-nosig"), "sql_injection")]["status"],
                             "VALIDATION_REQUIRED")
            self.assertNotIn(fp("inconclusive-nosig"),
                             store.tested_endpoint_fingerprints("program-a", channel="live"))
            # Inconclusive rows do not count as tested live endpoints.
            self.assertNotIn(fp("inconclusive"),
                             store.tested_endpoint_fingerprints("program-a", channel="live"))
            self.assertIn(fp("executed"),
                          store.tested_endpoint_fingerprints("program-a", channel="live"))

    def test_fixture_channel_noncompletion_statuses_are_not_executed(self):
        # Direct mapping table: every non-completion shape a fixture row can
        # carry must classify distinctly; EXECUTED only for genuine fixture
        # execution; unrecognized statuses fail safe to VALIDATION_REQUIRED.
        cases = {
            "INCONCLUSIVE_TRUNCATED": "VALIDATION_REQUIRED",
            "INCONCLUSIVE_RESPONSE": "VALIDATION_REQUIRED",
            "DEFERRED_REQUEST_BUDGET": "DEFERRED",
            "DEFERRED_ENDPOINT_BUDGET": "DEFERRED",
            "SKIPPED_REQUEST_BUDGET": "DEFERRED",
            "RATE_LIMITED_STOP": "DEFERRED",
            "FIXTURE_RATE_LIMITED": "DEFERRED",
            "EDGE_FIXTURE_RATE_LIMITED": "DEFERRED",
            "BLOCKED_POLICY": "DEFERRED",
            "BLOCKED_AUTHORIZATION": "FAILED",
            "SKIPPED_POLICY": "SKIPPED",
            "NO_APPROVED_FIXTURES_CONFIGURED": "SKIPPED",
            "FIXTURE_MAPPING_MISSING": "SKIPPED",
            "NO_RELEVANT_FIXTURE_CLASSES": "SKIPPED",
            "FIXTURE_REQUEST_FAILED": "FAILED",
            "FIXTURE_VALIDATOR_ERROR": "FAILED",
            "FIXTURE_HTTP_STATUS_NOT_SUCCESS": "FAILED",
            "FIXTURE_RESPONSE_INVALID_JSON": "FAILED",
            "FIXTURE_RESPONSE_TOO_LARGE": "FAILED",
            "FIXTURE_EVIDENCE_MISSING": "FAILED",
            "FIXTURE_BINDING_MISMATCH": "FAILED",
            "FIXTURE_HOST_NOT_PUBLIC": "FAILED",
            "CLASS_PROOF_INCOMPLETE": "FAILED",
            "QUEUED_NOT_EXECUTED": "QUEUED",
            "FIXTURE_PROOF_CAPTURED": "EXECUTED",
            "FIXTURE_PROVEN": "EXECUTED",
            "COMPLETED": "EXECUTED",
            "UNRECOGNIZED_FIXTURE_STATUS": "VALIDATION_REQUIRED",
        }
        for row_status, expected in cases.items():
            with self.subTest(row_status=row_status):
                self.assertEqual(
                    KnowledgeStore._endpoint_status(
                        "hypothesis", row_status, "NOT_PROVEN", "fixture"),
                    expected)
        # Executed fixture test under the APPROVED_FIXTURE_ONLY contract.
        self.assertEqual(
            KnowledgeStore._endpoint_status(
                "hypothesis", "COMPLETED", "APPROVED_FIXTURE_ONLY", "fixture"),
            "EXECUTED")
        self.assertEqual(
            KnowledgeStore._endpoint_status(
                "hypothesis", "FIXTURE_PROOF_CAPTURED", "EVIDENCE_CAPTURED", "fixture"),
            "EXECUTED")

    def test_fixture_noncompletion_rows_never_become_live_or_tested(self):
        from hunter350.research_knowledge import _endpoint_fingerprint
        from hunter350.research_memory import ResearchMemory

        state_path = self.root / "research4.json"
        db_path = self.root / "memory4.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            memory.record_validation_outcomes("program-a", [
                {"url": "https://example.com/fx-inconclusive", "class": "sql_injection",
                 "check": "approved_fixture_sql", "status": "INCONCLUSIVE_TRUNCATED",
                 "proof_status": "NOT_PROVEN"},
                {"url": "https://example.com/fx-ratelimited", "class": "xss",
                 "check": "approved_fixture_xss", "status": "FIXTURE_RATE_LIMITED",
                 "proof_status": "NOT_PROVEN"},
                {"url": "https://example.com/fx-failed", "class": "idor",
                 "check": "approved_fixture_idor", "status": "FIXTURE_REQUEST_FAILED",
                 "proof_status": "NOT_PROVEN"},
                {"url": "https://example.com/fx-executed", "class": "idor",
                 "check": "approved_fixture_idor", "status": "FIXTURE_PROOF_CAPTURED",
                 "proof_status": "EVIDENCE_CAPTURED"},
            ])
            store = KnowledgeStore(db_path)
            fixture_status = store.endpoint_class_test_status("program-a", channel="fixture")
            live_status = store.endpoint_class_test_status("program-a", channel="live")

            def fp(path):
                return _endpoint_fingerprint(f"https://example.com/{path}")

            self.assertEqual(fixture_status[(fp("fx-inconclusive"), "sql_injection")]["status"],
                             "VALIDATION_REQUIRED")
            self.assertEqual(fixture_status[(fp("fx-ratelimited"), "xss")]["status"], "DEFERRED")
            self.assertEqual(fixture_status[(fp("fx-failed"), "idor")]["status"], "FAILED")
            self.assertEqual(fixture_status[(fp("fx-executed"), "idor")]["status"], "EXECUTED")
            # Strict channel separation: no fixture row appears live, and the
            # inconclusive fixture row does not count as a tested endpoint
            # in either channel.
            for path, klass in (("fx-inconclusive", "sql_injection"), ("fx-ratelimited", "xss"),
                                ("fx-failed", "idor"), ("fx-executed", "idor")):
                self.assertNotIn((fp(path), klass), live_status)
            self.assertNotIn(fp("fx-inconclusive"),
                             store.tested_endpoint_fingerprints("program-a", channel="fixture"))
            self.assertNotIn(fp("fx-inconclusive"),
                             store.tested_endpoint_fingerprints("program-a", channel="live"))
            self.assertNotIn(fp("fx-executed"),
                             store.tested_endpoint_fingerprints("program-a", channel="live"))

    def test_endpoint_status_limit_bounds_pairs_not_raw_rows(self):
        from hunter350.research_knowledge import _endpoint_fingerprint
        from hunter350.research_memory import ResearchMemory

        state_path = self.root / "research3.json"
        db_path = self.root / "memory3.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            # Noisy pair: many distinct-technique rows for one endpoint.
            noisy = [
                {"url": "https://example.com/noisy", "class": "sql_injection",
                 "check": f"adapter_{index}", "status": "NOT_OBSERVED",
                 "proof_status": "NOT_PROVEN"}
                for index in range(12)
            ]
            memory.record_validation_outcomes("program-a", noisy)
            memory.record_validation_outcomes("program-a", [
                {"url": "https://example.com/quiet", "class": "cors",
                 "check": "CORS_PREFLIGHT", "status": "COMPLETED",
                 "proof_status": "NOT_PROVEN"},
            ])
            # Deterministic latest-wins for the noisy pair at equal timestamps:
            # a later signal row must win on every repeated read.
            memory.record_validation_outcomes("program-a", [
                {"url": "https://example.com/noisy", "class": "sql_injection",
                 "check": "SQL_SYNTAX_ERROR_CANARY", "status": "ERROR_SIGNAL_ONLY",
                 "proof_status": "NOT_PROVEN", "database_error_signal": True},
            ])
            store = KnowledgeStore(db_path)
            # A raw-row LIMIT of 5 would hide the quiet pair entirely.
            status = store.endpoint_class_test_status("program-a", limit=5)
            noisy_fp = _endpoint_fingerprint("https://example.com/noisy")
            quiet_fp = _endpoint_fingerprint("https://example.com/quiet")
            self.assertIn((quiet_fp, "cors"), status)
            self.assertEqual(status[(noisy_fp, "sql_injection")]["status"], "SIGNAL_DETECTED")
            again = store.endpoint_class_test_status("program-a", limit=5)
            self.assertEqual(again[(noisy_fp, "sql_injection")]["status"], "SIGNAL_DETECTED")

    def test_memory_syncs_all_outcomes_and_preserves_pending_on_store_failure(self):
        state_path = self.root / "research.json"
        db_path = self.root / "memory.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            result = memory.record_validation_outcomes("program-a", [
                {"class": "xss", "status": "COMPLETED", "proof_status": "EVIDENCE_CAPTURED"},
                {"class": "csrf", "status": "SKIPPED_POLICY"},
            ])
            self.assertEqual(result["knowledge_sync_status"], "SYNCED")
            self.assertEqual(result["knowledge_sync_pending"], 0)
            self.assertEqual(len(KnowledgeStore(db_path).prior_tests("program-a")), 2)

    def test_builtin_scenario_catalog_is_seeded_idempotently(self):
        first = self.store.seed_builtin_knowledge()
        second = self.store.seed_builtin_knowledge()
        self.assertGreaterEqual(first["classes"], 30)
        self.assertEqual(first["inserted"], first["classes"])
        self.assertEqual(second["inserted"], 0)
        results = self.store.search("two researcher-owned accounts", vulnerability_class="idor")
        self.assertTrue(results)
        self.assertEqual(results[0]["trust_tier"], "hypothesis")
        self.assertEqual(results[0]["source_url"], "")
        self.assertEqual(results[0]["source_revision"], "hunter350-web-security-scenarios-v1")

    def test_builtin_catalog_covers_every_registered_class(self):
        import json

        from hunter350.class_validators import CLASS_SPECS
        catalog_path = Path(__file__).resolve().parents[1] / "resources" / "knowledge" / "scenario_catalog.json"
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        self.assertEqual(set(catalog["classes"]), set(CLASS_SPECS))

    def test_anomalies_are_queryable_with_falsifiers(self):
        self.store.record_anomaly(
            "Response changed unexpectedly", program="program-a",
            vulnerability_class="authorization",
            benign_alternatives="Public cache variation",
            falsifier="Repeat using two owned identities and a synthetic object.",
        )
        rows = self.store.anomalies(program="program-a", disposition="OPEN")
        self.assertEqual(len(rows), 1)
        self.assertIn("two owned identities", rows[0]["falsifier"])

    def test_quiet_result_is_not_relabelled_as_a_negative(self):
        event = prepare_validation_events("program-a", [{
            "class": "authorization", "status": "COMPLETED",
            "proof_status": "NOT_PROVEN", "endpoint": "https://private.example/resource",
        }])[0]
        self.assertEqual(event["outcome"], "no_signal")
        self.assertEqual(event["evidence_tier"], "hypothesis")

    def test_failed_knowledge_write_is_queued_and_retried(self):
        from hunter350.research_knowledge import KnowledgeStoreError
        state_path = self.root / "research.json"
        db_path = self.root / "retry.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            with patch("hunter350.research_knowledge.KnowledgeStore.record_events",
                       side_effect=KnowledgeStoreError("temporary")):
                first = memory.record_validation_outcomes("program-a", [
                    {"class": "cors", "status": "COMPLETED", "proof_status": "NOT_PROVEN"}
                ])
            self.assertEqual(first["knowledge_sync_status"], "DEFERRED")
            self.assertEqual(first["knowledge_sync_pending"], 1)
            second = memory.record_validation_outcomes("program-a", [
                {"class": "idor", "status": "BLOCKED_SCOPE_RECHECK"}
            ])
            self.assertEqual(second["knowledge_sync_status"], "SYNCED")
            self.assertEqual(second["knowledge_sync_pending"], 0)
            self.assertEqual(len(KnowledgeStore(db_path).prior_tests("program-a")), 2)

    def test_deferred_knowledge_events_survive_restart_outside_state_snapshot(self):
        from hunter350.research_knowledge import KnowledgeStoreError

        state_path = self.root / "durable-research.json"
        db_path = self.root / "durable-retry.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            memory = ResearchMemory(str(state_path))
            with patch("hunter350.research_knowledge.KnowledgeStore.record_events",
                       side_effect=KnowledgeStoreError("temporary")):
                first = memory.record_validation_outcomes("program-a", [
                    {"class": "cors", "status": "COMPLETED", "proof_status": "NOT_PROVEN"}
                ])
            self.assertEqual(first["knowledge_sync_status"], "DEFERRED")
            self.assertEqual(first["knowledge_sync_pending"], 1)

            snapshot = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(snapshot.get("knowledge_sync_pending", []), [])
            spool = state_path.with_name(state_path.name + ".knowledge-pending")
            self.assertEqual(len(list(spool.glob("batch-*.json"))), 1)

            restarted = ResearchMemory(str(state_path))
            recovered = restarted.record_validation_outcomes("program-a", [])
            self.assertEqual(recovered["knowledge_sync_status"], "SYNCED")
            self.assertEqual(recovered["knowledge_sync_pending"], 0)
            self.assertEqual(len(KnowledgeStore(db_path).prior_tests("program-a")), 1)
            self.assertEqual(list(spool.glob("batch-*.json")), [])

    def test_legacy_in_state_knowledge_queue_is_migrated_to_durable_spool(self):
        state_path = self.root / "legacy-research.json"
        event = prepare_validation_events("program-a", [{
            "class": "idor", "status": "BLOCKED_SCOPE_RECHECK",
        }])[0]
        state_path.write_text(json.dumps({
            "schema_version": 1, "programs": {}, "findings": {}, "runs": [],
            "knowledge_sync_pending": [event],
        }), encoding="utf-8")

        memory = ResearchMemory(str(state_path))
        self.assertEqual(memory.state["knowledge_sync_pending"], [])
        spool = state_path.with_name(state_path.name + ".knowledge-pending")
        batches = list(spool.glob("batch-*.json"))
        self.assertEqual(len(batches), 1)
        self.assertIn(event["event_id"], batches[0].read_text(encoding="utf-8"))

    def test_private_lessons_require_and_respect_program_context(self):
        self.store.add_document(
            "Private lesson", "unique engagement-specific finding pattern",
            kind="lesson", vulnerability_class="authorization", program="program-a",
            trust_tier="observed",
        )
        self.assertEqual(self.store.search("unique engagement-specific"), [])
        self.assertEqual(self.store.search("unique engagement-specific", program="program-b"), [])
        self.assertEqual(len(self.store.search("unique engagement-specific", program="program-a")), 1)
        with self.assertRaises(ValueError):
            self.store.add_document("Missing context", "private lesson", kind="lesson")

    def test_private_traps_and_anomalies_are_not_returned_without_program(self):
        self.store.record_false_positive(
            "cors", "origin reflection", "No protected data was exposed.",
            program="program-a",
        )
        self.store.record_anomaly("Unexpected auth result", program="program-a")
        self.assertEqual(self.store.false_positives(), [])
        self.assertEqual(self.store.anomalies(), [])
        self.assertEqual(len(self.store.false_positives(program="program-a")), 1)
        self.assertEqual(len(self.store.anomalies(program="program-a")), 1)

    def test_retrieved_knowledge_context_informs_triage_without_cross_program_leakage(self):
        from hunter350.autonomous import _knowledge_feedback
        db_path = self.root / "triage.sqlite3"
        with patch.dict(os.environ, {"HUNTER350_KNOWLEDGE_DB": str(db_path)}):
            store = KnowledgeStore()
            store.seed_builtin_knowledge()
            store.record_events(prepare_validation_events("program-a", [{
                "class": "idor", "status": "BLOCKED_SCOPE_RECHECK",
                "proof_status": "NOT_PROVEN", "adapter": "owned_synthetic_authorization",
            }]))
            store.record_false_positive(
                "idor", "public object identifier", "Object was intentionally public.",
                program="program-a", provenance="owner-side negative control",
            )
            inventory = {"observations": [{
                "surface_manifest": {"endpoints": [{"class_hints": ["idor"]}]}
            }]}
            context_a = _knowledge_feedback({"handle": "program-a"}, inventory)
            context_b = _knowledge_feedback({"handle": "program-b"}, inventory)
        statuses_a = {row["status"] for row in context_a}
        statuses_b = {row["status"] for row in context_b}
        self.assertIn("PRIOR_TEST_BLOCKED", statuses_a)
        self.assertIn("KNOWN_FALSE_POSITIVE_TRAP", statuses_a)
        self.assertIn("SCENARIO_BATTERY_REFERENCE", statuses_a)
        self.assertNotIn("PRIOR_TEST_BLOCKED", statuses_b)
        self.assertNotIn("KNOWN_FALSE_POSITIVE_TRAP", statuses_b)

    def test_database_file_permissions_are_private(self):
        self.store.initialize()
        mode = self.db.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)


    def test_legacy_malformed_knowledge_event_is_not_silently_discarded(self):
        from hunter350.research_memory import MemoryError as ResearchMemoryError

        state_path = self.root / "legacy-malformed-research.json"
        invalid_event = {"event_id": "", "outcome": "blocked"}
        original = {
            "schema_version": 1, "programs": {}, "findings": {}, "runs": [],
            "knowledge_sync_pending": [invalid_event],
        }
        state_path.write_text(json.dumps(original), encoding="utf-8")

        with self.assertRaisesRegex(ResearchMemoryError, "refusing to discard evidence"):
            ResearchMemory(str(state_path))

        # The only source copy must remain untouched when migration rejects a row.
        self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")), original)


if __name__ == "__main__":
    unittest.main()
