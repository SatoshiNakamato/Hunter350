"""Focused methodology upgrades: source-version integrity, exact-byte

evidence, recent-change program ranking, API variant advisories, and
14-day retest scheduling. Advisory only: nothing here authorizes a
request, creates an account, or turns a hint into proof.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

from hunter350 import autonomous_validation
from hunter350.adaptive_research import rank_due_programs
from hunter350.evidence_provenance import (
    ProvenanceError,
    capture_source_version,
    preserve_raw_response,
)
from hunter350.findings import due_retests, report_candidate
from hunter350.research_intelligence import method_variant_summary
from hunter350.scope import ScopedAsset
from hunter350.self_evolution import coverage_heatmap


class _FakeResponse:
    def __init__(self, payload: bytes):
        self.status = 200
        self.headers = {"Content-Type": "application/json"}
        self._payload = payload

    def read(self, _limit=-1):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class _FakeOpener:
    def __init__(self, payload: bytes):
        self._payload = payload

    def open(self, _request, timeout=8):
        return _FakeResponse(self._payload)


class ExactByteEvidenceTests(unittest.TestCase):
    def test_request_hashes_exact_payload_bytes_not_decoded_text(self):
        payload = b'{"id": 1}\xff\xfe not-utf8'
        with mock.patch.object(
            autonomous_validation, "safe_https_opener",
            lambda *args, **kwargs: _FakeOpener(payload),
        ):
            observed = autonomous_validation._request("https://example.com/api")
        self.assertEqual(
            observed["body_sha256"], hashlib.sha256(payload).hexdigest())
        # Re-encoding the lossy decoded text would hash differently.
        self.assertNotEqual(
            observed["body_sha256"],
            hashlib.sha256(observed["body"].encode()).hexdigest())
        self.assertEqual(observed["body_bytes"], len(payload))

    def test_preserve_raw_response_binds_exact_bytes(self):
        raw = b'{"ok": true}\x00\xff trailing'
        record = preserve_raw_response(raw)
        self.assertEqual(record["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(record["byte_length"], len(raw))
        self.assertEqual(record["exact_numeric_ids"], [])

    def test_preserve_raw_response_rejects_oversized_input(self):
        with self.assertRaises(ProvenanceError):
            preserve_raw_response(b"x" * (4 * 1024 * 1024 + 1))


class JavaScriptPrecisionTests(unittest.TestCase):
    """JSON ids above 2**53-1 round under float64 (JavaScript Number).

    The raw source token must survive so evidence never mistakes the
    rounded display value for the original server-side identifier.
    """

    def test_large_integer_id_preserved_exactly(self):
        raw_value = "9007199254740993"  # 2**53 + 1
        # Demonstration of the loss: as a float64 (JavaScript Number),
        # the identifier collapses to ...992.
        self.assertEqual(float(raw_value), 9007199254740992.0)
        record = preserve_raw_response(
            json.dumps({"account_id": 9007199254740993}).encode())
        self.assertEqual(len(record["exact_numeric_ids"]), 1)
        entry = record["exact_numeric_ids"][0]
        self.assertEqual(entry["raw"], raw_value)
        self.assertEqual(entry["js_rounded"], "9007199254740992")

    def test_huge_numeric_token_overflow_is_bounded_not_raised(self):
        token = "1" + "0" * 400  # 10**400, beyond float64 range
        record = preserve_raw_response(
            ('{"id": ' + token + '}').encode("ascii"))
        self.assertEqual(len(record["exact_numeric_ids"]), 1)
        entry = record["exact_numeric_ids"][0]
        self.assertEqual(entry["raw"], token)
        self.assertEqual(entry["js_rounded"], "overflow")

    def test_exponent_overflow_tokens_are_preserved(self):
        record = preserve_raw_response(b'{"id": 1e400, "neg": -1e400}')
        self.assertEqual(record["exact_numeric_ids"], [
            {"raw": "1e400", "js_rounded": "overflow"},
            {"raw": "-1e400", "js_rounded": "overflow"},
        ])

    def test_large_finite_exponent_form_integer(self):
        record = preserve_raw_response(b'{"id": 1e20}')
        self.assertEqual(record["exact_numeric_ids"], [
            {"raw": "1e20", "js_rounded": "100000000000000000000"},
        ])

    def test_extremely_long_integer_token_bounded(self):
        token = "9" * 5000
        record = preserve_raw_response(
            ('{"id": ' + token + '}').encode("ascii"))
        self.assertEqual(len(record["exact_numeric_ids"]), 1)
        entry = record["exact_numeric_ids"][0]
        self.assertEqual(entry["raw"], token[:4096])
        self.assertTrue(entry["raw_truncated"])
        self.assertEqual(entry["js_rounded"], "overflow")

    def test_ordinary_safe_values_unaffected(self):
        record = preserve_raw_response(
            b'{"a": 42, "b": 0.5, "c": 1.5e3, "d": 9007199254740991,'
            b' "e": "hello", "f": 1e-400, "g": 0e400}')
        self.assertEqual(record["exact_numeric_ids"], [])

    def test_negative_float_token_and_nested_preserved(self):
        raw = (
            b'{"outer": [{"neg": -9007199254740994}],'
            b' "float_form": 9007199254740993.0, "small": 42, "ratio": 0.5}'
        )
        record = preserve_raw_response(raw)
        raws = {entry["raw"] for entry in record["exact_numeric_ids"]}
        self.assertIn("-9007199254740994", raws)
        self.assertIn("9007199254740993.0", raws)
        self.assertNotIn("42", raws)
        self.assertNotIn("0.5", raws)


class SourceVersionCaptureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_captures_exact_commit_and_dirty_state(self):
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                subprocess.run(
                    ["git", *args], cwd=directory, check=True,
                    capture_output=True, text=True, timeout=30)

            git("init", "-q")
            target = os.path.join(directory, "app.py")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("VALUE = 1\n")
            git("add", "app.py")
            git("-c", "user.name=Hunter Test", "-c",
                "user.email=hunter@example.invalid", "commit", "-q", "-m", "init")
            head = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=directory, check=True,
                capture_output=True, text=True, timeout=30).stdout.strip()

            record = capture_source_version(directory)
            self.assertTrue(record["available"])
            self.assertEqual(record["commit_sha"], head)
            self.assertTrue(record["worktree_clean"])
            self.assertEqual(record["dirty_entry_count"], 0)
            self.assertEqual(record["tested_version_label"], head[:12])

            with open(target, "a", encoding="utf-8") as handle:
                handle.write("VALUE = 2\n")
            dirty_record = capture_source_version(directory)
            self.assertEqual(dirty_record["commit_sha"], head)
            self.assertFalse(dirty_record["worktree_clean"])
            self.assertGreaterEqual(dirty_record["dirty_entry_count"], 1)
            self.assertTrue(
                dirty_record["tested_version_label"].endswith("+dirty"))
            # A moving branch is never labelled simply "latest".
            self.assertNotEqual(
                dirty_record["tested_version_label"], "latest")

    def test_non_repository_fails_soft(self):
        with tempfile.TemporaryDirectory() as directory:
            record = capture_source_version(directory)
            self.assertFalse(record["available"])
            self.assertIsNone(record["commit_sha"])
            self.assertEqual(record["tested_version_label"], "unavailable")

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_empty_repository_reason_is_distinguished(self):
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(
                ["git", "init", "-q"], cwd=directory, check=True,
                capture_output=True, text=True, timeout=30)
            record = capture_source_version(directory)
            self.assertFalse(record["available"])
            self.assertEqual(record["reason"], "empty_repository")

    def test_non_repository_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            record = capture_source_version(directory)
            self.assertEqual(record["reason"], "not_a_repository")

    def test_missing_path_fails_soft(self):
        record = capture_source_version("/definitely/not/a/real/path")
        self.assertFalse(record["available"])
        self.assertEqual(record["reason"], "not_a_directory")


class FindingsSourceVersionTests(unittest.TestCase):
    def _asset(self):
        return ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="high",
            scope_reference="scope-vdp",
            program_handle="sample-program",
        )

    def test_valid_source_version_recorded_invalid_omitted(self):
        original = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                sha = "a" * 40
                result = report_candidate(
                    title="Lead", target="https://example.com/app/api",
                    description="d", evidence="e", scope_asset=self._asset(),
                    source_version={
                        "commit_sha": sha,
                        "dirty_entry_count": 3,
                    })
                self.assertEqual(
                    result["tested_source_version"]["commit_sha"], sha)
                self.assertEqual(
                    result["tested_source_version"]["dirty_entry_count"], 3)
                self.assertFalse(
                    result["tested_source_version"]["worktree_clean"])

                rejected = report_candidate(
                    title="Lead 2", target="https://example.com/app/api",
                    description="d", evidence="e", scope_asset=self._asset(),
                    source_version={"commit_sha": "not-a-sha"})
                self.assertNotIn("tested_source_version", rejected)
            finally:
                os.chdir(original)


class RetestSchedulingTests(unittest.TestCase):
    NOW = datetime(2027, 1, 20, 12, 0, tzinfo=UTC)

    def _item(self, observed_at, status="LEAD_NOT_PROVEN", target="t"):
        return {
            "title": "Lead", "target": f"https://example.com/{target}",
            "program": "p", "status": status, "observed_at": observed_at,
        }

    def test_due_after_interval_fresh_not_due(self):
        old = (self.NOW - timedelta(days=20)).isoformat()
        fresh = (self.NOW - timedelta(days=3)).isoformat()
        due = due_retests(
            [self._item(old, target="old"), self._item(fresh, target="fresh")],
            now=self.NOW)
        self.assertEqual([row["target"] for row in due],
                         ["https://example.com/old"])
        self.assertEqual(due[0]["age_days"], 20)
        self.assertFalse(due[0]["timestamp_unverified"])
        self.assertEqual(
            due[0]["revalidate_before_retest"],
            ["scope", "policy", "rate_limit", "authorization"])
        self.assertTrue(due[0]["advisory_only"])

    def test_terminal_items_excluded(self):
        old = (self.NOW - timedelta(days=60)).isoformat()
        due = due_retests(
            [self._item(old, status="RETRACTED"),
             self._item(old, status="RESOLVED_DUPLICATE")],
            now=self.NOW)
        self.assertEqual(due, [])

    def test_unresolved_status_is_open_terminal_statuses_excluded(self):
        old = (self.NOW - timedelta(days=30)).isoformat()
        due = due_retests(
            [self._item(old, status="UNRESOLVED_LEAD", target="open"),
             self._item(old, status="NOT_RESOLVED", target="open2"),
             self._item(old, status="RESOLVED", target="done"),
             self._item(old, status="NOT_A_BUG", target="nab"),
             self._item(old, status="RETRACTED", target="ret"),
             self._item(old, status="RESOLVED_DUPLICATE", target="dup")],
            now=self.NOW)
        self.assertEqual(
            {row["target"] for row in due},
            {"https://example.com/open", "https://example.com/open2"})

    def test_identical_duplicates_collapse_distinct_survive(self):
        stamp = (self.NOW - timedelta(days=30)).isoformat()
        other_stamp = (self.NOW - timedelta(days=31)).isoformat()
        base = {"title": "Lead", "target": "https://example.com/x",
                "program": "p", "status": "LEAD", "observed_at": stamp}
        due = due_retests(
            [dict(base), dict(base),
             {**base, "observed_at": other_stamp},
             {**base, "title": "Different lead"},
             {**base, "target": "https://example.com/y"}],
            now=self.NOW)
        self.assertEqual(len(due), 4)

    def test_unverifiable_timestamps_surface_as_due(self):
        future = (self.NOW + timedelta(days=1)).isoformat()
        due = due_retests(
            [self._item("", target="missing"),
             self._item("not-a-date", target="garbage"),
             self._item(future, target="future")],
            now=self.NOW)
        self.assertEqual(len(due), 3)
        self.assertTrue(all(row["timestamp_unverified"] for row in due))
        self.assertTrue(all(row["age_days"] is None for row in due))


class RecentChangeRankingTests(unittest.TestCase):
    NOW = datetime(2027, 1, 20, tzinfo=UTC)

    def _state(self, events=None, attempted=None):
        state = {"programs": {}, "scope_watch_events": events or {}}
        for handle, stamp in (attempted or {}).items():
            state["programs"][handle] = {"last_attempted": stamp}
        return state

    def _handles(self, ranked):
        return [str(row.get("handle") or "") for row in ranked]

    def test_recent_official_change_ranks_first(self):
        recent = (self.NOW - timedelta(days=10)).isoformat()
        state = self._state(
            events={"changed": [{"at": recent}]},
            attempted={"changed": "2027-01-01T00:00:00+00:00"})
        ranked = rank_due_programs(
            [{"handle": "new"}, {"handle": "changed"}, {"handle": "old"}],
            state, now=self.NOW)
        self.assertEqual(self._handles(ranked)[0], "changed")

    def test_stale_or_future_change_does_not_boost(self):
        stale = (self.NOW - timedelta(days=40)).isoformat()
        future = (self.NOW + timedelta(days=2)).isoformat()
        state = self._state(events={
            "stale": [{"at": stale}],
            "future": [{"at": future}],
        })
        ranked = rank_due_programs(
            [{"handle": "stale"}, {"handle": "plain"}, {"handle": "future"}],
            state, now=self.NOW)
        # No boost: fair queue order (never-attempted first, then handle).
        self.assertEqual(
            self._handles(ranked), ["future", "plain", "stale"])

    def test_no_events_preserves_fair_order(self):
        state = self._state(
            attempted={"b": "2027-01-05T00:00:00+00:00",
                       "a": "2027-01-01T00:00:00+00:00"})
        ranked = rank_due_programs(
            [{"handle": "b"}, {"handle": "a"}, {"handle": "c"}],
            state, now=self.NOW)
        self.assertEqual(self._handles(ranked), ["c", "a", "b"])


class MethodVariantSummaryTests(unittest.TestCase):
    def test_counts_object_version_bulk_and_graphql_variants(self):
        summary = method_variant_summary([
            {"url": "https://example.com/api/v1/users/123",
             "declared_methods": ["GET"]},
            {"url": "https://example.com/api/v2/users/{param}",
             "declared_methods": ["GET", "PATCH"]},
            {"url": "https://example.com/api/export",
             "declared_methods": ["GET"]},
            {"url": "https://example.com/api/graphql",
             "declared_methods": ["POST"]},
            {"url": "https://example.com/about",
             "declared_methods": ["GET"]},
            {"url": "not-a-url", "declared_methods": ["GET"]},
        ])
        self.assertEqual(summary["endpoints_considered"], 5)
        self.assertEqual(summary["object_id_endpoints"], 2)
        # Only the GET-only object endpoint lacks an evidenced variant.
        self.assertEqual(summary["method_variant_review_candidates"], 1)
        self.assertEqual(summary["versioned_endpoints"], 2)
        self.assertEqual(summary["bulk_endpoints"], 1)
        self.assertEqual(summary["graphql_rest_overlap_hosts"], 1)
        self.assertTrue(summary["advisory_only"])

    def test_graphql_overlap_requires_rest_path(self):
        summary = method_variant_summary([
            {"url": "https://example.com/graphql",
             "declared_methods": ["POST"]},
            {"url": "https://example.com/about",
             "declared_methods": ["GET"]},
        ])
        self.assertEqual(summary["graphql_rest_overlap_hosts"], 0)

    def test_heatmap_includes_variant_counts_without_urls(self):
        class _Memory:
            def __init__(self):
                self.state = {}

            def class_research_stats(self, _handle):
                return {}

            def save(self):
                pass

        inventory = {"observations": [{"surface_manifest": {"endpoints": [
            {"url": "https://example.com/api/v1/items/42",
             "declared_methods": ["GET"]},
        ]}}]}
        coverage = coverage_heatmap(_Memory(), "program", inventory)
        summary = coverage["method_variant_summary"]
        self.assertEqual(summary["object_id_endpoints"], 1)
        self.assertEqual(summary["method_variant_review_candidates"], 1)
        self.assertNotIn("example.com", json.dumps(summary))


if __name__ == "__main__":
    unittest.main()
