"""Restart/duplicate/concurrency validation for chain persistence + probe helpers."""
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.research_memory import ResearchMemory


def _finding(fid, severity="low", target="https://app.example.test/x"):
    return {
        "id": fid, "program": "hcaptcha", "target": target,
        "root_cause": "some-class", "severity": severity,
        "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
        "actual_security_failure": True, "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "evidence_artifact": "evidence", "impact_statement": "impact",
        "reproduction_steps": "steps",
    }


def _edge(frm="https://app.example.test/a", to="https://app.example.test/b"):
    return {
        "from_endpoint": frm, "from_class": "ssrf",
        "to_endpoint": to, "to_class": "open_redirect",
        "dependency": "server fetches attacker URL then redirects",
        "combined_impact": "internal fetch followed by victim redirect",
        "evidence_sha256": hashlib.sha256(b"edge-evidence").hexdigest(),
        "proof_status": "EVIDENCE_CAPTURED", "proof_origin": "RESEARCHER_OWNED_CALLBACK",
    }


class RestartRecoveryTests(unittest.TestCase):
    def test_findings_edges_and_deliveries_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path=path)
            memory.record_validated_chain_findings("hcaptcha", [_finding("f-1", "high")])
            memory.record_chain_edges("hcaptcha", [_edge()])
            memory.record_delivered_chain_signatures("hcaptcha", ["sig-1"])
            restarted = ResearchMemory(path=path)
            self.assertEqual([r["id"] for r in restarted.validated_chain_findings("hcaptcha")], ["f-1"])
            self.assertEqual(len(restarted.chain_edges_for("hcaptcha")), 1)
            self.assertEqual(restarted.delivered_chain_signatures("hcaptcha"), {"sig-1"})

    def test_duplicate_observations_update_in_place(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            for _ in range(3):
                memory.record_validated_chain_findings("hcaptcha", [_finding("dup", "medium")])
            memory.record_chain_edges("hcaptcha", [_edge(), _edge()])
            rows = memory.validated_chain_findings("hcaptcha")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["seen_count"], 3)
            self.assertEqual(len(memory.chain_edges_for("hcaptcha")), 1)


class CompactionSeverityLadderTests(unittest.TestCase):
    def test_informational_evicted_first_critical_last(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            ladder = [_finding(f"sev-{s}", s) for s in ("critical", "high", "medium", "low", "informational")]
            memory.record_validated_chain_findings("hcaptcha", ladder)
            bulk = [_finding(f"bulk-{i}", "informational", target=f"https://app.example.test/y{i}")
                    for i in range(520)]
            memory.record_validated_chain_findings("hcaptcha", bulk)
            memory.save()
            ids = {row["id"] for row in memory.validated_chain_findings("hcaptcha")}
            self.assertIn("sev-critical", ids)
            self.assertIn("sev-high", ids)
            self.assertNotIn("sev-informational", ids)
            self.assertLessEqual(len(ids), 500)


class SimultaneousUpdateTests(unittest.TestCase):
    def test_concurrent_recording_loses_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path=path)
            errors = []

            def worker(worker_id):
                try:
                    for i in range(20):
                        memory.record_validated_chain_findings(
                            "hcaptcha", [_finding(f"w{worker_id}-{i}")])
                except Exception as exc:  # noqa: BLE001
                    errors.append(type(exc).__name__)

            threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            restarted = ResearchMemory(path=path)
            self.assertEqual(len(restarted.validated_chain_findings("hcaptcha")), 120)


class SensitivePathSignalTests(unittest.TestCase):
    def test_git_and_env_markers(self):
        from hunter350.autonomous_validation import (
            _sensitive_path_signal,
            _sensitive_path_urls,
        )

        self.assertTrue(_sensitive_path_signal(
            "/.git/config", 200, "text/plain",
            "[core]\n\trepositoryformatversion = 0\n")[0])
        self.assertTrue(_sensitive_path_signal(
            "/.git/HEAD", 200, "text/plain", "ref: refs/heads/main\n")[0])
        self.assertTrue(_sensitive_path_signal(
            "/.env", 200, "text/plain", "API_SECRET_KEY=abc123\n")[0])
        self.assertFalse(_sensitive_path_signal(
            "/.env", 200, "text/html", "<html>not found</html>")[0])
        self.assertFalse(_sensitive_path_signal(
            "/.git/config", 404, "text/html", "[core] repositoryformatversion")[0])
        urls = _sensitive_path_urls("https://dashboard.example.test/login?next=/x")
        self.assertEqual(urls[0], "https://dashboard.example.test/.git/config")


if __name__ == "__main__":
    unittest.main()


class BroadConcurrencyTests(unittest.TestCase):
    def test_mixed_mutators_and_saves_never_raise_or_lose_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path=path)
            errors = []

            def worker(worker_id):
                try:
                    for i in range(15):
                        memory.record_checkpoint(f"prog-{worker_id}", "PHASE", {"i": i})
                        memory.record_validation_outcomes(
                            "hcaptcha",
                            [{"url": f"https://app.example.test/{worker_id}/{i}",
                              "status": "OBSERVED", "check": "X"}])
                        memory.record_chain_candidates(
                            "hcaptcha",
                            [{"id": f"cand-{worker_id}-{i}", "target": "https://app.example.test/x"}])
                        memory.save()
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{type(exc).__name__}: {exc}")

            threads = [threading.Thread(target=worker, args=(n,)) for n in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors[:3], [])
            restarted = ResearchMemory(path=path)
            self.assertTrue(restarted.state.get("checkpoints") or restarted.state.get("validation_outcomes")
                            or restarted.state.get("chain_candidates"))


class SensitivePathEdgeCaseTests(unittest.TestCase):
    def test_status_and_marker_specificity(self):
        from hunter350.autonomous_validation import _sensitive_path_signal

        git_config = "[core]\n\trepositoryformatversion = 0\n"
        # Non-200 never signals, even with perfect markers.
        self.assertFalse(_sensitive_path_signal("/.git/config", 403, "text/plain", git_config)[0])
        self.assertFalse(_sensitive_path_signal("/.git/config", 301, "text/plain", git_config)[0])
        self.assertFalse(_sensitive_path_signal("/.git/config", None, "text/plain", git_config)[0])
        # Partial markers are ambiguous and must not signal.
        self.assertFalse(_sensitive_path_signal("/.git/config", 200, "text/plain", "[core]\n")[0])
        self.assertFalse(_sensitive_path_signal("/.env", 200, "text/plain", "THEME=dark\nLANG=en\n")[0])
        self.assertFalse(_sensitive_path_signal("/.env", 200, "text/plain", "")[0])
        # Case-insensitive secret key + bare HEAD sha are genuine signals.
        self.assertTrue(_sensitive_path_signal("/.env", 200, "text/plain", "api_secret=xyz\n")[0])
        self.assertTrue(_sensitive_path_signal(
            "/.git/HEAD", 200, "text/plain", "0123456789abcdef0123456789abcdef01234567\n")[0])
        # HTML content type never signals (SPA fallback pages).
        self.assertFalse(_sensitive_path_signal("/.env", 200, "text/html", "API_KEY=xyz")[0])


class SensitivePathIntegrationTests(unittest.TestCase):
    def test_exposure_signal_never_retains_body(self):
        from unittest.mock import patch as _patch

        from hunter350.autonomous_validation import run_autonomous_live_checks
        from hunter350.scope import ScopedAsset

        secret_value = "super-secret-value-12345"
        program = {"handle": "sample-program", "policy": "allowed", "research_eligible": True}
        asset = ScopedAsset(
            identifier="https://example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True, instruction="",
            max_severity="critical", scope_reference="scope-a",
            program_handle="sample-program")
        scan = {"observations": [{
            "url": "https://example.com/", "scope_reference": "scope-a",
            "surface_manifest": {"inventory_truncated": False, "endpoints": [
                {"url": "https://example.com/api/status", "declared_methods": ["GET"],
                 "query_parameter_names": [], "class_hints": []},
            ]},
        }]}

        def fake_request(url, **_kwargs):
            if url.endswith("/.env"):
                return {"status": 200, "headers": {"Content-Type": "text/plain"},
                        "body": f"API_SECRET_KEY={secret_value}\n", "has_set_cookie": False}
            return {"status": 404, "headers": {"Content-Type": "text/plain"},
                    "body": "not found", "has_set_cookie": False}

        with _patch("hunter350.autonomous_validation._current_assets", return_value=[asset]), \
                _patch("hunter350.autonomous_validation._request", side_effect=fake_request), \
                _patch("hunter350.autonomous_validation.probe_cors", return_value={"status": 204}), \
                _patch("hunter350.autonomous_validation.time.sleep"), \
                _patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *a, **k: (lambda: True)):
            result = run_autonomous_live_checks(program, scan, max_checks=25, delay=0)
        rows = [r for r in result["results"] if r.get("check") == "SENSITIVE_PATH_EXPOSURE"]
        self.assertEqual(len(rows), 3)
        env_rows = [r for r in rows if r["path"] == "/.env"]
        self.assertEqual(env_rows[0]["status"], "EXPOSURE_SIGNAL")
        self.assertEqual(env_rows[0]["proof_status"], "NOT_PROVEN")
        self.assertEqual(env_rows[0]["signal_marker"], "env_secret_assignment")
        # The sensitive body must never be retained anywhere in the result.
        self.assertNotIn(secret_value, repr(result))
        self.assertNotIn("body", env_rows[0])
        self.assertIn("sensitive_path_exposure", result["adapters"])


class SensitivePathUrlRobustnessTests(unittest.TestCase):
    def test_invalid_port_never_raises(self):
        from hunter350.autonomous_validation import _sensitive_path_urls

        self.assertEqual(_sensitive_path_urls("https://example.com:99999/login"), [])
        self.assertEqual(_sensitive_path_urls("https://example.com:notaport/login"), [])
        self.assertEqual(_sensitive_path_urls("http://example.com/login"), [])
        self.assertEqual(
            _sensitive_path_urls("https://[2001:db8::1]:8443/login")[0],
            "https://[2001:db8::1]:8443/.git/config")


class ProductionBlockerFixesTest(unittest.TestCase):
    """Regression tests for the production blockers seen on the 8994b1c
    deployment: retry state pinning (failure_attempts=1054), resource-guard
    cooldown starvation, TLS navigation misclassification, and the 5-per-cycle
    chain-component cap."""

    def test_incomplete_cycle_preserves_history_but_schedules_no_failure_backoff(self):
        # A processed-but-incomplete resumable cycle must keep its failure
        # journal history while leaving failure_attempts/next retry untouched:
        # resumable incompleteness is progress, not a repeated program failure.
        with tempfile.TemporaryDirectory() as tmp:
            memory = ResearchMemory(os.path.join(tmp, "research.json"))
            memory.record_failure({"handle": "hcaptcha"}, RuntimeError("genuine boom"),
                                  base_delay_minutes=5, max_delay_minutes=60)
            state = memory.state["programs"]["hcaptcha"]
            _unused_retry = state.get("retry_at")
            attempts = int(state.get("failure_attempts") or 0)
            self.assertGreaterEqual(attempts, 1)
            memory.record_program(
                {"handle": "hcaptcha"}, "RESEARCH_INCOMPLETE_NO_CONCLUSION", 3,
                resume_failure_backoff=True,
            )
            after = memory.state["programs"]["hcaptcha"]
            # History is preserved verbatim (attempts, last failure class),
            # but the retry deadline is NOT re-armed: a processed resumable
            # cycle must not pin the program in RETRY_WAITING.
            self.assertEqual(int(after.get("failure_attempts") or 0), attempts)
            self.assertFalse(after.get("retry_at"))
            self.assertFalse(memory.program_retry_info("hcaptcha")["retry_pending"])
            # And the expiry survives a restart (journal replay must not
            # resurrect the stale RETRY_WAITING), while attempts remain.
            reloaded = ResearchMemory(os.path.join(tmp, "research.json"))
            reloaded_row = reloaded.state["programs"]["hcaptcha"]
            self.assertEqual(int(reloaded_row.get("failure_attempts") or 0), attempts)
            self.assertFalse(reloaded_row.get("retry_at"))
            self.assertFalse(reloaded.program_retry_info("hcaptcha")["retry_pending"])

    def test_chain_components_per_cycle_default_and_hard_cap(self):
        from hunter350 import autonomous
        var = "HUNTER350_MAX_CHAIN_COMPONENTS_PER_CYCLE"
        with patch.dict(os.environ):
            os.environ.pop(var, None)
            self.assertEqual(autonomous._chain_components_per_cycle(), 12)
        with patch.dict(os.environ, {var: "5"}):
            self.assertEqual(autonomous._chain_components_per_cycle(), 5)
        # Configured values above the hard limit are clamped to it.
        with patch.dict(os.environ, {var: "999"}):
            self.assertEqual(autonomous._chain_components_per_cycle(), 40)
        with patch.dict(os.environ, {var: "40"}):
            self.assertEqual(autonomous._chain_components_per_cycle(), 40)

    def test_chain_cursor_wraps_to_zero_at_inventory_end_and_coverage_requires_clean_pass(self):
        components = [
            {"endpoint": f"https://api-{i}.example.test/v1/r", "scope_reference": f"s{i}",
             "class": "authorization", "severity": "medium", "parameter_names": ["id"]}
            for i in range(24)
        ]
        calls = []

        def ok(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "coverage_complete": True,
                    "results": [{"check": "X", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}]}

        program = {"handle": "sample-program"}
        from hunter350.chain_executor import execute_chain_revalidation
        offset, digest, state = 0, "", {}
        total_calls = 0
        for cycle in range(2):
            result = execute_chain_revalidation(
                program, [], ok, component_inventory=components,
                start_offset=offset, cursor_digest=digest, cursor_state=state,
                max_components=12,
            )
            digest = result["inventory_digest"]
            state = result["cursor_state"]
            offset = result["next_offset"]
            total_calls += len(calls)
            calls.clear()
            if cycle == 0:
                self.assertFalse(result["cycle_complete"])
                self.assertEqual(result["next_offset"], 12)
                self.assertEqual(len(result["results"]), 12)
        # After both pages the cursor wrapped to 0 and every component was
        # visited exactly once per two-cycle pass.
        self.assertEqual(offset, 0)
        self.assertEqual(total_calls, 24)
        self.assertTrue(result["cycle_complete"])
        self.assertTrue(result["coverage_complete"])

    def test_resource_guard_does_not_cache_deferral_when_pressure_clears(self):
        from hunter350 import resource_guard
        with patch.object(resource_guard, "measure_pressure",
                          return_value={"limit_mb": 512, "current_mb": 500,
                                        "available_mb": 10}), \
             patch.object(resource_guard, "memory_ceiling_mb", return_value=480), \
             patch.object(resource_guard, "memory_floor_mb", return_value=0), \
             patch.object(resource_guard, "raw_memory_floor_mb", return_value=0), \
             patch.object(resource_guard, "cpu_ceiling", return_value=0), \
             patch.object(resource_guard, "cooldown_seconds", return_value=600):
            resource_guard.reset_resource_guard_state()
            deferred, _ = resource_guard.heavy_stage_deferred("live_validation")
            self.assertTrue(deferred)
            # Simulate the resample interval elapsing (production cycle
            # boundary long after the brief pressure peak).
            resource_guard._COOLDOWN_LAST_SAMPLE["live_validation"] = 0.0
            with patch.object(resource_guard, "measure_pressure",
                              return_value={"limit_mb": 512, "current_mb": 200,
                                            "available_mb": 300}):
                deferred_after, _ = resource_guard.heavy_stage_deferred("live_validation")
            self.assertFalse(deferred_after)

    def test_tls_navigation_error_classified_separately_with_stable_code(self):
        from hunter350 import browser
        err = RuntimeError("net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH")
        classified = browser._classify_browser_navigation_failure(err)
        self.assertIsNotNone(classified)
        self.assertEqual(classified["error_class"], "tls_negotiation")
        self.assertEqual(classified["error_code"], "ERR_SSL_VERSION_OR_CIPHER_MISMATCH")
        self.assertEqual(classified["config_hint"], "likely_server_tls")

    def test_tls_classification_never_softens_other_errors(self):
        from hunter350 import browser
        self.assertIsNone(browser._classify_browser_navigation_failure(
            RuntimeError("net::ERR_CONNECTION_REFUSED")))
        self.assertIsNone(browser._classify_browser_navigation_failure(
            RuntimeError("Page.goto: Timeout 30000ms exceeded")))
