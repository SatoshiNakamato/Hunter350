"""Regression tests covering C1-C14 and major HIGH audit hardening invariants."""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet

from fixture_service import server as fixture_server
from hunter350 import (
    account_vault,
    ai_analysis,
    alerts,
    approved_fixture_validators,
    browser,
    chain_executor,
    chain_planner,
    class_proof_contracts,
    engineering_agent,
    evidence_pipeline,
    nuclei_runner,
    poc_report,
    policy,
    rate_policy,
    redaction,
    reporting,
    research_memory,
    safe_http,
    scope,
    secret_impact,
    self_evolution,
    self_maintenance,
    state_store,
    validators,
)


class AuditHardeningRegressionTests(unittest.TestCase):
    # C1 / scope_digest parity
    def test_scope_digest_is_order_independent_and_sensitive_to_changes(self):
        prog = {"handle": "acme", "policy": "automated testing allowed"}
        assets_a = [
            {"id": "1", "attributes": {"asset_identifier": "a.example.com", "asset_type": "DOMAIN",
                                       "eligible_for_submission": True, "instruction": ""}},
            {"id": "2", "attributes": {"asset_identifier": "b.example.com", "asset_type": "DOMAIN",
                                       "eligible_for_submission": True, "instruction": ""}},
        ]
        assets_b = list(reversed(assets_a))
        self.assertEqual(
            scope.compute_scope_digest(prog, assets_a),
            scope.compute_scope_digest(prog, assets_b),
        )
        prog_changed = {"handle": "acme", "policy": "no automated scanning"}
        self.assertNotEqual(
            scope.compute_scope_digest(prog, assets_a),
            scope.compute_scope_digest(prog_changed, assets_a),
        )

    # C3 / secret_impact
    def test_secret_impact_requires_guard_and_skips_third_party_tier1(self):
        with patch.dict(os.environ, {"HUNTER350_SECRET_IMPACT_PROOF": "on"}):
            no_guard = secret_impact.prove_key_impact(
                "first-party-secret-123456", ["https://app.example.com/api"]
            )
            self.assertEqual(no_guard["status"], "SKIPPED_AUTHORIZATION_GUARD_REQUIRED")
            with patch("hunter350.secret_impact.safe_https_opener") as opener:
                tp = secret_impact.prove_key_impact(
                    "sk_live_" + "a1b2c3d4e5f6a7b8c9d0",
                    ["https://app.example.com/api"],
                    authorization_check=lambda: True,
                )
            self.assertEqual(tp["tier1_in_scope"]["skipped_reason"], "THIRD_PARTY_SECRET_FAMILY")
            opener.assert_not_called()

    # C4 / alerts STARTTLS verification and SMTPDataError handling
    def test_alerts_starttls_uses_verified_context_and_propagates_data_error(self):
        env = {
            "SMTP_HOST": "smtp.example.test",
            "SMTP_PORT": "587",
            "SMTP_USER": "user@example.test",
            "SMTP_APP_PASSWORD": "app-password-value",
            "ALERT_TO": "alerts@example.test",
        }
        smtp_mock = MagicMock()
        smtp_mock.__enter__.return_value = smtp_mock
        smtp_mock.send_message.side_effect = smtplib.SMTPDataError(550, b"rejected")
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.alerts.smtplib.SMTP", return_value=smtp_mock):
            with self.assertRaises(smtplib.SMTPDataError):
                alerts.send_test_email()
        starttls_ctx = smtp_mock.starttls.call_args.kwargs["context"]
        self.assertIsInstance(starttls_ctx, ssl.SSLContext)
        self.assertTrue(starttls_ctx.check_hostname)
        self.assertEqual(starttls_ctx.verify_mode, ssl.CERT_REQUIRED)

    # C5 / single ResearchMemory prevents lost updates
    def test_process_live_evidence_results_reuses_caller_memory(self):
        with tempfile.TemporaryDirectory() as td:
            mem = research_memory.ResearchMemory(path=str(Path(td) / "research.json"))
            mem.state.setdefault("notes", {})["keep"] = True
            with patch.object(evidence_pipeline, "ResearchMemory",
                              side_effect=AssertionError("must not construct second ResearchMemory")):
                out = evidence_pipeline.process_live_evidence_results(
                    [], "acme", program={"handle": "acme"}, memory=mem,
                )
            self.assertIsInstance(out, dict)
            self.assertTrue(mem.state["notes"]["keep"])

    # C6 / safe_https_opener strips unsafe default handlers & blocks NAT64
    def test_safe_https_opener_blocks_unsafe_schemes_and_nat64(self):
        opener = safe_http.safe_https_opener("https://example.com/")
        handler_names = {type(h).__name__ for h in opener.handlers}
        for forbidden in ("HTTPHandler", "HTTPRedirectHandler", "FTPHandler", "FileHandler", "DataHandler"):
            self.assertNotIn(forbidden, handler_names)
        self.assertFalse(safe_http._is_public_ip("64:ff9b::169.254.169.254"))
        self.assertFalse(safe_http._is_public_ip("64:ff9b::127.0.0.1"))
        self.assertFalse(safe_http._is_public_ip("169.254.169.254"))
        self.assertTrue(safe_http._is_public_ip("93.184.216.34"))

    # C7 / browser host-resolver-rules and NAT64
    def test_browser_resolver_rules_and_nat64_block(self):
        opts = browser._chromium_launch_options(resolver_rules="MAP * ~NOTFOUND")
        args = " ".join(opts["args"])
        self.assertIn("--host-resolver-rules=MAP * ~NOTFOUND", args)
        self.assertNotIn("EXCLUDE localhost", args)
        self.assertFalse(browser._public_host("64:ff9b::7f00:1"))
        self.assertFalse(browser._public_host("localhost"))

    # C8 / process_evidence_package rejects fixture_only and APPROVED_FIXTURE_ONLY
    def test_process_evidence_package_rejects_fixture_and_unapproved_adapter(self):
        for bad_pkg in (
            {
                "program": "acme", "validator": "authorization", "fixture_only": True,
                "proof_origin": "LIVE", "proof_adapter": "owned_synthetic_authorization.v1",
                "target": "https://app.example.com/api", "evidence": {},
            },
            {
                "program": "acme", "validator": "authorization", "fixture_only": False,
                "proof_origin": "APPROVED_FIXTURE_ONLY",
                "proof_adapter": "owned_synthetic_authorization.v1",
                "target": "https://app.example.com/api", "evidence": {},
            },
            {
                "program": "acme", "validator": "authorization", "fixture_only": False,
                "proof_origin": "LIVE", "proof_adapter": "fake_adapter.v9",
                "target": "https://app.example.com/api", "evidence": {},
            },
        ):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
                json.dump({"packages": [bad_pkg]}, tmp)
                tmp_path = tmp.name
            try:
                mock_memory = MagicMock()
                with patch("hunter350.evidence_pipeline.send_detailed_report") as mailer, \
                     patch("hunter350.evidence_pipeline.ResearchMemory", return_value=mock_memory):
                    rc = evidence_pipeline.process_evidence_package(tmp_path)
                self.assertEqual(rc, 0)
                mock_memory.record_finding.assert_not_called()
                mailer.assert_not_called()
            finally:
                Path(tmp_path).unlink(missing_ok=True)

    # C9 / validator-swap rejection
    def test_process_live_evidence_rejects_validator_adapter_swap(self):
        swapped = {
            "proof_status": "EVIDENCE_CAPTURED",
            "program": "acme",
            "evidence_package": {
                "program": "acme",
                "vulnerability_class": "ssrf",
                "class": "ssrf",
                "validator": "open_redirect",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "OWNED_CALLBACK_VERIFIER",
                "target": "https://app.example.com/fetch",
                "scope_reference": "scope-1",
                "evidence": {},
            },
        }
        with tempfile.TemporaryDirectory() as td:
            mem = research_memory.ResearchMemory(path=str(Path(td) / "research.json"))
            out = evidence_pipeline.process_live_evidence_results(
                [swapped], "acme", program={"handle": "acme"}, memory=mem,
            )
        self.assertEqual(out.get("validated", 0), 0)
        self.assertEqual(out.get("sent", 0), 0)

    # C10 / scope bypasses & nuclei _safe_targets
    def test_scope_rejects_newlines_backslashes_path_params_deep_encoding_and_public_suffix(self):
        domain_asset = scope.ScopedAsset(
            "example.com", "DOMAIN", True, True, "", "critical", "s1", "acme"
        )
        wildcard_asset = scope.ScopedAsset(
            "*.example.com", "WILDCARD", True, True, "", "critical", "s2", "acme"
        )
        url_asset = scope.ScopedAsset(
            "https://example.com/api/v1", "URL", True, True, "", "critical", "s3", "acme"
        )
        public_suffix_wildcard = scope.ScopedAsset(
            "*.com", "WILDCARD", True, True, "", "critical", "s4", "acme"
        )
        self.assertFalse(scope.url_is_in_scope("https://example.com/?a=1\nhttps://evil.com/", domain_asset))
        self.assertFalse(scope.url_is_in_scope("https://example.com/?a=1\nhttps://evil.com/", wildcard_asset))
        self.assertFalse(scope.url_is_in_scope("https://example.com\\@evil.com/", domain_asset))
        self.assertFalse(scope.url_is_in_scope("https://example.com/api/v1/..;/admin", url_asset))
        # 5x URL-encoded traversal
        self.assertFalse(scope.url_is_in_scope("https://example.com/api/v1/%252525252e%252525252e/admin", url_asset))
        self.assertFalse(scope.url_is_in_scope("https://evil.com/", public_suffix_wildcard))
        # _safe_targets filters newline-injected rows
        safe, _assets = nuclei_runner._safe_targets(
            {"handle": "acme"},
            [{"url": "https://example.com/?a=1\nhttps://evil.com/", "scope_reference": "s1"}],
        )
        self.assertEqual(safe, [])

    # C11 / nuclei request URL rejects arbitrary {{var}} at authority position
    def test_nuclei_request_url_rejects_arbitrary_variable_authority(self):
        self.assertFalse(nuclei_runner._is_target_bound_request_url("{{evil_host}}/path", owned_oast=False))
        self.assertFalse(nuclei_runner._is_target_bound_request_url("{{evil_host}}", owned_oast=True))
        self.assertFalse(nuclei_runner._is_target_bound_request_url("https://evil.test/a", owned_oast=True))
        self.assertTrue(nuclei_runner._is_target_bound_request_url("{{BaseURL}}/health", owned_oast=False))

    # C12 / chain_planner corrupt/mismatch reset & chain_executor multi-page coverage
    def test_chain_planner_resets_offset_on_mismatch_or_corrupt_cursor(self):
        tasks = [
            {"program": "acme", "endpoint": f"https://api.example.com/v1/r{i}",
             "scope_reference": "s1", "class": "idor", "severity": "high"}
            for i in range(4)
        ]
        res_mismatch = chain_planner.build_chain_validation_queue(
            tasks, start_offset=2, cursor_digest="deadbeef", max_plans=2,
        )
        self.assertTrue(res_mismatch.get("cursor_reset"))
        self.assertEqual(res_mismatch.get("hypothesis_offset"), 0)

        res_corrupt = chain_planner.build_chain_validation_queue(
            tasks, start_offset=2, cursor_state={"next_start": "bad"}, max_plans=2,
        )
        self.assertTrue(res_corrupt.get("cursor_reset"))
        self.assertEqual(res_corrupt.get("hypothesis_offset"), 0)

    def test_chain_executor_tracks_clean_multipage_completion(self):
        components = [
            {"program": "acme", "endpoint": f"https://api.example.com/v1/c{i}",
             "scope_reference": "s1", "class": "authorization", "severity": "medium"}
            for i in range(2)
        ]
        def ok_validator(*_a, **_kw):
            return {"status": "COMPLETE", "checks_run": 1, "coverage_complete": True, "results": []}
        p1 = chain_executor.execute_chain_revalidation(
            {"handle": "acme"}, [], ok_validator, component_inventory=components, max_components=1,
        )
        self.assertFalse(p1["cycle_complete"])
        self.assertFalse(p1["coverage_complete"])
        p2 = chain_executor.execute_chain_revalidation(
            {"handle": "acme"}, [], ok_validator, component_inventory=components,
            start_offset=p1["next_offset"], cursor_digest=p1["inventory_digest"],
            cursor_state=p1["cursor_state"], max_components=1,
        )
        self.assertTrue(p2["cycle_complete"])
        self.assertTrue(p2["coverage_complete"])

    # C13 / ai_analysis selective skip, digest stability, read-only status
    def test_ai_analysis_digest_ignores_volatile_public_patterns_and_status_is_freepi_only(self):
        base_scan = {"observations": [{
            "scope_reference": "s1", "url": "https://example.com/",
            "surface_manifest": {"endpoints": [{"url": "https://example.com/api/users", "class_hints": ["idor"]}]},
        }]}
        churn_scan = json.loads(json.dumps(base_scan))
        churn_scan["public_poc_patterns"] = [{"stars": 99999, "title": "churn"}]
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([], "freepi")), \
             patch("hunter350.public_research.search_public_research") as search:
            r1 = ai_analysis.analyze_surface(base_scan)
            r2 = ai_analysis.analyze_surface(churn_scan)
        search.assert_not_called()
        self.assertEqual(r1["inventory_digest"], r2["inventory_digest"])
        state = ai_analysis._load_provider_state(read_only=True)
        self.assertEqual(state["provider_pool_version"], "freepi-only-v1")
        self.assertIsInstance(ai_analysis.provider_runtime_status(), dict)

    # C14 / engineering_agent protected set parity
    def test_engineering_agent_protects_all_self_maintenance_modules_and_init(self):
        self.assertTrue(self_maintenance.PROTECTED_MODULES.issubset(engineering_agent.PROTECTED_NAMES))
        self.assertIn("__init__.py", engineering_agent.PROTECTED_NAMES)
        with self.assertRaises(engineering_agent.EngineeringError):
            engineering_agent._allowed_path("hunter350/__init__.py")

    # HIGH: policy asset narrowing
    def test_policy_asset_instruction_can_narrow_program_permission(self):
        self.assertTrue(policy.activity_policy_allows("automated testing allowed", "", activity="active_validation"))
        self.assertFalse(policy.activity_policy_allows(
            "automated testing allowed", "no automated scanning on this asset", activity="active_validation"
        ))
        self.assertEqual(
            policy.asset_automation_policy_status("do not run automated scanners", "automated testing allowed"),
            "AUTOMATION_PROHIBITED",
        )

    # HIGH: rate_policy decimals, hourly, exact per-minute
    def test_rate_policy_decimals_hourly_and_exact_minutes(self):
        self.assertEqual(rate_policy.policy_rate_limit("Maximum 0.5 requests per second", 10), (1, "2s"))
        self.assertEqual(rate_policy.policy_rate_limit("Maximum 500 requests per hour", 10), (1, "8s"))
        self.assertEqual(rate_policy.policy_rate_limit("No more than 12 requests per minute", 10), (12, "1m"))

    # HIGH: validators enforce forbidden flags on legacy classes
    def test_validators_enforce_forbidden_flags_on_legacy_classes(self):
        pkg = {
            "program": "acme",
            "vulnerability_class": "open_redirect",
            "validator": "open_redirect",
            "proof_adapter": "owned_open_redirect.v1",
            "proof_origin": "LIVE",
            "target": "https://app.example.com/redir",
            "scope_reference": "s1",
            "evidence": {
                "scope_confirmed": True,
                "policy_allows_test": True,
                "demonstrated_impact": True,
                "actual_security_failure": True,
                "reproducible": True,
                "evidence_artifact": "location header captured",
                "impact_statement": "Redirects victim to untrusted origin",
                "reproduction_steps": ["Send GET /redir?next=https://example.invalid"],
                "real_user_data_accessed": True,
            },
        }
        res = validators.validate_evidence_package(pkg)
        self.assertFalse(res.reportable)

    # HIGH: class_proof_contracts polarity, counts, SHA-256, origin
    def test_class_proof_contracts_enforce_auth_polarity_counts_and_origin(self):
        bad_auth = {
            "anonymous_or_expired_session_denied": False,
            "control_account_rejected": True,
            "target_action_succeeded": True,
        }
        auth_res = class_proof_contracts.validate_class_proof("authentication", bad_auth)
        self.assertFalse(auth_res["qualified"])

        self.assertFalse(class_proof_contracts.validate_class_proof("ssrf", {"callback_event_count": 1})["qualified"])
        self.assertFalse(class_proof_contracts.validate_class_proof("race_condition", {"concurrency_level": 1, "repetitions": 1})["qualified"])
        self.assertFalse(class_proof_contracts.validate_class_proof("xss", {"execution_origin": "http://user@example.com"})["qualified"])
        self.assertFalse(class_proof_contracts.validate_class_proof("template_injection", {"expression_sha256": "not-a-sha"})["qualified"])

    # HIGH: state_store permissions and bounds
    def test_state_store_permissions_and_endpoint_fingerprint_cap(self):
        with tempfile.TemporaryDirectory() as td:
            store = state_store.ResearchStateStore(Path(td) / "research.json")
            count = store.record_endpoint_fingerprints("acme", [f"{i:064x}" for i in range(10)])
            self.assertEqual(count, 10)
            self.assertEqual(len(store.get_endpoint_fingerprints("acme")), 10)
            self.assertEqual(os.stat(store.db_path).st_mode & 0o777, 0o600)

    # HIGH: poc_report weights sum to 100
    def test_poc_report_completeness_weights_sum_to_100(self):
        full_pkg = {
            "title": "Finding",
            "scope_reference": "s1",
            "technical_details": "details",
            "preconditions": ["pre"],
            "request_examples": ["GET / HTTP/1.1"],
            "artifacts": ["artifact.json"],
            "root_cause_explanation": "root cause",
            "remediation": "fix",
            "regression_tests": ["test_fix"],
            "severity_rationale": "impact",
            "evidence": {
                "reproduction_steps": ["step 1"],
                "expected_behavior": "403",
                "observed_behavior": "200",
                "impact_statement": "cross-account read",
            },
        }
        scored = poc_report.score_report_quality(full_pkg)
        self.assertEqual(scored["score"], 100)
        self.assertEqual(scored["missing"], [])

    # HIGH: reporting dynamic tilde fence
    def test_reporting_tilde_fence_exceeds_embedded_tildes(self):
        fence = reporting._tilde_fence("before\n~~~~\ninside\n~~~~~\nafter")
        self.assertGreater(len(fence), 5)
        self.assertTrue(set(fence) == {"~"})

    # HIGH: fixture_service validation and all 28 profiles parity
    def test_fixture_service_validation_and_28_profile_contract_parity(self):
        self.assertFalse(fixture_server._valid_https_url("http://example.com/"))
        self.assertFalse(fixture_server._valid_https_url("https://user@example.com/"))
        self.assertFalse(fixture_server._valid_https_url("https://example.com:99999/"))
        self.assertTrue(fixture_server._valid_https_url("https://example.com/api"))
        self.assertIsNone(fixture_server._SAFE_CORRELATION_RE.fullmatch("abc\r\nInjected: 1"))

        self.assertEqual(set(fixture_server.CLASS_PROFILES), set(approved_fixture_validators.SUPPORTED_FIXTURES))
        self.assertEqual(len(fixture_server.CLASS_PROFILES), 28)
        for cls in sorted(approved_fixture_validators.SUPPORTED_FIXTURES):
            proof = fixture_server._synthetic_proof(cls, "fix-1", "corr-1", "scope-1")
            res = class_proof_contracts.validate_class_proof(cls, proof)
            self.assertTrue(res["qualified"], f"{cls}: {res}")

    # HIGH: redaction helpers
    def test_redaction_strips_url_secrets_and_header_crlf(self):
        cleaned = redaction.redact_url("https://user:secret@example.com/api?token=abc123&ok=1#frag")
        self.assertNotIn("secret", cleaned)
        self.assertNotIn("abc123", cleaned)
        hdr = redaction.sanitize_header_value("val\r\nX-Evil: 1")
        self.assertNotIn("\r", hdr)
        self.assertNotIn("\n", hdr)

    # HIGH: account_vault rejects symlinked vault file
    def test_account_vault_rejects_leaf_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.bin"
            link = root / "vault.bin"
            key = Fernet.generate_key().decode()
            account_vault.AccountVault(path=str(real), key=key).put(
                "acme", "A", {"status": "CREATED", "access_token": "tok"}
            )
            link.symlink_to(real)
            with self.assertRaises(account_vault.AccountVaultError):
                account_vault.AccountVault(path=str(link), key=key).get("acme", "A")

    # HIGH: self_evolution URL validation & tip redaction
    def test_self_evolution_fingerprint_and_tip_redaction(self):
        self.assertEqual(self_evolution._endpoint_fingerprint("http://example.com/a"), "")
        self.assertEqual(self_evolution._endpoint_fingerprint("https://user@example.com/a"), "")
        self.assertTrue(self_evolution._endpoint_fingerprint("https://example.com/a"))
        with tempfile.TemporaryDirectory() as td:
            mem = research_memory.ResearchMemory(path=str(Path(td) / "research.json"))
            captured = []
            with patch("hunter350.research_tips.record_runtime_tip", side_effect=lambda t: (captured.append(t), True)[1]):
                n = self_evolution.draft_tips_from_proven_findings(mem, "acme", [
                    {
                        "proof_status": "EVIDENCE_CAPTURED",
                        "class": "idor",
                        "endpoint": "https://app.example.com/api/1",
                        "detail": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop leaked",
                        "signals": ["Authorization: Bearer secret-token-123456"],
                    },
                    {
                        "proof_status": "EVIDENCE_CAPTURED",
                        "class": "xss",
                        "endpoint": "http://insecure.example.com/",
                        "detail": "ignored",
                    },
                ])
            self.assertEqual(n, 1)
            self.assertNotIn("secret-token-123456", json.dumps(captured))
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", json.dumps(captured))

    def test_nuclei_defaults_paused_everywhere(self):
        from hunter350 import autonomous, capability_audit

        asset = scope.ScopedAsset(
            "example.com", "DOMAIN", True, True, "", "critical", "s1", "acme"
        )
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(autonomous._nuclei_stage_enabled())
            self.assertFalse(capability_audit.build_capability_snapshot()["nuclei"]["enabled"])
            with patch("hunter350.nuclei_runner._safe_targets", return_value=(
                [{"url": "https://example.com/", "scope_reference": "s1"}], [asset],
            )):
                out = nuclei_runner.run_nuclei_batch(
                    {"handle": "acme", "research_eligible": True, "policy": "automated scanning allowed"},
                    [{"url": "https://example.com/", "scope_reference": "s1"}],
                )
            self.assertEqual(out["status"], "DISABLED_BY_CONFIGURATION")


if __name__ == "__main__":
    unittest.main()
