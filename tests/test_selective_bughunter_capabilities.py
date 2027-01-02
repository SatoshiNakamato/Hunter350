"""Tests for the selective bug-hunting capabilities integrated from a
comparison against public methodology bundles (ideas independently
implemented; see docs/SELECTIVE_BUGHUNTER_UPGRADE.md).

Covers: the 7-question finding gate (PASS/KILL/DOWNGRADE/CHAIN REQUIRED),
failed-chain explanations, coverage gaps with skip reasons and staleness,
quoted-secret and HAR redaction, retraction retention, and the
captcha_enforcement / account_recovery / rate_limiting proof contracts.
"""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from hunter350.class_proof_contracts import validate_class_proof
from hunter350.class_validators import (
    CLASS_SPECS,
    coverage_catalog,
    qualify_class_evidence,
)
from hunter350.impact_gate import classify_finding
from hunter350.poc_report import safe_text
from hunter350.reporting import (
    ReportError,
    redact,
    render_report,
    render_retraction_appendix,
    sanitize_har,
    validate_case,
)
from hunter350.research_knowledge import KnowledgeStore, prepare_validation_events
from hunter350.validation_engine import AUTOMATED_ADAPTERS, CLASS_REQUIREMENTS
from hunter350.vulnerability_chaining import explain_chain_rejections


def _pass_evidence(**overrides):
    evidence = {
        "vulnerability_class": "idor",
        "claimed_severity": "high",
        "scope_confirmed": True,
        "policy_allows_test": True,
        "reproducible": True,
        "actual_security_failure": True,
        "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "alternative_explanations_checked": True,
        "evidence_artifact": "artifact-1",
        "impact_statement": "Account A read account B synthetic marker.",
        "reproduction_steps": "1. GET the synthetic resource as account A.",
        "http_reproduction": True,
        "program_impact_recognized": True,
        "in_scope_asset": True,
        "unjustified_privilege_assumption": False,
        "known_or_intended": False,
        "impact_demonstrated_beyond_status": True,
        "excluded_by_program_policy": False,
        "two_account_demonstrated": True,
        "primitive_only": False,
        "chain_demonstrated": False,
    }
    evidence.update(overrides)
    return evidence


class FindingGateTests(unittest.TestCase):
    def test_complete_evidence_passes_all_seven_questions(self):
        decision = classify_finding(_pass_evidence())
        self.assertEqual(decision.outcome, "PASS")
        self.assertTrue(decision.reportable)
        self.assertEqual(len(decision.questions), 7)
        self.assertTrue(all(decision.questions.values()))

    def test_policy_excluded_class_is_killed(self):
        decision = classify_finding(_pass_evidence(excluded_by_program_policy=True))
        self.assertEqual(decision.outcome, "KILL")
        self.assertFalse(decision.reportable)
        self.assertTrue(any("Q7" in r for r in decision.reasons))

    def test_known_or_intended_behavior_is_killed(self):
        decision = classify_finding(_pass_evidence(known_or_intended=True))
        self.assertEqual(decision.outcome, "KILL")
        self.assertTrue(any("Q5" in r for r in decision.reasons))

    def test_unjustified_privilege_assumption_is_killed(self):
        decision = classify_finding(_pass_evidence(unjustified_privilege_assumption=True))
        self.assertEqual(decision.outcome, "KILL")
        self.assertTrue(any("Q4" in r for r in decision.reasons))

    def test_out_of_scope_asset_is_killed(self):
        decision = classify_finding(_pass_evidence(in_scope_asset=False))
        self.assertEqual(decision.outcome, "KILL")
        self.assertTrue(any("Q3" in r for r in decision.reasons))

    def test_layer_ordering_trap_is_killed(self):
        decision = classify_finding(_pass_evidence(
            vulnerability_class="authentication",
            auth_inference_from_validation_error=True,
        ))
        self.assertEqual(decision.outcome, "KILL")
        self.assertTrue(any("layer-ordering" in r for r in decision.reasons))

    def test_layer_ordering_trap_cleared_by_well_formed_probe(self):
        decision = classify_finding(_pass_evidence(
            vulnerability_class="authentication",
            claimed_severity="critical",
            auth_inference_from_validation_error=True,
            auth_probe_well_formed=True,
            http_reproduction=False,
        ))
        self.assertNotEqual(decision.outcome, "KILL")

    def test_primitive_open_redirect_requires_chain(self):
        decision = classify_finding(_pass_evidence(
            vulnerability_class="open_redirect", claimed_severity="low",
            chain_demonstrated=False,
        ))
        self.assertEqual(decision.outcome, "CHAIN_REQUIRED")

    def test_demonstrated_chain_clears_chain_requirement(self):
        decision = classify_finding(_pass_evidence(
            vulnerability_class="open_redirect", claimed_severity="low",
            primitive_only=False, chain_demonstrated=True,
        ))
        self.assertNotEqual(decision.outcome, "CHAIN_REQUIRED")

    def test_access_control_without_two_account_proof_is_downgraded(self):
        evidence = _pass_evidence()
        del evidence["two_account_demonstrated"]
        decision = classify_finding(evidence)
        self.assertEqual(decision.outcome, "DOWNGRADE")
        self.assertTrue(any("two-account" in r for r in decision.reasons))

    def test_unauthenticated_endpoint_waives_two_account_gate(self):
        evidence = _pass_evidence(unauthenticated_endpoint=True)
        del evidence["two_account_demonstrated"]
        decision = classify_finding(evidence)
        self.assertEqual(decision.outcome, "PASS")

    def test_impact_beyond_status_code_required(self):
        decision = classify_finding(_pass_evidence(
            impact_demonstrated_beyond_status=False, demonstrated_impact=False,
        ))
        self.assertEqual(decision.outcome, "DOWNGRADE")
        self.assertTrue(any("Q6" in r for r in decision.reasons))

    def test_unanswered_questions_fail_closed_not_pass(self):
        decision = classify_finding({"vulnerability_class": "xss"})
        self.assertEqual(decision.outcome, "DOWNGRADE")
        self.assertFalse(decision.questions["Q5_not_known_or_intended"])
        self.assertFalse(decision.questions["Q7_not_excluded_by_program_policy"])

    def test_non_dict_evidence_fails_closed(self):
        self.assertEqual(classify_finding(None).outcome, "DOWNGRADE")


def _finding(identifier, **overrides):
    finding = {
        "id": identifier,
        "program": "prog",
        "target": f"https://example.com/{identifier}",
        "impact_type": "information_disclosure",
        "scope_confirmed": True,
        "policy_allows_test": True,
        "reproducible": True,
        "actual_security_failure": True,
        "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "evidence_artifact": "artifact",
        "impact_statement": "demonstrated impact",
        "reproduction_steps": "1. reproduce",
    }
    finding.update(overrides)
    return finding


def _ready_edge(source, target):
    return {
        "source": source, "target": target,
        "dependency": "first enables second",
        "combined_impact": "combined consequence",
        "evidence_artifact": "edge-artifact",
        "dependency_proven": True,
        "reproducible": True,
    }


class FailedChainExplanationTests(unittest.TestCase):
    def test_ready_edge_is_not_reported_as_rejected(self):
        findings = [_finding("a"), _finding("b")]
        self.assertEqual(explain_chain_rejections(findings, [_ready_edge("a", "b")]), [])

    def test_unproven_edge_reports_readiness_gaps(self):
        findings = [_finding("a"), _finding("b")]
        edge = {"source": "a", "target": "b", "dependency": "depends"}
        rejected = explain_chain_rejections(findings, [edge])
        self.assertEqual(len(rejected), 1)
        self.assertIn("edge_not_ready", rejected[0]["reasons"])
        self.assertIn("combined_impact", rejected[0]["missing"])
        self.assertIn("dependency_proven", rejected[0]["missing"])

    def test_unknown_and_self_edges_are_explained(self):
        findings = [_finding("a")]
        rejected = explain_chain_rejections(
            findings,
            [_ready_edge("a", "ghost"), _ready_edge("a", "a")],
        )
        reasons = [tuple(r["reasons"]) for r in rejected]
        self.assertTrue(any("unknown_target" in r for r in reasons))
        self.assertTrue(any("self_edge" in r for r in reasons))

    def test_unvalidated_endpoint_lists_missing_evidence_keys(self):
        findings = [_finding("a", demonstrated_impact=False), _finding("b")]
        rejected = explain_chain_rejections(findings, [_ready_edge("a", "b")])
        self.assertEqual(len(rejected), 1)
        self.assertIn("source_not_validated", rejected[0]["reasons"])
        self.assertIn("source:demonstrated_impact", rejected[0]["missing"])

    def test_cross_program_edge_is_explained(self):
        findings = [_finding("a"), _finding("b", program="other")]
        rejected = explain_chain_rejections(findings, [_ready_edge("a", "b")])
        self.assertIn("cross_program", rejected[0]["reasons"])

    def test_malformed_edge_is_explained_not_raised(self):
        rejected = explain_chain_rejections([_finding("a")], ["not-a-dict", {}])
        self.assertEqual(len(rejected), 2)
        self.assertIn("malformed_edge", rejected[0]["reasons"])
        self.assertIn("missing_source", rejected[1]["reasons"])


class CoverageGapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = KnowledgeStore(Path(self.temp.name) / "knowledge.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def _record(self, rows, occurred_at=None):
        events = prepare_validation_events("program-a", rows)
        if occurred_at:
            for event in events:
                event["occurred_at"] = occurred_at
        self.store.record_events(events)

    def test_gaps_remain_visible_with_skip_reasons(self):
        self._record([
            {"class": "xss", "status": "COMPLETED", "proof_status": "EVIDENCE_CAPTURED",
             "endpoint": "https://private.example/a"},
            {"class": "idor", "status": "SKIPPED_POLICY",
             "endpoint": "https://private.example/a"},
            {"class": "sql_injection", "status": "BLOCKED_SCOPE_RECHECK",
             "endpoint": "https://private.example/a"},
        ])
        result = self.store.coverage_gaps(
            "program-a", ["xss", "idor", "sql_injection", "cors"]
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["endpoints"], 1)
        self.assertEqual(result["covered_pairs"], 1)
        by_class = {g["vulnerability_class"]: g for g in result["gaps"]}
        self.assertEqual(set(by_class), {"idor", "sql_injection", "cors"})
        self.assertEqual(by_class["idor"]["state"], "skipped")
        self.assertEqual(by_class["idor"]["reason"], "SKIPPED_POLICY")
        # A scope-recheck block is a deferral in the ledger vocabulary, and
        # its row status is retained verbatim as the reason.
        self.assertEqual(by_class["sql_injection"]["state"], "deferred")
        self.assertEqual(by_class["sql_injection"]["reason"], "BLOCKED_SCOPE_RECHECK")
        self.assertEqual(by_class["cors"]["state"], "never_tested")
        self.assertEqual(by_class["cors"]["status"], "NOT_ATTEMPTED")
        # Fingerprints only: no host, path, or query value is retained.
        self.assertNotIn("private.example", str(result))
        self.assertNotIn("/a", str(by_class["cors"]["endpoint_fingerprint"]))

    def test_complete_coverage_has_no_gaps(self):
        self._record([
            {"class": "xss", "status": "COMPLETED", "proof_status": "EVIDENCE_CAPTURED",
             "endpoint": "https://private.example/a"},
        ])
        result = self.store.coverage_gaps("program-a", ["xss"])
        self.assertTrue(result["complete"])
        self.assertEqual(result["gaps"], [])

    def test_stale_covered_pair_requires_revalidation(self):
        self._record(
            [{"class": "xss", "status": "COMPLETED", "proof_status": "EVIDENCE_CAPTURED",
              "endpoint": "https://private.example/a"}],
            occurred_at="2020-01-01T00:00:00+00:00",
        )
        result = self.store.coverage_gaps(
            "program-a", ["xss"], stale_after_days=30,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["gaps"][0]["state"], "stale_revalidation_required")
        fresh = self.store.coverage_gaps("program-a", ["xss"])
        self.assertTrue(fresh["complete"])

    def test_empty_expected_classes_is_rejected(self):
        with self.assertRaises(ValueError):
            self.store.coverage_gaps("program-a", [])

    def test_coverage_paginates_beyond_500_pairs(self):
        # 260 endpoints x 2 covered classes = 520 pairs: beyond the old
        # default 500-pair page, so truncation would hide older pairs.
        rows = []
        for i in range(260):
            endpoint = f"https://host{i}.example/resource"
            rows.append({"class": "xss", "status": "COMPLETED",
                         "proof_status": "EVIDENCE_CAPTURED", "endpoint": endpoint})
            rows.append({"class": "idor", "status": "COMPLETED",
                         "proof_status": "NOT_PROVEN", "signals": [], "endpoint": endpoint})
        self._record(rows)
        result = self.store.coverage_gaps("program-a", ["xss", "idor", "cors"])
        self.assertTrue(result["data_complete"])
        self.assertEqual(result["endpoints"], 260)
        self.assertEqual(result["covered_pairs"], 520)
        self.assertEqual(result["gap_count"], 260)
        self.assertFalse(result["complete"])
        self.assertTrue(
            all(g["vulnerability_class"] == "cors" for g in result["gaps"])
        )

    def _set_occurred_at(self, value):
        connection = sqlite3.connect(str(self.store.path))
        try:
            with connection:
                connection.execute(
                    "UPDATE test_ledger SET occurred_at=?", (value,)
                )
        finally:
            connection.close()

    def _record_one_covered(self):
        self._record([
            {"class": "xss", "status": "COMPLETED", "proof_status": "EVIDENCE_CAPTURED",
             "endpoint": "https://private.example/a"},
        ])

    def test_staleness_missing_timestamp_fails_closed(self):
        self._record_one_covered()
        self._set_occurred_at("")
        result = self.store.coverage_gaps(
            "program-a", ["xss"], stale_after_days=30,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertFalse(result["complete"])
        self.assertEqual(result["gaps"][0]["state"], "stale_revalidation_required")
        self.assertIn("missing", result["gaps"][0]["reason"])

    def test_staleness_unparseable_timestamp_fails_closed(self):
        self._record_one_covered()
        self._set_occurred_at("not-a-timestamp")
        result = self.store.coverage_gaps(
            "program-a", ["xss"], stale_after_days=30,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertFalse(result["complete"])
        self.assertIn("unparseable", result["gaps"][0]["reason"])

    def test_staleness_future_timestamp_fails_closed(self):
        self._record_one_covered()
        self._set_occurred_at("2026-06-01T00:00:00+00:00")
        result = self.store.coverage_gaps(
            "program-a", ["xss"], stale_after_days=30,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertFalse(result["complete"])
        self.assertIn("future", result["gaps"][0]["reason"])

    def test_staleness_fresh_timestamp_still_covers(self):
        self._record_one_covered()
        self._set_occurred_at("2025-12-31T00:00:00+00:00")
        result = self.store.coverage_gaps(
            "program-a", ["xss"], stale_after_days=30,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )
        self.assertTrue(result["complete"])
        self.assertEqual(result["covered_pairs"], 1)


class RedactionAndHarTests(unittest.TestCase):
    def test_quoted_password_with_spaces_is_fully_redacted(self):
        output = redact('password="correct horse battery staple" trailing')
        self.assertNotIn("correct horse", output)
        self.assertNotIn("battery", output)
        self.assertIn("[REDACTED]", output)

    def test_quoted_json_token_with_spaces_is_fully_redacted(self):
        output = redact('{"token": "abc def ghi", "other": 1}')
        self.assertNotIn("abc def", output)
        self.assertIn('"other": 1', output)

    def test_bare_token_assignment_is_redacted(self):
        output = redact("session line token=zzz999 end")
        self.assertNotIn("zzz999", output)

    def test_poc_safe_text_redacts_quoted_token_with_spaces(self):
        output = safe_text('{"token": "abc def ghi"}')
        self.assertNotIn("abc def", output)

    def _sample_har(self):
        return {"log": {"entries": [{
            "comment": "capture token=commentsecret",
            "request": {
                "method": "POST",
                "url": "https://user:pass@private.example/login?token=urlsecret&next=/home",
                "headers": [
                    {"name": "Authorization", "value": "Bearer headsecret"},
                    {"name": "X-Trace", "value": "trace-1"},
                ],
                "cookies": [{"name": "session", "value": "cookiesecret"}],
                "queryString": [
                    {"name": "token", "value": "querysecret"},
                    {"name": "page", "value": "2"},
                ],
                "postData": {
                    "mimeType": "application/json",
                    "text": '{"password": "p0st secret value", "ok": "visible"}',
                    "params": [{"name": "api_key", "value": "paramsecret"}],
                },
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Set-Cookie", "value": "session=respsecret"}],
                "cookies": [{"name": "session", "value": "respcookiesecret"}],
                "redirectURL": "https://private.example/done?access_token=redirectsecret",
                "content": {"mimeType": "text/html", "text": "body token=bodysecret"},
            },
        }]}}

    def test_har_sanitizer_redacts_credentials_everywhere(self):
        har = self._sample_har()
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        for secret in (
            "headsecret", "cookiesecret", "querysecret", "paramsecret",
            "respsecret", "respcookiesecret", "redirectsecret", "bodysecret",
            "commentsecret", "urlsecret", "user:pass", "p0st secret",
        ):
            self.assertNotIn(secret, rendered)
        entry = cleaned["log"]["entries"][0]
        self.assertEqual(entry["request"]["method"], "POST")
        self.assertIn("https://private.example/login", entry["request"]["url"])
        self.assertIn("token=[REDACTED]", entry["request"]["url"])
        self.assertEqual(entry["response"]["status"], 200)
        # The input document is never modified in place.
        self.assertIn("headsecret", str(har))

    def test_har_sanitizer_rejects_malformed_input(self):
        for bad in (None, [], {}, {"log": {}}, {"log": {"entries": "nope"}}):
            with self.assertRaises(ReportError):
                sanitize_har(bad)


class RetractionAppendixTests(unittest.TestCase):
    def test_retraction_is_retained_with_disproving_evidence(self):
        rendered = render_retraction_appendix([{
            "name": "Reflected token echo",
            "original_signal": "attacker string reflected in page",
            "disproving_evidence": "string was the submitted URL echoed by the router",
            "why_it_looked_valid": "marker collision",
            "date": "2026-12-01",
        }])
        self.assertIn("Retracted: Reflected token echo", rendered)
        self.assertIn("marker collision", rendered)

    def test_retraction_fields_are_redacted_before_rendering(self):
        rendered = render_retraction_appendix([{
            "name": "Claim token=retract-secret-1",
            "original_signal": '{"password": "quoted secret phrase"}',
            "disproving_evidence": (
                "replay showed token=retract-secret-2 for victim@example.com"
            ),
            "why_it_looked_valid": "looked valid secret=hunter2value",
            "date": "2026-01-01 token=date-secret-3",
        }])
        for secret in (
            "retract-secret-1", "quoted secret phrase", "retract-secret-2",
            "victim@example.com", "hunter2value", "date-secret-3",
        ):
            self.assertNotIn(secret, rendered)
        # Useful non-sensitive explanatory text is preserved.
        self.assertIn("replay showed", rendered)
        self.assertIn("looked valid", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_retraction_requires_disproving_evidence(self):
        with self.assertRaises(ReportError):
            render_retraction_appendix([{"name": "x"}])
        with self.assertRaises(ReportError):
            render_retraction_appendix([])


def _captcha_proof(**overrides):
    proof = {
        "fixture_id": "fixture-1",
        "researcher_owned_fixture": True,
        "valid_token_control_passed": True,
        "action_completed_without_valid_token": True,
        "token_single_use_enforced": False,
        "token_bound_to_action_and_session": False,
        "real_human_challenge_solved": False,
        "other_users_data_accessed": False,
    }
    proof.update(overrides)
    return proof


class NewClassContractTests(unittest.TestCase):
    def test_captcha_enforcement_contract_qualifies_owned_fixture_only(self):
        self.assertTrue(validate_class_proof("captcha_enforcement", _captcha_proof())["qualified"])
        solved = _captcha_proof(real_human_challenge_solved=True)
        self.assertFalse(validate_class_proof("captcha_enforcement", solved)["qualified"])

    def test_account_recovery_contract(self):
        proof = {
            "fixture_id": "fixture-1",
            "researcher_owned_accounts": True,
            "recovery_control_passed": True,
            "recovery_boundary_failure_reproduced": True,
            "token_single_use_enforced": False,
            "token_bound_to_account": True,
            "third_party_account_accessed": False,
            "recovery_token_values_collected": False,
        }
        self.assertTrue(validate_class_proof("account_recovery", proof)["qualified"])
        bad = dict(proof, third_party_account_accessed=True)
        self.assertFalse(validate_class_proof("account_recovery", bad)["qualified"])
        bad2 = dict(proof, recovery_token_values_collected=True)
        self.assertFalse(validate_class_proof("account_recovery", bad2)["qualified"])

    def test_rate_limiting_contract_bounds_attempts(self):
        proof = {
            "fixture_id": "fixture-1",
            "researcher_owned_fixture": True,
            "sensitive_endpoint_under_test": True,
            "attempts_sent": 25,
            "throttle_or_lockout_observed": False,
            "unlimited_attempts_within_budget_reproduced": True,
            "real_account_targeted": False,
            "credential_stuffing_performed": False,
        }
        self.assertTrue(validate_class_proof("rate_limiting", proof)["qualified"])
        zero = dict(proof, attempts_sent=0)
        self.assertFalse(validate_class_proof("rate_limiting", zero)["qualified"])
        stuffing = dict(proof, credential_stuffing_performed=True)
        self.assertFalse(validate_class_proof("rate_limiting", stuffing)["qualified"])

    def test_new_classes_are_registered_fixture_only(self):
        catalog = coverage_catalog()
        for kind in ("captcha_enforcement", "account_recovery", "rate_limiting"):
            self.assertIn(kind, CLASS_SPECS)
            self.assertEqual(CLASS_SPECS[kind].mode, "approved_fixture")
            self.assertEqual(AUTOMATED_ADAPTERS[kind], "approved_class_fixture")
            self.assertIn(kind, CLASS_REQUIREMENTS)
            self.assertEqual(catalog[kind]["mode"], "approved_fixture")
            self.assertTrue(catalog[kind]["capability_gap"])
        self.assertIn("Never solve", CLASS_REQUIREMENTS["captcha_enforcement"])
        self.assertIn("credential-stuff", CLASS_REQUIREMENTS["rate_limiting"])

    def test_forbidden_method_rejected_by_evidence_qualification(self):
        evidence = {
            **_captcha_proof(real_human_challenge_solved=True),
            "scope_rechecked": True,
            "program_authorized": True,
            "researcher_owned_test_data": True,
            "reproducible": True,
            "evidence_artifact": "artifact",
            "impact_statement": "impact",
        }
        result = qualify_class_evidence("captcha_enforcement", evidence)
        self.assertFalse(result["qualified"])
        self.assertEqual(result["status"], "PROHIBITED_METHOD_REJECTED")


class HarAdversarialTests(unittest.TestCase):
    """Adversarial HAR fixtures with obviously synthetic fake secrets."""

    def _entry_har(self, entry):
        return {"log": {"entries": [entry]}}

    def test_path_reset_token_segment_is_redacted_and_flagged(self):
        har = self._entry_har({
            "request": {
                "method": "GET",
                "url": "https://example.com/reset/Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789/confirm",
                "headers": [],
            },
            "response": {"status": 302, "redirectURL": "https://example.com/home?session=abc123"},
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789", rendered)
        self.assertNotIn("abc123", rendered)
        self.assertIn("/reset/[REDACTED]/confirm", cleaned["log"]["entries"][0]["request"]["url"])
        meta = cleaned["log"]["_hunter350_sanitization"]
        self.assertEqual(meta["status"], "manual_review_required")
        self.assertIn("url_path_segment_redacted", meta["review_reasons"])
        self.assertIn("does not establish", meta["note"])

    def test_custom_credential_headers_are_redacted_by_name_heuristic(self):
        har = self._entry_har({
            "request": {
                "method": "GET",
                "url": "https://example.com/",
                "headers": [
                    {"name": "X-Custom-Secret", "value": "header-secret-1"},
                    {"name": "X-Session-Id", "value": "header-secret-2"},
                    {"name": "X-Trace-Id", "value": "trace-kept"},
                ],
            },
            "response": {"status": 200},
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("header-secret-1", rendered)
        self.assertNotIn("header-secret-2", rendered)
        self.assertIn("trace-kept", rendered)

    def test_camelcase_json_body_keys_are_redacted(self):
        har = self._entry_har({
            "request": {
                "method": "POST",
                "url": "https://example.com/login",
                "postData": {
                    "mimeType": "application/json",
                    "text": (
                        '{"accessToken": "tok en value", '
                        '"clientSecret": "cs value", "note": "keepme"}'
                    ),
                },
            },
            "response": {"status": 200},
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("tok en value", rendered)
        self.assertNotIn("cs value", rendered)
        self.assertIn("keepme", rendered)

    def test_form_params_with_nonstandard_token_names_are_redacted(self):
        har = self._entry_har({
            "request": {
                "method": "POST",
                "url": "https://example.com/submit",
                "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "params": [
                        {"name": "authenticity_token", "value": "param-secret-1"},
                        {"name": "g-recaptcha-response", "value": "param-secret-2"},
                        {"name": "display_name", "value": "visible-name"},
                    ],
                },
            },
            "response": {"status": 200},
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("param-secret-1", rendered)
        self.assertNotIn("param-secret-2", rendered)
        self.assertIn("visible-name", rendered)

    def test_secret_formats_and_email_in_response_body_are_redacted(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {
                "status": 200,
                "content": {
                    "mimeType": "text/plain",
                    "text": (
                        f"jwt {jwt} basic Basic dXNlcjpwYXNzd29yZA== "
                        "aws AKIA1234567890ABCDEF mail victim.person@example.com"
                    ),
                },
            },
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn(jwt, rendered)
        self.assertNotIn("dXNlcjpwYXNzd29yZA==", rendered)
        self.assertNotIn("AKIA1234567890ABCDEF", rendered)
        self.assertNotIn("victim.person@example.com", rendered)

    def test_base64_body_is_decoded_redacted_and_reencoded(self):
        import base64
        secret_body = '{"password": "base64 secret phrase", "ok": "visible"}'
        encoded = base64.b64encode(secret_body.encode("utf-8")).decode("ascii")
        har = self._entry_har({
            "request": {"method": "POST", "url": "https://example.com/", "headers": []},
            "response": {
                "status": 200,
                "content": {"mimeType": "application/json", "text": encoded, "encoding": "base64"},
            },
        })
        cleaned = sanitize_har(har)
        text = cleaned["log"]["entries"][0]["response"]["content"]["text"]
        decoded = base64.b64decode(text).decode("utf-8")
        self.assertNotIn("base64 secret phrase", decoded)
        self.assertIn("visible", decoded)
        self.assertNotIn("base64 secret phrase", str(cleaned))

    def test_unparseable_base64_body_is_dropped_and_flagged(self):
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {
                "status": 200,
                "content": {"mimeType": "text/plain", "text": "!!!not-base64!!!", "encoding": "base64"},
            },
        })
        cleaned = sanitize_har(har)
        self.assertEqual(cleaned["log"]["entries"][0]["response"]["content"]["text"], "")
        meta = cleaned["log"]["_hunter350_sanitization"]
        self.assertIn("base64_body_unparseable_dropped", meta["review_reasons"])

    def test_malformed_har_structures_fail_closed(self):
        bad_headers = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": "nope"},
            "response": {"status": 200},
        })
        with self.assertRaises(ReportError):
            sanitize_har(bad_headers)
        bad_request = self._entry_har({"request": "nope", "response": {"status": 200}})
        with self.assertRaises(ReportError):
            sanitize_har(bad_request)

    def test_deeply_nested_har_fails_closed(self):
        nested = current = {}
        for _ in range(60):
            child = {}
            current["x"] = child
            current = child
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
            "extension": nested,
        })
        with self.assertRaises(ReportError):
            sanitize_har(har)

    def test_sweep_redacts_values_under_sensitive_extension_keys(self):
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
            "extension": {
                "customAuth": "synthetic-secret-value",
                "ordinaryNote": "keep-this",
            },
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("synthetic-secret-value", rendered)
        self.assertIn("keep-this", rendered)
        # Original input is never modified.
        self.assertIn("synthetic-secret-value", str(har))
        meta = cleaned["log"]["_hunter350_sanitization"]
        self.assertEqual(meta["status"], "manual_review_required")
        self.assertIn("sensitive_key_value_redacted", meta["review_reasons"])
        extension = cleaned["log"]["entries"][0]["extension"]
        self.assertEqual(extension["customAuth"], "[REDACTED]")
        self.assertEqual(extension["ordinaryNote"], "keep-this")

    def test_sweep_redacts_nested_values_under_sensitive_keys(self):
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
            "extension": {
                "sessionCredential": {"inner": ["synthetic-secret-2"]},
                "privateToken": ["synthetic-secret-3"],
                "ordinary": ["keep-me-too"],
            },
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("synthetic-secret-2", rendered)
        self.assertNotIn("synthetic-secret-3", rendered)
        self.assertIn("keep-me-too", rendered)
        self.assertIn("synthetic-secret-2", str(har))

    def test_sweep_redacts_numeric_scalars_under_sensitive_keys(self):
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
            "extension": {
                "customAuth": {"otp": 123456, "pin": 9876, "attempt": 7, "enabled": True},
                "ordinaryNote": "keep-this",
            },
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        self.assertNotIn("123456", rendered)
        self.assertNotIn("9876", rendered)
        self.assertIn("keep-this", rendered)
        # Original input is never modified.
        self.assertIn("123456", str(har))
        meta = cleaned["log"]["_hunter350_sanitization"]
        self.assertEqual(meta["status"], "manual_review_required")
        self.assertIn("sensitive_key_value_redacted", meta["review_reasons"])
        self.assertEqual(
            cleaned["log"]["entries"][0]["extension"]["customAuth"],
            {"otp": "[REDACTED]", "pin": "[REDACTED]",
             "attempt": "[REDACTED]", "enabled": "[REDACTED]"},
        )

    def test_sweep_redacts_nested_scalar_types_under_sensitive_keys(self):
        har = self._entry_har({
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
            "extension": {
                "sessionCredential": {
                    "attempts": [1, 2, 3],
                    "score": 3.14159,
                    "missing": None,
                    "nested": {"code": 5555, "ratio": 0.75, "ok": False},
                },
                "ordinary": {"count": 42, "label": "keep-me"},
            },
        })
        cleaned = sanitize_har(har)
        rendered = str(cleaned)
        for secret in ("3.14159", "5555", "0.75"):
            self.assertNotIn(secret, rendered)
        # Non-sensitive sibling scalars are preserved untouched.
        self.assertEqual(
            cleaned["log"]["entries"][0]["extension"]["ordinary"],
            {"count": 42, "label": "keep-me"},
        )
        credential = cleaned["log"]["entries"][0]["extension"]["sessionCredential"]
        self.assertEqual(credential["attempts"], ["[REDACTED]"] * 3)
        self.assertEqual(credential["score"], "[REDACTED]")
        self.assertEqual(credential["missing"], "[REDACTED]")
        self.assertEqual(
            credential["nested"],
            {"code": "[REDACTED]", "ratio": "[REDACTED]", "ok": "[REDACTED]"},
        )
        # Original input is never modified.
        self.assertIn("5555", str(har))
        self.assertIn("3.14159", str(har))

    def test_sanitizer_never_claims_safety_and_preserves_input(self):
        har = self._entry_har({
            "comment": "capture token=commentsecret",
            "request": {"method": "GET", "url": "https://example.com/", "headers": []},
            "response": {"status": 200},
        })
        cleaned = sanitize_har(har)
        meta = cleaned["log"]["_hunter350_sanitization"]
        self.assertIn(meta["status"], {"redactions_applied", "manual_review_required"})
        self.assertNotIn("safe", meta["status"])
        self.assertNotIn("commentsecret", str(cleaned))
        self.assertIn("commentsecret", str(har))


def _valid_case(**finding_overrides):
    finding = {
        "id": "F1", "title": "Title", "category": "idor",
        "description": "Description", "severity": "high",
        "observed_at": "2026-01-01T00:00:00Z",
        "target_url": "https://example.com/a",
        "scope_url": "https://example.com/scope",
        "scope_authorized": True, "policy_allows_testing": True,
        "non_destructive": True, "reproducible": True,
        "actual_security_failure": True, "impact_demonstrated": True,
        "researcher_controlled_data": True,
        "alternative_explanations_checked": True,
        "reproduction_steps": ["1. GET synthetic resource as account A"],
        "impact": ["Account A read account B marker"],
        "evidence": [{"label": "artifact-1", "content": "evidence text"}],
        "impact_statement": "Cross-account read demonstrated.",
        "severity_rationale": "Rationale.",
        "limitations": "Synthetic data only.",
    }
    finding.update(finding_overrides)
    return {
        "program": {"name": "Program", "url": "https://example.com"},
        "findings": [finding],
    }


_PASSING_GATE = {
    "program_impact_recognized": True,
    "known_or_intended": False,
    "excluded_by_program_policy": False,
    "unjustified_privilege_assumption": False,
    "impact_demonstrated_beyond_status": True,
    "two_account_demonstrated": True,
}


class FindingGateIntegrationTests(unittest.TestCase):
    def test_case_without_finding_gate_keeps_legacy_validation(self):
        findings = validate_case(_valid_case())
        self.assertEqual(len(findings), 1)

    def test_passing_finding_gate_is_accepted(self):
        case = _valid_case(finding_gate=dict(_PASSING_GATE))
        self.assertEqual(len(validate_case(case)), 1)

    def test_killed_finding_gate_blocks_the_case(self):
        gate = dict(_PASSING_GATE, known_or_intended=True)
        with self.assertRaises(ReportError) as caught:
            validate_case(_valid_case(finding_gate=gate))
        self.assertIn("finding gate KILL", str(caught.exception))

    def test_chain_required_primitive_blocks_without_chain(self):
        case = _valid_case(category="open_redirect", severity="low", finding_gate={})
        with self.assertRaises(ReportError) as caught:
            validate_case(case)
        self.assertIn("finding gate CHAIN_REQUIRED", str(caught.exception))

    def test_non_object_finding_gate_is_rejected(self):
        with self.assertRaises(ReportError):
            validate_case(_valid_case(finding_gate="yes"))

    def test_retractions_render_in_report_and_validate(self):
        case = _valid_case()
        case["retractions"] = [{
            "name": "Earlier reflected-string claim",
            "disproving_evidence": "String was the submitted URL echoed by the router.",
            "date": "2026-01-02",
        }]
        rendered = render_report(case)
        self.assertIn("Retracted: Earlier reflected-string claim", rendered)

    def test_malformed_retractions_fail_validation(self):
        case = _valid_case()
        case["retractions"] = [{"name": "incomplete"}]
        with self.assertRaises(ReportError):
            validate_case(case)


class NewClassConsistencyTests(unittest.TestCase):
    def test_contradictory_captcha_evidence_cannot_qualify(self):
        bad_control = _captcha_proof(valid_token_control_passed=False)
        self.assertFalse(validate_class_proof("captcha_enforcement", bad_control)["qualified"])
        bad_outcome = _captcha_proof(action_completed_without_valid_token=False)
        self.assertFalse(validate_class_proof("captcha_enforcement", bad_outcome)["qualified"])

    def test_rate_limiting_rejects_bool_attempts_and_stuffing(self):
        proof = {
            "fixture_id": "fixture-1",
            "researcher_owned_fixture": True,
            "sensitive_endpoint_under_test": True,
            "attempts_sent": True,
            "throttle_or_lockout_observed": False,
            "unlimited_attempts_within_budget_reproduced": True,
            "real_account_targeted": False,
            "credential_stuffing_performed": False,
        }
        self.assertFalse(validate_class_proof("rate_limiting", proof)["qualified"])
        targeted = dict(proof, attempts_sent=10, real_account_targeted=True)
        qualified = qualify_class_evidence("rate_limiting", {
            **targeted,
            "scope_rechecked": True, "program_authorized": True,
            "researcher_owned_test_data": True, "reproducible": True,
            "evidence_artifact": "artifact", "impact_statement": "impact",
        })
        self.assertFalse(qualified["qualified"])
        self.assertEqual(qualified["status"], "PROHIBITED_METHOD_REJECTED")

    def test_new_classes_never_report_proof_ready(self):
        catalog = coverage_catalog()
        for kind in ("captcha_enforcement", "account_recovery", "rate_limiting"):
            self.assertFalse(catalog[kind]["report_proof_capable"], kind)
            self.assertFalse(catalog[kind]["report_proof_ready"], kind)


if __name__ == "__main__":
    unittest.main()
