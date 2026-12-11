import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.evidence_pipeline import process_evidence_package

def pkg(identifier, validator, impact, root):
    proofs={
      "authorization":{"cross_account_boundary_failure":True,"owner_resource_marker_verified":True,"synthetic_resource":True},
      "ssrf":{"callback_verified":True,"researcher_callback_endpoint":True,"unique_correlation_token":True},
    }
    return {
      "id":identifier,"title":identifier,"program":"demo","target":"https://app.example.test/api/item",
      "root_cause":root,"root_cause_explanation":"The server failed to enforce the expected security boundary.",
      "remediation":"Enforce the authorization check at the server-side resource boundary.",
      "regression_tests":["Owner can access the synthetic resource.","A second account is denied access."],
      "validator":validator,"impact_type":impact,"class_proof":proofs[validator],
      "evidence":{
        "scope_confirmed":True,"policy_allows_test":True,"reproducible":True,
        "actual_security_failure":True,"demonstrated_impact":True,
        "researcher_controlled_data":True,"alternative_explanations_checked":True,
        "evidence_artifact":"redacted controlled evidence reference",
        "impact_statement":"A researcher-controlled test demonstrated the stated security consequence.",
        "reproduction_steps":"Repeat the controlled test twice and compare the expected result.",
      }
    }

class EvidencePipelineTests(unittest.TestCase):
    def test_incomplete_package_does_not_send_email(self):
        package={"packages":[{"validator":"ssrf","impact_type":"ssrf","evidence":{},"class_proof":{}}]}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps(package))
            with patch("hunter350.evidence_pipeline.send_detailed_report") as send, patch.dict("os.environ",{"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}):
                self.assertEqual(process_evidence_package(str(p)),0)
                send.assert_not_called()
    def test_validated_findings_and_proven_dependency_are_emailed_as_chain(self):
        packages=[pkg("A","authorization","authorization_bypass","cross-account-bola"),
                  pkg("B","ssrf","ssrf","controlled-ssrf-callback")]
        edge={"source":"A","target":"B","dependency_proven":True,"reproducible":True,
              "combined_impact":"Authorization weakness enables a demonstrated server-side request path.",
              "evidence_artifact":"combined-end-to-end-reproduction"}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps({"packages":packages,"dependencies":[edge]}))
            with patch("hunter350.evidence_pipeline.send_detailed_report") as send, patch.dict("os.environ",{"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}):
                self.assertEqual(process_evidence_package(str(p)),0)
                send.assert_called_once()
                self.assertIn("Demonstrated vulnerability chains",send.call_args.args[0])
    def test_repeat_fingerprint_is_flagged_not_suppressed(self):
        package={"packages":[pkg("A","authorization","authorization_bypass","cross-account-bola")]}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps(package))
            env={"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}
            with patch("hunter350.evidence_pipeline.send_detailed_report"), patch.dict("os.environ",env):
                process_evidence_package(str(p))
                process_evidence_package(str(p))
            state=json.loads((Path(tmp)/"state.json").read_text())
            self.assertEqual(next(iter(state["findings"].values()))["seen_count"],2)

    def test_report_includes_root_cause_remediation_and_regression_tests(self):
        package = {"packages": [pkg("A", "authorization", "authorization_bypass", "cross-account-bola")]}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps(package))
            env={"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}
            with patch("hunter350.evidence_pipeline.send_detailed_report") as send, patch.dict("os.environ",env):
                process_evidence_package(str(p))
            body=send.call_args.args[0]
            self.assertIn("Root cause:", body)
            self.assertIn("Remediation:", body)
            self.assertIn("Regression tests:", body)
            self.assertIn("server-side resource boundary", body)
            self.assertIn("A second account is denied access.", body)

    def test_email_redacts_credentials_and_url_query_values(self):
        package = {"packages": [pkg("A", "authorization", "authorization_bypass", "cross-account-bola")]}
        package["packages"][0]["evidence"]["evidence_artifact"] = (
            "Authorization: Bearer supersecret https://app.example.test/item?id=123&token=secret"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps(package))
            env={"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}
            with patch("hunter350.evidence_pipeline.send_detailed_report") as send, patch.dict("os.environ",env):
                process_evidence_package(str(p))
            body=send.call_args.args[0]
            self.assertNotIn("supersecret", body)
            self.assertNotIn("token=secret", body)
            self.assertNotIn("id=123", body)
            self.assertIn("[REDACTED]", body)

if __name__=="__main__": unittest.main()
