"""Scope revocation during a Nuclei run must fail closed."""
import hashlib
import os
import unittest
from unittest.mock import patch

from hunter350.nuclei_runner import _scope_snapshot_matches
from hunter350.scope import ScopedAsset


class NucleiScopeRevocationTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.program = {"handle": "sample-program", "policy": "automated security testing is permitted", "research_eligible": True}
        self.asset = ScopedAsset(
            identifier="https://example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="scope-a",
            program_handle="sample-program",
        )
        self.page = [{"url": "https://example.com/api", "scope_reference": "scope-a"}]
        material = "|".join((
            self.asset.scope_reference, self.asset.asset_type, self.asset.identifier,
            self.asset.instruction, str(self.asset.eligible_for_submission),
            str(self.asset.eligible_for_bounty),
        ))
        self.digest = hashlib.sha256(material.encode("utf-8")).hexdigest()

    def test_current_scope_and_policy_allow_scan_to_continue(self):
        with patch("hunter350.program_library.fetch_program_details", return_value=self.program), \
             patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._safe_targets",
                   return_value=(self.page, [self.asset])):
            self.assertTrue(_scope_snapshot_matches(self.program, self.page, self.digest))

    def test_scope_revocation_stops_scan(self):
        with patch("hunter350.program_library.fetch_program_details", return_value=self.program), \
             patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._safe_targets", return_value=([], [])):
            self.assertFalse(_scope_snapshot_matches(self.program, self.page, self.digest))

    def test_policy_revocation_stops_scan(self):
        with patch("hunter350.program_library.fetch_program_details",
                   return_value=dict(self.program, policy="manual testing only")), \
             patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_BLOCKED"), \
             patch("hunter350.nuclei_runner._safe_targets",
                   return_value=(self.page, [self.asset])):
            self.assertFalse(_scope_snapshot_matches(self.program, self.page, self.digest))

    def test_global_approval_toggle_does_not_replace_live_scope_revalidation(self):
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.program_library.fetch_program_details", return_value=self.program) as details, \
             patch("hunter350.nuclei_runner.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._safe_targets",
                   return_value=(self.page, [self.asset])):
            self.assertTrue(_scope_snapshot_matches(self.program, self.page, self.digest))
            details.assert_called_once_with("sample-program")

    def test_scope_api_error_stops_scan(self):
        with patch("hunter350.program_library.fetch_program_details", side_effect=RuntimeError("unavailable")):
            self.assertFalse(_scope_snapshot_matches(self.program, self.page, self.digest))


    def test_revocation_after_template_preflight_blocks_nuclei_launch(self):
        import tempfile
        from pathlib import Path

        from hunter350.nuclei_runner import run_nuclei_batch

        with tempfile.TemporaryDirectory() as home:
            template_root = Path(home) / "templates"
            template_root.mkdir()
            with patch.dict(os.environ, {
                "HOME": home,
                "HUNTER350_AUTOMATION_APPROVED": "true",
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_TEMPLATE_DIR": str(template_root),
            }):
                with patch("hunter350.nuclei_runner._safe_targets",
                           return_value=(self.page, [self.asset])), \
                     patch("hunter350.nuclei_runner.nuclei_template_fingerprint",
                           return_value={"status": "READY", "digest": "template-digest",
                                         "template_update": {"status": "CURRENT"}}), \
                     patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                     patch("hunter350.nuclei_runner._prepare_scope_safe_templates", side_effect=lambda source, destination, **kwargs: (Path(destination).mkdir(parents=True, exist_ok=True) or 1)), \
                     patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                     patch("hunter350.nuclei_runner._scope_snapshot_matches", return_value=False), \
                     patch("hunter350.nuclei_runner.subprocess.Popen") as popen:
                    result = run_nuclei_batch(self.program, self.page)

        self.assertEqual(result["status"], "NUCLEI_SCOPE_CHANGED_BEFORE_LAUNCH")
        self.assertFalse(result["coverage_complete"])
        popen.assert_not_called()

if __name__ == "__main__":
    unittest.main()
