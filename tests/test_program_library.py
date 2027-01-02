"""Tests for operator-managed program policy and scope folders."""
import json
import tempfile
import unittest
from pathlib import Path

from hunter350.program_library import ProgramLibraryError, load_program, load_programs
from hunter350.scope import observation_targets, scope_asset_from_api


class ProgramLibraryTests(unittest.TestCase):
    def _program(self, root, *, enabled=True, policy="Automated testing is explicitly permitted.", program_id="demo"):
        folder = Path(root) / program_id
        folder.mkdir()
        (folder / "program.json").write_text(json.dumps({
            "schema_version": 1, "program_id": program_id, "name": "Demo Program",
            "program_url": "https://example.com/security", "enabled": enabled,
            "policy_file": "policy.md", "scope_file": "scope.json", "request_user_agent": "DemoResearcher/1.0",
        }), encoding="utf-8")
        (folder / "policy.md").write_text(policy, encoding="utf-8")
        (folder / "scope.json").write_text(json.dumps([{
            "asset_type": "DOMAIN", "asset_identifier": "example.com",
            "reference": "demo-domain", "eligible_for_submission": True,
            "eligible_for_bounty": False, "instruction": "Read-only testing only.",
        }]), encoding="utf-8")
        return folder

    def test_loads_enabled_program_and_normalizes_scope(self):
        with tempfile.TemporaryDirectory() as root:
            self._program(root)
            rows = load_programs(Path(root))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["discovery_source"], "manual_program_library")
        self.assertEqual(rows[0]["policy"], "Automated testing is explicitly permitted.")
        self.assertEqual(rows[0]["request_user_agent"], "DemoResearcher/1.0")
        self.assertEqual(rows[0]["_scope"][0]["attributes"]["asset_identifier"], "example.com")

    def test_operator_activity_override_is_rejected_for_every_program(self):
        # The former hCaptcha-only operator supplement is obsolete now
        # that that program has been removed from the library. No manifest
        # may broaden a published policy — for example Liquid Web's
        # scanner-only permission — via operator_authorized_activities.
        for program_id in ("demo", "hcaptcha", "liquid-web"):
            with self.subTest(program_id=program_id), \
                    tempfile.TemporaryDirectory() as root:
                folder = self._program(root, program_id=program_id)
                manifest_path = folder / "program.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["operator_authorized_activities"] = [
                    "scanner", "browser_automation", "active_validation",
                ]
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaisesRegex(ProgramLibraryError, "not supported"):
                    load_program(program_id, Path(root))

    def test_operator_activity_override_rejects_unknown_activities(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root, program_id="demo")
            manifest_path = folder / "program.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["operator_authorized_activities"] = ["email_hcaptcha"]
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ProgramLibraryError, "not supported"):
                load_program("demo", Path(root))

    def test_empty_operator_activity_override_loads_without_supplement(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            manifest_path = folder / "program.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["operator_authorized_activities"] = []
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            program = load_program("demo", Path(root))
        self.assertEqual(program["operator_authorized_activities"], [])
        self.assertEqual(program["policy"], program["policy_text"])

    def test_liquid_web_program_loads_exact_published_scope(self):
        program = load_program("liquid-web")
        self.assertEqual(program["handle"], "liquid-web")
        self.assertTrue(program["research_eligible"])
        self.assertEqual(program["operator_authorized_activities"], [])
        rows = program["_scope"]
        self.assertEqual(len(rows), 28)
        identifiers = [row["attributes"]["asset_identifier"] for row in rows]
        self.assertEqual(len(set(identifiers)), 28)
        self.assertEqual(set(identifiers), {
            "liquidweb.com", "www.liquidweb.com", "api.liquidweb.com",
            "cart.liquidweb.com", "manage.liquidweb.com", "login.liquidweb.com",
            "ns.liquidweb.com", "ns1.liquidweb.com", "nexcess.net", "nexcess.com",
            "nocworx.nexcess.net", "order.nexcess.net", "portal.nexcess.net",
            "futurehosting.com", "my.futurehosting.com",
            "*.ithemes.liquidweb.com", "theeventscalendar.com",
            "promoter.theeventscalendar.com", "givewp.com", "wpbusinessreviews.com",
            "stellarwp.com", "iconicwp.com", "demos.iconicwp.com", "orderable.com",
            "my.orderable.com", "fluxcheckout.com", "learndash.com",
            "support.learndash.com",
        })
        asset_types = [row["attributes"]["asset_type"] for row in rows]
        self.assertEqual(asset_types.count("DOMAIN"), 27)
        self.assertEqual(asset_types.count("WILDCARD"), 1)
        self.assertEqual(
            [i for i in identifiers if i.startswith("*")],
            ["*.ithemes.liquidweb.com"],
        )
        # Every record parses through the scope parser; none is dropped,
        # and the single published wildcard is never expanded to hosts.
        for row in rows:
            asset = scope_asset_from_api(row, "liquid-web")
            self.assertIsNotNone(asset)
            self.assertEqual(asset.program_handle, "liquid-web")
        wildcard = scope_asset_from_api(
            rows[identifiers.index("*.ithemes.liquidweb.com")], "liquid-web")
        self.assertEqual(wildcard.asset_type, "WILDCARD")
        self.assertEqual(wildcard.identifier, "*.ithemes.liquidweb.com")
        self.assertEqual(observation_targets(wildcard), [])

    def test_disabled_template_is_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            self._program(root, enabled=False)
            self.assertEqual(load_programs(Path(root)), [])

    def test_missing_policy_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            (folder / "policy.md").unlink()
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_empty_scope_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            (folder / "scope.json").write_text("[]", encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_ineligible_asset_must_be_explicit(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            row = json.loads((folder / "scope.json").read_text())
            del row[0]["eligible_for_submission"]
            (folder / "scope.json").write_text(json.dumps(row), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_bounty_eligibility_must_be_explicit(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            row = json.loads((folder / "scope.json").read_text())
            del row[0]["eligible_for_bounty"]
            (folder / "scope.json").write_text(json.dumps(row), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_unknown_scope_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            row = json.loads((folder / "scope.json").read_text())
            row[0]["wildcard_guess"] = "*.example.com"
            (folder / "scope.json").write_text(json.dumps(row), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_duplicate_scope_references_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            row = json.loads((folder / "scope.json").read_text())[0]
            (folder / "scope.json").write_text(json.dumps([row, row]), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_github_public_code_scope_is_preserved_without_becoming_a_web_target(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            rows = json.loads((folder / "scope.json").read_text())
            rows.append({
                "asset_type": "GITHUB_ORG_PUBLIC_CODE",
                "asset_identifier": "hCaptcha",
                "reference": "hcaptcha-public-source-code",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "Public source code in the hCaptcha organization only.",
                "max_severity": "critical",
            })
            (folder / "scope.json").write_text(json.dumps(rows), encoding="utf-8")
            program = load_program("demo", Path(root))
        source_asset = scope_asset_from_api(program["_scope"][1], "demo")
        self.assertIsNotNone(source_asset)
        self.assertEqual(source_asset.asset_type, "GITHUB_ORG_PUBLIC_CODE")
        self.assertEqual(source_asset.identifier, "hCaptcha")
        self.assertEqual(observation_targets(source_asset), [])

    def test_github_public_code_scope_rejects_other_organizations(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            rows = json.loads((folder / "scope.json").read_text())
            rows[0]["asset_type"] = "GITHUB_ORG_PUBLIC_CODE"
            rows[0]["asset_identifier"] = "hCaptcha-fake"
            (folder / "scope.json").write_text(json.dumps(rows), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_unsupported_scope_asset_fails_entire_manifest(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            row = json.loads((folder / "scope.json").read_text())
            row[0]["asset_type"] = "OTHER"
            (folder / "scope.json").write_text(json.dumps(row), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))

    def test_policy_requiring_user_agent_fails_closed_when_not_configured(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root, policy="Include this User-Agent format in applicable requests.")
            manifest_path = folder / "program.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["request_user_agent"] = ""
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ProgramLibraryError, "requires a User-Agent"):
                load_program("demo", Path(root))

    def test_request_user_agent_rejects_header_control_characters(self):
        with tempfile.TemporaryDirectory() as root:
            folder = self._program(root)
            manifest_path = folder / "program.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["request_user_agent"] = "BadAgent\r\nInjected: yes"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(ProgramLibraryError):
                load_program("demo", Path(root))


if __name__ == "__main__":
    unittest.main()
