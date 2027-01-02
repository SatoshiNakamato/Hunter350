import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import engineering_agent as agent
from hunter350 import self_maintenance


class EngineeringAgentTests(unittest.TestCase):
    def test_json_response_accepts_plain_json_and_fenced_json(self):
        self.assertEqual(agent._json_response('{"files": []}'), {"files": []})
        self.assertEqual(agent._json_response('```json\n{"files": []}\n```'), {"files": []})

    def test_json_response_rejects_non_object(self):
        with self.assertRaises(agent.EngineeringError):
            agent._json_response('["not", "an object"]')

    def test_allowed_path_accepts_ai_writable_source_and_docs(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES

        for name in sorted(AI_WRITABLE_MODULES):
            with self.subTest(name=name):
                self.assertEqual(agent._allowed_path("hunter350/" + name).name, name)
        self.assertEqual(agent._allowed_path("docs/new-note.md").name, "new-note.md")
        self.assertEqual(agent._allowed_path("research/new-note.json").name, "new-note.json")
        self.assertEqual(agent._allowed_path("research/payloads/xss.txt").name, "xss.txt")

    def test_allowed_path_rejects_unclassified_modules(self):
        # Modules in neither set (including not-yet-created ones) fail closed
        # in the engineering route even though they are not on the denylist.
        for name in ("hunter350/unclassified_new_module.py", "hunter350/future_adapter.py"):
            with self.subTest(name=name), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(name)

    def test_allowed_path_rejects_protected_and_outside_paths(self):
        for path in (
            "hunter350/scope.py",
            "hunter350/ai_analysis.py",
            "hunter350/public_research.py",
            "hunter350/engineering_agent.py",
            "hunter350/worker.py",
            "hunter350/resource_guard.py",
            "hunter350/rate_policy.py",
            "../outside.py",
            ".github/workflows/unsafe.yml",
            "requirements.txt",
            "tests/unsafe.py",
        ):
            with self.subTest(path=path), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(path)

    def test_ai_agents_cannot_create_or_modify_tests(self):
        with self.assertRaises(agent.EngineeringError):
            agent._allowed_path("tests/test_generated.py")
        with self.assertRaises(self_maintenance.MaintenanceError):
            self_maintenance.allowed_change("tests/test_generated.py", "create")

    def test_ai_agents_cannot_modify_live_execution_or_authorization_adapters(self):
        protected = (
            "heavy_executor.py", "upstream_tools.py", "registration_discovery.py",
            "hackerone.py", "research_tips.py", "external_skills.py",
            "poc_intelligence.py", "payload_catalog.py",
            "__init__.py", "__main__.py", "surface.py", "validation.py",
            "validation_engine.py", "validators.py", "vulnerability_chaining.py",
            "poc_report.py", "secret_impact.py", "operations.py",
            "adaptive_research.py", "research_intelligence.py", "correlation.py",
        )
        for name in protected:
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_self_modification_paths_share_the_canonical_protected_module_set(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        self.assertEqual(agent.PROTECTED_NAMES, PROTECTED_MODULES)
        self.assertEqual(self_maintenance.PROTECTED, PROTECTED_MODULES)
        self.assertEqual(agent.AI_WRITABLE_NAMES, AI_WRITABLE_MODULES)
        self.assertEqual(self_maintenance.AI_WRITABLE, AI_WRITABLE_MODULES)
        for name in ("self_evolution.py", "protected_modules.py", "scope.py",
                     "research_memory.py", "state_repository.py", "skill_execution.py"):
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_provenance_and_log_correlation_boundaries_are_protected(self):
        for name in ("deployment_provenance.py", "log_context.py"):
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_every_runtime_module_is_explicitly_classified(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        runtime = {path.name for path in Path("hunter350").glob("*.py")}
        self.assertEqual(runtime & PROTECTED_MODULES & AI_WRITABLE_MODULES, set())
        # Adding a module under hunter350/ must fail this integrity check until
        # a maintainer explicitly classifies it as protected or AI-writable.
        self.assertEqual(runtime - PROTECTED_MODULES, AI_WRITABLE_MODULES)

    def test_both_self_modification_routes_enforce_the_same_classification(self):
        from hunter350.protected_modules import AI_WRITABLE_MODULES, PROTECTED_MODULES

        # Writable: accepted by both routes (update of an existing module).
        for name in sorted(AI_WRITABLE_MODULES):
            with self.subTest(name=name):
                self.assertEqual(agent._allowed_path("hunter350/" + name).name, name)
                self.assertEqual(
                    self_maintenance.allowed_change("hunter350/" + name, "update").name,
                    name,
                )
        # Protected: rejected by both routes.
        for name in ("scope.py", "worker.py", "deployment_provenance.py"):
            self.assertIn(name, PROTECTED_MODULES)
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")
        # Unclassified: rejected by both routes for update and create alike.
        for name in ("unclassified_new_module.py", "future_adapter.py"):
            self.assertNotIn(name, PROTECTED_MODULES)
            self.assertNotIn(name, AI_WRITABLE_MODULES)
            with self.subTest(name=name):
                with self.assertRaises(agent.EngineeringError):
                    agent._allowed_path("hunter350/" + name)
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "update")
                with self.assertRaises(self_maintenance.MaintenanceError):
                    self_maintenance.allowed_change("hunter350/" + name, "create")

    def test_self_modification_create_paths_enforce_allowlist_in_isolated_root(self):
        # In an empty tree, creating an explicitly writable module is allowed
        # while creating an unclassified or protected module is rejected.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hunter350").mkdir()
            with patch.object(agent, "ROOT", root), patch.object(self_maintenance, "ROOT", root):
                self.assertEqual(
                    agent._allowed_path("hunter350/lead_research.py").name,
                    "lead_research.py",
                )
                self.assertEqual(
                    self_maintenance.allowed_change("hunter350/lead_research.py", "create").name,
                    "lead_research.py",
                )
                for name in ("unclassified_new_module.py", "scope.py"):
                    with self.subTest(name=name):
                        with self.assertRaises(agent.EngineeringError):
                            agent._allowed_path("hunter350/" + name)
                        with self.assertRaises(self_maintenance.MaintenanceError):
                            self_maintenance.allowed_change("hunter350/" + name, "create")

    def test_self_maintenance_cannot_modify_engineering_or_resource_controls(self):
        for name in ("engineering_agent.py", "resource_guard.py", "rate_policy.py",
                     "github_state_store.py", "remote_job_coordinator.py"):
            with self.subTest(name=name), self.assertRaises(self_maintenance.MaintenanceError):
                self_maintenance.allowed_change("hunter350/" + name, "update")

    def test_generated_tests_reject_network_and_process_execution(self):
        agent._validate_generated_test("import unittest\nclass T(unittest.TestCase):\n    pass\n")
        for source in ("import socket", "import subprocess", "import urllib.request", "eval(1 + 1)", "import os\nos.system('id')"):
            with self.subTest(source=source), self.assertRaises(agent.EngineeringError):
                agent._validate_generated_test(source)

    def test_task_combines_owner_issue_title_and_body(self):
        with patch.dict(os.environ, {
            "HUNTER350_ENGINEERING_TASK": "Fix the queue",
            "HUNTER350_ENGINEERING_ISSUE_BODY": "It currently stalls.",
        }):
            task = agent._task()
        self.assertIn("Fix the queue", task)
        self.assertIn("It currently stalls.", task)

    def _write_fixture_register(self, root: Path, text: str) -> None:
        docs = root / "docs"
        docs.mkdir(parents=True, exist_ok=True)
        (docs / "roadmap.md").write_text(text, encoding="utf-8")

    def _write_open_prs(self, root: Path, pull_requests: list[dict]) -> str:
        path = root / "open-prs.json"
        path.write_text(json.dumps(pull_requests), encoding="utf-8")
        return str(path)

    def test_blank_task_rejected_while_critical_register_blocker_open(self):
        register = """# Roadmap

## Problem register

### PRB-001 — Publication gate

- Blocker: critical (publication-safety/backup-integrity)
- Closure states: `CODE-COMPLETE` yes; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write_fixture_register(root, register)
            with patch.object(agent, "ROOT", root), patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(agent.EngineeringError, "Blank engineering task rejected.*PRB-001"):
                    agent._task()

    def test_explicit_independent_safe_task_proceeds_despite_critical_blocker(self):
        register = """# Roadmap

## Problem register

### PRB-001 — Publication gate

- Blocker: critical (publication-safety/backup-integrity)
- Closure states: `CODE-COMPLETE` yes; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write_fixture_register(root, register)
            env = {"HUNTER350_ENGINEERING_TASK": "Improve lead-research wording without touching publication safeguards."}
            with patch.object(agent, "ROOT", root), patch.dict(os.environ, env, clear=True):
                task = agent._task()
        self.assertIn("Improve lead-research wording", task)
        self.assertIn("Critical blockers", task)
        self.assertIn("PRB-001", task)
        self.assertIn("not live Northflank verification", task)

    def test_blank_task_prioritizes_register_and_skips_open_pr_overlap(self):
        register = """# Roadmap

## Problem register

### PRB-002 — Operational issue

- Blocker: operational
- Closure states: `CODE-COMPLETE` no; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.

### PRB-003 — Independent issue

- Blocker: none.
- Closure states: `CODE-COMPLETE` no; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
"""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write_fixture_register(root, register)
            open_prs = self._write_open_prs(root, [
                {"number": 123, "title": "Handle PRB-002", "body": "", "headRefName": "fix-prb-002", "files": []}
            ])
            with patch.object(agent, "ROOT", root), patch.dict(
                os.environ, {"HUNTER350_OPEN_PRS_PATH": open_prs}, clear=True
            ):
                task = agent._task()
        self.assertIn("Selected register entry: PRB-003", task)
        self.assertNotIn("highest-impact real engineering gap", task)

    def test_explicit_task_overlapping_open_pr_is_rejected(self):
        register = """# Roadmap

## Problem register

### PRB-002 — Operational issue

- Blocker: operational
- Closure states: `CODE-COMPLETE` no; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
"""
        cases = [
            (
                "Fix PRB-002 now.",
                [{"number": 123, "title": "Handle PRB-002", "body": "", "headRefName": "fix", "files": []}],
            ),
            (
                "Edit hunter350/lead_research.py.",
                [{"number": 124, "title": "Other work", "body": "", "headRefName": "other", "files": ["hunter350/lead_research.py"]}],
            ),
        ]
        for task_text, prs in cases:
            with self.subTest(task=task_text), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self._write_fixture_register(root, register)
                open_prs = self._write_open_prs(root, prs)
                env = {
                    "HUNTER350_ENGINEERING_TASK": task_text,
                    "HUNTER350_OPEN_PRS_PATH": open_prs,
                }
                with patch.object(agent, "ROOT", root), patch.dict(os.environ, env, clear=True):
                    with self.assertRaisesRegex(agent.EngineeringError, "already handles this task|competing implementation"):
                        agent._task()

    def test_proposed_file_overlap_with_open_pr_is_rejected(self):
        with self.assertRaisesRegex(agent.EngineeringError, "overlap open PR #9"):
            agent._validate_no_open_pr_file_overlap(
                ["docs/roadmap.md"],
                [{"number": 9, "files": ["docs/roadmap.md"]}],
            )

    def test_field_evidence_claims_require_complete_fresh_evidence(self):
        revision = "0123456789abcdef0123456789abcdef01234567"
        now = agent._utcnow().isoformat()
        complete = f"""PRB-004 is OPERATIONALLY-CLOSED.
Observed facts: startup identity verified at the expected revision.
Hypotheses: none outstanding.
Unknowns: whether later cycles remain green.
Timestamp: {now}
Revision: {revision}
boot_id: boot-test-123
startup identity: worker_startup_identity=VERIFIED"""
        agent._validate_field_evidence_claims(complete)
        with self.assertRaisesRegex(agent.EngineeringError, "observed facts.*boot_id|boot_id"):
            agent._validate_field_evidence_claims("PRB-004 is OPERATIONALLY-CLOSED.")
        stale = complete.replace(now, "2020-01-01T00:00:00Z")
        with self.assertRaisesRegex(agent.EngineeringError, "stale"):
            agent._validate_field_evidence_claims(stale)

    def test_task_labels_missing_field_evidence_without_inventing_it(self):
        register = """# Roadmap

## Problem register

### PRB-006 — Intake quality

- Blocker: operational
- Closure states: `CODE-COMPLETE` no; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
"""
        supplied = """Field report:
Observed facts: two cycles appeared duplicated in the viewer.
Hypotheses: viewer overlap caused the appearance.
Unknowns: exact revision and boot_id were not captured."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write_fixture_register(root, register)
            with patch.object(agent, "ROOT", root), patch.dict(
                os.environ, {"HUNTER350_ENGINEERING_TASK": supplied}, clear=True
            ):
                task = agent._task()
        self.assertIn("timestamp: not supplied", task)
        self.assertIn("exact revision: not supplied", task)
        self.assertIn("boot_id: not supplied", task)
        self.assertIn("not live Northflank verification", task)

    def test_register_update_guard_preserves_operator_controlled_fields(self):
        current = """# Roadmap

## Problem register

### PRB-001 — Publication gate

- Blocker: critical (publication-safety/backup-integrity)
- Closure states: `CODE-COMPLETE` yes; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
- Observed facts: expired writer gate at generation 12458.
"""
        evidence_only = current + "- Evidence: operator supplied a bounded diagnostic line.\n"
        agent._validate_register_update(current, evidence_only)
        changes = {
            "blocker": current.replace("Blocker: critical", "Blocker: none"),
            "deployment": current.replace("`DEPLOYED-VERIFIED` no", "`DEPLOYED-VERIFIED` yes"),
            "operational": current.replace("`OPERATIONALLY-CLOSED` no", "`OPERATIONALLY-CLOSED` yes"),
            "field": current.replace("`REQUIRED`", "`NOT APPLICABLE`"),
            "removed entry": current.split("### PRB-001")[0],
        }
        for label, proposed in changes.items():
            with self.subTest(label=label), self.assertRaises(agent.EngineeringError):
                agent._validate_register_update(current, proposed)

    def _current_register_text(self) -> str:
        return """# Roadmap

## Problem register

### PRB-001 — Publication gate

- Blocker: critical (publication-safety/backup-integrity)
- Closure states: `CODE-COMPLETE` yes; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
- Observed facts: expired writer gate at generation 12458.
"""

    def _run_propose_with_files(self, root: Path, files: list[dict], open_prs=None):
        metadata_path = root / "metadata.json"
        env = {}
        if open_prs is not None:
            env["HUNTER350_OPEN_PRS_PATH"] = self._write_open_prs(root, open_prs)
        proposal = {
            "summary": "canonical path guard test",
            "files": files,
            "tests_to_run": [],
            "risks": [],
            "expected_behavior": "",
        }
        with patch.object(agent, "ROOT", root), patch.object(agent, "METADATA", metadata_path), patch.object(agent, "_task", return_value="task"), patch.object(agent, "_repository_context", return_value="context"), patch("hunter350.public_research.search_public_research", return_value=[]), patch.object(agent, "_propose_provider_call", return_value=(proposal, "test")), patch.dict(os.environ, env, clear=True):
            result = agent.propose()
        return result, json.loads(metadata_path.read_text(encoding="utf-8"))

    def test_canonical_paths_reject_equivalent_and_invalid_spellings(self):
        self.assertEqual(agent._canonical_relative_path("docs//roadmap.md"), "docs/roadmap.md")
        self.assertEqual(agent._allowed_path("docs/roadmap.md").name, "roadmap.md")
        equivalent = [
            "docs//roadmap.md",
            "./docs/roadmap.md",
            "docs/./roadmap.md",
            "docs/roadmap.md/",
            "hunter350//lead_research.py",
        ]
        for path in equivalent:
            with self.subTest(path=path), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(path)
        invalid = [
            "/docs/roadmap.md",
            "docs/../docs/roadmap.md",
            "../outside.md",
            "C:/docs/roadmap.md",
            "docs" + chr(92) + "roadmap.md",
        ]
        for path in invalid:
            with self.subTest(path=path), self.assertRaises(agent.EngineeringError):
                agent._allowed_path(path)
            with self.subTest(path=path, canonical=True), self.assertRaises(agent.EngineeringError):
                agent._canonical_relative_path(path)
        self.assertEqual(agent._canonical_path_set(["docs//roadmap.md"]), {"docs/roadmap.md"})
        for values in (
            ["/docs/roadmap.md"],
            ["docs/../docs/roadmap.md"],
            [123],
            "docs/roadmap.md",
            None,
        ):
            with self.subTest(values=values), self.assertRaises(agent.EngineeringError):
                agent._canonical_path_set(values)

    def test_equivalent_spellings_do_not_bypass_open_pr_overlap(self):
        pull_requests = [
            {"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": ["docs/roadmap.md"]}
        ]
        with self.assertRaisesRegex(agent.EngineeringError, "overlap open PR #9"):
            agent._validate_no_open_pr_file_overlap(["docs//roadmap.md"], pull_requests)
        matches = agent._matching_open_prs("Edit docs//roadmap.md", pull_requests)
        self.assertEqual([item["number"] for item in matches], [9])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = self._write_open_prs(root, [
                {"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": ["docs//roadmap.md"]}
            ])
            loaded = agent._open_pull_requests(path)
        self.assertEqual(loaded[0]["files"], ["docs/roadmap.md"])
        with self.assertRaises(agent.EngineeringError):
            agent._validate_no_open_pr_file_overlap(["docs/../docs/roadmap.md"], pull_requests)
        with self.assertRaises(agent.EngineeringError):
            agent._matching_open_prs("Edit docs/../docs/roadmap.md", pull_requests)
        malformed_files = [
            [123],
            [None],
            [{"path": 123}],
            [{}],
            "docs/roadmap.md",
            {"path": "docs/roadmap.md"},
        ]
        for files in malformed_files:
            with self.subTest(files=files), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = self._write_open_prs(root, [
                    {"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": files}
                ])
                with self.assertRaises(agent.EngineeringError):
                    agent._open_pull_requests(path)

    def test_open_pull_requests_require_explicit_files_and_valid_wrapper(self):
        valid_record = {
            "number": 9,
            "title": "Roadmap work",
            "body": "",
            "headRefName": "work",
            "files": [],
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            loaded = agent._open_pull_requests(self._write_open_prs(root, [valid_record]))
        self.assertEqual(loaded[0]["files"], [])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "open-prs.json"
            path.write_text(json.dumps({"pullRequests": [valid_record]}), encoding="utf-8")
            loaded = agent._open_pull_requests(path)
        self.assertEqual(loaded[0]["files"], [])
        malformed_records = [
            {"number": 9, "title": "Missing files"},
            {**valid_record, "files": None},
            {**valid_record, "files": "docs/roadmap.md"},
        ]
        for record in malformed_records:
            with self.subTest(record=record), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = self._write_open_prs(root, [record])
                with self.assertRaises(agent.EngineeringError):
                    agent._open_pull_requests(path)
        malformed_payloads = [
            {},
            {"pullRequests": None},
            {"items": None},
            {"pullRequests": {}},
            {"items": "docs/roadmap.md"},
            {"unexpected": []},
            {"pullRequests": [], "items": []},
        ]
        for payload in malformed_payloads:
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = root / "open-prs.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(agent.EngineeringError):
                    agent._open_pull_requests(path)

    def test_open_pull_requests_require_positive_integer_pr_number(self):
        valid_record = {
            "number": 9,
            "title": "Roadmap work",
            "body": "",
            "headRefName": "work",
            "files": [],
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            loaded = agent._open_pull_requests(self._write_open_prs(root, [valid_record]))
        self.assertEqual(loaded[0]["number"], 9)
        malformed_records = [
            {"files": []},
            {key: value for key, value in valid_record.items() if key != "number"},
            {**valid_record, "number": None},
            {**valid_record, "number": "9"},
            {**valid_record, "number": True},
            {**valid_record, "number": False},
            {**valid_record, "number": 0},
            {**valid_record, "number": -1},
        ]
        for record in malformed_records:
            with self.subTest(record=record), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                path = self._write_open_prs(root, [record])
                with self.assertRaisesRegex(agent.EngineeringError, "malformed PR number"):
                    agent._open_pull_requests(path)

    def test_proposal_validation_enforces_canonical_path_guards(self):
        current = self._current_register_text()
        unauthorized = current.replace("`DEPLOYED-VERIFIED` no", "`DEPLOYED-VERIFIED` yes")
        evidence_only = current + "- Evidence: operator supplied a bounded diagnostic line.\n"
        open_prs = [
            {"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": ["docs/roadmap.md"]}
        ]
        cases = [
            ("register guard", [{"path": "docs//roadmap.md", "content": unauthorized}], None),
            ("open-PR overlap", [{"path": "docs//roadmap.md", "content": evidence_only}], open_prs),
            (
                "duplicate equivalent path",
                [
                    {"path": "docs/roadmap.md", "content": evidence_only},
                    {"path": "docs//roadmap.md", "content": evidence_only},
                ],
                None,
            ),
            (
                "invalid traversal path",
                [{"path": "docs/../docs/roadmap.md", "content": evidence_only}],
                None,
            ),
            (
                "malformed open-PR file entry",
                [{"path": "docs/roadmap.md", "content": evidence_only}],
                [{"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": [123]}],
            ),
        ]
        for label, files, prs in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self._write_fixture_register(root, current)
                result, metadata = self._run_propose_with_files(root, files, prs)
                roadmap = (root / "docs" / "roadmap.md").read_text(encoding="utf-8")
                self.assertEqual(result, 0)
                self.assertEqual(metadata["changes"], [])
                self.assertEqual(roadmap, current)

    def test_proposal_discarded_without_writing_files_when_open_pr_data_malformed(self):
        current = self._current_register_text()
        malformed_open_prs = [
            ("missing files field", [{"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work"}]),
            ("null files field", [{"number": 9, "title": "Roadmap work", "body": "", "headRefName": "work", "files": None}]),
            ("malformed wrapper", {"pullRequests": None}),
            ("missing PR number", [{"title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
            ("null PR number", [{"number": None, "title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
            ("string PR number", [{"number": "9", "title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
            ("boolean PR number", [{"number": True, "title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
            ("zero PR number", [{"number": 0, "title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
            ("negative PR number", [{"number": -1, "title": "Roadmap work", "body": "", "headRefName": "work", "files": []}]),
        ]
        for label, prs in malformed_open_prs:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self._write_fixture_register(root, current)
                proposed = [{"path": "docs/proposal-note.md", "content": "Operator context note.\n"}]
                result, metadata = self._run_propose_with_files(root, proposed, prs)
                self.assertEqual(result, 0)
                self.assertEqual(metadata["changes"], [])
                self.assertFalse(metadata["validated"])
                self.assertFalse((root / "docs" / "proposal-note.md").exists())
                self.assertEqual((root / "docs" / "roadmap.md").read_text(encoding="utf-8"), current)

    def test_proposal_validation_is_atomic_when_later_entry_invalid(self):
        current = self._current_register_text()
        valid_first = {"path": "research/atomic-proposal/note.md", "content": "Operator context note.\n"}
        cases = [
            ("non-object entry", [valid_first, "not-an-object"]),
            (
                "traversal path",
                [valid_first, {"path": "docs/../docs/proposal-note.md", "content": "Later entry.\n"}],
            ),
            (
                "invalid content",
                [valid_first, {"path": "docs/proposal-note.md", "content": None}],
            ),
            (
                "oversized content",
                [valid_first, {"path": "docs/proposal-note.md", "content": "x" * (agent.MAX_FILE + 1)}],
            ),
        ]
        for label, proposal_files in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self._write_fixture_register(root, current)
                result, metadata = self._run_propose_with_files(root, proposal_files)
                self.assertEqual(result, 0)
                self.assertEqual(metadata["changes"], [])
                self.assertFalse(metadata["validated"])
                self.assertFalse((root / "research" / "atomic-proposal").exists())
                self.assertFalse((root / "research" / "atomic-proposal" / "note.md").exists())
                self.assertFalse((root / "docs" / "proposal-note.md").exists())
                self.assertEqual((root / "docs" / "roadmap.md").read_text(encoding="utf-8"), current)

    def test_provider_defaults_to_freepi_deepseek_model(self):
        with patch.dict(os.environ, {"FREEPI_MODEL": "deepseek-v4.1-flash"}, clear=True), patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-key", "deepseek-v4.1-flash")], "freepi")) as configured, \
                 patch("hunter350.ai_analysis._provider_available", return_value=True), \
                 patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=("proposal", 1, {})), \
                 patch("hunter350.ai_analysis._clear_provider_failure"):
            response, provider = agent._provider_call("test prompt")
        self.assertEqual(response, "proposal")
        self.assertEqual(provider, "freepi")
        configured.assert_called_once_with(None, "deepseek-v4.1-flash", None, None)

    def test_provider_failure_records_key_and_redacts_error(self):
        secret = "provider-secret-value-123"
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", secret, "test-model")], "freepi")), \
                 patch("hunter350.ai_analysis._provider_available", return_value=True), \
                 patch("hunter350.ai_analysis._call_provider_with_retry",
                       side_effect=RuntimeError("failed with " + secret)), \
                 patch("hunter350.ai_analysis._record_provider_failure") as record, \
                 self.assertRaises(agent.EngineeringError) as caught:
            agent._provider_call("test prompt")
        self.assertEqual(record.call_args.args[0], "freepi")
        self.assertEqual(record.call_args.kwargs["key"], secret)
        self.assertEqual(record.call_args.kwargs["model"], "test-model")
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("[REDACTED]", str(caught.exception))

    def test_provider_context_redacts_common_credentials(self):
        source = "GEMINI_API_KEY=example-secret-value\nAuthorization: Bearer abc.def.ghi\nsk-abcdefghijklmnopqrstuvwxyz123456"
        redacted = agent._redact_context(source)
        self.assertNotIn("example-secret-value", redacted)
        self.assertNotIn("abc.def.ghi", redacted)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz123456", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_git_diff_export_includes_new_untracked_proposal_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Hunter350 Test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "hunter350-test@example.invalid"], cwd=root, check=True)
            (root / "tracked.md").write_text("baseline\\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.md"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "baseline"], cwd=root, check=True)

            (root / "new-proposal.md").write_text("new proposal\\n", encoding="utf-8")
            status = subprocess.run(
                ["git", "status", "--porcelain", "--untracked-files=all"],
                cwd=root, check=True, text=True, capture_output=True,
            ).stdout
            self.assertIn("new-proposal.md", status)
            subprocess.run(["git", "add", "-N", "--", "."], cwd=root, check=True)
            patch = subprocess.run(
                ["git", "diff", "--binary", "HEAD"],
                cwd=root, check=True, text=True, capture_output=True,
            ).stdout
            self.assertIn("new-proposal.md", patch)
            self.assertIn("new proposal", patch)

    def test_engineering_workflow_has_read_only_token_and_no_automatic_publication(self):
        from pathlib import Path
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github" / "workflows" / "autonomous-engineering.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("permissions:\n  contents: read\n  pull-requests: read", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("pull-requests: write", workflow)
        self.assertEqual(workflow.count("GH_TOKEN:"), 1)
        self.assertIn("gh pr list --state open", workflow)
        self.assertIn("HUNTER350_OPEN_PRS_PATH:", workflow)
        self.assertIn("rejected while a critical blocker is open", workflow)
        self.assertNotIn("engineering_agent publish", workflow)
        self.assertIn("actions/upload-artifact@", workflow)
        self.assertIn("steps.export.outputs.has_proposal == 'true'", workflow)
        self.assertIn("No proposal changes were produced", workflow)
        self.assertIn("git status --porcelain --untracked-files=all", workflow)
        self.assertIn("git add -N -- .", workflow)

    def test_provider_smoke_workflow_uses_only_freepi_and_python_312(self):
        from pathlib import Path
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github" / "workflows" / "ai-provider-smoke-test.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("FREEPI_API_KEY", workflow)
        self.assertNotIn("FREEAI", workflow)
        self.assertIn('python-version: "3.12"', workflow)

    def test_self_maintenance_command_environment_never_receives_github_tokens(self):
        with patch.dict(os.environ, {
            "GH_TOKEN": "github-secret",
            "GITHUB_TOKEN": "github-secret-2",
            "FREEPI_API_KEY": "provider-secret",
            "SMTP_USER": "smtp-user",
            "SMTP_HOST": "smtp.example.invalid",
            "HTTP_PROXY": "http://proxy.example.invalid",
        }, clear=False), patch("hunter350.self_maintenance.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            run.return_value.stderr = ""
            self_maintenance._run(["python", "--version"])
        child_env = run.call_args.kwargs["env"]
        self.assertNotIn("GH_TOKEN", child_env)
        self.assertNotIn("GITHUB_TOKEN", child_env)
        self.assertNotIn("FREEPI_API_KEY", child_env)
        self.assertNotIn("SMTP_USER", child_env)
        self.assertNotIn("SMTP_HOST", child_env)
        self.assertNotIn("HTTP_PROXY", child_env)

    def test_command_environment_strips_provider_and_github_secrets(self):
        with patch.dict(os.environ, {
            "GROQ_API_KEY": "do-not-leak",
            "GH_TOKEN": "github-secret",
            "GITHUB_TOKEN": "github-secret-2",
            "SMTP_USER": "smtp-user",
            "SMTP_HOST": "smtp.example.invalid",
            "HTTP_PROXY": "http://proxy.example.invalid",
        }, clear=False), patch("hunter350.engineering_agent.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            run.return_value.stderr = ""
            agent._run(["python", "--version"])
        child_env = run.call_args.kwargs["env"]
        self.assertNotIn("GROQ_API_KEY", child_env)
        self.assertNotIn("GH_TOKEN", child_env)
        self.assertNotIn("GITHUB_TOKEN", child_env)


if __name__ == "__main__":
    unittest.main()


class PublicationDisabledTests(unittest.TestCase):
    def test_engineering_agent_cannot_push_or_open_pull_requests(self):
        with self.assertRaisesRegex(agent.EngineeringError, "publication is disabled"):
            agent.publish()

    def test_self_maintenance_cannot_push_or_open_pull_requests(self):
        with self.assertRaisesRegex(self_maintenance.MaintenanceError, "publication is disabled"):
            self_maintenance.publish()

    def test_cli_does_not_offer_publish_mode(self):
        with patch("sys.argv", ["engineering_agent.py", "publish"]), self.assertRaisesRegex(agent.EngineeringError, "Unknown command"):
            agent.main()

