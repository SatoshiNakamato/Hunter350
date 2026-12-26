"""Template bucketing: bounded Nuclei memory with rotating full coverage."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.nuclei_runner import (
    _advance_template_bucket,
    _prepare_scope_safe_templates,
    _template_bucket_slot,
    _template_bucket_state,
)


class TemplateBucketTests(unittest.TestCase):
    def test_small_worker_defaults_to_32_template_buckets(self):
        with patch.dict(os.environ, {}, clear=True):
            from hunter350.nuclei_runner import _template_bucket_count
            self.assertEqual(_template_bucket_count(), 32)

    TEMPLATE = (
        "id: bucket-template-{index}\n"
        "info:\n  name: bucket check\n  severity: low\n"
        "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}\"\n"
    )

    def _template_tree(self, root: Path, count: int) -> Path:
        source = root / "nuclei-templates"
        source.mkdir(parents=True)
        for index in range(count):
            (source / f"template-{index:03d}.yaml").write_text(
                self.TEMPLATE.format(index=index), encoding="utf-8"
            )
        return source

    def test_bucket_slots_are_stable_and_covered_by_the_rotation(self):
        slots = {
            _template_bucket_slot(f"http/cve/{index}/a.yaml", 8)
            for index in range(200)
        }
        # Deterministic: the same path always maps to the same slot.
        self.assertEqual(
            _template_bucket_slot("http/cve/7/a.yaml", 8),
            _template_bucket_slot("http/cve/7/a.yaml", 8),
        )
        # With 200 distinct paths every slot is reachable, so the rotation
        # eventually covers the whole inventory.
        self.assertEqual(len(slots), 8)

    def test_staging_with_buckets_keeps_only_the_selected_slice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self._template_tree(root, 30)
            destination = root / "staged" / "scope-safe-templates"
            destination.mkdir(parents=True)
            stats: dict = {}
            accepted = _prepare_scope_safe_templates(
                source, destination, owned_oast=False, asset=None,
                diagnostics=stats, bucket_count=3, bucket_index=1,
            )
            self.assertLess(accepted, 30)
            self.assertGreater(accepted, 0)
            staged = {
                item.name for item in destination.rglob("*.yaml")
            }
            self.assertEqual(len(staged), accepted)
            for name in staged:
                # relative_to(source_root) is the bare file name here.
                self.assertEqual(_template_bucket_slot(name, 3), 1)
            self.assertEqual(
                stats["template_filter"]["template_bucket_not_selected"],
                30 - accepted,
            )
            # The same inputs stage exactly the same slice (determinism).
            second = root / "staged2" / "scope-safe-templates"
            second.mkdir(parents=True)
            second_stats: dict = {}
            _prepare_scope_safe_templates(
                source, second, owned_oast=False, asset=None,
                diagnostics=second_stats, bucket_count=3, bucket_index=1,
            )
            self.assertEqual(
                {item.name for item in second.rglob("*.yaml")}, staged,
            )

    def test_bucket_cursor_persists_and_rotates(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_base = Path(tmp)
            self.assertEqual(_template_bucket_state(state_base, 8), 0)
            self.assertEqual(_advance_template_bucket(state_base, 8), 1)
            self.assertEqual(_template_bucket_state(state_base, 8), 1)
            for _ in range(7):
                _advance_template_bucket(state_base, 8)
            self.assertEqual(_template_bucket_state(state_base, 8), 0)
            stored = json.loads(
                (state_base / "template-bucket.json").read_text(encoding="utf-8")
            )
            self.assertIn("index", stored)
            self.assertIn("updated_at", stored)

    def test_bucket_count_one_disables_bucketing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self._template_tree(root, 5)
            destination = root / "staged" / "scope-safe-templates"
            destination.mkdir(parents=True)
            stats: dict = {}
            accepted = _prepare_scope_safe_templates(
                source, destination, owned_oast=False, asset=None,
                diagnostics=stats, bucket_count=1, bucket_index=0,
            )
            self.assertEqual(accepted, 5)
            self.assertEqual(_template_bucket_state(root, 1), 0)
            self.assertEqual(_advance_template_bucket(root, 1), 0)
            self.assertFalse((root / "template-bucket.json").exists())


SAFE_TEMPLATE = "\n".join([
    "id: safe-template",
    "info:",
    "  name: Safe test template",
    "  author: Hunter350 tests",
    "  severity: info",
    "  tags: intrusive, xss",
    "http:",
    "  - method: GET",
    "    path:",
    '      - "{{BaseURL}}/"',
])


class StaleStageRestageTests(unittest.TestCase):
    """Staged trees from older deployments must restage into the current bucket."""

    def _run_batch(self, home: Path, templates: Path, program: dict,
                   targets: list, asset):
        from unittest.mock import patch as mock_patch

        from hunter350.nuclei_runner import run_nuclei_batch
        env = {
            "HOME": str(home),
            "HUNTER350_NUCLEI_TEMPLATE_DIR": str(templates),
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
            "HUNTER350_NUCLEI_RATE_LIMIT": "1",
            "HUNTER350_NUCLEI_PROCESS_TIMEOUT": "60",
        }
        with mock_patch.dict(os.environ, env, clear=False), \
             mock_patch("hunter350.nuclei_runner.automation_policy_status",
                        return_value="AUTOMATION_ALLOWED"), \
             mock_patch("hunter350.nuclei_runner._safe_targets",
                        return_value=(targets, [asset])), \
             mock_patch("hunter350.nuclei_runner._current_assets", return_value=[asset]), \
             mock_patch("hunter350.nuclei_runner.shutil.which",
                        return_value="/usr/bin/nuclei"), \
             mock_patch("hunter350.nuclei_runner._template_update",
                        return_value={"status": "CURRENT", "updated_at": 1}), \
             mock_patch("hunter350.nuclei_runner._validate_scope_safe_templates",
                        return_value=False):
            return run_nuclei_batch(program, targets, max_targets=1)

    @staticmethod
    def _staged_dir(home: Path) -> Path:
        return next(
            (home / ".hunter350" / "nuclei-state").glob("*/scope-safe-templates")
        )

    def _fixture(self, tmp: str, template_count: int, buckets: int):
        from hunter350.scope import ScopedAsset
        home = Path(tmp, "home")
        home.mkdir()
        templates = Path(tmp, "nuclei-templates")
        templates.mkdir()
        for index in range(template_count):
            (templates / f"t-{index:03d}.yaml").write_text(SAFE_TEMPLATE, encoding="utf-8")
        program = {
            "handle": "sample-program",
            "policy": "automated security testing is permitted",
            "research_eligible": True,
        }
        asset = ScopedAsset(
            identifier="https://example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="scope-a",
            program_handle="sample-program",
        )
        targets = [{"url": "https://example.com/api/users", "scope_reference": "scope-a"}]
        os.environ["HUNTER350_NUCLEI_TEMPLATE_BUCKETS"] = str(buckets)
        self.addCleanup(os.environ.pop, "HUNTER350_NUCLEI_TEMPLATE_BUCKETS", None)
        return home, templates, program, targets, asset

    def test_stale_pre_bucketing_stage_is_restaged_to_the_current_bucket(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, templates, program, targets, asset = self._fixture(tmp, 420, 8)
            result = self._run_batch(home, templates, program, targets, asset)
            self.assertEqual(result["status"], "NUCLEI_TEMPLATE_VALIDATION_FAILED")
            staged = self._staged_dir(home)
            marker = staged.parent / "scope-safe-templates.ready"
            marker_text = marker.read_text(encoding="utf-8").strip()
            self.assertTrue(marker_text.startswith("v2:8:"))
            count = len(list(staged.rglob("*.yaml")))
            self.assertGreater(count, 0)
            self.assertLess(count, 420)
            # A valid v2 stage is reused untouched by the next cycle.
            sentinel = staged / "sentinel.yaml"
            sentinel.write_text(SAFE_TEMPLATE, encoding="utf-8")
            self._run_batch(home, templates, program, targets, asset)
            self.assertTrue(sentinel.exists())
            self.assertEqual(marker.read_text(encoding="utf-8").strip(), marker_text)
            # A pre-bucketing stage (old marker format) is stale: restaged.
            marker.write_text(marker_text.split(":")[-1], encoding="utf-8")
            self._run_batch(home, templates, program, targets, asset)
            self.assertFalse(sentinel.exists())
            self.assertTrue(
                marker.read_text(encoding="utf-8").strip().startswith("v2:8:")
            )
            self.assertEqual(len(list(staged.rglob("*.yaml"))), count)

    def test_small_inventories_are_staged_whole_without_buckets(self):
        with tempfile.TemporaryDirectory() as tmp:
            home, templates, program, targets, asset = self._fixture(tmp, 20, 8)
            result = self._run_batch(home, templates, program, targets, asset)
            self.assertEqual(result["status"], "NUCLEI_TEMPLATE_VALIDATION_FAILED")
            staged = self._staged_dir(home)
            marker = staged.parent / "scope-safe-templates.ready"
            self.assertTrue(
                marker.read_text(encoding="utf-8").strip().startswith("v2:1:0:")
            )
            self.assertEqual(len(list(staged.rglob("*.yaml"))), 20)


if __name__ == "__main__":
    unittest.main()

if __name__ == "__main__":
    unittest.main()
