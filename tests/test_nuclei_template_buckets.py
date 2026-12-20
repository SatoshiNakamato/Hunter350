"""Template bucketing: bounded Nuclei memory with rotating full coverage."""
import json
import tempfile
import unittest
from pathlib import Path

from hunter350.nuclei_runner import (
    _advance_template_bucket,
    _prepare_scope_safe_templates,
    _template_bucket_slot,
    _template_bucket_state,
)


class TemplateBucketTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
