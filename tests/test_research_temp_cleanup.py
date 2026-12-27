"""Tests for safe age-based cleanup of abandoned research temp files."""
import os
import tempfile
import time
import unittest
from pathlib import Path

from hunter350.research_memory import _prune_stale_research_temp_files


class ResearchTempCleanupTests(unittest.TestCase):
    def test_prunes_only_old_owned_incomplete_temp_files(self):
        with tempfile.TemporaryDirectory() as root:
            state_path = Path(root) / "research.json"
            spool = Path(root) / "research.json.knowledge-pending"
            spool.mkdir()

            old_state_temp = Path(root) / "research-old.tmp"
            old_backup_temp = Path(root) / "research-backup-old.tmp"
            old_restore_temp = Path(root) / "research-restore-old.tmp"
            old_batch_temp = spool / "batch-old.tmp"
            recent_state_temp = Path(root) / "research-recent.tmp"
            durable_batch = spool / "batch-committed.json"
            unrelated_temp = Path(root) / "other.tmp"

            for path in (
                old_state_temp, old_backup_temp, old_restore_temp,
                old_batch_temp, recent_state_temp, durable_batch, unrelated_temp,
            ):
                path.write_text("temporary", encoding="utf-8")

            old_time = time.time() - 2 * 86400
            for path in (
                old_state_temp, old_backup_temp, old_restore_temp, old_batch_temp,
            ):
                os.utime(path, (old_time, old_time))

            removed = _prune_stale_research_temp_files(
                state_path, spool, older_than_seconds=86400,
            )

            self.assertEqual(removed, 4)
            for path in (
                old_state_temp, old_backup_temp, old_restore_temp, old_batch_temp,
            ):
                self.assertFalse(path.exists())
            for path in (recent_state_temp, durable_batch, unrelated_temp):
                self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
