"""Regression coverage for immutable build/runtime provenance diagnostics."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from hunter350 import worker
from hunter350.deployment_provenance import deployment_identity


class DeploymentProvenanceTests(unittest.TestCase):
    def test_missing_values_are_explicit_and_never_claim_verified(self):
        result = deployment_identity({})
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["revision"], "unknown")
        self.assertEqual(result["repository"], "unknown")
        self.assertEqual(result["branch"], "unknown")
        self.assertEqual(result["build_id"], "unknown")
        self.assertEqual(result["image_digest"], "unavailable")

    def test_valid_build_and_deployment_metadata_and_digest(self):
        commit = "944fa14bb4de504aece8eb1a9e7c71e1271a10e6"
        result = deployment_identity({
            "HUNTER350_BUILD_REVISION": "f" * 40,
            "NORTHFLANK_GIT_COMMIT_SHA": "944fa14",
            "NORTHFLANK_GIT_REPOSITORY": "SatoshiNakamato/Hunter350",
            "NORTHFLANK_GIT_BRANCH": "main",
            "NORTHFLANK_BUILD_ID": "build-22",
            "NORTHFLANK_IMAGE_DIGEST": "sha256:" + "a" * 64,
        }, build_metadata={
            "repository": "SatoshiNakamato/Hunter350", "branch": "main",
            "revision": commit, "build_id": "nf-build-22",
        })
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["revision"], commit)
        self.assertEqual(result["build_revision"], commit)
        self.assertEqual(result["deployment_revision"], "944fa14")
        self.assertEqual(result["repository"], "SatoshiNakamato/Hunter350")
        self.assertEqual(result["branch"], "main")
        self.assertEqual(result["build_id"], "nf-build-22")
        self.assertEqual(result["deployment_id"], "build-22")
        self.assertEqual(result["image_digest"], "sha256:" + "a" * 64)

    def test_baked_read_only_metadata_overrides_environment_spoofing(self):
        import json

        metadata = {
            "repository": "SatoshiNakamato/Hunter350", "branch": "main",
            "revision": "a" * 40, "build_id": "build-actual",
        }
        with (
            patch("hunter350.deployment_provenance.Path.exists", return_value=True),
            patch("hunter350.deployment_provenance.Path.read_text",
                  return_value=json.dumps(metadata)),
        ):
            result = deployment_identity({
                "HUNTER350_BUILD_REVISION": "b" * 40,
                "HUNTER350_BUILD_REPOSITORY": "spoof/other",
                "HUNTER350_BUILD_BRANCH": "spoof",
                "HUNTER350_BUILD_ID": "spoofed-build",
            })
        self.assertEqual(result["build_revision"], "a" * 40)
        self.assertEqual(result["build_id"], "build-actual")
        self.assertEqual(result["status"], "VERIFIED")

    def test_malformed_fields_are_unknown_not_implicitly_trusted(self):
        result = deployment_identity({
            "HUNTER350_BUILD_REPOSITORY": "https://token@example.invalid/repo",
            "HUNTER350_BUILD_BRANCH": "main\nSECRET",
            "HUNTER350_BUILD_REVISION": "944fa14",
            "HUNTER350_BUILD_ID": "id with spaces",
            "NORTHFLANK_IMAGE_DIGEST": "sha256:short",
        })
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["build_repository"], "unknown")
        self.assertEqual(result["build_branch"], "unknown")
        self.assertEqual(result["build_revision"], "unknown")
        self.assertEqual(result["build_id"], "unknown")
        self.assertEqual(result["image_digest"], "unavailable")

    def test_short_only_platform_revision_is_not_full_provenance(self):
        result = deployment_identity({
            "NORTHFLANK_GIT_COMMIT_SHA": "944fa14",
            "NORTHFLANK_GIT_REPOSITORY": "SatoshiNakamato/Hunter350",
            "NORTHFLANK_GIT_BRANCH": "main",
        }, build_metadata={})
        self.assertEqual(result["revision"], "944fa14")
        self.assertEqual(result["status"], "INCOMPLETE")

    def test_conflicting_full_build_and_platform_revisions_are_flagged(self):
        result = deployment_identity({
            "HUNTER350_BUILD_REVISION": "1" * 40,
            "NORTHFLANK_GIT_COMMIT_SHA": "2" * 40,
            "HUNTER350_BUILD_REPOSITORY": "SatoshiNakamato/Hunter350",
            "HUNTER350_BUILD_BRANCH": "main",
        })
        self.assertEqual(result["status"], "MISMATCH")
        self.assertEqual(result["revision"], "2" * 40)

    def test_repository_or_branch_mismatch_is_not_hidden_by_matching_commit(self):
        commit = "9" * 40
        result = deployment_identity({
            "NORTHFLANK_GIT_COMMIT_SHA": commit,
            "NORTHFLANK_GIT_REPOSITORY": "other/project",
            "NORTHFLANK_GIT_BRANCH": "release",
        }, build_metadata={
            "revision": commit, "repository": "SatoshiNakamato/Hunter350",
            "branch": "main", "build_id": "build-1",
        })
        self.assertEqual(result["status"], "MISMATCH")

    def test_runtime_identity_retains_module_fingerprint_and_version(self):
        with patch.dict("os.environ", {
            "HUNTER350_BUILD_REPOSITORY": "SatoshiNakamato/Hunter350",
            "HUNTER350_BUILD_BRANCH": "main",
            "HUNTER350_BUILD_REVISION": "a" * 40,
            "HUNTER350_BUILD_ID": "build-1",
        }, clear=True):
            result = worker._runtime_build_identity()
        self.assertEqual(len(result["source_sha256"]), 64)
        self.assertEqual(result["python_module_count"] > 0, True)
        self.assertTrue(result["python"])
        self.assertEqual(result["status"], "VERIFIED")


if __name__ == "__main__":
    unittest.main()
