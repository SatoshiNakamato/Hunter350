"""The production image build must attach reproducible OCI provenance labels."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ImageProvenanceBuildTests(unittest.TestCase):
    def test_dockerfile_carries_build_args_into_environment_and_oci_labels(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        for name in (
            "HUNTER350_BUILD_REPOSITORY", "HUNTER350_BUILD_BRANCH",
            "HUNTER350_BUILD_REVISION", "HUNTER350_BUILD_ID",
        ):
            self.assertIn(f"ARG {name}=unknown", dockerfile)
        self.assertIn("/usr/share/hunter350/build-provenance.json", dockerfile)
        self.assertIn("org.opencontainers.image.source=", dockerfile)
        self.assertIn('org.opencontainers.image.revision="${HUNTER350_BUILD_REVISION}"', dockerfile)
        self.assertIn('org.opencontainers.image.ref.name="${HUNTER350_BUILD_BRANCH}"', dockerfile)
        self.assertIn('io.hunter350.build.id="${HUNTER350_BUILD_ID}"', dockerfile)
        self.assertNotIn("org.opencontainers.image.digest=", dockerfile)

    def test_production_ci_passes_real_checkout_metadata_as_docker_build_args(self):
        workflow = (ROOT / ".github/workflows/daily-repository-audit.yml").read_text(encoding="utf-8")
        for expected in (
            "HUNTER350_BUILD_REPOSITORY=${{ github.repository }}",
            "HUNTER350_BUILD_BRANCH=${{ github.ref_name }}",
            "HUNTER350_BUILD_REVISION=${{ github.sha }}",
            "HUNTER350_BUILD_ID=${{ github.run_id }}-${{ github.run_attempt }}",
        ):
            self.assertIn(expected, workflow)


if __name__ == "__main__":
    unittest.main()
