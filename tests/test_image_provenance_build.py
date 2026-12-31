"""The production image build must attach reproducible OCI provenance labels.

GitHub Actions passes the HUNTER350_BUILD_* args explicitly, while
Northflank's Git-triggered BuildKit build passes no custom args and instead
injects NF_GIT_SHA / NF_GIT_BRANCH (and a build id/name when available).
The Dockerfile must resolve effective provenance from those platform args,
still reject empty/"unknown"/malformed values, and never record placeholder
provenance as verified.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_ARG_RE = re.compile(r"^ARG\s+([A-Z0-9_]+)(?:=(.*))?$")
_VAR_RE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,160}$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_BUILD_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,160}$")
_PROVENANCE_KEYS = (
    "HUNTER350_BUILD_REPOSITORY",
    "HUNTER350_BUILD_BRANCH",
    "HUNTER350_BUILD_REVISION",
    "HUNTER350_BUILD_ID",
)
_VALID_SHA = "c07ec99406de2bf0811298f1c57571ef3ff92694"


def _expand(value: str, env: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(3) is not None:
            return env.get(match.group(3), "")
        current = env.get(match.group(1), "")
        word = match.group(2)
        if word is not None and not current:
            return _expand(word, env)
        return current

    return _VAR_RE.sub(replace, value)


def _effective_provenance(supplied: dict[str, str]) -> dict[str, str]:
    """Resolve Dockerfile ARG defaults the way BuildKit would for our lines."""
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    env: dict[str, str] = {}
    for raw_line in dockerfile.splitlines():
        match = _ARG_RE.match(raw_line.strip())
        if not match:
            continue
        name, default = match.groups()
        if name in supplied:
            env[name] = supplied[name]
        elif default is not None:
            env[name] = _expand(default, env)
        else:
            env.setdefault(name, "")
    return {key: env.get(key, "") for key in _PROVENANCE_KEYS}


def _provenance_is_valid(values: dict[str, str]) -> bool:
    if any(not value or value == "unknown" for value in values.values()):
        return False
    return bool(
        _REPO_RE.fullmatch(values["HUNTER350_BUILD_REPOSITORY"])
        and _BRANCH_RE.fullmatch(values["HUNTER350_BUILD_BRANCH"])
        and _SHA_RE.fullmatch(values["HUNTER350_BUILD_REVISION"])
        and _BUILD_ID_RE.fullmatch(values["HUNTER350_BUILD_ID"])
    )


class ImageProvenanceBuildTests(unittest.TestCase):
    def test_dockerfile_carries_build_args_into_environment_and_oci_labels(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        for name in (
            "HUNTER350_BUILD_REPOSITORY", "HUNTER350_BUILD_BRANCH",
            "HUNTER350_BUILD_REVISION", "HUNTER350_BUILD_ID",
        ):
            self.assertNotIn(f"ARG {name}=unknown", dockerfile)
        self.assertIn("/usr/share/hunter350/build-provenance.json", dockerfile)
        self.assertIn("org.opencontainers.image.source=", dockerfile)
        self.assertIn('org.opencontainers.image.revision="${HUNTER350_BUILD_REVISION}"', dockerfile)
        self.assertIn('org.opencontainers.image.ref.name="${HUNTER350_BUILD_BRANCH}"', dockerfile)
        self.assertIn('io.hunter350.build.id="${HUNTER350_BUILD_ID}"', dockerfile)
        self.assertNotIn("org.opencontainers.image.digest=", dockerfile)

    def test_dockerfile_declares_northflank_fallback_args(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        for expected in (
            "ARG NF_GIT_SHA=",
            "ARG NF_GIT_BRANCH=",
            "ARG NF_BUILD_ID=",
            "ARG NORTHFLANK_BUILD_ID=",
            "ARG HUNTER350_BUILD_REPOSITORY=SatoshiNakamato/Hunter350",
            "ARG HUNTER350_BUILD_BRANCH=${NF_GIT_BRANCH}",
            "ARG HUNTER350_BUILD_REVISION=${NF_GIT_SHA}",
            "ARG HUNTER350_BUILD_ID=${NF_BUILD_ID}",
            "ARG HUNTER350_BUILD_ID=${HUNTER350_BUILD_ID:-$NORTHFLANK_BUILD_ID}",
            "ARG HUNTER350_BUILD_ID=${HUNTER350_BUILD_ID:-$HUNTER350_BUILD_REVISION}",
        ):
            self.assertIn(expected, dockerfile)

    def test_missing_provenance_is_rejected_clearly(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        for name in _PROVENANCE_KEYS:
            self.assertIn(f'case "${name}" in ""|unknown)', dockerfile)
            self.assertIn(f"missing or unknown {name} provenance", dockerfile)
        effective = _effective_provenance({})
        self.assertEqual(effective["HUNTER350_BUILD_BRANCH"], "")
        self.assertEqual(effective["HUNTER350_BUILD_REVISION"], "")
        self.assertEqual(effective["HUNTER350_BUILD_ID"], "")
        self.assertFalse(_provenance_is_valid(effective))

    def test_explicit_unknown_and_short_revision_are_rejected(self):
        unknown_branch = _effective_provenance({
            "NF_GIT_BRANCH": "main",
            "NF_GIT_SHA": _VALID_SHA,
            "HUNTER350_BUILD_BRANCH": "unknown",
        })
        self.assertEqual(unknown_branch["HUNTER350_BUILD_BRANCH"], "unknown")
        self.assertFalse(_provenance_is_valid(unknown_branch))

        short_revision = _effective_provenance({
            "NF_GIT_BRANCH": "main",
            "NF_GIT_SHA": "c07ec994",
        })
        self.assertEqual(short_revision["HUNTER350_BUILD_REVISION"], "c07ec994")
        self.assertFalse(_provenance_is_valid(short_revision))

    def test_northflank_injected_args_produce_valid_provenance(self):
        effective = _effective_provenance({
            "NF_GIT_SHA": _VALID_SHA,
            "NF_GIT_BRANCH": "main",
            "NF_BUILD_ID": "vital-design-6558",
        })
        self.assertEqual(effective, {
            "HUNTER350_BUILD_REPOSITORY": "SatoshiNakamato/Hunter350",
            "HUNTER350_BUILD_BRANCH": "main",
            "HUNTER350_BUILD_REVISION": _VALID_SHA,
            "HUNTER350_BUILD_ID": "vital-design-6558",
        })
        self.assertTrue(_provenance_is_valid(effective))

    def test_northflank_build_id_fallbacks(self):
        by_northflank_name = _effective_provenance({
            "NF_GIT_SHA": _VALID_SHA,
            "NF_GIT_BRANCH": "main",
            "NORTHFLANK_BUILD_ID": "build-42",
        })
        self.assertEqual(by_northflank_name["HUNTER350_BUILD_ID"], "build-42")
        self.assertTrue(_provenance_is_valid(by_northflank_name))

        by_revision = _effective_provenance({
            "NF_GIT_SHA": _VALID_SHA,
            "NF_GIT_BRANCH": "main",
        })
        # No platform build identifier supplied: the full commit SHA (a valid
        # Northflank image-tag/build-id form) is used instead of "unknown".
        self.assertEqual(by_revision["HUNTER350_BUILD_ID"], _VALID_SHA)
        self.assertTrue(_provenance_is_valid(by_revision))

    def test_explicit_ci_args_win_over_northflank_fallbacks(self):
        effective = _effective_provenance({
            "HUNTER350_BUILD_REPOSITORY": "octo/example",
            "HUNTER350_BUILD_BRANCH": "release/1",
            "HUNTER350_BUILD_REVISION": "a" * 40,
            "HUNTER350_BUILD_ID": "12345-1",
            "NF_GIT_SHA": _VALID_SHA,
            "NF_GIT_BRANCH": "main",
            "NF_BUILD_ID": "vital-design-6558",
        })
        self.assertEqual(effective, {
            "HUNTER350_BUILD_REPOSITORY": "octo/example",
            "HUNTER350_BUILD_BRANCH": "release/1",
            "HUNTER350_BUILD_REVISION": "a" * 40,
            "HUNTER350_BUILD_ID": "12345-1",
        })
        self.assertTrue(_provenance_is_valid(effective))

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
