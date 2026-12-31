"""Validated, secret-free build and deployment identity for worker diagnostics."""
from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path

_UNKNOWN = "unknown"
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_BRANCH = re.compile(r"^[A-Za-z0-9_./-]{1,160}$")
_BUILD_ID = re.compile(r"^[A-Za-z0-9_.:/-]{1,160}$")
_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_SHORT_SHA = re.compile(r"^[0-9a-fA-F]{7,40}$")
_DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")


def _first(env: Mapping[str, str], names: tuple[str, ...]) -> str:
    for name in names:
        value = str(env.get(name, "")).strip()
        if value:
            return value
    return ""


def _safe(value: str, pattern: re.Pattern[str]) -> str:
    value = value.strip()
    return value if pattern.fullmatch(value) else _UNKNOWN


def deployment_identity(
    env: Mapping[str, str] | None = None,
    *,
    build_metadata: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return distinct build-time and platform-supplied identity fields.

    Build metadata is baked into a read-only JSON file by Dockerfile. Environment
    build values are a development fallback only when that file is absent; live
    deployment metadata remains separate and disagreements are surfaced.
    """
    env = os.environ if env is None else env
    if build_metadata is None:
        metadata_path = Path("/usr/share/hunter350/build-provenance.json")
        if metadata_path.exists():
            try:
                loaded = json.loads(metadata_path.read_text(encoding="utf-8"))
                build_metadata = loaded if isinstance(loaded, dict) else {}
            except (OSError, ValueError):
                build_metadata = {}
    def build_value(key: str, env_name: str) -> str:
        if build_metadata is not None:
            value = build_metadata.get(key, "")
            return str(value).strip() if isinstance(value, str) else ""
        return _first(env, (env_name,))

    build_revision_raw = build_value("revision", "HUNTER350_BUILD_REVISION")
    build_revision = build_revision_raw.lower() if _SHA.fullmatch(build_revision_raw) else _UNKNOWN
    platform_revision_raw = _first(env, (
        "NORTHFLANK_GIT_COMMIT_SHA", "NORTHFLANK_GIT_COMMIT", "GITHUB_SHA",
    ))
    platform_revision = platform_revision_raw.lower() if _SHORT_SHA.fullmatch(platform_revision_raw) else _UNKNOWN
    platform_repository_raw = _first(env, ("NORTHFLANK_GIT_REPOSITORY", "GITHUB_REPOSITORY"))
    platform_branch_raw = _first(env, ("NORTHFLANK_GIT_BRANCH", "GITHUB_REF_NAME"))
    build_repository = _safe(build_value("repository", "HUNTER350_BUILD_REPOSITORY"), _REPO)
    platform_repository = _safe(platform_repository_raw, _REPO)
    build_branch = _safe(build_value("branch", "HUNTER350_BUILD_BRANCH"), _BRANCH)
    platform_branch = _safe(platform_branch_raw, _BRANCH)
    platform_metadata_malformed = bool(
        (platform_revision_raw and platform_revision == _UNKNOWN)
        or (platform_repository_raw and platform_repository == _UNKNOWN)
        or (platform_branch_raw and platform_branch == _UNKNOWN)
    )
    conflict = bool(
        (build_revision != _UNKNOWN and platform_revision != _UNKNOWN
         and not build_revision.startswith(platform_revision))
        or (build_repository != _UNKNOWN and platform_repository != _UNKNOWN
            and build_repository.casefold() != platform_repository.casefold())
        or (build_branch != _UNKNOWN and platform_branch != _UNKNOWN
            and build_branch != platform_branch)
    )
    revision = (
        build_revision
        if build_revision != _UNKNOWN and not conflict
        else platform_revision if platform_revision != _UNKNOWN else build_revision
    )
    repository = platform_repository if platform_repository != _UNKNOWN else build_repository
    branch = platform_branch if platform_branch != _UNKNOWN else build_branch
    build_id = _safe(build_value("build_id", "HUNTER350_BUILD_ID"), _BUILD_ID)
    deployment_id = _safe(_first(env, ("NORTHFLANK_BUILD_ID", "NORTHFLANK_DEPLOYMENT_ID")), _BUILD_ID)
    image_digest_raw = _first(env, ("NORTHFLANK_IMAGE_DIGEST", "HUNTER350_IMAGE_DIGEST"))
    image_digest = image_digest_raw.lower() if _DIGEST.fullmatch(image_digest_raw) else "unavailable"
    full_revision_available = (
        build_revision != _UNKNOWN
        or (platform_revision != _UNKNOWN and _SHA.fullmatch(platform_revision) is not None)
    )
    status = "MISMATCH" if conflict else (
        "VERIFIED" if (
            full_revision_available and not platform_metadata_malformed
            and revision != _UNKNOWN and repository != _UNKNOWN and branch != _UNKNOWN
        ) else "INCOMPLETE"
    )
    return {
        "build_repository": build_repository,
        "build_branch": build_branch,
        "build_revision": build_revision,
        "build_id": build_id,
        "deployment_repository": platform_repository,
        "deployment_branch": platform_branch,
        "deployment_revision": platform_revision,
        "deployment_id": deployment_id,
        "image_digest": image_digest,
        "revision": revision,
        "repository": repository,
        "branch": branch,
        "status": status,
    }
