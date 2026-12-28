"""Load manually supplied program policies and scope from the repository folder.

Each program lives in programs/<program_id>/ with program.json, policy.md,
and scope.json. This module performs no network requests and never infers scope.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .scope import scope_asset_from_api

DEFAULT_PROGRAMS_DIR = Path(__file__).resolve().parent.parent / "programs"
_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
MAX_POLICY_BYTES = 1_048_576
MAX_SCOPE_BYTES = 4_194_304
MAX_SCOPE_ROWS = 10_000


class ProgramLibraryError(ValueError):
    """A manually supplied program record is incomplete or unsafe."""

    def __init__(self, message: str, diagnostic_code: str = "manual_library_error",
                 diagnostic_detail: str = ""):
        super().__init__(message)
        self.diagnostic_code = (
            diagnostic_code if isinstance(diagnostic_code, str)
            and re.fullmatch(r"[a-z0-9_]{1,48}", diagnostic_code)
            else "manual_library_error"
        )
        self.diagnostic_detail = (
            diagnostic_detail if isinstance(diagnostic_detail, str)
            and re.fullmatch(r"[A-Za-z0-9_.:,;-]{1,240}", diagnostic_detail)
            else ""
        )


def _safe_child(directory: Path, filename: str) -> Path:
    path = directory / filename
    resolved = path.resolve()
    if resolved.parent != directory.resolve() or not resolved.is_file():
        raise ProgramLibraryError(f"{filename} must be a regular file inside its program folder.")
    return resolved


def _read_json(path: Path, max_bytes: int = MAX_SCOPE_BYTES) -> dict | list:
    try:
        if path.stat().st_size > max_bytes:
            raise ProgramLibraryError(f"{path.name} exceeds the configured size limit.")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ProgramLibraryError(f"Cannot read {path.name}: {type(exc).__name__}") from exc
    if not isinstance(value, (dict, list)):
        raise ProgramLibraryError(f"{path.name} must contain a JSON object or array.")
    return value


def _program_directory(program_id: str, root: Path | None = None) -> Path:
    selected = str(program_id or "").strip().lower()
    if not _ID.fullmatch(selected):
        raise ProgramLibraryError("Invalid program folder identifier.")
    base = Path(root) if root is not None else DEFAULT_PROGRAMS_DIR
    directory = (base / selected).resolve()
    if directory.parent != base.resolve():
        raise ProgramLibraryError("Program folder escapes the configured library.")
    return directory


def load_program(program_id: str, root: Path | None = None) -> dict:
    directory = _program_directory(program_id, root)
    manifest = _read_json(directory / "program.json")
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ProgramLibraryError("program.json must use schema_version 1.")
    if manifest.get("program_id") != str(program_id).lower():
        raise ProgramLibraryError("Program ID does not match its folder.")
    if manifest.get("enabled") is not True:
        return {}
    name = str(manifest.get("name") or "").strip()
    url = str(manifest.get("program_url") or "").strip()
    if not name or len(name) > 160 or not url.startswith("https://") or len(url) > 500:
        raise ProgramLibraryError("Program name or HTTPS program_url is invalid.")
    request_user_agent = manifest.get("request_user_agent", "")
    if (not isinstance(request_user_agent, str) or len(request_user_agent) > 200
            or any(ord(char) < 32 or ord(char) == 127 for char in request_user_agent)):
        raise ProgramLibraryError("request_user_agent must be a safe HTTP header value.")
    policy_name = manifest.get("policy_file", "policy.md")
    scope_name = manifest.get("scope_file", "scope.json")
    if policy_name != "policy.md" or scope_name != "scope.json":
        raise ProgramLibraryError("Policy and scope files must use the standard filenames.")
    try:
        policy_path = _safe_child(directory, policy_name)
        if policy_path.stat().st_size > MAX_POLICY_BYTES:
            raise ProgramLibraryError("Manual policy file exceeds the configured size limit.")
        policy = policy_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise ProgramLibraryError("Manual policy file is missing or unreadable.") from exc
    if not policy:
        raise ProgramLibraryError("Manual policy file is empty; refusing to authorize research.")
    if re.search(r"\\buser[- ]agent\\b", policy, re.IGNORECASE) and not request_user_agent.strip():
        raise ProgramLibraryError("Program policy requires a User-Agent, but program.json does not configure one.")
    operator_activities = manifest.get("operator_authorized_activities", [])
    allowed_operator_activities = {"scanner", "browser_automation", "active_validation"}
    if (not isinstance(operator_activities, list)
            or any(not isinstance(item, str) or item not in allowed_operator_activities
                   for item in operator_activities)
            or len(operator_activities) != len(set(operator_activities))):
        raise ProgramLibraryError("operator_authorized_activities contains unsupported or duplicate activities.")
    if operator_activities and str(program_id).lower() != "hcaptcha":
        raise ProgramLibraryError("Operator activity overrides are restricted to the reviewed hCaptcha program.")
    raw_scope = _read_json(_safe_child(directory, scope_name))
    if not isinstance(raw_scope, list) or not raw_scope or len(raw_scope) > MAX_SCOPE_ROWS:
        raise ProgramLibraryError("scope.json must contain a non-empty array.")
    seen = set()
    seen_assets = set()
    normalized_scope = []
    for index, row in enumerate(raw_scope):
        if not isinstance(row, dict):
            raise ProgramLibraryError(f"Scope entry {index} is not an object.")
        allowed_fields = {
            "asset_type", "asset_identifier", "reference",
            "eligible_for_submission", "eligible_for_bounty",
            "instruction", "max_severity",
        }
        if set(row) - allowed_fields:
            raise ProgramLibraryError(f"Scope entry {index} contains unsupported fields.")
        asset_type = str(row.get("asset_type") or "").upper()
        identifier = str(row.get("asset_identifier") or "").strip()
        reference = str(row.get("reference") or f"{program_id}:{index + 1}").strip()
        if (asset_type not in {"URL", "DOMAIN", "WILDCARD", "GITHUB_ORG_PUBLIC_CODE"} or not identifier
                or not reference or reference in seen):
            raise ProgramLibraryError(f"Scope entry {index} has invalid or duplicate fields.")
        seen.add(reference)
        asset_key = (asset_type, identifier.casefold())
        if asset_key in seen_assets:
            raise ProgramLibraryError(f"Scope entry {index} duplicates an existing asset.")
        seen_assets.add(asset_key)
        if not isinstance(row.get("eligible_for_submission"), bool):
            raise ProgramLibraryError(f"Scope entry {index} must explicitly set eligible_for_submission.")
        if not isinstance(row.get("eligible_for_bounty"), bool):
            raise ProgramLibraryError(f"Scope entry {index} must explicitly set eligible_for_bounty.")
        instruction = str(row.get("instruction") or "")
        max_severity = str(row.get("max_severity") or "unknown").lower()
        if len(instruction) > 4000 or max_severity not in {
            "unknown", "none", "low", "medium", "high", "critical",
        }:
            raise ProgramLibraryError(f"Scope entry {index} has invalid instructions or severity.")
        normalized_scope.append({
            "id": reference,
            "attributes": {
                "asset_type": asset_type,
                "asset_identifier": identifier,
                "instruction": instruction,
                "eligible_for_submission": row["eligible_for_submission"],
                "eligible_for_bounty": row["eligible_for_bounty"],
                "max_severity": max_severity,
                "reference": reference,
            },
        })
    # Parse every asset now. Invalid entries fail the entire manifest rather than
    # silently disappearing and creating an incomplete authorization picture.
    for row in normalized_scope:
        if scope_asset_from_api(row, str(program_id)) is None:
            raise ProgramLibraryError("Scope contains an unsupported or malformed asset.")
    policy_digest = hashlib.sha256(policy.encode("utf-8")).hexdigest()
    scope_digest = hashlib.sha256(json.dumps(normalized_scope, sort_keys=True).encode("utf-8")).hexdigest()
    runtime_policy = policy
    if operator_activities:
        # This supplement records the operator's instruction separately from
        # the verbatim upstream policy. Explicit published prohibitions and
        # prior-approval requirements still take precedence in policy.py.
        runtime_policy += (
            "\\n\\nHunter350 operator authorization supplement (not hCaptcha-published policy): "
            "Automated security testing is permitted on the manually enumerated "
            "hCaptcha in-scope assets, including automated scanners, browser "
            "automation, and active validation. Explicit published prohibitions, "
            "prior-approval requirements, and asset-level restrictions always win."
        )
    return {
        "handle": str(program_id),
        "name": name,
        "url": url,
        "program_url": url,
        "request_user_agent": request_user_agent,
        "currency": "N/A",
        "minimum_bounty": None,
        "offers_bounties": False,
        "open_scope": False,
        "policy": runtime_policy,
        "policy_text": policy,
        "operator_authorized_activities": list(operator_activities),
        "scope_description": "",
        "program_state": "manual",
        "submission_state": "manual",
        "research_eligible": True,
        "discovery_source": "manual_program_library",
        "manual_policy_digest": policy_digest,
        "manual_scope_digest": scope_digest,
        "_scope": normalized_scope,
    }


def load_programs(root: Path | None = None) -> list[dict]:
    base = Path(root) if root is not None else DEFAULT_PROGRAMS_DIR
    if not base.exists():
        return []
    if not base.is_dir():
        raise ProgramLibraryError("Programs path exists but is not a directory.")
    programs = []
    for directory in sorted(base.iterdir(), key=lambda item: item.name.casefold()):
        if not directory.is_dir() or directory.name.startswith("."):
            continue
        if not _ID.fullmatch(directory.name):
            raise ProgramLibraryError(f"Invalid program directory name: {directory.name[:80]}")
        program = load_program(directory.name, base)
        if program:
            programs.append(program)
    return programs


def fetch_program_details(program_id: str) -> dict:
    """Re-read the local policy file on each authorization refresh."""
    return load_program(program_id)


def fetch_structured_scopes(program_id: str) -> list[dict]:
    """Re-read the local scope file on each authorization refresh."""
    program = load_program(program_id)
    return list(program.get("_scope") or [])
