"""Constrained AI-powered repository maintenance.

The model proposes source/test-file edits only. It cannot run shell commands,
change workflows/permissions/secrets, edit security-critical modules, or merge.
All proposed changes are syntax-checked and unit-tested before a PR is opened.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import traceback
from pathlib import Path
from urllib.request import HTTPRedirectHandler

ROOT = Path(__file__).resolve().parents[1]
PROTECTED = {
    "__init__.py", "__main__.py", "scope.py", "engine.py", "surface.py", "ai_analysis.py", "impact_gate.py",
    "validation.py", "validation_engine.py", "validators.py", "research_memory.py", "hackerone.py", "reporting.py", "alerts.py",
    "findings.py", "correlation.py", "vulnerability_chaining.py", "evidence_pipeline.py", "autonomous.py",
    "operations.py", "policy.py", "self_maintenance.py", "engineering_agent.py", "public_research.py",
    "safe_http.py", "scope_guard.py", "nuclei_runner.py", "live_proof_registry.py",
    "research_resources.py", "wildcard_discovery.py", "registration.py", "registration_discovery.py", "browser.py",
    "account_vault.py", "account_access.py", "approved_fixture_validators.py",
    "chain_fixture_adapter.py", "ssrf_validation.py", "terminal.py",
    "autonomous_validation.py", "class_proof_contracts.py", "class_validators.py",
    "chain_executor.py", "chain_planner.py", "chain_edge_evidence.py", "upstream_tools.py", "poc_intelligence.py",
    "poc_report.py", "worker.py", "runtime_health.py", "status_dashboard.py", "capability_audit.py",
    "research_knowledge.py", "email_outbox.py", "evidence_provenance.py",
    "secret_impact.py", "rate_policy.py", "research_tips.py", "resource_guard.py",
    "authz_matrix.py", "self_evolution.py", "adaptive_research.py", "contextual_learning.py",
    "redaction.py", "state_store.py",
}
PROTECTED_MODULES = frozenset(PROTECTED)
MAX_CHANGES = 6
MAX_FILE_CHARS = 60_000
MAX_CONTEXT_CHARS = 100_000


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class MaintenanceError(RuntimeError):
    pass


def allowed_change(path_text: str, action: str) -> Path:
    """Allow approved creates and source updates; deletion is never an action."""
    if not isinstance(path_text, str) or not path_text or "\\" in path_text:
        raise MaintenanceError("Invalid output path.")
    candidate = Path(path_text)
    if candidate.is_absolute() or any(part in ("", ".", "..") for part in candidate.parts):
        raise MaintenanceError("Path traversal or absolute paths are not allowed.")
    if action not in {"create", "update"}:
        raise MaintenanceError("Deletion and all unsupported file actions are forbidden.")
    parts = candidate.parts
    if not parts:
        raise MaintenanceError("An approved repository path is required.")
    if parts[0] == "resources":
        if len(parts) != 3 or parts[1] not in {"poc_intelligence", "research_tips"}:
            raise MaintenanceError(
                "Only resources/poc_intelligence/*.json and resources/research_tips/*.json may be created."
            )
        if parts[1] == "research_tips" and candidate.suffix != ".json":
            raise MaintenanceError("Research tips must be JSON learning artifacts.")
    elif len(parts) != 2:
        raise MaintenanceError("Only approved top-level repository directories are writable.")
    if parts[0] == "hunter350":
        if candidate.suffix != ".py":
            raise MaintenanceError("Only Python package modules may be created or updated.")
        if candidate.name in PROTECTED:
            raise MaintenanceError(f"Protected security-critical module: {candidate.name}")
    elif parts[0] == "tests":
        if candidate.suffix != ".py" or not re.fullmatch(r"test_[a-zA-Z0-9_]+\.py", candidate.name):
            raise MaintenanceError("New tests must use the test_*.py naming convention.")
        if action != "create":
            raise MaintenanceError("Existing tests cannot be modified by the agent.")
    elif parts[0] == "docs":
        if candidate.suffix != ".md" or action != "create":
            raise MaintenanceError("The agent may create new Markdown documentation only.")
    elif parts[0] == "resources":
        if (candidate.suffix != ".json" or action != "create"
                or not candidate.as_posix().startswith(
                    ("resources/poc_intelligence/", "resources/research_tips/"))):
            raise MaintenanceError("The agent may create new public learning JSON files only.")
    else:
        raise MaintenanceError("Only approved source, test, documentation and learning-data paths are writable.")
    unresolved = ROOT / candidate
    # Reject symlinks in every existing path component. Resolving only after
    # accepting a basename would let an innocuous alias overwrite a protected
    # module such as worker.py.
    cursor = ROOT
    for part in candidate.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise MaintenanceError("Symlink output paths are not allowed.")
    full = unresolved.resolve()
    if full != unresolved or ROOT not in full.parents:
        raise MaintenanceError("Output path escapes or aliases another repository path.")
    exists = full.exists()
    if action == "create" and exists:
        raise MaintenanceError("Create action cannot overwrite an existing file.")
    if action == "update" and (not exists or parts[0] != "hunter350"):
        raise MaintenanceError("Update is permitted only for an existing allowed package module.")
    return full


def _context() -> str:
    files = []
    # Send only selected public Python source; never include README contact details,
    # private plans, evidence, credentials, or local runtime files.
    for path in sorted((ROOT / "hunter350").glob("*.py")):
        if path.name in PROTECTED:
            continue
        files.append((path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")[:20_000]))
    names = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").glob("test_*.py"))
    parts = ["Existing test filenames: " + ", ".join(names)]
    for name, content in files:
        parts.append(f"\n--- FILE: {name} ---\n{content}")
    context = "\n".join(parts)
    if len(context) > MAX_CONTEXT_CHARS:
        raise MaintenanceError("Repository context exceeds the safe model-input limit.")
    return context


def _safe_provider_error_detail(exc: Exception) -> str:
    """Return useful provider diagnostics without exposing configured credentials."""
    detail = " ".join(str(exc).split())[:300]
    secrets = sorted(
        {
            value for name, value in os.environ.items()
            if re.search(r"(?:KEY|TOKEN|PASSWORD|SECRET)$", name, re.IGNORECASE)
            and len(value) >= 6
        },
        key=len,
        reverse=True,
    )
    for secret in secrets:
        detail = detail.replace(secret, "[redacted]")
    detail = re.sub(
        r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+",
        r"\1[redacted]",
        detail,
    )
    return detail or "no exception message"


def _ask_configured_ai(context: str) -> dict:
    """Use the same configured AI provider and failover policy as autonomous research."""
    prompt = """Audit this Python repository and propose at most one high-value, safe engineering improvement.
Return ONLY JSON in this exact shape:
{"summary":"short summary","changes":[{"path":"hunter350/new_module.py","action":"create","content":"complete source"}]}

Rules:
- Do not change or weaken authorization, scope checks, impact gates, report gates, rate limits, or safety restrictions.
- Do not modify protected research memory, validator, vulnerability chaining, evidence pipeline, or autonomous orchestration modules.
- Do not add unscoped scanning, credential attacks, brute force, destructive actions, unauthorized access, or automatic HackerOne submissions.
- Any security testing logic must remain explicitly scope-bound, non-destructive, and use researcher-controlled synthetic data.
- Do not create or modify workflows, permissions, secrets, dependencies, configuration files, or existing tests.
- You may update only existing non-protected top-level hunter350/*.py modules.
- You may create new hunter350/*.py modules, tests/test_*.py files, docs/*.md files, and resources/poc_intelligence/*.json files.
- Deletion, rename, move, and file-type changes are forbidden.
- Do not include secrets, tokens, private URLs, or user data.
- Prefer small, testable changes. If no useful improvement is justified, return an empty changes array.
- Maximum 6 files. Python files must be syntactically valid, Markdown valid, JSON parseable.
- Do not return markdown fences or shell commands.

Repository context follows:
""" + context
    from .ai_analysis import (
        _call_provider_with_retry,
        _clear_provider_failure,
        _configured_ai_providers,
        _provider_available,
        _record_provider_failure,
    )
    candidates, _mode = _configured_ai_providers(None, None, None, None)
    if not candidates:
        raise MaintenanceError("No configured AI provider is available to propose repository changes.")
    errors = []
    attempted = False
    for name, key, model in candidates:
        if not _provider_available(name, key=key, model=model):
            continue
        attempted = True
        try:
            raw, _attempts, _usage = _call_provider_with_retry(name, prompt, key, model)
            text = str(raw or "").strip()
            if text.startswith("```"):
                lines = text.splitlines()
                text = "\n".join(lines[1:-1]) if len(lines) >= 3 else text
            parsed = json.loads(text)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("changes"), list):
                raise MaintenanceError("AI provider returned an invalid JSON proposal.")
            _clear_provider_failure(name)
            return parsed
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            _record_provider_failure(name, type(exc).__name__, exc, key=key, model=model)
            diagnostic = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            diagnostic = diagnostic.replace(key, "[REDACTED_PROVIDER_KEY]")
            print(
                f"Self-maintenance provider {name} failed with {type(exc).__name__}; "
                f"diagnostic follows (provider key redacted):\n{diagnostic[-3000:]}",
                flush=True,
            )
            errors.append(
                name + ":" + type(exc).__name__ + ":" + _safe_provider_error_detail(exc)
            )
    if not attempted:
        if errors:
            raise MaintenanceError(
                "No configured AI provider could be safely attempted (" + "; ".join(errors) + ")."
            )
        raise MaintenanceError("All configured AI providers are cooling down or out of daily quota.")
    raise MaintenanceError("No configured AI provider returned a valid proposal (" + ", ".join(errors) + ").")




_SAFE_GIT_FLAGS = (
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
)
_REPO_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_RISKY_GIT_CONFIG_PREFIXES = (
    "filter.", "url.", "diff.", "http.", "core.fsmonitor", "core.hooksPath".lower(),
    "core.attributesfile", "core.sshcommand", "core.pager", "remote.origin.pushurl",
)


def _run(
    command: list[str], *, extra_env: dict | None = None,
    use_github_token: bool = False, strip: bool = True,
) -> str:
    cmd = list(command)
    if cmd and cmd[0] == "git":
        cmd = ["git", *_SAFE_GIT_FLAGS, *cmd[1:]]
    child_env = os.environ.copy()
    # Generated tests are untrusted code. Never expose runtime credentials to
    # compilation/test subprocesses; publication adds only its narrowly scoped
    # GitHub credential after validation has completed.
    for variable in list(child_env):
        if re.search(r"(?:KEY|TOKEN|PASSWORD|SECRET|CREDENTIALS?)$", variable, re.IGNORECASE):
            child_env.pop(variable, None)
    child_env.pop("GH_TOKEN", None)
    child_env.pop("GITHUB_TOKEN", None)
    child_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    child_env["GIT_CONFIG_NOSYSTEM"] = "1"
    if use_github_token and os.getenv("GH_TOKEN"):
        child_env["GH_TOKEN"] = os.environ["GH_TOKEN"]
    if extra_env:
        child_env.update(extra_env)
    result = subprocess.run(
        cmd, cwd=ROOT, text=True, capture_output=True, check=False,
        env=child_env,
    )
    if result.returncode:
        detail = (result.stdout + "\n" + result.stderr)[-4000:]
        raise MaintenanceError(f"Command failed ({cmd[0]}):\n{detail}")
    return result.stdout.strip() if strip else result.stdout


def _git_dir() -> Path:
    try:
        raw = _run(["git", "rev-parse", "--git-dir"])
        path = Path(raw)
        return path if path.is_absolute() else (ROOT / path).resolve()
    except MaintenanceError:
        return ROOT / ".git"


def _parse_porcelain_z(output: str) -> set[str]:
    entries = output.split("\0")
    paths: set[str] = set()
    idx = 0
    while idx < len(entries):
        entry = entries[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        status = entry[:2]
        path = entry[3:]
        paths.add(path)
        if status[0] in {"R", "C"} or status[1] in {"R", "C"}:
            if idx < len(entries) and entries[idx]:
                paths.add(entries[idx])
            idx += 1
    return paths


def _sha256_file_if_exists(path: Path) -> str | None:
    if path.is_symlink():
        raise MaintenanceError(f"Git control file is a symlink: {path}")
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot_changed_files(paths: list[str]) -> dict[str, tuple[str, int]]:
    """Fingerprint file bytes and mode before untrusted generated tests execute."""
    snapshots = {}
    for relative in paths:
        target = ROOT / relative
        try:
            if target.is_symlink() or not target.is_file():
                raise MaintenanceError(f"Approved path is not a regular file: {relative}")
            content = target.read_bytes()
            mode = stat.S_IMODE(target.stat().st_mode)
        except OSError as exc:
            raise MaintenanceError(f"Cannot snapshot approved file: {relative}") from exc
        snapshots[relative] = (hashlib.sha256(content).hexdigest(), mode)
    return snapshots


def _assert_snapshot_unchanged(snapshots: dict[str, tuple[str, int]]) -> None:
    """Reject test-run mutation of bytes, file type, or executable mode."""
    for relative, expected in snapshots.items():
        target = ROOT / relative
        try:
            if target.is_symlink() or not target.is_file():
                raise MaintenanceError(f"Validated path is no longer a regular file: {relative}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            mode = stat.S_IMODE(target.stat().st_mode)
        except OSError as exc:
            raise MaintenanceError(f"Validated file disappeared during tests: {relative}") from exc
        if (actual, mode) != expected:
            raise MaintenanceError(
                f"Validated file changed while tests were running: {relative}"
            )


def _metadata_path() -> Path:
    return _git_dir() / "hunter350-maintenance-proposal.json"


def propose() -> int:
    proposal = _ask_configured_ai(_context())
    summary = re.sub(r"[\r\n\x00-\x1f]+", " ", str(
        proposal.get("summary") or "Automated maintenance proposal"
    ))[:240]
    changes = proposal["changes"]
    if not changes:
        _metadata_path().write_text(json.dumps({
            "summary": summary, "changes": [], "validated": False
        }), encoding="utf-8")
        print("No safe, worthwhile changes proposed. Repository left unchanged.")
        return 0
    if len(changes) > MAX_CHANGES:
        raise MaintenanceError("Proposal exceeds the six-file change limit.")

    # Validate every entry completely in memory before touching disk.
    staged: list[tuple[str, Path, str]] = []
    seen_paths: set[str] = set()
    for item in changes:
        if not isinstance(item, dict):
            raise MaintenanceError("Invalid change item.")
        path_text = item.get("path")
        if not isinstance(path_text, str):
            raise MaintenanceError("Change path must be a string.")
        if path_text in seen_paths:
            raise MaintenanceError("A file may appear only once in a model proposal.")
        seen_paths.add(path_text)
        target = allowed_change(path_text, item.get("action"))
        content = item.get("content")
        if not isinstance(content, str) or not content.strip() or len(content) > MAX_FILE_CHARS:
            raise MaintenanceError("File content is empty or exceeds the size limit.")
        normalized = content.rstrip() + "\n"
        if target.suffix == ".py":
            import ast
            try:
                ast.parse(normalized)
            except SyntaxError as exc:
                raise MaintenanceError(f"Invalid Python syntax in {path_text}.") from exc
        elif target.suffix == ".json":
            try:
                json.loads(normalized)
            except json.JSONDecodeError as exc:
                raise MaintenanceError(f"Invalid JSON in {path_text}.") from exc
        staged.append((path_text, target, normalized))

    changed = []
    for path_text, target, normalized in staged:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(normalized, encoding="utf-8")
        changed.append(path_text)

    _metadata_path().write_text(json.dumps({
        "summary": summary, "changes": changed, "validated": False
    }), encoding="utf-8")
    print(f"Generated a constrained proposal touching {len(changed)} file(s).")
    return 0


def validate() -> int:
    metadata_file = _metadata_path()
    try:
        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise MaintenanceError("No valid proposal metadata; generate a proposal first.") from None
    changed = metadata.get("changes")
    if not isinstance(changed, list) or not all(isinstance(p, str) for p in changed):
        raise MaintenanceError("Invalid proposal metadata.")
    if not changed:
        metadata["validated"] = True
        metadata_file.write_text(json.dumps(metadata), encoding="utf-8")
        print("No proposed changes; validation is a no-op.")
        return 0

    expected_head = _run(["git", "rev-parse", "HEAD"])
    expected_branch = _run(["git", "branch", "--show-current"])
    if expected_branch != "main":
        raise MaintenanceError("Validation must run from main.")
    repository = os.getenv("GITHUB_REPOSITORY", "SatoshiNakamato/Hunter350").strip()
    if not _REPO_ID_RE.fullmatch(repository):
        raise MaintenanceError("Invalid GitHub repository identifier.")
    expected_remote = "https://github.com/" + repository + ".git"
    git_dir = _git_dir()
    git_control_files = (
        git_dir / "config",
        git_dir / "info" / "attributes",
        git_dir / "info" / "exclude",
        metadata_file,
    )
    control_snapshots = {path: _sha256_file_if_exists(path) for path in git_control_files}
    # Generated tests are untrusted executable code. Fingerprint every file
    # before running them so a test cannot rewrite an approved source/test file
    # after the checks and smuggle the altered bytes into the published PR.
    expected_file_digests = _snapshot_changed_files(changed)
    _run([sys.executable, "-m", "compileall", "-q", "hunter350", "tests"])
    _run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
    _run(["git", "diff", "--check"])
    diff_status = _run(["git", "diff", "--name-status", "HEAD"]).splitlines()
    if any(line.startswith(("D\t", "R", "C", "T")) for line in diff_status):
        raise MaintenanceError("Deletion, rename, copy, and file-type changes are forbidden.")
    _assert_snapshot_unchanged(expected_file_digests)
    for path, expected_hash in control_snapshots.items():
        if _sha256_file_if_exists(path) != expected_hash:
            raise MaintenanceError(f"Generated tests changed control file {path.name}; refusing to publish.")

    if _run(["git", "rev-parse", "HEAD"]) != expected_head:
        raise MaintenanceError("Generated tests changed the checked-out Git commit; refusing to publish.")
    if _run(["git", "branch", "--show-current"]) != expected_branch:
        raise MaintenanceError("Generated tests changed the active branch; refusing to publish.")
    actual_remote = _run(["git", "remote", "get-url", "origin"])
    if actual_remote != expected_remote:
        raise MaintenanceError("Generated tests changed the Git remote; refusing to publish.")
    local_config = _run(["git", "config", "--local", "--list"]).splitlines()
    if any(line.split("=", 1)[0].lower().startswith(_RISKY_GIT_CONFIG_PREFIXES) for line in local_config):
        raise MaintenanceError("Generated tests changed Git execution/transport configuration; refusing to publish.")
    info_attributes = git_dir / "info" / "attributes"
    if info_attributes.exists() and info_attributes.read_text(encoding="utf-8").strip():
        raise MaintenanceError("Generated tests changed Git info attributes; refusing to publish.")
    if (ROOT / ".gitattributes").exists():
        raise MaintenanceError("Generated tests created a Git attributes file; refusing to publish.")
    actual_paths = _parse_porcelain_z(_run(["git", "status", "--porcelain", "-z"], strip=False))
    if actual_paths != set(changed):
        raise MaintenanceError("Tests or generated code changed unexpected repository files; refusing to publish.")

    metadata["validated"] = True
    metadata_file.write_text(json.dumps(metadata), encoding="utf-8")
    print("Compilation, full unit tests, diff checks, and changed-file allowlist passed.")
    return 0


def publish() -> int:
    try:
        metadata = json.loads(_metadata_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise MaintenanceError("No validated proposal metadata found.") from None
    changed = metadata.get("changes")
    if not metadata.get("validated") or not isinstance(changed, list):
        raise MaintenanceError("Proposal has not passed the separate validation step.")
    if not changed:
        print("No proposal to publish.")
        return 0
    token = os.getenv("GH_TOKEN", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    run_id = os.getenv("GITHUB_RUN_ID", "").strip()
    if not token or not repository or not run_id:
        raise MaintenanceError("Missing GitHub publication credentials/context.")
    if not _REPO_ID_RE.fullmatch(repository):
        raise MaintenanceError("Invalid GitHub repository identifier.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", run_id):
        raise MaintenanceError("Invalid GitHub run identifier.")

    expected_remote = "https://github.com/" + repository + ".git"
    _run(["git", "remote", "set-url", "origin", expected_remote])
    _run(["git", "remote", "set-url", "--push", "origin", expected_remote])
    branch = f"bot/self-maintenance-{run_id}"
    _run(["git", "config", "user.name", "Hunter350 Maintenance Bot"])
    _run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"])
    _run(["git", "checkout", "-b", branch])
    _run(["git", "add", "--", *changed])
    _run(["git", "commit", "-m", "Hunter350: automated maintenance proposal"])

    import base64
    auth = base64.b64encode(("x-access-token:" + token).encode("utf-8")).decode("ascii")
    push_env = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + auth,
    }
    _run([
        "git", "-c", "credential.helper=",
        "push", "--set-upstream", "origin", branch,
    ], extra_env=push_env)

    body = (
        "## Automated maintenance proposal\n\n"
        + str(metadata.get("summary") or "Automated maintenance proposal") + "\n\n"
        + "Changed files:\n" + "\n".join(f"- `{p}`" for p in changed)
        + "\n\nPython compilation, the complete unittest suite, diff checks, and the changed-file allowlist passed before this PR was opened. "
        "The agent cannot delete or rename files, modify workflows, permissions, secrets, protected security modules, or existing tests. "
        "No automatic merge or HackerOne submission is performed. Review the diff before merging."
    )
    output = _run([
        "gh", "pr", "create", "--draft", "--repo", repository, "--base", "main",
        "--head", branch, "--title", "Hunter350 automated maintenance proposal",
        "--body", body,
    ], use_github_token=True)
    print(output)
    return 0


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "propose"
    if mode == "propose":
        return propose()
    if mode == "validate":
        return validate()
    if mode == "publish":
        return publish()
    raise MaintenanceError("Usage: self_maintenance.py [propose|validate|publish]")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MaintenanceError as exc:
        print(f"Self-maintenance stopped safely: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
