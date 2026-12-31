"""Pinned upstream reconnaissance adapters for Hunter350.

External tools are signal/inventory producers only. Every target is checked against
the exact manually supplied ScopedAsset immediately before execution and again on output.
No shell is used; raw output is never persisted by this module.
"""
from __future__ import annotations

import json
import math
import os
import shutil
import signal
import subprocess
import tempfile
import time
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

from .safe_http import resolve_public_https_target, user_agent_for_url
from .scope import ScopedAsset, url_is_in_scope

TOOL_VERSIONS = {
    "katana": "1.9.0",
    "subfinder": "2.17.0",
    "httpx": "1.13.1",
    "tlsx": "1.4.0",
    "amass": "5.1.1",
}
MAX_OUTPUT_BYTES = 2_000_000
DEFAULT_TIMEOUT = 180
MAX_TARGETS = 100
_ENV_ALLOWLIST = (
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "GOMEMLIMIT", "GOGC", "GOMAXPROCS", "MALLOC_ARENA_MAX",
)


class UpstreamToolError(RuntimeError):
    """Upstream tool failure with a machine-readable ``kind`` for diagnostics.

    ``kind`` distinguishes subprocess launch, timeout, non-zero exit, and
    output-limit failures so persisted records never collapse them into a
    generic message loss. ``returncode`` is set for non-zero exits.
    """

    def __init__(self, message: str = "", *, kind: str = "other",
                 returncode: int | None = None):
        super().__init__(message)
        self.kind = str(kind)[:40] or "other"
        self.returncode = returncode if isinstance(returncode, int) else None


class AuthorizationRevokedError(UpstreamToolError):
    """Raised when current scope or policy authorization is revoked."""


def _minimal_child_env() -> dict[str, str]:
    """Keep API tokens, vault keys, SMTP credentials and proxy settings out of scanners."""
    env = {key: os.environ[key] for key in _ENV_ALLOWLIST if os.environ.get(key)}
    env["NO_COLOR"] = "1"
    env["TERM"] = "dumb"
    return env


def tool_status() -> dict:
    """Report installed tool versions without making network requests."""
    rows = {}
    for name, version in TOOL_VERSIONS.items():
        path = shutil.which(name)
        rows[name] = {"available": bool(path), "path": path or "",
                      "expected_version": version, "role": "SIGNAL_ONLY"}
    return rows


def _run(name: str, args: list[str], *, input_text: str = "",
         timeout: int = DEFAULT_TIMEOUT, authorization_check=None,
         monitored_output_path: str | None = None) -> str:
    """Run a tool with bounded disk-backed output and kill its process group on limits."""
    binary = shutil.which(name)
    if not binary:
        raise UpstreamToolError(f"{name} is not installed", kind="launch")
    if not isinstance(args, list) or any(not isinstance(x, str) or "\x00" in x for x in args):
        raise UpstreamToolError("Invalid upstream tool arguments", kind="invalid_args")
    child_env = _minimal_child_env()
    bounded_timeout = max(5, min(int(timeout), 900))
    input_file = output_file = None
    process = None

    def stop_process():
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
            process.wait()

    with ExitStack() as file_stack:
        try:
            input_file = file_stack.enter_context(
                tempfile.TemporaryFile(mode="w+t", encoding="utf-8")
            )
            input_file.write(input_text or "")
            input_file.seek(0)
            output_file = file_stack.enter_context(tempfile.TemporaryFile(mode="w+b"))
            if callable(authorization_check) and not authorization_check():
                raise AuthorizationRevokedError("authorization is no longer current")
            process = subprocess.Popen(
                [binary, *args], stdin=input_file, stdout=output_file,
                stderr=subprocess.DEVNULL, env=child_env, close_fds=True,
                start_new_session=True,
            )
            deadline = time.monotonic() + bounded_timeout
            last_auth_check = 0.0
            while process.poll() is None:
                now = time.monotonic()
                output_size = os.fstat(output_file.fileno()).st_size
                monitored_size = 0
                if monitored_output_path:
                    try:
                        monitored_size = Path(monitored_output_path).stat().st_size
                    except FileNotFoundError:
                        pass
                if output_size + monitored_size > MAX_OUTPUT_BYTES:
                    stop_process()
                    raise UpstreamToolError(
                        f"{name} output exceeded the safe parsing limit", kind="output_limit"
                    )
                if now >= deadline:
                    stop_process()
                    raise UpstreamToolError(f"{name} timed out", kind="timeout")
                if callable(authorization_check) and now - last_auth_check >= 1.0:
                    last_auth_check = now
                    if not authorization_check():
                        stop_process()
                        raise AuthorizationRevokedError("authorization changed during upstream scan")
                time.sleep(0.1)
            if process.returncode:
                raise UpstreamToolError(
                    f"{name} exited with status {process.returncode}",
                    kind="exit", returncode=process.returncode,
                )
            if callable(authorization_check) and not authorization_check():
                raise AuthorizationRevokedError("authorization changed after upstream scan")
            output_size = os.fstat(output_file.fileno()).st_size
            if output_size > MAX_OUTPUT_BYTES:
                raise UpstreamToolError(
                    f"{name} output exceeded the safe parsing limit", kind="output_limit"
                )
            output_file.seek(0)
            return output_file.read(MAX_OUTPUT_BYTES + 1).decode("utf-8", "replace")
        except UpstreamToolError:
            if process is not None:
                stop_process()
            raise
        except OSError as exc:
            if process is not None:
                stop_process()
            raise UpstreamToolError(
                f"{name} execution failed: {type(exc).__name__}", kind="launch"
            ) from exc
        finally:
            # Always reap a surviving child before releasing its temporary files.
            if process is not None:
                stop_process()

def _domain_in_scope(host: str, asset: ScopedAsset) -> bool:
    candidate = str(host or "").strip().lower().rstrip(".")
    if not candidate or "/" in candidate or ":" in candidate:
        return False
    if asset.asset_type == "WILDCARD":
        root = asset.identifier[2:].lower().rstrip(".")
        return candidate.endswith("." + root) and candidate != root
    if asset.asset_type == "DOMAIN":
        return candidate == asset.identifier.lower().rstrip(".")
    parsed = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
    return candidate == (parsed.hostname or "").lower()


def _json_lines(raw: str) -> list[dict]:
    rows = []
    for line in (raw or "").splitlines():
        try:
            value = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def _tool_endpoint(row: dict) -> str:
    for key in ("url", "endpoint", "input", "host"):
        value = row.get(key)
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            return value
    request = row.get("request")
    if isinstance(request, dict):
        for key in ("url", "endpoint"):
            value = request.get(key)
            if isinstance(value, str):
                return value
    return ""


def run_passive_subfinder(asset: ScopedAsset, *, timeout: int = 180) -> dict:
    """Passive-only subdomain discovery for a wildcard scope asset."""
    if asset.asset_type != "WILDCARD" or not asset.eligible_for_submission:
        return {"status": "SKIPPED_NOT_WILDCARD_SCOPE", "hosts": []}
    root = asset.identifier[2:].lower().rstrip(".")
    raw = _run("subfinder", ["-d", root, "-silent", "-json", "-rl", "1"], timeout=timeout)
    hosts = set()
    for row in _json_lines(raw):
        host = str(row.get("host") or row.get("input") or "").lower().rstrip(".")
        if _domain_in_scope(host, asset):
            hosts.add(host)
    return {"status": "COMPLETED", "source": "subfinder", "hosts": sorted(hosts),
            "scope_reference": asset.scope_reference, "signal_only": True}


def run_passive_amass(asset: ScopedAsset, *, timeout: int = 300) -> dict:
    """Optional passive-only Amass enumeration; no active brute force or probing."""
    if asset.asset_type != "WILDCARD" or not asset.eligible_for_submission:
        return {"status": "SKIPPED_NOT_WILDCARD_SCOPE", "hosts": []}
    root = asset.identifier[2:].lower().rstrip(".")
    with tempfile.TemporaryDirectory(prefix="hunter350-amass-") as temp:
        output = str(Path(temp) / "amass.json")
        _run("amass", ["enum", "-passive", "-d", root, "-json", output], timeout=timeout,
             monitored_output_path=output)
        try:
            output_path = Path(output)
            if output_path.stat().st_size > MAX_OUTPUT_BYTES:
                raise UpstreamToolError(
                    "amass output exceeded the safe parsing limit", kind="output_limit"
                )
            lines = output_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except FileNotFoundError:
            lines = []
    hosts = set()
    for row in _json_lines("\n".join(lines)):
        host = str(row.get("name") or row.get("domain") or row.get("host") or "").lower().rstrip(".")
        if _domain_in_scope(host, asset):
            hosts.add(host)
    return {"status": "COMPLETED", "source": "amass", "hosts": sorted(hosts),
            "scope_reference": asset.scope_reference, "signal_only": True}


def run_httpx_inventory(asset: ScopedAsset, urls: list[str], *, rate: int = 1,
                         delay_seconds: float = 1.0, timeout: int = 180,
                         authorization_check=None) -> dict:
    """Probe exact-scope URLs using ProjectDiscovery's per-target pinned-IP input."""

    rate = max(1, min(int(rate), 10))
    targets = sorted({
        u for u in urls
        if isinstance(u, str) and not u.startswith("-") and url_is_in_scope(u, asset)
    })[:MAX_TARGETS]
    if not targets:
        return {"status": "NO_IN_SCOPE_TARGETS", "results": []}
    pinned_rows = []
    rejected_dns = 0
    for url in targets:
        if callable(authorization_check) and not authorization_check():
            return {"status": "BLOCKED_AUTHORIZATION", "results": [],
                    "authorization_revoked": True}
        try:
            _host, pinned_ip, _port = resolve_public_https_target(url)
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            rejected_dns += 1
            continue
        pinned_rows.append(json.dumps(
            {"target": url, "ip": pinned_ip}, separators=(",", ":"), sort_keys=True
        ))
    if not pinned_rows:
        return {"status": "BLOCKED_UNSAFE_OR_UNRESOLVED_DNS", "results": [],
                "rejected_dns_targets": rejected_dns}
    user_agent = user_agent_for_url(targets[0], "Hunter350/4.0 (scope-bound HTTP inventory)")
    headers = ["-H", f"User-Agent: {user_agent}"]
    with tempfile.TemporaryDirectory(prefix="hunter350-httpx-") as temp:
        source = Path(temp) / "targets.jsonl"
        source.write_text("\n".join(pinned_rows) + "\n", encoding="utf-8")
        raw = _run("httpx", ["-l", str(source), "-json", "-silent", "-no-color",
            "-no-redirect", "-no-fallback-scheme", "-exclude", "private-ips",
            "-status-code", "-title", "-tech-detect", *headers,
            "-rate-limit", str(max(1, min(int(rate), 10))),
            "-delay", (f"{max(1, int(float(delay_seconds) * 1000))}ms"
                       if float(delay_seconds) < 1 else f"{float(delay_seconds):g}s"),
            "-threads", "1", "-timeout", "8", "-retries", "0", "-duc"],
            timeout=timeout, authorization_check=authorization_check)
    results = []
    for row in _json_lines(raw):
        url = _tool_endpoint(row)
        if not url or not url_is_in_scope(url, asset):
            continue
        results.append({
            "url": url, "status_code": row.get("status_code"),
            "title": str(row.get("title") or "")[:200],
            "technologies": [str(x)[:80] for x in row.get("tech", [])[:20]]
                if isinstance(row.get("tech"), list) else [],
            "source": "httpx", "scope_reference": asset.scope_reference,
            "signal_only": True,
        })
    return {"status": "COMPLETED", "results": results,
            "rejected_dns_targets": rejected_dns}


def run_tlsx_inventory(asset: ScopedAsset, urls: list[str], *,
                       delay_seconds: float = 1.0, timeout: int = 180,
                       authorization_check=None) -> dict:
    """Collect TLS metadata against DNS-pinned IPs while preserving hostname SNI."""

    if callable(authorization_check) and not authorization_check():
        raise AuthorizationRevokedError("authorization is no longer current")
    if asset.asset_type == "URL":
        return {"status": "SKIPPED_PATH_SCOPED_URL_ASSET", "results": []}
    hosts = set()
    for url in urls:
        if not isinstance(url, str) or not url_is_in_scope(url, asset):
            continue
        parsed = urlsplit(url)
        if parsed.scheme == "https" and parsed.hostname:
            hosts.add(parsed.hostname)
    if not hosts:
        return {"status": "NO_IN_SCOPE_TLS_TARGETS", "results": []}
    results = []
    rejected_dns = 0
    errors = 0
    for host in sorted(hosts)[:MAX_TARGETS]:
        if callable(authorization_check) and not authorization_check():
            return {"status": "BLOCKED_AUTHORIZATION", "results": results,
                    "authorization_revoked": True}
        try:
            _resolved_host, pinned_ip, _port = resolve_public_https_target("https://" + host + "/")
        except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
            rejected_dns += 1
            continue
        try:
            raw = _run("tlsx", ["-u", pinned_ip, "-sni", host, "-j", "-silent", "-nc",
                "-san", "-cn", "-tv", "-cipher", "-c", "1", "-timeout", "8",
                "-retry", "0", "-delay",
                (f"{max(1, int(float(delay_seconds) * 1000))}ms"
                 if float(delay_seconds) < 1 else f"{float(delay_seconds):g}s"),
                "-vc", "-duc"], timeout=timeout, authorization_check=authorization_check)
        except AuthorizationRevokedError:
            raise
        except UpstreamToolError:
            errors += 1
            continue
        for row in _json_lines(raw):
            reported_host = str(row.get("host") or row.get("input") or "").lower().rstrip(".")
            # The connection destination is the pinned IP; only the SNI name
            # associated with this exact input is retained as the scoped host.
            if reported_host and reported_host not in {pinned_ip.lower(), host.lower()}:
                continue
            results.append({
                "host": host, "pinned_ip": pinned_ip,
                "common_name": str(row.get("subject_cn") or row.get("cn") or "")[:200],
                "sans": [str(x)[:200] for x in (row.get("subject_an") or row.get("sans") or [])[:30]]
                    if isinstance(row.get("subject_an") or row.get("sans") or [], list) else [],
                "tls_version": str(row.get("tls_version") or row.get("version") or "")[:80],
                "cipher": str(row.get("cipher") or "")[:120],
                "source": "tlsx", "scope_reference": asset.scope_reference,
                "signal_only": True,
            })
    status = "COMPLETED" if results or (not rejected_dns and not errors) else "PARTIAL"
    return {"status": status, "results": results,
            "rejected_dns_targets": rejected_dns, "tool_errors": errors}


def _katana_scope_regex(asset: ScopedAsset) -> str:
    """Build a crawl filter matching the exact asset boundary, including URL paths."""
    import re as _re
    if asset.asset_type == "WILDCARD":
        root = _re.escape(asset.identifier[2:].lower().rstrip("."))
        return (r"^(?:https://([a-z0-9-]+\.)+" + root + r"(?::443)?/|"
                r"http://([a-z0-9-]+\.)+" + root + r"(?::80)?/)")
    if asset.asset_type == "DOMAIN":
        host = _re.escape(asset.identifier.lower().rstrip("."))
        return (r"^(?:https://" + host + r"(?::443)?/|"
                r"http://" + host + r"(?::80)?/)")
    parsed = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
    host = _re.escape((parsed.hostname or "").lower())
    path = _re.escape(parsed.path or "/")
    scheme = _re.escape(parsed.scheme)
    port_pattern = (":" + str(parsed.port)) if parsed.port else (r"(?::443)?" if parsed.scheme == "https" else r"(?::80)?")
    return r"^" + scheme + r"://" + host + port_pattern + path.rstrip("/") + r"(?:/|\?|$)"


def run_katana_crawl(asset: ScopedAsset, start_url: str, *,
                     rate: int = 1, delay_seconds: float = 2.0,
                     timeout: int = 180, authorization_check=None) -> dict:
    """Scope-filtered, non-submitting crawl; only URL inventory is retained."""

    if not asset.eligible_for_submission or not url_is_in_scope(start_url, asset):
        return {"status": "BLOCKED_SCOPE", "endpoints": []}
    if callable(authorization_check) and not authorization_check():
        raise AuthorizationRevokedError("authorization is no longer current")
    if asset.asset_type == "URL":
        parsed_scope = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
        if parsed_scope.path not in {"", "/"}:
            return {"status": "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY", "endpoints": []}
    rate = max(1, min(int(rate), 10))
    user_agent = user_agent_for_url(start_url, "Hunter350/4.0 (scope-bound endpoint inventory)")
    headers = ["-H", f"User-Agent: {user_agent}"]
    scope_regex = _katana_scope_regex(asset)
    raw = _run("katana", ["-u", start_url, "-d", "2", "-jc", "-jsonl",
        "-silent", "-fs", "fqdn", "-cs", scope_regex, "-e", "private-ips", *headers,
        "-dr", "-c", "1", "-p", "1", "-rl", str(max(1, min(int(rate), 10))),
        "-delay", str(max(1, math.ceil(float(delay_seconds)))), "-timeout", "8", "-retry", "0"], timeout=timeout, authorization_check=authorization_check)
    endpoints = set()
    for row in _json_lines(raw):
        url = _tool_endpoint(row)
        if url and url_is_in_scope(url, asset):
            endpoints.add(url)
    return {"status": "COMPLETED", "source": "katana",
            "endpoints": sorted(endpoints), "scope_reference": asset.scope_reference,
            "signal_only": True, "form_submission": False}


def enrich_scoped_asset(asset: ScopedAsset, surface_manifest: dict,
                        *, delay_seconds: float = 2.0, authorization_check=None) -> dict:
    """Run installed upstream tools and return only scope-verified inventory metadata."""
    if not asset.eligible_for_submission:
        return {"status": "SKIPPED_NOT_SUBMISSION_ELIGIBLE", "tools": {}}
    if callable(authorization_check) and not authorization_check():
        return {
            "status": "BLOCKED_AUTHORIZATION",
            "authorization_revoked": True,
            "tools": {},
            "signal_only": True,
            "scope_reference": asset.scope_reference,
        }
    rate = max(1, min(int(1 / max(float(delay_seconds), 0.1)), 10))
    manifest = surface_manifest if isinstance(surface_manifest, dict) else {}
    urls = sorted({
        str(row.get("url")) for row in manifest.get("endpoints", [])
        if isinstance(row, dict) and url_is_in_scope(str(row.get("url") or ""), asset)
    })
    base = asset.identifier if asset.asset_type == "URL" else (
        "https://" + asset.identifier if asset.asset_type == "DOMAIN" else ""
    )
    if base and url_is_in_scope(base, asset):
        urls.append(base)
    results = {"httpx": {"status": "NOT_RUN", "results": []},
               "tlsx": {"status": "NOT_RUN", "results": []},
               "katana": {"status": "NOT_RUN", "endpoints": []}}
    # These three bounded inventory adapters are independent and have modest
    # individual RSS. Run at most one of each concurrently; the enclosing
    # surface-discovery stage holds a shared scheduler slot, while Chromium's
    # exclusive slot waits until every adapter process has exited and been reaped.
    jobs = {}
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="h350-discovery") as pool:
        if shutil.which("httpx"):
            jobs[pool.submit(
                run_httpx_inventory, asset, urls, rate=rate,
                delay_seconds=delay_seconds, authorization_check=authorization_check,
            )] = ("httpx", "results")
        if shutil.which("tlsx"):
            jobs[pool.submit(
                run_tlsx_inventory, asset, urls,
                authorization_check=authorization_check,
            )] = ("tlsx", "results")
        if shutil.which("katana") and base:
            jobs[pool.submit(
                run_katana_crawl, asset, base, rate=rate,
                delay_seconds=delay_seconds, authorization_check=authorization_check,
            )] = ("katana", "endpoints")
        revoked = False
        for future in as_completed(jobs):
            name, empty_key = jobs[future]
            try:
                results[name] = future.result()
                if results[name].get("authorization_revoked") is True:
                    revoked = True
            except AuthorizationRevokedError:
                revoked = True
                results[name] = {
                    "status": "BLOCKED_AUTHORIZATION",
                    "authorization_revoked": True,
                    empty_key: [],
                }
                # Do not allow queued adapters to start after a revocation.
                for pending in jobs:
                    if pending is not future:
                        pending.cancel()
            except CancelledError:
                revoked = True
                results[name] = {
                    "status": "BLOCKED_AUTHORIZATION",
                    "authorization_revoked": True,
                    empty_key: [],
                }
            except UpstreamToolError as exc:
                results[name] = {
                    "status": "ERROR", "error": str(exc)[:160],
                    empty_key: [],
                }
        if revoked:
            return {
                "status": "BLOCKED_AUTHORIZATION",
                "authorization_revoked": True,
                "tools": results,
                "signal_only": True,
                "scope_reference": asset.scope_reference,
            }
    return {"status": "COMPLETED", "tools": results,
            "signal_only": True, "scope_reference": asset.scope_reference}
