"""Pinned upstream reconnaissance adapters for Hunter350.

External tools are signal/inventory producers only. Every target is checked against
the exact HackerOne ScopedAsset immediately before execution and again on output.
No shell is used; raw output is never persisted by this module.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from .scope import ScopedAsset, url_is_in_scope
from .safe_http import resolve_public_https_target

TOOL_VERSIONS = {
    "katana": "1.9.0",
    "subfinder": "2.17.0",
    "httpx": "1.13.1",
    "tlsx": "1.4.0",
    "amass": "5.1.1",
}
MAX_OUTPUT_BYTES = 2_000_000
DEFAULT_TIMEOUT = 180


class UpstreamToolError(RuntimeError):
    pass


def tool_status() -> dict:
    """Report installed tool versions without making network requests."""
    rows = {}
    for name, version in TOOL_VERSIONS.items():
        path = shutil.which(name)
        rows[name] = {"available": bool(path), "path": path or "",
                      "expected_version": version, "role": "SIGNAL_ONLY"}
    return rows


def _run(name: str, args: list[str], *, input_text: str = "",
         timeout: int = DEFAULT_TIMEOUT, authorization_check=None) -> str:
    binary = shutil.which(name)
    if not binary:
        raise UpstreamToolError(f"{name} is not installed")
    if not isinstance(args, list) or any(not isinstance(x, str) or "\x00" in x for x in args):
        raise UpstreamToolError("Invalid upstream tool arguments")
    child_env = {**os.environ, "NO_COLOR": "1", "TERM": "dumb"}
    # Do not let inherited proxy settings bypass the worker's direct,
    # DNS-pinned target transport model.
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                "https_proxy", "all_proxy"):
        child_env.pop(key, None)
    try:
        bounded_timeout = max(5, min(int(timeout), 900))
        if not callable(authorization_check):
            result = subprocess.run(
                [binary, *args], input=input_text, text=True, capture_output=True,
                timeout=bounded_timeout, check=False, env=child_env,
            )
            stdout, returncode = result.stdout or "", result.returncode
        else:
            if not authorization_check():
                raise UpstreamToolError("authorization is no longer current")
            process = subprocess.Popen(
                [binary, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, env=child_env, close_fds=True,
            )
            deadline = time.monotonic() + bounded_timeout
            first_communicate = True
            while True:
                remaining = deadline - time.monotonic()
                try:
                    stdout, stderr = process.communicate(
                        input=input_text if first_communicate else None,
                        timeout=max(0.1, min(5.0, remaining)),
                    )
                    break
                except subprocess.TimeoutExpired:
                    first_communicate = False
                    if not authorization_check():
                        process.send_signal(signal.SIGINT)
                        try:
                            process.communicate(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.communicate()
                        raise UpstreamToolError("authorization changed during upstream scan")
                    if remaining <= 0:
                        process.kill()
                        process.communicate()
                        raise UpstreamToolError(f"{name} timed out")
            if not authorization_check():
                raise UpstreamToolError("authorization changed after upstream scan")
            returncode = process.returncode
        result = type("UpstreamResult", (), {"returncode": returncode})()
    except subprocess.TimeoutExpired:
        raise UpstreamToolError(f"{name} timed out") from None
    if result.returncode:
        raise UpstreamToolError(f"{name} exited with status {result.returncode}")
    output = stdout or ""
    if len(output.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES:
        raise UpstreamToolError(f"{name} output exceeded the safe parsing limit")
    return output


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


def run_passive_subfinder(asset: ScopedAsset, *, timeout: int = 180, authorization_check=None) -> dict:
    """Passive-only subdomain discovery, with current authorization rechecked while running."""
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED", "hosts": [], "active_requests_made": 0}
    if asset.asset_type != "WILDCARD" or not asset.eligible_for_submission:
        return {"status": "SKIPPED_NOT_WILDCARD_SCOPE", "hosts": []}
    if not callable(authorization_check):
        return {"status": "BLOCKED_AUTHORIZATION_GUARD_MISSING", "hosts": [], "authorization_revoked": True}
    if not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "hosts": [], "authorization_revoked": True}
    root = asset.identifier[2:].lower().rstrip(".")
    raw = _run("subfinder", ["-d", root, "-silent", "-json", "-rl", "1"], timeout=timeout,
               authorization_check=authorization_check)
    hosts = set()
    for row in _json_lines(raw):
        host = str(row.get("host") or row.get("input") or "").lower().rstrip(".")
        if _domain_in_scope(host, asset):
            hosts.add(host)
    return {"status": "COMPLETED", "source": "subfinder", "hosts": sorted(hosts),
            "scope_reference": asset.scope_reference, "signal_only": True}


def run_passive_amass(asset: ScopedAsset, *, timeout: int = 300, authorization_check=None) -> dict:
    """Optional passive-only Amass enumeration with live authorization checks."""
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED", "hosts": [], "active_requests_made": 0}
    if asset.asset_type != "WILDCARD" or not asset.eligible_for_submission:
        return {"status": "SKIPPED_NOT_WILDCARD_SCOPE", "hosts": []}
    if not callable(authorization_check):
        return {"status": "BLOCKED_AUTHORIZATION_GUARD_MISSING", "hosts": [], "authorization_revoked": True}
    if not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "hosts": [], "authorization_revoked": True}
    root = asset.identifier[2:].lower().rstrip(".")
    with tempfile.TemporaryDirectory(prefix="hunter350-amass-") as temp:
        output = str(Path(temp) / "amass.json")
        _run("amass", ["enum", "-passive", "-d", root, "-json", output], timeout=timeout,
             authorization_check=authorization_check)
        try:
            lines = Path(output).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
    hosts = set()
    for row in _json_lines("\n".join(lines)):
        host = str(row.get("name") or row.get("domain") or row.get("host") or "").lower().rstrip(".")
        if _domain_in_scope(host, asset):
            hosts.add(host)
    return {"status": "COMPLETED", "source": "amass", "hosts": sorted(hosts),
            "scope_reference": asset.scope_reference, "signal_only": True}


def run_httpx_inventory(asset: ScopedAsset, urls: list[str], *, rate: int = 1,
                         timeout: int = 180, authorization_check=None) -> dict:
    """Probe exact-scope URLs using ProjectDiscovery's per-target pinned-IP input."""

    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED",
                "results": [], "endpoints": [], "authorization_revoked": True}
    targets = sorted({u for u in urls if isinstance(u, str) and url_is_in_scope(u, asset)})
    if not targets:
        return {"status": "NO_IN_SCOPE_TARGETS", "results": []}
    pinned_rows = []
    rejected_dns = 0
    for url in targets:
        if callable(authorization_check) and not authorization_check():
            return {"status": "BLOCKED_AUTHORIZATION", "results": [],
                    "authorization_revoked": True}
        try:
            host, pinned_ip, _port = resolve_public_https_target(url)
        except Exception:
            rejected_dns += 1
            continue
        pinned_rows.append(json.dumps(
            {"target": url, "ip": pinned_ip}, separators=(",", ":"), sort_keys=True
        ))
    if not pinned_rows:
        return {"status": "BLOCKED_UNSAFE_OR_UNRESOLVED_DNS", "results": [],
                "rejected_dns_targets": rejected_dns}
    with tempfile.TemporaryDirectory(prefix="hunter350-httpx-") as temp:
        source = Path(temp) / "targets.jsonl"
        source.write_text("\n".join(pinned_rows) + "\n", encoding="utf-8")
        raw = _run("httpx", ["-l", str(source), "-json", "-silent", "-no-color",
            "-no-redirect", "-no-fallback-scheme", "-exclude", "private-ips",
            "-status-code", "-title", "-tech-detect",
            "-rate-limit", str(max(1, min(int(rate), 10))), "-threads", "1",
            "-timeout", "8", "-retries", "0", "-duc"], timeout=timeout, authorization_check=authorization_check)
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
                       timeout: int = 180, authorization_check=None) -> dict:
    """Collect TLS metadata against DNS-pinned IPs while preserving hostname SNI."""

    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED",
                "results": [], "endpoints": [], "authorization_revoked": True}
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
    for host in sorted(hosts):
        if callable(authorization_check) and not authorization_check():
            return {"status": "BLOCKED_AUTHORIZATION", "results": results,
                    "authorization_revoked": True}
        try:
            _resolved_host, pinned_ip, _port = resolve_public_https_target("https://" + host + "/")
        except Exception:
            rejected_dns += 1
            continue
        try:
            raw = _run("tlsx", ["-u", pinned_ip, "-sni", host, "-j", "-silent", "-nc",
                "-san", "-cn", "-tv", "-cipher", "-c", "1", "-timeout", "8",
                "-retry", "0", "-delay", "1s", "-vc", "-duc"], timeout=timeout, authorization_check=authorization_check)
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

    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED",
                "results": [], "endpoints": [], "authorization_revoked": True}
    if not asset.eligible_for_submission or not url_is_in_scope(start_url, asset):
        return {"status": "BLOCKED_SCOPE", "endpoints": []}
    if asset.asset_type == "URL":
        parsed_scope = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
        if parsed_scope.path not in {"", "/"}:
            return {"status": "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY", "endpoints": []}
    scope_regex = _katana_scope_regex(asset)
    raw = _run("katana", ["-u", start_url, "-d", "2", "-jc", "-jsonl",
        "-silent", "-fs", "fqdn", "-cs", scope_regex, "-e", "private-ips",
        "-dr", "-c", "1", "-p", "1", "-rl", str(max(1, min(int(rate), 10))),
        "-delay", str(max(1, int(delay_seconds))), "-timeout", "8", "-retry", "0"], timeout=timeout, authorization_check=authorization_check)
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
    rate = max(1, min(int(1 / max(float(delay_seconds), 1.0)), 10))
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
    if shutil.which("httpx"):
        try:
            results["httpx"] = run_httpx_inventory(asset, urls, rate=rate, authorization_check=authorization_check)
        except UpstreamToolError as exc:
            results["httpx"] = {"status": "ERROR", "error": str(exc)[:160], "results": []}
    if shutil.which("tlsx"):
        try:
            results["tlsx"] = run_tlsx_inventory(asset, urls, authorization_check=authorization_check)
        except UpstreamToolError as exc:
            results["tlsx"] = {"status": "ERROR", "error": str(exc)[:160], "results": []}
    if shutil.which("katana") and base:
        try:
            results["katana"] = run_katana_crawl(asset, base, rate=rate, delay_seconds=delay_seconds, authorization_check=authorization_check)
        except UpstreamToolError as exc:
            results["katana"] = {"status": "ERROR", "error": str(exc)[:160], "endpoints": []}
    return {"status": "COMPLETED", "tools": results,
            "signal_only": True, "scope_reference": asset.scope_reference}
