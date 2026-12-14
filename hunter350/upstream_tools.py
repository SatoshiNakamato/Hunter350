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
    timeout = max(5, min(int(timeout), 900))
    command = [binary, *args]
    if authorization_check is None:
        try:
            result = subprocess.run(
                command, input=input_text, text=True, capture_output=True,
                timeout=timeout, check=False,
                env={**os.environ, "NO_COLOR": "1", "TERM": "dumb"},
            )
        except subprocess.TimeoutExpired:
            raise UpstreamToolError(f"{name} timed out") from None
        returncode, output = result.returncode, result.stdout or ""
    else:
        # Active upstream crawlers/probers must stop when current scope is
        # revoked. Poll the authorization source while the child is running.
        if not authorization_check():
            raise UpstreamToolError("scope authorization revoked before tool launch")
        try:
            process = subprocess.Popen(
                command, stdin=subprocess.PIPE if input_text else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, "NO_COLOR": "1", "TERM": "dumb"},
            )
        except OSError as exc:
            raise UpstreamToolError(f"{name} could not start ({type(exc).__name__})") from None
        deadline = time.monotonic() + timeout
        first = True
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.communicate()
                raise UpstreamToolError(f"{name} timed out")
            try:
                result_stdout, _ = process.communicate(
                    input=input_text if first and input_text else None,
                    timeout=min(5, max(1, remaining)),
                )
                returncode, output = process.returncode, result_stdout or ""
                break
            except subprocess.TimeoutExpired:
                first = False
                if not authorization_check():
                    process.send_signal(signal.SIGINT)
                    try:
                        process.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate()
                    raise UpstreamToolError("scope authorization revoked during tool execution")
        if not authorization_check():
            raise UpstreamToolError("scope authorization revoked as tool completed")
    if returncode:
        raise UpstreamToolError(f"{name} exited with status {returncode}")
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
        _run("amass", ["enum", "-passive", "-d", root, "-json", output], timeout=timeout)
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
    """Probe only explicitly supplied exact-scope URLs; redirects are disabled."""
    targets = sorted({u for u in urls if isinstance(u, str) and url_is_in_scope(u, asset)})
    if not targets:
        return {"status": "NO_IN_SCOPE_TARGETS", "results": []}
    with tempfile.TemporaryDirectory(prefix="hunter350-httpx-") as temp:
        source = Path(temp) / "targets.txt"
        source.write_text("\n".join(targets) + "\n", encoding="utf-8")
        raw = _run("httpx", ["-l", str(source), "-json", "-silent", "-no-color",
            "-no-redirect", "-status-code", "-title", "-tech-detect",
            "-rate-limit", str(max(1, min(int(rate), 10))), "-threads", "1",
            "-timeout", "8", "-retries", "0"], timeout=timeout,
            authorization_check=authorization_check)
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
    return {"status": "COMPLETED", "results": results}


def run_tlsx_inventory(asset: ScopedAsset, urls: list[str], *,
                       timeout: int = 180, authorization_check=None) -> dict:
    """Collect TLS metadata only for exact in-scope HTTPS endpoints."""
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
    with tempfile.TemporaryDirectory(prefix="hunter350-tlsx-") as temp:
        source = Path(temp) / "hosts.txt"
        source.write_text("\n".join(sorted(hosts)) + "\n", encoding="utf-8")
        raw = _run("tlsx", ["-l", str(source), "-j", "-silent", "-nc",
                            "-san", "-cn", "-tv", "-cipher", "-c", "1",
                            "-timeout", "8", "-retry", "0", "-delay", "1s"], timeout=timeout,
            authorization_check=authorization_check)
    results = []
    for row in _json_lines(raw):
        host = str(row.get("host") or row.get("input") or "").lower().rstrip(".")
        if not _domain_in_scope(host, asset):
            continue
        results.append({
            "host": host, "common_name": str(row.get("subject_cn") or row.get("cn") or "")[:200],
            "sans": [str(x)[:200] for x in (row.get("subject_an") or row.get("sans") or [])[:30]]
                if isinstance(row.get("subject_an") or row.get("sans") or [], list) else [],
            "tls_version": str(row.get("tls_version") or row.get("version") or "")[:80],
            "cipher": str(row.get("cipher") or "")[:120],
            "source": "tlsx", "scope_reference": asset.scope_reference,
            "signal_only": True,
        })
    return {"status": "COMPLETED", "results": results}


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
    if asset.asset_type == "URL":
        parsed_scope = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
        if parsed_scope.path not in {"", "/"}:
            return {"status": "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY", "endpoints": []}
    scope_regex = _katana_scope_regex(asset)
    raw = _run("katana", ["-u", start_url, "-d", "2", "-jc", "-jsonl",
        "-silent", "-fs", "fqdn", "-cs", scope_regex,
         "-c", "1", "-p", "1", "-rl", str(max(1, min(int(rate), 10))),
        "-delay", str(max(1, int(delay_seconds))), "-timeout", "8", "-retry", "0"], timeout=timeout,
        authorization_check=authorization_check)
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
            results["httpx"] = run_httpx_inventory(
                asset, urls, rate=rate, authorization_check=authorization_check
            )
        except UpstreamToolError as exc:
            results["httpx"] = {"status": "ERROR", "error": str(exc)[:160], "results": []}
    if shutil.which("tlsx"):
        try:
            results["tlsx"] = run_tlsx_inventory(
                asset, urls, authorization_check=authorization_check
            )
        except UpstreamToolError as exc:
            results["tlsx"] = {"status": "ERROR", "error": str(exc)[:160], "results": []}
    if shutil.which("katana") and base:
        try:
            results["katana"] = run_katana_crawl(
                asset, base, rate=rate, delay_seconds=delay_seconds,
                authorization_check=authorization_check
            )
        except UpstreamToolError as exc:
            results["katana"] = {"status": "ERROR", "error": str(exc)[:160], "endpoints": []}
    return {"status": "COMPLETED", "tools": results,
            "signal_only": True, "scope_reference": asset.scope_reference}
