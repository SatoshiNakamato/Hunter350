"""Scope-rechecked Nuclei adapter for resumable HTTP template validation.

Scanner matches are leads only. Raw request/response material is never retained.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from .hackerone import fetch_structured_scopes
from .policy import (
    activity_policy_allows,
    asset_automation_policy_status,
    automation_policy_status,
)
from .rate_policy import policy_rate_limit
from .scope import scope_asset_from_api, url_is_in_scope

__all__ = ["_current_assets", "_safe_targets", "asset_automation_policy_status",
           "automation_policy_status", "run_nuclei_batch"]

TEMPLATE_PREFLIGHT_VERSION = "6"
TEMPLATE_FINGERPRINT_CACHE_TTL_SECONDS = 300
_TEMPLATE_FINGERPRINT_CACHE: dict[str, tuple[float, int, int, dict]] = {}
_TEMPLATE_UPDATE_MEMORY: dict[str, dict] = {}


class NucleiPermissionError(RuntimeError):
    """Permission failure annotated with a safe operation stage, never a raw path."""

    def __init__(self, stage: str, cause: PermissionError):
        self.stage = str(stage)
        self.cause_type = type(cause).__name__
        self.errno = getattr(cause, "errno", None)
        super().__init__(f"Nuclei filesystem permission failure at {self.stage}.")


def _guard_nuclei_operation(stage: str, operation):
    """Attach a safe operation label to filesystem permission errors."""
    try:
        return operation()
    except PermissionError as exc:
        raise NucleiPermissionError(stage, exc) from exc



def _int_setting(name: str, default: int, minimum: int = 1,
                 maximum: int | None = None) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    value = max(minimum, value)
    return min(value, maximum) if maximum is not None else value


def _current_assets(program: dict) -> list:
    handle = str(program.get("handle") or "")
    assets = []
    if program.get("research_eligible") is not True:
        return assets
    for raw in fetch_structured_scopes(handle):
        asset = scope_asset_from_api(raw, handle)
        if not asset or not asset.eligible_for_submission:
            continue
        assets.append(asset)
    return assets


def nuclei_scope_fingerprint(program: dict) -> dict:
    """Fingerprint the current eligible scope records before honoring a completed scan cursor."""
    assets = _current_assets(program)
    material = "\n".join(sorted(
        "|".join((
            str(asset.scope_reference), str(asset.asset_type), str(asset.identifier),
            str(asset.instruction), str(asset.eligible_for_bounty),
            str(asset.eligible_for_submission),
        ))
        for asset in assets
    ))
    return {
        "digest": hashlib.sha256(material.encode("utf-8")).hexdigest(),
        "eligible_assets": len(assets),
    }


def _nuclei_template_root() -> Path:
    """Resolve one canonical template directory for updating, fingerprinting and scanning."""
    home = Path(os.getenv("HOME", "/data"))
    custom_templates = os.getenv("HUNTER350_NUCLEI_TEMPLATE_DIR", "").strip()
    return Path(custom_templates or os.getenv(
        "NUCLEI_TEMPLATES_DIR", str(home / "nuclei-templates")
    )).expanduser()


def _nuclei_process_env(home: str | Path) -> dict[str, str]:
    """Pin Go's XDG config/cache roots to writable persistent runtime storage."""
    home_path = Path(home).expanduser()
    config_home = Path(
        os.getenv("XDG_CONFIG_HOME", str(home_path / ".config"))
    ).expanduser()
    cache_home = Path(
        os.getenv("XDG_CACHE_HOME", str(home_path / ".cache"))
    ).expanduser()
    return {
        **os.environ,
        "HOME": str(home_path),
        "XDG_CONFIG_HOME": str(config_home),
        "XDG_CACHE_HOME": str(cache_home),
    }


def _sanitize_template_update_diagnostic(*parts: object) -> str:
    """Keep actionable updater errors while removing credentials and URL data."""
    decoded = []
    for part in parts:
        if isinstance(part, bytes):
            decoded.append(part.decode("utf-8", "replace"))
        elif part:
            decoded.append(str(part))
    raw = "\n".join(decoded)
    raw = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)
    raw = re.sub(r"https?://[^\s\"'<>]+", "[URL_REDACTED]", raw, flags=re.IGNORECASE)
    raw = re.sub(
        r"(?im)\b(authorization|proxy-authorization)\s*[:=]\s*[^\r\n]+",
        r"\1: [REDACTED]", raw,
    )
    raw = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+", r"\1 [REDACTED]", raw)
    raw = re.sub(
        r"(?i)\b(api[_-]?key|token|password|secret)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]", raw,
    )
    lines = []
    for line in raw.splitlines():
        collapsed = " ".join("".join(ch if ch >= " " else " " for ch in line).split())
        if collapsed:
            lines.append(collapsed)
    interesting = [
        line for line in lines
        if re.search(
            r"(?i)\b(err|wrn|warn|error|fail|fatal|invalid|timeout|refused|denied|parse|unmarshal|not found|no such)\b",
            line,
        )
    ]
    kept = interesting[:5] if interesting else lines[-5:]
    return " | ".join(kept)[:600]

def _template_update_memory() -> dict[str, dict]:
    """Process-local update throttle. A worker restart re-attempts the refresh.

    This fallback keeps a long-running worker from re-downloading the full
    template inventory every cycle even when the on-disk marker cannot be
    written (for example after ownership drift on the persistent volume).
    """
    return _TEMPLATE_UPDATE_MEMORY


def _template_update_retry_seconds() -> int:
    """Retry spacing after a failed template update (bounded 60-86400 seconds)."""
    return max(60, min(_int_setting("HUNTER350_NUCLEI_UPDATE_RETRY_SECONDS", 3600, 60), 86400))


def _template_update(binary: str, timeout: int = 300) -> dict:
    """Refresh official templates daily, but never trust a fresh marker over an empty inventory."""
    home = Path(os.getenv("HOME", "/data"))
    template_root = _nuclei_template_root()

    def template_count() -> int:
        try:
            return sum(
                1 for item in template_root.rglob("*")
                if item.is_file() and item.suffix.lower() in {".yaml", ".yml"}
            ) if template_root.is_dir() else 0
        except OSError:
            return 0

    available_before = template_count()
    marker = home / ".hunter350" / "nuclei-template-update.json"
    now = int(time.time())
    updated_at = 0
    failed_at = 0
    try:
        previous = json.loads(marker.read_text(encoding="utf-8"))
        updated_at = int(previous.get("updated_at", 0))
        failed_at = int(previous.get("failed_at", 0))
    except (OSError, ValueError, TypeError):
        pass
    memory_key = f"{template_root}|{home}"
    remembered = _template_update_memory().get(memory_key) or {}
    try:
        updated_at = max(updated_at, int(remembered.get("updated_at", 0)))
        failed_at = max(failed_at, int(remembered.get("failed_at", 0)))
    except (TypeError, ValueError):
        pass
    if now - updated_at < 86400 and available_before:
        return {"status": "CURRENT", "updated_at": updated_at,
                "templates_available": available_before,
                "available_before": available_before}
    if available_before and failed_at and now - failed_at < _template_update_retry_seconds():
        # Fail closed on refresh, but a flaky updater must not burn a full
        # download slot every cycle: retry after the configured backoff.
        return {"status": "RETRY_BACKOFF", "failed_at": failed_at,
                "templates_available": available_before,
                "available_before": available_before}

    def record(outcome: dict) -> dict:
        """Persist throttle state on disk and in-process; never fail the update over it."""
        entry = dict(outcome)
        entry.setdefault("available_before", available_before)
        stamp = {}
        if entry.get("status") == "UPDATED":
            stamp = {"updated_at": now, "last_status": "updated"}
        elif entry.get("status") == "UPDATE_FAILED":
            stamp = {"failed_at": now, "last_status": "failed"}
        if stamp:
            _template_update_memory()[memory_key] = stamp
            try:
                marker.parent.mkdir(parents=True, exist_ok=True)
                temp = marker.with_suffix(".tmp")
                temp.write_text(json.dumps(stamp), encoding="utf-8")
                os.replace(temp, marker)
                entry["marker_persisted"] = True
            except OSError as marker_exc:
                # The in-process throttle still holds this cycle; surface the
                # persistence problem so operators can fix the volume state.
                entry["marker_persisted"] = False
                entry["marker_error"] = type(marker_exc).__name__
        return entry

    try:
        # Nuclei's installer uses directory existence to distinguish a fresh
        # install from an update. Pre-creating an empty directory here makes
        # FreshInstallIfNotExists() incorrectly treat templates as installed.
        # Remove it only when it is genuinely empty; never delete operator data.
        try:
            template_root.rmdir()
        except OSError:
            pass
        result = subprocess.run(
            [binary, "-update-templates", "-update-template-dir", str(template_root)],
            capture_output=True, text=True, timeout=timeout, check=False,
            env=_nuclei_process_env(home),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        diagnostic = _sanitize_template_update_diagnostic(
            getattr(exc, "stdout", ""), getattr(exc, "stderr", ""), str(exc),
        )
        return record({"status": "UPDATE_FAILED", "error_type": type(exc).__name__,
                       "diagnostic": diagnostic,
                       "templates_available": template_count()})
    if result.returncode != 0:
        diagnostic = _sanitize_template_update_diagnostic(
            getattr(result, "stdout", ""), getattr(result, "stderr", ""),
        )
        return record({"status": "UPDATE_FAILED", "returncode": result.returncode,
                       "diagnostic": diagnostic,
                       "templates_available": template_count()})
    available_after = template_count()
    if available_after == 0:
        # Never stamp a successful update when the selected directory is still empty:
        # the next cycle must retry instead of suppressing updates for 24 hours.
        return {"status": "UPDATE_EMPTY", "templates_available": 0,
                "available_before": available_before}
    return record({"status": "UPDATED", "updated_at": now,
                   "templates_available": available_after})


def _safe_targets(program: dict, rows: list[dict]) -> tuple[list[dict], list]:
    assets = _current_assets(program)
    safe, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "").strip()
        scope_ref = str(row.get("scope_reference") or "").strip()
        try:
            parsed = urlsplit(url)
            if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                    or parsed.username or parsed.password or parsed.fragment):
                continue
            host_ip = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            try:
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    continue
            except ValueError:
                continue
            host_ip = None
        asset = next((
            item for item in assets
            if item.scope_reference == scope_ref and url_is_in_scope(url, item)
        ), None)
        if not asset:
            continue
        # Permit a literal private address only when the exact URL itself is
        # an eligible structured-scope asset. Never resolve arbitrary hostnames
        # into private space, and exclude loopback/link-local/reserved ranges.
        if host_ip is not None and not host_ip.is_global:
            if (asset.asset_type != "URL" or not host_ip.is_private
                    or host_ip.is_loopback or host_ip.is_link_local
                    or host_ip.is_multicast or host_ip.is_unspecified
                    or host_ip.is_reserved):
                continue
        key = (url, scope_ref)
        if key in seen:
            continue
        seen.add(key)
        if not activity_policy_allows(
            "Automated testing is permitted.", asset.instruction, activity="scanner"
        ):
            continue
        safe.append({
            "url": url, "scope_reference": scope_ref,
            "instruction": asset.instruction,
        })
    safe.sort(key=lambda item: (item["scope_reference"], item["url"]))
    return safe, assets


def _is_explicit_private_ip_target(row: dict) -> bool:
    """True only for a literal private IP carried by an exact URL scope record."""
    try:
        address = ipaddress.ip_address(urlsplit(str(row.get("url") or "")).hostname or "")
    except ValueError:
        return False
    return bool(
        address.is_private and not address.is_loopback and not address.is_link_local
        and not address.is_multicast and not address.is_unspecified and not address.is_reserved
    )


def _is_target_bound_host(value: object) -> bool:
    text = str(value or "").strip().strip("\"'")
    return bool(re.fullmatch(
        r"\{\{(?:Hostname|Host|BaseURL|RootURL)\}\}"
        r"(?::(?:[0-9]{1,5}|\{\{Port\}\}))?",
        text, re.IGNORECASE,
    ))



def _path_stays_within_url_scope(value: str, asset) -> bool:
    if not asset or asset.asset_type != "URL":
        return True
    base = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
    base_path = base.path or "/"
    if base_path == "/":
        return True
    text = str(value or "").strip().strip("\"'")
    if text.startswith("{{BaseURL}}"):
        suffix = text[len("{{BaseURL}}"):]
        path = re.split(r"[?#]", suffix, maxsplit=1)[0]
        decoded = path
        for _ in range(4):
            next_value = unquote(decoded)
            if next_value == decoded:
                break
            decoded = next_value
        return not any(part in {".", ".."} for part in decoded.split("/"))
    if text.startswith("{{RootURL}}"):
        suffix = text[len("{{RootURL}}"):]
        path = re.split(r"[?#]", suffix, maxsplit=1)[0] or "/"
        candidate = urlunsplit((base.scheme, base.netloc, path, "", ""))
        return url_is_in_scope(candidate, asset)
    scheme_host = re.match(
        r"^\{\{Scheme\}\}://\{\{Hostname\}\}(?::\{\{Port\}\})?(.*)$",
        text, re.IGNORECASE,
    )
    if scheme_host:
        suffix = scheme_host.group(1) or "/"
        path = re.split(r"[?#]", suffix, maxsplit=1)[0] or "/"
        candidate = urlunsplit((base.scheme, base.netloc, path, "", ""))
        return url_is_in_scope(candidate, asset)
    if re.match(r"(?i)^https?://", text):
        return False
    path = re.split(r"[?#]", text, maxsplit=1)[0] or "/"
    if not path.startswith("/"):
        decoded = path
        for _ in range(4):
            next_value = unquote(decoded)
            if next_value == decoded:
                break
            decoded = next_value
        return not any(part in {".", ".."} for part in decoded.split("/"))
    candidate = urlunsplit((base.scheme, base.netloc, path, "", ""))
    return url_is_in_scope(candidate, asset)


_SAFE_TEMPLATE_MACROS = {
    "baseurl", "rooturl", "scheme", "hostname", "port", "randstr", "interactsh-url",
}


def _template_macros_are_safe(value: object, *, owned_oast: bool,
                              allowed_variables: set[str] | None = None) -> bool:
    text = str(value or "")
    macros = re.findall(r"\{\{\s*([A-Za-z0-9_-]+)\s*\}\}", text)
    remainder = re.sub(r"\{\{\s*[A-Za-z0-9_-]+\s*\}\}", "", text)
    if "{{" in remainder or "}}" in remainder:
        return False
    return all(
        (macro.lower() in _SAFE_TEMPLATE_MACROS or macro in (allowed_variables or set()))
        and (macro.lower() != "interactsh-url" or owned_oast)
        for macro in macros
    )


def _is_target_bound_request_url(value: object, *, owned_oast: bool, asset=None,
                                 allowed_query_variables: set[str] | None = None) -> bool:
    """Accept relative target paths and exact target/OAST macros, never foreign authorities."""
    text = str(value or "").strip().strip("\"'")
    if not text or text.startswith("//") or "\\" in text:
        return False
    unknown_macros = [
        name for name in re.findall(r"\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}", text)
        if name.lower() not in _SAFE_TEMPLATE_MACROS
    ]
    query_start = text.find("?")
    for name in unknown_macros:
        marker = "{{" + name + "}}"
        if name not in (allowed_query_variables or set()) or query_start < 0 or text.find(marker) < query_start:
            return False
    sanitized = text
    for name in unknown_macros:
        sanitized = sanitized.replace("{{" + name + "}}", "payload")
    if not _template_macros_are_safe(sanitized, owned_oast=owned_oast):
        return False
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return False
    if re.match(r"(?i)^https?://", text):
        return bool(
            owned_oast
            and re.fullmatch(
                r"(?i)https://\{\{interactsh-url\}\}(?:/[^?#]*)?(?:\?[^#]*)?",
                text,
            )
        )
    if re.match(r"^\{\{(?:BaseURL|RootURL)\}\}(?:[/;?#]|$)", text, re.IGNORECASE):
        return _path_stays_within_url_scope(text, asset)
    if re.match(
        r"^\{\{Scheme\}\}://\{\{Hostname\}\}(?::\{\{Port\}\})?(?:/|$)",
        text, re.IGNORECASE,
    ):
        return _path_stays_within_url_scope(text, asset)
    if re.match(r"^\{\{interactsh-url\}\}(?:/|$)", text, re.IGNORECASE):
        return owned_oast
    if re.match(r"^\{\{[^}]+\}\}\s*://", text, re.IGNORECASE):
        return False
    return _path_stays_within_url_scope(text, asset) and not text.startswith("\\\\")


def _unsafe_live_template_payload(value: object) -> bool:
    """Reject payloads that can mutate data, exfiltrate secrets, or stress a live service."""
    text = str(value or "")
    if len(text) > 8192 or any(ord(char) < 32 and char not in "\t\r\n" for char in text):
        return True
    patterns = (
        r"(?i)\b(?:sleep|pg_sleep|benchmark|waitfor|dbms_lock|heavy_query|load_file|utl_http|xp_cmdshell|shutdown|reboot)\b",
        r"(?i)\b(?:drop|truncate|delete|insert|update|alter|create)\s+(?:table|database|user|schema|index|role)\b",
        r"(?i)\bunion\s+select\b",
        r"(?i)\b(?:or|and)\s+\d+\s*=\s*\d+\b",
        r"(?i)(?:file://|gopher://|dict://|ftp://|ldap://)",
        r"(?i)(?:127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google\.internal|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})",
        r"(?i)(?:/etc/passwd|/proc/self|win\.ini|boot\.ini|document\.cookie|localStorage|sessionStorage|onerror\s*=|<\s*script|javascript:)",
        r"(?i)(?:\.\./|%2e%2e%2f|%252e%252e%252f|php://|phar://|expect://|pickle|ysoserial|objectinputstream)",
        r"(?i)\b(?:curl|wget|powershell|cmd\.exe|nc|netcat|bash|sh|python|perl)\b",
        r"(?:;|&&|\|\||\$\(|\x60)",
    )
    return any(re.search(pattern, text) for pattern in patterns)


def _safe_read_only_graphql_body(body: object, headers: object) -> bool:
    """Permit only a body-only GraphQL __typename query; reject mutations and data reads."""
    if not isinstance(body, str) or len(body) > 2048 or not isinstance(headers, dict):
        return False
    content_type = next((str(value) for key, value in headers.items()
                         if str(key).lower() == "content-type"), "")
    if "application/json" not in content_type.lower():
        return False
    try:
        payload = json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict) or set(payload) != {"query"}:
        return False
    query = str(payload.get("query") or "").strip()
    return bool(re.fullmatch(
        r"(?is)(?:query(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*)?\{\s*__typename\s*\}",
        query,
    ))


def _payload_values_are_safe(value: object, template_path: Path) -> bool:
    """Validate inline payloads and every line of a referenced file within the template tree."""
    values = value if isinstance(value, list) else [value]
    if not values:
        return False
    for item in values:
        if not isinstance(item, str) or _unsafe_live_template_payload(item):
            return False
        candidate = Path(item)
        if candidate.is_absolute() or ".." in candidate.parts:
            return False
        if candidate.suffix.lower() in {".txt", ".lst", ".payload"}:
            resolved = (template_path.parent / candidate).resolve()
            root = template_path.parent.resolve()
            if root not in resolved.parents or not resolved.is_file():
                return False
            try:
                with resolved.open("r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        if _unsafe_live_template_payload(line.rstrip("\r\n")):
                            return False
            except OSError:
                return False
    return True


def _validate_template_fuzzing(document: dict, request: dict, method: str,
                               template_path: Path) -> bool:
    """Allow broad query-parameter DAST payload sets without unsafe methods or payloads."""
    if method != "GET":
        return False
    payloads = document.get("payloads")
    attack = str(document.get("attack") or "batteringram").strip().lower()
    if document.get("attack") is not None and payloads is None:
        return False
    if payloads is not None:
        if not isinstance(payloads, dict) or attack not in {"batteringram", "pitchfork"}:
            return False
        if not all(_payload_values_are_safe(value, template_path) for value in payloads.values()):
            return False
    fuzzing = request.get("fuzzing")
    if fuzzing is not None:
        if not isinstance(fuzzing, list) or not fuzzing:
            return False
        for rule in fuzzing:
            if not isinstance(rule, dict) or str(rule.get("part") or "").lower() != "query":
                return False
            if str(rule.get("mode") or "single").lower() not in {"single"}:
                return False
            fuzz_values = rule.get("fuzz")
            if fuzz_values is not None and not _payload_values_are_safe(fuzz_values, template_path):
                return False
    return True


def _template_is_scope_safe(path: Path, *, owned_oast: bool, asset=None) -> bool:
    """Accept scope-bound HTTP templates and non-destructive query DAST payloads."""
    try:
        import yaml
    except ImportError:
        return False
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        documents = [item for item in yaml.safe_load_all(source) if item is not None]
    except (OSError, yaml.YAMLError, TypeError, ValueError):
        return False
    if not documents:
        return False
    blocked_protocols = {
        "headless", "dns", "tcp", "file", "code", "javascript", "ssl",
        "websocket", "whois", "workflows", "workflow",
    }
    blocked_methods = {
        "DELETE", "TRACE", "CONNECT", "PURGE", "MKCOL", "MOVE", "COPY",
        "LOCK", "UNLOCK", "PROPPATCH", "BIND", "UNBIND", "LINK", "UNLINK",
        "SUBSCRIBE", "UNSUBSCRIBE", "PUT", "PATCH",
    }
    allowed_methods = {"GET", "HEAD", "OPTIONS", "POST"}
    blocked_tags = {
        "dos", "denial-of-service", "stress", "flood", "load-test",
        "bruteforce", "brute-force", "password-spray", "destructive",
        "credential-stuffing", "unsafe",
    }
    for document in documents:
        if not isinstance(document, dict):
            return False
        if any(key in document for key in blocked_protocols):
            return False
        if document.get("self-contained") is True or document.get("unsafe") is True:
            return False
        variables = document.get("variables")
        allowed_query_variables = set(variables) if isinstance(variables, dict) else set()
        payload_variables = document.get("payloads")
        if isinstance(payload_variables, dict):
            allowed_query_variables.update(str(name) for name in payload_variables)
        if variables is not None:
            if not isinstance(variables, dict):
                return False
            for variable_name, variable_value in variables.items():
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(variable_name)):
                    return False
                if not isinstance(variable_value, (str, int, float, bool)):
                    return False
                if isinstance(variable_value, str):
                    if re.search(r"(?i)(?:https?://|//)", variable_value):
                        return False
                    if not _template_macros_are_safe(
                        variable_value, owned_oast=owned_oast
                    ):
                        return False
        info = document.get("info")
        if not isinstance(info, dict):
            return False
        raw_tags = info.get("tags", [])
        if isinstance(raw_tags, str):
            tags = {part.strip().lower() for part in raw_tags.split(",") if part.strip()}
        elif isinstance(raw_tags, list):
            tags = {str(part).strip().lower() for part in raw_tags if str(part).strip()}
        else:
            return False
        if tags.intersection(blocked_tags):
            return False
        if "oast" in tags and not owned_oast:
            return False
        requests = document.get("http")
        if isinstance(requests, dict):
            requests = [requests]
        if not isinstance(requests, list) or not requests:
            return False
        for request in requests:
            if not isinstance(request, dict):
                return False
            method = str(request.get("method") or "GET").strip().upper()
            if method in blocked_methods or method not in allowed_methods:
                return False
            if any(key in request for key in ("flow", "unsafe", "pipeline")):
                return False
            if request.get("redirects") is True:
                return False
            headers = request.get("headers")
            if headers is not None:
                if not isinstance(headers, dict):
                    return False
                for key, value in headers.items():
                    if str(key).lower() in {"host", ":authority"} and not _is_target_bound_host(value):
                        return False
            body = request.get("body")
            if body not in (None, "") and not _safe_read_only_graphql_body(body, headers):
                return False
            if method == "POST" and not _safe_read_only_graphql_body(body, headers):
                return False
            if method != "GET" and (
                document.get("payloads") is not None or request.get("fuzzing") is not None
            ):
                return False
            if document.get("payloads") is not None or request.get("fuzzing") is not None:
                if not _validate_template_fuzzing(document, request, method, path):
                    return False
            host_value = request.get("host")
            if host_value is not None:
                host_values = host_value if isinstance(host_value, list) else [host_value]
                if not all(_is_target_bound_host(value) for value in host_values):
                    return False
            paths = request.get("path")
            if paths is not None:
                path_values = paths if isinstance(paths, list) else [paths]
                if not all(
                    _is_target_bound_request_url(
                        value, owned_oast=owned_oast, asset=asset,
                        allowed_query_variables=allowed_query_variables,
                    )
                    for value in path_values
                ):
                    return False
            raw_requests = request.get("raw")
            if raw_requests is not None:
                raw_values = raw_requests if isinstance(raw_requests, list) else [raw_requests]
                if len(raw_values) != 1 or method == "POST":
                    return False
                for raw in raw_values:
                    if not isinstance(raw, str):
                        return False
                    lines = raw.splitlines()
                    request_lines = []
                    for line in lines:
                        match = re.match(r"^\s*([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$", line, re.IGNORECASE)
                        if match:
                            request_lines.append(match)
                        host = re.match(r"(?i)^\s*(?:Host|:authority)\s*:\s*(.*?)\s*$", line)
                        if host and not _is_target_bound_host(host.group(1)):
                            return False
                    if len(request_lines) != 1:
                        return False
                    first_request = next((index for index, line in enumerate(lines)
                                          if re.match(r"^\s*[A-Z]+\s+\S+\s+HTTP/\d(?:\.\d)?\s*$", line, re.IGNORECASE)), -1)
                    if first_request < 0:
                        return False
                    blank = next((index for index in range(first_request + 1, len(lines))
                                  if not lines[index].strip()), len(lines))
                    if any(line.strip() for line in lines[blank + 1:]):
                        return False
                    for match in request_lines:
                        method_name = match.group(1).upper()
                        if method_name in blocked_methods or method_name not in {"GET", "HEAD", "OPTIONS"}:
                            return False
                        if not _is_target_bound_request_url(match.group(2), owned_oast=owned_oast, asset=asset):
                            return False
            if paths is None and raw_requests is None:
                return False
            request_text = json.dumps(request, sort_keys=True, default=str)
            if not _template_macros_are_safe(
                request_text, owned_oast=owned_oast,
                allowed_variables=allowed_query_variables,
            ):
                return False
    return True

def _template_filter_bucket(path: Path, *, owned_oast: bool, asset=None) -> str:
    """Return a safe, coarse reason for excluding a Nuclei template."""
    try:
        import yaml
    except ImportError:
        return "yaml_unavailable"
    try:
        documents = [item for item in yaml.safe_load_all(
            path.read_text(encoding="utf-8", errors="replace")
        ) if item is not None]
    except (OSError, yaml.YAMLError, TypeError, ValueError):
        return "yaml_parse_error"
    if not documents:
        return "empty_template"
    for document in documents:
        if not isinstance(document, dict):
            return "invalid_document"
        if any(key in document for key in {
            "headless", "dns", "tcp", "file", "code", "javascript", "ssl",
            "websocket", "whois", "workflows", "workflow",
        }):
            return "non_http_protocol"
        if document.get("self-contained") is True or document.get("unsafe") is True:
            return "explicitly_unsafe"
        info = document.get("info")
        if isinstance(info, dict):
            raw_tags = info.get("tags", [])
            tags = ({part.strip().lower() for part in raw_tags.split(",") if part.strip()}
                    if isinstance(raw_tags, str) else
                    {str(part).strip().lower() for part in raw_tags}
                    if isinstance(raw_tags, list) else set())
            if tags.intersection({"dos", "denial-of-service", "stress", "flood",
                                  "load-test", "bruteforce", "brute-force",
                                  "password-spray", "destructive",
                                  "credential-stuffing", "unsafe"}):
                return "unsafe_tags"
            if "oast" in tags and not owned_oast:
                return "unowned_oast"
        requests = document.get("http")
        if not isinstance(requests, (dict, list)) or not requests:
            return "no_http_request"
        request_rows = requests if isinstance(requests, list) else [requests]
        for request in request_rows:
            if isinstance(request, dict):
                method = str(request.get("method") or "GET").upper()
                if method not in {"GET", "HEAD", "OPTIONS", "POST"}:
                    return "unsafe_http_method"
                if method == "POST":
                    return "post_not_proven_read_only"
                if request.get("redirects") is True:
                    return "redirects_enabled"
                if request.get("body") not in (None, ""):
                    return "request_body_not_proven_read_only"
    return "scope_or_payload_or_request_filter"


def _prepare_scope_safe_templates(
    source_root: Path, destination: Path, *, owned_oast: bool, asset=None,
    diagnostics: dict | None = None,
    bucket_count: int = 1, bucket_index: int = 0,
) -> int:
    """Build an ephemeral tree containing same-origin, non-mutating HTTP templates."""
    accepted = 0
    copied_sibling_dirs: set[Path] = set()
    stats = diagnostics if diagnostics is not None else {}
    stats.setdefault("templates_discovered", 0)
    stats.setdefault("templates_rejected", 0)
    reasons = stats.setdefault("template_filter", {})
    for template in source_root.rglob("*"):
        if not template.is_file() or template.suffix.lower() not in {".yaml", ".yml"}:
            continue
        stats["templates_discovered"] += 1
        relative = template.relative_to(source_root)
        if bucket_count > 1 and _template_bucket_slot(
            str(relative), bucket_count
        ) != bucket_index:
            reasons["template_bucket_not_selected"] = int(
                reasons.get("template_bucket_not_selected", 0)) + 1
            continue
        if not _template_is_scope_safe(template, owned_oast=owned_oast, asset=asset):
            stats["templates_rejected"] += 1
            reason = _template_filter_bucket(template, owned_oast=owned_oast, asset=asset)
            reasons[reason] = int(reasons.get(reason, 0)) + 1
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            target.symlink_to(template)
        except OSError:
            shutil.copy2(template, target)
        # Related payload/resource files are shared by templates in a folder.
        # Copy their links once per source directory, not once per accepted YAML.
        if template.parent not in copied_sibling_dirs:
            copied_sibling_dirs.add(template.parent)
            for sibling in template.parent.rglob("*"):
                if sibling.is_file() and sibling.suffix.lower() not in {".yaml", ".yml"}:
                    relative_sibling = sibling.relative_to(template.parent)
                    sibling_target = target.parent / relative_sibling
                    sibling_target.parent.mkdir(parents=True, exist_ok=True)
                    if not sibling_target.exists():
                        try:
                            sibling_target.symlink_to(sibling)
                        except OSError:
                            shutil.copy2(sibling, sibling_target)
        accepted += 1
    stats["templates_accepted"] = accepted
    return accepted


def owned_interactsh_url() -> str:
    """Accept OAST only after an explicit operator ownership declaration and HTTPS URL validation."""
    if os.getenv("HUNTER350_NUCLEI_INTERACTSH_OWNED", "").strip().lower() not in {"true", "1", "yes"}:
        return ""
    value = os.getenv("HUNTER350_NUCLEI_INTERACTSH_URL", "").strip()
    try:
        parsed = urlsplit(value)
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.fragment):
            return ""
        return value
    except ValueError:
        return ""


def nuclei_template_fingerprint(*, cache_ttl_seconds: int = TEMPLATE_FINGERPRINT_CACHE_TTL_SECONDS) -> dict:
    """Refresh templates and reuse a short-lived exact inventory digest between program cycles."""
    binary = shutil.which("nuclei")
    if not binary:
        return {"status": "NUCLEI_BINARY_UNAVAILABLE", "digest": ""}
    update = _template_update(binary)
    template_root = _nuclei_template_root()
    if not template_root.is_dir():
        return {"status": "NUCLEI_TEMPLATE_DIRECTORY_MISSING", "digest": "",
                "template_update": update}
    try:
        root_stat = template_root.stat()
    except OSError:
        root_stat = None
    cache_key = str(template_root.resolve())
    now_mono = time.time()
    cached = _TEMPLATE_FINGERPRINT_CACHE.get(cache_key)
    ttl = max(0, min(int(cache_ttl_seconds), 3600))
    if (root_stat is not None and cached is not None
            and now_mono - cached[0] < ttl
            and cached[1] == root_stat.st_mtime_ns
            and cached[2] == root_stat.st_ino):
        return {**cached[3], "template_update": update, "fingerprint_cache": "HIT"}
    digest = hashlib.sha256()
    digest.update(TEMPLATE_PREFLIGHT_VERSION.encode("ascii"))
    for template in sorted(template_root.rglob("*")):
        if template.is_file() and template.suffix.lower() in {".yaml", ".yml"}:
            try:
                digest.update(str(template.relative_to(template_root)).encode("utf-8"))
                digest.update(template.read_bytes())
            except OSError:
                continue
    result = {"status": "READY", "digest": digest.hexdigest(),
              "template_update": update, "template_directory": str(template_root),
              "fingerprint_cache": "MISS"}
    if root_stat is not None:
        _TEMPLATE_FINGERPRINT_CACHE[cache_key] = (
            now_mono, root_stat.st_mtime_ns, root_stat.st_ino,
            {key: value for key, value in result.items() if key != "template_update"},
        )
    return result


def _policy_rate_limit(policy: str, configured_rate: int) -> tuple[int, str]:
    return policy_rate_limit(policy, configured_rate)

def _scope_snapshot_matches(program: dict, page: list[dict], expected_digest: str) -> bool:
    """Fail closed when current program policy or exact structured scope changes."""
    try:
        from .hackerone import fetch_program_details
        handle = str(program.get("handle") or "").strip()
        fresh_program = fetch_program_details(handle)
        if (fresh_program.get("handle") != handle
                or fresh_program.get("research_eligible") is not True):
            return False
        fresh_rows, fresh_assets = _safe_targets(fresh_program, page)
        page_scope_refs = {str(row.get("scope_reference") or "") for row in page}
        if not any(
            asset.scope_reference in page_scope_refs
            and activity_policy_allows(
                str(fresh_program.get("policy") or ""),
                asset.instruction,
                activity="scanner",
            )
            for asset in fresh_assets
        ):
            return False
        material = "\n".join(sorted(
            "|".join((str(asset.scope_reference), str(asset.asset_type),
                      str(asset.identifier), str(asset.instruction),
                      str(asset.eligible_for_submission), str(asset.eligible_for_bounty)))
            for asset in fresh_assets
        ))
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
        return (
            digest == expected_digest
            and {(row["url"], row["scope_reference"]) for row in fresh_rows}
                == {(row["url"], row["scope_reference"]) for row in page}
        )
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return False


_TEMPLATE_VALIDATION_CACHE: set[tuple[str, str, str]] = set()


def _validation_retry_seconds() -> int:
    """Retry spacing after a failed template validation (bounded 60-86400 seconds)."""
    return max(60, min(_int_setting("HUNTER350_NUCLEI_VALIDATION_RETRY_SECONDS", 3600, 60), 86400))


def _failing_template_files(*outputs: object, template_dir: Path) -> list[Path]:
    """Extract staged template paths that nuclei itself reported as unparseable."""
    by_name: dict[str, Path] = {}
    by_rel: dict[str, Path] = {}
    for staged in template_dir.rglob("*"):
        if staged.is_file() and staged.suffix.lower() in {".yaml", ".yml"}:
            by_name.setdefault(staged.name, staged)
            rel = str(staged.relative_to(template_dir)).replace("\\", "/")
            by_rel.setdefault(rel, staged)
    found: dict[str, Path] = {}
    for text in outputs:
        for line in str(text or "").splitlines():
            if ".yaml" not in line and ".yml" not in line:
                continue
            if not re.search(r"(?i)error|invalid|could not|failed|warn|unmarshal|parse", line):
                continue
            for match in re.findall(r"[\w./\\\-]+\.ya?ml", line):
                normalized = match.replace("\\", "/").strip()
                candidate = by_rel.get(normalized.lstrip("./"))
                if candidate is None and "/" in normalized:
                    suffix_hits = [rel for rel in by_rel if normalized.endswith("/" + rel)]
                    if suffix_hits:
                        candidate = by_rel[max(suffix_hits, key=len)]
                if candidate is None and "/" not in normalized.rstrip("/"):
                    candidate = by_name.get(normalized.rsplit("/", 1)[-1])
                if candidate is not None:
                    found[str(candidate)] = candidate
    return list(found.values())


def _validation_chunk_size() -> int:
    """Templates validated per call (bounded 25-2000; default 400)."""
    return _int_setting("HUNTER350_NUCLEI_VALIDATE_CHUNK", 400, 25, 2000)


def _template_bucket_slot(relative_path: str, bucket_count: int) -> int:
    """Stable, balanced slot for a template path across bucket rotations."""
    if bucket_count <= 1:
        return 0
    digest = hashlib.sha256(relative_path.replace("\\", "/").encode("utf-8")).hexdigest()
    return int(digest[:8], 16) % bucket_count


def _template_bucket_count() -> int:
    """Template buckets rotated per scan cycle (1 disables bucketing; default 32).

    Each cycle stages, validates and scans one deterministic ~1/N slice of the
    scope-safe template inventory, bounding Nuclei's in-process template memory
    on small workers; the rotation cursor advances after each completed scan so
    full template coverage is reached every N cycles. The content-keyed
    validation cache makes re-visits of a bucket essentially free.
    """
    return _int_setting("HUNTER350_NUCLEI_TEMPLATE_BUCKETS", 32, 1, 64)


def _template_bucket_state(state_base: Path, bucket_count: int) -> int:
    try:
        loaded = json.loads(
            (state_base / "template-bucket.json").read_text(encoding="utf-8")
        )
        index = int(loaded.get("index", 0))
    except (OSError, ValueError, TypeError):
        index = 0
    if bucket_count <= 1:
        return 0
    return index % bucket_count


def _advance_template_bucket(state_base: Path, bucket_count: int) -> int:
    if bucket_count <= 1:
        return 0
    try:
        loaded = json.loads(
            (state_base / "template-bucket.json").read_text(encoding="utf-8")
        )
        index = int(loaded.get("index", 0))
    except (OSError, ValueError, TypeError):
        index = 0
    next_index = (index + 1) % bucket_count
    payload = {"index": next_index, "updated_at": int(time.time())}
    try:
        state_base.mkdir(parents=True, exist_ok=True)
        temporary = state_base / ".template-bucket.tmp"
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(temporary, state_base / "template-bucket.json")
    except OSError:
        pass
    return next_index


def _validation_cache_dir(template_dir: Path) -> Path:
    """Content-keyed validation cache shared across per-pagination staging keys."""
    return template_dir.parent.parent / "template-validation-cache"


def _template_content_digest(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(65536), b""):
                digest.update(block)
    except OSError:
        return ""
    return digest.hexdigest()


def _cached_validation_status(cache_dir: Path, content_digest: str) -> str:
    if not content_digest:
        return ""
    try:
        entry = json.loads(
            (cache_dir / f"{content_digest}.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError, TypeError):
        return ""
    status = str(entry.get("status") or "") if isinstance(entry, dict) else ""
    return status if status in {"ok", "failed"} else ""


def _write_validation_cache_status(
    cache_dir: Path, content_digest: str, status: str, detail: str = "",
) -> None:
    if not content_digest:
        return
    payload = {"status": status}
    if detail:
        payload["detail"] = str(detail)[:200]
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        temporary = cache_dir / f".{content_digest}.tmp"
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(temporary, cache_dir / f"{content_digest}.json")
    except OSError:
        pass


def _validate_scope_safe_templates(
    binary: str, template_dir: Path, validation_digest: str, home: str,
    diagnostics: dict | None = None,
) -> bool:
    """Validate staged templates with content-keyed, resumable chunked runs.

    Validation progress is cached per template content digest in a shared cache
    directory, so pagination-induced staging keys, template repository updates
    and worker restarts never restart validation from zero. Each call validates
    at most HUNTER350_NUCLEI_VALIDATE_CHUNK unvalidated templates (bounded
    25-2000; default 400), keeping one attempt well inside the validation
    timeout even on small-vCPU workers; repeated calls make monotonic progress
    until every staged template is validated. After a chunk timeout the next
    chunk is halved so slow workers still advance instead of stalling at the
    same wall. Nuclei-rejected templates are excluded from the staged tree and
    remembered as failed by content digest. Scanning still runs exclusively
    with validated templates - the stage stays fail-closed.
    """
    stats = diagnostics if diagnostics is not None else {}
    try:
        resolved_dir = str(template_dir.resolve(strict=True))
        resolved_binary = str(Path(binary).resolve(strict=True))
        if not template_dir.is_dir() or not os.access(template_dir, os.R_OK | os.X_OK):
            stats["validation_error"] = "TEMPLATE_DIRECTORY_UNREADABLE"
            return False
        if not os.access(resolved_binary, os.X_OK):
            stats["validation_error"] = "BINARY_NOT_EXECUTABLE"
            return False
    except OSError as exc:
        stats["validation_error"] = type(exc).__name__
        return False
    cache_key = (resolved_binary, resolved_dir, str(validation_digest))
    if cache_key in _TEMPLATE_VALIDATION_CACHE:
        return True
    cache_dir = _validation_cache_dir(template_dir)
    staged_files = sorted(
        item for item in template_dir.rglob("*")
        if item.is_file() and item.suffix.lower() in {".yaml", ".yml"}
    )
    ok_entries: list[tuple[Path, str]] = []
    unknown: list[tuple[Path, str]] = []
    excluded_failed = 0
    blocking_failed = 0
    for staged in staged_files:
        content_digest = _template_content_digest(staged)
        status = _cached_validation_status(cache_dir, content_digest)
        if status == "ok":
            ok_entries.append((staged, content_digest))
        elif status == "failed":
            # Remembered-rejected content: drop it from this staged tree so a
            # scan never receives an unvalidated template.
            try:
                staged.unlink()
                excluded_failed += 1
            except OSError:
                blocking_failed += 1
        else:
            unknown.append((staged, content_digest))
    if excluded_failed:
        stats["validation_templates_excluded"] = excluded_failed
    total = len(ok_entries) + len(unknown) + excluded_failed + blocking_failed
    if not unknown:
        if blocking_failed:
            stats["validation_error"] = "VALIDATION_EXCLUSION_FAILED"
            stats["validation_progress_validated"] = len(ok_entries)
            stats["validation_progress_total"] = total
            return False
        if staged_files:
            _TEMPLATE_VALIDATION_CACHE.add(cache_key)
        try:
            (template_dir.parent / "template-validation.state.json").unlink(missing_ok=True)
        except OSError:
            pass
        stats["validation_progress_validated"] = len(ok_entries)
        stats["validation_progress_total"] = total
        return True
    state_file = template_dir.parent / "template-validation.state.json"
    try:
        previous_state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        previous_state = {}
    if (str(previous_state.get("digest") or "") == str(validation_digest)
            and previous_state.get("status") == "FAILED"):
        try:
            failed_at = int(previous_state.get("failed_at", 0))
        except (TypeError, ValueError):
            failed_at = 0
        if time.time() - failed_at < _validation_retry_seconds():
            stats.update(previous_state.get("diagnostics") or {})
            stats["validation_deferred"] = True
            stats["validation_progress_validated"] = len(ok_entries)
            stats["validation_progress_total"] = total
            return False
    try:
        next_chunk_state = int(previous_state.get("next_chunk") or 0)
    except (TypeError, ValueError):
        next_chunk_state = 0
    chunk_limit = _validation_chunk_size()
    if next_chunk_state:
        chunk_limit = max(25, min(chunk_limit, next_chunk_state))

    def record_failure(extra: dict) -> bool:
        stats.update(extra)
        payload = {
            "digest": str(validation_digest),
            "status": "FAILED",
            "failed_at": int(time.time()),
            "next_chunk": int(stats.get("validation_next_chunk") or 0),
            "diagnostics": {key: str(value)[:400] for key, value in stats.items()},
        }
        try:
            temp = state_file.with_suffix(".tmp")
            temp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(temp, state_file)
        except OSError:
            pass
        return False

    def run_validate(chunk_files: list[Path]) -> subprocess.CompletedProcess:
        # Nuclei initializes its own config/cache directories even for -validate.
        # Isolate that initialization in a fresh writable temporary HOME instead
        # of depending on ownership of nested directories on the persistent volume.
        # -duc is essential: without it nuclei runs its own template installer on
        # every invocation (fresh HOME -> FreshInstallIfNotExists downloads the
        # whole template repository over the network), which made validation
        # stall until the timeout. The empty default-templates directory is
        # belt-and-braces: nuclei's installer treats any existing directory as
        # "installed". -validate accepts repeated -t flags, which enables
        # resumable per-chunk validation of individual template files.
        with tempfile.TemporaryDirectory(prefix="hunter350-nuclei-validate-") as validation_home:
            validation_root = Path(validation_home)
            config_home = validation_root / ".config"
            cache_home = validation_root / ".cache"
            config_home.mkdir(mode=0o700)
            cache_home.mkdir(mode=0o700)
            (validation_root / "nuclei-templates").mkdir()
            process_env = _nuclei_process_env(validation_home)
            process_env["HOME"] = validation_home
            process_env["XDG_CONFIG_HOME"] = str(config_home)
            process_env["XDG_CACHE_HOME"] = str(cache_home)
            command = [resolved_binary, "-validate", "-duc", "-no-color"]
            for chunk_file in chunk_files:
                command += ["-t", str(Path(chunk_file).resolve())]
            return subprocess.run(
                command,
                capture_output=True, text=True,
                timeout=_int_setting("HUNTER350_NUCLEI_VALIDATE_TIMEOUT", 900, 60, 3600),
                check=False,
                env=process_env, cwd=validation_home,
            )

    chunk_entries = unknown[:chunk_limit]
    pending = list(chunk_entries)
    excluded_now: list[str] = []
    while pending:
        try:
            result = run_validate([staged for staged, _digest in pending])
        except subprocess.TimeoutExpired as exc:
            return record_failure({
                "validation_error": "TIMEOUT",
                "validation_diagnostic": _sanitize_template_update_diagnostic(
                    getattr(exc, "stdout", ""), getattr(exc, "stderr", ""), str(exc),
                ),
                "validation_chunk_size": len(pending),
                "validation_next_chunk": max(25, len(chunk_entries) // 2),
                "validation_progress_validated": len(ok_entries),
                "validation_progress_total": total,
            })
        except OSError as exc:
            return record_failure({"validation_error": type(exc).__name__})
        if result.returncode == 0:
            for _staged, content_digest in pending:
                _write_validation_cache_status(cache_dir, content_digest, "ok")
            ok_entries.extend(pending)
            pending = []
            break
        try:
            reported = _failing_template_files(
                result.stdout, result.stderr, template_dir=template_dir
            )
        except Exception:  # noqa: BLE001 - diagnostic parsing must not crash validation
            reported = []
        pending_paths = {str(staged) for staged, _digest in pending}
        failing: dict[str, Path] = {
            str(candidate): candidate for candidate in reported
            if str(candidate) in pending_paths
        }
        if not failing or len(failing) > len(pending) // 2:
            return record_failure({
                "validation_error": "VALIDATE_EXIT_NONZERO",
                "validation_returncode": int(result.returncode),
                "validation_diagnostic": _sanitize_template_update_diagnostic(
                    getattr(result, "stdout", ""), getattr(result, "stderr", ""),
                ),
                "validation_chunk_size": len(pending),
                "validation_progress_validated": len(ok_entries),
                "validation_progress_total": total,
            })
        for path in failing.values():
            content_digest = next(
                digest for staged, digest in pending if str(staged) == str(path)
            )
            _write_validation_cache_status(
                cache_dir, content_digest, "failed", detail="nuclei rejected template",
            )
            try:
                path.unlink()
                excluded_now.append(path.name)
            except OSError:
                pass
        pending = [
            (staged, digest) for staged, digest in pending
            if str(staged) not in failing
        ]
    if excluded_now:
        stats["validation_templates_excluded"] = excluded_failed + len(excluded_now)
        stats["validation_exclusion_sample"] = ";".join(excluded_now[:10])
    remaining = len(unknown) - len(chunk_entries)
    stats["validation_progress_validated"] = len(ok_entries)
    stats["validation_progress_total"] = total
    if remaining > 0:
        stats["validation_error"] = "VALIDATION_IN_PROGRESS"
        stats["validation_remaining"] = remaining
        return False
    _TEMPLATE_VALIDATION_CACHE.add(cache_key)
    try:
        state_file.unlink(missing_ok=True)
    except OSError:
        pass
    return True


def _append_sanitized_nuclei_output(raw_path: Path, safe_path: Path) -> int:
    """Persist only match metadata; never retain extracted values or raw HTTP material."""
    sanitized = []
    try:
        raw_lines = raw_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        raw_lines = []
    for line in raw_lines:
        try:
            match = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(match, dict):
            continue
        info = match.get("info") if isinstance(match.get("info"), dict) else {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [item.strip() for item in tags.split(",") if item.strip()]
        if not isinstance(tags, list):
            tags = []
        safe = {
            "template-id": str(match.get("template-id") or "")[:160],
            "matched-at": str(match.get("matched-at") or "")[:1000],
            "host": str(match.get("host") or "")[:300],
            "matcher-name": str(match.get("matcher-name") or "")[:120],
            "type": str(match.get("type") or "")[:40],
            "info": {
                "name": str(info.get("name") or "")[:240],
                "severity": str(info.get("severity") or "unknown")[:40],
                "tags": [str(tag)[:60] for tag in tags[:30]],
            },
        }
        if safe["template-id"] and (safe["matched-at"] or safe["host"]):
            sanitized.append(safe)
    if sanitized:
        existing = []
        try:
            for line in safe_path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                    if isinstance(row, dict):
                        existing.append(row)
                except json.JSONDecodeError:
                    continue
        except OSError:
            pass
        seen = {json.dumps(row, sort_keys=True) for row in existing}
        for row in sanitized:
            key = json.dumps(row, sort_keys=True)
            if key not in seen:
                existing.append(row)
                seen.add(key)
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        temp = safe_path.with_suffix(".tmp")
        temp.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in existing),
            encoding="utf-8",
        )
        os.replace(temp, safe_path)
    try:
        raw_path.unlink(missing_ok=True)
    except OSError:
        pass
    return len(sanitized)


def run_nuclei_batch(
    program: dict, targets: list[dict], *, start_offset: int = 0,
    cursor_digest: str = "", max_targets: int = 25,
    template_fingerprint: dict | None = None,
) -> dict:
    """Run a resumable low-rate HTTP Nuclei batch against current in-scope URLs."""
    if program.get("research_eligible") is not True:
        return {"status": "PROGRAM_NOT_RESEARCH_ELIGIBLE", "results": [], "checks_run": 0,
                "candidate_endpoints": 0, "processed_endpoints": 0,
                "next_offset": 0, "cycle_complete": False, "coverage_complete": False}
    rows, assets = _safe_targets(program, targets or [])
    digest = hashlib.sha256("\n".join(
        row["scope_reference"] + "|" + row["url"] for row in rows
    ).encode("utf-8")).hexdigest()
    total = len(rows)
    offset = max(0, int(start_offset or 0))
    if cursor_digest and cursor_digest != digest:
        offset = 0
    if total and offset >= total:
        offset = 0
    if not total:
        return {"status": "NO_ELIGIBLE_TARGETS", "results": [], "checks_run": 0,
                "candidate_endpoints": 0, "processed_endpoints": 0,
                "next_offset": 0, "inventory_digest": digest,
                "cycle_complete": True, "coverage_complete": True}
    page_size = max(1, int(max_targets))
    page = rows[offset:offset + page_size]
    # A single template set is filtered against one exact HackerOne scope
    # record at a time, so URL-path scopes cannot inherit another asset's paths.
    page_scope_ref = page[0]["scope_reference"]
    page = [row for row in page if row["scope_reference"] == page_scope_ref]
    page_size = len(page)
    private_index = next((
        index for index, row in enumerate(page)
        if _is_explicit_private_ip_target(row)
    ), None)
    private_ip_page = False
    if private_index is not None:
        if private_index == 0:
            page = page[:1]
            page_size = 1
            private_ip_page = True
        else:
            page = page[:private_index]
            page_size = len(page)
    page_asset = next((item for item in assets if item.scope_reference == page_scope_ref), None)
    if page_asset is None:
        return {"status": "SCOPE_ASSET_MISSING", "results": [], "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": False, "coverage_complete": False}
    if not activity_policy_allows(
        str(program.get("policy") or ""), page_asset.instruction,
        activity="scanner",
    ):
        return {"status": "NUCLEI_ACTIVITY_NOT_AUTHORIZED", "results": [], "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": True, "coverage_complete": False}
    if os.getenv("HUNTER350_NUCLEI_ENABLED", "true").strip().lower() != "true":
        return {"status": "DISABLED_BY_CONFIGURATION", "results": [], "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": True, "coverage_complete": False}
    binary = shutil.which("nuclei")
    if not binary:
        return {"status": "NUCLEI_BINARY_UNAVAILABLE", "results": [], "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": True, "coverage_complete": False}
    fingerprint = template_fingerprint if isinstance(template_fingerprint, dict) else nuclei_template_fingerprint()
    update = fingerprint.get("template_update", {"status": fingerprint.get("status", "UNKNOWN")})
    home = os.getenv("HOME", "/data")
    template_root = _nuclei_template_root()
    if not template_root.is_dir():
        return {"status": "NUCLEI_TEMPLATE_DIRECTORY_MISSING", "results": [], "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": True, "coverage_complete": False,
                "template_update": update}
    configured_rate = _int_setting("HUNTER350_NUCLEI_RATE_LIMIT", 10, 1)
    asset_policy_text = "\\n".join(
        str(row.get("instruction") or "") for row in page
    )
    rate, rate_duration = _policy_rate_limit(
        str(program.get("policy") or "") + "\\n" + asset_policy_text,
        configured_rate,
    )
    timeout = _int_setting("HUNTER350_NUCLEI_REQUEST_TIMEOUT", 8, 3, 60)
    process_timeout = _int_setting("HUNTER350_NUCLEI_PROCESS_TIMEOUT", 1800, 60, 7200)
    # Keep the default worker footprint appropriate for small 0.2-vCPU containers;
    # operators may raise these explicitly when CPU capacity is available.
    # One worker and one target per batch keep scans responsive under the
    # common 0.2-vCPU service quota; higher values remain operator-configurable.
    concurrency = _int_setting("HUNTER350_NUCLEI_CONCURRENCY", 1, 1)
    bulk_size = _int_setting("HUNTER350_NUCLEI_BULK_SIZE", 1, 1)
    retries = _int_setting("HUNTER350_NUCLEI_RETRIES", 1, 0, 5)
    results = []
    # Keep inputs, staged templates, sanitized matches and resume state on the
    # persistent volume. Raw Nuclei output is ephemeral and sanitized before persistence.
    template_digest_value = str(fingerprint.get("digest") or "")
    interactsh = owned_interactsh_url()
    interactsh_token = os.getenv("HUNTER350_NUCLEI_INTERACTSH_TOKEN", "").strip()
    oast_fingerprint = hashlib.sha256((interactsh + "|" + interactsh_token).encode()).hexdigest()
    scope_material = "\n".join(sorted(
        "|".join((str(asset.scope_reference), str(asset.asset_type),
                  str(asset.identifier), str(asset.instruction),
                  str(asset.eligible_for_submission), str(asset.eligible_for_bounty)))
        for asset in assets
    ))
    scope_digest = hashlib.sha256(scope_material.encode("utf-8")).hexdigest()
    state_key = hashlib.sha256(
        f"{digest}|{offset}|{template_digest_value}|{oast_fingerprint}|{scope_digest}".encode()
    ).hexdigest()[:32]
    state_base = Path(os.getenv(
        "HUNTER350_NUCLEI_STATE_DIR",
        str(Path(home) / ".hunter350" / "nuclei-state"),
    )).expanduser()
    state_root = state_base / state_key
    _guard_nuclei_operation("state_directory_create", lambda: state_root.mkdir(parents=True, exist_ok=True))
    target_file = state_root / "targets.txt"
    output_file = state_root / "matches.jsonl"
    raw_fd, raw_output_name = _guard_nuclei_operation(
        "temporary_output_create",
        lambda: tempfile.mkstemp(prefix="hunter350-nuclei-", suffix=".raw.jsonl"),
    )
    os.close(raw_fd)
    raw_output_file = Path(raw_output_name)
    resume_file = state_root / "resume.cfg"
    safe_template_dir = state_root / "scope-safe-templates"
    _guard_nuclei_operation(
        "target_inventory_write",
        lambda: target_file.write_text("\n".join(row["url"] for row in page) + "\n", encoding="utf-8"),
    )
    ready_marker = state_root / "scope-safe-templates.ready"
    # The bucket slice is chosen before the marker check so a staged tree from
    # an older deployment (pre-bucketing, or a different bucket rotation) is
    # detected as stale and restaged. Restaging is cheap: the content-keyed
    # validation cache survives, so already-validated templates in the new
    # slice validate instantly.
    bucket_count = _template_bucket_count()
    if bucket_count > 1:
        # Bucketing pays off only when the inventory is large; a small
        # inventory is scanned whole (and never lands in an empty bucket).
        discovered_yaml = sum(
            1 for item in template_root.rglob("*")
            if item.is_file() and item.suffix.lower() in {".yaml", ".yml"}
        )
        if discovered_yaml < bucket_count * 50:
            bucket_count = 1
    bucket_index = _template_bucket_state(state_base, bucket_count)
    expected_marker = f"v2:{bucket_count}:{bucket_index}:{template_digest_value}"
    if safe_template_dir.exists():
        try:
            marker_content = (
                ready_marker.read_text(encoding="utf-8").strip()
                if ready_marker.is_file() else ""
            )
        except OSError:
            marker_content = ""
        if marker_content != expected_marker:
            _guard_nuclei_operation(
                "stale_template_stage_remove", lambda: shutil.rmtree(safe_template_dir)
            )
            ready_marker.unlink(missing_ok=True)
    template_diagnostics = {}
    staging_diagnostics_file = state_root / "template-staging-diagnostics.json"
    if not safe_template_dir.exists():
        template_diagnostics["template_bucket_count"] = bucket_count
        template_diagnostics["template_bucket_index"] = bucket_index
        safe_template_count = _guard_nuclei_operation(
            "scope_safe_template_staging",
            lambda: _prepare_scope_safe_templates(
                template_root, safe_template_dir, owned_oast=bool(interactsh),
                asset=page_asset, diagnostics=template_diagnostics,
                bucket_count=bucket_count, bucket_index=bucket_index,
            ),
        )
        _guard_nuclei_operation(
            "template_ready_marker_write",
            lambda: ready_marker.write_text(expected_marker, encoding="utf-8"),
        )
        try:
            staging_diagnostics_file.write_text(
                json.dumps(template_diagnostics, sort_keys=True), encoding="utf-8"
            )
        except OSError:
            pass
    else:
        safe_template_count = sum(
            1 for item in safe_template_dir.rglob("*")
            if (item.is_file() or item.is_symlink())
            and item.suffix.lower() in {".yaml", ".yml"}
        )
        try:
            loaded = json.loads(staging_diagnostics_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                template_diagnostics.update(loaded)
        except (OSError, ValueError, TypeError):
            pass
    if safe_template_count == 0:
        # Do not persist an empty "ready" stage: a later worker cycle must
        # re-evaluate the source inventory and retain fresh rejection counts.
        shutil.rmtree(safe_template_dir, ignore_errors=True)
        ready_marker.unlink(missing_ok=True)
        return {"status": "NUCLEI_NO_SCOPE_SAFE_TEMPLATES", "results": [],
                "checks_run": 0, "candidate_endpoints": total,
                "processed_endpoints": 0, "next_offset": offset,
                "inventory_digest": digest, "cycle_complete": True,
                "coverage_complete": False, "template_update": update,
                "templates_discovered": int(template_diagnostics.get("templates_discovered", 0)),
                "templates_accepted": 0,
                "template_rejection_count": int(template_diagnostics.get("templates_rejected", 0)),
                "template_filter": dict(template_diagnostics.get("template_filter", {}))}
    staged_material = [template_digest_value, oast_fingerprint, scope_digest]
    for staged in sorted(safe_template_dir.rglob("*")):
        if staged.is_file() and staged.suffix.lower() in {".yaml", ".yml"}:
            try:
                staged_material.append(str(staged.relative_to(safe_template_dir)))
                staged_material.append(hashlib.sha256(staged.read_bytes()).hexdigest())
            except OSError:
                return {"status": "NUCLEI_TEMPLATE_INVENTORY_READ_FAILED", "results": [],
                        "checks_run": 0, "candidate_endpoints": total,
                        "processed_endpoints": 0, "next_offset": offset,
                        "inventory_digest": digest, "cycle_complete": False,
                        "coverage_complete": False, "template_update": update}
    validation_digest = hashlib.sha256("|".join(staged_material).encode()).hexdigest()
    if not _guard_nuclei_operation(
        "template_validation", lambda: _validate_scope_safe_templates(
            binary, safe_template_dir, validation_digest, home,
            diagnostics=template_diagnostics,
        )
    ):
        return {"status": "NUCLEI_TEMPLATE_VALIDATION_FAILED", "results": [],
                "checks_run": 0, "candidate_endpoints": total,
                "processed_endpoints": 0, "next_offset": offset,
                "inventory_digest": digest, "cycle_complete": False,
                "coverage_complete": False, "template_validation": "FAILED",
                "template_update": update,
                "templates_discovered": int(template_diagnostics.get("templates_discovered", 0)),
                "templates_accepted": int(template_diagnostics.get("templates_accepted", safe_template_count)),
                "template_rejection_count": int(template_diagnostics.get("templates_rejected", 0)),
                "template_filter": dict(template_diagnostics.get("template_filter", {})),
                "template_validation_diagnostics": {
                    key: value for key, value in template_diagnostics.items()
                    if key.startswith("validation_")
                }}
    command = [
        binary, "-l", str(target_file),
        "-templates", str(safe_template_dir),
        "-include-templates", str(safe_template_dir),
        "-resume", str(resume_file),
        "-severity", "info,low,medium,high,critical",
        "-type", "http",
        "-rate-limit", str(rate), "-rate-limit-duration", rate_duration,
        "-concurrency", str(concurrency), "-bulk-size", str(bulk_size),
        "-retries", str(retries), "-timeout", str(timeout),
        "-disable-redirects",
        # All staged templates already passed scope/method/payload preflight; do not
        # narrow coverage to a small tag allowlist (for example, safe XSS/exposure checks).
        "-exclude-tags", "dos,denial-of-service,stress,flood,load-test,bruteforce,brute-force,password-spray,destructive,credential-stuffing",
        "-dast",
        "-jsonl", "-omit-raw", "-omit-template", "-silent",
        "-output", str(raw_output_file),
    ]
    if not private_ip_page:
        command.append("-restrict-local-network-access")
    if interactsh:
        command.extend(["-interactsh-server", interactsh])
        if interactsh_token:
            command.extend(["-interactsh-token", interactsh_token])
    else:
        command.append("-no-interactsh")
    # Template refresh, staging and local validation can take time. Re-fetch
    # the live program and exact scope immediately before starting any target
    # traffic; the earlier snapshot is not sufficient after those operations.
    if not _scope_snapshot_matches(program, page, scope_digest):
        shutil.rmtree(state_root, ignore_errors=True)
        return {"status": "NUCLEI_SCOPE_CHANGED_BEFORE_LAUNCH", "results": [],
                "checks_run": 0, "candidate_endpoints": total,
                "processed_endpoints": 0, "next_offset": offset,
                "inventory_digest": digest, "cycle_complete": False,
                "coverage_complete": False, "scan_terminated": True,
                "template_update": update}
    try:
        process = _guard_nuclei_operation(
            "nuclei_process_launch",
            lambda: subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=_nuclei_process_env(home),
            ),
        )
        deadline = time.monotonic() + process_timeout
        timed_out = False
        scope_revoked = False
        while True:
            remaining = deadline - time.monotonic()
            try:
                _stdout, stderr = process.communicate(timeout=max(0.1, min(5.0, remaining)))
                break
            except subprocess.TimeoutExpired:
                if not _scope_snapshot_matches(program, page, scope_digest):
                    scope_revoked = True
                    break
                if remaining <= 0:
                    timed_out = True
                    break
        if scope_revoked or timed_out:
            process.send_signal(signal.SIGINT)
            try:
                _stdout, stderr = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                _stdout, stderr = process.communicate()
            _append_sanitized_nuclei_output(raw_output_file, output_file)
            if scope_revoked:
                shutil.rmtree(state_root, ignore_errors=True)
                return {"status": "NUCLEI_SCOPE_CHANGED_DURING_SCAN", "results": [],
                        "checks_run": 0, "candidate_endpoints": total,
                        "processed_endpoints": 0, "next_offset": offset,
                        "inventory_digest": digest, "cycle_complete": False,
                        "coverage_complete": False, "scan_terminated": True,
                        "template_update": update}
            if resume_file.exists():
                return {"status": "NUCLEI_INTERRUPTED_RESUMABLE", "results": [],
                        "checks_run": 0, "candidate_endpoints": total,
                        "processed_endpoints": 0, "next_offset": offset,
                        "inventory_digest": digest, "cycle_complete": False,
                        "coverage_complete": False, "resume_state_saved": True,
                        "returncode": process.returncode,
                        "error_diagnostic": _sanitize_template_update_diagnostic(stderr),
                        "template_update": update}
            return {"status": "NUCLEI_TIMEOUT", "results": [], "checks_run": 0,
                    "candidate_endpoints": total, "processed_endpoints": 0,
                    "next_offset": offset, "inventory_digest": digest,
                    "cycle_complete": False, "coverage_complete": False,
                    "resume_state_saved": False, "template_update": update}
        if process.returncode != 0 and resume_file.exists():
            _append_sanitized_nuclei_output(raw_output_file, output_file)
            return {"status": "NUCLEI_INTERRUPTED_RESUMABLE", "results": [],
                    "checks_run": 0, "candidate_endpoints": total,
                    "processed_endpoints": 0, "next_offset": offset,
                    "inventory_digest": digest, "cycle_complete": False,
                    "coverage_complete": False, "resume_state_saved": True,
                    "returncode": process.returncode,
                    "error_diagnostic": _sanitize_template_update_diagnostic(stderr),
                    "template_update": update}
        if process.returncode != 0:
            _append_sanitized_nuclei_output(raw_output_file, output_file)
            return {"status": "NUCLEI_EXECUTION_FAILED", "results": [],
                    "checks_run": 0, "candidate_endpoints": total,
                    "processed_endpoints": 0, "next_offset": offset,
                    "inventory_digest": digest, "cycle_complete": False,
                    "coverage_complete": False, "returncode": process.returncode,
                    "error_diagnostic": _sanitize_template_update_diagnostic(stderr),
                    "template_update": update}
        _append_sanitized_nuclei_output(raw_output_file, output_file)
        # This bucket's slice was fully scanned; the next newly staged tree
        # rotates to the next slice so coverage completes across cycles.
        _advance_template_bucket(state_base, _template_bucket_count())
        if re.search(
            r"(?i)(?:dial tcp|connection refused|connection reset|i/o timeout|"
            r"context deadline exceeded|no such host|network is unreachable|"
            r"tls: handshake failure|x509: certificate)",
            str(stderr or ""),
        ):
            return {"status": "NUCLEI_INCOMPLETE_NETWORK_ERRORS", "results": [],
                    "checks_run": 0, "candidate_endpoints": total,
                    "processed_endpoints": 0, "next_offset": offset,
                    "inventory_digest": digest, "cycle_complete": False,
                    "coverage_complete": False, "template_update": update}
        if not _scope_snapshot_matches(program, page, scope_digest):
            shutil.rmtree(state_root, ignore_errors=True)
            return {"status": "NUCLEI_SCOPE_CHANGED_DURING_SCAN", "results": [],
                    "checks_run": 0, "candidate_endpoints": total,
                    "processed_endpoints": 0, "next_offset": offset,
                    "inventory_digest": digest, "cycle_complete": False,
                    "coverage_complete": False, "template_update": update}
        assets = _current_assets(program)
        if output_file.exists():
            seen_matches = set()
            for line in output_file.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    match = json.loads(line)
                except json.JSONDecodeError:
                    continue
                matched_at = str(match.get("matched-at") or match.get("host") or "")
                parsed = urlsplit(matched_at if "://" in matched_at else "https://" + matched_at)
                matched_url = matched_at if "://" in matched_at else (
                    "https://" + matched_at if parsed.hostname else ""
                )
                asset = next((
                    item for item in assets
                    if url_is_in_scope(matched_url, item)
                    and any(item.scope_reference == row["scope_reference"]
                            and urlsplit(row["url"]).hostname == parsed.hostname
                            for row in page)
                ), None)
                if not asset:
                    continue
                info = match.get("info") if isinstance(match.get("info"), dict) else {}
                raw_tags = info.get("tags") or []
                if isinstance(raw_tags, str):
                    raw_tags = [tag.strip() for tag in raw_tags.split(",") if tag.strip()]
                if not isinstance(raw_tags, list):
                    raw_tags = []
                sanitized = {
                    "url": matched_url[:1000],
                    "scope_reference": asset.scope_reference,
                    "check": "NUCLEI_TEMPLATE_MATCH",
                    "template_id": str(match.get("template-id") or "")[:160],
                    "name": str(info.get("name") or "")[:240],
                    "severity": str(info.get("severity") or "unknown")[:40].lower(),
                    "tags": [str(tag)[:60] for tag in raw_tags[:30]],
                    "matcher_name": str(match.get("matcher-name") or "")[:120],
                    "status": "MATCH_REQUIRES_INDEPENDENT_VALIDATION",
                    "proof_status": "NOT_PROVEN",
                    "raw_response_retained": False,
                    "report_submitted": False,
                }
                match_key = (sanitized["url"], sanitized["template_id"], sanitized["matcher_name"])
                if match_key not in seen_matches:
                    seen_matches.add(match_key)
                    results.append(sanitized)
        resume_file.unlink(missing_ok=True)
        shutil.rmtree(state_root, ignore_errors=True)
    except (OSError, ValueError) as exc:
        try:
            raw_output_file.unlink(missing_ok=True)
        except OSError:
            pass
        return {"status": "NUCLEI_LAUNCH_FAILED", "results": results, "checks_run": 0,
                "candidate_endpoints": total, "processed_endpoints": 0,
                "next_offset": offset, "inventory_digest": digest,
                "cycle_complete": False, "coverage_complete": False,
                "error_type": type(exc).__name__,
                "error_errno": getattr(exc, "errno", None),
                "error_filename": getattr(exc, "filename", None),
                "error_strerror": getattr(exc, "strerror", None),
                "template_update": update}
    processed = len(page)
    next_offset = offset + processed
    cycle_complete = next_offset >= total
    if cycle_complete:
        next_offset = 0
    return {"status": "COMPLETED" if cycle_complete else "PARTIAL",
            "results": results, "checks_run": processed,
            "candidate_endpoints": total, "processed_endpoints": processed,
            "next_offset": next_offset, "start_offset": offset,
            "inventory_digest": digest, "cycle_complete": cycle_complete,
            "coverage_complete": cycle_complete, "template_update": update,
            "template_matches": len(results), "templates_loaded": safe_template_count,
            "redirects_followed": False,
            "raw_responses_retained": False, "out_of_scope_matches_dropped": True}
