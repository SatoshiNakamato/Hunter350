"""Offline asset workflows for explicitly authorized Hunter350 research.

This module provides reusable, fail-closed primitives for asset types that the
HTTP worker does not yet orchestrate. It does not perform network activity.
"""
from __future__ import annotations

from dataclasses import dataclass
import ast
import hashlib
import ipaddress
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import zipfile
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit


class AssetWorkflowError(ValueError):
    """Invalid, ambiguous, or unauthorized asset input."""


@dataclass(frozen=True)
class AuthorizedAsset:
    asset_type: str
    identifier: str
    scope_reference: str
    program_handle: str
    eligible_for_bounty: bool
    eligible_for_submission: bool
    instruction: str = ""
    max_severity: str = "unknown"
    authorized_ports: tuple[int, ...] = ()
    port_grant_reference: str = ""


def parse_authorized_asset(row: dict[str, Any], program_handle: str, *, explicit_port_grant=None, port_grant_reference: str | None = None) -> AuthorizedAsset | None:
    """Parse scope rows. Port grants must come from a separately verified authorization record."""
    if not isinstance(row, dict) or not isinstance(row.get("attributes"), dict):
        return None
    attrs = row["attributes"]
    kind = str(attrs.get("asset_type") or "").strip().upper()
    identifier = str(attrs.get("asset_identifier") or "").strip()
    reference = str(attrs.get("reference") or row.get("id") or "").strip()
    supported = {"URL", "DOMAIN", "WILDCARD", "IP_ADDRESS", "CIDR",
                 "ANDROID_APP", "IOS_APP", "SOURCE_CODE"}
    if kind not in supported or not identifier or not reference or not program_handle:
        return None
    try:
        if kind == "URL":
            p = urlsplit(identifier)
            if (p.scheme not in {"http", "https"} or not p.hostname or
                    p.username or p.password or p.query or p.fragment):
                return None
            _ = p.port  # Reject malformed ports.
            if _unsafe_url_path(p.path or "/"):
                return None
        elif kind in {"DOMAIN", "WILDCARD"}:
            host = identifier[2:] if kind == "WILDCARD" and identifier.startswith("*.") else identifier
            if "*" in host or "/" in host or ":" in host:
                return None
            if kind == "WILDCARD" and not identifier.startswith("*."):
                return None
            if not host or "." not in host:
                return None
            host.encode("idna")
        elif kind == "IP_ADDRESS":
            ipaddress.ip_address(identifier)
        elif kind == "CIDR":
            ipaddress.ip_network(identifier, strict=True)
        elif kind in {"ANDROID_APP", "IOS_APP"}:
            # Exact store/package identifiers only; no URL or wildcard expansion.
            if any(c in identifier for c in ("*", "/", "\\", " ", "\n", "\r")):
                return None
        elif kind == "SOURCE_CODE":
            p = urlsplit(identifier)
            if (p.scheme not in {"https", "ssh"} or not p.hostname or p.username or p.password
                    or p.query or p.fragment):
                return None
    except (ValueError, UnicodeError):
        return None
    # Never trust a port list embedded in ordinary scope metadata. A caller must
    # supply a separately verified authorization record and its reference.
    raw_ports = ()
    if explicit_port_grant is not None:
        if not port_grant_reference or not str(port_grant_reference).strip():
            return None
        try:
            raw_ports = tuple(explicit_port_grant)
        except TypeError:
            return None
        if any(type(p) is not int or not 1 <= p <= 65535 for p in raw_ports) or len(set(raw_ports)) != len(raw_ports):
            return None
        raw_ports = tuple(sorted(raw_ports))
    return AuthorizedAsset(
        asset_type=kind, identifier=identifier, scope_reference=reference,
        program_handle=str(program_handle),
        eligible_for_bounty=attrs.get("eligible_for_bounty") is True,
        eligible_for_submission=attrs.get("eligible_for_submission") is True,
        instruction=str(attrs.get("instruction") or ""),
        max_severity=str(attrs.get("max_severity") or "unknown"),
        authorized_ports=tuple(raw_ports),
        port_grant_reference=str(port_grant_reference or "").strip(),
    )


def _unsafe_url_path(path: str) -> bool:
    from urllib.parse import unquote
    decoded = str(path or "/")
    for _ in range(8):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    else:
        return True
    return (chr(92) in decoded or any(part in {".", ".."} for part in decoded.split("/"))
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded)
            or bool(re.search(r"%(?:2e|2f|5c)", decoded, re.I)))


def network_asset_allows(asset: AuthorizedAsset, host: str, port: int,
                         scheme: str | None = None, path: str | None = None) -> bool:
    """Check an endpoint against the exact asset; never infer port authorization.

    URL scope authorizes only its explicit/default port. Domain and wildcard
    scope authorize only default HTTP(S) ports. IP/CIDR authorize the address,
    but this function intentionally authorizes no port absent a port-bearing
    scope row. Callers must obtain a separate explicit port grant.
    """
    if isinstance(port, bool) or not (type(port) is int or (isinstance(port, str) and port.isascii() and port.isdigit())):
        return False
    try:
        port = int(port)
    except (TypeError, ValueError, OverflowError):
        return False
    if not 1 <= port <= 65535:
        return False
    if not isinstance(host, str) or not host or any(ord(ch) < 33 for ch in host):
        return False
    try:
        candidate = ipaddress.ip_address(host)
    except ValueError:
        candidate = None
    if asset.asset_type in {"IP_ADDRESS", "CIDR"}:
        if candidate is None:
            return False
        try:
            network = (ipaddress.ip_network(asset.identifier, strict=True)
                       if asset.asset_type == "CIDR"
                       else ipaddress.ip_network(asset.identifier + ("/32" if candidate.version == 4 else "/128"), strict=True))
            # Address scope never implies a service port. Require an explicit grant.
            return (candidate in network and bool(asset.port_grant_reference)
                    and int(port) in asset.authorized_ports)
        except ValueError:
            return False
    if candidate is not None or scheme not in {"http", "https"}:
        return False
    try:
        parsed = urlsplit(asset.identifier if "://" in asset.identifier else "https://" + asset.identifier)
        expected_host = (parsed.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        actual_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        expected_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except (ValueError, UnicodeError):
        return False
    if asset.asset_type == "URL":
        if actual_host != expected_host or scheme != parsed.scheme or int(port) != expected_port:
            return False
        decoded = path if path is not None else (parsed.path or "/")
        if _unsafe_url_path(decoded):
            return False
        from urllib.parse import unquote
        base_path = unquote(parsed.path or "/")
        if _unsafe_url_path(base_path):
            return False
        return decoded == base_path or decoded.startswith(base_path.rstrip("/") + "/")
    if int(port) != (443 if scheme == "https" else 80):
        return False
    if asset.asset_type == "DOMAIN":
        return actual_host == expected_host
    if asset.asset_type == "WILDCARD":
        return actual_host.endswith("." + expected_host) and actual_host != expected_host
    return False


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_mobile_archive(path: str | Path, platform: str,
                           max_entries: int = 20000,
                           max_uncompressed_bytes: int = 512_000_000,
                           max_member_bytes: int = 128_000_000,
                           max_compression_ratio: int = 200) -> dict[str, Any]:
    """Safely inventory an APK/IPA ZIP and extract non-executable metadata.

    No archive members are extracted or executed. APK binary XML is identified
    but not misrepresented as parsed; IPA Info.plist files are parsed when valid.
    """
    artifact = Path(path)
    if not isinstance(platform, str):
        raise AssetWorkflowError("Platform must be android or ios.")
    platform = platform.strip().lower()
    expected = {"android": ".apk", "ios": ".ipa"}
    if platform not in expected or artifact.suffix.lower() != expected[platform]:
        raise AssetWorkflowError("Artifact extension does not match the selected platform.")
    if artifact.is_symlink() or not artifact.is_file():
        raise AssetWorkflowError("Artifact must be a regular, non-symlink file.")
    if artifact.stat().st_size > max_uncompressed_bytes:
        raise AssetWorkflowError("Artifact exceeds the input file size limit.")
    digest = _sha256_file(artifact)
    inventory: list[dict[str, Any]] = []
    total = 0
    seen_names: set[str] = set()
    metadata: dict[str, Any] = {}
    try:
        with zipfile.ZipFile(artifact) as archive:
            infos = archive.infolist()
            if len(infos) > max_entries:
                raise AssetWorkflowError("Archive contains too many entries.")
            for info in infos:
                name = info.filename.replace("\\", "/")
                member = PurePosixPath(name)
                raw_parts = name.split("/")
                if (len(name) > 1000 or member.is_absolute() or ".." in raw_parts
                        or "." in raw_parts or any(part == "" for part in raw_parts[:-1])
                        or name.startswith("/") or chr(0) in name
                        or (member.parts and re.match(r"^[A-Za-z]:", member.parts[0]))):
                    raise AssetWorkflowError("Archive contains an unsafe member path.")
                if name in seen_names:
                    raise AssetWorkflowError("Archive contains duplicate member paths.")
                seen_names.add(name)
                import stat
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise AssetWorkflowError("Archive contains a symbolic-link member.")
                if info.file_size < 0 or info.compress_size < 0 or info.file_size > max_member_bytes:
                    raise AssetWorkflowError("Archive member exceeds the size limit.")
                if info.file_size and (info.compress_size == 0 or info.file_size / info.compress_size > max_compression_ratio):
                    raise AssetWorkflowError("Archive contains an excessive compression ratio.")
                total += info.file_size
                if total > max_uncompressed_bytes:
                    raise AssetWorkflowError("Archive exceeds the uncompressed size limit.")
                inventory.append({"path": name, "size": info.file_size,
                                  "compressed_size": info.compress_size})
            names = {item["path"] for item in inventory}
            if platform == "android":
                metadata["manifest_present"] = "AndroidManifest.xml" in names
                metadata["dex_files"] = sorted(n for n in names if re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", n))
                metadata["native_libraries"] = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))[:500]
                metadata["manifest_format"] = "MISSING"
                metadata["manifest_analysis_leads"] = []
                metadata["exported_components"] = []
                if metadata["manifest_present"]:
                    manifest_info = archive.getinfo("AndroidManifest.xml")
                    if manifest_info.file_size <= 2_000_000:
                        raw_manifest = archive.read("AndroidManifest.xml")
                        try:
                            root = ET.fromstring(raw_manifest)
                            metadata["manifest_format"] = "TEXT_XML_PARSED"
                            android_ns = "{http://schemas.android.com/apk/res/android}"
                            metadata["package"] = str(root.attrib.get("package", ""))[:200]
                            for tag in ("uses-permission", "uses-permission-sdk-23"):
                                for node in root.findall(tag):
                                    permission = str(node.attrib.get(android_ns + "name", ""))[:240]
                                    if permission:
                                        metadata.setdefault("permissions", []).append(permission)
                            app = root.find("application")
                            if app is not None:
                                for flag in ("debuggable", "allowBackup", "usesCleartextTraffic"):
                                    if app.attrib.get(android_ns + flag, "").lower() == "true":
                                        metadata.setdefault("manifest_analysis_leads", []).append({
                                            "rule_id": "ANDROID_" + flag.upper(),
                                            "severity": "medium" if flag != "allowBackup" else "low",
                                            "detail": "Application manifest explicitly enables " + flag + ".",
                                            "status": "UNVALIDATED_STATIC_ANALYSIS_LEAD",
                                        })
                                metadata["network_security_config"] = str(app.attrib.get(android_ns + "networkSecurityConfig", ""))[:240]
                                for component_type in ("activity", "activity-alias", "service", "receiver", "provider"):
                                    for component in app.findall(component_type):
                                        exported = component.attrib.get(android_ns + "exported")
                                        permission = str(component.attrib.get(android_ns + "permission", ""))[:240]
                                        item = {
                                            "type": component_type,
                                            "name": str(component.attrib.get(android_ns + "name", ""))[:240],
                                            "exported": exported.lower() == "true" if exported else None,
                                            "permission": permission,
                                            "intent_filters": [],
                                        }
                                        for intent_filter in component.findall("intent-filter"):
                                            details = {"actions": [], "categories": [], "data": []}
                                            for action in intent_filter.findall("action"):
                                                value = action.attrib.get(android_ns + "name")
                                                if value: details["actions"].append(str(value)[:200])
                                            for category in intent_filter.findall("category"):
                                                value = category.attrib.get(android_ns + "name")
                                                if value: details["categories"].append(str(value)[:200])
                                            for data in intent_filter.findall("data"):
                                                details["data"].append({key: str(value)[:200] for key, value in data.attrib.items() if key.startswith(android_ns)})
                                            item["intent_filters"].append(details)
                                        metadata["exported_components"].append(item)
                                        if item["exported"] is True and not permission:
                                            metadata["manifest_analysis_leads"].append({
                                                "rule_id": "ANDROID_EXPORTED_COMPONENT_NO_PERMISSION",
                                                "severity": "medium",
                                                "component": item["name"],
                                                "detail": "Exported component has no component-level permission; assess reachable operations and caller controls.",
                                                "status": "UNVALIDATED_STATIC_ANALYSIS_LEAD",
                                            })
                        except (ET.ParseError, ValueError, TypeError):
                            metadata["manifest_format"] = "UNPARSEABLE_XML_OR_BINARY_AXML"
                    else:
                        metadata["manifest_format"] = "MANIFEST_TOO_LARGE"
            else:
                plist_names = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
                metadata["app_info_plists"] = []
                for name in plist_names[:20]:
                    if archive.getinfo(name).file_size > 2_000_000:
                        metadata["app_info_plists"].append({"path": name, "parse_status": "PLIST_TOO_LARGE"})
                        continue
                    raw = archive.read(name)
                    try:
                        plist = plistlib.loads(raw)
                        if not isinstance(plist, dict):
                            raise ValueError("Info.plist root must be a dictionary")
                        ats = plist.get("NSAppTransportSecurity") if isinstance(plist.get("NSAppTransportSecurity"), dict) else {}
                        url_schemes = []
                        for url_type in plist.get("CFBundleURLTypes", []) if isinstance(plist.get("CFBundleURLTypes", []), list) else []:
                            if isinstance(url_type, dict):
                                url_schemes.extend(str(value)[:120] for value in url_type.get("CFBundleURLSchemes", []) if isinstance(value, str))
                        usage_keys = sorted(str(key) for key in plist if str(key).endswith("UsageDescription"))
                        plist_result = {
                            "path": name,
                            "bundle_identifier": str(plist.get("CFBundleIdentifier", ""))[:200],
                            "bundle_name": str(plist.get("CFBundleName", ""))[:200],
                            "bundle_version": str(plist.get("CFBundleVersion", ""))[:100],
                            "minimum_os": str(plist.get("MinimumOSVersion", ""))[:50],
                            "url_schemes": sorted(set(url_schemes))[:100],
                            "privacy_usage_description_keys": usage_keys[:100],
                            "ats": {
                                "allows_arbitrary_loads": ats.get("NSAllowsArbitraryLoads") is True,
                                "allows_arbitrary_loads_in_web_content": ats.get("NSAllowsArbitraryLoadsInWebContent") is True,
                                "allows_local_networking": ats.get("NSAllowsLocalNetworking") is True,
                                "exception_domains": sorted(ats.get("NSExceptionDomains", {}).keys())[:100] if isinstance(ats.get("NSExceptionDomains"), dict) else [],
                            },
                            "static_analysis_leads": [],
                        }
                        if plist_result["ats"]["allows_arbitrary_loads"] or plist_result["ats"]["allows_arbitrary_loads_in_web_content"]:
                            plist_result["static_analysis_leads"].append({
                                "rule_id": "IOS_ATS_ARBITRARY_LOADS", "severity": "medium",
                                "detail": "App Transport Security permits arbitrary or web-content insecure loads; inspect exceptions and runtime use.",
                                "status": "UNVALIDATED_STATIC_ANALYSIS_LEAD",
                            })
                        metadata["app_info_plists"].append(plist_result)
                    except (ValueError, plistlib.InvalidFileException, TypeError, AttributeError, RuntimeError, OSError):
                        metadata["app_info_plists"].append({"path": name, "parse_status": "INVALID_PLIST"})
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
        raise AssetWorkflowError("Artifact is not a valid ZIP-based mobile package.") from exc
    return {"platform": platform, "file_name": artifact.name[:255],
            "size": artifact.stat().st_size, "sha256": digest,
            "entry_count": len(inventory), "uncompressed_size": total,
            "metadata": metadata, "inventory": inventory,
            "execution_performed": False, "network_activity_performed": False}


_CODE_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
    ".tsx": "typescript", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
    ".go": "go", ".php": "php", ".rb": "ruby", ".swift": "swift",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".rs": "rust", ".cs": "csharp",
}


def _python_static_leads(source: str, relative: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError):
        return []
    leads = []
    def dotted(node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return ".".join(reversed(parts))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        rule = severity = detail = None
        if name in {"eval", "exec"}:
            rule, severity, detail = "PY_DYNAMIC_CODE_EXECUTION", "high", "Dynamic code execution primitive."
        elif name in {"os.system", "os.popen"}:
            rule, severity, detail = "PY_OS_SHELL_EXECUTION", "high", "Shell execution primitive; trace input provenance."
        elif name.startswith("subprocess.") and any(
            keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
            for keyword in node.keywords
        ):
            rule, severity, detail = "PY_SUBPROCESS_SHELL_TRUE", "high", "Subprocess enables shell parsing; verify whether arguments are attacker-controlled."
        elif name in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
            rule, severity, detail = "PY_UNSAFE_DESERIALIZATION", "high", "Unsafe object deserialization primitive."
        elif name == "yaml.load" and not any(
            keyword.arg == "Loader" and "SafeLoader" in ast.unparse(keyword.value)
            for keyword in node.keywords
        ):
            rule, severity, detail = "PY_UNSAFE_YAML_LOAD", "medium", "YAML loader may construct arbitrary Python objects."
        elif name.endswith((".execute", ".executemany")) and node.args and isinstance(node.args[0], (ast.BinOp, ast.JoinedStr, ast.Call)):
            rule, severity, detail = "PY_POTENTIAL_SQL_INJECTION", "high", "SQL execution receives a dynamically constructed expression."
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            rule, severity, detail = "PY_WEAK_HASH", "low", "Legacy hash primitive; verify whether used for security decisions."
        if rule:
            leads.append({"rule_id": rule, "severity": severity, "path": relative[:500],
                          "line": int(getattr(node, "lineno", 0)), "detail": detail,
                          "status": "UNVALIDATED_STATIC_ANALYSIS_LEAD"})
    return leads


_STATIC_REGEX_RULES = {
    "javascript": [
        ("JS_EVAL", "high", r"\beval\s*\("),
        ("JS_FUNCTION_CONSTRUCTOR", "high", r"\bnew\s+Function\s*\("),
        ("JS_DANGEROUS_HTML_SINK", "medium", r"\.innerHTML\s*="),
        ("JS_CHILD_PROCESS_EXEC", "high", r"\b(?:child_process\.)?(?:exec|execSync)\s*\("),
        ("JS_WEAK_RANDOM", "low", r"\bMath\.random\s*\("),
    ],
    "typescript": [
        ("TS_EVAL", "high", r"\beval\s*\("),
        ("TS_FUNCTION_CONSTRUCTOR", "high", r"\bnew\s+Function\s*\("),
        ("TS_DANGEROUS_HTML_SINK", "medium", r"\.innerHTML\s*="),
        ("TS_CHILD_PROCESS_EXEC", "high", r"\b(?:child_process\.)?(?:exec|execSync)\s*\("),
    ],
    "java": [
        ("JAVA_RUNTIME_EXEC", "high", r"Runtime\.getRuntime\s*\(\)\s*\.exec\s*\("),
        ("JAVA_UNSAFE_DESERIALIZATION", "high", r"\bObjectInputStream\b"),
        ("JAVA_TRUST_ALL_TLS", "high", r"(?i)(?:trustAll|ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\s*\([^)]*\)\s*\{\s*\})"),
        ("JAVA_SQL_DYNAMIC", "high", r"\.execute(?:Query|Update)?\s*\([^\"']*\+"),
    ],
    "kotlin": [
        ("KOTLIN_RUNTIME_EXEC", "high", r"Runtime\.getRuntime\s*\(\)\s*\.exec\s*\("),
        ("KOTLIN_UNSAFE_DESERIALIZATION", "high", r"\bObjectInputStream\b"),
        ("KOTLIN_TRUST_ALL_TLS", "high", r"(?i)(?:trustAll|HostnameVerifier\s*\{\s*_,\s*_\s*->\s*true)"),
    ],
    "go": [
        ("GO_TLS_SKIP_VERIFY", "high", r"InsecureSkipVerify\s*:\s*true"),
        ("GO_SHELL_EXECUTION", "high", r'exec\.Command\s*\(\s*"(?:sh|bash|cmd)"'),
        ("GO_UNSAFE_HTML_TEMPLATE", "medium", r"template\.HTML\s*\("),
    ],
    "php": [
        ("PHP_EVAL", "high", r"\beval\s*\("),
        ("PHP_SHELL_EXECUTION", "high", r"\b(?:shell_exec|system|passthru|proc_open)\s*\("),
        ("PHP_UNSAFE_UNSERIALIZE", "high", r"\bunserialize\s*\("),
        ("PHP_DYNAMIC_INCLUDE", "high", r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST)"),
    ],
    "ruby": [
        ("RUBY_EVAL", "high", r"\b(?:eval|instance_eval|class_eval)\s*\("),
        ("RUBY_UNSAFE_MARSHAL", "high", r"\bMarshal\.load\s*\("),
        ("RUBY_SHELL_EXECUTION", "high", r"\b(?:system|exec|spawn)\s*\("),
    ],
    "swift": [
        ("SWIFT_INSECURE_TLS_OVERRIDE", "high", r"(?i)serverTrust\s*.*\.useCredential|NSAllowsArbitraryLoads"),
        ("SWIFT_WEBVIEW_JS", "medium", r"evaluateJavaScript\s*\("),
    ],
    "c": [
        ("C_UNBOUNDED_COPY", "high", r"\b(?:strcpy|strcat|gets|sprintf)\s*\("),
        ("C_SHELL_EXECUTION", "high", r"\b(?:system|popen)\s*\("),
    ],
    "cpp": [
        ("CPP_UNBOUNDED_COPY", "high", r"\b(?:strcpy|strcat|gets|sprintf)\s*\("),
        ("CPP_SHELL_EXECUTION", "high", r"\b(?:system|popen)\s*\("),
    ],
    "rust": [
        ("RUST_UNSAFE_BLOCK", "medium", r"\bunsafe\s*\{"),
        ("RUST_COMMAND_EXECUTION", "high", r"Command::new\s*\("),
    ],
    "csharp": [
        ("CSHARP_PROCESS_START", "high", r"Process\.Start\s*\("),
        ("CSHARP_UNSAFE_DESERIALIZATION", "high", r"BinaryFormatter\s*\("),
        ("CSHARP_SQL_DYNAMIC", "high", r"CommandText\s*=\s*[^;]*\+"),
    ],
}


def _static_analysis_leads(source: str, relative: str, language: str) -> list[dict[str, Any]]:
    if language == "python":
        return _python_static_leads(source, relative)
    leads = []
    for rule, severity, pattern in _STATIC_REGEX_RULES.get(language, []):
        for match in re.finditer(pattern, source, re.MULTILINE):
            line = source.count("\n", 0, match.start()) + 1
            leads.append({"rule_id": rule, "severity": severity, "path": relative[:500],
                          "line": line, "detail": "Potentially risky source construct; validate reachability and attacker control.",
                          "status": "UNVALIDATED_STATIC_ANALYSIS_LEAD"})
            if len(leads) >= 500:
                return leads
    return leads


_SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("generic_token_assignment", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"][^'\"]{12,}['\"]")),
)
_MANIFEST_NAMES = {
    "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile.lock",
    "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts",
}


def inspect_source_tree(root: str | Path, max_files: int = 100000,
                        max_file_bytes: int = 2_000_000,
                        max_total_bytes: int = 512_000_000) -> dict[str, Any]:
    """Offline source/dependency inventory and redacted secret-pattern leads."""
    supplied_root = Path(root)
    if supplied_root.is_symlink():
        raise AssetWorkflowError("Source input must not be a symbolic link.")
    base = supplied_root.resolve(strict=True)
    if not base.is_dir():
        raise AssetWorkflowError("Source input must be a directory.")
    if (type(max_files) is not int or max_files < 1 or type(max_file_bytes) is not int
            or max_file_bytes < 1 or type(max_total_bytes) is not int or max_total_bytes < 1):
        raise AssetWorkflowError("Source inspection limits must be positive integers.")
    manifests: list[str] = []
    leads: list[dict[str, Any]] = []
    scanned = 0
    total_bytes = 0
    skipped_files: list[dict[str, str]] = []
    excluded_directories: list[str] = []
    truncated_leads = False
    static_leads: list[dict[str, Any]] = []
    languages_seen: set[str] = set()
    unsupported_code_files: list[str] = []
    def _walk_error(exc: OSError) -> None:
        raise AssetWorkflowError("Source tree traversal failed; inventory is incomplete.") from exc
    for current, dirs, files in os.walk(base, followlinks=False, onerror=_walk_error):
        current_path = Path(current)
        for directory in dirs:
            directory_path = current_path / directory
            if directory_path.is_symlink():
                skipped_files.append({"path": directory_path.relative_to(base).as_posix()[:500], "reason": "SYMLINK_DIRECTORY"})
            elif directory in {".git", ".venv", "node_modules", "__pycache__", "vendor"}:
                excluded_directories.append(directory_path.relative_to(base).as_posix()[:500])
        dirs[:] = sorted(d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__", "vendor"} and not (current_path / d).is_symlink())
        for filename in sorted(files):
            path = Path(current) / filename
            relative = path.relative_to(base).as_posix()
            if path.is_symlink() or not path.is_file():
                skipped_files.append({"path": relative[:500], "reason": "SYMLINK_OR_NONREGULAR_FILE"})
                continue
            scanned += 1
            if scanned > max_files:
                raise AssetWorkflowError("Source tree exceeds the file-count limit.")
            if filename in _MANIFEST_NAMES:
                manifests.append(relative)
            try:
                file_size = path.stat().st_size
                if file_size > max_file_bytes:
                    skipped_files.append({"path": relative[:500], "reason": "FILE_SIZE_LIMIT"})
                    continue
                if total_bytes + file_size > max_total_bytes:
                    raise AssetWorkflowError("Source tree exceeds the total read-size limit.")
                raw = path.read_bytes()
                if total_bytes + len(raw) > max_total_bytes:
                    raise AssetWorkflowError("Source tree exceeds the total read-size limit.")
                total_bytes += len(raw)
                if b"\x00" in raw:
                    continue
                content = raw.decode("utf-8", errors="replace")
                language = _CODE_EXTENSIONS.get(path.suffix.lower())
                if language:
                    languages_seen.add(language)
                    if len(static_leads) < 10000:
                        static_leads.extend(_static_analysis_leads(content, relative, language)[:10000 - len(static_leads)])
                elif path.suffix.lower() in {".scala", ".ex", ".exs", ".erl", ".hrl", ".dart", ".vue", ".svelte"}:
                    unsupported_code_files.append(relative[:500])
            except OSError as exc:
                skipped_files.append({"path": relative[:500], "reason": "READ_ERROR_" + type(exc).__name__})
                continue
            for kind, pattern in _SECRET_PATTERNS:
                for match in pattern.finditer(content):
                    line = content.count("\n", 0, match.start()) + 1
                    leads.append({"type": kind, "path": relative[:500],
                                  "line": line, "value": "[REDACTED]",
                                  "status": "UNVALIDATED_SECRET_LEAD"})
                    if len(leads) >= 5000:
                        break
                if len(leads) >= 5000:
                    break
            if len(leads) >= 5000:
                truncated_leads = True
                break
        if len(leads) >= 5000:
            truncated_leads = True
            break
    return {"root_name": base.name[:200], "files_scanned": scanned,
            "bytes_read": total_bytes,
            "dependency_manifests": sorted(set(manifests)),
            "secret_pattern_leads": leads,
            "secret_leads_truncated": truncated_leads,
            "static_analysis_leads": static_leads,
            "static_analysis_leads_truncated": len(static_leads) >= 10000,
            "languages_analyzed": sorted(languages_seen),
            "unsupported_code_files": unsupported_code_files,
            "sast_coverage_complete": not skipped_files and not excluded_directories and not unsupported_code_files and not truncated_leads and len(static_leads) < 10000,
            "skipped_files": skipped_files,
            "excluded_directories": sorted(set(excluded_directories)),
            "inventory_complete": not skipped_files and not excluded_directories and not truncated_leads,
            "secret_values_persisted": False,
            "network_activity_performed": False,
            "findings_confirmed": False}
