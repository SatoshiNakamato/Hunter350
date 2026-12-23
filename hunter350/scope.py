"""HackerOne structured-scope parsing and fail-closed URL authorization."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit


class ScopeError(ValueError):
    pass


_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "com.cn", "com.hk", "com.sg", "com.mx",
    "co.in", "firm.in", "net.in", "org.in", "gen.in",
    "co.za", "org.za", "net.za", "com.tr", "com.tw",
}


def safe_scope_identifier(value: object, limit: int = 200) -> str:
    """Return a display-safe scope identifier without credentials or URL secrets."""
    raw = str(value or "").strip()
    if not raw:
        return "unknown"
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            host = parsed.hostname.lower().rstrip(".")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parsed.port
            except ValueError:
                port = None
            netloc = host + (f":{port}" if port is not None else "")
            return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))[:limit]
    except (TypeError, ValueError):
        pass
    # Also sanitize malformed or scheme-less identifiers. Never expose
    # userinfo, query strings, or fragments in diagnostics or persisted state.
    try:
        candidate = raw if "://" in raw else "//" + raw.lstrip("/")
        parsed = urlsplit(candidate)
        if parsed.hostname:
            host = parsed.hostname.lower().rstrip(".")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parsed.port
            except ValueError:
                port = None
            netloc = host + (f":{port}" if port is not None else "")
            return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))[:limit]
    except (TypeError, ValueError):
        pass
    return raw.split("?", 1)[0].split("#", 1)[0].split("@")[-1][:limit] or "unknown"

@dataclass(frozen=True)
class ScopedAsset:
    identifier: str
    asset_type: str
    eligible_for_submission: bool
    eligible_for_bounty: bool
    instruction: str
    max_severity: str
    scope_reference: str
    program_handle: str

def _host(value: str) -> str:
    raw = value if "://" in value else "https://" + value
    if "://" not in value and ":" in value and not value.startswith("["):
        try:
            ipv6 = ipaddress.ip_address(value)
            if ipv6.version == 6:
                raw = "https://[" + ipv6.compressed + "]"
        except ValueError:
            pass
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw) or "\\" in raw or "*" in raw:
        raise ScopeError("Invalid scope hostname or URL.")
    parsed = urlsplit(raw)
    if (parsed.username is not None or parsed.password is not None
            or "@" in parsed.netloc or not parsed.hostname):
        raise ScopeError("Invalid scope hostname or URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Invalid scope port.") from exc
    if parsed.scheme not in {"https", "http"} or port not in (None, 443 if parsed.scheme == "https" else 80):
        raise ScopeError("Scope host uses an unsupported scheme or port.")
    if port == 0:
        raise ScopeError("Port zero is not a valid scope target.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
        return f"[{address.compressed}]" if address.version == 6 else address.compressed
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError("Invalid internationalized scope hostname.") from exc
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2
            or any(
                not label or len(label) > 63
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in labels
            )):
        raise ScopeError("Scope hostname must use valid fully-qualified DNS labels.")
    return host

def scope_asset_from_api(item: dict, handle: str) -> ScopedAsset | None:
    """Parse one API scope row; malformed data must fail closed, never abort a scan."""
    try:
        return _scope_asset_from_api(item, handle)
    except (ScopeError, TypeError, ValueError, UnicodeError):
        return None


def _scope_asset_from_api(item: dict, handle: str) -> ScopedAsset | None:
    if not isinstance(item, dict):
        return None
    attrs = item.get("attributes")
    if not isinstance(attrs, dict):
        return None
    kind = str(attrs.get("asset_type") or "").upper()
    raw_ident = str(attrs.get("asset_identifier") or "")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in {" ", "\\"} for ch in raw_ident):
        return None
    ident = raw_ident.strip()
    if not ident or kind not in {"URL", "DOMAIN", "WILDCARD"}:
        return None
    if kind == "WILDCARD":
        if (not ident.startswith("*.") or "/" in ident
                or any(char in ident for char in "?#:@") or "\\" in ident):
            return None
        root = _host(ident[2:])
        if len(root.split(".")) < 2 or root in _PUBLIC_SUFFIXES:
            return None
    elif kind == "DOMAIN":
        ipv6_literal = False
        try:
            candidate_ip = ident[1:-1] if ident.startswith("[") and ident.endswith("]") else ident
            ipv6_literal = ipaddress.ip_address(candidate_ip).version == 6
        except ValueError:
            pass
        if ("*" in ident or "/" in ident or "://" in ident
                or any(char in ident for char in "?#@") or "\\" in ident
                or (":" in ident and not ipv6_literal)):
            return None
        _host(ident)
    else:
        if "*" in ident:
            return None
        parsed = urlsplit(ident if "://" in ident else "https://" + ident)
        if (parsed.scheme.lower() not in {"https", "http"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "@" in parsed.netloc):
            return None
        if parsed.port == 0 or parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
            return None
        # Query strings may contain signed URLs, session tokens, or other secrets.
        # Scope authorization is path-based, so never persist or request them.
        ident = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    scope_reference = str(attrs.get("reference") or item.get("id") or "").strip()
    if not scope_reference:
        return None
    return ScopedAsset(
        identifier=ident, asset_type=kind,
        eligible_for_submission=attrs.get("eligible_for_submission") is True,
        eligible_for_bounty=attrs.get("eligible_for_bounty") is True,
        instruction=str(attrs.get("instruction") or ""),
        max_severity=str(attrs.get("max_severity") or "unknown"),
        scope_reference=scope_reference,
        program_handle=handle,
    )

def target_url(asset: ScopedAsset) -> str:
    if asset.asset_type == "URL":
        raw = asset.identifier if "://" in asset.identifier else "https://" + asset.identifier
        parsed = urlsplit(raw)
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    if asset.asset_type == "DOMAIN":
        return "https://" + _host(asset.identifier) + "/"
    raise ScopeError("Wildcard scope needs a concrete in-scope hostname; it is not expanded or guessed.")

def _safe_scope_path(path: str) -> str | None:
    """Decode nested escapes to a fixed point and reject path traversal."""
    decoded = str(path or "/")
    for _ in range(16):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    else:
        return None
    if (re.search(r"%(?:25)*(?:2e|2f|5c)", decoded, re.IGNORECASE)
            or "\\" in decoded
            or any(part.split(";", 1)[0] in {".", ".."} for part in decoded.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded)):
        return None
    return decoded


def url_is_in_scope(url: str, asset: ScopedAsset) -> bool:
    try:
        raw_url = str(url or "")
        if any(ord(char) < 32 or ord(char) == 127 or char in {" ", "\\"} for char in raw_url):
            return False
        parsed = urlsplit(raw_url)
        if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "@" in parsed.netloc):
            return False
        if parsed.port == 0:
            return False
        # URL assets bind scheme/port exactly; domain and wildcard assets include both default web ports.
        if asset.asset_type == "URL":
            base = urlsplit(target_url(asset))
            if parsed.scheme != base.scheme or (parsed.port or (443 if parsed.scheme == "https" else 80)) != (
                base.port or (443 if base.scheme == "https" else 80)
            ):
                return False
        elif parsed.scheme not in {"https", "http"} or parsed.port not in (
            None, 443 if parsed.scheme == "https" else 80
        ):
            return False
        candidate = _host(parsed.hostname)
        if asset.asset_type == "WILDCARD":
            root = _host(asset.identifier[2:])
            return candidate.endswith("." + root) and candidate != root
        base = urlsplit(target_url(asset))
        if candidate != (base.hostname or "").lower():
            return False
        if asset.asset_type == "DOMAIN":
            return True
        candidate_path = _safe_scope_path(parsed.path)
        base_path = _safe_scope_path(base.path or "/")
        if candidate_path is None or base_path is None:
            return False
        return (candidate_path == base_path
                or candidate_path.startswith(base_path.rstrip("/") + "/"))
    except (ScopeError, ValueError):
        return False

def compute_scope_digest(program: dict, raw_assets: list[dict] | None) -> str:
    """Canonical fingerprint for declared scope and all scope-inventory gaps.

    Engine pagination, completed-program rechecks, and browser cursors must use
    this exact serialization so policy-blocked or malformed assets cannot
    silently desynchronize their cursors.
    """
    from .policy import activity_policy_allows

    handle = str(program.get("handle") or "") if isinstance(program, dict) else ""
    policy = str(program.get("policy") or "") if isinstance(program, dict) else ""
    context_assets = []
    gaps = []
    for raw in raw_assets or []:
        asset = scope_asset_from_api(raw, handle)
        if asset is None:
            attrs = raw.get("attributes") if isinstance(raw, dict) else {}
            attrs = attrs if isinstance(attrs, dict) else {}
            gaps.append({
                "asset_type": str(attrs.get("asset_type") or "unknown")[:40],
                "asset_identifier": safe_scope_identifier(attrs.get("asset_identifier")),
                "reason": "UNSUPPORTED_OR_MALFORMED_SCOPE_ASSET",
            })
            continue
        if not asset.eligible_for_submission:
            continue
        context_assets.append(asset)
        if not activity_policy_allows(
            policy, asset.instruction, activity="passive_recon",
        ):
            gaps.append({
                "scope_reference": asset.scope_reference,
                "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "reason": "ASSET_POLICY_BLOCKS_AUTOMATION",
                "active_requests_made": 0,
            })
        if asset.asset_type != "WILDCARD":
            try:
                observation_targets(asset)
            except (ScopeError, ValueError):
                gaps.append({
                    "scope_reference": asset.scope_reference,
                    "asset_type": asset.asset_type,
                    "asset_identifier": asset.identifier,
                    "reason": "UNSCANNABLE_SCOPE_ASSET",
                    "active_requests_made": 0,
                })
    material = "\n".join(
        sorted(
            f"{asset.scope_reference}|{asset.asset_type}|{asset.identifier}|"
            f"{asset.eligible_for_submission}|{asset.eligible_for_bounty}|{asset.instruction}"
            for asset in context_assets
        )
        + sorted(
            f"GAP|{row.get('asset_type', '')}|{row.get('asset_identifier', '')}|{row.get('reason', '')}"
            for row in gaps
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def observation_targets(asset: ScopedAsset) -> list[str]:
    """Return exact in-scope web origins, including both default domain ports."""
    if not asset.eligible_for_submission:
        return []
    if asset.asset_type == "WILDCARD":
        return []
    if asset.asset_type == "DOMAIN":
        urls = [
            "https://" + _host(asset.identifier) + "/",
            "http://" + _host(asset.identifier) + "/",
        ]
        if not all(url_is_in_scope(url, asset) for url in urls):
            raise ScopeError("Normalized domain targets failed their scope check.")
        return urls
    url = target_url(asset)
    if not url_is_in_scope(url, asset):
        raise ScopeError("Normalized target failed its own scope check.")
    return [url]
