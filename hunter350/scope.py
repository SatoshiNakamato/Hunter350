"""HackerOne structured-scope parsing and fail-closed URL authorization."""
from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import unquote, urlparse, urlsplit, urlunsplit

class ScopeError(ValueError):
    pass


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
    # Also sanitize malformed or scheme-less identifiers. Never expose query
    # strings or fragments in diagnostics, emails, or persisted coverage data.
    return raw.split("?", 1)[0].split("#", 1)[0][:limit] or "unknown"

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
    parsed = urlparse(value if "://" in value else "https://" + value)
    if parsed.username or parsed.password or not parsed.hostname:
        raise ScopeError("Invalid scope hostname or URL.")
    if parsed.scheme not in {"https", "http"} or parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
        raise ScopeError("Scope host uses an unsupported scheme or port.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError("Invalid internationalized scope hostname.") from exc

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
    ident = str(attrs.get("asset_identifier") or "").strip()
    if not ident or kind not in {"URL", "DOMAIN", "WILDCARD", "IP_ADDRESS"}:
        return None
    if kind == "IP_ADDRESS":
        if "%" in ident:
            return None
        try:
            ident = ipaddress.ip_address(ident).compressed
        except ValueError:
            return None
    elif kind == "WILDCARD":
        if not ident.startswith("*.") or "/" in ident:
            return None
        _host(ident[2:])
    elif kind == "DOMAIN":
        if "*" in ident or "/" in ident or "://" in ident:
            return None
        _host(ident)
    else:
        if "*" in ident:
            return None
        parsed = urlparse(ident if "://" in ident else "https://" + ident)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password:
            return None
        if parsed.port not in (None, 443 if parsed.scheme == "https" else 80):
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
    if asset.asset_type == "IP_ADDRESS":
        address = ipaddress.ip_address(asset.identifier)
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        return "https://" + host + "/"
    raise ScopeError("Wildcard scope needs a concrete in-scope hostname; it is not expanded or guessed.")

def _safe_scope_path(path: str) -> str | None:
    """Decode path separators before scope comparison and reject traversal forms."""
    decoded = str(path or "/")
    for _ in range(8):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    if ("\\" in decoded or re.search(r"%(?:2e|2f|5c)", decoded, re.I)
            or any(part in {".", ".."} for part in decoded.split("/"))):
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        return None
    return decoded


def url_is_in_scope(url: str, asset: ScopedAsset) -> bool:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password:
            return False
        # URL assets bind scheme/port exactly; domain and wildcard assets include both default web ports.
        if asset.asset_type == "URL":
            base = urlparse(target_url(asset))
            if parsed.scheme != base.scheme or (parsed.port or (443 if parsed.scheme == "https" else 80)) != (
                base.port or (443 if base.scheme == "https" else 80)
            ):
                return False
        elif parsed.scheme not in {"https", "http"} or parsed.port not in (
            None, 443 if parsed.scheme == "https" else 80
        ):
            return False
        base = urlparse(target_url(asset))
        if asset.asset_type == "IP_ADDRESS":
            try:
                candidate_ip = ipaddress.ip_address(parsed.hostname)
                base_ip = ipaddress.ip_address(urlparse(target_url(asset)).hostname or "")
            except ValueError:
                return False
            if candidate_ip != base_ip:
                return False
        else:
            candidate = _host(parsed.hostname)
            if asset.asset_type == "WILDCARD":
                root = _host(asset.identifier[2:])
                return candidate.endswith("." + root) and candidate != root
            base = urlparse(target_url(asset))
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

def observation_targets(asset: ScopedAsset) -> list[str]:
    """Return exact in-scope web origins, including both default domain ports."""
    if not asset.eligible_for_submission:
        return []
    if asset.asset_type == "WILDCARD":
        return []
    if asset.asset_type in {"DOMAIN", "IP_ADDRESS"}:
        if asset.asset_type == "DOMAIN":
            host = _host(asset.identifier)
        else:
            address = ipaddress.ip_address(asset.identifier)
            if not address.is_global:
                raise ScopeError("Direct HTTP research is limited to explicitly scoped public IP addresses.")
            host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        urls = ["https://" + host + "/", "http://" + host + "/"]
        if not all(url_is_in_scope(url, asset) for url in urls):
            raise ScopeError("Normalized host targets failed their scope check.")
        return urls
    url = target_url(asset)
    if not url_is_in_scope(url, asset):
        raise ScopeError("Normalized target failed its own scope check.")
    return [url]
