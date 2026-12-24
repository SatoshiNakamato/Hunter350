"""HackerOne structured-scope parsing and fail-closed URL authorization."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit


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
    # Also sanitize malformed or scheme-less identifiers. Never expose URL
    # userinfo, query strings, or fragments in diagnostics and persisted state.
    raw = re.sub(r"(?i)^(?:[a-z][a-z0-9+.-]*:)?//[^/]*@", "//", raw)
    if "://" not in raw and "@" in raw.split("/", 1)[0]:
        raw = raw.split("/", 1)[0].rsplit("@", 1)[-1] + (
            "/" + raw.split("/", 1)[1] if "/" in raw else ""
        )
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
    raw = str(value or "")
    if any(ord(char) <= 32 or ord(char) == 127 for char in raw) or "\\" in raw:
        raise ScopeError("Invalid whitespace or control character in scope host.")
    parsed = urlsplit(raw if "://" in raw else "https://" + raw)
    if (not parsed.hostname or "@" in parsed.netloc
            or parsed.scheme.lower() not in {"https", "http"}):
        raise ScopeError("Invalid scope hostname or URL.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Scope host uses an invalid port.") from exc
    expected_port = 443 if parsed.scheme.lower() == "https" else 80
    if port is not None and port != expected_port:
        raise ScopeError("Scope host uses an unsupported scheme or port.")
    host = parsed.hostname.lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError("Invalid internationalized scope hostname.") from exc
    if len(host) > 253 or not host:
        raise ScopeError("Invalid scope hostname length.")
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return host
    except ValueError:
        labels = host.split(".")
        if any(not label or len(label) > 63
               or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
               for label in labels):
            raise ScopeError("Invalid DNS hostname label.") from None
        return host

def scope_asset_from_api(item: dict, handle: str) -> ScopedAsset | None:
    """Parse one API scope row; malformed data must fail closed, never abort a scan."""
    try:
        return _scope_asset_from_api(item, handle)
    except (ScopeError, TypeError, ValueError, UnicodeError):
        return None


_COMMON_SINGLE_PUBLIC_SUFFIXES = {
    "com", "org", "net", "edu", "gov", "io", "co", "dev", "app", "ai", "uk", "de",
    "fr", "jp", "in", "ru", "cn", "br", "au", "ca", "nl", "se", "ch", "es", "it",
}


def _scope_asset_from_api(item: dict, handle: str) -> ScopedAsset | None:
    if not isinstance(item, dict):
        return None
    attrs = item.get("attributes")
    if not isinstance(attrs, dict):
        return None
    kind = str(attrs.get("asset_type") or "").upper()
    ident = str(attrs.get("asset_identifier") or "").strip()
    if (not ident or kind not in {"URL", "DOMAIN", "WILDCARD"}
            or "\\" in ident
            or any(ord(char) <= 32 or ord(char) == 127 for char in ident)):
        return None
    if kind == "WILDCARD":
        if (not ident.startswith("*.")
                or any(ch in ident for ch in ("/", "?", "#", ":", "@"))):
            return None
        root = ident[2:]
        if "*" in root:
            return None
        normalized_root = _host(root)
        labels = normalized_root.split(".")
        if len(labels) < 2 or normalized_root in _COMMON_SINGLE_PUBLIC_SUFFIXES:
            return None
        try:
            import ipaddress
            ipaddress.ip_address(normalized_root)
            return None
        except ValueError:
            pass
        ident = "*." + normalized_root
    elif kind == "DOMAIN":
        if any(ch in ident for ch in ("*", "/", "?", "#", ":", "@")) or "://" in ident:
            return None
        ident = _host(ident)
    else:
        if "*" in ident:
            return None
        parsed = urlsplit(ident if "://" in ident else "https://" + ident)
        scheme = parsed.scheme.lower()
        if (scheme not in {"https", "http"} or not parsed.hostname
                or "@" in parsed.netloc):
            return None
        port = parsed.port
        if port not in (None, 443 if scheme == "https" else 80):
            return None
        host = _host(parsed.hostname)
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        ident = urlunsplit((scheme, netloc, parsed.path or "/", "", ""))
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
        host = _host(parsed.hostname or "")
        netloc = f"[{host}]" if ":" in host else host
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    if asset.asset_type == "DOMAIN":
        host = _host(asset.identifier)
        return "https://" + (f"[{host}]" if ":" in host else host) + "/"
    raise ScopeError("Wildcard scope needs a concrete in-scope hostname; it is not expanded or guessed.")

def _safe_scope_path(path: str) -> str | None:
    """Decode path separators before scope comparison and reject traversal forms."""
    decoded = str(path or "/")
    for _ in range(16):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    else:
        return None
    if ("\\" in decoded
            or re.search(r"%(?:25)*(?:2e|2f|5c)", decoded, re.IGNORECASE)
            or any(part.split(";", 1)[0] in {".", ".."}
                   for part in decoded.split("/"))):
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        return None
    return decoded


def url_is_in_scope(url: str, asset: ScopedAsset) -> bool:
    try:
        raw_url = str(url or "")
        if (not raw_url or "\\" in raw_url
                or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url)):
            return False
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if (scheme not in {"https", "http"} or not parsed.hostname
                or "@" in parsed.netloc):
            return False
        if asset.asset_type == "URL":
            base = urlsplit(target_url(asset))
            candidate_port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
            base_port = base.port if base.port is not None else (443 if base.scheme == "https" else 80)
            if scheme != base.scheme or candidate_port != base_port:
                return False
        elif parsed.port not in (None, 443 if scheme == "https" else 80):
            return False
        candidate = _host(parsed.hostname)
        if asset.asset_type == "WILDCARD":
            if not asset.identifier.startswith("*."):
                return False
            root = _host(asset.identifier[2:])
            labels = root.split(".") if root else []
            if "*" in root or len(labels) < 2 or root in _COMMON_SINGLE_PUBLIC_SUFFIXES:
                return False
            return candidate.endswith("." + root) and candidate != root
        base = urlsplit(target_url(asset))
        if candidate != _host(base.hostname or ""):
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
    if asset.asset_type == "DOMAIN":
        host = _host(asset.identifier)
        formatted = f"[{host}]" if ":" in host else host
        urls = [
            "https://" + formatted + "/",
            "http://" + formatted + "/",
        ]
        if not all(url_is_in_scope(url, asset) for url in urls):
            raise ScopeError("Normalized domain targets failed their scope check.")
        return urls
    url = target_url(asset)
    if not url_is_in_scope(url, asset):
        raise ScopeError("Normalized target failed its own scope check.")
    return [url]


def compute_scope_digest(program: dict, raw_assets: list[dict]) -> str:
    """Single canonical SHA-256 fingerprint for a program's declared structured scope."""
    import hashlib

    from .policy import activity_policy_allows

    handle = str((program or {}).get("handle") or "")
    policy = str((program or {}).get("policy") or "")
    context_assets: list[ScopedAsset] = []
    scope_inventory_gaps: list[dict] = []
    for raw in raw_assets or []:
        asset = scope_asset_from_api(raw, handle)
        if asset is None:
            attrs = raw.get("attributes") if isinstance(raw, dict) else {}
            attrs = attrs if isinstance(attrs, dict) else {}
            scope_inventory_gaps.append({
                "asset_type": str(attrs.get("asset_type") or "unknown")[:40],
                "asset_identifier": safe_scope_identifier(attrs.get("asset_identifier")),
                "reason": "UNSUPPORTED_OR_MALFORMED_SCOPE_ASSET",
            })
            continue
        if not asset.eligible_for_submission:
            continue
        context_assets.append(asset)
        if not activity_policy_allows(policy, asset.instruction, activity="passive_recon"):
            scope_inventory_gaps.append({
                "asset_type": asset.asset_type,
                "asset_identifier": asset.identifier,
                "reason": "ASSET_POLICY_BLOCKS_AUTOMATION",
            })
            continue
        if asset.asset_type != "WILDCARD":
            try:
                observation_targets(asset)
            except ValueError:
                scope_inventory_gaps.append({
                    "asset_type": asset.asset_type,
                    "asset_identifier": asset.identifier,
                    "reason": "UNSCANNABLE_SCOPE_ASSET",
                })
    material = "\n".join(
        sorted(
            f"{asset.scope_reference}|{asset.asset_type}|{asset.identifier}|"
            f"{asset.eligible_for_submission}|{asset.eligible_for_bounty}|{asset.instruction}"
            for asset in context_assets
        )
        + sorted(
            f"GAP|{row.get('asset_type', '')}|{row.get('asset_identifier', '')}|{row.get('reason', '')}"
            for row in scope_inventory_gaps
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
