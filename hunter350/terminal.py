"""Restricted command-line reconnaissance tools for the isolated worker.

No AI-generated shell commands are accepted. Only fixed DNS and TLS commands run,
without a shell, against a currently authorized in-scope hostname.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
from urllib.parse import urlsplit

from .scope import ScopedAsset, url_is_in_scope

COMMAND_TIMEOUT = 8
OUTPUT_LIMIT = 4096
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _run(argv: list[str], timeout: int = COMMAND_TIMEOUT) -> tuple[int | None, str]:
    """Run a fixed argv command with a minimal environment and bounded output."""
    try:
        result = subprocess.run(
            argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout, check=False, close_fds=True,
            cwd="/tmp", env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        return result.returncode, result.stdout[:OUTPUT_LIMIT].decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, type(exc).__name__


def _resolve_public(host: str, port: int = 443) -> tuple[list[str], bool]:
    try:
        address = ipaddress.ip_address(host)
        return [address.compressed], address.is_global
    except ValueError:
        pass
    if not _HOST_RE.fullmatch(host):
        return [], False
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return [], False
    addresses = sorted({row[4][0].split("%", 1)[0] for row in rows})
    if not addresses:
        return [], False
    try:
        public = all(ipaddress.ip_address(value).is_global for value in addresses)
    except ValueError:
        return [], False
    return addresses, public


def run_terminal_recon(url: str, asset: ScopedAsset, authorization_check=None) -> dict:
    """Use fixed CLI commands for bounded DNS and HTTPS metadata only."""
    if os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() != "true":
        return {"status": "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED", "commands": []}
    if not url_is_in_scope(url, asset):
        return {"status": "BLOCKED_SCOPE", "commands": []}
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    tls_allowed = parsed.scheme == "https" and port == 443
    is_ip_asset = asset.asset_type == "IP_ADDRESS"
    addresses, public = _resolve_public(host, port)
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    if not public:
        return {
            "status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
            "commands": [] if is_ip_asset else ["dig"],
            "resolved_addresses": addresses,
            "tls": None,
        }

    if is_ip_asset:
        dns_a_code = dns_aaaa_code = 0
        dns_answer_count = 0
        commands = []
    else:
        dns_a_code, dns_a = _run(["/usr/bin/dig", "+short", "A", host], timeout=5)
        if callable(authorization_check) and not authorization_check():
            return {"status": "BLOCKED_AUTHORIZATION", "commands": ["dig"],
                    "authorization_revoked": True, "resolved_addresses": addresses[:16]}
        dns_aaaa_code, dns_aaaa = _run(["/usr/bin/dig", "+short", "AAAA", host], timeout=5)
        dns_answer_count = len([x for x in (dns_a + "\n" + dns_aaaa).splitlines() if x.strip()])
        commands = ["dig"]
    result = {
        "status": "COMPLETED",
        "commands": commands,
        "resolved_addresses": addresses[:16],
        "dns_a_command_exit": dns_a_code,
        "dns_aaaa_command_exit": dns_aaaa_code,
        "dns_answer_count": dns_answer_count,
        "tls": None,
        "shell_used": False,
        "arbitrary_commands_allowed": False,
    }
    # URL assets bind scheme and port exactly. Never promote an HTTP-only URL
    # authorization into a TLS connection on port 443.
    if not tls_allowed:
        result["tls_status"] = "NOT_AUTHORIZED_FOR_HTTPS"
        return result
    if callable(authorization_check) and not authorization_check():
        result.update({"status": "BLOCKED_AUTHORIZATION", "authorization_revoked": True})
        return result

    pinned_ip = addresses[0]
    connect_target = f"[{pinned_ip}]:443" if ":" in pinned_ip else f"{pinned_ip}:443"
    if is_ip_asset:
        tls_command = [
            "/usr/bin/openssl", "s_client", "-connect", connect_target,
            "-verify_ip", host, "-brief", "-verify_return_error",
        ]
    else:
        tls_command = [
            "/usr/bin/openssl", "s_client", "-connect", connect_target,
            "-servername", host, "-verify_hostname", host, "-brief", "-verify_return_error",
        ]
    tls_code, tls_output = _run(tls_command)
    protocol = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                     if line.strip().startswith("Protocol version:")), None)
    cipher = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                   if line.strip().startswith("Ciphersuite:")), None)
    verification = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                         if line.strip().startswith("Verification:")), None)
    result.update({
        "status": "COMPLETED" if tls_code == 0 or protocol else "PARTIAL",
        "commands": (["openssl s_client"] if is_ip_asset else ["dig", "openssl s_client"]),
        "tls": {"protocol": protocol, "cipher": cipher, "verification": verification,
                "command_exit": tls_code},
    })
    return result
