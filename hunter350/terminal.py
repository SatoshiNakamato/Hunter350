"""Restricted command-line reconnaissance tools for the isolated worker.

No AI-generated shell commands are accepted. Only fixed DNS and TLS commands run,
without a shell, against an authorized in-scope hostname and its authorized port.
"""
from __future__ import annotations

import ipaddress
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
    if not _HOST_RE.fullmatch(host) or port not in (80, 443):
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


def run_terminal_recon(url: str, asset: ScopedAsset, *, authorization_check=None) -> dict:
    """Use fixed CLI commands for DNS and TLS, rechecking authorization before each operation."""
    if authorization_check is not None and not authorization_check():
        return {"status": "BLOCKED_SCOPE", "commands": [], "active_requests_made": 0}
    if not url_is_in_scope(url, asset):
        return {"status": "BLOCKED_SCOPE", "commands": []}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if authorization_check is not None and not authorization_check():
        return {"status": "BLOCKED_SCOPE", "commands": [], "active_requests_made": 0}
    addresses, public = _resolve_public(host, port)
    if not public:
        return {
            "status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
            "commands": ["dig"],
            "resolved_addresses": addresses,
            "tls": None,
        }

    if authorization_check is not None and not authorization_check():
        return {"status": "BLOCKED_SCOPE", "commands": [], "active_requests_made": 0}
    dns_a_code, dns_a = _run(["/usr/bin/dig", "+short", "A", host], timeout=5)
    if authorization_check is not None and not authorization_check():
        return {"status": "BLOCKED_SCOPE", "commands": ["dig"], "active_requests_made": 1}
    dns_aaaa_code, dns_aaaa = _run(["/usr/bin/dig", "+short", "AAAA", host], timeout=5)

    # An HTTP URL asset authorizes port 80 only. Never infer TLS permission
    # from the hostname or silently promote an HTTP scope to HTTPS/443.
    if parsed.scheme != "https" or port != 443:
        return {
            "status": "DNS_ONLY_HTTP_SCOPE",
            "commands": ["dig"],
            "resolved_addresses": addresses[:16],
            "dns_a_command_exit": dns_a_code,
            "dns_aaaa_command_exit": dns_aaaa_code,
            "dns_answer_count": len([x for x in (dns_a + "\n" + dns_aaaa).splitlines() if x.strip()]),
            "tls": None,
            "shell_used": False,
            "arbitrary_commands_allowed": False,
        }

    if authorization_check is not None and not authorization_check():
        return {"status": "BLOCKED_SCOPE", "commands": ["dig"], "active_requests_made": 2}
    pinned_ip = addresses[0]
    connect_target = f"[{pinned_ip}]:{port}" if ":" in pinned_ip else f"{pinned_ip}:{port}"
    tls_code, tls_output = _run([
        "/usr/bin/openssl", "s_client", "-connect", connect_target,
        "-servername", host, "-verify_hostname", host, "-brief", "-verify_return_error",
    ])
    protocol = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                     if line.strip().startswith("Protocol version:")), None)
    cipher = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                   if line.strip().startswith("Ciphersuite:")), None)
    verification = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                         if line.strip().startswith("Verification:")), None)
    return {
        "status": "COMPLETED" if tls_code == 0 or protocol else "PARTIAL",
        "commands": ["dig", "openssl s_client"],
        "resolved_addresses": addresses[:16],
        "dns_a_command_exit": dns_a_code,
        "dns_aaaa_command_exit": dns_aaaa_code,
        "dns_answer_count": len([x for x in (dns_a + "\n" + dns_aaaa).splitlines() if x.strip()]),
        "tls": {"protocol": protocol, "cipher": cipher, "verification": verification,
                "command_exit": tls_code},
        "shell_used": False,
        "arbitrary_commands_allowed": False,
    }
