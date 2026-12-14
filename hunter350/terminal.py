"""Restricted command-line reconnaissance tools for the isolated worker.

No AI-generated shell commands are accepted. Only fixed DNS and TLS commands run,
without a shell, against a currently authorized in-scope hostname.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import tempfile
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
            cwd=tempfile.gettempdir(), env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        return result.returncode, result.stdout[:OUTPUT_LIMIT].decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, type(exc).__name__


def _resolve_public(host: str) -> tuple[list[str], bool]:
    if not _HOST_RE.fullmatch(host):
        return [], False
    try:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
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


def run_terminal_recon(url: str, asset: ScopedAsset) -> dict:
    """Use the worker's own CLI for bounded DNS and TLS metadata only."""
    if not url_is_in_scope(url, asset):
        return {"status": "BLOCKED_SCOPE", "commands": []}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    addresses, public = _resolve_public(host)
    if not public:
        return {
            "status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
            "commands": ["dig"],
            "resolved_addresses": addresses,
            "tls": None,
        }

    dns_a_code, dns_a = _run(["/usr/bin/dig", "+short", "A", host], timeout=5)
    dns_aaaa_code, dns_aaaa = _run(["/usr/bin/dig", "+short", "AAAA", host], timeout=5)
    # Only public addresses already resolved by the process resolver are retained.
    pinned_ip = addresses[0]
    connect_target = f"[{pinned_ip}]:443" if ":" in pinned_ip else f"{pinned_ip}:443"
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
