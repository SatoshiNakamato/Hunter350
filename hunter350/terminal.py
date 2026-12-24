"""Restricted command-line reconnaissance tools for the isolated worker.

No AI-generated shell commands are accepted. Only fixed DNS and TLS commands run,
without a shell, against a currently authorized in-scope hostname.
"""
from __future__ import annotations

import ipaddress
import os
import re
import signal
import socket
import subprocess
from urllib.parse import urlsplit

from .safe_http import _is_public_ip
from .scope import ScopedAsset, url_is_in_scope

COMMAND_TIMEOUT = 8
OUTPUT_LIMIT = 4096
_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


def _run(argv: list[str], timeout: int = COMMAND_TIMEOUT) -> tuple[int | None, str]:
    """Run a fixed argv command in its own process group with bounded output streaming."""
    proc = None
    try:
        proc = subprocess.Popen(
            argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, close_fds=True, start_new_session=True,
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        output = bytearray()
        assert proc.stdout is not None
        import selectors
        import time

        deadline = time.monotonic() + max(0.5, float(timeout))
        selector = selectors.DefaultSelector()
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            os.set_blocking(proc.stdout.fileno(), False)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                events = selector.select(timeout=min(remaining, 0.5))
                if not events:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                if len(output) < OUTPUT_LIMIT:
                    output.extend(chunk[:OUTPUT_LIMIT - len(output)])
        finally:
            selector.close()
        remaining = max(0.1, deadline - time.monotonic())
        returncode = proc.wait(timeout=remaining)
        return returncode, bytes(output).decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return None, type(exc).__name__
    finally:
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass


def _is_valid_host_or_ip(host: str) -> bool:
    if not host or host.startswith("-") or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOST_RE.fullmatch(host))


def _resolve_public(host: str, port: int = 443) -> tuple[list[str], bool]:
    if not _is_valid_host_or_ip(host):
        return [], False
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return [], False
    addresses = sorted(
        {row[4][0].split("%", 1)[0] for row in rows},
        key=lambda value: (
            (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value)))
            if value else (9, 0)
        ),
    )
    if not addresses:
        return [], False
    return addresses, all(_is_public_ip(value) for value in addresses)


def _count_dig_answers(code: int | None, output: str) -> int:
    if code != 0:
        return 0
    return len([
        line for line in output.splitlines()
        if line.strip() and not line.lstrip().startswith(";;")
    ])


def run_terminal_recon(url: str, asset: ScopedAsset, authorization_check=None) -> dict:
    """Use fixed CLI commands for bounded DNS and HTTPS metadata only."""
    if not url_is_in_scope(url, asset):
        return {"status": "BLOCKED_SCOPE", "commands": []}
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme.lower() == "https" else 80)
    if port not in {80, 443}:
        return {"status": "BLOCKED_PORT", "commands": []}
    tls_allowed = parsed.scheme.lower() == "https" and port == 443
    addresses, public = _resolve_public(host, port)
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    if not public:
        return {
            "status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
            "commands": ["dig"],
            "resolved_addresses": addresses,
            "tls": None,
        }

    dns_a_code, dns_a = _run(["/usr/bin/dig", "+short", "A", "--", host], timeout=5)
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": ["dig"],
                "authorization_revoked": True, "resolved_addresses": addresses[:16]}
    dns_aaaa_code, dns_aaaa = _run(["/usr/bin/dig", "+short", "AAAA", "--", host], timeout=5)
    result = {
        "status": "COMPLETED",
        "commands": ["dig"],
        "resolved_addresses": addresses[:16],
        "dns_a_command_exit": dns_a_code,
        "dns_aaaa_command_exit": dns_aaaa_code,
        "dns_answer_count": _count_dig_answers(dns_a_code, dns_a) + _count_dig_answers(dns_aaaa_code, dns_aaaa),
        "tls": None,
        "shell_used": False,
        "arbitrary_commands_allowed": False,
    }
    if not tls_allowed:
        result["tls_status"] = "NOT_AUTHORIZED_FOR_HTTPS"
        return result
    if callable(authorization_check) and not authorization_check():
        result.update({"status": "BLOCKED_AUTHORIZATION", "authorization_revoked": True})
        return result

    pinned_ip = addresses[0]
    connect_target = f"[{pinned_ip}]:443" if ":" in pinned_ip else f"{pinned_ip}:443"
    is_ip_literal = False
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        pass
    verify_args = ["-verify_ip", host] if is_ip_literal else ["-servername", host, "-verify_hostname", host]
    tls_code, tls_output = _run([
        "/usr/bin/openssl", "s_client", "-connect", connect_target,
        *verify_args, "-brief", "-verify_return_error",
    ])
    protocol = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                     if line.strip().startswith("Protocol version:")), None)
    cipher = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                   if line.strip().startswith("Ciphersuite:")), None)
    verification = next((line.split(":", 1)[1].strip() for line in tls_output.splitlines()
                         if line.strip().startswith("Verification:")), None)
    result.update({
        "status": "COMPLETED" if tls_code == 0 or protocol else "PARTIAL",
        "commands": ["dig", "openssl s_client"],
        "tls": {"protocol": protocol, "cipher": cipher, "verification": verification,
                "command_exit": tls_code},
    })
    return result
