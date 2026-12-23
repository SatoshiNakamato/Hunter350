"""Restricted command-line reconnaissance tools for the isolated worker.

No AI-generated shell commands are accepted. Only fixed DNS and TLS commands run,
without a shell, against a currently authorized in-scope hostname.
"""
from __future__ import annotations

import ipaddress
import os
import re
import selectors
import signal
import socket
import subprocess
import time
from urllib.parse import urlsplit

from .safe_http import _is_public_ip
from .scope import ScopedAsset, url_is_in_scope

COMMAND_TIMEOUT = 8
OUTPUT_LIMIT = 4096
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def _run(argv: list[str], timeout: int = COMMAND_TIMEOUT) -> tuple[int | None, str]:
    """Run fixed argv with bounded in-memory output and process-group cleanup."""
    if not isinstance(argv, list) or not argv or any(
        not isinstance(value, str) or "\x00" in value for value in argv
    ):
        return None, "InvalidArguments"
    process = None
    selector = selectors.DefaultSelector()
    output = bytearray()
    try:
        process = subprocess.Popen(
            argv, shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            close_fds=True, cwd=os.path.dirname(os.path.abspath(__file__)),
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            start_new_session=True,
        )
        if process.stdout is None:
            return None, "MissingOutputPipe"
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + max(1, min(int(timeout), 30))
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            events = selector.select(min(0.1, remaining))
            if not events and process.poll() is not None:
                break
            for key, _mask in events:
                chunk = os.read(key.fileobj.fileno(), 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                if len(output) < OUTPUT_LIMIT:
                    output.extend(chunk[:OUTPUT_LIMIT - len(output)])
        try:
            return_code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise subprocess.TimeoutExpired(argv, timeout) from exc
        return return_code, output.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
            process.wait()
        return None, "TimeoutExpired"
    except OSError as exc:
        return None, type(exc).__name__
    finally:
        selector.close()
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    process.kill()
                process.wait()
            if process.stdout is not None and not process.stdout.closed:
                process.stdout.close()

def _resolve_public(host: str, port: int = 443) -> tuple[list[str], bool]:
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
        public = all(_is_public_ip(value) for value in addresses)
    except ValueError:
        return [], False
    return addresses, public


def _valid_dns_answer(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _authorization_ok(check) -> bool:
    if not callable(check):
        return False
    try:
        return check() is True
    except Exception:  # noqa: BLE001 - authorization uncertainty blocks all requests
        return False


def run_terminal_recon(url: str, asset: ScopedAsset, authorization_check=None) -> dict:
    """Use fixed CLI commands for bounded DNS and HTTPS metadata only."""
    if not url_is_in_scope(url, asset):
        return {"status": "BLOCKED_SCOPE", "commands": []}
    if not _authorization_ok(authorization_check):
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port if parsed.port is not None else (
            443 if parsed.scheme == "https" else 80
        )
    except ValueError:
        return {"status": "BLOCKED_INVALID_PORT", "commands": []}
    if port == 0:
        return {"status": "BLOCKED_INVALID_PORT", "commands": []}
    tls_allowed = parsed.scheme == "https" and port == 443
    addresses, public = _resolve_public(host, port)
    if not _authorization_ok(authorization_check):
        return {"status": "BLOCKED_AUTHORIZATION", "commands": [],
                "authorization_revoked": True}
    if not public:
        return {
            "status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
            "commands": ["dig"],
            "resolved_addresses": addresses,
            "tls": None,
        }

    dns_a_code, dns_a = _run(["/usr/bin/dig", "+short", "A", host], timeout=5)
    if callable(authorization_check) and not authorization_check():
        return {"status": "BLOCKED_AUTHORIZATION", "commands": ["dig"],
                "authorization_revoked": True, "resolved_addresses": addresses[:16]}
    dns_aaaa_code, dns_aaaa = _run(["/usr/bin/dig", "+short", "AAAA", host], timeout=5)
    result = {
        "status": "COMPLETED",
        "commands": ["dig"],
        "resolved_addresses": addresses[:16],
        "dns_a_command_exit": dns_a_code,
        "dns_aaaa_command_exit": dns_aaaa_code,
        "dns_answer_count": len({
            value.strip() for value in (dns_a + "\n" + dns_aaaa).splitlines()
            if _valid_dns_answer(value.strip())
        }) if dns_a_code == 0 or dns_aaaa_code == 0 else 0,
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
    result.update({
        "status": "COMPLETED" if tls_code == 0 or protocol else "PARTIAL",
        "commands": ["dig", "openssl s_client"],
        "tls": {"protocol": protocol, "cipher": cipher, "verification": verification,
                "command_exit": tls_code},
    })
    return result
