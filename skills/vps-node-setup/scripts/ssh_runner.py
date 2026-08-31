#!/usr/bin/env python3
"""Run local preflight, fixed SSH operations, and TCP checks.

This module deliberately does not expose an arbitrary remote-command flag.
The Skill calls named operations so the command surface stays reviewable.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from redact import redact_text
from vps_input import USER_RE, validate_host, validate_hostname

REMOTE_CHECKS = {
    "identity": "whoami",
    "os_release": "cat /etc/os-release",
    "architecture": "uname -m",
    "memory": "free -h",
    "disk": "df -h",
    "listeners": "ss -lnt",
}
KEY_LINE_RE = re.compile(r"(?im)^\s*(private\s*key|privatekey)\s*:\s*(\S+)\s*$")
PUBLIC_KEY_LINE_RE = re.compile(r"(?im)^\s*(public\s*key|publickey)\s*:\s*(\S+)\s*$")
X25519_VALUE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{16,256}$")


def _validate_connection(host: str, port: int, user: str) -> None:
    errors = validate_host(host)
    if not 1 <= int(port) <= 65535:
        errors.append("ssh_port must be between 1 and 65535")
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        errors.append("ssh_user is not a valid SSH username")
    if errors:
        raise ValueError("; ".join(errors))


def _identity_path(identity_file: str | None) -> str | None:
    if not identity_file:
        return None
    path = Path(os.path.expanduser(identity_file)).resolve()
    if not path.is_file():
        raise ValueError("identity file does not point to a regular file")
    return str(path)


def build_ssh_argv(
    host: str,
    port: int,
    user: str,
    identity_file: str | None = None,
    *,
    batch: bool = True,
    tty: bool = False,
) -> list[str]:
    _validate_connection(host, port, user)
    identity = _identity_path(identity_file)
    argv = [
        "ssh",
        "-p",
        str(int(port)),
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
    ]
    if identity:
        argv.extend(["-i", identity, "-o", "IdentitiesOnly=yes"])
    if batch:
        argv.extend(["-o", "BatchMode=yes"])
    if tty:
        argv.append("-tt")
    argv.append(f"{user}@{host}")
    return argv


def run_remote(
    host: str,
    port: int,
    user: str,
    command: str,
    *,
    identity_file: str | None = None,
    auth_mode: str = "key",
    timeout: int = 60,
    interactive: bool = False,
    redact_output: bool = True,
) -> dict[str, Any]:
    if auth_mode == "password" and not interactive:
        return {
            "status": "manual_required",
            "reason": "password authentication requires a learner-controlled interactive terminal",
        }
    argv = build_ssh_argv(
        host,
        port,
        user,
        identity_file,
        batch=not interactive,
        tty=interactive,
    )
    try:
        if interactive:
            completed = subprocess.run(
                argv + [command],
                timeout=timeout,
                check=False,
            )
            return {"status": "succeeded" if completed.returncode == 0 else "failed", "returncode": completed.returncode}
        completed = subprocess.run(
            argv + [command],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "status": "succeeded" if completed.returncode == 0 else "failed",
            "returncode": completed.returncode,
            "stdout": completed.stdout if not redact_output else redact_text(completed.stdout),
            "stderr": completed.stderr if not redact_output else redact_text(completed.stderr),
        }
    except subprocess.TimeoutExpired:
        return {"status": "failed", "error": "SSH command timed out"}
    except OSError as exc:
        return {"status": "failed", "error": redact_text(exc)}


def preflight() -> dict[str, Any]:
    return {
        "status": "succeeded",
        "platform": platform.system(),
        "ssh_available": bool(shutil.which("ssh")),
        "nc_available": bool(shutil.which("nc")),
        "powershell_available": bool(shutil.which("pwsh") or shutil.which("powershell")),
    }


def remote_checks(args: argparse.Namespace) -> dict[str, Any]:
    if args.auth_mode == "password" and not args.interactive:
        return {
            "status": "manual_required",
            "reason": "Run the first password login in a learner-controlled terminal, then resume with a key or ssh-agent.",
        }
    checks: dict[str, Any] = {}
    for name, command in REMOTE_CHECKS.items():
        result = run_remote(
            args.host,
            args.port,
            args.user,
            command,
            identity_file=args.identity_file,
            auth_mode=args.auth_mode,
            timeout=args.timeout,
            interactive=args.interactive,
        )
        checks[name] = {
            "status": result.get("status"),
            "returncode": result.get("returncode"),
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
        }
        if result.get("status") not in {"succeeded"}:
            return {"status": result.get("status", "failed"), "failed_check": name, "checks": checks}
    return {"status": "succeeded", "checks": checks}


def privileged_command(sudo: bool) -> str:
    if sudo:
        return (
            "sudo -n apt-get update && "
            "sudo -n env DEBIAN_FRONTEND=noninteractive "
            "apt-get install -y curl ca-certificates"
        )
    return "apt-get update && env DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates"


def run_operation(args: argparse.Namespace) -> dict[str, Any]:
    if args.operation == "apt-prereqs" and not args.approved:
        return {
            "status": "approval_required",
            "operation": "apt-prereqs",
            "change": "update package indexes and install curl and ca-certificates",
        }
    if args.operation == "port-listen" and (
        args.check_port is None or not 1 <= int(args.check_port) <= 65535
    ):
        return {
            "status": "failed",
            "operation": args.operation,
            "error": "check_port must be explicitly supplied between 1 and 65535",
        }
    if args.auth_mode == "password" and not args.interactive:
        return {
            "status": "manual_required",
            "reason": "Use a learner-controlled terminal for password-authenticated mutations.",
        }

    command = {
        "apt-prereqs": privileged_command(args.sudo),
        "service-status": "systemctl is-active x-ui",
        "port-listen": "ss -H -ltn",
    }[args.operation]
    result = run_remote(
        args.host,
        args.port,
        args.user,
        command,
        identity_file=args.identity_file,
        auth_mode=args.auth_mode,
        timeout=args.timeout,
        interactive=args.interactive,
    )
    response: dict[str, Any] = {
        "status": result.get("status"),
        "operation": args.operation,
        "returncode": result.get("returncode"),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
    }
    if args.operation == "port-listen" and result.get("status") == "succeeded":
        port_pattern = re.compile(rf"(?<!\d):{int(args.check_port)}\b")
        response["port"] = int(args.check_port)
        response["listening"] = bool(port_pattern.search(result.get("stdout", "")))
    return response


def target_check(args: argparse.Namespace) -> dict[str, Any]:
    errors = validate_hostname(args.target_host, "target_host")
    if not 1 <= int(args.target_port) <= 65535:
        errors.append("target_port must be between 1 and 65535")
    sni = args.sni or args.target_host
    errors.extend(validate_hostname(sni, "sni"))
    if errors:
        return {"status": "failed", "error": "; ".join(errors)}
    command = (
        f"getent ahosts {shlex.quote(args.target_host)} && "
        f"if command -v openssl >/dev/null 2>&1; then "
        f"timeout 12 openssl s_client -connect {shlex.quote(args.target_host)}:{int(args.target_port)} "
        f"-servername {shlex.quote(sni)} -brief </dev/null; "
        f"else echo OPENSSL_NOT_FOUND; exit 3; fi"
    )
    return run_remote(
        args.host,
        args.port,
        args.user,
        command,
        identity_file=args.identity_file,
        auth_mode=args.auth_mode,
        timeout=args.timeout,
        interactive=False,
    )


def fetch_reality_keypair(
    host: str,
    port: int,
    user: str,
    *,
    identity_file: str | None = None,
    auth_mode: str = "key",
    timeout: int = 60,
) -> dict[str, Any]:
    """Generate an X25519 pair on the VPS without returning raw command output.

    The private key is returned only to the importing provisioning code in
    memory.  The CLI path below deliberately reports presence, not key data.
    """

    result = run_remote(
        host,
        port,
        user,
        "xray x25519",
        identity_file=identity_file,
        auth_mode=auth_mode,
        timeout=timeout,
        interactive=False,
        redact_output=False,
    )
    if result.get("status") != "succeeded":
        return {"status": result.get("status", "failed"), "error": "xray x25519 did not complete"}

    stdout = str(result.get("stdout", ""))
    private_match = KEY_LINE_RE.search(stdout)
    public_match = PUBLIC_KEY_LINE_RE.search(stdout)
    private_key = private_match.group(2) if private_match else ""
    public_key = public_match.group(2) if public_match else ""
    if not X25519_VALUE_RE.fullmatch(private_key) or not X25519_VALUE_RE.fullmatch(public_key):
        return {"status": "failed", "error": "xray x25519 returned an unexpected key format"}
    return {"status": "succeeded", "private_key": private_key, "public_key": public_key}


def tcp_test(args: argparse.Namespace) -> dict[str, Any]:
    errors = validate_host(args.host)
    if errors:
        return {"status": "failed", "error": "; ".join(errors)}
    try:
        with socket.create_connection((args.host, int(args.port)), timeout=args.timeout):
            return {"status": "succeeded", "reachable": True}
    except (OSError, ValueError) as exc:
        return {"status": "failed", "reachable": False, "error": redact_text(exc)}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run bounded local and SSH operations for VPS setup.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("preflight", help="Check local SSH, nc, and PowerShell availability")

    checks = subparsers.add_parser("remote-checks", help="Run the fixed read-only server checks")
    add_connection_args(checks)
    checks.add_argument("--interactive", action="store_true", help="Attach a learner-controlled terminal")

    connect = subparsers.add_parser("connect", help="Open an interactive SSH shell")
    add_connection_args(connect)
    connect.set_defaults(interactive=True)

    operation = subparsers.add_parser("operation", help="Run one named fixed server operation")
    add_connection_args(operation)
    operation.add_argument(
        "--operation",
        choices=["apt-prereqs", "service-status", "port-listen"],
        required=True,
    )
    operation.add_argument("--approved", action="store_true", help="Confirm the requested mutation")
    operation.add_argument("--sudo", action="store_true", help="Use non-interactive sudo for apt-prereqs")
    operation.add_argument(
        "--check-port",
        type=int,
        required=False,
        help="The explicitly confirmed port to inspect when operation=port-listen; never assumed",
    )
    operation.add_argument("--interactive", action="store_true")

    target = subparsers.add_parser("target-check", help="Check a validated Reality target from the VPS")
    add_connection_args(target)
    target.add_argument("--target-host", required=True)
    target.add_argument("--target-port", type=int, default=443)
    target.add_argument("--sni")

    keypair = subparsers.add_parser("reality-keypair", help="Generate a Reality keypair on the VPS without printing it")
    add_connection_args(keypair)

    tcp = subparsers.add_parser("tcp-test", help="Test one explicitly supplied TCP endpoint locally")
    tcp.add_argument("--host", required=True)
    tcp.add_argument("--port", type=int, required=True)
    tcp.add_argument("--timeout", type=int, default=5)
    return parser


def add_connection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--user", required=True)
    parser.add_argument("--identity-file")
    parser.add_argument("--auth-mode", choices=["key", "agent", "password"], default="key")
    parser.add_argument("--timeout", type=int, default=60)


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "preflight":
        result = preflight()
    elif args.command == "remote-checks":
        result = remote_checks(args)
    elif args.command == "connect":
        result = run_remote(
            args.host,
            args.port,
            args.user,
            "exec \"$SHELL\" -l",
            identity_file=args.identity_file,
            auth_mode=args.auth_mode,
            timeout=args.timeout,
            interactive=True,
        )
    elif args.command == "operation":
        result = run_operation(args)
    elif args.command == "target-check":
        result = target_check(args)
    elif args.command == "reality-keypair":
        keypair_result = fetch_reality_keypair(
            args.host,
            args.port,
            args.user,
            identity_file=args.identity_file,
            auth_mode=args.auth_mode,
            timeout=args.timeout,
        )
        result = {
            "status": keypair_result.get("status"),
            "public_key_present": bool(keypair_result.get("public_key")),
            "private_key_written": False,
            "error": keypair_result.get("error", ""),
        }
    else:
        result = tcp_test(args)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") in {"succeeded", "approval_required", "manual_required"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
