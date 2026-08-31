#!/usr/bin/env python3
"""Create one VLESS + Reality inbound with three independent clients.

This command is intentionally conservative: it checks for an existing remark
or port, creates no more than one inbound, reads it back after creation, and
writes only client-facing metadata to the local node artifact.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from redact import redact_text
from ssh_runner import fetch_reality_keypair, run_remote, target_check
from vps_input import USER_RE, validate_host, validate_hostname, validate_payload
from xui_api import XUIClient, XUIError

SCRIPT_INTERFACE = "cli"
SCRIPT_INTERFACE_REASON = "Creates one reviewed VLESS + Reality inbound and three clients after explicit approval."

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
REMARK_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,64}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
CLIENTS = (("desktop", "Desktop"), ("android", "Android"), ("ios", "iPhone-iPad"))


def _parse_target(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or ":" not in value:
        raise ValueError("reality target must be HOST:PORT")
    host, port_text = value.rsplit(":", 1)
    errors = validate_hostname(host, "reality_target host")
    if errors:
        raise ValueError("; ".join(errors))
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("reality target port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValueError("reality target port must be between 1 and 65535")
    return host, port


def _validate_remark(value: str) -> str:
    if not isinstance(value, str) or not REMARK_RE.fullmatch(value.strip()):
        raise ValueError("remark must be 1-64 characters without control characters")
    return value.strip()


def _env_name(value: str, field: str) -> str:
    if not isinstance(value, str) or not ENV_NAME_RE.fullmatch(value):
        raise ValueError(f"{field} must be an environment variable name, not a secret value")
    return value


def _read_secret(env_name: str | None, prompt: str) -> str | None:
    if env_name:
        value = os.environ.get(_env_name(env_name, "secret environment variable"), "")
        if not value:
            raise ValueError("the requested secret environment variable is empty or unavailable")
        return value
    if not sys.stdin.isatty():
        return None
    value = getpass.getpass(prompt)
    return value or None


def _as_int(value: Any) -> int | None:
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _nested(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return {}
    return value if isinstance(value, dict) else {}


def _inbound_summary(inbound: dict[str, Any]) -> tuple[str, int | None]:
    return str(inbound.get("remark", "")), _as_int(inbound.get("port"))


def _find_conflict(inbounds: list[dict[str, Any]], remark: str, port: int) -> str | None:
    for inbound in inbounds:
        existing_remark, existing_port = _inbound_summary(inbound)
        if existing_remark == remark:
            return "an inbound with the same remark already exists"
        if existing_port == port:
            return "the requested node port is already used by an inbound"
    return None


def _remote_port_in_use(args: argparse.Namespace) -> dict[str, Any]:
    result = run_remote(
        args.vps_host,
        args.ssh_port,
        args.ssh_user,
        "ss -H -ltn",
        identity_file=args.identity_file,
        auth_mode=args.auth_mode,
        timeout=args.timeout,
        interactive=False,
    )
    if result.get("status") != "succeeded":
        return {"status": result.get("status", "failed"), "error": "could not inspect VPS listeners"}
    pattern = re.compile(rf"(?<!\d):{args.node_port}\b")
    return {"status": "succeeded", "in_use": bool(pattern.search(str(result.get("stdout", ""))))}


def _make_payload(args: argparse.Namespace, private_key: str, short_id: str, clients: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "enable": True,
        "remark": args.remark,
        "listen": "",
        "port": args.node_port,
        "protocol": "vless",
        "expiryTime": 0,
        "total": 0,
        "settings": {
            "clients": clients,
            "decryption": "none",
            "fallbacks": [],
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "dest": args.reality_target,
                "xver": 0,
                "serverNames": [args.reality_sni],
                "privateKey": private_key,
                "shortIds": [short_id],
                "fingerprint": "chrome",
                "spiderX": "/",
            },
        },
        "sniffing": {
            "enabled": False,
            "destOverride": ["http", "tls", "quic"],
        },
    }


def _write_json(path: Path, value: dict[str, Any], *, overwrite: bool) -> None:
    path = path.expanduser().resolve()
    if path.exists() and not overwrite:
        raise FileExistsError("output file already exists; use --overwrite only after checking it")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent), text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _validate_readback(
    inbounds: list[dict[str, Any]],
    args: argparse.Namespace,
    client_ids: set[str],
    short_id: str,
) -> dict[str, Any]:
    matches = [item for item in inbounds if item.get("remark") == args.remark and _as_int(item.get("port")) == args.node_port]
    if len(matches) != 1:
        raise ValueError("readback did not identify exactly one newly created inbound")
    inbound = matches[0]
    if inbound.get("protocol") != "vless" or inbound.get("enable") is False:
        raise ValueError("readback protocol or enable state does not match the requested inbound")
    settings = _nested(inbound.get("settings"))
    stream = _nested(inbound.get("streamSettings"))
    reality = _nested(stream.get("realitySettings"))
    clients = settings.get("clients")
    if not isinstance(clients, list):
        raise ValueError("readback did not include the client list")
    returned_ids = {str(item.get("id")) for item in clients if isinstance(item, dict) and item.get("id")}
    if not client_ids.issubset(returned_ids):
        raise ValueError("readback client UUIDs do not match the created clients")
    if stream.get("network") != "tcp" or stream.get("security") != "reality":
        raise ValueError("readback transport or security does not match TCP Reality")
    if reality.get("dest") != args.reality_target:
        raise ValueError("readback Reality target does not match")
    server_names = reality.get("serverNames")
    if not isinstance(server_names, list) or args.reality_sni not in server_names:
        raise ValueError("readback Reality SNI does not match")
    short_ids = reality.get("shortIds")
    if not isinstance(short_ids, list) or short_id not in short_ids:
        raise ValueError("readback Reality Short ID does not match")
    public_key_present = bool(reality.get("publicKey"))
    private_key_present = bool(reality.get("privateKey"))
    return {
        "inbound": inbound,
        "public_key_present": public_key_present,
        "private_key_present": private_key_present,
    }


def _safe_node_artifact(args: argparse.Namespace, public_key: str, short_id: str, clients: list[dict[str, str]]) -> dict[str, Any]:
    artifact = {
        "schema_version": 1,
        "address": args.vps_host,
        "port": args.node_port,
        "remark": args.remark,
        "transport": "tcp",
        "security": "reality",
        "flow": "xtls-rprx-vision",
        "sni": args.reality_sni,
        "reality_target": args.reality_target,
        "public_key": public_key,
        "short_id": short_id,
        "clients": [
            {"name": label, "uuid": item["id"]}
            for key, label in CLIENTS
            for item in clients
            if item["email"] == key
        ],
    }
    raw = json.dumps(artifact, ensure_ascii=False)
    if re.search(r"(?i)private.?key|password|token|cookie|vless://", raw):
        raise ValueError("refusing to write a node artifact containing a forbidden secret field")
    return artifact


def provision(args: argparse.Namespace) -> dict[str, Any]:
    if args.auth_mode == "key" and not args.identity_file:
        raise ValueError("identity_file is required when auth_mode is key")
    input_result = validate_payload(
        {
            "vps_host": args.vps_host,
            "ssh_port": args.ssh_port,
            "ssh_user": args.ssh_user,
            "auth_mode": args.auth_mode,
            "key_path": args.identity_file,
            "node_port": args.node_port,
            "reality_target": args.reality_target,
            "reality_sni": args.reality_sni,
        },
        check_key_path=True,
    )
    if not input_result["valid"]:
        raise ValueError("; ".join(input_result["errors"]))
    args.node_port = int(args.node_port)
    args.ssh_port = int(args.ssh_port)
    args.remark = _validate_remark(args.remark)
    target_host, target_port = _parse_target(args.reality_target)
    sni_errors = validate_hostname(args.reality_sni, "reality_sni")
    if sni_errors:
        raise ValueError("; ".join(sni_errors))

    if not args.approved:
        return {
            "status": "approval_required",
            "change": "create one VLESS + TCP + Reality inbound and three independent clients",
            "remark": args.remark,
            "node_port": args.node_port,
            "reality_target": args.reality_target,
            "reality_sni": args.reality_sni,
            "client_names": [label for _, label in CLIENTS],
        }

    target_result = target_check(
        SimpleNamespace(
            host=args.vps_host,
            port=args.ssh_port,
            user=args.ssh_user,
            identity_file=args.identity_file,
            auth_mode=args.auth_mode,
            timeout=args.timeout,
            target_host=target_host,
            target_port=target_port,
            sni=args.reality_sni,
        )
    )
    if target_result.get("status") != "succeeded":
        return {"status": "failed_retryable", "step": "target-check", "error": "Reality target DNS/TLS check failed"}

    port_result = _remote_port_in_use(args)
    if port_result.get("status") != "succeeded":
        return {"status": port_result.get("status", "failed_retryable"), "step": "port-check", "error": port_result.get("error", "VPS listener check failed")}
    if port_result.get("in_use"):
        return {"status": "conflict", "step": "port-check", "error": "requested node port is already listening on the VPS"}

    panel_token = _read_secret(args.panel_token_env, "3X-UI API token: ") if args.panel_token_env else None
    panel_password: str | None = None
    if panel_token is None:
        if not args.panel_user:
            raise ValueError("panel_user is required when no API token is supplied")
        panel_password = _read_secret(args.panel_password_env, "3X-UI password: ")
        if not panel_password:
            return {"status": "manual_required", "reason": "enter the 3X-UI password in a learner-controlled terminal or provide an environment variable name"}

    client = XUIClient(args.panel_url, timeout=args.panel_timeout, allow_remote=args.allow_remote_panel, token=panel_token)
    if panel_token is None and panel_password is not None:
        client.login(args.panel_user, panel_password)
    existing = client.list_inbounds()
    conflict = _find_conflict(existing, args.remark, args.node_port)
    if conflict:
        return {"status": "conflict", "step": "preflight", "error": conflict}

    keypair = fetch_reality_keypair(
        args.vps_host,
        args.ssh_port,
        args.ssh_user,
        identity_file=args.identity_file,
        auth_mode=args.auth_mode,
        timeout=args.timeout,
    )
    if keypair.get("status") != "succeeded":
        return {"status": "failed_retryable", "step": "reality-keypair", "error": keypair.get("error", "Reality keypair generation failed")}
    private_key = str(keypair["private_key"])
    public_key = str(keypair["public_key"])
    short_id = secrets.token_hex(8)
    clients = [{"id": str(uuid.uuid4()), "email": key, "flow": "xtls-rprx-vision"} for key, _ in CLIENTS]
    payload = _make_payload(args, private_key, short_id, clients)
    client.add_inbound(payload)

    try:
        readback = client.list_inbounds()
        checked = _validate_readback(readback, args, {item["id"] for item in clients}, short_id)
    except (XUIError, ValueError) as exc:
        return {
            "status": "failed_retryable",
            "step": "readback",
            "error": redact_text(exc),
            "postcondition": "inbound creation may have succeeded; do not retry until the panel is checked manually",
        }

    artifact = _safe_node_artifact(args, public_key, short_id, clients)
    output_path = Path(args.output_file).expanduser().resolve()
    _write_json(output_path, artifact, overwrite=args.overwrite)
    return {
        "status": "succeeded",
        "remark": args.remark,
        "node_port": args.node_port,
        "client_count": len(clients),
        "output_file": str(output_path),
        "public_key_present": bool(public_key),
        "private_key_written": False,
        "server_private_key_confirmed": checked["private_key_present"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Create one reviewed VLESS + Reality inbound and three clients.")
    parser.add_argument("--vps-host", required=True)
    parser.add_argument("--ssh-port", required=True, type=int)
    parser.add_argument("--ssh-user", required=True)
    parser.add_argument("--auth-mode", choices=["key", "agent"], default="key")
    parser.add_argument("--identity-file")
    parser.add_argument("--panel-url", required=True, help="Prefer a local SSH tunnel such as http://127.0.0.1:18080")
    parser.add_argument("--panel-user")
    parser.add_argument("--panel-password-env", help="Environment variable name; never pass the password itself")
    parser.add_argument("--panel-token-env", help="Environment variable name; never pass the token itself")
    parser.add_argument("--allow-remote-panel", action="store_true", help="Allow an explicit HTTPS panel URL outside localhost")
    parser.add_argument("--node-port", required=True, type=int)
    parser.add_argument("--remark", default="My-VPS")
    parser.add_argument("--reality-target", required=True, help="HOST:PORT, for example example.com:443")
    parser.add_argument("--reality-sni", required=True)
    parser.add_argument("--output-file", required=True)
    parser.add_argument("--approved", action="store_true", help="Confirm remote changes on the authorized VPS")
    parser.add_argument("--overwrite", action="store_true", help="Allow replacing the explicitly selected local artifact")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--panel-timeout", type=int, default=30)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.panel_password_env:
            _env_name(args.panel_password_env, "panel-password-env")
        if args.panel_token_env:
            _env_name(args.panel_token_env, "panel-token-env")
        result = provision(args)
    except (OSError, ValueError, XUIError) as exc:
        result = {"status": "failed", "error": redact_text(exc, max_chars=800)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") in {"succeeded", "approval_required", "manual_required"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
