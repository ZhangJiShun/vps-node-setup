#!/usr/bin/env python3
"""Validate non-secret VPS connection and node input."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.@-]{0,63}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|private.?key|api.?key|secret|token|cookie|"
    r"uuid|share.?link|subscription|credential)"
)
SAFE_REFERENCE_KEYS = {
    "auth_ref",
    "key_path",
    "secret_ref",
    "password_ref",
    "token_ref",
    "panel_password_env",
    "panel_token_env",
}


def _port(value: Any, field: str, errors: list[str]) -> int | None:
    if isinstance(value, bool):
        errors.append(f"{field} must be an integer")
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        errors.append(f"{field} must be an integer")
        return None
    if not 1 <= number <= 65535:
        errors.append(f"{field} must be between 1 and 65535")
        return None
    return number


def validate_host(value: Any, field: str = "vps_host") -> list[str]:
    if not isinstance(value, str) or not value.strip():
        return [f"{field} is required"]
    host = value.strip()
    if "://" in host or "/" in host or any(char.isspace() for char in host):
        return [f"{field} must be an IP or hostname without scheme/path"]
    if len(host) > 253:
        return [f"{field} is too long"]
    try:
        ipaddress.ip_address(host)
        return []
    except ValueError:
        pass
    if host.endswith("."):
        host = host[:-1]
    labels = host.split(".")
    if not labels or any(not HOST_LABEL_RE.fullmatch(label) for label in labels):
        return [f"{field} is not a valid IP or hostname"]
    return []


def validate_hostname(value: Any, field: str) -> list[str]:
    return validate_host(value, field)


def find_sensitive_keys(value: Any, path: str = "root") -> list[str]:
    findings: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            normalized = re.sub(r"[^a-z0-9]+", "_", key_text.lower()).strip("_")
            child_path = f"{path}.{key_text}"
            if normalized not in SAFE_REFERENCE_KEYS and SECRET_KEY_RE.search(normalized):
                findings.append(child_path)
            findings.extend(find_sensitive_keys(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(find_sensitive_keys(child, f"{path}[{index}]"))
    return findings


def validate_payload(payload: dict[str, Any], check_key_path: bool = True) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(payload, dict):
        return {"valid": False, "errors": ["input must be a JSON object"], "warnings": []}

    sensitive_keys = find_sensitive_keys(payload)
    if sensitive_keys:
        errors.append("sensitive fields are not accepted in input: " + ", ".join(sensitive_keys))

    host = payload.get("vps_host", payload.get("host"))
    errors.extend(validate_host(host, "vps_host"))

    ssh_port = _port(payload.get("ssh_port"), "ssh_port", errors)
    user = payload.get("ssh_user", payload.get("user"))
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        errors.append("ssh_user must be a simple SSH username")

    auth_mode = payload.get("auth_mode", payload.get("authentication", "password"))
    if auth_mode not in {"key", "agent", "password"}:
        errors.append("auth_mode must be key, agent, or password")

    key_path = payload.get("key_path")
    if auth_mode == "key":
        if not isinstance(key_path, str) or not key_path.strip():
            errors.append("key_path is required when auth_mode is key")
        elif check_key_path:
            expanded = Path(os.path.expanduser(key_path)).resolve()
            if not expanded.is_file():
                errors.append("key_path does not point to a regular file")
            else:
                mode = stat.S_IMODE(expanded.stat().st_mode)
                if mode & 0o077:
                    warnings.append("key_path is readable by group/others; tighten it before use")

    for field in ("node_port", "panel_port"):
        if field in payload and payload[field] not in (None, ""):
            _port(payload[field], field, errors)

    target = payload.get("reality_target")
    if target:
        if not isinstance(target, str) or any(char.isspace() for char in target):
            errors.append("reality_target must be a hostname:port without spaces")
        elif ":" not in target:
            errors.append("reality_target must include a port, normally :443")
        else:
            target_host, target_port = target.rsplit(":", 1)
            errors.extend(validate_hostname(target_host, "reality_target host"))
            _port(target_port, "reality_target port", errors)

    sni = payload.get("reality_sni")
    if sni:
        errors.extend(validate_hostname(sni, "reality_sni"))

    normalized = {
        "vps_host": host.strip() if isinstance(host, str) else host,
        "ssh_port": ssh_port,
        "ssh_user": user,
        "auth_mode": auth_mode,
        "key_path_provided": bool(key_path),
        "node_port": payload.get("node_port"),
        "panel_port": payload.get("panel_port"),
        "reality_target": target,
        "reality_sni": sni,
    }
    return {"valid": not errors, "errors": errors, "warnings": warnings, "normalized": normalized}


def load_json(path: str) -> dict[str, Any]:
    if path == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(path).read_text(encoding="utf-8")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("input JSON must be an object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate VPS connection parameters without accepting credential contents."
    )
    parser.add_argument("--input-file", required=True, help="JSON file path, or - for stdin")
    parser.add_argument("--allow-missing-key", action="store_true", help="Only validate key_path format")
    args = parser.parse_args()
    try:
        payload = load_json(args.input_file)
        result = validate_payload(payload, check_key_path=not args.allow_missing_key)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result = {"valid": False, "errors": [str(exc)], "warnings": []}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("valid") else 2


if __name__ == "__main__":
    raise SystemExit(main())
