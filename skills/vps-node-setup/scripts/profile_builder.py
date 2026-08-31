#!/usr/bin/env python3
"""Build three client profiles from the package's read-only templates."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from vps_input import validate_host, validate_hostname

SCRIPT_INTERFACE = "cli"
SCRIPT_INTERFACE_REASON = "Replaces only approved node placeholders in the three bundled client templates."

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE_DIR = PACKAGE_ROOT / "assets" / "templates"
TEMPLATES = (("desktop", "desktop.yaml"), ("android", "android.yaml"), ("ios", "ios.yaml"))
PLACEHOLDERS = {
    "YOUR_VPS_IP",
    "YOUR_UUID",
    "YOUR_SNI",
    "YOUR_REALITY_PUBLIC_KEY",
    "YOUR_SHORT_ID",
}
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
FORBIDDEN_NODE_RE = re.compile(r"(?i)(?:private.?key|password|passwd|token|cookie|vless://|subscription|share.?link)")


def _load_node(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if FORBIDDEN_NODE_RE.search(raw):
        raise ValueError("node artifact contains a forbidden secret field")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("node artifact must be a JSON object")
    required = {"address", "port", "sni", "public_key", "short_id", "clients"}
    missing = sorted(required - set(value))
    if missing:
        raise ValueError("node artifact is missing: " + ", ".join(missing))
    address = value["address"]
    if not isinstance(address, str) or validate_host(address, "node artifact address"):
        raise ValueError("node artifact address is invalid")
    try:
        port = int(value["port"])
    except (TypeError, ValueError) as exc:
        raise ValueError("node artifact port is invalid") from exc
    if not 1 <= port <= 65535:
        raise ValueError("node artifact port must be between 1 and 65535")
    for field in ("sni",):
        if not isinstance(value[field], str) or validate_hostname(value[field], f"node artifact {field}"):
            raise ValueError(f"node artifact {field} is invalid")
    for field in ("public_key", "short_id"):
        if not isinstance(value[field], str) or not re.fullmatch(r"[A-Za-z0-9+/_=-]{8,256}", value[field]):
            raise ValueError(f"node artifact {field} is invalid")
    clients = value["clients"]
    if not isinstance(clients, list) or len(clients) != 3:
        raise ValueError("node artifact must contain exactly three clients")
    by_name: dict[str, str] = {}
    allowed_names = {"Desktop", "Android", "iPhone-iPad"}
    for item in clients:
        if not isinstance(item, dict) or item.get("name") not in allowed_names:
            raise ValueError("node artifact client names are invalid")
        client_name = str(item["name"])
        client_uuid = item.get("uuid")
        if client_name in by_name or not isinstance(client_uuid, str) or not UUID_RE.fullmatch(client_uuid):
            raise ValueError("node artifact client UUIDs are invalid or duplicated")
        by_name[client_name] = client_uuid
    if set(by_name) != allowed_names:
        raise ValueError("node artifact must include Desktop, Android, and iPhone-iPad clients")
    return value


def _proxy_block(text: str) -> tuple[str, int]:
    start = text.find("proxies:")
    end = text.find("\nproxy-groups:", start)
    if start < 0 or end < 0:
        raise ValueError("template must contain proxies and proxy-groups sections")
    block = text[start:end]
    matches = list(re.finditer(r"(?m)^(\s+port:\s*)\d+\s*$", block))
    if len(matches) != 1:
        raise ValueError("template must contain exactly one proxy port field")
    return block, matches[0].start()


def _replace_template(template: str, node: dict[str, Any], client_name: str) -> str:
    block, _ = _proxy_block(template)
    replacements = {
        "YOUR_VPS_IP": str(node["address"]),
        "YOUR_UUID": next(item["uuid"] for item in node["clients"] if item["name"] == client_name),
        "YOUR_SNI": str(node["sni"]),
        "YOUR_REALITY_PUBLIC_KEY": str(node["public_key"]),
        "YOUR_SHORT_ID": str(node["short_id"]),
    }
    text = template
    for placeholder, replacement in replacements.items():
        count = text.count(placeholder)
        if count != 1:
            raise ValueError(f"template placeholder {placeholder} must occur exactly once")
        text = text.replace(placeholder, replacement)
    start = text.find("proxies:")
    end = text.find("\nproxy-groups:", start)
    block = text[start:end]
    block, count = re.subn(r"(?m)^(\s+port:\s*)\d+\s*$", rf"\g<1>{int(node['port'])}", block, count=1)
    if count != 1:
        raise ValueError("could not replace the proxy port")
    text = text[:start] + block + text[end:]
    return text


def _validate_profile(text: str) -> None:
    if "YOUR_" in text:
        raise ValueError("generated profile still contains an unresolved placeholder")
    if "MATCH,Proxy" not in text:
        raise ValueError("generated profile lost the existing MATCH,Proxy rule")
    if FORBIDDEN_NODE_RE.search(text):
        raise ValueError("generated profile contains a forbidden secret marker")
    try:
        import yaml  # type: ignore
    except ImportError:
        return
    try:
        parsed = yaml.safe_load(text)
    except Exception as exc:  # PyYAML has several parser exception classes.
        raise ValueError("generated profile is not valid YAML") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("proxies"), list):
        raise ValueError("generated profile has an invalid proxies section")


def _write_private(path: Path, text: str, *, overwrite: bool) -> None:
    path = path.expanduser().resolve()
    if path.exists() and not overwrite:
        raise FileExistsError(f"output already exists: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent), text=True)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def build(args: argparse.Namespace) -> dict[str, Any]:
    node = _load_node(Path(args.node_file).expanduser().resolve())
    template_dir = Path(args.template_dir).expanduser().resolve() if args.template_dir else DEFAULT_TEMPLATE_DIR
    pending: list[tuple[Path, str, str]] = []
    for client_key, filename in TEMPLATES:
        template_path = template_dir / filename
        template = template_path.read_text(encoding="utf-8")
        client_name = {"desktop": "Desktop", "android": "Android", "ios": "iPhone-iPad"}[client_key]
        generated = _replace_template(template, node, client_name)
        _validate_profile(generated)
        output_path = Path(args.output_dir).expanduser().resolve() / f"vps-node-setup-{client_key}.yaml"
        pending.append((output_path, generated, client_key))

    if not args.validate_only and not args.overwrite:
        existing = [str(path) for path, _, _ in pending if path.exists()]
        if existing:
            raise FileExistsError("output already exists: " + ", ".join(existing))

    outputs: list[dict[str, Any]] = []
    for output_path, generated, client_key in pending:
        if not args.validate_only:
            _write_private(output_path, generated, overwrite=args.overwrite)
        outputs.append(
            {
                "client": client_key,
                "path": str(output_path),
                "sha256": hashlib.sha256(generated.encode("utf-8")).hexdigest(),
                "bytes": len(generated.encode("utf-8")),
            }
        )
    return {
        "status": "validated" if args.validate_only else "succeeded",
        "outputs": outputs,
        "yaml_parser": "pyyaml" if _pyyaml_available() else "structural-only",
        "template_source": str(template_dir),
    }


def _pyyaml_available() -> bool:
    try:
        import yaml  # type: ignore  # noqa: F401
    except ImportError:
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Build desktop, Android, and iPhone/iPad YAML profiles from read-only templates.")
    parser.add_argument("--node-file", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--template-dir")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    try:
        result = build(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result = {"status": "failed", "error": str(exc)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") in {"succeeded", "validated"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
