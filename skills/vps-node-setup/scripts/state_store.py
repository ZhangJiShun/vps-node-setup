#!/usr/bin/env python3
"""Persist resumable, non-secret workflow state."""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vps_input import USER_RE, validate_host

SECRET_TEXT_RE = re.compile(
    r"(?i)(password|passwd|private.?key|api.?key|secret|token|cookie|"
    r"vless://|subscription|share.?link|uuid\s*[:=])"
)
STATUSES = {"needs_input", "running", "succeeded", "failed_retryable", "manual_required", "blocked"}


def ensure_safe_text(value: str, field: str) -> None:
    if SECRET_TEXT_RE.search(value):
        raise ValueError(f"{field} looks like it contains a secret; state stores metadata only")


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"schema_version": 1, "steps": {}, "artifacts": []}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("state file must contain a JSON object")
    return value


def atomic_write(path: Path, value: dict[str, Any]) -> None:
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


def init_state(args: argparse.Namespace) -> dict[str, Any]:
    errors = validate_host(args.host, "host")
    if not 1 <= int(args.ssh_port) <= 65535:
        errors.append("ssh_port must be between 1 and 65535")
    if not isinstance(args.ssh_user, str) or not USER_RE.fullmatch(args.ssh_user):
        errors.append("ssh_user is not a valid SSH username")
    if errors:
        raise ValueError("; ".join(errors))
    ensure_safe_text(args.run_id, "run_id")
    path = Path(args.state_file).expanduser().resolve()
    state = load_state(path)
    state.setdefault("schema_version", 1)
    state.setdefault("steps", {})
    state.setdefault("artifacts", [])
    state["run_id"] = args.run_id
    state["target"] = {
        "host": args.host,
        "ssh_port": args.ssh_port,
        "ssh_user": args.ssh_user,
    }
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, state)
    return {"status": "succeeded", "state_file": str(path), "run_id": args.run_id}


def set_step(args: argparse.Namespace) -> dict[str, Any]:
    path = Path(args.state_file).expanduser().resolve()
    state = load_state(path)
    result = args.result or ""
    next_step = args.next_step or ""
    manual_action = args.manual_action or ""
    ensure_safe_text(result, "result")
    ensure_safe_text(next_step, "next_step")
    ensure_safe_text(manual_action, "manual_action")
    if args.status not in STATUSES:
        raise ValueError(f"status must be one of: {', '.join(sorted(STATUSES))}")
    state.setdefault("steps", {})[args.step_id] = {
        "status": args.status,
        "result": result,
        "next_step": next_step,
        "manual_action": manual_action,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    for artifact in args.artifact:
        ensure_safe_text(artifact, "artifact")
        if artifact not in state.setdefault("artifacts", []):
            state["artifacts"].append(artifact)
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    atomic_write(path, state)
    return {"status": "succeeded", "state_file": str(path), "step_id": args.step_id}


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or update non-secret VPS workflow state.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create or update the run metadata")
    init_parser.add_argument("--state-file", required=True)
    init_parser.add_argument("--run-id", required=True)
    init_parser.add_argument("--host", required=True)
    init_parser.add_argument("--ssh-port", required=True, type=int)
    init_parser.add_argument("--ssh-user", required=True)

    step_parser = subparsers.add_parser("set-step", help="Record one step result")
    step_parser.add_argument("--state-file", required=True)
    step_parser.add_argument("--step-id", required=True)
    step_parser.add_argument("--status", required=True, choices=sorted(STATUSES))
    step_parser.add_argument("--result", default="")
    step_parser.add_argument("--next-step", default="")
    step_parser.add_argument("--manual-action", default="")
    step_parser.add_argument("--artifact", action="append", default=[])

    show_parser = subparsers.add_parser("show", help="Show state metadata")
    show_parser.add_argument("--state-file", required=True)

    args = parser.parse_args()
    try:
        if args.command == "init":
            result = init_state(args)
        elif args.command == "set-step":
            result = set_step(args)
        else:
            result = load_state(Path(args.state_file).expanduser().resolve())
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, ensure_ascii=False, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
