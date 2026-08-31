#!/usr/bin/env python3
"""Verify and optionally run the pinned official 3X-UI installer."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from ssh_runner import build_ssh_argv

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = PACKAGE_ROOT / "security" / "install_manifest.json"
ALLOWED_INSTALL_HOST = "raw.githubusercontent.com"


def load_manifest(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("install manifest must be a JSON object")
    source = value.get("source")
    if not isinstance(source, dict):
        raise ValueError("install manifest is missing source")
    for key in ("installer_url", "installer_sha256", "release"):
        if not source.get(key):
            raise ValueError(f"install manifest is missing source.{key}")
    parsed = urllib.parse.urlparse(str(source["installer_url"]))
    if parsed.scheme != "https" or parsed.hostname != ALLOWED_INSTALL_HOST:
        raise ValueError("installer URL must be HTTPS on raw.githubusercontent.com")
    if not parsed.path.startswith("/MHSanaei/3x-ui/"):
        raise ValueError("installer path is outside the approved 3X-UI repository")
    expected = str(source["installer_sha256"]).lower()
    if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
        raise ValueError("installer_sha256 must be a 64-character hexadecimal digest")
    return value


def fetch_installer(manifest: dict[str, Any], timeout: int = 30) -> bytes:
    source = manifest["source"]
    request = Request(
        str(source["installer_url"]),
        headers={"User-Agent": "vps-node-setup/0.1"},
    )
    with urlopen(request, timeout=timeout) as response:
        body = response.read(2 * 1024 * 1024 + 1)
    if len(body) > 2 * 1024 * 1024:
        raise ValueError("installer is larger than the allowed review size")
    digest = hashlib.sha256(body).hexdigest()
    if digest != str(source["installer_sha256"]).lower():
        raise ValueError("installer SHA-256 does not match the pinned manifest")
    return body


def verify_file(path: Path, expected_sha256: str) -> dict[str, Any]:
    body = path.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    return {
        "path": str(path),
        "bytes": len(body),
        "sha256_matches": digest == expected_sha256.lower(),
        "sha256": digest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify the pinned 3X-UI installer; execution requires approval and a human-controlled terminal."
    )
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--script-file", help="Verify a local installer fixture instead of downloading")
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--approved", action="store_true", help="Confirm execution on the authorized VPS")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Run only from a learner-controlled terminal because installer output may contain credentials",
    )
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--user")
    parser.add_argument("--identity-file")
    parser.add_argument("--auth-mode", choices=["key", "agent"], default="key")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()

    try:
        manifest = load_manifest(Path(args.manifest).expanduser().resolve())
        source = manifest["source"]
        body: bytes | None = None
        verification: dict[str, Any]
        if args.script_file:
            fixture = Path(args.script_file).expanduser().resolve()
            verification = verify_file(fixture, str(source["installer_sha256"]))
            if not verification["sha256_matches"]:
                raise ValueError("local installer fixture SHA-256 does not match the manifest")
            body = fixture.read_bytes()
        elif args.verify_only:
            print(
                json.dumps(
                    {
                        "status": "manifest_valid",
                        "release": source["release"],
                        "installer_url": source["installer_url"],
                        "installer_sha256": source["installer_sha256"],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        else:
            body = fetch_installer(manifest)
            verification = {
                "bytes": len(body),
                "sha256_matches": True,
                "sha256": hashlib.sha256(body).hexdigest(),
            }

        if not args.approved:
            print(
                json.dumps(
                    {
                        "status": "approval_required",
                        "release": source["release"],
                        "installer_url": source["installer_url"],
                        "installer_sha256": source["installer_sha256"],
                        "verification": verification,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if not args.interactive:
            print(
                json.dumps(
                    {
                        "status": "manual_required",
                        "reason": "Run the approved installer from a learner-controlled terminal so generated panel credentials are not captured by the AI tool.",
                        "release": source["release"],
                        "verification": verification,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if not body:
            raise ValueError("installer content was not loaded")
        if not args.host or not args.port or not args.user:
            raise ValueError("host, port, and user are required for execution")
        if not 1 <= args.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        argv = build_ssh_argv(
            args.host,
            args.port,
            args.user,
            args.identity_file,
            batch=False,
            tty=True,
        )
        argv.extend(["bash", "-s", "--", str(source["release"])])
        completed = subprocess.run(argv, input=body, timeout=args.timeout, check=False)
        print(
            json.dumps(
                {
                    "status": "succeeded" if completed.returncode == 0 else "failed",
                    "release": source["release"],
                    "returncode": completed.returncode,
                    "verification": verification,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0 if completed.returncode == 0 else 2
    except (OSError, ValueError, json.JSONDecodeError, URLError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, ensure_ascii=False, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
