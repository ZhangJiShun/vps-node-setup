#!/usr/bin/env python3
"""Small, bounded client for the 3X-UI session and inbound APIs.

The client is intentionally import-oriented.  It never prints response bodies
because inbound responses can contain UUIDs, keys, or other client data.
"""

from __future__ import annotations

import json
import urllib.parse
from http.cookiejar import CookieJar
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener

SCRIPT_INTERFACE = "internal-module"
SCRIPT_INTERFACE_REASON = "Imported by the node provisioning workflow; not a general HTTP client."


class XUIError(RuntimeError):
    """An API failure without the remote response body."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _nested_json(value: Any, field: str) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise XUIError(f"3X-UI returned invalid {field} JSON") from exc
    if not isinstance(value, dict):
        raise XUIError(f"3X-UI returned an invalid {field} object")
    return value


class XUIClient:
    """Use a local SSH tunnel by default; remote panel URLs require HTTPS."""

    def __init__(self, base_url: str, *, timeout: int = 30, allow_remote: bool = False, token: str | None = None) -> None:
        self.base_url = self._validate_base_url(base_url, allow_remote=allow_remote)
        self.timeout = timeout
        self.token = token or None
        self._opener = build_opener(HTTPCookieProcessor(CookieJar()))

    @staticmethod
    def _validate_base_url(base_url: str, *, allow_remote: bool) -> str:
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("panel URL is required")
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("panel URL must include http or https and a host")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("panel URL must not contain credentials, query, or fragment")
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        is_local = parsed.hostname.lower().rstrip(".") in local_hosts
        if not is_local and (not allow_remote or parsed.scheme != "https"):
            raise ValueError("remote panel access requires explicit allow_remote and HTTPS")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("panel URL port must be between 1 and 65535")
        path = parsed.path.rstrip("/")
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = None
        headers = {"Accept": "application/json", "User-Agent": "vps-node-setup/0.1"}
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(self._url(path), data=body, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                status = int(response.status)
        except HTTPError as exc:
            raise XUIError(f"3X-UI API returned HTTP {exc.code}", status=exc.code) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise XUIError("3X-UI API connection failed") from exc
        if len(raw) > 2 * 1024 * 1024:
            raise XUIError("3X-UI API response is too large", status=status)
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise XUIError("3X-UI API returned non-JSON data", status=status) from exc
        if not isinstance(result, dict):
            raise XUIError("3X-UI API returned an invalid object", status=status)
        if result.get("success") is False:
            raise XUIError("3X-UI API rejected the request", status=status)
        return result

    def login(self, username: str, password: str) -> dict[str, Any]:
        if not username or not password:
            raise ValueError("3X-UI username and password are required")
        encoded = urllib.parse.urlencode({"username": username, "password": password}).encode("utf-8")
        request = Request(
            self._url("login"),
            data=encoded,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "vps-node-setup/0.1",
            },
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(512 * 1024 + 1)
                status = int(response.status)
        except HTTPError as exc:
            raise XUIError(f"3X-UI login returned HTTP {exc.code}", status=exc.code) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise XUIError("3X-UI login connection failed") from exc
        if len(raw) > 512 * 1024:
            raise XUIError("3X-UI login response is too large", status=status)
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise XUIError("3X-UI login returned non-JSON data", status=status) from exc
        if not isinstance(result, dict) or result.get("success") is False:
            raise XUIError("3X-UI login was rejected", status=status)
        return result

    def list_inbounds(self) -> list[dict[str, Any]]:
        result = self._request("GET", "/panel/api/inbounds/list")
        objects = result.get("obj")
        if objects is None:
            return []
        if isinstance(objects, dict):
            objects = objects.get("data", [])
        if not isinstance(objects, list) or any(not isinstance(item, dict) for item in objects):
            raise XUIError("3X-UI returned an invalid inbound list")
        return objects

    def add_inbound(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("inbound payload must be an object")
        return self._request("POST", "/panel/api/inbounds/add", payload)


__all__ = ["XUIClient", "XUIError", "SCRIPT_INTERFACE", "SCRIPT_INTERFACE_REASON"]
