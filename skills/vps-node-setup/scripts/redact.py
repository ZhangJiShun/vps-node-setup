"""Small redaction helpers shared by the Skill's CLI modules."""

import re

SCRIPT_INTERFACE = "internal-module"
SCRIPT_INTERFACE_REASON = "Imported by SSH, API, provisioning, and state validation commands."

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
VLESS_RE = re.compile(r"\bvless://[^\s]+", re.IGNORECASE)
KEY_VALUE_RE = re.compile(
    r"(?im)(\b(?:password|passwd|token|secret|api[_ -]?key|private[_ -]?key|"
    r"public[_ -]?key|short[_ -]?id|uuid|cookie)\b\s*[:=]\s*)\S+"
)
AUTH_HEADER_RE = re.compile(r"(?im)(authorization\s*:\s*(?:bearer|basic)\s+)\S+")


def redact_text(value: object, max_chars: int = 4000) -> str:
    """Return bounded text with common credential-shaped values removed."""

    text = "" if value is None else str(value)
    text = VLESS_RE.sub("vless://[REDACTED]", text)
    text = AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = UUID_RE.sub("UUID_REDACTED", text)
    text = KEY_VALUE_RE.sub(r"\1[REDACTED]", text)
    if len(text) > max_chars:
        text = text[-max_chars:]
    return text


def contains_secret_marker(value: object) -> bool:
    """Detect whether a user-facing result appears to contain a secret."""

    text = "" if value is None else str(value)
    lowered = text.lower()
    markers = (
        "password=",
        "password:",
        "private key:",
        "private_key:",
        "private-key:",
        "authorization: bearer ",
        "vless://",
    )
    return any(marker in lowered for marker in markers)
