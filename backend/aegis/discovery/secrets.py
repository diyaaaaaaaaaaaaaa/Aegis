"""Finds secret-like values in memory and replaces them with fingerprints.

Nothing in this module returns or stores a secret value. Callers pass content
in, and get back findings of the form {kind, name, location, fingerprint}.

Fingerprints are HMAC-SHA256 with a local random key (backend/.local/), so a
weak password can't be recovered from its fingerprint by guessing. The key's
ID (a hash of the key) is stored in each snapshot to detect a changed key.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

KEY_BYTES = 32

SECRET_NAME_RE = re.compile(
    r"(PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)", re.IGNORECASE
)
ACCESS_KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
# NAME=value or export NAME="value" (one per line)
ASSIGNMENT_RE = re.compile(r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\s]+)["']?\s*$""")


class KeyMissingError(FileNotFoundError):
    pass


class KeyExistsError(FileExistsError):
    pass


def init_key(path: Path) -> str:
    """Create a new fingerprint key. Refuses to overwrite an existing one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise KeyExistsError(f"fingerprint key already exists at {path}") from exc
    with os.fdopen(fd, "wb") as f:
        f.write(secrets.token_bytes(KEY_BYTES))
    return key_id(load_key(path))


def load_key(path: Path) -> bytes:
    if not path.exists():
        raise KeyMissingError(f"no fingerprint key at {path}; run 'python -m aegis init-key' first")
    data = path.read_bytes()
    if len(data) != KEY_BYTES:
        raise ValueError(f"fingerprint key at {path} has the wrong length")
    return data


def key_id(key: bytes) -> str:
    """Identifies the key without revealing it."""
    return hashlib.sha256(b"aegis-key-id:" + key).hexdigest()[:16]


def fingerprint(key: bytes, value: str) -> str:
    return "hmac-sha256:" + hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def kind_for(name: str, value: str) -> str | None:
    """Classify a NAME/value pair; None means it doesn't look secret."""
    upper = name.upper()
    if upper == "AWS_ACCESS_KEY_ID" or ACCESS_KEY_ID_RE.fullmatch(value):
        return "aws_access_key_id"
    if upper == "AWS_SECRET_ACCESS_KEY":
        return "aws_secret_access_key"
    match = SECRET_NAME_RE.search(upper)
    if not match:
        return None
    word = match.group(1).upper()
    if word in ("PASSWORD", "PASSWD", "PWD"):
        return "password"
    if word == "TOKEN":
        return "token"
    return "secret"


def _finding(key: bytes, kind: str, name: str, location: str, value: str) -> dict:
    return {"kind": kind, "name": name, "location": location, "fingerprint": fingerprint(key, value)}


def scan_pairs(key: bytes, pairs: dict[str, str], location: str) -> list[dict]:
    """Scan NAME -> value pairs (e.g. Lambda environment variables)."""
    found = []
    for name, value in sorted(pairs.items()):
        if not value:
            continue
        kind = kind_for(name, value)
        if kind:
            found.append(_finding(key, kind, name, location, value))
    return found


def scan_text(key: bytes, text: str, location: str) -> list[dict]:
    """Scan a script or file: NAME=value lines, plus bare AWS key IDs anywhere."""
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        m = ASSIGNMENT_RE.match(line)
        if m:
            pairs[m.group(1)] = m.group(2)
    found = scan_pairs(key, pairs, location)
    seen = {f["fingerprint"] for f in found}
    for m in ACCESS_KEY_ID_RE.finditer(text):
        f = _finding(key, "aws_access_key_id", "(unnamed)", location, m.group(0))
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            found.append(f)
    return found


def scan_named_value(key: bytes, name: str, value: str, location: str) -> list[dict]:
    """Scan a single named value, e.g. an SSM parameter (name = last path part)."""
    if not value:
        return []
    short = name.rstrip("/").rsplit("/", 1)[-1]
    kind = kind_for(short, value)
    return [_finding(key, kind, name, location, value)] if kind else []
