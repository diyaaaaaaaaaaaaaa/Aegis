"""Moto's admin endpoints on the replica server (decisions R6-5, R7-1).

Only loopback endpoints (http://127.0.0.1:<port>) are accepted, so these
calls can never reach anything but a Moto server on this machine.

Permission checks: POST /moto-api/reset-auth with a count. "0" checks every
request from now on; "inf" checks none (Moto's default). Moto replies with
the previous value, which the executor uses to confirm the state it left.
"""

from __future__ import annotations

import json
import re
import urllib.request

LOOPBACK_RE = re.compile(r"^http://127\.0\.0\.1:\d{2,5}$")
TIMEOUT = 5


class AdminError(RuntimeError):
    pass


def _post(endpoint: str, path: str, data: bytes = b"") -> bytes:
    if not LOOPBACK_RE.match(endpoint):
        raise AdminError("Moto admin calls go to http://127.0.0.1:<port> only")
    # text/plain: Moto reads the raw body; with urllib's default form content type the
    # web framework parses it as form fields and Moto sees an empty body (HTTP 500).
    req = urllib.request.Request(
        endpoint + path, data=data, method="POST", headers={"Content-Type": "text/plain"}
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 - loopback only, checked above
            return r.read()
    except OSError as exc:
        raise AdminError(f"Moto admin call {path} failed: {type(exc).__name__}") from exc


def set_checks(endpoint: str, on: bool) -> bool:
    """Turn permission checks on or off; returns whether they were on before."""
    body = _post(endpoint, "/moto-api/reset-auth", b"0" if on else b"inf")
    try:
        previous = float(json.loads(body)["PREVIOUS_INITIAL_NO_AUTH_ACTION_COUNT"])
    except (ValueError, KeyError) as exc:
        raise AdminError("unexpected reply from Moto's reset-auth") from exc
    return previous != float("inf")


def checks_off_confirmed(endpoint: str) -> None:
    """Turn checks off, then confirm by turning them off again: the second reply must say 'off'."""
    set_checks(endpoint, False)
    if set_checks(endpoint, False):
        raise AdminError("permission checks did not switch off")


def recorder(endpoint: str, action: str) -> None:
    if action not in {"start-recording", "stop-recording", "reset-recording"}:
        raise AdminError(f"unknown recorder action {action!r}")
    _post(endpoint, f"/moto-api/recorder/{action}")
