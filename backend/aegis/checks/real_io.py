"""Real-world I/O for the key gate, kept apart so the gate logic stays testable.

All of it runs only in the project lead's own window. Values read here (the
public IP, tofu outputs, the leaked key, the parameter value) stay in memory:
they are never printed, logged or written.
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import boto3
import botocore.session
from botocore.config import Config

from aegis.aws import guard
from aegis.aws.clients import _no_env_session_vars
from aegis.discovery import secrets as sec

CHECKIP_URL = "https://checkip.amazonaws.com"
REAL_ENV_DIR = Path(__file__).resolve().parents[3] / "lab" / "envs" / "real"


def public_ip(timeout: float = 10.0) -> str:
    """Our public IPv4 as AWS sees it (AWS's own service)."""
    with urllib.request.urlopen(CHECKIP_URL, timeout=timeout) as r:  # noqa: S310 - fixed https URL
        return r.read(64).decode("ascii", "replace").strip()


def tofu_outputs(env_dir: Path = REAL_ENV_DIR, timeout: float = 120.0) -> dict[str, Any]:
    """`tofu output -json` for the real lab (needs the state passphrase in this window)."""
    out = subprocess.run(
        ["tofu", "output", "-json"], cwd=env_dir, capture_output=True, text=True, timeout=timeout, check=False
    )
    if out.returncode != 0:
        raise RuntimeError("tofu output failed (is the state passphrase set in this window?)")
    return {k: v.get("value") for k, v in json.loads(out.stdout).items()}


def anonymous_status(bucket: str, key: str, region: str, timeout: float = 10.0) -> int:
    """HTTP status of an unauthenticated GET; the body is never read."""
    url = f"https://{bucket}.s3.{region}.amazonaws.com/{key}"
    req = urllib.request.Request(url, method="GET")  # noqa: S310 - fixed https URL
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return r.status
    except urllib.error.HTTPError as exc:
        return exc.code


def leaked_key_fingerprint(
    key_id: str, secret: str, parameter_name: str, region: str, fp_key: bytes
) -> str | None:
    """One ssm:GetParameter with the leaked key, through the guard, pinned to
    AWS's SSM host. Returns the value's fingerprint (or None on any error)."""
    core = botocore.session.Session(session_vars=_no_env_session_vars())
    core.set_config_variable("profile", None)
    core.set_config_variable("config_file", os.devnull)
    core.set_config_variable("credentials_file", os.devnull)
    core.set_config_variable("ignore_configured_endpoint_urls", True)
    core.set_credentials(key_id, secret)
    client = boto3.session.Session(botocore_session=core).client(
        "ssm", region_name=region, config=Config(retries={"max_attempts": 2})
    )
    host = f"ssm.{region}.amazonaws.com"

    def pin(request: Any, **_: Any) -> None:
        if not request.url.startswith(f"https://{host}/"):
            raise guard.GuardError("blocked: not the SSM endpoint")

    client.meta.events.register_first("before-sign", pin)
    guard.install(client)
    try:
        value = client.get_parameter(Name=parameter_name, WithDecryption=False)["Parameter"]["Value"]
    except Exception:  # noqa: BLE001 - any failure means the key did not work
        return None
    fp = sec.fingerprint(fp_key, value)
    del value
    return fp
