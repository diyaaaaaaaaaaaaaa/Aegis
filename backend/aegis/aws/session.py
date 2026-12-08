"""1-hour role credentials for the project lead's window (decision R1).

Called only by tools/aws-session.ps1, which passes the operator's key, the MFA
code and the role name on stdin (never as arguments, so they can't show up
in process listings), and captures the JSON this prints into variables in
that window. Nothing is written to disk.

One call: sts:AssumeRole on aegis-deployer or aegis-reader with the MFA
device, 3600 seconds, pinned to AWS's regional STS host.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import boto3
import botocore.session
from botocore.config import Config

from aegis.aws import bootstrap as bs
from aegis.aws.clients import _no_env_session_vars, get_target
from aegis.aws.guard import GuardError

ROLES = {"deployer": bs.DEPLOYER, "reader": bs.READER}


class SessionError(ValueError):
    pass


def sts_client(key_id: str, secret: str, region: str) -> Any:
    core = botocore.session.Session(session_vars=_no_env_session_vars())
    core.set_config_variable("profile", None)
    core.set_config_variable("config_file", os.devnull)
    core.set_config_variable("credentials_file", os.devnull)
    core.set_config_variable("ignore_configured_endpoint_urls", True)
    core.set_credentials(key_id, secret)
    client = boto3.session.Session(botocore_session=core).client(
        "sts", region_name=region, config=Config(retries={"max_attempts": 2})
    )
    client.meta.events.register_first("before-sign", sts_pin(region))
    return client


def sts_pin(region: str) -> Any:
    """before-sign handler: refuse any host but AWS's regional STS endpoint."""
    host = f"https://sts.{region}.amazonaws.com/"

    def pin(request: Any, **_: Any) -> None:
        if not request.url.startswith(host):
            raise GuardError("blocked: not the regional STS endpoint")

    return pin


def assume(request: dict, client: Any = None) -> dict:
    role = ROLES.get(request.get("role", ""))
    if role is None:
        raise SessionError("role must be 'deployer' or 'reader'")
    code = str(request.get("mfa_code", "")).strip()
    if not (len(code) == 6 and code.isdigit()):
        raise SessionError("the MFA code must be 6 digits")
    target = get_target("real")
    acct = target.account_id or ""
    client = client or sts_client(request["key_id"], request["secret"], target.region)
    resp = client.assume_role(
        RoleArn=f"arn:aws:iam::{acct}:role/{role}",
        RoleSessionName=f"aegis-{request['role']}",
        DurationSeconds=bs.SESSION_SECONDS,
        SerialNumber=f"arn:aws:iam::{acct}:mfa/{bs.OPERATOR}",
        TokenCode=code,
    )
    c = resp["Credentials"]
    return {
        "AWS_ACCESS_KEY_ID": c["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": c["SecretAccessKey"],
        "AWS_SESSION_TOKEN": c["SessionToken"],
        "expires": c["Expiration"].isoformat()
        if hasattr(c["Expiration"], "isoformat")
        else str(c["Expiration"]),
        "role": request["role"],
    }


def main() -> int:
    try:
        creds = assume(json.loads(sys.stdin.read()))
    except Exception as exc:  # noqa: BLE001 - reported without any value
        msg = type(exc).__name__
        if isinstance(exc, SessionError):
            msg = str(exc)
        elif hasattr(exc, "response"):
            msg = f"AWS refused: {exc.response.get('Error', {}).get('Code', 'unknown')}"  # type: ignore[attr-defined]
        print(json.dumps({"error": msg}))
        return 1
    print(json.dumps(creds))
    return 0


if __name__ == "__main__":
    sys.exit(main())
