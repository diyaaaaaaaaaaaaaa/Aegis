"""Builds guarded AWS clients for a discovery target.

Every client, for every target:
- ignores AWS_PROFILE, config/credentials files and configured endpoint URLs;
- has the read-only guard attached (and the OPA gate when given);
- is pinned: each request is checked just before signing and refused unless
  it goes to an allowed host.

Targets:
- "emulator": http://127.0.0.1:<port> only, Moto's dummy credentials.
- "real" (milestone 5, decision R9): AWS itself, in the registered account
  (policy/local/targets.json, git-ignored). Credentials come only from this
  process's environment and must be TEMPORARY (a session token is required),
  as produced by tools/aws-session.ps1 for the aegis-reader role. Hosts must
  be AWS's own endpoints for the registered region (plus global IAM/STS). The
  first call must prove the registered account and the aegis-reader role
  (verify_identity), or nothing else is sent.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import boto3
import botocore.session
from botocore.config import Config

# (sic: botocore's own spelling) logical name -> (config key, env var, default, conversion)
from botocore.configprovider import BOTOCORE_DEFAUT_SESSION_VARIABLES

from aegis.aws import guard

EMULATOR_ENDPOINT_RE = re.compile(r"^http://127\.0\.0\.1:[0-9]{1,5}$")
DUMMY_KEY = "test"
READER_ROLE = "aegis-reader"
LOCAL_TARGETS = Path(__file__).resolve().parents[3] / "policy" / "local" / "targets.json"
REAL_SERVICES = ("sts", "iam", "lambda", "ec2", "ssm", "cloudtrail", "s3", "s3control")


@dataclass(frozen=True)
class Target:
    name: str
    endpoint: str | None
    region: str
    kind: str = "emulator"
    account_id: str | None = None


TARGETS = {
    "emulator": Target(name="emulator", endpoint="http://127.0.0.1:5000", region="ap-south-1"),
    # The second Moto server that plays the replica (decision R6-1).
    "emulator-replica": Target(
        name="emulator-replica",
        endpoint="http://127.0.0.1:5001",
        region="ap-south-1",
        kind="emulator-replica",
        account_id="111122223333",
    ),
}


class TargetError(ValueError):
    pass


def _registered_real(name: str, registry: Path | None = None) -> Target:
    path = registry or LOCAL_TARGETS
    if not path.exists():
        raise TargetError(f"target {name!r} is not registered (run 'python -m aegis register-real' first)")
    t = json.loads(path.read_text(encoding="utf-8")).get("targets", {}).get(name)
    if not t or t.get("kind") != "real":
        raise TargetError(f"target {name!r} is not registered as a real target")
    acct = str(t.get("account_id", ""))
    if not re.fullmatch(r"\d{12}", acct):
        raise TargetError(f"target {name!r} has no valid account ID registered")
    return Target(name=name, endpoint=None, region=t["region"], kind="real", account_id=acct)


def get_target(name: str, endpoint: str | None = None, registry: Path | None = None) -> Target:
    if name == "real":
        if endpoint is not None:
            raise TargetError("the real target never takes an endpoint override")
        return _registered_real(name, registry)
    if name not in TARGETS:
        raise TargetError(f"unknown target {name!r}; known: {', '.join([*TARGETS, 'real'])}")
    target = TARGETS[name]
    if endpoint is not None:
        target = replace(target, endpoint=endpoint)
    if not EMULATOR_ENDPOINT_RE.match(target.endpoint or ""):
        raise TargetError("the emulator endpoint must be http://127.0.0.1:<port>")
    return target


def _no_env_session_vars() -> dict:
    """Every botocore setting, with its environment variable lookup removed."""
    return {
        name: (config_key, None, default, conversion)
        for name, (config_key, _env, default, conversion) in BOTOCORE_DEFAUT_SESSION_VARIABLES.items()
    }


def real_credentials(environ: dict | None = None) -> tuple[str, str, str]:
    """Temporary credentials from the environment only; a session token is required."""
    env = os.environ if environ is None else environ
    key, secret, token = (
        env.get(k, "") for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
    )
    if not (key and secret):
        raise TargetError("no AWS credentials in this window (run tools/aws-session.ps1 reader first)")
    if not token:
        raise TargetError(
            "long-term keys are refused: use 1-hour role credentials from tools/aws-session.ps1"
        )
    if not key.startswith("ASIA"):
        raise TargetError("credentials are not temporary role credentials")
    return key, secret, token


def _isolated_session(credentials: tuple[str, str, str] | None = None) -> boto3.session.Session:
    """A session that cannot see this machine's AWS settings or credential files.

    No setting is read from environment variables (AWS_PROFILE, AWS_REGION,
    AWS_ENDPOINT_URL, ...) and config/credentials files point at the null
    device. Credentials are the emulator's dummies, or the given temporary ones.
    """
    core = botocore.session.Session(session_vars=_no_env_session_vars())
    core.set_config_variable("profile", None)
    core.set_config_variable("config_file", os.devnull)
    core.set_config_variable("credentials_file", os.devnull)
    core.set_config_variable("ignore_configured_endpoint_urls", True)
    if credentials:
        core.set_credentials(*credentials)
    else:
        core.set_credentials(DUMMY_KEY, DUMMY_KEY)
    return boto3.session.Session(botocore_session=core)


def real_hosts(region: str, account_id: str) -> frozenset[str]:
    """AWS's own endpoints the real target may use (HTTPS only)."""
    hosts = {f"{s}.{region}.amazonaws.com" for s in ("sts", "lambda", "ec2", "ssm", "cloudtrail", "s3")}
    hosts |= {"iam.amazonaws.com", "sts.amazonaws.com"}
    hosts |= {f"{account_id}.s3-control.{region}.amazonaws.com", f"s3-control.{region}.amazonaws.com"}
    return frozenset(hosts)


class Clients:
    """Lazily creates one guarded, pinned client per service for a target."""

    def __init__(
        self,
        target: Target,
        opa_allowed: frozenset[str] | None = None,
        environ: dict | None = None,
    ) -> None:
        """opa_allowed: "service:Operation" calls the safety policy allowed for this run
        (decision S3). When given, every other call is refused before it is built."""
        self.target = target
        self.opa_allowed = opa_allowed
        self.identity_verified = target.kind != "real"
        self._cache: dict[str, Any] = {}
        if target.kind == "real":
            self._creds = real_credentials(environ)
            self._session = _isolated_session(self._creds)
            self._hosts = real_hosts(target.region, target.account_id or "")
            self._config = Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3, "mode": "standard"},
                connect_timeout=5,
                read_timeout=30,
            )
        else:
            self._creds = None
            self._session = _isolated_session()
            self._netloc = urlsplit(target.endpoint or "").netloc
            self._config = Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 2, "mode": "standard"},
                connect_timeout=5,
                read_timeout=30,
                inject_host_prefix=False,
            )

    def _pin_endpoint(self, request: Any, **_: Any) -> None:
        """Runs just before signing: every request must go to an allowed host.

        Emulator: botocore's S3 Control rules put the account ID in front of
        the host ("123456789012.127.0.0.1:5000") even with a custom endpoint;
        that prefix is removed (Moto reads the account from the
        x-amz-account-id header). Real: HTTPS to AWS's own hosts only.
        """
        parts = urlsplit(request.url)
        netloc = parts.netloc
        if self.target.kind == "real":
            if parts.scheme != "https" or netloc not in self._hosts:
                raise guard.GuardError("blocked: request is not addressed to an allowed AWS endpoint")
            return
        if netloc != self._netloc and re.fullmatch(r"\d{12}\." + re.escape(self._netloc), netloc):
            netloc = self._netloc
            request.url = urlunsplit(parts._replace(netloc=netloc))
        if netloc != self._netloc:
            raise guard.GuardError("blocked: request is not addressed to the target endpoint")

    def _opa_gate(self, model: Any, **_: Any) -> None:
        call = f"{model.service_model.service_name}:{model.name}"
        if call not in (self.opa_allowed or frozenset()):
            raise guard.GuardError(f"blocked by safety policy: {call} was not allowed for this run")

    def _identity_first(self, model: Any, **_: Any) -> None:
        if not self.identity_verified and (model.service_model.service_name, model.name) != (
            "sts",
            "GetCallerIdentity",
        ):
            raise guard.GuardError("blocked: the real account and role must be verified first")

    def get(self, service: str) -> Any:
        if service not in self._cache:
            kw: dict[str, Any] = {"region_name": self.target.region, "config": self._config}
            if self.target.kind == "real":
                if service not in REAL_SERVICES:
                    raise guard.GuardError(f"blocked: service {service} is not used by Aegis")
            else:
                kw |= {
                    "endpoint_url": self.target.endpoint,
                    "aws_access_key_id": DUMMY_KEY,
                    "aws_secret_access_key": DUMMY_KEY,
                }
            client = self._session.client(service, **kw)
            client.meta.events.register_first("before-sign", self._pin_endpoint)
            guard.install(client)
            if self.opa_allowed is not None:
                client.meta.events.register_first("before-parameter-build", self._opa_gate)
            if self.target.kind == "real":
                client.meta.events.register_first("before-parameter-build", self._identity_first)
            self._cache[service] = client
        return self._cache[service]

    def verify_identity(self) -> dict:
        """Real target: the caller must be the aegis-reader role in the registered account.

        Returns a redacted summary (no account ID, no ARN)."""
        ident = self.get("sts").get_caller_identity()
        if self.target.kind != "real":
            return {"account": "emulator", "role": "n/a"}
        if ident.get("Account") != self.target.account_id:
            raise TargetError("credentials belong to an account that is not the registered real account")
        arn = ident.get("Arn", "")
        if not re.fullmatch(
            rf"arn:aws:sts::{self.target.account_id}:assumed-role/{READER_ROLE}/[\w+=,.@-]+", arn
        ):
            raise TargetError(
                f"credentials are not the {READER_ROLE} role (Aegis never reads with other roles)"
            )
        self.identity_verified = True
        return {"account": "registered", "role": READER_ROLE}
