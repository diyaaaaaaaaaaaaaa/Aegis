"""Builds guarded AWS clients for a discovery target.

Only the "emulator" target exists in milestone 2. Its clients:
- talk only to http://127.0.0.1:<port> (anything else is refused);
- use Moto's dummy credentials, never real ones from this machine;
- ignore AWS_PROFILE, config/credentials files and configured endpoint URLs;
- always have the read-only guard attached.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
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


@dataclass(frozen=True)
class Target:
    name: str
    endpoint: str
    region: str


TARGETS = {"emulator": Target(name="emulator", endpoint="http://127.0.0.1:5000", region="ap-south-1")}


class TargetError(ValueError):
    pass


def get_target(name: str, endpoint: str | None = None) -> Target:
    if name not in TARGETS:
        raise TargetError(f"unknown target {name!r}; only 'emulator' exists in this milestone")
    target = TARGETS[name]
    if endpoint is not None:
        target = Target(name=target.name, endpoint=endpoint, region=target.region)
    if not EMULATOR_ENDPOINT_RE.match(target.endpoint):
        raise TargetError("the emulator endpoint must be http://127.0.0.1:<port>")
    return target


def _no_env_session_vars() -> dict:
    """Every botocore setting, with its environment variable lookup removed."""
    return {
        name: (config_key, None, default, conversion)
        for name, (config_key, _env, default, conversion) in BOTOCORE_DEFAUT_SESSION_VARIABLES.items()
    }


def _isolated_session() -> boto3.session.Session:
    """A session that cannot see this machine's AWS settings or credentials.

    No setting is read from environment variables (AWS_PROFILE, AWS_REGION,
    AWS_ENDPOINT_URL, ...), config and credentials files point at the null
    device, and the credentials are explicit dummies.
    """
    core = botocore.session.Session(session_vars=_no_env_session_vars())
    core.set_config_variable("profile", None)
    core.set_config_variable("config_file", os.devnull)
    core.set_config_variable("credentials_file", os.devnull)
    core.set_config_variable("ignore_configured_endpoint_urls", True)
    core.set_credentials(DUMMY_KEY, DUMMY_KEY)
    return boto3.session.Session(botocore_session=core)


class Clients:
    """Lazily creates one guarded client per service for a target."""

    def __init__(self, target: Target, opa_allowed: frozenset[str] | None = None) -> None:
        """opa_allowed: "service:Operation" calls the safety policy allowed for this run
        (decision S3). When given, every other call is refused before it is built."""
        self.target = target
        self.opa_allowed = opa_allowed
        self._session = _isolated_session()
        self._cache: dict[str, Any] = {}
        self._config = Config(
            s3={"addressing_style": "path"},
            retries={"max_attempts": 2, "mode": "standard"},
            connect_timeout=5,
            read_timeout=30,
            inject_host_prefix=False,
        )
        self._netloc = urlsplit(target.endpoint).netloc

    def _pin_endpoint(self, request: Any, **_: Any) -> None:
        """Runs just before signing: every request must go to the target endpoint.

        botocore's S3 Control rules put the account ID in front of the host
        ("123456789012.127.0.0.1:5000") even with a custom endpoint. For the
        emulator that prefix is removed (Moto reads the account from the
        x-amz-account-id header). Any other host is refused.
        """
        parts = urlsplit(request.url)
        netloc = parts.netloc
        if netloc != self._netloc and re.fullmatch(r"\d{12}\." + re.escape(self._netloc), netloc):
            netloc = self._netloc
            request.url = urlunsplit(parts._replace(netloc=netloc))
        if netloc != self._netloc:
            raise guard.GuardError("blocked: request is not addressed to the target endpoint")

    def _opa_gate(self, model: Any, **_: Any) -> None:
        call = f"{model.service_model.service_name}:{model.name}"
        if call not in (self.opa_allowed or frozenset()):
            raise guard.GuardError(f"blocked by safety policy: {call} was not allowed for this run")

    def get(self, service: str) -> Any:
        if service not in self._cache:
            client = self._session.client(
                service,
                region_name=self.target.region,
                endpoint_url=self.target.endpoint,
                aws_access_key_id=DUMMY_KEY,
                aws_secret_access_key=DUMMY_KEY,
                config=self._config,
            )
            client.meta.events.register_first("before-sign", self._pin_endpoint)
            guard.install(client)
            if self.opa_allowed is not None:
                client.meta.events.register_first("before-parameter-build", self._opa_gate)
            self._cache[service] = client
        return self._cache[service]
