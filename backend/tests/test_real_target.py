"""Real target (R9): temporary env credentials only, AWS hosts only, identity first."""

import json
from types import SimpleNamespace

import pytest
from botocore.stub import Stubber

from aegis.aws import clients as cl
from aegis.aws import guard

ACCT = "999988887777"
FAKE_ENV = {
    "AWS_ACCESS_KEY_ID": "ASIA" + "FAKEFAKEFAKEFAKE",  # fake, split so no key-shaped literal
    "AWS_SECRET_ACCESS_KEY": "fake-secret",
    "AWS_SESSION_TOKEN": "fake-token",
}


@pytest.fixture
def registry(tmp_path):
    p = tmp_path / "targets.json"
    p.write_text(
        json.dumps({"targets": {"real": {"kind": "real", "account_id": ACCT, "region": "ap-south-1"}}})
    )
    return p


@pytest.fixture
def real(registry):
    return cl.Clients(cl.get_target("real", registry=registry), environ=FAKE_ENV)


# ---------------------------------------------------------------- registration


def test_real_needs_registration(tmp_path):
    with pytest.raises(cl.TargetError, match="not registered"):
        cl.get_target("real", registry=tmp_path / "missing.json")


def test_real_refuses_endpoint_override(registry):
    with pytest.raises(cl.TargetError, match="never takes an endpoint"):
        cl.get_target("real", endpoint="http://127.0.0.1:5000", registry=registry)


def test_registered_target_shape(registry):
    t = cl.get_target("real", registry=registry)
    assert (t.kind, t.account_id, t.region, t.endpoint) == ("real", ACCT, "ap-south-1", None)


# ---------------------------------------------------------------- credentials


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({}, "no AWS credentials"),
        ({k: v for k, v in FAKE_ENV.items() if k != "AWS_SESSION_TOKEN"}, "long-term keys are refused"),
        ({**FAKE_ENV, "AWS_ACCESS_KEY_ID": "AKIA" + "FAKEFAKEFAKEFAKE"}, "not temporary"),
    ],
)
def test_credentials_must_be_temporary(env, message):
    with pytest.raises(cl.TargetError, match=message):
        cl.real_credentials(env)


def test_profiles_and_files_are_ignored(registry, monkeypatch, tmp_path):
    cfg = tmp_path / "config"
    cfg.write_text("[profile x]\nregion = us-west-2\n")
    monkeypatch.setenv("AWS_PROFILE", "x")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    c = cl.Clients(cl.get_target("real", registry=registry), environ=FAKE_ENV)
    sts = c.get("sts")
    assert sts.meta.region_name == "ap-south-1"
    assert sts._request_signer._credentials.access_key == FAKE_ENV["AWS_ACCESS_KEY_ID"]


# ---------------------------------------------------------------- identity first


def _identity(c, account, arn):
    sts = c.get("sts")
    stub = Stubber(sts)
    stub.add_response("get_caller_identity", {"Account": account, "Arn": arn, "UserId": "AROAFAKE:s"})
    stub.activate()
    return stub


def test_reader_in_registered_account_passes_with_a_redacted_summary(real):
    with _identity(real, ACCT, f"arn:aws:sts::{ACCT}:assumed-role/aegis-reader/aegis-1"):
        summary = real.verify_identity()
    assert summary == {"account": "registered", "role": "aegis-reader"}
    assert ACCT not in json.dumps(summary)


def test_other_account_is_refused(real):
    with _identity(real, "111122223333", "arn:aws:sts::111122223333:assumed-role/aegis-reader/s"):
        with pytest.raises(cl.TargetError, match="not the registered real account"):
            real.verify_identity()


def test_deployer_role_is_refused(real):
    with _identity(real, ACCT, f"arn:aws:sts::{ACCT}:assumed-role/aegis-deployer/s"):
        with pytest.raises(cl.TargetError, match="not the aegis-reader role"):
            real.verify_identity()


def test_nothing_else_before_identity(real):
    with pytest.raises(guard.GuardError, match="verified first"):
        real.get("iam").get_account_authorization_details()


def test_services_aegis_does_not_use_are_refused(real):
    with pytest.raises(guard.GuardError, match="not used by Aegis"):
        real.get("dynamodb")


# ---------------------------------------------------------------- host pin


@pytest.mark.parametrize(
    "url",
    [
        "https://iam.amazonaws.com/",
        "https://sts.ap-south-1.amazonaws.com/",
        "https://s3.ap-south-1.amazonaws.com/aegis-lab-data/x",
        f"https://{ACCT}.s3-control.ap-south-1.amazonaws.com/v20180820/configuration/publicAccessBlock",
    ],
)
def test_aws_hosts_are_allowed(real, url):
    real._pin_endpoint(SimpleNamespace(url=url))


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/",
        "http://iam.amazonaws.com/",  # not HTTPS
        "https://ec2.us-east-1.amazonaws.com/",  # wrong region
        "https://111122223333.s3-control.ap-south-1.amazonaws.com/",  # another account
        "https://iam.amazonaws.com.evil.example/",
    ],
)
def test_other_hosts_are_refused(real, url):
    with pytest.raises(guard.GuardError, match="allowed AWS endpoint"):
        real._pin_endpoint(SimpleNamespace(url=url))


def test_emulator_target_unchanged():
    t = cl.get_target("emulator")
    assert t.kind == "emulator" and t.endpoint == "http://127.0.0.1:5000"
    c = cl.Clients(t)
    assert c.identity_verified is True
