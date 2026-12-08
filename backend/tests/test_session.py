"""Session helper (R1): one AssumeRole with MFA; only the two Aegis roles; no values leaked."""

import datetime
import io
import json
from types import SimpleNamespace

import pytest
from botocore.stub import Stubber

from aegis.aws import clients as cl
from aegis.aws import guard
from aegis.aws import session as ses

ACCT = "999988887777"
REQ = {"role": "reader", "key_id": "AKIA" + "FAKEFAKEFAKEFAKE", "secret": "fake", "mfa_code": "123456"}


@pytest.fixture(autouse=True)
def registry(tmp_path, monkeypatch):
    p = tmp_path / "targets.json"
    p.write_text(
        json.dumps({"targets": {"real": {"kind": "real", "account_id": ACCT, "region": "ap-south-1"}}})
    )
    monkeypatch.setattr(cl, "LOCAL_TARGETS", p)


def stubbed(expected_role):
    client = ses.sts_client("AKIA" + "FAKEFAKEFAKEFAKE", "fake", "ap-south-1")
    stub = Stubber(client)
    stub.add_response(
        "assume_role",
        {
            "Credentials": {
                "AccessKeyId": "ASIA" + "TEMPTEMPTEMPTEMP",
                "SecretAccessKey": "temp-secret",
                "SessionToken": "temp-token",
                "Expiration": datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.UTC),
            }
        },
        {
            "RoleArn": f"arn:aws:iam::{ACCT}:role/{expected_role}",
            "RoleSessionName": "aegis-reader" if expected_role == "aegis-reader" else "aegis-deployer",
            "DurationSeconds": 3600,
            "SerialNumber": f"arn:aws:iam::{ACCT}:mfa/aegis-operator",
            "TokenCode": "123456",
        },
    )
    stub.activate()
    return client


@pytest.mark.parametrize(("role", "arn_role"), [("reader", "aegis-reader"), ("deployer", "aegis-deployer")])
def test_assume_uses_the_role_mfa_device_and_one_hour(role, arn_role):
    creds = ses.assume({**REQ, "role": role}, client=stubbed(arn_role))
    assert creds["AWS_ACCESS_KEY_ID"].startswith("ASIA") and creds["role"] == role
    assert creds["expires"].startswith("2026-12-02")


@pytest.mark.parametrize(
    ("change", "message"), [({"role": "admin"}, "role must be"), ({"mfa_code": "12"}, "6 digits")]
)
def test_bad_requests_refused_before_any_call(change, message):
    with pytest.raises(ses.SessionError, match=message):
        ses.assume({**REQ, **change}, client=object())


def test_only_the_regional_sts_host():
    pin = ses.sts_pin("ap-south-1")
    pin(SimpleNamespace(url="https://sts.ap-south-1.amazonaws.com/"))
    for bad in (
        "https://evil.example/",
        "https://sts.amazonaws.com/",
        "http://sts.ap-south-1.amazonaws.com/",
    ):
        with pytest.raises(guard.GuardError):
            pin(SimpleNamespace(url=bad))


def test_main_reports_errors_without_values(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({**REQ, "mfa_code": "x"})))
    assert ses.main() == 1
    out = capsys.readouterr().out
    assert json.loads(out) == {"error": "the MFA code must be 6 digits"}
    assert "FAKE" not in out
