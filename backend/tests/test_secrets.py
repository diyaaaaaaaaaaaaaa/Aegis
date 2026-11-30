import pytest

from aegis.discovery import secrets as sec
from tests.secret_asserts import SecretValues, assert_no_secret

KEY = b"k" * 32
OTHER_KEY = b"o" * 32

# Test-only dummy values (not real credentials).
DB = "dummy-db-pass-123"
TOKEN = "dummy-api-token-456"
KEY_ID = "AKIA" + "TESTKEYID0000001"
SECRET_KEY = "dummy/secret+key/abcdefghijklmnopqrstuv"
SCRIPT = f"""#!/bin/sh
export DB_PASSWORD="{DB}"
API_TOKEN={TOKEN}
export AWS_ACCESS_KEY_ID="{KEY_ID}"
export AWS_SECRET_ACCESS_KEY="{SECRET_KEY}"
export REGION="ap-south-1"
echo deploying
"""
VALUES = SecretValues({"db": DB, "token": TOKEN, "key_id": KEY_ID, "secret_key": SECRET_KEY})


def test_script_findings_and_kinds():
    found = sec.scan_text(KEY, SCRIPT, "s3_object")
    kinds = {f["name"]: f["kind"] for f in found}
    assert kinds == {
        "DB_PASSWORD": "password",
        "API_TOKEN": "token",
        "AWS_ACCESS_KEY_ID": "aws_access_key_id",
        "AWS_SECRET_ACCESS_KEY": "aws_secret_access_key",
    }
    assert all(f["location"] == "s3_object" for f in found)


def test_findings_never_contain_values():
    found = sec.scan_text(KEY, SCRIPT, "s3_object")
    found += sec.scan_pairs(KEY, {"DB_PASSWORD": DB, "LOG_LEVEL": "debug"}, "lambda_env")
    found += sec.scan_named_value(KEY, "/aegis-lab/app/db_password", DB, "ssm_parameter")
    assert_no_secret(VALUES, found, root="findings")


def test_non_secret_names_are_ignored():
    assert sec.scan_pairs(KEY, {"REGION": "ap-south-1", "LOG_LEVEL": "debug"}, "lambda_env") == []


def test_bare_access_key_id_is_found():
    found = sec.scan_text(KEY, f"some text {KEY_ID} more text", "s3_object")
    assert [f["kind"] for f in found] == ["aws_access_key_id"]


def test_key_id_fingerprint_matches_iam_fingerprint():
    # Discovery links a found key to its user by comparing fingerprints.
    found = sec.scan_text(KEY, SCRIPT, "s3_object")
    fp = next(f["fingerprint"] for f in found if f["kind"] == "aws_access_key_id")
    assert fp == sec.fingerprint(KEY, KEY_ID)


def test_fingerprints_depend_on_the_key():
    assert sec.fingerprint(KEY, DB) == sec.fingerprint(KEY, DB)
    assert sec.fingerprint(KEY, DB) != sec.fingerprint(OTHER_KEY, DB)
    assert sec.key_id(KEY) != sec.key_id(OTHER_KEY)


def test_ssm_parameter_name_is_classified_by_last_part():
    found = sec.scan_named_value(KEY, "/aegis-lab/app/db_password", DB, "ssm_parameter")
    assert [(f["kind"], f["name"]) for f in found] == [("password", "/aegis-lab/app/db_password")]


def test_init_key_creates_and_refuses_overwrite(tmp_path):
    path = tmp_path / ".local" / "fingerprint.key"
    kid = sec.init_key(path)
    assert len(path.read_bytes()) == sec.KEY_BYTES
    assert kid == sec.key_id(sec.load_key(path))
    with pytest.raises(sec.KeyExistsError):
        sec.init_key(path)


def test_missing_key_is_an_error(tmp_path):
    with pytest.raises(sec.KeyMissingError):
        sec.load_key(tmp_path / "nope.key")
