"""Live check: the newest snapshot contains no secret values from the lab.

Runs only when AEGIS_LIVE=1 and Moto (127.0.0.1:5000) has the lab applied.
The test reads the real lab values straight from Moto in memory (with its own
test client, local only), wraps them so they are never printed, and checks
the snapshot with the secret-safe helper.
"""

import base64
import json
import os
import re

import boto3
import pytest

from aegis.__main__ import RUNS_DIR
from aegis.discovery import retention
from tests.secret_asserts import SecretValues, assert_no_secret

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("AEGIS_LIVE") != "1", reason="set AEGIS_LIVE=1 with the lab in Moto"),
]

ENDPOINT = "http://127.0.0.1:5000"
PREFIX = "aegis-lab"
ASSIGN = re.compile(r"""^\s*(?:export\s+)?([A-Z_]+)=["']?([^"'\s]+)""", re.MULTILINE)


def _client(service):
    from botocore.config import Config

    return boto3.client(
        service,
        region_name="ap-south-1",
        endpoint_url=ENDPOINT,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        config=Config(s3={"addressing_style": "path"}),
    )


@pytest.fixture(scope="module")
def lab_values() -> SecretValues:
    values: dict[str, str] = {}
    lam = _client("lambda").get_function_configuration(FunctionName=f"{PREFIX}-app-fn")
    values["lambda env DB_PASSWORD"] = lam["Environment"]["Variables"]["DB_PASSWORD"]
    values["ssm db_password"] = _client("ssm").get_parameter(Name=f"/{PREFIX}/app/db_password")["Parameter"][
        "Value"
    ]
    ec2 = _client("ec2")
    inst = [
        i
        for r in ec2.describe_instances(Filters=[{"Name": "tag:aegis:lab", "Values": ["true"]}])[
            "Reservations"
        ]
        for i in r["Instances"]
        if i["State"]["Name"] != "terminated"
    ][0]
    ud = ec2.describe_instance_attribute(InstanceId=inst["InstanceId"], Attribute="userData")["UserData"][
        "Value"
    ]
    for name, value in ASSIGN.findall(base64.b64decode(ud).decode()):
        values[f"user data {name}"] = value
    s3 = _client("s3")
    bucket = next(b["Name"] for b in s3.list_buckets()["Buckets"] if b["Name"].startswith(f"{PREFIX}-data-"))
    body = s3.get_object(Bucket=bucket, Key="scripts/deploy.sh")["Body"].read().decode()
    for name, value in ASSIGN.findall(body):
        values[f"deploy.sh {name}"] = value
    for label in (
        "lambda env DB_PASSWORD",
        "ssm db_password",
        "user data API_TOKEN",
        "deploy.sh DB_PASSWORD",
        "deploy.sh AWS_ACCESS_KEY_ID",
        "deploy.sh AWS_SECRET_ACCESS_KEY",
    ):
        assert label in values, f"lab value missing: {label}"
    return SecretValues(values)


@pytest.fixture(scope="module")
def newest_snapshot():
    runs = retention.run_dirs(RUNS_DIR)
    assert runs, "no runs yet: run 'python -m aegis discover --target emulator'"
    return json.loads((runs[-1] / "snapshot.json").read_text(encoding="utf-8"))


def test_snapshot_holds_no_lab_secret_values(lab_values, newest_snapshot):
    assert_no_secret(lab_values, newest_snapshot)


def test_snapshot_found_every_planted_secret(newest_snapshot):
    res = newest_snapshot["resources"]
    found = {
        (f["location"], f["name"])
        for group in (
            [s for fn in res["lambda"]["functions"] for s in fn["secrets"]],
            [s for i in res["ec2"]["instances"] for s in i["secrets"]],
            [s for b in res["s3"]["buckets"] for o in b["objects"] for s in o["secrets"]],
            [s for p in res["ssm"]["parameters"] for s in p["secrets"]],
        )
        for f in group
    }
    expected = {
        ("lambda_env", "DB_PASSWORD"),
        ("ec2_user_data", "API_TOKEN"),
        ("s3_object", "DB_PASSWORD"),
        ("s3_object", "AWS_ACCESS_KEY_ID"),
        ("s3_object", "AWS_SECRET_ACCESS_KEY"),
        ("ssm_parameter", f"/{PREFIX}/app/db_password"),
    }
    assert expected <= found, f"missing findings: {sorted(expected - found)}"


def test_leaked_key_fingerprint_matches_the_leaked_user(newest_snapshot):
    res = newest_snapshot["resources"]
    key_fps = {
        s["fingerprint"]
        for b in res["s3"]["buckets"]
        for o in b["objects"]
        for s in o["secrets"]
        if s["kind"] == "aws_access_key_id"
    }
    leaked = [u for u in res["iam"]["users"] if u["name"] == f"{PREFIX}-leaked-user"]
    assert leaked, "leaked user not in snapshot"
    assert {k["fingerprint"] for k in leaked[0]["access_keys"]} & key_fps, (
        "key in deploy.sh not linked to the user"
    )


def test_snapshot_is_complete(newest_snapshot):
    incomplete = {k: v["error"] for k, v in newest_snapshot["services"].items() if not v["complete"]}
    assert incomplete == {}
