import copy
import json

import pytest

from aegis.__main__ import FixtureError, save_fixture, write_snapshot
from aegis.discovery import collect, schema

DUMMY = "dummy-secret-value-xyz"


def minimal_snapshot(target: str = "emulator") -> dict:
    return {
        "schema_version": schema.SCHEMA_VERSION,
        "run_id": "20261130T000000Z",
        "target": target,
        "started_at": "2026-11-30T00:00:00Z",
        "finished_at": "2026-11-30T00:00:01Z",
        "status": "complete",
        "account_id": "123456789012",
        "region": "ap-south-1",
        "fingerprint_key_id": "0123456789abcdef",
        "services": {s: {"complete": True, "error": None} for s in collect.SERVICES},
        "resources": collect._empty_resources(),
    }


def lambda_fn(**extra) -> dict:
    fn = {
        "arn": "arn:aws:lambda:ap-south-1:123456789012:function:f",
        "name": "f",
        "role": "arn:aws:iam::123456789012:role/r",
        "runtime": "python3.13",
        "tags": {},
        "env_var_names": ["DB_PASSWORD"],
        "secrets": [
            {"kind": "password", "name": "DB_PASSWORD", "location": "lambda_env", "fingerprint": "hmac:x"}
        ],
    }
    fn.update(extra)
    return fn


def test_minimal_snapshot_is_valid():
    assert schema.validate(minimal_snapshot()) == []


def test_function_record_is_valid():
    snap = minimal_snapshot()
    snap["resources"]["lambda"]["functions"].append(lambda_fn())
    assert schema.validate(snap) == []


@pytest.mark.parametrize(
    ("where", "field"),
    [
        ("lambda", "env_values"),
        ("lambda", "environment"),
        ("lambda", "code"),
    ],
)
def test_unlisted_field_is_rejected_by_path_without_value(where, field):
    snap = minimal_snapshot()
    snap["resources"]["lambda"]["functions"].append(lambda_fn(**{field: {"DB_PASSWORD": DUMMY}}))
    problems = schema.validate(snap)
    assert problems == [f"snapshot.resources.lambda.functions[0].{field}: field not on the allow-list"]
    assert any(DUMMY in p for p in problems) is False


def test_raw_user_data_field_is_rejected():
    snap = minimal_snapshot()
    snap["resources"]["ec2"]["instances"].append(
        {
            "id": "i-1",
            "arn": "arn:aws:ec2:ap-south-1:123456789012:instance/i-1",
            "state": "running",
            "vpc_id": None,
            "subnet_id": None,
            "has_public_ip": False,
            "security_group_ids": [],
            "instance_profile_arn": None,
            "tags": {},
            "user_data_present": True,
            "secrets": [],
            "user_data": DUMMY,
        }
    )
    problems = schema.validate(snap)
    assert problems == ["snapshot.resources.ec2.instances[0].user_data: field not on the allow-list"]


def test_secret_record_cannot_carry_a_value():
    snap = minimal_snapshot()
    fn = lambda_fn()
    fn["secrets"][0]["value"] = DUMMY
    snap["resources"]["lambda"]["functions"].append(fn)
    assert schema.validate(snap) == [
        "snapshot.resources.lambda.functions[0].secrets[0].value: field not on the allow-list"
    ]


def test_missing_and_wrong_type_fields_are_reported():
    snap = minimal_snapshot()
    del snap["region"]
    snap["services"]["iam"]["complete"] = "yes"
    problems = schema.validate(snap)
    assert "snapshot.region: missing" in problems
    assert "snapshot.services.iam.complete: wrong type (expected bool)" in problems


def test_unknown_service_is_rejected():
    snap = minimal_snapshot()
    snap["services"]["secretsmanager"] = {"complete": True, "error": None}
    assert "snapshot.services.secretsmanager: field not on the allow-list" in schema.validate(snap)


def test_writer_refuses_invalid_snapshot(tmp_path):
    snap = minimal_snapshot()
    snap["resources"]["lambda"]["functions"].append(lambda_fn(env_values={"A": DUMMY}))
    with pytest.raises(schema.SchemaError):
        write_snapshot(tmp_path, snap)
    assert list(tmp_path.iterdir()) == []


def test_writer_writes_valid_snapshot(tmp_path):
    path = write_snapshot(tmp_path, minimal_snapshot())
    assert path.exists()


def test_save_fixture_refuses_non_emulator_targets(tmp_path):
    for target in ("real", "replica", ""):
        snap = minimal_snapshot(target)
        src = tmp_path / f"{target or 'blank'}.json"
        src.write_text(json.dumps(snap))
        with pytest.raises(FixtureError):
            save_fixture(src, tmp_path / "fixture.json")
    assert not (tmp_path / "fixture.json").exists()


def test_save_fixture_accepts_emulator_snapshot(tmp_path):
    src = write_snapshot(tmp_path / "runs", minimal_snapshot())
    save_fixture(src, tmp_path / "fixtures" / "snapshot_lab.json")
    assert (tmp_path / "fixtures" / "snapshot_lab.json").exists()


def test_save_fixture_refuses_invalid_emulator_snapshot(tmp_path):
    snap = copy.deepcopy(minimal_snapshot())
    snap["extra"] = 1
    src = tmp_path / "bad.json"
    src.write_text(json.dumps(snap))
    with pytest.raises(schema.SchemaError):
        save_fixture(src, tmp_path / "fixture.json")
