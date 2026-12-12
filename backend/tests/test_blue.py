"""Blue side (R7-1..R7-3, R7-9): events keep no secrets, the raw recording is always
deleted, rules fire on the techniques and not on Aegis's own traffic, metrics."""

import base64
import json

import pytest

from aegis.blue import detect, events, watch
from aegis.discovery import secrets as sec

FP = b"f" * 32
START_KEY = "AKIA" + "START0000000000A"
OTHER_KEY = "AKIA" + "OTHER0000000000B"
SECRET_VALUE = "s3cr3t-db-password"


def snap():
    return {
        "resources": {
            "iam": {
                "users": [
                    {
                        "name": "aegis-lab-createnewpolicyversion-user",
                        "access_keys": [{"fingerprint": sec.fingerprint(FP, START_KEY)}],
                    },
                    {
                        "name": "aegis-lab-leaked-user",
                        "access_keys": [{"fingerprint": sec.fingerprint(FP, OTHER_KEY)}],
                    },
                ]
            }
        }
    }


def auth(key, service):
    scope = f"{key}/20261211/ap-south-1/{service}/aws4_request"
    return f"AWS4-HMAC-SHA256 Credential={scope}, SignedHeaders=host, Signature=abc"


def query(key, service, body):
    return {
        "method": "POST",
        "url": "http://127.0.0.1:5001/",
        "body": body,
        "body_encoded": False,
        "headers": {"Authorization": auth(key, service), "X-Amz-Date": "20261211T101500Z"},
    }


def ssm(key, target, body):
    return {
        "method": "POST",
        "url": "http://127.0.0.1:5001/",
        "body": base64.b64encode(json.dumps(body).encode()).decode(),
        "body_encoded": True,
        "headers": {
            "Authorization": auth(key, "ssm"),
            "X-Amz-Date": "20261211T101502Z",
            "X-Amz-Target": target,
        },
    }


def lam(key, method, path, body=""):
    return {
        "method": method,
        "url": f"http://127.0.0.1:5001{path}",
        "body": body,
        "body_encoded": False,
        "headers": {"Authorization": auth(key, "lambda"), "X-Amz-Date": "20261211T101503Z"},
    }


LINES = [
    query(
        START_KEY,
        "iam",
        "Action=CreatePolicyVersion&PolicyArn=arn%3Aaws%3Aiam%3A%3A111122223333%3Apolicy%2Fp&PolicyDocument=%7B%22secret%22%7D&SetAsDefault=true",
    ),
    query(START_KEY, "iam", "Action=GetAccountSummary"),
    query("test", "iam", "Action=GetAccountAuthorizationDetails"),
    query("test", "iam", "Action=DeletePolicyVersion&PolicyArn=x&VersionId=v2"),
    ssm(OTHER_KEY, "AmazonSSM.GetParameter", {"Name": "/aegis-lab/app/db_password", "WithDecryption": True}),
    ssm("test", "AmazonSSM.PutParameter", {"Name": "/x", "Value": SECRET_VALUE}),
    lam(START_KEY, "PUT", "/2015-03-31/functions/aegis-lab-app-fn/code", json.dumps({"ZipFile": "UEsDBA=="})),
    query("ASIA" + "TEMPORARY0000000", "sts", "Action=GetCallerIdentity"),
    {
        "method": "GET",
        "url": "http://127.0.0.1:5001/bucket/key",
        "headers": {},
        "body": "",
        "body_encoded": False,
    },
]


def write(tmp_path, lines=LINES):
    p = tmp_path / "moto_recording.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    return p


def test_events_keep_names_and_flags_never_values_or_keys(tmp_path):
    rec = write(tmp_path)
    evs = events.convert(rec, snap(), FP)
    out = json.dumps(evs)
    for forbidden in (
        START_KEY,
        OTHER_KEY,
        SECRET_VALUE,
        "PolicyDocument",
        "ZipFile",
        "secret",
        "UEsDBA",
        "Signature",
    ):
        assert forbidden not in out
    assert [e["action"] for e in evs] == [
        "CreatePolicyVersion",
        "GetAccountSummary",
        "GetAccountAuthorizationDetails",
        "DeletePolicyVersion",
        "GetParameter",
        "PutParameter",
        "UpdateFunctionCode",
        "GetCallerIdentity",
    ]  # the unsigned request has no caller to attribute and is left out
    assert (
        evs[0]["caller"] == "aegis-lab-createnewpolicyversion-user"
        and evs[0]["params"]["SetAsDefault"] == "true"
    )
    assert evs[2]["caller"] == "aegis" and evs[7]["caller"] == "unknown"
    assert evs[4]["params"] == {"Name": "/aegis-lab/app/db_password", "WithDecryption": True}
    assert evs[0]["time"] == "2026-12-11T10:15:00Z"


def test_raw_recording_deleted_after_conversion(tmp_path):
    rec = write(tmp_path)
    events.convert(rec, snap(), FP)
    assert not rec.exists()


def test_raw_recording_deleted_even_when_conversion_fails(tmp_path):
    rec = tmp_path / "moto_recording.jsonl"
    rec.write_text(json.dumps(LINES[0]) + "\n{not json\n", encoding="utf-8")
    with pytest.raises(ValueError):
        events.convert(rec, snap(), FP)
    assert not rec.exists()


def test_stale_recording_swept_only_without_a_session(tmp_path):
    (tmp_path / "moto_recording.jsonl").write_text("x", encoding="utf-8")
    (tmp_path / "session.json").write_text("{}", encoding="utf-8")
    assert events.sweep_stale(tmp_path) is False and (tmp_path / "moto_recording.jsonl").exists()
    (tmp_path / "session.json").unlink()
    assert events.sweep_stale(tmp_path) is True and not (tmp_path / "moto_recording.jsonl").exists()


def test_rules_fire_on_techniques_not_on_aegis_traffic(tmp_path):
    evs = events.convert(write(tmp_path), snap(), FP)
    alerts = detect.detect(evs, detect.load_rules())
    fired = {(a["rule"], a["caller"]) for a in alerts}
    assert ("D01", "aegis-lab-createnewpolicyversion-user") in fired
    assert ("D11", "aegis-lab-createnewpolicyversion-user") in fired
    assert ("D10", "aegis-lab-leaked-user") in fired
    assert ("D08", "aegis-lab-createnewpolicyversion-user") in fired
    assert not any(a["caller"] == "aegis" for a in alerts)


@pytest.mark.parametrize(
    ("action", "user", "caller", "rule", "fires"),
    [
        ("AttachUserPolicy", "u", "u", "D02", True),
        ("AttachUserPolicy", "other", "u", "D02", False),
        ("CreateAccessKey", "admin", "u", "D04", True),
        ("CreateAccessKey", "u", "u", "D04", False),
    ],
)
def test_self_and_not_self_rules(action, user, caller, rule, fires):
    r = next(x for x in detect.load_rules()["rules"] if x["id"] == rule)
    ev = {"service": "iam", "action": action, "caller": caller, "params": {"UserName": user}, "time": None}
    assert detect.matches(r, ev) is fires


def test_every_rule_has_a_technique_and_unique_id():
    rules = detect.load_rules()["rules"]
    assert len({r["id"] for r in rules}) == len(rules) == 11
    assert all(r["severity"] in {"low", "medium", "high"} for r in rules)


def test_metrics_coverage_false_alarms_and_time_to_detect():
    evs = [
        {"caller": "start", "service": "iam", "action": "CreatePolicyVersion", "params": {}, "time": "t"},
        {
            "caller": "aegis",
            "service": "iam",
            "action": "GetAccountAuthorizationDetails",
            "params": {},
            "time": "t",
        },
        {"caller": "stranger", "service": "iam", "action": "x", "params": {}, "time": "t"},
    ]
    alerts = [
        {"rule": "D01", "technique": "CAN_CREATE_POLICY_VERSION", "caller": "start", "event": 0},
        {"rule": "D99", "technique": "x", "caller": "stranger", "event": 2},
    ]
    proofs = [
        {"plan_id": "p1", "rule": "CAN_CREATE_POLICY_VERSION", "actor": "start", "cleanup_verified": True},
        {"plan_id": "p2", "rule": "CAN_SEND_COMMAND", "actor": "other", "cleanup_verified": False},
    ]
    m = detect.metrics(proofs, evs, alerts, {0: 2.0, 2: 1.0})
    assert m["coverage"] == 0.5 and m["false_alarms"] == 1 and m["cleanup_verified"] == 0.5
    assert m["time_to_detect_s"] == {"median": 2.0, "max": 2.0, "samples": 1}


def test_watcher_times_only_new_lines_and_waits_for_half_lines(tmp_path):
    rec = write(tmp_path, LINES[:2])
    w = watch.Watcher(rec, snap(), FP, detect.load_rules(), poll=60)
    assert w.events_seen == 2 and w.first_alert_s == {}  # existing lines: counted, not timed
    with rec.open("a", encoding="utf-8") as f:
        f.write(json.dumps(LINES[0]) + "\n" + '{"half": ')
    w.check_once()
    assert list(w.first_alert_s) == [2]  # the new CreatePolicyVersion event
    with rec.open("a", encoding="utf-8") as f:
        f.write("1}\n")
    w.check_once()  # completed line is not an AWS request: ignored, no crash
    assert w.events_seen == 3
