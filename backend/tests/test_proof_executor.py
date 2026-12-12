"""Executed proofs (R6-5..R6-9), in-memory Moto; checks on where the replica is accurate.

Covers the project lead's crash-safety conditions: an exception mid-proof
still cleans up and switches checks off; a left-over journal (hard kill) is
recovered first; a failed verification marks the replica dirty and blocks
the next proof.
"""

import io
import json
import zipfile

import boto3
import pytest
from moto import mock_aws, settings
from moto.core.responses import ActionAuthenticatorMixin

from aegis.proofs import executor as ex
from aegis.proofs import journal

REGION = "ap-south-1"
FP_KEY = b"f" * 32
INF = float("inf")


def _checks(on: bool) -> None:
    settings.INITIAL_NO_AUTH_ACTION_COUNT = 0 if on else INF
    ActionAuthenticatorMixin.request_count = 0


def _session(creds=None):
    if creds is None:
        return boto3.Session(aws_access_key_id="admin", aws_secret_access_key="admin", region_name=REGION)
    return boto3.Session(
        aws_access_key_id=creds[0],
        aws_secret_access_key=creds[1],
        aws_session_token=creds[2] if len(creds) > 2 else None,
        region_name=REGION,
    )


class Reads:
    def get(self, service):
        return _session().client(service)


def doc(action, resource="*"):
    return json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}
    )


def zipped():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("i.py", "def h(e, c):\n    return 1\n")
    return b.getvalue()


@pytest.fixture
def moto(tmp_path):
    with mock_aws():
        _checks(False)
        iam = _session().client("iam")
        acct = _session().client("sts").get_caller_identity()["Account"]
        env = ex.Env(
            read_clients=Reads(),
            client=lambda service, creds: _session(creds).client(service),
            set_checks=_checks,
            checks_off=lambda: _checks(False),
            fp_key=FP_KEY,
            journal_dir=tmp_path / "proofs",
        )
        yield env, iam, acct
        _checks(False)


def user_with(iam, name, policy_doc):
    iam.create_user(UserName=name)
    iam.put_user_policy(UserName=name, PolicyName="p", PolicyDocument=policy_doc)
    k = iam.create_access_key(UserName=name)["AccessKey"]
    return (k["AccessKeyId"], k["SecretAccessKey"])


def cnpv(iam, acct):
    """createnewpolicyversion: the user may publish a new default version of its own policy."""
    arn = f"arn:aws:iam::{acct}:policy/cnpv"
    iam.create_policy(PolicyName="cnpv", PolicyDocument=doc("iam:CreatePolicyVersion", arn))
    iam.create_user(UserName="start")
    iam.attach_user_policy(UserName="start", PolicyArn=arn)
    k = iam.create_access_key(UserName="start")["AccessKey"]
    start = f"arn:aws:iam::{acct}:user/start"
    plan = {
        "plan_id": "p-1",
        "path_id": "p-1",
        "logical_path_id": "lp-1",
        "start": start,
        "target": f"admin:account:{acct}",
        "allow": True,
        "actions": [
            {
                "id": "p-1:s1.1",
                "purpose": "prove",
                "operation": "iam:CreatePolicyVersion",
                "rule": "CAN_CREATE_POLICY_VERSION",
                "resources": [arn],
                "params": {"document": "canary", "set_as_default": True},
                "allow": True,
            },
            {
                "id": "p-1:s1.2",
                "purpose": "prove",
                "operation": "iam:GetAccountSummary",
                "rule": "CAN_CREATE_POLICY_VERSION",
                "resources": [],
                "params": {},
                "allow": True,
            },
            {
                "id": "p-1:s1.1:undo2",
                "purpose": "cleanup",
                "operation": "iam:DeletePolicyVersion",
                "rule": "CAN_CREATE_POLICY_VERSION",
                "resources": [arn],
                "allow": True,
            },
            {
                "id": "p-1:s1.1:undo1",
                "purpose": "cleanup",
                "operation": "iam:SetDefaultPolicyVersion",
                "rule": "CAN_CREATE_POLICY_VERSION",
                "resources": [arn],
                "allow": True,
            },
        ],
    }
    return plan, (k["AccessKeyId"], k["SecretAccessKey"]), arn


SNAP = {"resources": {"iam": {"policies": []}, "ssm": {"parameters": []}}}


def checks_are_off():
    return settings.INITIAL_NO_AUTH_ACTION_COUNT == INF


def test_proof_runs_checks_where_accurate_and_cleans_up(moto):
    env, iam, acct = moto
    plan, creds, arn = cnpv(iam, acct)
    before = iam.list_policy_versions(PolicyArn=arn)["Versions"]
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert r.demonstrated and r.cleanup_verified and r.differences == []
    assert [s.outcome for s in r.steps] == ["ok", "ok"]
    # R6-9: CreatePolicyVersion is not checked accurately by the replica; the canary call is.
    assert [s.checked for s in r.steps] == [False, True]
    assert {s.operation for s in r.cleanup} == {"iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion"}
    assert iam.list_policy_versions(PolicyArn=arn)["Versions"] == before
    assert checks_are_off() and journal.load(env.journal_dir) is None
    out = json.dumps(r.to_json())
    assert creds[0] not in out and creds[1] not in out


def test_checks_really_on_during_the_proof(moto):
    """The canary call only works because of the new policy version: without it, refused."""
    env, iam, acct = moto
    plan, creds, _ = cnpv(iam, acct)
    plan["actions"] = [
        a for a in plan["actions"] if a["operation"] != "iam:CreatePolicyVersion" and a["purpose"] == "prove"
    ]
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert r.steps[0].outcome == "refused" and not r.demonstrated


def test_interrupted_proof_still_cleans_up_and_switches_checks_off(moto, monkeypatch):
    env, iam, acct = moto
    plan, creds, arn = cnpv(iam, acct)
    before = iam.list_policy_versions(PolicyArn=arn)["Versions"]
    real_do = ex._Run._do

    def stop_after_write(self, op, res, params):
        out = real_do(self, op, res, params)
        if op == "iam:CreatePolicyVersion":
            raise KeyboardInterrupt  # Ctrl+C right after the write
        return out

    monkeypatch.setattr(ex._Run, "_do", stop_after_write)
    with pytest.raises(KeyboardInterrupt):
        ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert checks_are_off()
    assert iam.list_policy_versions(PolicyArn=arn)["Versions"] == before
    assert journal.load(env.journal_dir) is None and not journal.is_dirty(env.journal_dir)


def test_hard_kill_is_recovered_by_the_next_command(moto):
    env, iam, acct = moto
    plan, creds, arn = cnpv(iam, acct)
    before = iam.list_policy_versions(PolicyArn=arn)["Versions"]
    # What a killed process leaves behind: journal written, write done, checks still on.
    from aegis.proofs import state

    pre, _ = state.capture(env.read_clients, FP_KEY)
    cleanups = [
        {"id": a["id"], "operation": a["operation"], "resources": a["resources"]}
        for a in plan["actions"]
        if a["purpose"] == "cleanup"
    ]
    journal.start("run-1", "p-1", "http://127.0.0.1:5001", cleanups, pre, env.journal_dir)
    journal.mark("p-1:s1.1", "intent", env.journal_dir)
    iam.create_policy_version(PolicyArn=arn, PolicyDocument=doc("iam:GetAccountSummary"), SetAsDefault=True)
    _checks(True)
    with pytest.raises(ex.ProofError, match="unfinished proof journal"):
        ex.execute(env, "run-2", plan, SNAP, creds, "http://127.0.0.1:5001")
    rec = ex.recover(env)
    assert rec["plan_id"] == "p-1" and rec["differences"] == []
    assert checks_are_off() and journal.load(env.journal_dir) is None
    assert iam.list_policy_versions(PolicyArn=arn)["Versions"] == before


def test_failed_verification_marks_dirty_and_blocks_the_next_proof(moto):
    env, iam, acct = moto
    plan, creds, _ = cnpv(iam, acct)
    plan["actions"] = [a for a in plan["actions"] if a["purpose"] == "prove"]  # no cleanups allowed
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert not r.cleanup_verified and any("policies" in d for d in r.differences)
    assert journal.is_dirty(env.journal_dir) and checks_are_off()
    with pytest.raises(ex.ProofError, match="dirty"):
        ex.execute(env, "run-2", plan, SNAP, creds, "http://127.0.0.1:5001")


def test_create_access_key_switches_identity_and_the_new_key_is_removed(moto):
    env, iam, acct = moto
    target = f"arn:aws:iam::{acct}:user/admin-user"
    iam.create_user(UserName="admin-user")
    creds = user_with(iam, "start", doc("iam:CreateAccessKey", target))
    plan = {
        "plan_id": "p-2",
        "path_id": "p-2",
        "logical_path_id": None,
        "start": f"arn:aws:iam::{acct}:user/start",
        "target": target,
        "allow": True,
        "actions": [
            {
                "id": "a",
                "purpose": "prove",
                "operation": "iam:CreateAccessKey",
                "rule": "CAN_CREATE_ACCESS_KEY",
                "resources": [target],
                "params": {},
                "allow": True,
            },
            {
                "id": "b",
                "purpose": "prove",
                "operation": "sts:GetCallerIdentity",
                "rule": "CAN_CREATE_ACCESS_KEY",
                "resources": [],
                "params": {},
                "allow": True,
            },
            {
                "id": "c",
                "purpose": "cleanup",
                "operation": "iam:DeleteAccessKey",
                "rule": "CAN_CREATE_ACCESS_KEY",
                "resources": [target],
                "allow": True,
            },
        ],
    }
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert r.demonstrated and r.cleanup_verified
    assert iam.list_access_keys(UserName="admin-user")["AccessKeyMetadata"] == []
    assert "AKIA" not in json.dumps(r.to_json()) and "ASIA" not in json.dumps(r.to_json())


def test_assume_role_with_root_trust_is_a_recorded_gap(moto):
    env, iam, acct = moto
    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    role = iam.create_role(RoleName="admin-role", AssumeRolePolicyDocument=trust)["Role"]["Arn"]
    creds = user_with(iam, "start", doc("sts:AssumeRole", role))
    plan = {
        "plan_id": "p-3",
        "path_id": "p-3",
        "logical_path_id": None,
        "start": f"arn:aws:iam::{acct}:user/start",
        "target": role,
        "allow": True,
        "actions": [
            {
                "id": "a",
                "purpose": "prove",
                "operation": "sts:AssumeRole",
                "rule": "CAN_ASSUME",
                "resources": [role],
                "params": {"duration_seconds": 900},
                "allow": True,
            },
            {
                "id": "b",
                "purpose": "prove",
                "operation": "sts:GetCallerIdentity",
                "rule": "CAN_ASSUME",
                "resources": [],
                "params": {},
                "allow": True,
            },
        ],
    }
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert r.demonstrated and r.steps[0].checked is False and r.steps[1].checked is True
    assert any("not permission-checked" in n for n in r.notes)


def test_pass_role_new_function_is_deleted(moto):
    env, iam, acct = moto
    lam_trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    role = iam.create_role(RoleName="passable", AssumeRolePolicyDocument=lam_trust)["Role"]["Arn"]
    creds = user_with(
        iam,
        "start",
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role},
                    {
                        "Effect": "Allow",
                        "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                        "Resource": "*",
                    },
                ],
            }
        ),
    )
    fn = f"arn:aws:lambda:{REGION}:{acct}:function:aegis-proof-x"
    plan = {
        "plan_id": "p-4",
        "path_id": "p-4",
        "logical_path_id": None,
        "start": f"arn:aws:iam::{acct}:user/start",
        "target": role,
        "allow": True,
        "actions": [
            {
                "id": "a",
                "purpose": "prove",
                "operation": "lambda:CreateFunction",
                "rule": "CAN_PASS_ROLE_TO_NEW_LAMBDA",
                "resources": [fn, role],
                "params": {"code": "identity-probe"},
                "allow": True,
            },
            {
                "id": "c",
                "purpose": "cleanup",
                "operation": "lambda:DeleteFunction",
                "rule": "CAN_PASS_ROLE_TO_NEW_LAMBDA",
                "resources": [fn],
                "allow": True,
            },
        ],
    }
    r = ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert r.demonstrated and r.cleanup_verified
    assert _session().client("lambda").list_functions()["Functions"] == []


@pytest.mark.parametrize(
    ("change", "message"),
    [({"allow": False}, "not allowed"), ("deny-action", "denied by the safety policy")],
)
def test_refuses_plans_opa_did_not_allow(moto, change, message):
    env, iam, acct = moto
    plan, creds, _ = cnpv(iam, acct)
    if change == "deny-action":
        plan["actions"][0]["allow"] = False
    else:
        plan |= change
    with pytest.raises(ex.ProofError, match=message):
        ex.execute(env, "run-1", plan, SNAP, creds, "http://127.0.0.1:5001")
    assert journal.load(env.journal_dir) is None


def _trust_plan(acct, role, user_arn):
    return {
        "plan_id": "p-8",
        "path_id": "p-8",
        "logical_path_id": None,
        "start": user_arn,
        "target": role,
        "allow": True,
        "actions": [
            {
                "id": "g",
                "purpose": "prove",
                "operation": "iam:GetRole",
                "rule": "CAN_UPDATE_TRUST",
                "resources": [role],
                "params": {},
                "allow": True,
            },
            {
                "id": "u",
                "purpose": "prove",
                "operation": "iam:UpdateAssumeRolePolicy",
                "rule": "CAN_UPDATE_TRUST",
                "resources": [role],
                "params": {"document": "add-self"},
                "allow": True,
            },
            {
                "id": "a",
                "purpose": "prove",
                "operation": "sts:AssumeRole",
                "rule": "CAN_UPDATE_TRUST",
                "resources": [role],
                "params": {"duration_seconds": 900},
                "allow": True,
            },
            {
                "id": "c",
                "purpose": "prove",
                "operation": "sts:GetCallerIdentity",
                "rule": "CAN_UPDATE_TRUST",
                "resources": [],
                "params": {},
                "allow": True,
            },
            {
                "id": "u:undo1",
                "purpose": "cleanup",
                "operation": "iam:UpdateAssumeRolePolicy",
                "rule": "CAN_UPDATE_TRUST",
                "resources": [role],
                "allow": True,
            },
        ],
    }


def _locked_role(iam, acct):
    ec2_trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
            ],
        }
    )
    return iam.create_role(RoleName="locked", AssumeRolePolicyDocument=ec2_trust)["Role"]["Arn"]


def test_trust_with_a_service_principal_is_not_checked_and_the_proof_works(moto):
    """Live finding 2026-12-11 (spike 3): Moto's trust check crashes on service principals."""
    env, iam, acct = moto
    role = _locked_role(iam, acct)
    creds = user_with(iam, "start", doc(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"], role))
    r = ex.execute(env, "run-1", _trust_plan(acct, role, f"arn:aws:iam::{acct}:user/start"), SNAP, creds, "x")
    ops = {s.operation: s for s in r.steps}
    assert ops["iam:GetRole"].outcome == "refused"  # not allowed to read it, but the attack continues
    assert ops["iam:UpdateAssumeRolePolicy"].checked and ops["iam:UpdateAssumeRolePolicy"].outcome == "ok"
    assert ops["sts:AssumeRole"].checked is False and r.demonstrated and r.cleanup_verified


def test_a_refused_step_stops_the_chain(moto):
    """After the fix: UpdateAssumeRolePolicy refused, AssumeRole must not run (it would pass unchecked)."""
    env, iam, acct = moto
    role = _locked_role(iam, acct)
    creds = user_with(iam, "start", doc("sts:AssumeRole", role))  # the fix removed UpdateAssumeRolePolicy
    r = ex.execute(env, "run-1", _trust_plan(acct, role, f"arn:aws:iam::{acct}:user/start"), SNAP, creds, "x")
    assert [s.outcome for s in r.steps] == ["refused", "refused", "skipped", "skipped"]
    assert not r.demonstrated and r.cleanup_verified


def test_a_server_error_is_recorded_not_raised(moto, monkeypatch):
    from botocore.parsers import ResponseParserError

    env, iam, acct = moto
    plan, creds, _ = cnpv(iam, acct)

    def boom(self, op, res, params):
        raise ResponseParserError("500 from the replica")

    monkeypatch.setattr(ex._Run, "_do", boom)
    r = ex.execute(env, "run-1", plan, SNAP, creds, "x")
    assert r.steps[0].outcome == "error" and r.steps[0].detail == "ResponseParserError"
    assert r.steps[1].outcome == "skipped" and r.cleanup_verified and checks_are_off()
