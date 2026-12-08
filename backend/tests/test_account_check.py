"""check-account: console setup must match the generated policies (R5)."""

import copy
import json
from urllib.parse import quote

import pytest

from aegis.aws import bootstrap as bs
from aegis.checks import account

ACCT = "999988887777"


def good_gaad():
    d = bs.documents(ACCT)
    return {
        "UserDetailList": [
            {
                "UserName": bs.OPERATOR,
                "UserPolicyList": [
                    {"PolicyName": "p", "PolicyDocument": quote(json.dumps(d["operator-user-policy.json"]))}
                ],
                "AttachedManagedPolicies": [],
                "GroupList": [],
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": bs.DEPLOYER,
                "AssumeRolePolicyDocument": quote(json.dumps(d["deployer-trust.json"])),
                "RolePolicyList": [{"PolicyName": "deny", "PolicyDocument": d["deployer-deny-policy.json"]}],
                "AttachedManagedPolicies": [{"PolicyArn": bs.ADMIN_POLICY_ARN}],
            },
            {
                "RoleName": bs.READER,
                "AssumeRolePolicyDocument": d["reader-trust.json"],
                "RolePolicyList": [{"PolicyName": "read", "PolicyDocument": d["reader-policy.json"]}],
                "AttachedManagedPolicies": [],
            },
        ],
    }


def passed(gaad):
    return {c.id: c.passed for c in account.compare(gaad, ACCT)}


def test_matching_setup_passes():
    assert passed(good_gaad()) == {"operator": True, "aegis-deployer": True, "aegis-reader": True}


def test_statement_order_and_url_encoding_do_not_matter():
    g = good_gaad()
    reader = g["RoleDetailList"][1]["RolePolicyList"][0]["PolicyDocument"]
    reader["Statement"][0]["Action"] = list(reversed(reader["Statement"][0]["Action"]))
    assert all(passed(g).values())


def test_trust_without_mfa_fails():
    g = good_gaad()
    trust = copy.deepcopy(bs.documents(ACCT)["reader-trust.json"])
    del trust["Statement"][0]["Condition"]
    g["RoleDetailList"][1]["AssumeRolePolicyDocument"] = trust
    [c] = [c for c in account.compare(g, ACCT) if c.id == "aegis-reader"]
    assert not c.passed and "trust differs" in c.rule


def test_extra_permission_on_reader_fails():
    g = good_gaad()
    g["RoleDetailList"][1]["AttachedManagedPolicies"] = [
        {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
    ]
    assert passed(g)["aegis-reader"] is False


def test_deployer_without_the_deny_fails():
    g = good_gaad()
    g["RoleDetailList"][0]["RolePolicyList"] = []
    assert passed(g)["aegis-deployer"] is False


@pytest.mark.parametrize("change", ["attached", "group", "missing"])
def test_operator_problems_fail(change):
    g = good_gaad()
    if change == "attached":
        g["UserDetailList"][0]["AttachedManagedPolicies"] = [{"PolicyArn": bs.ADMIN_POLICY_ARN}]
    elif change == "group":
        g["UserDetailList"][0]["GroupList"] = ["admins"]
    else:
        g["UserDetailList"] = []
    assert passed(g)["operator"] is False


def test_results_hold_no_account_id():
    g = good_gaad()
    g["RoleDetailList"] = []
    text = json.dumps([c.to_json() for c in account.compare(g, ACCT)])
    assert ACCT not in text and "arn:" not in text
