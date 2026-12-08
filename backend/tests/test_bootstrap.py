"""Account setup policies (R1, R5-R7) follow AWS's documented MFA pattern."""

import pytest

from aegis.aws import bootstrap as bs
from aegis.aws.guard import ALLOWED_CALLS

ACCT = "999988887777"


@pytest.fixture(scope="module")
def docs():
    return bs.documents(ACCT)


def test_operator_can_only_assume_the_two_roles(docs):
    [st] = docs["operator-user-policy.json"]["Statement"]
    assert st["Effect"] == "Allow" and st["Action"] == "sts:AssumeRole"
    assert st["Resource"] == [
        f"arn:aws:iam::{ACCT}:role/aegis-deployer",
        f"arn:aws:iam::{ACCT}:role/aegis-reader",
    ]


def test_operator_policy_has_no_mfa_condition(docs):
    # aws:MultiFactorAuthPresent is absent for long-term keys; MFA belongs in the trust policy.
    [st] = docs["operator-user-policy.json"]["Statement"]
    assert "Condition" not in st


@pytest.mark.parametrize("trust", ["deployer-trust.json", "reader-trust.json"])
def test_both_trusts_require_mfa_and_only_the_operator(docs, trust):
    [st] = docs[trust]["Statement"]
    assert st["Principal"] == {"AWS": f"arn:aws:iam::{ACCT}:user/aegis-operator"}
    assert st["Action"] == "sts:AssumeRole"
    assert st["Condition"] == {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def test_deployer_denies_organizations_and_changes_to_aegis_identities(docs):
    stmts = {s["Sid"]: s for s in docs["deployer-deny-policy.json"]["Statement"]}
    assert stmts["KeepTheFreePlan"]["Effect"] == "Deny"
    assert set(stmts["KeepTheFreePlan"]["Action"]) == {"organizations:*", "controltower:*", "account:*"}
    ids = stmts["NeverChangeAegisIdentities"]
    assert ids["Effect"] == "Deny" and ids["Action"] == "iam:*"
    assert f"arn:aws:iam::{ACCT}:user/aegis-operator" in ids["Resource"]


def test_reader_actions_are_exactly_the_guard_calls(docs):
    [st] = docs["reader-policy.json"]["Statement"]
    expected = {bs.iam_action(s, o) for s, o in ALLOWED_CALLS} - {"sts:GetCallerIdentity"}
    assert set(st["Action"]) == expected
    assert st["Effect"] == "Allow" and st["Resource"] == "*"


def test_reader_has_no_write_or_wildcard_actions(docs):
    [st] = docs["reader-policy.json"]["Statement"]
    write_verbs = (
        "Put",
        "Create",
        "Delete",
        "Update",
        "Attach",
        "Detach",
        "Send",
        "Invoke",
        "Set",
        "Tag",
        "Untag",
    )
    for action in st["Action"]:
        verb = action.split(":", 1)[1]
        assert "*" not in action
        assert not verb.startswith(write_verbs), action


def test_s3_mappings_verified(docs):
    assert bs.iam_action("s3", "ListObjectsV2") == "s3:ListBucket"
    assert bs.iam_action("s3control", "GetPublicAccessBlock") == "s3:GetAccountPublicAccessBlock"
    assert bs.iam_action("s3", "GetPublicAccessBlock") == "s3:GetBucketPublicAccessBlock"


@pytest.mark.parametrize("bad", ["12345", "abcdefghijkl", "1234567890123"])
def test_bad_account_id_rejected(bad):
    with pytest.raises(ValueError):
        bs.documents(bad)


def test_write_creates_five_files(tmp_path):
    names = sorted(p.name for p in bs.write(ACCT, tmp_path))
    assert names == sorted(bs.documents(ACCT))
