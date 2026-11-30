import pytest

from aegis.graph import policy
from tests import factory as f


def st(*statements):
    return policy.statements(f.doc(*statements), "test")


# ---------------------------------------------------------------- matching


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("iam:*", "iam:PutUserPolicy", True),
        ("*", "iam:PutUserPolicy", True),
        ("IAM:putuserpolicy", "iam:PutUserPolicy", True),  # actions are case-insensitive
        ("iam:Put*", "iam:PutUserPolicy", True),
        ("iam:Put?serPolicy", "iam:PutUserPolicy", True),
        ("iam:Get*", "iam:PutUserPolicy", False),
        ("s3:*", "iam:PutUserPolicy", False),
    ],
)
def test_action_wildcards(pattern, action, expected):
    assert policy.action_matches(pattern, action) is expected


def test_resources_are_case_sensitive():
    assert policy.resource_matches("arn:aws:s3:::Bucket/*", "arn:aws:s3:::Bucket/x")
    assert not policy.resource_matches("arn:aws:s3:::bucket/*", "arn:aws:s3:::Bucket/x")


# ---------------------------------------------------------------- allow / deny


def test_unconditional_allow():
    d = policy.evaluate(
        st(f.allow("iam:PutUserPolicy", f.arn_user("a"))), "iam:PutUserPolicy", f.arn_user("a")
    )
    assert d.allowed and not d.conditions and d.limits == set()


def test_deny_overrides_allow():
    d = policy.evaluate(
        st(f.allow("iam:*"), f.deny("iam:PutUserPolicy")), "iam:PutUserPolicy", f.arn_user("a")
    )
    assert not d.allowed


def test_conditional_deny_does_not_block_but_is_flagged():
    d = policy.evaluate(
        st(
            f.allow("iam:*"),
            f.deny("iam:PutUserPolicy", Condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}}),
        ),
        "iam:PutUserPolicy",
        f.arn_user("a"),
    )
    assert d.allowed and "conditional_deny" in d.limits


def test_wrong_resource_is_not_allowed():
    d = policy.evaluate(
        st(f.allow("iam:PutUserPolicy", f.arn_user("other"))), "iam:PutUserPolicy", f.arn_user("a")
    )
    assert not d.allowed


def test_not_action_excludes_the_action():
    stmts = st({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    assert not policy.evaluate(stmts, "iam:PutUserPolicy", f.arn_user("a")).allowed
    d = policy.evaluate(stmts, "s3:GetObject", "arn:aws:s3:::b/k")
    assert d.allowed and "not_action" in d.limits


def test_not_resource():
    stmts = st({"Effect": "Allow", "Action": "iam:PutUserPolicy", "NotResource": f.arn_user("protected")})
    assert not policy.evaluate(stmts, "iam:PutUserPolicy", f.arn_user("protected")).allowed
    d = policy.evaluate(stmts, "iam:PutUserPolicy", f.arn_user("a"))
    assert d.allowed and "not_resource" in d.limits


def test_condition_is_recorded_not_evaluated():
    cond = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}
    d = policy.evaluate(st(f.allow("ssm:GetParameter", Condition=cond)), "ssm:GetParameter", "arn:x")
    assert d.allowed and d.conditions == [cond] and "condition" in d.limits


def test_unconditional_allow_wins_over_conditional_one():
    cond = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}
    d = policy.evaluate(
        st(f.allow("ssm:GetParameter", Condition=cond), f.allow("ssm:GetParameter")),
        "ssm:GetParameter",
        "arn:x",
    )
    assert d.allowed and d.conditions == [] and "condition" not in d.limits


def test_policy_variable_is_flagged():
    stmts = st(f.allow("iam:CreateAccessKey", f"arn:aws:iam::{f.ACCT}:user/${{aws:username}}"))
    d = policy.evaluate(stmts, "iam:CreateAccessKey", f.arn_user("a"))
    assert d.allowed and "policy_variable" in d.limits


def test_evidence_names_policy_and_statement():
    stmts = policy.statements(f.doc({**f.allow("iam:*"), "Sid": "Wide"}), "arn:aws:iam::1:policy/p")
    d = policy.evaluate(stmts, "iam:PutUserPolicy", f.arn_user("a"))
    assert d.evidence == [{"policy": "arn:aws:iam::1:policy/p", "statement": "Wide"}]


# ---------------------------------------------------------------- admin detection


def test_admin_detection():
    assert policy.is_admin(policy.statements(f.ADMIN_DOC, "a"))
    assert not policy.is_admin(st(f.allow("iam:*")))
    assert not policy.is_admin(st(f.allow("*", Condition={"Bool": {"aws:SecureTransport": "true"}})))
    assert not policy.is_admin(policy.statements(f.ADMIN_DOC, "a") + st(f.deny("iam:DeleteUser")))


# ---------------------------------------------------------------- principals


def _stmts_for(snap, arn):
    return policy.principal_statements(snap)[arn]


def test_permission_via_group():
    snap = f.snapshot()
    f.add_group(snap, "ops", inline=[f.doc(f.allow("iam:PutUserPolicy"))])
    u = f.add_user(snap, "alice", groups=["ops"])
    assert policy.evaluate(_stmts_for(snap, u), "iam:PutUserPolicy", u).allowed


def test_permission_via_managed_policy_on_group():
    snap = f.snapshot()
    p = f.add_policy(snap, f.arn_policy("wide"), f.doc(f.allow("iam:*")))
    f.add_group(snap, "ops", attached=[p])
    u = f.add_user(snap, "alice", groups=["ops"])
    assert policy.evaluate(_stmts_for(snap, u), "iam:AttachUserPolicy", u).allowed


def test_permission_via_managed_policy_on_user():
    snap = f.snapshot()
    p = f.add_policy(snap, f.arn_policy("keys"), f.doc(f.allow("iam:CreateAccessKey")))
    u = f.add_user(snap, "alice", attached=[p])
    assert policy.evaluate(_stmts_for(snap, u), "iam:CreateAccessKey", f.arn_user("bob")).allowed


def test_group_the_user_is_not_in_does_not_count():
    snap = f.snapshot()
    f.add_group(snap, "ops", inline=[f.doc(f.allow("iam:*"))])
    u = f.add_user(snap, "alice")
    assert not policy.evaluate(_stmts_for(snap, u), "iam:PutUserPolicy", u).allowed


# ---------------------------------------------------------------- trust


def test_trust_account_root_needs_identity_permission():
    scope, d = policy.trust_for_principal(f.trust_account(), f.arn_role("r"), f.arn_user("a"), f.ACCT)
    assert d.allowed and scope == "account"


def test_trust_naming_the_principal_is_direct():
    trust = f.doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": f.arn_user("a")}})
    scope, d = policy.trust_for_principal(trust, f.arn_role("r"), f.arn_user("a"), f.ACCT)
    assert d.allowed and scope == "direct"


def test_trust_of_another_account_does_not_match():
    trust = f.doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
        }
    )
    _, d = policy.trust_for_principal(trust, f.arn_role("r"), f.arn_user("a"), f.ACCT)
    assert not d.allowed


def test_trust_of_only_a_service_does_not_match_users():
    _, d = policy.trust_for_principal(
        f.trust_service("ec2.amazonaws.com"), f.arn_role("r"), f.arn_user("a"), f.ACCT
    )
    assert not d.allowed
    assert policy.trusts_service(
        f.trust_service("ec2.amazonaws.com"), f.arn_role("r"), "ec2.amazonaws.com"
    ).allowed


def test_not_principal_is_flagged():
    trust = f.doc(
        {"Effect": "Allow", "Action": "sts:AssumeRole", "NotPrincipal": {"AWS": f.arn_user("blocked")}}
    )
    _, d = policy.trust_for_principal(trust, f.arn_role("r"), f.arn_user("a"), f.ACCT)
    assert d.allowed and "not_principal" in d.limits
    _, d2 = policy.trust_for_principal(trust, f.arn_role("r"), f.arn_user("blocked"), f.ACCT)
    assert not d2.allowed


# ---------------------------------------------------------------- S3


def _bucket(snap):
    return snap["resources"]["s3"]["buckets"][0]


PUBLIC_READ = f.doc(
    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bkt-data/*"}
)


def test_public_bucket_policy_allows_anonymous_read():
    snap = f.snapshot()
    f.add_bucket(snap, policy=PUBLIC_READ)
    assert policy.anonymous_object_read(_bucket(snap), "scripts/deploy.sh", None).allowed


def test_restrict_public_buckets_blocks_a_truly_public_policy():
    snap = f.snapshot()
    f.add_bucket(snap, policy=PUBLIC_READ, account_pab=f.PAB_ALL)
    d = policy.anonymous_object_read(_bucket(snap), "scripts/deploy.sh", f.PAB_ALL)
    assert not d.allowed and "blocked_by_restrict_public_buckets" in d.limits


def test_ip_restricted_policy_is_not_public_so_not_blocked_but_conditional():
    cond = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}
    pol = f.doc(
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::bkt-data/*",
            "Condition": cond,
        }
    )
    snap = f.snapshot()
    f.add_bucket(snap, policy=pol, bucket_pab=f.PAB_ALL)
    d = policy.anonymous_object_read(_bucket(snap), "scripts/deploy.sh", None)
    assert d.allowed and d.conditions == [cond]


def test_no_bucket_policy_means_no_anonymous_read():
    snap = f.snapshot()
    f.add_bucket(snap, policy=None)
    assert not policy.anonymous_object_read(_bucket(snap), "scripts/deploy.sh", None).allowed


def test_public_acl_is_ignored_when_ignore_public_acls():
    snap = f.snapshot()
    f.add_bucket(snap)
    b = _bucket(snap)
    b["acl_grants"] = [
        {
            "grantee_type": "Group",
            "grantee": "http://acs.amazonaws.com/groups/global/AllUsers",
            "permission": "READ",
        }
    ]
    assert policy.public_acl_grants(b, None) == ["READ"]
    assert policy.public_acl_grants(b, f.PAB_ALL) == []
