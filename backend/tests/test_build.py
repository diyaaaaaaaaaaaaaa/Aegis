import json
from pathlib import Path

import pytest

from aegis.graph.build import build
from tests import factory as f

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
P = "aegis-lab"
IP_COND = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}


def short(key: str) -> str:
    if key.startswith("secret:"):
        parts = key.split(":")
        return f"secret({parts[1]}:{parts[-1]})"
    return key.rsplit("/", 1)[-1].rsplit(":", 1)[-1]


@pytest.fixture(scope="module")
def graph():
    return build(json.loads(FIXTURE.read_text(encoding="utf-8")))


@pytest.fixture(scope="module")
def arrows(graph):
    return {(e.type, short(e.src), short(e.dst)): e for e in graph.attack_edges()}


EXPECTED = {
    # the 9 planted assume-breach paths
    ("CAN_CREATE_POLICY_VERSION", f"{P}-createnewpolicyversion-user", f"{P}-createnewpolicyversion-policy"),
    ("CAN_ATTACH_USER_POLICY", f"{P}-attachuserpolicy-user", f"{P}-attachuserpolicy-user"),
    ("CAN_PUT_USER_POLICY", f"{P}-putuserpolicy-user", f"{P}-putuserpolicy-user"),
    ("CAN_CREATE_ACCESS_KEY", f"{P}-createaccesskey-user", f"{P}-admin-user"),
    ("CAN_ASSUME", f"{P}-sts-assumerole-user", f"{P}-admin-role"),
    ("CAN_UPDATE_TRUST", f"{P}-updateassumerolepolicy-user", f"{P}-locked-admin-role"),
    ("CAN_PASS_ROLE_TO_NEW_LAMBDA", f"{P}-lambda-passrole-invoke-user", f"{P}-lambda-passable-admin-role"),
    ("CAN_EDIT_LAMBDA", f"{P}-lambda-editexistingfunction-user", f"{P}-app-fn"),
    # the outside attacker
    ("CAN_READ_OBJECTS", "internet", None),  # bucket name has a random suffix; checked below
    ("AUTHENTICATES_AS", "secret(s3_object:AWS_ACCESS_KEY_ID)", f"{P}-leaked-user"),
    ("CAN_READ_SECRET", f"{P}-leaked-user", "secret(ssm_parameter:/aegis-lab/app/db_password)"),
    # reading secrets
    ("CAN_READ_SECRET", f"{P}-lambda-editexistingfunction-user", "secret(lambda_env:DB_PASSWORD)"),
}


def _normalise(arrows):
    out = set()
    for t, s, d in arrows:
        if t == "CAN_READ_OBJECTS" and s == "internet":
            out.add((t, s, None))
        elif t in ("CAN_SEND_COMMAND", "CAN_REACH"):
            out.add((t, s, "instance"))
        else:
            out.add((t, s, d))
    return out


def test_exactly_the_expected_attack_arrows(arrows):
    expected = EXPECTED | {
        ("CAN_SEND_COMMAND", f"{P}-ssm-sendcommand-user", "instance"),
        ("CAN_REACH", "internet", "instance"),
    }
    got = _normalise(arrows)
    assert got == expected, (
        f"missing: {sorted(map(str, expected - got))}\nextra: {sorted(map(str, got - expected))}"
    )


def test_all_nine_planted_paths_start_from_their_start_user(graph, arrows):
    starts = {n.props["name"] for n in graph.nodes.values() if n.props.get("lab_start")}
    assert len(starts) == 9
    assert all(
        graph.nodes[k].props["start_kind"] == "assume_breach"
        for k, n in graph.nodes.items()
        if n.props.get("lab_start")
    )
    sources = {s for (_, s, _) in arrows}
    assert starts <= sources


def test_internet_is_the_outside_start(graph):
    assert graph.nodes["internet"].props["start_kind"] == "outside"


def test_exposed_server_is_exposure_only_with_evidence(arrows):
    [reach] = [e for (t, _, _), e in arrows.items() if t == "CAN_REACH"]
    assert reach.props["exposure_only"] is True
    assert reach.props["label"] == "exposed server"
    assert reach.props["conditions"] == [{"source_cidrs": ["203.0.113.10/32"]}]
    ev = reach.props["evidence"][0]
    assert (
        ev["public_ip"] and ev["internet_gateway"].startswith("igw-") and ev["network_acl"].startswith("acl-")
    )
    assert ev["security_groups"] and ev["route_table"].startswith("rtb-")


def test_outside_chain_bucket_key_user_secret(graph, arrows):
    [bucket_read] = [e for (t, s, _), e in arrows.items() if t == "CAN_READ_OBJECTS" and s == "internet"]
    assert bucket_read.props["conditions"] == [IP_COND]
    assert bucket_read.props["object_keys"] == ["scripts/deploy.sh"]
    held = {
        short(e.dst) for e in graph.edges.values() if e.type == "HOLDS_SECRET" and e.src == bucket_read.dst
    }
    assert {"secret(s3_object:AWS_ACCESS_KEY_ID)", "secret(s3_object:DB_PASSWORD)"} <= held
    auth = arrows[("AUTHENTICATES_AS", "secret(s3_object:AWS_ACCESS_KEY_ID)", f"{P}-leaked-user")]
    assert {"secret_half_not_verified": True} in auth.props["conditions"]


def test_leaked_user_arrow_carries_the_ip_condition(arrows):
    e = arrows[("CAN_READ_SECRET", f"{P}-leaked-user", "secret(ssm_parameter:/aegis-lab/app/db_password)")]
    assert e.props["conditions"] == [IP_COND]
    assert "condition" in e.props["limits"]


def test_send_command_carries_agent_status_unknown(arrows):
    [e] = [e for (t, _, _), e in arrows.items() if t == "CAN_SEND_COMMAND"]
    assert {"ssm_agent_status": "unknown"} in e.props["conditions"]


def test_self_escalation_arrows_grant_any_permission(arrows):
    for t, s, d in arrows:
        if t in ("CAN_ATTACH_USER_POLICY", "CAN_PUT_USER_POLICY", "CAN_CREATE_POLICY_VERSION"):
            assert arrows[(t, s, d)].props["grants_any_permission"] is True


def test_every_attack_arrow_is_inferred_with_evidence(graph):
    for e in graph.attack_edges():
        assert e.props["tier"] == "Inferred"
        assert e.props["evidence"], e.key


def test_no_assume_into_the_role_that_trusts_only_ec2(arrows):
    assert not any(t == "CAN_ASSUME" and d == f"{P}-locked-admin-role" for t, _, d in arrows)


def test_admins_have_no_outgoing_attack_arrows(graph):
    admins = {k for k, n in graph.nodes.items() if n.props.get("is_admin")}
    assert len(admins) == 6
    assert not [e for e in graph.attack_edges() if e.src in admins]


def test_secrets_are_linked_to_their_holders(graph):
    holders = {
        (graph.nodes[e.src].label, short(e.dst)) for e in graph.edges.values() if e.type == "HOLDS_SECRET"
    }
    assert ("Lambda", "secret(lambda_env:DB_PASSWORD)") in holders
    assert ("Instance", "secret(ec2_user_data:API_TOKEN)") in holders
    assert ("Parameter", "secret(ssm_parameter:/aegis-lab/app/db_password)") in holders
    assert ("Bucket", "secret(s3_object:AWS_ACCESS_KEY_ID)") in holders


def test_importance_from_tags(graph):
    by_name = {n.props.get("name"): n for n in graph.nodes.values() if n.label != "Secret"}
    assert by_name[f"{P}-admin-user"].props["importance"] == "crown_jewel"
    assert by_name["/aegis-lab/app/db_password"].props["importance"] == "high"
    assert by_name[f"{P}-leaked-user"].props["importance"] == "normal"


def test_graph_never_contains_secret_values(graph):
    # Secret nodes carry only name, kind, location and fingerprint.
    for n in graph.nodes.values():
        if n.label == "Secret":
            assert set(n.props) == {"name", "kind", "location", "fingerprint", "object_key"}


def test_services_recorded_for_history(graph):
    assert all(n.services for k, n in graph.nodes.items() if k != "internet")
    assert all(e.services for e in graph.edges.values())


# ---------------------------------------------------------------- synthetic near-misses


def _types(snap):
    return {(e.type, short(e.src), short(e.dst)) for e in build(snap).attack_edges()}


def test_passrole_without_create_function_gives_no_arrow():
    snap = f.snapshot()
    f.add_admin_policy(snap)
    f.add_role(snap, "fn-admin", f.trust_service("lambda.amazonaws.com"), attached=[f.ADMIN_ARN])
    f.add_user(
        snap,
        "u",
        inline=[f.doc(f.allow("iam:PassRole", f.arn_role("fn-admin")), f.allow("lambda:InvokeFunction"))],
    )
    assert not any(t == "CAN_PASS_ROLE_TO_NEW_LAMBDA" for t, _, _ in _types(snap))


def test_passrole_to_role_not_trusting_lambda_gives_no_arrow():
    snap = f.snapshot()
    f.add_role(snap, "ec2-only", f.trust_service("ec2.amazonaws.com"))
    f.add_user(
        snap, "u", inline=[f.doc(f.allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]))]
    )
    assert not any(t == "CAN_PASS_ROLE_TO_NEW_LAMBDA" for t, _, _ in _types(snap))


def test_assume_needs_identity_permission_when_trust_is_account_wide():
    snap = f.snapshot()
    f.add_role(snap, "r", f.trust_account())
    f.add_user(snap, "u", inline=[f.doc(f.allow("s3:ListBucket"))])
    assert ("CAN_ASSUME", "u", "r") not in _types(snap)


def test_assume_via_wildcard_iam_star_in_group():
    snap = f.snapshot()
    f.add_role(snap, "r", f.trust_account())
    f.add_group(snap, "ops", inline=[f.doc(f.allow("sts:*"))])
    f.add_user(snap, "u", groups=["ops"])
    assert ("CAN_ASSUME", "u", "r") in _types(snap)


def test_assume_into_role_trusting_other_account_gives_no_arrow():
    snap = f.snapshot()
    trust = f.doc(
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
        }
    )
    f.add_role(snap, "r", trust)
    f.add_user(snap, "u", inline=[f.doc(f.allow("sts:AssumeRole"))])
    assert ("CAN_ASSUME", "u", "r") not in _types(snap)


def test_deny_blocks_create_access_key():
    snap = f.snapshot()
    f.add_user(snap, "target")
    f.add_user(snap, "u", inline=[f.doc(f.allow("iam:*"), f.deny("iam:CreateAccessKey"))])
    assert ("CAN_CREATE_ACCESS_KEY", "u", "target") not in _types(snap)
    assert ("CAN_PUT_USER_POLICY", "u", "target") in _types(snap)


def test_managed_policy_via_group_creates_arrow():
    snap = f.snapshot()
    p = f.add_policy(snap, f.arn_policy("keys"), f.doc(f.allow("iam:CreateAccessKey")))
    f.add_group(snap, "ops", attached=[p])
    f.add_user(snap, "target")
    f.add_user(snap, "u", groups=["ops"])
    assert ("CAN_CREATE_ACCESS_KEY", "u", "target") in _types(snap)


def test_send_command_without_document_permission_gives_no_arrow():
    snap = f.snapshot()
    inst = f.add_network(snap)
    f.add_user(snap, "u", inline=[f.doc(f.allow("ssm:SendCommand", inst))])
    assert not any(t == "CAN_SEND_COMMAND" for t, _, _ in _types(snap))


def test_restrict_public_buckets_removes_internet_read():
    snap = f.snapshot()
    pub = f.doc(
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bkt-data/*"}
    )
    f.add_bucket(snap, policy=pub, account_pab=f.PAB_ALL)
    assert not any(t == "CAN_READ_OBJECTS" and s == "internet" for t, s, _ in _types(snap))


def test_conditional_policy_variable_limit_reaches_the_arrow():
    snap = f.snapshot()
    f.add_user(snap, "target")
    f.add_user(
        snap,
        "u",
        inline=[f.doc(f.allow("iam:CreateAccessKey", f"arn:aws:iam::{f.ACCT}:user/${{aws:username}}"))],
    )
    [e] = [e for e in build(snap).attack_edges() if e.type == "CAN_CREATE_ACCESS_KEY"]
    assert "policy_variable" in e.props["limits"]
