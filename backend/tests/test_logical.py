"""Logical IDs must survive a different account, region-free names and random suffixes."""

import json
import re
from pathlib import Path

import pytest

from aegis.graph.build import Graph, Node, build
from aegis.paths import logical

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
OLD_ACCOUNT = "123456789012"
NEW_ACCOUNT = "999988887777"


def fixture_text() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def rebuilt_text(text: str) -> str:
    """Same lab, as if rebuilt in another account: new account ID, new random suffixes and IDs."""
    text = text.replace(OLD_ACCOUNT, NEW_ACCOUNT)

    def swap_hex(m):
        return m.group(1) + "".join("0123456789abcdef"[(int(c, 16) + 7) % 16] for c in m.group(2))

    # random bucket suffixes (8 hex) and AWS-generated resource IDs
    text = re.sub(r"(aegis-lab-(?:data|trail-logs)-)([0-9a-f]{8})", swap_hex, text)
    text = re.sub(r"\b((?:i|sg|vpc|subnet|rtb|igw|acl|eni)-)([0-9a-f]{8,17})\b", swap_hex, text)
    return text


@pytest.fixture(scope="module")
def graphs():
    a = build(json.loads(fixture_text()))
    b = build(json.loads(rebuilt_text(fixture_text())))
    return a, b


def test_the_copy_really_differs(graphs):
    a, b = graphs
    assert set(a.nodes) != set(b.nodes)
    assert NEW_ACCOUNT not in fixture_text()


def test_logical_ids_identical_across_account_and_suffix_changes(graphs):
    a, b = graphs
    ids_a = {v for v in logical.logical_ids(a).values() if v}
    ids_b = {v for v in logical.logical_ids(b).values() if v}
    assert ids_a == ids_b
    assert not any(OLD_ACCOUNT in i or NEW_ACCOUNT in i for i in ids_a)


def test_logical_ids_are_unique_where_present(graphs):
    a, _ = graphs
    present = [v for v in logical.logical_ids(a).values() if v]
    assert len(present) == len(set(present))


def test_tagged_resources_use_their_tag(graphs):
    a, _ = graphs
    ids = logical.logical_ids(a)
    by_name = {n.props.get("name"): k for k, n in a.nodes.items() if n.label != "Secret"}
    assert ids[by_name["aegis-lab-sts-assumerole-user"]] == "tag:iam_paths/start/sts-assumerole"
    assert ids[by_name["aegis-lab-admin-role"]] == "tag:iam_paths/admin_role"
    assert ids[by_name["/aegis-lab/app/db_password"]] == "tag:secrets/db_password_parameter"


def test_bucket_falls_back_to_normalised_name(graphs):
    # Moto drops bucket tags, so the name fallback is used (suffix removed).
    a, _ = graphs
    ids = logical.logical_ids(a)
    buckets = sorted(ids[k] for k, n in a.nodes.items() if n.label == "Bucket")
    assert buckets == ["bucket:data", "bucket:trail-logs"]


def test_secret_ids_compose_holder_location_and_name(graphs):
    a, _ = graphs
    ids = logical.logical_ids(a)
    secrets = sorted(ids[k] for k, n in a.nodes.items() if n.label == "Secret")
    assert "secret:bucket:data#s3_object:scripts/deploy.sh:AWS_ACCESS_KEY_ID" in secrets
    assert "secret:tag:secrets/db_password_parameter#ssm_parameter::app/db_password" in secrets


def test_untagged_unnamed_resources_have_no_logical_id(graphs):
    a, _ = graphs
    ids = logical.logical_ids(a)
    acls = [ids[k] for k, n in a.nodes.items() if n.label == "NetworkAcl"]
    assert acls and all(i is None for i in acls)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("aegis-lab-data-9e1115a0", "data"),
        ("aegis-lab-trail-logs-47a90193", "trail-logs"),
        ("aegis-lab-admin-role", "admin-role"),
        ("/aegis-lab/app/db_password", "app/db_password"),
        ("arn:aws:iam::123456789012:user/x", "arn:aws:iam:::user/x"),
        ("my-bucket-ap-south-1", "my-bucket"),
        ("plain", "plain"),
    ],
)
def test_normalise(name, expected):
    assert logical.normalise(name) == expected


def test_fixed_ids():
    assert logical.node_logical_id(Node("Internet", "internet")) == "internet"
    assert logical.node_logical_id(Node("AccountAdmin", "admin:account:1")) == "account-admin"


def test_logical_path_id_is_stable_and_none_when_a_node_lacks_identity():
    a = logical.logical_path_id(["internet", "bucket:data"], ["CAN_READ_OBJECTS"])
    assert a == logical.logical_path_id(["internet", "bucket:data"], ["CAN_READ_OBJECTS"])
    assert a != logical.logical_path_id(["internet", "bucket:other"], ["CAN_READ_OBJECTS"])
    assert logical.logical_path_id(["internet", None], ["CAN_REACH"]) is None


def test_empty_graph():
    assert logical.logical_ids(Graph()) == {}
