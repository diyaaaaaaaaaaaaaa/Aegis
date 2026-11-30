"""Loader logic tests (no Neo4j needed): history, completeness, key changes."""

import copy
import json
from pathlib import Path

import pytest

from aegis.graph.build import build
from aegis.graph.load import Current, LoadError, edge_id, plan_load

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"


@pytest.fixture
def snap():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def current_from(snapshot) -> Current:
    """What the database would hold right after loading `snapshot`."""
    g = build(snapshot)
    cur = Current(last_run_time=snapshot["finished_at"], last_key_id=snapshot["fingerprint_key_id"])
    cur.nodes = {n.key: {"label": n.label, "services": sorted(n.services)} for n in g.nodes.values()}
    cur.edges = {edge_id(*e.key): {"type": e.type, "services": sorted(e.services)} for e in g.edges.values()}
    return cur


def later(snapshot, minutes=5):
    s = copy.deepcopy(snapshot)
    s["run_id"] = "20991231T000000Z"
    s["finished_at"] = "2099-12-31T00:0" + str(minutes) + ":00Z"
    return s


def drop_user(snapshot, suffix):
    users = snapshot["resources"]["iam"]["users"]
    [u] = [x for x in users if x["name"].endswith(suffix)]
    users.remove(u)
    return u["arn"]


def test_first_load_creates_everything_and_closes_nothing(snap):
    g = build(snap)
    plan = plan_load(g, snap, Current())
    assert len(plan.upsert_nodes) == len(g.nodes)
    assert len(plan.upsert_edges) == len(g.edges)
    assert plan.close_nodes == [] and plan.close_edges == []
    assert plan.status == "complete" and plan.key_changed is False


def test_same_snapshot_again_closes_nothing(snap):
    plan = plan_load(build(snap), snap, current_from(snap))
    assert plan.close_nodes == [] and plan.close_edges == [] and plan.kept_incomplete == []


def test_missing_item_from_complete_service_is_closed_with_its_arrows(snap):
    new = later(snap)
    gone = drop_user(new, "sts-assumerole-user")
    plan = plan_load(build(new), new, current_from(snap))
    assert plan.close_nodes == [gone]
    closed_types = {e.split("|")[0] for e in plan.close_edges}
    assert "CAN_ASSUME" in closed_types
    assert all(gone in e for e in plan.close_edges)


def test_missing_items_from_incomplete_service_are_kept(snap):
    new = later(snap)
    new["resources"]["ec2"] = copy.deepcopy(
        {k: [] for k in new["resources"]["ec2"]}
    )  # collector failed: nothing from EC2
    new["services"]["ec2"] = {"complete": False, "error": "EndpointConnectionError"}
    plan = plan_load(build(new), new, current_from(snap))
    assert plan.status == "partial"
    labels_closed = {current_from(snap).nodes[k]["label"] for k in plan.close_nodes}
    assert not labels_closed & {"Instance", "VPC", "Subnet", "SecurityGroup", "RouteTable", "NetworkAcl"}
    assert any(k.startswith("arn:aws:ec2:") for k in plan.kept_incomplete)
    assert not any("CAN_REACH" in e or "CAN_SEND_COMMAND" in e for e in plan.close_edges)


def test_incomplete_service_does_not_protect_items_of_complete_services(snap):
    new = later(snap)
    new["services"]["ec2"] = {"complete": False, "error": "x"}
    gone = drop_user(new, "putuserpolicy-user")
    plan = plan_load(build(new), new, current_from(snap))
    assert gone in plan.close_nodes


def test_arrow_depending_on_an_incomplete_service_is_kept(snap):
    new = later(snap)
    new["resources"]["lambda"]["functions"] = []
    new["services"]["lambda"] = {"complete": False, "error": "x"}
    plan = plan_load(build(new), new, current_from(snap))
    assert not any(e.startswith(("CAN_EDIT_LAMBDA|", "RUNS_AS|")) for e in plan.close_edges)


def test_key_change_keeps_secrets_open(snap):
    new = later(snap)
    new["fingerprint_key_id"] = "ffffffffffffffff"
    for b in new["resources"]["s3"]["buckets"]:
        for o in b["objects"]:
            o["secrets"] = []  # e.g. scanning saw them differently
    plan = plan_load(build(new), new, current_from(snap))
    assert plan.key_changed is True
    assert not any(k.startswith("secret:") for k in plan.close_nodes)
    assert any(k.startswith("secret:s3_object") for k in plan.kept_key_changed)


def test_without_key_change_missing_secrets_are_closed(snap):
    new = later(snap)
    for b in new["resources"]["s3"]["buckets"]:
        for o in b["objects"]:
            o["secrets"] = []
    plan = plan_load(build(new), new, current_from(snap))
    assert any(k.startswith("secret:s3_object") for k in plan.close_nodes)
    assert any(e.startswith("AUTHENTICATES_AS|") for e in plan.close_edges)


def test_older_snapshot_is_refused(snap):
    cur = current_from(later(snap))
    with pytest.raises(LoadError):
        plan_load(build(snap), snap, cur)


def test_empty_lab_closes_all_lab_items(snap):
    new = later(snap)
    for items in new["resources"].values():
        for k in items:
            if isinstance(items[k], list):
                items[k] = []
    plan = plan_load(build(new), new, current_from(snap))
    assert plan.status == "complete"
    remaining = set(current_from(snap).nodes) - set(plan.close_nodes)
    assert remaining == {"internet", "account:123456789012"}


def test_nested_properties_become_json_strings(snap):
    plan = plan_load(build(snap), snap, Current())
    for row in plan.upsert_edges + plan.upsert_nodes:
        for v in row["props"].values():
            assert (
                v is None
                or isinstance(v, str | int | float | bool)
                or (isinstance(v, list) and all(isinstance(x, str | int | float | bool) for x in v))
            )
    [reach] = [e for e in plan.upsert_edges if e["type"] == "CAN_REACH"]
    assert json.loads(reach["props"]["evidence"])[0]["public_ip"] is True
