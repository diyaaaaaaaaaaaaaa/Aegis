"""Checked tier via the IAM policy simulator (fake client; no AWS)."""

import json
from pathlib import Path

import pytest

from aegis.checks import simulate as sim
from aegis.graph.build import build
from aegis.paths import report, score, search

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"


class FakeIam:
    """Records simulate_principal_policy calls; answers with a chosen decision."""

    def __init__(self, decide=lambda source, action, resource: "allowed", missing=()):
        self.calls: list[dict] = []
        self.decide = decide
        self.missing = list(missing)

    def get_paginator(self, op):
        assert op == "simulate_principal_policy"
        return self

    def paginate(self, **kw):
        self.calls.append(kw)
        [action], [resource] = kw["ActionNames"], kw["ResourceArns"]
        yield {
            "EvaluationResults": [
                {
                    "EvalActionName": action,
                    "EvalResourceName": resource,
                    "EvalDecision": self.decide(kw["PolicySourceArn"], action, resource),
                    "MissingContextValues": self.missing,
                }
            ]
        }


@pytest.fixture(scope="module")
def snap():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def run(snap, iam):
    g = build(snap)
    return g, {r.edge: r for r in sim.check_graph(g, snap, iam)}


def by_type(results, t):
    return [r for k, r in results.items() if k[0] == t]


def test_identity_steps_become_checked_and_outside_steps_stay_inferred(snap):
    _, res = run(snap, FakeIam())
    for t in ("CAN_ASSUME", "CAN_CREATE_ACCESS_KEY", "CAN_CREATE_POLICY_VERSION", "CAN_SEND_COMMAND"):
        assert all(r.tier == sim.CHECKED for r in by_type(res, t)), t
    [reach] = by_type(res, "CAN_REACH")
    assert reach.tier == sim.INFERRED and "outside attacker" in reach.notes[0]
    internet_read = [r for k, r in res.items() if k[0] == "CAN_READ_OBJECTS" and k[1] == "internet"]
    assert internet_read and all(r.tier == sim.INFERRED for r in internet_read)


def test_assume_role_is_checked_on_the_identity_side_only_with_a_note(snap):
    _, res = run(snap, FakeIam())
    [a] = by_type(res, "CAN_ASSUME")
    assert a.simulated == [{"action": "sts:AssumeRole", "resource": a.edge[2], "decision": "allowed"}]
    assert sim.ROLE_TRUST_NOTE in a.notes


def test_send_command_simulates_instance_and_document(snap):
    iam = FakeIam()
    _, res = run(snap, iam)
    [s] = by_type(res, "CAN_SEND_COMMAND")
    assert [x["resource"].split(":")[2] for x in s.simulated] == ["ec2", "ssm"]


def test_denied_action_keeps_the_step_inferred(snap):
    deny_assume = FakeIam(
        lambda src, action, res: "implicitDeny" if action == "sts:AssumeRole" else "allowed"
    )
    _, res = run(snap, deny_assume)
    [a] = by_type(res, "CAN_ASSUME")
    assert a.tier == sim.INFERRED


def test_missing_context_keeps_the_step_inferred(snap):
    _, res = run(snap, FakeIam(missing=["aws:SourceIp"]))
    assert all(r.tier == sim.INFERRED for r in res.values() if r.simulated)
    assert any("missing context: aws:SourceIp" in n for r in res.values() for n in r.notes)


def test_ip_condition_is_supplied_as_context_and_only_its_key_is_recorded(snap):
    iam = FakeIam()
    _, res = run(snap, iam)
    leaked_read = [r for k, r in res.items() if k[0] == "CAN_READ_SECRET" and "leaked" in k[1]]
    [r] = leaked_read
    assert r.context_keys == ["aws:SourceIp"]
    call = next(c for c in iam.calls if "leaked" in c["PolicySourceArn"])
    [entry] = call["ContextEntries"]
    assert entry["ContextKeyName"] == "aws:SourceIp" and entry["ContextKeyType"] == "ipList"
    doc = sim.checks_document("r", "real", list(res.values()))
    assert "203.0.113" not in json.dumps(doc)  # the IP itself is never recorded


def test_authenticates_as_checked_from_active_key(snap):
    _, res = run(snap, FakeIam())
    [a] = by_type(res, "AUTHENTICATES_AS")
    assert a.tier == sim.CHECKED and not a.simulated


def test_only_principals_are_simulated(snap):
    iam = FakeIam()
    run(snap, iam)
    assert all(":user/" in c["PolicySourceArn"] or ":role/" in c["PolicySourceArn"] for c in iam.calls)


def test_checked_tiers_flow_into_path_tiers(snap):
    g, res = run(snap, FakeIam())
    doc = sim.checks_document("r", "real", list(res.values()))
    assert sim.apply_checks(g, doc) == doc["counts"]["checked"]
    paths = search.search(g).paths
    tiers = {score.path_tier(p) for p in paths}
    assert tiers == {"Checked", "Inferred"}
    outside = [p for p in paths if p.start == "internet"]
    assert outside and all(score.path_tier(p) == "Inferred" for p in outside)  # lowest step tier


def test_report_shows_checked_tiers(snap):
    g, res = run(snap, FakeIam())
    doc = sim.checks_document("r", "real", list(res.values()))
    rep = report.build_report(snap, checks=doc)
    assert sum(1 for p in rep["paths"] if p["tier"] == "Checked") == 10
