"""Milestone 5 key gate: every check has pass and fail cases; results hold no IPs."""

import json
import re
import socket

import pytest

from aegis.checks import key_gate as kg

PUB = "8.8.4.4"  # a public address used only as test data
LEAKED = "arn:aws:iam::999988887777:user/aegis-lab-leaked-user"
PARAM = "arn:aws:ssm:ap-south-1:999988887777:parameter/aegis-lab/app/db_password"
ADMIN = "arn:aws:iam::999988887777:role/aegis-lab-admin-role"


# ---------------------------------------------------------------- G0


@pytest.mark.parametrize(
    ("wan", "pub", "passed", "rule"),
    [
        (PUB, PUB, True, "not behind CGNAT"),
        ("100.64.12.3", PUB, False, "shared CGNAT space"),
        (PUB, "100.100.0.1", False, "shared CGNAT space"),
        ("192.168.1.20", PUB, False, "private"),
        ("10.0.0.5", PUB, False, "private"),
        ("8.8.8.8", PUB, False, "differs"),
        ("not-an-ip", PUB, False, "not a valid IPv4"),
    ],
)
def test_g0(wan, pub, passed, rule):
    c = kg.g0_cgnat(wan, pub)
    assert c.passed is passed and rule in c.rule


def test_same_ip():
    assert kg.same_ip(PUB, f"{PUB}/32").passed
    assert not kg.same_ip(PUB, "8.8.8.8/32").passed
    assert not kg.same_ip(PUB, "8.8.4.0/24").passed  # must be exactly one address
    assert not kg.same_ip(PUB, "nonsense").passed


# ---------------------------------------------------------------- G-inst


def test_tcp_scan_finds_a_local_listener():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        found = kg.tcp_scan("127.0.0.1", ports=range(port - 2, port + 3), timeout=0.3)
    assert port in found


def _snap(instances=None, buckets=None):
    return {"resources": {"ec2": {"instances": instances or []}, "s3": {"buckets": buckets or []}}}


LAB_TAGS = {"aegis:lab": "true"}


@pytest.mark.parametrize(
    ("instances", "ports", "passed", "rule"),
    [
        ([{"tags": LAB_TAGS, "has_key_pair": False}], [], True, "no key pair, no open port"),
        ([{"tags": LAB_TAGS, "has_key_pair": True}], [], False, "key pair"),
        ([{"tags": LAB_TAGS}], [], False, "not recorded"),
        ([{"tags": LAB_TAGS, "has_key_pair": False}], [22], False, "listening ports"),
        ([], [], False, "no lab instance"),
    ],
)
def test_g_inst(instances, ports, passed, rule):
    c = kg.g_inst(_snap(instances), ports)
    assert c.passed is passed and rule in c.rule


# ---------------------------------------------------------------- G1, G2

IP_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::aegis-lab-data-x/*",
            "Condition": {"IpAddress": {"aws:SourceIp": f"{PUB}/32"}},
        }
    ],
}
OPEN_POLICY = {"Version": "2012-10-17", "Statement": [{**IP_POLICY["Statement"][0], "Condition": {}}]}


@pytest.mark.parametrize(
    ("bucket", "passed", "rule"),
    [
        ({"policy": IP_POLICY, "policy_is_public": False}, True, "Aegis agrees"),
        ({"policy": IP_POLICY, "policy_is_public": True}, False, "AWS considers"),
        ({"policy": OPEN_POLICY, "policy_is_public": False}, False, "disagrees"),
        ({"policy": IP_POLICY}, False, "not recorded"),
    ],
)
def test_g1(bucket, passed, rule):
    c = kg.g1_policy_verdicts(_snap(buckets=[{"name": "aegis-lab-data-x", **bucket}]))
    assert c.passed is passed and rule in c.rule


@pytest.mark.parametrize(
    ("ours", "cloudshell", "passed"),
    [(200, 403, True), (403, 403, False), (200, 200, False), (200, 404, False)],
)
def test_g2(ours, cloudshell, passed):
    assert kg.g2_reach(ours, cloudshell).passed is passed


# ---------------------------------------------------------------- G3


class FakeIam:
    def __init__(self, decide):
        self.decide = decide

    def get_paginator(self, op):
        return self

    def paginate(self, **kw):
        [action], [res] = kw["ActionNames"], kw["ResourceArns"]
        ip = kw["ContextEntries"][0]["ContextKeyValues"][0]
        yield {"EvaluationResults": [{"EvalDecision": self.decide(action, res, ip)}]}


def good(action, res, ip):
    return "allowed" if (action, res, ip) == ("ssm:GetParameter", PARAM, PUB) else "implicitDeny"


@pytest.mark.parametrize(
    ("decide", "passed", "rule"),
    [
        (good, True, "only from our IP"),
        (lambda a, r, ip: "implicitDeny", False, "not allowed from our IP"),
        (lambda a, r, ip: "allowed" if a == "ssm:GetParameter" else "implicitDeny", False, "another IP"),
        (
            lambda a, r, ip: (
                "allowed" if good(a, r, ip) == "allowed" or a == "sts:AssumeRole" else "implicitDeny"
            ),
            False,
            "more than",
        ),
    ],
)
def test_g3(decide, passed, rule):
    c = kg.g3_simulator(FakeIam(decide), LEAKED, PARAM, PUB, [ADMIN])
    assert c.passed is passed and rule in c.rule


# ---------------------------------------------------------------- G4 and result


def test_g4():
    assert kg.g4_fingerprint("hmac-sha256:a", "hmac-sha256:a").passed
    assert not kg.g4_fingerprint("hmac-sha256:a", "hmac-sha256:b").passed
    assert not kg.g4_fingerprint(None, "hmac-sha256:b").passed
    assert not kg.g4_fingerprint("hmac-sha256:a", None).passed


def _all_pass():
    return [
        kg.GateCheck("G0", True, "x"),
        kg.GateCheck("same_ip", True, "x"),
        kg.GateCheck("G-inst", True, "x"),
        kg.GateCheck("G1", True, "x"),
        kg.GateCheck("G2", True, "x"),
        kg.GateCheck("G3", True, "x"),
        kg.GateCheck("G4", True, "x"),
    ]


def test_result_needs_every_check_to_pass():
    assert kg.result(_all_pass())["passed"] is True
    some = _all_pass()
    some[2] = kg.GateCheck("G-inst", False, "x")
    assert kg.result(some)["passed"] is False
    assert kg.result(_all_pass()[:-1])["passed"] is False  # a missing check fails the gate


def test_result_holds_no_ips():
    checks = [
        kg.g0_cgnat("100.64.1.1", PUB),
        kg.same_ip(PUB, "8.8.8.8/32"),
        kg.g2_reach(200, 200),
    ]
    text = json.dumps(kg.result(checks))  # rules describe ranges in words, never as addresses
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), text
