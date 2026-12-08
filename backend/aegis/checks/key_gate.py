"""Milestone 5 key gate: every check must pass before the real key is planted.

G0      not behind CGNAT (R15): router WAN IP == public IP (checkip.amazonaws.com),
        and neither is shared (100.64.0.0/10) or private (RFC 1918)
same_ip the public IP equals the lab's allowed_cidr (R10)
G-inst  instance exposure (R16): no key pair; a gentle full TCP connect scan from
        our IP finds no open port (AWS's policy allows assessing your own EC2
        instances without approval; flooding is prohibited, so one connect per
        port, limited concurrency)
G1      AWS's verdict on the bucket policy is "not public", and Aegis's agrees
G2      anonymous GET of the script: 200 from our IP, 403 from AWS CloudShell
G3      simulator: the leaked user's one permission works only from our IP, and
        nothing else is allowed
G4      the key itself works from our IP (one ssm:GetParameter); shown by a
        fingerprint match, the value is never kept or printed

Results hold pass/fail and the rule that failed. Never IPs, keys or values.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Any

from aegis.graph import policy

SHARED = ipaddress.ip_network("100.64.0.0/10")
DOC_IP = "198.51.100.7"  # RFC 5737 documentation address: never ours
DENIED_FOR_LEAKED_KEY = [
    "iam:CreateUser",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "s3:GetObject",
    "s3:PutObject",
    "ssm:SendCommand",
    "lambda:UpdateFunctionCode",
    "ec2:RunInstances",
]


@dataclass
class GateCheck:
    id: str
    passed: bool
    rule: str  # short reason, never a value
    counts: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "passed": self.passed,
            "rule": self.rule,
            **({"counts": self.counts} if self.counts else {}),
        }


def _ip(text: str) -> ipaddress.IPv4Address | None:
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return ip if ip.version == 4 else None


# ---------------------------------------------------------------- G0 and same IP


def g0_cgnat(router_wan: str, public_ip: str) -> GateCheck:
    wan, pub = _ip(router_wan), _ip(public_ip)
    if wan is None or pub is None:
        return GateCheck("G0", False, "an address is not a valid IPv4 address")
    for name, ip in (("router WAN", wan), ("public", pub)):
        if ip in SHARED:
            return GateCheck("G0", False, f"{name} address is in shared CGNAT space")
        if ip.is_private:
            return GateCheck("G0", False, f"{name} address is private (behind another NAT)")
    if wan != pub:
        return GateCheck(
            "G0", False, "router WAN address differs from the public address (another NAT in between)"
        )
    return GateCheck("G0", True, "not behind CGNAT")


def same_ip(public_ip: str, allowed_cidr: str) -> GateCheck:
    pub = _ip(public_ip)
    try:
        net = ipaddress.ip_network(allowed_cidr, strict=True)
    except ValueError:
        return GateCheck("same_ip", False, "allowed_cidr is not a valid network")
    if pub is None or net.prefixlen != 32 or pub not in net:
        return GateCheck("same_ip", False, "current public IP is not the lab's allowed_cidr")
    return GateCheck("same_ip", True, "current public IP equals allowed_cidr")


# ---------------------------------------------------------------- G-inst


def tcp_scan(host: str, ports=range(1, 65536), timeout: float = 0.5, workers: int = 64) -> list[int]:
    """One TCP connect per port, limited concurrency (no flooding). Returns open ports."""

    def probe(port: int) -> int | None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return port if s.connect_ex((host, port)) == 0 else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return sorted(p for p in pool.map(probe, ports) if p is not None)


def g_inst(snapshot: dict, open_ports: list[int]) -> GateCheck:
    lab = [i for i in snapshot["resources"]["ec2"]["instances"] if i["tags"].get("aegis:lab") == "true"]
    if not lab:
        return GateCheck("G-inst", False, "no lab instance found in the discovery run")
    if any(i.get("has_key_pair") is not False for i in lab):
        return GateCheck("G-inst", False, "a lab instance has a key pair (or it was not recorded)")
    if open_ports:
        return GateCheck("G-inst", False, "the instance has listening ports", {"open_ports": len(open_ports)})
    return GateCheck("G-inst", True, "no key pair, no open port", {"open_ports": 0})


# ---------------------------------------------------------------- G1, G2


def data_bucket(snapshot: dict) -> dict | None:
    return next(
        (b for b in snapshot["resources"]["s3"]["buckets"] if b["name"].startswith("aegis-lab-data-")), None
    )


def g1_policy_verdicts(snapshot: dict) -> GateCheck:
    b = data_bucket(snapshot)
    if b is None:
        return GateCheck("G1", False, "data bucket not found in the discovery run")
    if "policy_is_public" not in b or b["policy_is_public"] is None:
        return GateCheck("G1", False, "AWS's verdict was not recorded (run discovery on the real target)")
    aws_public, aegis_public = b["policy_is_public"], policy.policy_is_public(b.get("policy"))
    if aws_public:
        return GateCheck("G1", False, "AWS considers the bucket policy public")
    if aegis_public != aws_public:
        return GateCheck("G1", False, "Aegis's public-bucket rule disagrees with AWS")
    return GateCheck("G1", True, "not public per AWS, and Aegis agrees")


def g2_reach(from_our_ip: int, from_cloudshell: int) -> GateCheck:
    if from_our_ip != 200:
        return GateCheck(
            "G2", False, "the script is not readable from our IP", {"our_ip_status": from_our_ip}
        )
    if from_cloudshell != 403:
        return GateCheck(
            "G2",
            False,
            "another IP did not get 403 (bucket may be open)",
            {"cloudshell_status": from_cloudshell},
        )
    return GateCheck(
        "G2", True, "readable only from our IP", {"our_ip_status": 200, "cloudshell_status": 403}
    )


# ---------------------------------------------------------------- G3 (simulator)


def _decision(iam: Any, source: str, action: str, resource: str, ip: str) -> str:
    entries = [{"ContextKeyName": "aws:SourceIp", "ContextKeyValues": [ip], "ContextKeyType": "ip"}]
    for page in iam.get_paginator("simulate_principal_policy").paginate(
        PolicySourceArn=source, ActionNames=[action], ResourceArns=[resource], ContextEntries=entries
    ):
        for r in page.get("EvaluationResults", []):
            return r.get("EvalDecision", "")
    return ""


def g3_simulator(
    iam: Any, leaked_user: str, parameter_arn: str, our_ip: str, admin_roles: list[str]
) -> GateCheck:
    if _decision(iam, leaked_user, "ssm:GetParameter", parameter_arn, our_ip) != "allowed":
        return GateCheck("G3", False, "the key's one permission is not allowed from our IP")
    if _decision(iam, leaked_user, "ssm:GetParameter", parameter_arn, DOC_IP) == "allowed":
        return GateCheck("G3", False, "the key works from another IP")
    checks = [(a, "*") for a in DENIED_FOR_LEAKED_KEY] + [("sts:AssumeRole", r) for r in admin_roles]
    allowed = [a for a, r in checks if _decision(iam, leaked_user, a, r, our_ip) == "allowed"]
    if allowed:
        return GateCheck(
            "G3", False, "the key can do more than read one parameter", {"extra_allowed": len(allowed)}
        )
    return GateCheck("G3", True, "one permission, only from our IP", {"denied_checked": len(checks)})


# ---------------------------------------------------------------- G4 (one real call with the key)


def g4_fingerprint(fingerprint_of_value: str | None, expected: str | None) -> GateCheck:
    if not expected:
        return GateCheck("G4", False, "no expected fingerprint for db_password in the discovery run")
    if fingerprint_of_value is None:
        return GateCheck("G4", False, "the key could not read the parameter from our IP")
    if fingerprint_of_value != expected:
        return GateCheck("G4", False, "the value read does not match the discovered fingerprint")
    return GateCheck("G4", True, "the key works from our IP (fingerprint matches)")


def result(checks: list[GateCheck]) -> dict:
    """Ledger-safe summary: pass/fail and rule per check, never values."""
    order = ["G0", "same_ip", "G-inst", "G1", "G2", "G3", "G4"]
    checks = sorted(checks, key=lambda c: order.index(c.id) if c.id in order else 99)
    return {
        "passed": bool(checks) and all(c.passed for c in checks) and {c.id for c in checks} == set(order),
        "checks": [c.to_json() for c in checks],
    }
