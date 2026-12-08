"""Checked tier (decision R3): confirm attack steps with the IAM policy simulator.

Read-only: iam:SimulatePrincipalPolicy only evaluates policies; it performs
nothing. A step becomes "Checked" when every simulated (action, resource)
pair is "allowed" with no missing context values. Everything else stays
"Inferred", with the reason.

Facts from AWS's API reference (checked 2026-12-02):
- "Simulation of resource-based policies isn't supported for IAM roles", and
  a ResourcePolicy may be included "for IAM users only". So a role's trust
  policy is never simulated: CAN_ASSUME is checked on the identity side
  (sts:AssumeRole on the role), and the trust side stays with Aegis's own
  evaluator (noted on the step). A bucket policy is included only when the
  acting principal is a user.
- "The policy simulator results can differ from your live AWS environment."

Not simulated (limits, kept Inferred): anonymous Internet steps, CAN_REACH.
AUTHENTICATES_AS is Checked from real discovery data when the matched key is
Active (ListAccessKeys), not by the simulator.

Context: conditions on a step (e.g. aws:SourceIp) are supplied as context
entries from the step's own condition; only the key names are recorded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from aegis.graph.build import RUN_SHELL_DOC, Graph

CHECKED = "Checked"
INFERRED = "Inferred"
ROLE_TRUST_NOTE = (
    "trust side evaluated by Aegis, not the simulator (AWS can't simulate role resource policies)"
)


@dataclass
class StepCheck:
    edge: tuple[str, str, str]
    tier: str
    simulated: list[dict] = field(default_factory=list)  # [{action, resource, decision}]
    context_keys: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return {
            "edge": list(self.edge),
            "tier": self.tier,
            "simulated": self.simulated,
            "context_keys": self.context_keys,
            "notes": self.notes,
        }


def _holder(g: Graph, secret_key: str) -> str | None:
    return next((e.src for e in g.edges.values() if e.type == "HOLDS_SECRET" and e.dst == secret_key), None)


def actions_for(e: Any, g: Graph, snapshot: dict) -> list[tuple[str, str]]:
    """(IAM action, resource ARN) pairs the step needs, mirroring build.py's own checks."""
    region, acct = snapshot["region"], snapshot.get("account_id") or ""
    t = e.type
    if t == "CAN_CREATE_POLICY_VERSION":
        return [("iam:CreatePolicyVersion", e.dst)]
    if t == "CAN_ATTACH_USER_POLICY":
        return [("iam:AttachUserPolicy", e.dst)]
    if t == "CAN_PUT_USER_POLICY":
        return [("iam:PutUserPolicy", e.dst)]
    if t == "CAN_CREATE_ACCESS_KEY":
        return [("iam:CreateAccessKey", e.dst)]
    if t == "CAN_ASSUME":
        return [("sts:AssumeRole", e.dst)]
    if t == "CAN_UPDATE_TRUST":
        return [("iam:UpdateAssumeRolePolicy", e.dst)]
    if t == "CAN_PASS_ROLE_TO_NEW_LAMBDA":
        probe = f"arn:aws:lambda:{region}:{acct}:function:aegis-probe"
        return [("iam:PassRole", e.dst), ("lambda:CreateFunction", probe), ("lambda:InvokeFunction", probe)]
    if t == "CAN_EDIT_LAMBDA":
        return [("lambda:UpdateFunctionCode", e.dst)]
    if t == "CAN_SEND_COMMAND":
        return [
            ("ssm:SendCommand", e.dst),
            ("ssm:SendCommand", f"arn:aws:ssm:{region}::document/{RUN_SHELL_DOC}"),
        ]
    if t == "CAN_READ_SECRET":
        holder = _holder(g, e.dst)
        via = e.props.get("via")
        return [(via, holder)] if via and holder else []
    if t == "CAN_READ_OBJECTS":
        return [("s3:GetObject", f"{e.dst}/{k}") for k in e.props.get("object_keys", [])]
    return []


def _context_entries(conditions: list[dict]) -> tuple[list[dict], list[str]]:
    """Context entries from the step's own IAM conditions (IP conditions only for now)."""
    entries, keys = [], []
    for c in conditions:
        for op, body in c.items():
            if op not in ("IpAddress",) or not isinstance(body, dict):
                continue
            for k, v in body.items():
                values = v if isinstance(v, list) else [v]
                ips = [str(x).split("/")[0] for x in values]
                entries.append({"ContextKeyName": k, "ContextKeyValues": ips, "ContextKeyType": "ipList"})
                keys.append(k)
    return entries, sorted(set(keys))


def _simulate(iam: Any, source: str, action: str, resource: str, extra: dict) -> list[dict]:
    out = []
    for page in iam.get_paginator("simulate_principal_policy").paginate(
        PolicySourceArn=source, ActionNames=[action], ResourceArns=[resource], **extra
    ):
        out += page.get("EvaluationResults", [])
    return out


def check_graph(g: Graph, snapshot: dict, iam: Any) -> list[StepCheck]:
    keys_by_user = {
        u["arn"]: {k["fingerprint"]: k["status"] for k in u["access_keys"]}
        for u in snapshot["resources"]["iam"]["users"]
    }
    buckets = {b["arn"]: b for b in snapshot["resources"]["s3"]["buckets"]}
    results = []
    for e in sorted(g.attack_edges(), key=lambda e: e.key):
        src = g.nodes.get(e.src)
        if e.type == "CAN_REACH" or e.src == "internet":
            results.append(
                StepCheck(e.key, INFERRED, notes=["not simulated: no principal acts (outside attacker)"])
            )
            continue
        if e.type == "AUTHENTICATES_AS":
            fp = src.props.get("fingerprint") if src else None
            active = keys_by_user.get(e.dst, {}).get(fp) == "Active"
            results.append(
                StepCheck(
                    e.key,
                    CHECKED if active else INFERRED,
                    notes=["key matched by fingerprint and Active in real ListAccessKeys"]
                    if active
                    else ["matched key is not Active"],
                )
            )
            continue
        pairs = actions_for(e, g, snapshot)
        if not pairs or src is None or src.label not in ("User", "Role"):
            results.append(StepCheck(e.key, INFERRED, notes=["no simulation defined for this step"]))
            continue
        entries, ctx_keys = _context_entries(e.props.get("conditions", []))
        extra: dict[str, Any] = {"ContextEntries": entries} if entries else {}
        notes = []
        if e.type == "CAN_ASSUME":
            notes.append(ROLE_TRUST_NOTE)
        if e.type == "CAN_READ_OBJECTS":
            pol = (buckets.get(e.dst) or {}).get("policy")
            if pol and src.label == "User":
                extra |= {
                    "ResourcePolicy": json.dumps(pol),
                    "ResourceOwner": f"arn:aws:iam::{snapshot['account_id']}:root",
                }
            elif pol:
                notes.append("bucket policy not simulated for a role source (AWS limit)")
        simulated, ok = [], True
        for action, resource in pairs:
            for r in _simulate(iam, e.src, action, resource, extra):
                decision = r.get("EvalDecision", "")
                missing = r.get("MissingContextValues") or []
                simulated.append({"action": action, "resource": resource, "decision": decision})
                if decision != "allowed" or missing:
                    ok = False
                    if missing:
                        notes.append(f"missing context: {', '.join(sorted(missing))}")
        if not simulated:
            ok = False
            notes.append("simulator returned no result")
        results.append(StepCheck(e.key, CHECKED if ok else INFERRED, simulated, ctx_keys, notes))
    return results


def apply_checks(g: Graph, checks: dict) -> int:
    """Set Checked tiers from a checks.json document onto the graph's attack arrows."""
    n = 0
    for s in checks.get("steps", []):
        e = g.edges.get(tuple(s["edge"]))
        if e is not None and e.attack and s["tier"] == CHECKED:
            e.props["tier"] = CHECKED
            n += 1
    return n


def checks_document(run_id: str, target: str, results: list[StepCheck]) -> dict:
    return {
        "run_id": run_id,
        "target": target,
        "source": "iam:SimulatePrincipalPolicy (read-only); results can differ from live AWS",
        "counts": {
            "steps": len(results),
            "checked": sum(1 for r in results if r.tier == CHECKED),
            "inferred": sum(1 for r in results if r.tier == INFERRED),
        },
        "steps": [r.to_json() for r in results],
    }
