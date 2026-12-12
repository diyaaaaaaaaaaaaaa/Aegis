"""Pre-proof state of the replica, and the restore actions that undo a proof (R6-7).

capture() reads, with the guarded read-only client (calls from the approved
discovery read list), everything a catalog proof can change:
  users      inline policy names, attached policy ARNs, access-key fingerprints
  roles      trust policy
  policies   customer-managed policy versions and the default version
  functions  Lambda code hash
Key IDs are never stored: only their fingerprints (same key as discovery).

restore_ops() compares the state now with the pre-state and lists the
cleanup calls that bring it back. The executor runs only those the plan's
OPA-allowed cleanup actions cover (operation + resource).
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

from aegis.discovery import secrets as sec


def _doc(d: Any) -> str:
    if isinstance(d, str):
        d = json.loads(unquote(d))
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def _pages(client: Any, op: str, key: str, **kw: Any) -> list:
    out: list = []
    for page in client.get_paginator(op).paginate(**kw):
        out += page.get(key, [])
    return out


def capture(c: Any, fp_key: bytes) -> tuple[dict, dict]:
    """(state, key_ids). key_ids maps (user, fingerprint) -> key ID, in memory only."""
    iam = c.get("iam")
    gaad: dict[str, list] = {"UserDetailList": [], "RoleDetailList": [], "Policies": []}
    for page in iam.get_paginator("get_account_authorization_details").paginate(
        Filter=["User", "Role", "LocalManagedPolicy"]
    ):
        for k in gaad:
            gaad[k] += page.get(k, [])
    users, key_ids = {}, {}
    for u in gaad["UserDetailList"]:
        fps = []
        for k in _pages(iam, "list_access_keys", "AccessKeyMetadata", UserName=u["UserName"]):
            fp = sec.fingerprint(fp_key, k["AccessKeyId"])
            fps.append(fp)
            key_ids[(u["UserName"], fp)] = k["AccessKeyId"]
        users[u["UserName"]] = {
            "arn": u["Arn"],
            "inline": sorted(p["PolicyName"] for p in u.get("UserPolicyList", [])),
            "attached": sorted(p["PolicyArn"] for p in u.get("AttachedManagedPolicies", [])),
            "keys": sorted(fps),
        }
    roles = {
        r["RoleName"]: {"arn": r["Arn"], "trust": _doc(r["AssumeRolePolicyDocument"])}
        for r in gaad["RoleDetailList"]
    }
    policies = {}
    for p in gaad["Policies"]:
        versions = p.get("PolicyVersionList", [])
        default = next(
            (v["VersionId"] for v in versions if v.get("IsDefaultVersion")), p.get("DefaultVersionId")
        )
        policies[p["Arn"]] = {"default": default, "versions": sorted(v["VersionId"] for v in versions)}
    functions = {
        f["FunctionName"]: {"arn": f["FunctionArn"], "code_sha": f.get("CodeSha256", "")}
        for f in _pages(c.get("lambda"), "list_functions", "Functions")
    }
    return {"users": users, "roles": roles, "policies": policies, "functions": functions}, key_ids


def differences(pre: dict, now: dict) -> list[str]:
    """Human-readable differences (names and kinds only, never values)."""
    out = []
    for kind in ("users", "roles", "policies", "functions"):
        a, b = pre.get(kind, {}), now.get(kind, {})
        for name in sorted(set(a) | set(b)):
            if name not in b:
                out.append(f"{kind} {name}: missing")
            elif name not in a:
                out.append(f"{kind} {name}: added")
            elif a[name] != b[name]:
                fields = sorted(k for k in set(a[name]) | set(b[name]) if a[name].get(k) != b[name].get(k))
                out.append(f"{kind} {name}: {', '.join(fields)} changed")
    return out


def restore_ops(pre: dict, now: dict, key_ids: dict, restore_zip: bytes | None = None) -> list[dict]:
    """Cleanup calls that bring `now` back to `pre`. Each: {op, resource, kwargs}."""
    ops: list[dict] = []
    for name, u in now["users"].items():
        p = pre["users"].get(name)
        if p is None:
            continue  # a proof never creates users; verification reports it
        for fp in sorted(set(u["keys"]) - set(p["keys"])):
            ops.append(
                {
                    "op": "iam:DeleteAccessKey",
                    "resource": u["arn"],
                    "kwargs": {"UserName": name, "AccessKeyId": key_ids[(name, fp)]},
                }
            )
        for pol in sorted(set(u["inline"]) - set(p["inline"])):
            ops.append(
                {
                    "op": "iam:DeleteUserPolicy",
                    "resource": u["arn"],
                    "kwargs": {"UserName": name, "PolicyName": pol},
                }
            )
        for arn in sorted(set(u["attached"]) - set(p["attached"])):
            ops.append(
                {
                    "op": "iam:DetachUserPolicy",
                    "resource": u["arn"],
                    "kwargs": {"UserName": name, "PolicyArn": arn},
                }
            )
    for name, r in now["roles"].items():
        p = pre["roles"].get(name)
        if p is not None and p["trust"] != r["trust"]:
            ops.append(
                {
                    "op": "iam:UpdateAssumeRolePolicy",
                    "resource": r["arn"],
                    "kwargs": {"RoleName": name, "PolicyDocument": p["trust"]},
                }
            )
    for arn, pol in now["policies"].items():
        p = pre["policies"].get(arn)
        if p is None:
            continue
        if pol["default"] != p["default"]:
            ops.append(
                {
                    "op": "iam:SetDefaultPolicyVersion",
                    "resource": arn,
                    "kwargs": {"PolicyArn": arn, "VersionId": p["default"]},
                }
            )
        for v in sorted(set(pol["versions"]) - set(p["versions"])):
            ops.append(
                {
                    "op": "iam:DeletePolicyVersion",
                    "resource": arn,
                    "kwargs": {"PolicyArn": arn, "VersionId": v},
                }
            )
    for name, f in now["functions"].items():
        p = pre["functions"].get(name)
        if p is None:
            ops.append(
                {"op": "lambda:DeleteFunction", "resource": f["arn"], "kwargs": {"FunctionName": name}}
            )
        elif p["code_sha"] != f["code_sha"]:
            ops.append(
                {
                    "op": "lambda:UpdateFunctionCode",
                    "resource": f["arn"],
                    "kwargs": {"FunctionName": name, "ZipFile": restore_zip},
                    "expect_sha": p["code_sha"],
                }
            )
    return ops
