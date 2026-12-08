"""check-account (decision R5): the console setup matches the generated policies.

Reads with the reader role only (iam:GetAccountAuthorizationDetails, already
on the guard's list) and compares, as documents, with aegis.aws.bootstrap:
- aegis-operator: no attached policies, exactly the generated inline policy;
- aegis-deployer: trust == generated (MFA), AdministratorAccess attached,
  the Deny policy present;
- aegis-reader: trust == generated (MFA), exactly the generated read policy,
  nothing else attached.
The roles' 1-hour maximum session is a console step; the session helper
always asks for 3600 seconds. (Not checked here: it would need another call.)
Results are pass/fail per check with a reason; never ARNs or the account ID.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

from aegis.aws import bootstrap as bs
from aegis.checks.key_gate import GateCheck


def _doc(value: Any) -> Any:
    return json.loads(unquote(value)) if isinstance(value, str) else value


def _norm(doc: Any) -> Any:
    """Order-insensitive form of a policy document for comparison."""
    if isinstance(doc, dict):
        return {k: _norm(v) for k, v in sorted(doc.items())}
    if isinstance(doc, list):
        items = [_norm(v) for v in doc]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
    return doc


def _same(a: Any, b: Any) -> bool:
    def as_list(d):
        st = d.get("Statement", [])
        return {**d, "Statement": st if isinstance(st, list) else [st]}

    return _norm(as_list(_doc(a))) == _norm(as_list(b))


def compare(gaad: dict, account_id: str) -> list[GateCheck]:
    docs = bs.documents(account_id)
    users = {u["UserName"]: u for u in gaad.get("UserDetailList", [])}
    roles = {r["RoleName"]: r for r in gaad.get("RoleDetailList", [])}
    checks: list[GateCheck] = []

    op = users.get(bs.OPERATOR)
    if op is None:
        checks.append(GateCheck("operator", False, "aegis-operator user not found"))
    else:
        inline = op.get("UserPolicyList", [])
        ok = (
            not op.get("AttachedManagedPolicies")
            and len(inline) == 1
            and _same(inline[0]["PolicyDocument"], docs["operator-user-policy.json"])
            and not op.get("GroupList")
        )
        checks.append(
            GateCheck(
                "operator",
                ok,
                "only the generated assume-role policy" if ok else "operator permissions differ",
            )
        )

    for name, trust_key, inline_key, attached in (
        (bs.DEPLOYER, "deployer-trust.json", "deployer-deny-policy.json", [bs.ADMIN_POLICY_ARN]),
        (bs.READER, "reader-trust.json", "reader-policy.json", []),
    ):
        r = roles.get(name)
        if r is None:
            checks.append(GateCheck(name, False, f"{name} role not found"))
            continue
        problems = []
        if not _same(r.get("AssumeRolePolicyDocument", {}), docs[trust_key]):
            problems.append("trust differs (must be the operator, with MFA)")
        inline = r.get("RolePolicyList", [])
        if len(inline) != 1 or not _same(inline[0]["PolicyDocument"], docs[inline_key]):
            problems.append("inline policy differs")
        if sorted(a["PolicyArn"] for a in r.get("AttachedManagedPolicies", [])) != attached:
            problems.append("attached policies differ")
        checks.append(GateCheck(name, not problems, "; ".join(problems) or "matches the generated policies"))
    return checks
