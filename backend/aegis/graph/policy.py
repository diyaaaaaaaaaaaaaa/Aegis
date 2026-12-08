"""IAM policy evaluation, deliberately small and explicit.

Handles: Allow/Deny (an unconditional Deny wins), wildcards * and ? in
actions and resources, NotAction, NotResource, inline + managed + group
policies, trust policies (incl. NotPrincipal), S3 bucket policies,
S3 Block Public Access, bucket ACL grants.

Conditions are RECORDED, never evaluated: an Allow with a condition gives
"allowed with conditions"; a Deny with a condition might not apply, so it
doesn't block, and the result is flagged.

Every result carries `limits`: the evaluator features that made it less
certain for THIS decision (detected, not a fixed list). Things the
evaluator never checks are listed in FIXED_LIMITS.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

FIXED_LIMITS = (
    "permission_boundaries",
    "service_control_policies",
    "session_policies",
    "lambda_resource_policies_and_function_urls",
    "condition_evaluation",
    "object_acls",
    "role_and_group_policy_edits",
)


# ---------------------------------------------------------------- matching


@lru_cache(maxsize=4096)
def _pattern(pattern: str, case_insensitive: bool) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("${", i) and "}" in pattern[i:]:
            out.append(".*")  # policy variable: could be anything; flagged by the caller
            i = pattern.index("}", i) + 1
            continue
        ch = pattern[i]
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE if case_insensitive else 0)


def action_matches(pattern: str, action: str) -> bool:
    return bool(_pattern(pattern, True).match(action))


def resource_matches(pattern: str, resource: str) -> bool:
    return bool(_pattern(pattern, False).match(resource))


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------- statements


@dataclass(frozen=True)
class Statement:
    source: str  # policy ARN or "inline:<owner>/<name>" or "trust:<role>" or "bucket:<name>"
    index: int
    sid: str | None
    effect: str
    actions: tuple[str, ...]
    not_actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_resources: tuple[str, ...]
    principal: Any
    not_principal: Any
    condition: dict

    @property
    def ref(self) -> dict:
        return {"policy": self.source, "statement": self.sid or f"#{self.index}"}


def statements(document: dict | None, source: str) -> list[Statement]:
    out = []
    for i, st in enumerate(_as_list((document or {}).get("Statement"))):
        out.append(
            Statement(
                source=source,
                index=i,
                sid=st.get("Sid"),
                effect=st.get("Effect", "Allow"),
                actions=tuple(_as_list(st.get("Action"))),
                not_actions=tuple(_as_list(st.get("NotAction"))),
                resources=tuple(_as_list(st.get("Resource"))),
                not_resources=tuple(_as_list(st.get("NotResource"))),
                principal=st.get("Principal"),
                not_principal=st.get("NotPrincipal"),
                condition=st.get("Condition") or {},
            )
        )
    return out


def _matches(st: Statement, action: str, resource: str | None, limits: set[str]) -> bool:
    if st.not_actions:
        if any(action_matches(p, action) for p in st.not_actions):
            return False
        limits.add("not_action")
    elif not any(action_matches(p, action) for p in st.actions):
        return False
    if resource is None:  # resource-based policies: the resource is implied
        return True
    if st.not_resources:
        if any(resource_matches(p, resource) for p in st.not_resources):
            return False
        limits.add("not_resource")
        return True
    hit = [p for p in st.resources if resource_matches(p, resource)]
    if hit and any("${" in p for p in hit):
        limits.add("policy_variable")
    return bool(hit)


@dataclass
class Decision:
    allowed: bool
    conditions: list[dict] = field(default_factory=list)
    limits: set[str] = field(default_factory=set)
    evidence: list[dict] = field(default_factory=list)

    @property
    def conditional(self) -> bool:
        return bool(self.conditions)


DENIED = Decision(False)


def evaluate(stmts: Iterable[Statement], action: str, resource: str | None) -> Decision:
    allows, limits = [], set()
    conditional_deny = False
    for st in stmts:
        local: set[str] = set()
        if not _matches(st, action, resource, local):
            continue
        if st.effect == "Deny":
            if not st.condition:
                return Decision(False, limits=limits | local, evidence=[st.ref])
            conditional_deny = True
            limits |= local | {"conditional_deny"}
            continue
        allows.append(st)
        limits |= local
    if not allows:
        return Decision(False, limits=limits)
    unconditional = [s for s in allows if not s.condition]
    if unconditional:
        chosen, conditions = unconditional, []
    else:
        chosen, conditions = allows, [s.condition for s in allows]
        limits.add("condition")
    if conditional_deny:
        limits.add("conditional_deny")
    return Decision(True, conditions=conditions, limits=limits, evidence=[s.ref for s in chosen])


def evaluate_all(stmts: list[Statement], checks: list[tuple[str, str]]) -> Decision:
    """Every (action, resource) pair must be allowed (e.g. PassRole + CreateFunction + Invoke)."""
    combined = Decision(True)
    for action, resource in checks:
        d = evaluate(stmts, action, resource)
        if not d.allowed:
            return Decision(False, limits=d.limits)
        combined.conditions += d.conditions
        combined.limits |= d.limits
        combined.evidence += d.evidence
    return combined


def is_admin(stmts: list[Statement]) -> bool:
    """Effectively full admin: an unconditional Allow of * on *, and no Deny at all."""
    if any(s.effect == "Deny" for s in stmts):
        return False
    return any(
        s.effect == "Allow"
        and not s.condition
        and not s.not_actions
        and not s.not_resources
        and any(a in ("*", "*:*") for a in s.actions)
        and "*" in s.resources
        for s in stmts
    )


# ---------------------------------------------------------------- principals


def principal_statements(snapshot: dict) -> dict[str, list[Statement]]:
    """ARN -> all identity-policy statements for every user and role."""
    iam = snapshot["resources"]["iam"]
    managed = {p["arn"]: p for p in iam["policies"]}
    groups = {g["name"]: g for g in iam["groups"]}

    def from_attached(arns: list[str]) -> list[Statement]:
        out = []
        for arn in arns:
            if arn in managed:
                out += statements(managed[arn]["document"], arn)
        return out

    result: dict[str, list[Statement]] = {}
    for u in iam["users"]:
        st = []
        for p in u["inline_policies"]:
            st += statements(p["document"], f"inline:{u['name']}/{p['name']}")
        st += from_attached(u["attached_policies"])
        for gname in u["groups"]:
            g = groups.get(gname)
            if g:
                for p in g["inline_policies"]:
                    st += statements(p["document"], f"inline:group/{g['name']}/{p['name']}")
                st += from_attached(g["attached_policies"])
        result[u["arn"]] = st
    for r in iam["roles"]:
        st = []
        for p in r["inline_policies"]:
            st += statements(p["document"], f"inline:{r['name']}/{p['name']}")
        st += from_attached(r["attached_policies"])
        result[r["arn"]] = st
    return result


# ---------------------------------------------------------------- trust


def _principal_values(principal: Any, key: str) -> list[str]:
    if principal == "*":
        return ["*"]
    if isinstance(principal, dict):
        return [str(v) for v in _as_list(principal.get(key))]
    return []


def _aws_principal_matches(value: str, principal_arn: str, account_id: str) -> str | None:
    """'direct' if the ARN itself is named, 'account' if the account is, else None."""
    if value == "*":
        return "account"
    if value == principal_arn:
        return "direct"
    if value in (account_id, f"arn:aws:iam::{account_id}:root"):
        return "account"
    return None


def trust_for_principal(
    trust_doc: dict, role_arn: str, principal_arn: str, account_id: str
) -> tuple[str | None, Decision]:
    """How a role's trust policy treats an IAM principal for sts:AssumeRole.

    Returns (scope, decision). scope 'direct' means the principal is named
    (no identity permission needed in the same account); 'account' means the
    account is trusted, so the principal's own policy must also allow it.
    """
    scope, allows, limits = None, [], set()
    for st in statements(trust_doc, f"trust:{role_arn}"):
        if not any(action_matches(a, "sts:AssumeRole") for a in st.actions):
            continue
        if st.not_principal is not None:
            limits.add("not_principal")
            named = _principal_values(st.not_principal, "AWS")
            hit = None if principal_arn in named or f"arn:aws:iam::{account_id}:root" in named else "account"
        else:
            hit = None
            for v in _principal_values(st.principal, "AWS"):
                m = _aws_principal_matches(v, principal_arn, account_id)
                if m == "direct" or (m == "account" and hit is None):
                    hit = m
        if hit is None:
            continue
        if st.effect == "Deny":
            if not st.condition:
                return None, Decision(False, limits=limits, evidence=[st.ref])
            limits.add("conditional_deny")
            continue
        allows.append(st)
        scope = "direct" if hit == "direct" or scope == "direct" else hit
    if not allows:
        return None, Decision(False, limits=limits)
    conditions = [s.condition for s in allows if s.condition]
    if conditions and len(conditions) == len(allows):
        limits.add("condition")
    else:
        conditions = []
    return scope, Decision(True, conditions=conditions, limits=limits, evidence=[s.ref for s in allows])


def trusts_service(trust_doc: dict, role_arn: str, service: str) -> Decision:
    allows, limits = [], set()
    for st in statements(trust_doc, f"trust:{role_arn}"):
        if not any(action_matches(a, "sts:AssumeRole") for a in st.actions):
            continue
        if service not in _principal_values(st.principal, "Service") and st.principal != "*":
            continue
        if st.effect == "Deny" and not st.condition:
            return Decision(False, evidence=[st.ref])
        if st.effect == "Allow":
            allows.append(st)
            if st.condition:
                limits.add("condition")
    if not allows:
        return DENIED
    return Decision(
        True,
        conditions=[s.condition for s in allows if s.condition],
        limits=limits,
        evidence=[s.ref for s in allows],
    )


# ---------------------------------------------------------------- S3

# Condition keys AWS treats as making a "*" principal non-public when they
# have fixed values (used for RestrictPublicBuckets).
_FIXED_VALUE_KEYS = {
    "aws:sourceip",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:principalaccount",
    "aws:principalorgid",
    "aws:sourceowner",
    "aws:userid",
}


def _condition_keys(condition: dict) -> set[str]:
    return {k.lower() for block in condition.values() if isinstance(block, dict) for k in block}


def _is_public_statement(st: Statement) -> bool:
    if "*" not in _principal_values(st.principal, "AWS") and st.principal != "*":
        return False
    return not (_condition_keys(st.condition) & _FIXED_VALUE_KEYS)


def effective_block_public_access(account_pab: dict | None, bucket_pab: dict | None) -> dict[str, bool]:
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return {k: bool((account_pab or {}).get(k)) or bool((bucket_pab or {}).get(k)) for k in keys}


def anonymous_object_read(bucket: dict, object_key: str, account_pab: dict | None) -> Decision:
    """Can anyone on the internet (anonymous, Principal "*") GetObject this key?"""
    if not bucket.get("policy"):
        return DENIED
    bpa = effective_block_public_access(account_pab, (bucket.get("public_access_block") or {}).get("value"))
    resource = f"{bucket['arn']}/{object_key}"
    stmts = [
        s
        for s in statements(bucket["policy"], f"bucket:{bucket['name']}")
        if s.principal == "*" or "*" in _principal_values(s.principal, "AWS") or s.not_principal is not None
    ]
    if any(s.not_principal is not None for s in stmts):
        limits = {"not_principal"}
    else:
        limits = set()
    decision = evaluate(stmts, "s3:GetObject", resource)
    decision.limits |= limits
    if not decision.allowed:
        return decision
    chosen = [s for s in stmts if s.ref in decision.evidence]
    if bpa["RestrictPublicBuckets"] and all(_is_public_statement(s) for s in chosen):
        return Decision(False, limits=decision.limits | {"blocked_by_restrict_public_buckets"})
    return decision


def principal_named_in_bucket_policy(bucket: dict, principal_arn: str, object_key: str) -> Decision:
    """A bucket policy that names this principal's ARN directly (same account)."""
    stmts = [
        s
        for s in statements(bucket.get("policy"), f"bucket:{bucket['name']}")
        if principal_arn in _principal_values(s.principal, "AWS")
    ]
    return evaluate(stmts, "s3:GetObject", f"{bucket['arn']}/{object_key}")


def public_acl_grants(bucket: dict, account_pab: dict | None) -> list[str]:
    """Permissions the bucket ACL gives to everyone (bucket level; lists objects, not reads)."""
    bpa = effective_block_public_access(account_pab, (bucket.get("public_access_block") or {}).get("value"))
    if bpa["IgnorePublicAcls"]:
        return []
    groups = (
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    )
    return sorted({g["permission"] for g in bucket.get("acl_grants", []) if g.get("grantee") in groups})


def policy_is_public(document: dict | None) -> bool:
    """Aegis's own verdict: an Allow to everyone ("*") without a fixed-value
    condition (e.g. aws:SourceIp) is public. Compared with AWS's own verdict
    (s3:GetBucketPolicyStatus) in the milestone 5 key gate."""
    return any(
        st.effect == "Allow" and _is_public_statement(st) for st in statements(document, "bucket_policy")
    )
