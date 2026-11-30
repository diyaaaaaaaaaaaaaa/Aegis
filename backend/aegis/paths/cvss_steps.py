"""Per-step CVSS: rule vector, per-arrow adjustments, CVSS-B score, exploitability.

Adjustments (decision M2), only two fields and only by rule:
- PR:N when the arrow starts from Internet or from a found secret
  (unauthenticated); PR:L when it starts from an authenticated principal or a
  resource it controls.
- AT:P when the arrow carries a condition that limits who can use it: an IAM
  policy Condition block or a network source_cidrs restriction. Internal
  annotations (e.g. ssm_agent_status, secret_half_not_verified) don't count.
  Otherwise AT stays as the rule type's default.

Exploitability (decision M1): the pair (EQ1 level, EQ2 level) exactly as
defined in the FIRST CVSS v4.0 specification. Lower is easier.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from cvss import CVSS4

from aegis.paths.rules import RULES

BASE_ORDER = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
UNAUTHENTICATED_SOURCES = {"Internet", "Secret"}
# Arrow condition entries that are Aegis annotations, not limits on who can act.
INTERNAL_CONDITION_KEYS = {
    "ssm_agent_status",
    "secret_half_not_verified",
    "key_status",
    "needs_invocation_by_someone_else",
}


def parse(vector: str) -> dict[str, str]:
    body = vector.removeprefix("CVSS:4.0/")
    metrics = dict(part.split(":", 1) for part in body.split("/"))
    if tuple(metrics) != BASE_ORDER:
        raise ValueError(f"not a CVSS v4.0 base vector in spec order: {vector}")
    return metrics


def fmt(metrics: dict[str, str]) -> str:
    return "/".join(f"{k}:{metrics[k]}" for k in BASE_ORDER)


def cvss_b(vector: str) -> float:
    return float(CVSS4("CVSS:4.0/" + vector).base_score)


def eq_levels(vector: str) -> tuple[int, int]:
    """(EQ1, EQ2) per the CVSS v4.0 specification, section on Equivalence Sets."""
    m = parse(vector)
    av_n, pr_n, ui_n = m["AV"] == "N", m["PR"] == "N", m["UI"] == "N"
    if av_n and pr_n and ui_n:
        eq1 = 0
    elif (av_n or pr_n or ui_n) and m["AV"] != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if (m["AC"] == "L" and m["AT"] == "N") else 1
    return eq1, eq2


def limits_who(conditions: list[dict]) -> bool:
    for c in conditions:
        if "source_cidrs" in c:
            return True
        if any(k not in INTERNAL_CONDITION_KEYS for k in c):
            return True  # an IAM Condition block, e.g. {"IpAddress": {...}}
    return False


@dataclass
class StepScore:
    rule: str
    base_vector: str
    vector: str
    adjustments: list[dict] = field(default_factory=list)
    cvss_b: float = 0.0
    exploitability: tuple[int, int] = (0, 0)
    reason: str = ""


def score_step(edge_type: str, source_label: str, conditions: list[dict]) -> StepScore:
    rule = RULES[edge_type]
    m = parse(rule.vector)
    adjustments = []
    want_pr = "N" if source_label in UNAUTHENTICATED_SOURCES else "L"
    if m["PR"] != want_pr:
        why = (
            "starts without authentication (from Internet or a found secret)"
            if want_pr == "N"
            else "starts from an authenticated principal or a resource it controls"
        )
        adjustments.append({"metric": "PR", "from": m["PR"], "to": want_pr, "reason": why})
        m["PR"] = want_pr
    if limits_who(conditions) and m["AT"] != "P":
        adjustments.append(
            {
                "metric": "AT",
                "from": m["AT"],
                "to": "P",
                "reason": "a condition limits who can use this step (IAM condition or source IP range)",
            }
        )
        m["AT"] = "P"
    vector = fmt(m)
    return StepScore(
        rule=edge_type,
        base_vector=rule.vector,
        vector=vector,
        adjustments=adjustments,
        cvss_b=cvss_b(vector),
        exploitability=eq_levels(vector),
        reason=rule.reason,
    )
