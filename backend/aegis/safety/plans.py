"""Dry-run proof plans (decision S1): path -> catalog actions -> OPA decision.

Nothing here executes anything. Each attack step of a path becomes the
catalog's proof actions for its rule type, plus a cleanup action for every
undo the catalog lists; context hops need no action. Rule types with no proof
(CAN_REACH) get no plan. The catalog (policy/data/catalog.json) is the same
file the policy reads.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from aegis.graph.build import Graph
from aegis.paths.search import Hop
from aegis.paths.search import Path as AttackPath
from aegis.safety import actions as sa
from aegis.safety import opa

CATALOG_PATH = opa.POLICY_DIR / "data" / "catalog.json"


def load_catalog(path: Path | None = None) -> dict:
    return json.loads((path or CATALOG_PATH).read_text(encoding="utf-8"))["catalog"]


@dataclass
class Plan:
    plan_id: str
    path: AttackPath
    actions: list[sa.Action] = field(default_factory=list)
    actors: dict[str, str] = field(default_factory=dict)  # action id -> who performs it
    notes: list[str] = field(default_factory=list)
    complete: bool = True  # False when a step has no catalog proof


def _new_function_arn(facts: dict, plan_id: str, prefix: str) -> str:
    return (
        f"arn:aws:lambda:{facts['region']}:{facts['account']}:function:{prefix}{plan_id.removeprefix('p-')}"
    )


def _resources(on: str, hop: Hop, g: Graph, plan: Plan, facts: dict, catalog: dict) -> list[str]:
    new_fn = _new_function_arn(facts, plan.plan_id, catalog["new_resource_prefix"])
    run_shell = catalog["aws_owned"][0].replace("{region}", facts["region"])
    if on == "none":
        return []
    if on == "dst":
        return [hop.dst]
    if on == "via":
        return [hop.via] if hop.via else []
    if on == "holder":
        return [e.src for e in g.edges.values() if e.type == "HOLDS_SECRET" and e.dst == hop.dst]
    if on == "objects":
        e = g.edges.get((hop.type, hop.src, hop.dst))
        return [f"{hop.dst}/{k}" for k in (e.props.get("object_keys", []) if e else [])]
    if on == "new_function":
        return [new_fn]
    if on == "new_function+dst":
        return [new_fn, hop.dst]
    if on == "dst+run_shell_doc":
        return [hop.dst, run_shell]
    raise ValueError(f"unknown catalog target {on!r}")


def _actor(hop: Hop, g: Graph) -> str:
    if hop.src == "internet":
        return "anonymous (Internet)"
    n = g.nodes.get(hop.src)
    if n is not None and n.label == "Secret":
        return f"the found key {n.props.get('name')}"
    return hop.src


def build_plan(path: AttackPath, g: Graph, facts: dict, catalog: dict) -> Plan | None:
    attack = [h for h in path.hops if h.attack]
    rules = catalog["rules"]
    if any(not rules.get(h.type, {}).get("proof") for h in attack):
        return None  # e.g. CAN_REACH: no proof by action in v1
    plan = Plan(plan_id=path.path_id, path=path)
    cleanups: list[sa.Action] = []
    for si, hop in enumerate(attack, 1):
        secret_location = g.nodes[hop.dst].props.get("location") if hop.dst in g.nodes else None
        waits = any(c.get("needs_invocation_by_someone_else") for c in hop.conditions)
        steps = [s for s in rules[hop.type]["proof"] if s.get("when_location") in (None, secret_location)]
        if not steps:
            plan.complete = False
            plan.notes.append(f"step {si} ({hop.type}): no catalog proof for location {secret_location}")
            continue
        for ai, step in enumerate(steps, 1):
            if waits and step["op"] == "lambda:InvokeFunction":
                plan.notes.append(
                    f"step {si}: invocation must come from someone else; Aegis waits, it doesn't invoke"
                )
                continue
            res = _resources(step["on"], hop, g, plan, facts, catalog)
            a = sa.Action(
                id=f"{plan.plan_id}:s{si}.{ai}",
                purpose="prove",
                operation=step["op"],
                resources=res,
                params=dict(step.get("params", {})),
                plan_id=plan.plan_id,
                rule=hop.type,
            )
            plan.actions.append(a)
            plan.actors[a.id] = _actor(hop, g)
            for ui, undo in enumerate(step.get("undo", []), 1):
                # a new function is deleted on its own; everything else is restored where it was changed
                undo_res = res[:1] if step["on"] == "new_function+dst" else list(res)
                c = sa.Action(
                    id=f"{a.id}:undo{ui}",
                    purpose="cleanup",
                    operation=undo,
                    resources=undo_res,
                    plan_id=plan.plan_id,
                    rule=hop.type,
                    undoes=a.id,
                )
                cleanups.append(c)
                plan.actors[c.id] = "Aegis cleanup (as the proof's actor)"
            if step.get("write") and not step.get("undo"):
                plan.notes.append(
                    f"step {si}: {step['op']} needs no cleanup: {step.get('no_cleanup_reason', '')}"
                )
    plan.actions += list(reversed(cleanups))  # undo in reverse order
    return plan


def evaluate(
    target: str, plans: list[Plan], facts: dict, stop_file: Path | None = None, **opa_kw
) -> tuple[dict, opa.BatchDecision]:
    """One OPA batch for every plan of a run; returns the plans document and the raw decision."""
    acts = [a for p in plans for a in p.actions]
    d = sa.decide(target, acts, facts, stop_file=stop_file, **opa_kw)
    out = []
    for p in plans:
        verdict = d.plans.get(p.plan_id, opa.Verdict(False, ["no decision for this plan"]))
        allow = verdict.allow and p.complete
        reasons = list(verdict.reasons) + ([] if p.complete else ["plan is incomplete"])
        out.append(
            {
                "plan_id": p.plan_id,
                "path_id": p.path.path_id,
                "logical_path_id": p.path.logical_path_id,
                "start": p.path.start,
                "target": p.path.target,
                "allow": allow,
                "reasons": reasons,
                "notes": p.notes,
                "actions": [
                    {
                        "id": a.id,
                        "purpose": a.purpose,
                        "rule": a.rule,
                        "operation": a.operation,
                        "as": p.actors.get(a.id),
                        "resources": a.resources,
                        "params": a.params,
                        "undoes": a.undoes,
                        "allow": d.actions[a.id].allow,
                        "reasons": d.actions[a.id].reasons,
                    }
                    for a in p.actions
                ],
            }
        )
    allowed = sum(1 for a in acts if d.actions[a.id].allow)
    doc = {
        "target": target,
        "executed": False,
        "kill_switch": sa.kill_switch_on(stop_file),
        "opa_error": d.error,
        "conflicts": d.conflicts,
        "counts": {
            "plans": len(plans),
            "plans_allowed": sum(1 for p in out if p["allow"]),
            "actions_allowed": allowed,
            "actions_denied": len(acts) - allowed,
        },
        "plans": out,
    }
    return doc, d


def ledger_summary(run_id: str, doc: dict, plans_bytes: bytes) -> dict:
    """What goes in the ledger: decisions and IDs only (S15)."""
    return {
        "run_id": run_id,
        "target": doc["target"],
        "kill_switch": doc["kill_switch"],
        "opa_error": doc["opa_error"],
        "counts": doc["counts"],
        "plans_sha256": hashlib.sha256(plans_bytes).hexdigest(),
        "plans": [
            {
                "plan_id": p["plan_id"],
                "logical_path_id": p["logical_path_id"],
                "allow": p["allow"],
                "reasons": p["reasons"],
                "actions": len(p["actions"]),
            }
            for p in doc["plans"]
        ],
    }
