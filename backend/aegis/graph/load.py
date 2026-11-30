"""Loads a built graph into Neo4j, keeping history.

History model (basic, versioned):
- Every node and arrow version has valid_from, last_seen and valid_until
  (null while current) plus current=true/false.
- An item seen again: last_seen and properties are updated.
- An item missing from this run is CLOSED (valid_until = run time,
  current = false) ONLY if every collector service it depends on was read
  completely in this run. Otherwise it is left untouched (crash safety),
  and the run is recorded as partial.
- If the fingerprint key changed since the last load, secrets and
  key-to-user links are never closed in that run ("key changed").
- An item that comes back after being closed gets a NEW version.
- Times come from the snapshot (finished_at), so loading the same snapshot
  twice changes nothing. Loading a snapshot older than the last one loaded
  is refused.

All nodes carry the :Aegis label and a namespace `ns`, so tests can use a
namespace of their own and clean it up without touching the real graph.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from aegis.graph.build import Graph

LABELS = {
    "Account", "Internet", "User", "Group", "Role", "Policy", "InstanceProfile", "Lambda", "Instance",
    "VPC", "Subnet", "RouteTable", "InternetGateway", "NetworkAcl", "SecurityGroup",
    "Bucket", "Parameter", "Trail", "Secret",
}  # fmt: skip
EDGE_TYPE_RE = re.compile(r"^[A-Z][A-Z_]*$")
LOCAL_URI_RE = re.compile(r"^(bolt|neo4j)://(127\.0\.0\.1|localhost):[0-9]{1,5}$")
KEY_SENSITIVE_LABELS = {"Secret"}
KEY_SENSITIVE_EDGES = {"AUTHENTICATES_AS"}
DEFAULT_NS = "aegis"


class LoadError(ValueError):
    pass


def edge_id(type_: str, src: str, dst: str) -> str:
    return f"{type_}|{src}|{dst}"


def _neo4j_value(value: Any) -> Any:
    """Neo4j properties are primitives or lists of primitives; anything else becomes JSON."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, list) and all(isinstance(v, str | int | float | bool) for v in value):
        return value
    return json.dumps(value, sort_keys=True)


def _props(props: dict) -> dict:
    return {k: _neo4j_value(v) for k, v in props.items() if v is not None}


@dataclass
class Current:
    """What is current in the database for one namespace."""

    nodes: dict[str, dict] = field(default_factory=dict)  # key -> {"label", "services"}
    edges: dict[str, dict] = field(default_factory=dict)  # edge id -> {"type", "services"}
    last_run_time: str | None = None
    last_key_id: str | None = None


@dataclass
class LoadPlan:
    run_id: str
    run_time: str
    status: str  # "complete" | "partial"
    key_changed: bool
    key_id: str
    upsert_nodes: list[dict] = field(default_factory=list)
    upsert_edges: list[dict] = field(default_factory=list)
    close_nodes: list[str] = field(default_factory=list)
    close_edges: list[str] = field(default_factory=list)
    kept_incomplete: list[str] = field(default_factory=list)  # missing but not closed (service incomplete)
    kept_key_changed: list[str] = field(default_factory=list)


def plan_load(graph: Graph, snapshot: dict, current: Current) -> LoadPlan:
    run_time = snapshot["finished_at"]
    if current.last_run_time and run_time < current.last_run_time:
        raise LoadError(
            f"snapshot {snapshot['run_id']} ({run_time}) is older than "
            f"the last load ({current.last_run_time})"
        )
    complete = {s for s, st in snapshot["services"].items() if st["complete"]}
    key_changed = current.last_key_id is not None and current.last_key_id != snapshot["fingerprint_key_id"]
    plan = LoadPlan(
        run_id=snapshot["run_id"],
        run_time=run_time,
        status="complete" if complete == set(snapshot["services"]) else "partial",
        key_changed=key_changed,
        key_id=snapshot["fingerprint_key_id"],
    )
    for n in graph.nodes.values():
        if n.label not in LABELS:
            raise LoadError(f"unknown node label {n.label!r}")
        plan.upsert_nodes.append(
            {"key": n.key, "label": n.label, "services": sorted(n.services), "props": _props(n.props)}
        )
    for e in graph.edges.values():
        if not EDGE_TYPE_RE.match(e.type):
            raise LoadError(f"bad edge type {e.type!r}")
        plan.upsert_edges.append(
            {
                "id": edge_id(e.type, e.src, e.dst),
                "type": e.type,
                "src": e.src,
                "dst": e.dst,
                "attack": e.attack,
                "services": sorted(e.services),
                "props": _props(e.props),
            }
        )

    new_nodes = {n.key for n in graph.nodes.values()}
    new_edges = {edge_id(*e.key) for e in graph.edges.values()}

    def closable(services: list[str] | set[str], is_key_sensitive: bool, ident: str) -> bool:
        if not set(services) <= complete:
            plan.kept_incomplete.append(ident)
            return False
        if key_changed and is_key_sensitive:
            plan.kept_key_changed.append(ident)
            return False
        return True

    for key, info in sorted(current.nodes.items()):
        if key not in new_nodes and closable(info["services"], info["label"] in KEY_SENSITIVE_LABELS, key):
            plan.close_nodes.append(key)
    closed_nodes = set(plan.close_nodes)
    for eid, info in sorted(current.edges.items()):
        if eid in new_edges:
            continue
        _, src, dst = eid.split("|", 2)
        if src in closed_nodes or dst in closed_nodes:
            plan.close_edges.append(eid)  # an arrow can't outlive its ends
        elif closable(info["services"], info["type"] in KEY_SENSITIVE_EDGES, eid):
            plan.close_edges.append(eid)
    return plan


# ---------------------------------------------------------------- Neo4j


def connect(uri: str = "bolt://127.0.0.1:7687", user: str | None = None):
    """Local Neo4j only. The password comes from NEO4J_PASSWORD, never from files or arguments."""
    from neo4j import GraphDatabase

    if not LOCAL_URI_RE.match(uri):
        raise LoadError("Neo4j must be local: bolt://127.0.0.1:<port>")
    password = os.environ.get("NEO4J_PASSWORD")
    if not password:
        raise LoadError("set NEO4J_PASSWORD in this window first (Read-Host -AsSecureString)")
    return GraphDatabase.driver(uri, auth=(user or os.environ.get("NEO4J_USER", "neo4j"), password))


def ensure_schema(session) -> None:
    session.run("CREATE CONSTRAINT aegis_version IF NOT EXISTS FOR (n:Aegis) REQUIRE n.version_id IS UNIQUE")
    session.run("CREATE INDEX aegis_key IF NOT EXISTS FOR (n:Aegis) ON (n.ns, n.key, n.current)")


def read_current(tx, ns: str) -> Current:
    cur = Current()
    for r in tx.run(
        "MATCH (n:Aegis {ns: $ns, current: true}) "
        "RETURN n.key AS key, n.label AS label, n.services AS services",
        ns=ns,
    ):
        cur.nodes[r["key"]] = {"label": r["label"], "services": r["services"] or []}
    for r in tx.run(
        "MATCH (:Aegis {ns: $ns})-[e {current: true}]->(:Aegis {ns: $ns}) "
        "RETURN e.edge_id AS id, type(e) AS type, e.services AS services",
        ns=ns,
    ):
        cur.edges[r["id"]] = {"type": r["type"], "services": r["services"] or []}
    meta = tx.run(
        "MATCH (m:AegisMeta {ns: $ns}) RETURN m.last_run_time AS t, m.last_key_id AS k", ns=ns
    ).single()
    if meta:
        cur.last_run_time, cur.last_key_id = meta["t"], meta["k"]
    return cur


def _apply(tx, plan: LoadPlan, ns: str) -> None:
    t = plan.run_time
    by_label: dict[str, list[dict]] = {}
    for n in plan.upsert_nodes:
        by_label.setdefault(n["label"], []).append(n)
    for label, rows in by_label.items():  # label is from the fixed LABELS set (checked in plan_load)
        tx.run(
            f"UNWIND $rows AS row "
            f"OPTIONAL MATCH (old:Aegis {{ns: $ns, key: row.key, current: true}}) "
            f"WITH row, old WHERE old IS NULL "
            f"CREATE (n:Aegis:{label} {{ns: $ns, key: row.key, label: $label, current: true, "
            f"valid_from: $t, valid_until: null, version_id: $ns + '|' + row.key + '|' + $t}})",
            rows=rows, ns=ns, t=t, label=label,
        )  # fmt: skip
        tx.run(
            "UNWIND $rows AS row "
            "MATCH (n:Aegis {ns: $ns, key: row.key, current: true}) "
            "SET n += row.props, n.services = row.services, n.last_seen = $t",
            rows=rows, ns=ns, t=t,
        )  # fmt: skip
    # Close nodes first, then their arrows.
    tx.run(
        "UNWIND $keys AS k MATCH (n:Aegis {ns: $ns, key: k, current: true}) "
        "SET n.current = false, n.valid_until = $t",
        keys=plan.close_nodes, ns=ns, t=t,
    )  # fmt: skip
    tx.run(
        "UNWIND $ids AS id MATCH (:Aegis {ns: $ns})-[e {edge_id: id, current: true}]->() "
        "SET e.current = false, e.valid_until = $t",
        ids=plan.close_edges, ns=ns, t=t,
    )  # fmt: skip
    by_type: dict[str, list[dict]] = {}
    for e in plan.upsert_edges:
        by_type.setdefault(e["type"], []).append(e)
    for type_, rows in by_type.items():  # type_ checked against EDGE_TYPE_RE in plan_load
        tx.run(
            f"UNWIND $rows AS row "
            f"MATCH (a:Aegis {{ns: $ns, key: row.src, current: true}}), "
            f"(b:Aegis {{ns: $ns, key: row.dst, current: true}}) "
            f"OPTIONAL MATCH (a)-[old:{type_} {{current: true}}]->(b) "
            f"WITH a, b, row, old WHERE old IS NULL "
            f"CREATE (a)-[e:{type_} {{edge_id: row.id, current: true, "
            f"valid_from: $t, valid_until: null}}]->(b)",
            rows=rows, ns=ns, t=t,
        )  # fmt: skip
        tx.run(
            f"UNWIND $rows AS row "
            f"MATCH (:Aegis {{ns: $ns, key: row.src, current: true}})-[e:{type_} {{current: true}}]->"
            f"(:Aegis {{ns: $ns, key: row.dst, current: true}}) "
            f"SET e += row.props, e.services = row.services, e.attack = row.attack, e.last_seen = $t",
            rows=rows, ns=ns, t=t,
        )  # fmt: skip
    tx.run(
        "MERGE (m:AegisMeta {ns: $ns}) "
        "SET m.last_run_time = $t, m.last_run_id = $run, m.last_key_id = $key, m.last_status = $status",
        ns=ns, t=t, run=plan.run_id, key=plan.key_id, status=plan.status,
    )  # fmt: skip
    tx.run(
        "MERGE (r:AegisRun {ns: $ns, run_id: $run}) "
        "SET r.time = $t, r.status = $status, r.key_changed = $kc, "
        "r.closed_nodes = $cn, r.closed_edges = $ce, r.kept_incomplete = $ki",
        ns=ns, run=plan.run_id, t=t, status=plan.status, kc=plan.key_changed,
        cn=len(plan.close_nodes), ce=len(plan.close_edges), ki=len(plan.kept_incomplete),
    )  # fmt: skip


def load(driver, graph: Graph, snapshot: dict, ns: str = DEFAULT_NS) -> LoadPlan:
    with driver.session() as session:
        ensure_schema(session)

        def work(tx):
            current = read_current(tx, ns)
            plan = plan_load(graph, snapshot, current)
            _apply(tx, plan, ns)
            return plan

        return session.execute_write(work)
