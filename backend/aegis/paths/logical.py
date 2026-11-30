"""Logical resource IDs and logical path IDs (decision M3).

A logical ID must be the same for the same resource in the real lab, a
replica and a rebuilt lab, so it never uses ARNs, account IDs, regions or
random suffixes. Order of preference:
1. the aegis:logical-id tag set by our OpenTofu modules (e.g. "iam_paths/start/sts-assumerole");
2. the resource name (or Name tag), normalised: account IDs, regions, the
   "aegis-lab" prefix and random hex suffixes removed; prefixed by type;
3. for secrets: the holder's logical ID + location + object key + name.
Fixed IDs: "internet", "account-admin", "account".
A resource with only a random ID and no name or tag gets None ("no stable
identity"); a path through it has no logical path ID, and says so.
"""

from __future__ import annotations

import hashlib
import re

from aegis.graph.build import Graph, Node

LAB_PREFIX = "aegis-lab"
_ACCOUNT = re.compile(r"\b\d{12}\b")
_REGION = re.compile(r"\b[a-z]{2}(?:-gov)?-[a-z]+-\d\b")
_HEX_SUFFIX = re.compile(r"-[0-9a-f]{8}$")
_FIXED = {"Internet": "internet", "Account": "account", "AccountAdmin": "account-admin"}


def normalise(name: str) -> str:
    s = name.strip("/")
    s = _ACCOUNT.sub("", s)
    s = _REGION.sub("", s)
    s = re.sub(rf"^{re.escape(LAB_PREFIX)}[-/]", "", s)
    s = s.replace(f"/{LAB_PREFIX}/", "/")
    s = _HEX_SUFFIX.sub("", s)
    return s.strip("-/:") or name


def node_logical_id(node: Node, holder_ids: dict[str, str | None] | None = None) -> str | None:
    if node.label in _FIXED:
        return _FIXED[node.label]
    tag = node.props.get("logical_tag")
    if tag:
        return f"tag:{tag}"
    if node.label == "Secret":
        return None  # secrets are handled by logical_ids() using their holder
    name = node.props.get("name_tag") or node.props.get("name")
    if name:
        return f"{node.label.lower()}:{normalise(name)}"
    return None


def logical_ids(graph: Graph) -> dict[str, str | None]:
    """Logical ID for every node key in the graph."""
    ids = {key: node_logical_id(n) for key, n in graph.nodes.items()}
    # Security group names are unique only within a VPC: qualify untagged ones by their VPC.
    for key, n in graph.nodes.items():
        if n.label == "SecurityGroup" and not n.props.get("logical_tag"):
            vpc_id = ids.get(n.props.get("vpc_id") or "")
            ids[key] = f"{vpc_id}/{ids[key]}" if vpc_id and ids[key] else None
    holders = {e.dst: e.src for e in graph.edges.values() if e.type == "HOLDS_SECRET"}
    for key, n in graph.nodes.items():
        if n.label != "Secret":
            continue
        holder_id = ids.get(holders.get(key, ""))
        if holder_id is None:
            ids[key] = None
            continue
        obj = n.props.get("object_key") or ""
        name = normalise(n.props["name"]) if n.props.get("location") == "ssm_parameter" else n.props["name"]
        ids[key] = f"secret:{holder_id}#{n.props['location']}:{obj}:{name}"
    return ids


def logical_path_id(node_ids: list[str | None], edge_types: list[str]) -> str | None:
    """Stable ID from logical node IDs and arrow types; None if any node lacks one."""
    if any(i is None for i in node_ids):
        return None
    parts = [node_ids[0]]
    for t, nid in zip(edge_types, node_ids[1:], strict=True):
        parts += [t, nid]
    return "lp-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]
