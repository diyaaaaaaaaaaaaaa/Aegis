"""Snapshot -> graph (nodes + arrows). Pure Python, no Neo4j.

Node keys are ARNs or IDs. Every node and arrow records which collector
services it depends on (`services`), so the loader (part 2c) only closes
items whose services were read completely.

Attack arrows carry: tier ("Inferred"), conditions, limits (detected for
that arrow) and evidence. Admin principals get no outgoing attack arrows:
they are targets, and their arrows would bury the real paths.

Start points: users tagged aegis:role=start (start_kind="assume_breach")
and the Internet node (start_kind="outside").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from aegis.graph import network, policy

TIER = "Inferred"
RUN_SHELL_DOC = "AWS-RunShellScript"


@dataclass
class Node:
    label: str
    key: str
    props: dict[str, Any] = field(default_factory=dict)
    services: set[str] = field(default_factory=set)


@dataclass
class Edge:
    type: str
    src: str
    dst: str
    props: dict[str, Any] = field(default_factory=dict)
    services: set[str] = field(default_factory=set)
    attack: bool = False

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.type, self.src, self.dst)


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], Edge] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)

    def node(self, label: str, key: str, services: set[str], **props: Any) -> Node:
        n = self.nodes.get(key)
        if n is None:
            n = self.nodes[key] = Node(label, key)
        n.props.update(props)
        n.services |= services
        return n

    def edge(
        self, type_: str, src: str, dst: str, services: set[str], attack: bool = False, **props: Any
    ) -> Edge:
        e = Edge(type_, src, dst, props, set(services), attack)
        self.edges[e.key] = e
        return e

    def attack_edges(self) -> list[Edge]:
        return [e for e in self.edges.values() if e.attack]


def _importance(tags: dict[str, str]) -> str:
    value = tags.get("aegis:importance", "normal")
    return value if value in ("crown_jewel", "high", "normal") else "normal"


def _attack(
    g: Graph, type_: str, src: str, dst: str, d: policy.Decision, services: set[str], **extra: Any
) -> None:
    conditions = list(d.conditions) + list(extra.pop("conditions", []))
    g.edge(
        type_,
        src,
        dst,
        services,
        attack=True,
        tier=TIER,
        conditions=conditions,
        limits=sorted(d.limits | set(extra.pop("limits", []))),
        evidence=d.evidence + list(extra.pop("evidence", [])),
        **extra,
    )


def _secret_node(g: Graph, holder: str, s: dict, services: set[str], obj: str | None = None) -> str:
    key = f"secret:{s['location']}:{holder}:{obj + ':' if obj else ''}{s['name']}"
    g.node(
        "Secret",
        key,
        services,
        name=s["name"],
        kind=s["kind"],
        location=s["location"],
        fingerprint=s["fingerprint"],
        object_key=obj,
    )
    g.edge("HOLDS_SECRET", holder, key, services)
    return key


def build(snapshot: dict) -> Graph:
    g = Graph()
    res = snapshot["resources"]
    acct = snapshot.get("account_id") or "unknown"
    region = snapshot["region"]
    g.meta = {
        "run_id": snapshot["run_id"],
        "target": snapshot["target"],
        "fixed_limits": list(policy.FIXED_LIMITS),
        "services": snapshot["services"],
    }

    # ---------------- nodes: account, internet
    g.node("Account", f"account:{acct}", {"sts"}, account_id=acct)
    g.node("Internet", "internet", set(), name="Internet", start_kind="outside")

    # ---------------- IAM
    iam = res["iam"]
    stmts = policy.principal_statements(snapshot)
    admins = {arn for arn, st in stmts.items() if policy.is_admin(st)}
    for p in iam["policies"]:
        g.node(
            "Policy",
            p["arn"],
            {"iam"},
            name=p["name"],
            aws_managed=p["aws_managed"],
            importance=_importance(p["tags"]),
        )
    for grp in iam["groups"]:
        g.node("Group", grp["arn"], {"iam"}, name=grp["name"])
        for arn in grp["attached_policies"]:
            g.edge("HAS_POLICY", grp["arn"], arn, {"iam"})
    group_arn = {grp["name"]: grp["arn"] for grp in iam["groups"]}
    for u in iam["users"]:
        # Every non-admin principal is an assume-breach start (decision 2026-11-30);
        # the lab tag only marks the planted starts for tests.
        g.node(
            "User",
            u["arn"],
            {"iam"},
            name=u["name"],
            is_admin=u["arn"] in admins,
            importance=_importance(u["tags"]),
            start_kind=None if u["arn"] in admins else "assume_breach",
            lab_start=u["tags"].get("aegis:role") == "start",
            lab_path=u["tags"].get("aegis:path"),
        )
        for arn in u["attached_policies"]:
            g.edge("HAS_POLICY", u["arn"], arn, {"iam"})
        for gname in u["groups"]:
            if gname in group_arn:
                g.edge("MEMBER_OF", u["arn"], group_arn[gname], {"iam"})
    for r in iam["roles"]:
        g.node(
            "Role",
            r["arn"],
            {"iam"},
            name=r["name"],
            is_admin=r["arn"] in admins,
            importance=_importance(r["tags"]),
            start_kind=None if r["arn"] in admins else "assume_breach",
            lab_path=r["tags"].get("aegis:path"),
        )
        for arn in r["attached_policies"]:
            g.edge("HAS_POLICY", r["arn"], arn, {"iam"})
    for prof in iam["instance_profiles"]:
        g.node("InstanceProfile", prof["arn"], {"iam"}, name=prof["name"])
        for role in prof["roles"]:
            g.edge("CONTAINS_ROLE", prof["arn"], role, {"iam"})

    # ---------------- Lambda
    for f in res["lambda"]["functions"]:
        g.node("Lambda", f["arn"], {"lambda"}, name=f["name"], importance=_importance(f["tags"]))
        g.edge("RUNS_AS", f["arn"], f["role"], {"lambda", "iam"})
        for s in f["secrets"]:
            _secret_node(g, f["arn"], s, {"lambda"})

    # ---------------- EC2
    ec2 = res["ec2"]
    for v in ec2["vpcs"]:
        g.node("VPC", v["id"], {"ec2"}, cidr=v["cidr"])
    for s in ec2["subnets"]:
        g.node("Subnet", s["id"], {"ec2"}, cidr=s["cidr"])
        g.edge("IN_VPC", s["id"], s["vpc_id"], {"ec2"})
    for t in ec2["route_tables"]:
        g.node("RouteTable", t["id"], {"ec2"}, main=t["main"])
    for gw in ec2["internet_gateways"]:
        g.node("InternetGateway", gw["id"], {"ec2"})
    for a in ec2["network_acls"]:
        g.node("NetworkAcl", a["id"], {"ec2"}, is_default=a["is_default"])
    for sg in ec2["security_groups"]:
        open_all = sorted(
            r.get("CidrIp")
            for p in sg["ingress"]
            if str(p.get("IpProtocol")) == "-1"
            for r in p.get("IpRanges", [])
        )
        g.node(
            "SecurityGroup",
            sg["id"],
            {"ec2"},
            name=sg["name"],
            vpc_id=sg["vpc_id"],
            open_all_ports_from=open_all,
        )
    for i in ec2["instances"]:
        g.node(
            "Instance",
            i["arn"],
            {"ec2"},
            instance_id=i["id"],
            state=i["state"],
            has_public_ip=i["has_public_ip"],
            importance=_importance(i["tags"]),
            name=i["tags"].get("Name", i["id"]),
        )
        if i["subnet_id"]:
            g.edge("IN_SUBNET", i["arn"], i["subnet_id"], {"ec2"})
        for sg in i["security_group_ids"]:
            g.edge("USES_SG", i["arn"], sg, {"ec2"})
        if i["instance_profile_arn"]:
            g.edge("HAS_PROFILE", i["arn"], i["instance_profile_arn"], {"ec2", "iam"})
        for s in i["secrets"]:
            _secret_node(g, i["arn"], s, {"ec2"})

    # ---------------- S3
    s3 = res["s3"]
    account_pab = s3["account_public_access_block"]["value"]
    for b in s3["buckets"]:
        g.node(
            "Bucket",
            b["arn"],
            {"s3"},
            name=b["name"],
            importance=_importance(b["tags"]),
            public_acl=policy.public_acl_grants(b, account_pab),
            block_public_access=policy.effective_block_public_access(
                account_pab, (b["public_access_block"] or {}).get("value")
            ),
        )
        for o in b["objects"]:
            for s in o["secrets"]:
                _secret_node(g, b["arn"], s, {"s3"}, obj=o["key"])

    # ---------------- SSM
    for p in res["ssm"]["parameters"]:
        g.node(
            "Parameter", p["arn"], {"ssm"}, name=p["name"], type=p["type"], importance=_importance(p["tags"])
        )
        for s in p["secrets"]:
            _secret_node(g, p["arn"], s, {"ssm"})

    # ---------------- CloudTrail
    for t in res["cloudtrail"]["trails"]:
        g.node(
            "Trail",
            t["arn"],
            {"cloudtrail"},
            name=t["name"],
            weak_single_region=not t["multi_region"],
            weak_no_log_validation=not t["log_validation"],
            logging=t["logging"],
        )

    _identity_attacks(g, snapshot, stmts, admins, acct, region)
    _outside_attacks(g, snapshot, account_pab)
    _key_links(g, snapshot)
    _carry_identity_tags(g, snapshot)
    return g


def _carry_identity_tags(g: Graph, snap: dict) -> None:
    """Copy the aegis:logical-id and Name tags onto nodes (used for logical IDs)."""
    res = snap["resources"]
    tagged = (
        [(u["arn"], u["tags"]) for u in res["iam"]["users"]]
        + [(r["arn"], r["tags"]) for r in res["iam"]["roles"]]
        + [(p["arn"], p["tags"]) for p in res["iam"]["policies"]]
        + [(p["arn"], p.get("tags") or {}) for p in res["iam"]["instance_profiles"]]
        + [(f["arn"], f["tags"]) for f in res["lambda"]["functions"]]
        + [(i["arn"], i["tags"]) for i in res["ec2"]["instances"]]
        + [(s["id"], s["tags"]) for s in res["ec2"]["security_groups"]]
        + [(v["id"], v["tags"]) for v in res["ec2"]["vpcs"]]
        + [(s["id"], s["tags"]) for s in res["ec2"]["subnets"]]
        + [(b["arn"], b["tags"]) for b in res["s3"]["buckets"]]
        + [(p["arn"], p["tags"]) for p in res["ssm"]["parameters"]]
        + [(t["arn"], t["tags"]) for t in res["cloudtrail"]["trails"]]
    )
    for key, tags in tagged:
        node = g.nodes.get(key)
        if node is None:
            continue
        if tags.get("aegis:logical-id"):
            node.props["logical_tag"] = tags["aegis:logical-id"]
        if tags.get("Name"):
            node.props["name_tag"] = tags["Name"]


def _identity_attacks(g: Graph, snap: dict, stmts: dict, admins: set[str], acct: str, region: str) -> None:
    res = snap["resources"]
    iam = res["iam"]
    users = iam["users"]
    roles = iam["roles"]
    attached_to: dict[str, set[str]] = {}
    for u in users:
        for arn in u["attached_policies"]:
            attached_to.setdefault(arn, set()).add(u["arn"])
    for r in roles:
        for arn in r["attached_policies"]:
            attached_to.setdefault(arn, set()).add(r["arn"])

    holds = _holds(g)
    for p_arn, st in stmts.items():
        if p_arn in admins:
            continue
        s_iam = {"iam"}

        # Permissions over permissions
        for pol in iam["policies"]:
            if pol["aws_managed"]:
                continue
            d = policy.evaluate(st, "iam:CreatePolicyVersion", pol["arn"])
            if d.allowed:
                _attack(
                    g,
                    "CAN_CREATE_POLICY_VERSION",
                    p_arn,
                    pol["arn"],
                    d,
                    s_iam,
                    grants_any_permission=p_arn in attached_to.get(pol["arn"], set()),
                    affects=sorted(attached_to.get(pol["arn"], set())),
                )
        for u in users:
            for action, etype in (
                ("iam:AttachUserPolicy", "CAN_ATTACH_USER_POLICY"),
                ("iam:PutUserPolicy", "CAN_PUT_USER_POLICY"),
            ):
                d = policy.evaluate(st, action, u["arn"])
                if d.allowed:
                    _attack(
                        g,
                        etype,
                        p_arn,
                        u["arn"],
                        d,
                        s_iam,
                        grants_any_permission=True,
                        self_escalation=u["arn"] == p_arn,
                    )
            if u["arn"] != p_arn:
                d = policy.evaluate(st, "iam:CreateAccessKey", u["arn"])
                if d.allowed:
                    _attack(g, "CAN_CREATE_ACCESS_KEY", p_arn, u["arn"], d, s_iam)

        # Assuming stronger roles
        for r in roles:
            if r["arn"] == p_arn:
                continue
            scope, trust = policy.trust_for_principal(r["trust_policy"], r["arn"], p_arn, acct)
            if trust.allowed:
                if scope == "direct":
                    d = trust
                else:
                    ident = policy.evaluate(st, "sts:AssumeRole", r["arn"])
                    d = policy.Decision(
                        ident.allowed,
                        conditions=ident.conditions + trust.conditions,
                        limits=ident.limits | trust.limits,
                        evidence=ident.evidence + trust.evidence,
                    )
                if d.allowed:
                    _attack(g, "CAN_ASSUME", p_arn, r["arn"], d, s_iam, trust_scope=scope)
            d = policy.evaluate(st, "iam:UpdateAssumeRolePolicy", r["arn"])
            if d.allowed:
                _attack(g, "CAN_UPDATE_TRUST", p_arn, r["arn"], d, s_iam)

            # Handing power to a service
            if policy.trusts_service(r["trust_policy"], r["arn"], "lambda.amazonaws.com").allowed:
                d = policy.evaluate_all(
                    st,
                    [
                        ("iam:PassRole", r["arn"]),
                        ("lambda:CreateFunction", f"arn:aws:lambda:{region}:{acct}:function:aegis-probe"),
                        ("lambda:InvokeFunction", f"arn:aws:lambda:{region}:{acct}:function:aegis-probe"),
                    ],
                )
                if d.allowed:
                    _attack(g, "CAN_PASS_ROLE_TO_NEW_LAMBDA", p_arn, r["arn"], d, s_iam | {"lambda"})

        # Reaching through resources
        for f in res["lambda"]["functions"]:
            d = policy.evaluate(st, "lambda:UpdateFunctionCode", f["arn"])
            if d.allowed:
                inv = policy.evaluate(st, "lambda:InvokeFunction", f["arn"])
                _attack(
                    g,
                    "CAN_EDIT_LAMBDA",
                    p_arn,
                    f["arn"],
                    d,
                    s_iam | {"lambda"},
                    conditions=[] if inv.allowed else [{"needs_invocation_by_someone_else": True}],
                )
            secrets = [k for (h, k) in holds if h == f["arn"]]
            if secrets:
                for action in ("lambda:GetFunctionConfiguration", "lambda:GetFunction"):
                    d = policy.evaluate(st, action, f["arn"])
                    if d.allowed:
                        for sk in secrets:
                            _attack(g, "CAN_READ_SECRET", p_arn, sk, d, s_iam | {"lambda"}, via=action)
                        break
        doc_arn = f"arn:aws:ssm:{region}::document/{RUN_SHELL_DOC}"
        # SSM agent status from DescribeInstanceInformation (real AWS only); else unknown.
        ping = {m["instance_id"]: m["ping_status"] for m in res["ssm"].get("managed_instances") or []}
        for i in res["ec2"]["instances"]:
            d = policy.evaluate_all(st, [("ssm:SendCommand", i["arn"]), ("ssm:SendCommand", doc_arn)])
            if d.allowed:
                _attack(
                    g,
                    "CAN_SEND_COMMAND",
                    p_arn,
                    i["arn"],
                    d,
                    s_iam | {"ec2"},
                    conditions=[{"ssm_agent_status": ping.get(i["id"], "unknown")}],
                )
            secrets = [k for (h, k) in holds if h == i["arn"]]
            if secrets:
                d = policy.evaluate(st, "ec2:DescribeInstanceAttribute", i["arn"])
                if d.allowed:
                    for sk in secrets:
                        _attack(
                            g,
                            "CAN_READ_SECRET",
                            p_arn,
                            sk,
                            d,
                            s_iam | {"ec2"},
                            via="ec2:DescribeInstanceAttribute",
                        )
        for p in res["ssm"]["parameters"]:
            secrets = [k for (h, k) in holds if h == p["arn"]]
            if secrets:
                d = policy.evaluate(st, "ssm:GetParameter", p["arn"])
                if d.allowed:
                    for sk in secrets:
                        _attack(g, "CAN_READ_SECRET", p_arn, sk, d, s_iam | {"ssm"}, via="ssm:GetParameter")
        for b in res["s3"]["buckets"]:
            readable = []
            dec = None
            for o in b["objects"]:
                d = policy.evaluate(st, "s3:GetObject", f"{b['arn']}/{o['key']}")
                if not d.allowed:
                    d = policy.principal_named_in_bucket_policy(b, p_arn, o["key"])
                if d.allowed:
                    readable.append(o["key"])
                    dec = d
            if readable and dec is not None:
                _attack(g, "CAN_READ_OBJECTS", p_arn, b["arn"], dec, s_iam | {"s3"}, object_keys=readable)


def _holds(g: Graph) -> set[tuple[str, str]]:
    return {(e.src, e.dst) for e in g.edges.values() if e.type == "HOLDS_SECRET"}


def _outside_attacks(g: Graph, snap: dict, account_pab: dict | None) -> None:
    for reach in network.internet_reach(snap):
        g.edge(
            "CAN_REACH",
            "internet",
            reach.instance_arn,
            {"ec2"},
            attack=True,
            tier=TIER,
            exposure_only=True,
            label="exposed server",
            conditions=reach.conditions,
            limits=[],
            evidence=[reach.evidence],
            source_cidrs=reach.source_cidrs,
            ports=reach.ports,
        )
    for b in snap["resources"]["s3"]["buckets"]:
        readable, dec = [], None
        for o in b["objects"]:
            d = policy.anonymous_object_read(b, o["key"], account_pab)
            if d.allowed:
                readable.append(o["key"])
                dec = d
        if readable and dec is not None:
            _attack(g, "CAN_READ_OBJECTS", "internet", b["arn"], dec, {"s3"}, object_keys=readable)


def _key_links(g: Graph, snap: dict) -> None:
    by_fp = {}
    for u in snap["resources"]["iam"]["users"]:
        for k in u["access_keys"]:
            by_fp[k["fingerprint"]] = (u["arn"], k["status"])
    for key, n in list(g.nodes.items()):
        if n.label != "Secret" or n.props["kind"] != "aws_access_key_id":
            continue
        hit = by_fp.get(n.props["fingerprint"])
        if hit:
            user_arn, status = hit
            g.edge(
                "AUTHENTICATES_AS",
                key,
                user_arn,
                n.services | {"iam"},
                attack=True,
                tier=TIER,
                conditions=[{"secret_half_not_verified": True}, {"key_status": status}],
                limits=[],
                evidence=[{"matched": "access key ID fingerprint"}],
            )
