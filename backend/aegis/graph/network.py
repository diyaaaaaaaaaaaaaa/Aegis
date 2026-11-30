"""Internet reachability: one computed CAN_REACH arrow per exposed instance.

An instance is reachable from the internet only if ALL of these hold:
1. it has a public IP;
2. its subnet's route table (explicit association, else the VPC's main
   table) sends 0.0.0.0/0 to an internet gateway attached to that VPC;
3. its subnet's network ACL allows the traffic in, and the replies out
   (ACLs are stateless; first matching rule by number wins);
4. a security group on it allows the traffic from a public source range.
Each check is kept as evidence. This is EXPOSURE only ("exposed server"),
not a takeover: reaching a server is not controlling it.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

ANY = "0.0.0.0/0"


@dataclass
class Reach:
    instance_arn: str
    source_cidrs: list[str]
    ports: list[dict]
    evidence: dict
    conditions: list[dict] = field(default_factory=list)


def _net(cidr: str) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.ip_network(cidr, strict=False)  # type: ignore[return-value]
    except ValueError:
        return None


# Ranges that can't be a source on the internet. Documentation ranges
# (e.g. 203.0.113.0/24, our stand-in IP) count as internet addresses here,
# because they stand for real public IPs in examples and in the emulator.
_INTERNAL = [
    ipaddress.ip_network(c)
    for c in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
    )
]


def _is_public(cidr: str) -> bool:
    n = _net(cidr)
    if n is None or n.version != 4:
        return False
    return not any(n.subnet_of(i) for i in _INTERNAL)


def _route_table_for(ec2: dict, vpc_id: str, subnet_id: str) -> dict | None:
    tables = [t for t in ec2["route_tables"] if t["vpc_id"] == vpc_id]
    explicit = [t for t in tables if subnet_id in t["subnet_ids"]]
    if explicit:
        return explicit[0]
    main = [t for t in tables if t["main"]]
    return main[0] if main else None


def _internet_route(ec2: dict, table: dict, vpc_id: str) -> str | None:
    attached = {g["id"] for g in ec2["internet_gateways"] if vpc_id in g["vpc_ids"]}
    for r in table["routes"]:
        gw = r.get("gateway_id") or ""
        if r.get("destination") == ANY and gw in attached and r.get("state") in (None, "active"):
            return gw
    return None


def _acl_for(ec2: dict, vpc_id: str, subnet_id: str) -> dict | None:
    acls = [a for a in ec2["network_acls"] if a["vpc_id"] == vpc_id]
    explicit = [a for a in acls if subnet_id in a["subnet_ids"]]
    if explicit:
        return explicit[0]
    default = [a for a in acls if a["is_default"]]
    return default[0] if default else None


def _ports_overlap(entry: dict, proto: str, lo: int | None, hi: int | None) -> bool:
    if entry["protocol"] not in ("-1", "all") and proto not in ("-1", entry["protocol"]):
        return False
    if entry.get("port_from") is None or lo is None:
        return True
    return not (entry["port_to"] < lo or entry["port_from"] > hi)


def _acl_allows(acl: dict, cidr: str, proto: str, lo: int | None, hi: int | None, egress: bool) -> bool:
    """First matching rule (lowest number) that covers the source range decides."""
    src = _net(cidr)
    for e in sorted((e for e in acl["entries"] if e["egress"] == egress), key=lambda e: e["rule_number"]):
        en = _net(e.get("cidr") or "")
        if en is None or src is None or not src.subnet_of(en):
            continue
        if not _ports_overlap(e, proto, lo, hi):
            continue
        return e["action"] == "allow"
    return False


def _sg_public_rules(sgs: list[dict]) -> list[tuple[str, str, int | None, int | None, str]]:
    """(cidr, protocol, from, to, sg_id) for ingress rules open to public ranges."""
    out = []
    for g in sgs:
        for perm in g["ingress"]:
            proto = str(perm.get("IpProtocol", "-1"))
            lo, hi = perm.get("FromPort"), perm.get("ToPort")
            if proto == "-1":
                lo = hi = None
            for rng in perm.get("IpRanges", []):
                cidr = rng.get("CidrIp", "")
                if _is_public(cidr):
                    out.append((cidr, proto, lo, hi, g["id"]))
    return out


def internet_reach(snapshot: dict) -> list[Reach]:
    ec2 = snapshot["resources"]["ec2"]
    sgs = {g["id"]: g for g in ec2["security_groups"]}
    found = []
    for inst in ec2["instances"]:
        if inst["state"] not in ("running", "pending") or not inst["has_public_ip"]:
            continue
        vpc, subnet = inst["vpc_id"], inst["subnet_id"]
        if not vpc or not subnet:
            continue
        table = _route_table_for(ec2, vpc, subnet)
        igw = _internet_route(ec2, table, vpc) if table else None
        acl = _acl_for(ec2, vpc, subnet)
        if not igw or not acl:
            continue
        rules = _sg_public_rules([sgs[s] for s in inst["security_group_ids"] if s in sgs])
        allowed = [
            r
            for r in rules
            if _acl_allows(acl, r[0], r[1], r[2], r[3], egress=False)
            and _acl_allows(acl, r[0], r[1], None, None, egress=True)
        ]
        if not allowed:
            continue
        cidrs = sorted({r[0] for r in allowed})
        ports = [{"protocol": r[1], "from": r[2], "to": r[3]} for r in allowed]
        conditions = [] if ANY in cidrs else [{"source_cidrs": cidrs}]
        found.append(
            Reach(
                instance_arn=inst["arn"],
                source_cidrs=cidrs,
                ports=ports,
                evidence={
                    "public_ip": True,
                    "route_table": table["id"],
                    "internet_gateway": igw,
                    "network_acl": acl["id"],
                    "security_groups": sorted({r[4] for r in allowed}),
                },
                conditions=conditions,
            )
        )
    return found
