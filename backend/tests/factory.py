"""Builds small synthetic snapshots for evaluator and graph tests."""

from __future__ import annotations

import copy

from aegis.discovery import collect, schema

ACCT = "111122223333"
REGION = "ap-south-1"


def arn_user(name: str) -> str:
    return f"arn:aws:iam::{ACCT}:user/{name}"


def arn_role(name: str) -> str:
    return f"arn:aws:iam::{ACCT}:role/{name}"


def arn_policy(name: str) -> str:
    return f"arn:aws:iam::{ACCT}:policy/{name}"


ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **extra) -> dict:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra) -> dict:
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def snapshot() -> dict:
    return {
        "schema_version": schema.SCHEMA_VERSION,
        "run_id": "20261130T000000Z",
        "target": "emulator",
        "started_at": "2026-11-30T00:00:00Z",
        "finished_at": "2026-11-30T00:00:01Z",
        "status": "complete",
        "account_id": ACCT,
        "region": REGION,
        "fingerprint_key_id": "0123456789abcdef",
        "services": {s: {"complete": True, "error": None} for s in collect.SERVICES},
        "resources": copy.deepcopy(collect._empty_resources()),
    }


def add_user(snap, name, inline=None, attached=None, groups=None, tags=None, access_keys=None) -> str:
    snap["resources"]["iam"]["users"].append(
        {
            "arn": arn_user(name),
            "name": name,
            "path": "/",
            "tags": tags or {},
            "groups": groups or [],
            "inline_policies": [{"name": f"{name}-p{i}", "document": d} for i, d in enumerate(inline or [])],
            "attached_policies": attached or [],
            "access_keys": access_keys or [],
        }
    )
    return arn_user(name)


def add_group(snap, name, inline=None, attached=None) -> None:
    snap["resources"]["iam"]["groups"].append(
        {
            "arn": f"arn:aws:iam::{ACCT}:group/{name}",
            "name": name,
            "inline_policies": [{"name": f"{name}-p{i}", "document": d} for i, d in enumerate(inline or [])],
            "attached_policies": attached or [],
        }
    )


def add_role(snap, name, trust, attached=None, inline=None, tags=None) -> str:
    snap["resources"]["iam"]["roles"].append(
        {
            "arn": arn_role(name),
            "name": name,
            "path": "/",
            "tags": tags or {},
            "trust_policy": trust,
            "inline_policies": [{"name": f"{name}-p{i}", "document": d} for i, d in enumerate(inline or [])],
            "attached_policies": attached or [],
        }
    )
    return arn_role(name)


def add_policy(snap, arn, document, aws_managed=False) -> str:
    snap["resources"]["iam"]["policies"].append(
        {
            "arn": arn,
            "name": arn.rsplit("/", 1)[-1],
            "aws_managed": aws_managed,
            "default_version_id": "v1",
            "document": document,
            "tags": {},
        }
    )
    return arn


def add_admin_policy(snap) -> str:
    return add_policy(snap, ADMIN_ARN, ADMIN_DOC, aws_managed=True)


def trust_account() -> dict:
    return doc(
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}}
    )


def trust_service(service: str) -> dict:
    return doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": service}})


def add_network(
    snap,
    *,
    public_ip=True,
    igw_route=True,
    acl_inbound_allow=True,
    acl_deny_first=False,
    sg_cidr="203.0.113.10/32",
    explicit_route_assoc=True,
) -> str:
    ec2 = snap["resources"]["ec2"]
    ec2["vpcs"].append({"id": "vpc-1", "cidr": "10.0.0.0/16", "tags": {}})
    ec2["subnets"].append(
        {
            "id": "subnet-1",
            "vpc_id": "vpc-1",
            "cidr": "10.0.1.0/24",
            "map_public_ip_on_launch": False,
            "tags": {},
        }
    )
    ec2["internet_gateways"].append({"id": "igw-1", "vpc_ids": ["vpc-1"]})
    local = {"destination": "10.0.0.0/16", "gateway_id": "local", "state": "active"}
    internet = {"destination": "0.0.0.0/0", "gateway_id": "igw-1", "state": "active"}
    ec2["route_tables"].append(
        {"id": "rtb-main", "vpc_id": "vpc-1", "main": True, "subnet_ids": [], "routes": [local]}
    )
    if explicit_route_assoc:
        ec2["route_tables"].append(
            {
                "id": "rtb-1",
                "vpc_id": "vpc-1",
                "main": False,
                "subnet_ids": ["subnet-1"],
                "routes": [local] + ([internet] if igw_route else []),
            }
        )
    elif igw_route:
        ec2["route_tables"][0]["routes"].append(internet)

    def entry(n, action, egress):
        return {
            "rule_number": n,
            "action": action,
            "egress": egress,
            "cidr": "0.0.0.0/0",
            "protocol": "-1",
            "port_from": None,
            "port_to": None,
        }

    entries = [entry(32767, "deny", False), entry(32767, "deny", True), entry(100, "allow", True)]
    if acl_inbound_allow:
        entries.append(entry(100, "allow", False))
    if acl_deny_first:
        entries.append(entry(50, "deny", False))
    ec2["network_acls"].append(
        {"id": "acl-1", "vpc_id": "vpc-1", "is_default": True, "subnet_ids": ["subnet-1"], "entries": entries}
    )
    ec2["security_groups"].append(
        {
            "id": "sg-1",
            "name": "open",
            "vpc_id": "vpc-1",
            "ingress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": sg_cidr}], "UserIdGroupPairs": []}],
            "egress": [],
            "tags": {},
        }
    )
    arn = f"arn:aws:ec2:{REGION}:{ACCT}:instance/i-1"
    ec2["instances"].append(
        {
            "id": "i-1",
            "arn": arn,
            "state": "running",
            "vpc_id": "vpc-1",
            "subnet_id": "subnet-1",
            "has_public_ip": public_ip,
            "security_group_ids": ["sg-1"],
            "instance_profile_arn": None,
            "tags": {},
            "user_data_present": False,
            "secrets": [],
        }
    )
    return arn


def add_bucket(snap, name="bkt-data", policy=None, bucket_pab=None, account_pab=None, secret=True) -> str:
    s3 = snap["resources"]["s3"]
    if account_pab is not None:
        s3["account_public_access_block"] = {"value": account_pab}
    secrets = (
        [
            {
                "kind": "password",
                "name": "DB_PASSWORD",
                "location": "s3_object",
                "fingerprint": "hmac-sha256:aa",
            }
        ]
        if secret
        else []
    )
    s3["buckets"].append(
        {
            "name": name,
            "arn": f"arn:aws:s3:::{name}",
            "tags": {},
            "policy": policy,
            "acl_grants": [],
            "ownership": None,
            "public_access_block": {"value": bucket_pab},
            "objects": [
                {
                    "key": "scripts/deploy.sh",
                    "size": 10,
                    "scanned": True,
                    "skip_reason": None,
                    "secrets": secrets,
                }
            ],
            "objects_truncated": False,
        }
    )
    return f"arn:aws:s3:::{name}"


PAB_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
