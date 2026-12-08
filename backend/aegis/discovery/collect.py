"""Read-only collector: reads a target and returns a snapshot dict.

- Every AWS call goes through guarded clients (aegis.aws.clients).
- Each service is collected separately; a failure marks only that service
  incomplete and the run "partial". Items from incomplete services must not
  be treated as deleted (the loader enforces this in part 2c).
- Contents (user data, object bodies, env values, parameter values) are
  scanned in memory and dropped; only findings with fingerprints are kept.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

from botocore.exceptions import ClientError

from aegis.aws.clients import Clients, Target
from aegis.discovery import schema
from aegis.discovery import secrets as sec

MAX_OBJECT_BYTES = 1024 * 1024
MAX_OBJECTS_PER_BUCKET = 200

# Error codes that mean "this setting is not configured", not a failure.
NOT_CONFIGURED = {
    "NoSuchBucketPolicy",
    "NoSuchPublicAccessBlockConfiguration",
    "OwnershipControlsNotFoundError",
    "NoSuchTagSet",
}

SERVICES = ("sts", "iam", "lambda", "ec2", "s3", "ssm", "cloudtrail")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tags(items: list[dict] | None, key: str = "Key", value: str = "Value") -> dict[str, str]:
    return {t[key]: t[value] for t in items or []}


def _or_none_if_not_configured(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in NOT_CONFIGURED:
            return None
        raise


def _is_real(c: Clients) -> bool:
    return getattr(c.target, "kind", "emulator") == "real"


def _paginate(client: Any, op: str, key: str, **kwargs: Any) -> list:
    out: list = []
    for page in client.get_paginator(op).paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


def _doc(value: Any) -> Any:
    """Policy documents may arrive URL-encoded JSON strings or dicts."""
    if isinstance(value, str):
        return json.loads(unquote(value))
    return value


# ---------------------------------------------------------------- services


def collect_sts(c: Clients, key: bytes) -> dict:
    return {"account_id": c.get("sts").get_caller_identity()["Account"]}


def collect_iam(c: Clients, key: bytes) -> dict:
    iam = c.get("iam")
    pages = list(iam.get_paginator("get_account_authorization_details").paginate())
    users, groups, roles, policies = [], [], [], []
    for p in pages:
        users += p.get("UserDetailList", [])
        groups += p.get("GroupDetailList", [])
        roles += p.get("RoleDetailList", [])
        policies += p.get("Policies", [])

    def inline(items: list[dict], name_key: str) -> list[dict]:
        return [{"name": i[name_key], "document": _doc(i["PolicyDocument"])} for i in items or []]

    attached_arns: set[str] = set()
    out_users = []
    for u in users:
        att = [a["PolicyArn"] for a in u.get("AttachedManagedPolicies", [])]
        attached_arns.update(att)
        keys = _paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=u["UserName"])
        out_users.append(
            {
                "arn": u["Arn"],
                "name": u["UserName"],
                "path": u.get("Path", "/"),
                "tags": _tags(u.get("Tags")),
                "groups": list(u.get("GroupList", [])),
                "inline_policies": inline(u.get("UserPolicyList"), "PolicyName"),
                "attached_policies": att,
                "access_keys": [
                    {"fingerprint": sec.fingerprint(key, k["AccessKeyId"]), "status": k.get("Status", "")}
                    for k in keys
                ],
            }
        )
    out_groups = []
    for g in groups:
        att = [a["PolicyArn"] for a in g.get("AttachedManagedPolicies", [])]
        attached_arns.update(att)
        out_groups.append(
            {
                "arn": g["Arn"],
                "name": g["GroupName"],
                "inline_policies": inline(g.get("GroupPolicyList"), "PolicyName"),
                "attached_policies": att,
            }
        )
    out_roles, profiles = [], {}
    for r in roles:
        att = [a["PolicyArn"] for a in r.get("AttachedManagedPolicies", [])]
        attached_arns.update(att)
        for ip in r.get("InstanceProfileList", []):
            prof = profiles.setdefault(
                ip["Arn"], {"arn": ip["Arn"], "name": ip["InstanceProfileName"], "roles": []}
            )
            for pr in ip.get("Roles", []):
                if pr["Arn"] not in prof["roles"]:
                    prof["roles"].append(pr["Arn"])
        out_roles.append(
            {
                "arn": r["Arn"],
                "name": r["RoleName"],
                "path": r.get("Path", "/"),
                "tags": _tags(r.get("Tags")),
                "trust_policy": _doc(r.get("AssumeRolePolicyDocument", {})),
                "inline_policies": inline(r.get("RolePolicyList"), "PolicyName"),
                "attached_policies": att,
            }
        )
    out_policies = []
    for p in policies:
        arn = p["Arn"]
        aws_managed = arn.startswith("arn:aws:iam::aws:policy/")
        # Moto returns every AWS managed policy; keep only the ones in use.
        if aws_managed and arn not in attached_arns:
            continue
        default = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
        tags = {} if aws_managed else _tags(iam.list_policy_tags(PolicyArn=arn).get("Tags"))
        out_policies.append(
            {
                "arn": arn,
                # Moto omits PolicyName in this call; the ARN always ends with it.
                "name": p.get("PolicyName") or arn.rsplit("/", 1)[-1],
                "aws_managed": aws_managed,
                "default_version_id": p.get("DefaultVersionId", ""),
                "document": _doc(default["Document"]) if default else {},
                "tags": tags,
            }
        )
    if _is_real(c):
        # Milestone 5 (R13): Moto lacks ListInstanceProfileTags.
        for prof in profiles.values():
            prof["tags"] = _tags(
                _paginate(iam, "list_instance_profile_tags", "Tags", InstanceProfileName=prof["name"])
            )
    return {
        "users": out_users,
        "groups": out_groups,
        "roles": out_roles,
        "policies": out_policies,
        "instance_profiles": list(profiles.values()),
    }


def collect_lambda(c: Clients, key: bytes) -> dict:
    lam = c.get("lambda")
    out = []
    for f in _paginate(lam, "list_functions", "Functions"):
        env = (f.get("Environment") or {}).get("Variables") or {}
        extra = {}
        if _is_real(c):
            # Milestone 5 (R13): Moto lacks ListFunctionUrlConfigs. AuthType only.
            urls = _paginate(
                lam, "list_function_url_configs", "FunctionUrlConfigs", FunctionName=f["FunctionArn"]
            )
            extra["url_auth_types"] = sorted({u.get("AuthType", "") for u in urls})
        out.append(
            {
                **extra,
                "arn": f["FunctionArn"],
                "name": f["FunctionName"],
                "role": f["Role"],
                "runtime": f.get("Runtime"),
                "tags": lam.list_tags(Resource=f["FunctionArn"]).get("Tags", {}),
                "env_var_names": sorted(env),
                "secrets": sec.scan_pairs(key, env, "lambda_env"),
            }
        )
        del env
    return {"functions": out}


def collect_ec2(c: Clients, key: bytes, account_id: str | None, region: str) -> dict:
    ec2 = c.get("ec2")
    enis = _paginate(ec2, "describe_network_interfaces", "NetworkInterfaces")
    eni_groups: dict[str, set[str]] = {}
    out_enis = []
    for e in enis:
        inst_id = (e.get("Attachment") or {}).get("InstanceId")
        groups = [g["GroupId"] for g in e.get("Groups", [])]
        if inst_id:
            eni_groups.setdefault(inst_id, set()).update(groups)
        out_enis.append(
            {
                "id": e["NetworkInterfaceId"],
                "subnet_id": e.get("SubnetId"),
                "vpc_id": e.get("VpcId"),
                "instance_id": inst_id,
                "group_ids": groups,
                "has_public_ip": bool((e.get("Association") or {}).get("PublicIp")),
            }
        )
    instances = []
    for r in _paginate(ec2, "describe_instances", "Reservations"):
        for i in r.get("Instances", []):
            state = i.get("State", {}).get("Name", "")
            if state == "terminated":
                continue
            ud = ec2.describe_instance_attribute(InstanceId=i["InstanceId"], Attribute="userData")
            raw = (ud.get("UserData") or {}).get("Value") or ""
            found: list[dict] = []
            if raw:
                try:
                    text = base64.b64decode(raw).decode("utf-8", errors="replace")
                except binascii.Error, ValueError:
                    text = ""
                found = sec.scan_text(key, text, "ec2_user_data")
                del text
            sgs = {g["GroupId"] for g in i.get("SecurityGroups", [])} | eni_groups.get(i["InstanceId"], set())
            instances.append(
                {
                    "id": i["InstanceId"],
                    "arn": f"arn:aws:ec2:{region}:{account_id}:instance/{i['InstanceId']}",
                    "state": state,
                    "vpc_id": i.get("VpcId"),
                    "subnet_id": i.get("SubnetId"),
                    "has_public_ip": bool(i.get("PublicIpAddress")),
                    "security_group_ids": sorted(sgs),
                    "instance_profile_arn": (i.get("IamInstanceProfile") or {}).get("Arn"),
                    "tags": _tags(i.get("Tags")),
                    "user_data_present": bool(raw),
                    "has_key_pair": bool(i.get("KeyName")),  # decision R16; the name is not kept
                    "secrets": found,
                }
            )
    sgs_out = [
        {
            "id": g["GroupId"],
            "name": g["GroupName"],
            "vpc_id": g.get("VpcId"),
            "ingress": g.get("IpPermissions", []),
            "egress": g.get("IpPermissionsEgress", []),
            "tags": _tags(g.get("Tags")),
        }
        for g in _paginate(ec2, "describe_security_groups", "SecurityGroups")
    ]
    vpcs = [
        {"id": v["VpcId"], "cidr": v["CidrBlock"], "tags": _tags(v.get("Tags"))}
        for v in _paginate(ec2, "describe_vpcs", "Vpcs")
    ]
    subnets = [
        {
            "id": s["SubnetId"],
            "vpc_id": s["VpcId"],
            "cidr": s["CidrBlock"],
            "map_public_ip_on_launch": bool(s.get("MapPublicIpOnLaunch")),
            "tags": _tags(s.get("Tags")),
        }
        for s in _paginate(ec2, "describe_subnets", "Subnets")
    ]
    route_tables = [
        {
            "id": t["RouteTableId"],
            "vpc_id": t["VpcId"],
            "main": any(a.get("Main") for a in t.get("Associations", [])),
            "subnet_ids": [a["SubnetId"] for a in t.get("Associations", []) if a.get("SubnetId")],
            "routes": [
                {
                    "destination": rt.get("DestinationCidrBlock"),
                    "gateway_id": rt.get("GatewayId"),
                    "state": rt.get("State"),
                }
                for rt in t.get("Routes", [])
            ],
        }
        for t in _paginate(ec2, "describe_route_tables", "RouteTables")
    ]
    igws = [
        {"id": g["InternetGatewayId"], "vpc_ids": [a["VpcId"] for a in g.get("Attachments", [])]}
        for g in _paginate(ec2, "describe_internet_gateways", "InternetGateways")
    ]
    acls = []
    for a in _paginate(ec2, "describe_network_acls", "NetworkAcls"):
        entries = []
        for e in a.get("Entries", []):
            pr = e.get("PortRange") or {}
            entries.append(
                {
                    "rule_number": int(e["RuleNumber"]),
                    "action": e["RuleAction"],
                    "egress": bool(e["Egress"]),
                    "cidr": e.get("CidrBlock"),
                    "protocol": str(e.get("Protocol", "-1")),
                    "port_from": pr.get("From"),
                    "port_to": pr.get("To"),
                }
            )
        acls.append(
            {
                "id": a["NetworkAclId"],
                "vpc_id": a["VpcId"],
                "is_default": bool(a.get("IsDefault")),
                "subnet_ids": [x["SubnetId"] for x in a.get("Associations", []) if x.get("SubnetId")],
                "entries": entries,
            }
        )
    return {
        "instances": instances,
        "security_groups": sgs_out,
        "network_interfaces": out_enis,
        "vpcs": vpcs,
        "subnets": subnets,
        "route_tables": route_tables,
        "internet_gateways": igws,
        "network_acls": acls,
    }


def _scan_objects(s3: Any, bucket: str, key: bytes) -> tuple[list[dict], bool]:
    objects, truncated = [], False
    listed = 0
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents", []):
            if listed >= MAX_OBJECTS_PER_BUCKET:
                truncated = True
                break
            listed += 1
            size = int(o.get("Size", 0))
            rec = {"key": o["Key"], "size": size, "scanned": False, "skip_reason": None, "secrets": []}
            if size > MAX_OBJECT_BYTES:
                rec["skip_reason"] = "too_large"
            else:
                s3.head_object(Bucket=bucket, Key=o["Key"])
                body = s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read(MAX_OBJECT_BYTES + 1)
                try:
                    text = body.decode("utf-8")
                except UnicodeDecodeError:
                    rec["skip_reason"] = "not_text"
                else:
                    rec["secrets"] = sec.scan_text(key, text, "s3_object")
                    rec["scanned"] = True
                    del text
                del body
            objects.append(rec)
        if truncated:
            break
    return objects, truncated


def collect_s3(c: Clients, key: bytes, account_id: str | None) -> dict:
    s3 = c.get("s3")
    account_pab = None
    if account_id:
        resp = _or_none_if_not_configured(
            lambda: c.get("s3control").get_public_access_block(AccountId=account_id)
        )
        account_pab = resp["PublicAccessBlockConfiguration"] if resp else None
    buckets = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        pol = _or_none_if_not_configured(lambda n=name: s3.get_bucket_policy(Bucket=n))
        acl = s3.get_bucket_acl(Bucket=name)
        own = _or_none_if_not_configured(lambda n=name: s3.get_bucket_ownership_controls(Bucket=n))
        pab = _or_none_if_not_configured(lambda n=name: s3.get_public_access_block(Bucket=n))
        tags = _or_none_if_not_configured(lambda n=name: s3.get_bucket_tagging(Bucket=n))
        objects, truncated = _scan_objects(s3, name, key)
        extra = {}
        if _is_real(c):
            # Milestone 5 (R13): AWS's own "is this bucket policy public" verdict.
            st = _or_none_if_not_configured(lambda n=name: s3.get_bucket_policy_status(Bucket=n))
            extra["policy_is_public"] = (st or {}).get("PolicyStatus", {}).get("IsPublic") if st else None
        grants = []
        for g in acl.get("Grants", []):
            gr = g.get("Grantee", {})
            grants.append(
                {
                    "grantee_type": gr.get("Type", ""),
                    "grantee": gr.get("URI") or gr.get("ID"),
                    "permission": g.get("Permission", ""),
                }
            )
        rules = (own or {}).get("OwnershipControls", {}).get("Rules", [])
        buckets.append(
            {
                "name": name,
                "arn": f"arn:aws:s3:::{name}",
                "tags": _tags((tags or {}).get("TagSet")),
                "policy": _doc(pol["Policy"]) if pol else None,
                "acl_grants": grants,
                "ownership": rules[0].get("ObjectOwnership") if rules else None,
                "public_access_block": {"value": pab["PublicAccessBlockConfiguration"] if pab else None},
                "objects": objects,
                "objects_truncated": truncated,
                **extra,
            }
        )
    return {"account_public_access_block": {"value": account_pab}, "buckets": buckets}


def collect_ssm(c: Clients, key: bytes) -> dict:
    ssm = c.get("ssm")
    out = []
    for p in _paginate(ssm, "describe_parameters", "Parameters"):
        name, ptype = p["Name"], p.get("Type", "")
        found: list[dict] = []
        arn = p.get("ARN", "")
        if ptype in ("String", "StringList"):
            value = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]
            arn = arn or value.get("ARN", "")
            found = sec.scan_named_value(key, name, value.get("Value", ""), "ssm_parameter")
            del value
        tags = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name).get("TagList", [])
        out.append({"name": name, "arn": arn, "type": ptype, "tags": _tags(tags), "secrets": found})
    result: dict = {"parameters": out}
    if _is_real(c):
        # Milestone 5 (R13): SSM agent status per instance (Moto lacks this call).
        result["managed_instances"] = [
            {"instance_id": i["InstanceId"], "ping_status": i.get("PingStatus", "")}
            for i in _paginate(ssm, "describe_instance_information", "InstanceInformationList")
            if i.get("ResourceType", "EC2Instance") == "EC2Instance"
        ]
    return result


def collect_cloudtrail(c: Clients, key: bytes) -> dict:
    ct = c.get("cloudtrail")
    out = []
    for t in ct.describe_trails(includeShadowTrails=False).get("trailList", []):
        arn = t["TrailARN"]
        status = ct.get_trail_status(Name=arn)
        selectors = ct.get_event_selectors(TrailName=arn)
        tag_list = ct.list_tags(ResourceIdList=[arn]).get("ResourceTagList", [])
        tags = _tags(tag_list[0].get("TagsList")) if tag_list else {}
        out.append(
            {
                "name": t["Name"],
                "arn": arn,
                "home_region": t.get("HomeRegion"),
                "multi_region": bool(t.get("IsMultiRegionTrail")),
                "log_validation": bool(t.get("LogFileValidationEnabled")),
                "logging": status.get("IsLogging"),
                "s3_bucket": t.get("S3BucketName"),
                "event_selectors": {
                    "EventSelectors": selectors.get("EventSelectors", []),
                    "AdvancedEventSelectors": selectors.get("AdvancedEventSelectors", []),
                },
                "tags": tags,
            }
        )
    return {"trails": out}


# ---------------------------------------------------------------- run


def _empty_resources() -> dict:
    return {
        "iam": {"users": [], "groups": [], "roles": [], "policies": [], "instance_profiles": []},
        "lambda": {"functions": []},
        "ec2": {
            "instances": [],
            "security_groups": [],
            "network_interfaces": [],
            "vpcs": [],
            "subnets": [],
            "route_tables": [],
            "internet_gateways": [],
            "network_acls": [],
        },
        "s3": {"account_public_access_block": {"value": None}, "buckets": []},
        "ssm": {"parameters": []},
        "cloudtrail": {"trails": []},
    }


def _error_text(exc: Exception) -> str:
    """Error type and AWS error code only (no messages, which could echo data)."""
    if isinstance(exc, ClientError):
        return f"ClientError:{exc.response.get('Error', {}).get('Code', 'unknown')}"
    return type(exc).__name__


def collect(target: Target, key: bytes, run_id: str, opa_allowed: frozenset[str] | None = None) -> dict:
    clients = Clients(target, opa_allowed)
    if target.kind == "real":
        # Decision R9: prove the registered account and the reader role before
        # anything else is sent. Failure aborts the run (it is not 'partial').
        clients.verify_identity()
    started = _now()
    status = {s: {"complete": False, "error": None} for s in SERVICES}
    resources = _empty_resources()
    account_id: str | None = None

    def run(service: str, fn: Callable[[], Any]) -> Any:
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - recorded per service, run continues
            status[service] = {"complete": False, "error": _error_text(exc)}
            return None
        status[service] = {"complete": True, "error": None}
        return result

    sts = run("sts", lambda: collect_sts(clients, key))
    account_id = sts["account_id"] if sts else None
    for service, fn in (
        ("iam", lambda: collect_iam(clients, key)),
        ("lambda", lambda: collect_lambda(clients, key)),
        ("ec2", lambda: collect_ec2(clients, key, account_id, target.region)),
        ("s3", lambda: collect_s3(clients, key, account_id)),
        ("ssm", lambda: collect_ssm(clients, key)),
        ("cloudtrail", lambda: collect_cloudtrail(clients, key)),
    ):
        result = run(service, fn)
        if result is not None:
            resources[service] = result

    snapshot = {
        "schema_version": schema.SCHEMA_VERSION,
        "run_id": run_id,
        "target": target.name,
        "started_at": started,
        "finished_at": _now(),
        "status": "complete" if all(s["complete"] for s in status.values()) else "partial",
        "account_id": account_id,
        "region": target.region,
        "fingerprint_key_id": sec.key_id(key),
        "services": status,
        "resources": resources,
    }
    schema.require_valid(snapshot)
    return snapshot
