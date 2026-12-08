"""Snapshot field allow-list and validator.

A snapshot may contain ONLY the fields listed here: names, locations, types,
fingerprints and configuration metadata. Raw contents (user data scripts,
object bodies, environment variable values, parameter values) are never
allowed; they are scanned in memory by aegis.discovery.secrets.

Leaf types:
  "str", "str?" (string or null), "bool", "bool?", "int", "int?",
  "tags"  (dict of string -> string),
  "doc"   (a JSON policy or rule document: configuration, not contents),
  "doc?"  (a document or null).
A list is written as [spec]. A dict spec lists every allowed key; all keys
are required unless the key ends with "?" in the spec name below.

Error messages give the path of a problem, never the value found there.
"""

from __future__ import annotations

from typing import Any

SCHEMA_VERSION = 1

SECRET = {"kind": "str", "name": "str", "location": "str", "fingerprint": "str"}
INLINE_POLICY = {"name": "str", "document": "doc"}
SERVICE_STATUS = {"complete": "bool", "error": "str?"}
PUBLIC_ACCESS_BLOCK = {
    "BlockPublicAcls": "bool",
    "IgnorePublicAcls": "bool",
    "BlockPublicPolicy": "bool",
    "RestrictPublicBuckets": "bool",
}

SNAPSHOT: dict[str, Any] = {
    "schema_version": "int",
    "run_id": "str",
    "target": "str",
    "started_at": "str",
    "finished_at": "str",
    "status": "str",
    "account_id": "str?",
    "region": "str",
    "fingerprint_key_id": "str",
    "services": {
        "sts": SERVICE_STATUS,
        "iam": SERVICE_STATUS,
        "lambda": SERVICE_STATUS,
        "ec2": SERVICE_STATUS,
        "s3": SERVICE_STATUS,
        "ssm": SERVICE_STATUS,
        "cloudtrail": SERVICE_STATUS,
    },
    "resources": {
        "iam": {
            "users": [
                {
                    "arn": "str",
                    "name": "str",
                    "path": "str",
                    "tags": "tags",
                    "groups": ["str"],
                    "inline_policies": [INLINE_POLICY],
                    "attached_policies": ["str"],
                    "access_keys": [{"fingerprint": "str", "status": "str"}],
                }
            ],
            "groups": [
                {
                    "arn": "str",
                    "name": "str",
                    "inline_policies": [INLINE_POLICY],
                    "attached_policies": ["str"],
                }
            ],
            "roles": [
                {
                    "arn": "str",
                    "name": "str",
                    "path": "str",
                    "tags": "tags",
                    "trust_policy": "doc",
                    "inline_policies": [INLINE_POLICY],
                    "attached_policies": ["str"],
                }
            ],
            "policies": [
                {
                    "arn": "str",
                    "name": "str",
                    "aws_managed": "bool",
                    "default_version_id": "str",
                    "document": "doc",
                    "tags": "tags",
                }
            ],
            "instance_profiles": [{"arn": "str", "name": "str", "roles": ["str"], "tags?": "tags"}],
        },
        "lambda": {
            "functions": [
                {
                    "arn": "str",
                    "name": "str",
                    "role": "str",
                    "runtime": "str?",
                    "tags": "tags",
                    "env_var_names": ["str"],
                    "url_auth_types?": ["str"],
                    "secrets": [SECRET],
                }
            ]
        },
        "ec2": {
            "instances": [
                {
                    "id": "str",
                    "arn": "str",
                    "state": "str",
                    "vpc_id": "str?",
                    "subnet_id": "str?",
                    "has_public_ip": "bool",
                    "security_group_ids": ["str"],
                    "instance_profile_arn": "str?",
                    "tags": "tags",
                    "user_data_present": "bool",
                    "has_key_pair?": "bool",
                    "secrets": [SECRET],
                }
            ],
            "security_groups": [
                {
                    "id": "str",
                    "name": "str",
                    "vpc_id": "str?",
                    "ingress": "doc",
                    "egress": "doc",
                    "tags": "tags",
                }
            ],
            "network_interfaces": [
                {
                    "id": "str",
                    "subnet_id": "str?",
                    "vpc_id": "str?",
                    "instance_id": "str?",
                    "group_ids": ["str"],
                    "has_public_ip": "bool",
                }
            ],
            "vpcs": [{"id": "str", "cidr": "str", "tags": "tags"}],
            "subnets": [
                {
                    "id": "str",
                    "vpc_id": "str",
                    "cidr": "str",
                    "map_public_ip_on_launch": "bool",
                    "tags": "tags",
                }
            ],
            "route_tables": [
                {
                    "id": "str",
                    "vpc_id": "str",
                    "main": "bool",
                    "subnet_ids": ["str"],
                    "routes": [{"destination": "str?", "gateway_id": "str?", "state": "str?"}],
                }
            ],
            "internet_gateways": [{"id": "str", "vpc_ids": ["str"]}],
            "network_acls": [
                {
                    "id": "str",
                    "vpc_id": "str",
                    "is_default": "bool",
                    "subnet_ids": ["str"],
                    "entries": [
                        {
                            "rule_number": "int",
                            "action": "str",
                            "egress": "bool",
                            "cidr": "str?",
                            "protocol": "str",
                            "port_from": "int?",
                            "port_to": "int?",
                        }
                    ],
                }
            ],
        },
        "s3": {
            "account_public_access_block": {"value?": PUBLIC_ACCESS_BLOCK},
            "buckets": [
                {
                    "name": "str",
                    "arn": "str",
                    "tags": "tags",
                    "policy": "doc?",
                    "acl_grants": [{"grantee_type": "str", "grantee": "str?", "permission": "str"}],
                    "ownership": "str?",
                    "public_access_block": {"value?": PUBLIC_ACCESS_BLOCK},
                    "objects": [
                        {
                            "key": "str",
                            "size": "int",
                            "scanned": "bool",
                            "skip_reason": "str?",
                            "secrets": [SECRET],
                        }
                    ],
                    "objects_truncated": "bool",
                    "policy_is_public?": "bool?",
                }
            ],
        },
        "ssm": {
            "parameters": [{"name": "str", "arn": "str", "type": "str", "tags": "tags", "secrets": [SECRET]}],
            "managed_instances?": [{"instance_id": "str", "ping_status": "str"}],
        },
        "cloudtrail": {
            "trails": [
                {
                    "name": "str",
                    "arn": "str",
                    "home_region": "str?",
                    "multi_region": "bool",
                    "log_validation": "bool",
                    "logging": "bool?",
                    "s3_bucket": "str?",
                    "event_selectors": "doc?",
                    "tags": "tags",
                }
            ]
        },
    },
}

_JSON_SCALARS = (str, int, float, bool, type(None))


def _is_doc(value: Any) -> bool:
    if isinstance(value, dict):
        return all(isinstance(k, str) and _is_doc(v) for k, v in value.items())
    if isinstance(value, list):
        return all(_is_doc(v) for v in value)
    return isinstance(value, _JSON_SCALARS)


def _check_leaf(spec: str, value: Any, path: str, problems: list[str]) -> None:
    nullable = spec.endswith("?")
    base = spec.rstrip("?")
    if value is None:
        if not nullable:
            problems.append(f"{path}: must not be null")
        return
    ok = {
        "str": lambda v: isinstance(v, str),
        "bool": lambda v: isinstance(v, bool),
        "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "tags": lambda v: (
            isinstance(v, dict) and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())
        ),
        "doc": _is_doc,
    }[base](value)
    if not ok:
        problems.append(f"{path}: wrong type (expected {base})")


def _check(spec: Any, value: Any, path: str, problems: list[str]) -> None:
    if isinstance(spec, str):
        _check_leaf(spec, value, path, problems)
    elif isinstance(spec, list):
        if not isinstance(value, list):
            problems.append(f"{path}: expected a list")
            return
        for i, item in enumerate(value):
            _check(spec[0], item, f"{path}[{i}]", problems)
    elif isinstance(spec, dict):
        if not isinstance(value, dict):
            problems.append(f"{path}: expected an object")
            return
        allowed = {k.rstrip("?"): k for k in spec}
        for key in value:
            if key not in allowed:
                problems.append(f"{path}.{key}: field not on the allow-list")
        for name, spec_key in allowed.items():
            if name not in value:
                if not spec_key.endswith("?"):
                    problems.append(f"{path}.{name}: missing")
                continue
            sub = spec[spec_key]
            if spec_key.endswith("?") and value[name] is None:
                continue
            _check(sub, value[name], f"{path}.{name}", problems)


def validate(snapshot: Any) -> list[str]:
    """Return a list of problems (paths only, never values). Empty = valid."""
    problems: list[str] = []
    _check(SNAPSHOT, snapshot, "snapshot", problems)
    return problems


class SchemaError(ValueError):
    pass


def require_valid(snapshot: Any) -> None:
    problems = validate(snapshot)
    if problems:
        raise SchemaError("snapshot rejected by field allow-list:\n  " + "\n  ".join(problems[:50]))
