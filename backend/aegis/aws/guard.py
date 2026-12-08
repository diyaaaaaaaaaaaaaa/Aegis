"""Read-only guard: blocks every AWS call that is not on a fixed allow-list.

The allow-list is the 32 calls verified against Moto 5.2.5 on 2026-11-30,
plus 5 read-only calls added in milestone 5 (see docs/DECISIONS.md). Adding a call here
requires verifying it first and logging the decision.

The guard runs inside botocore, before the request is built, so a blocked
call never leaves the machine.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# (botocore service name, operation name)
ALLOWED_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("sts", "GetCallerIdentity"),
        ("iam", "GetAccountAuthorizationDetails"),
        ("iam", "ListPolicyTags"),
        ("iam", "ListAccessKeys"),
        ("lambda", "ListFunctions"),
        ("lambda", "ListTags"),
        ("ec2", "DescribeInstances"),
        ("ec2", "DescribeInstanceAttribute"),
        ("ec2", "DescribeSecurityGroups"),
        ("ec2", "DescribeNetworkInterfaces"),
        ("ec2", "DescribeVpcs"),
        ("ec2", "DescribeSubnets"),
        ("ec2", "DescribeRouteTables"),
        ("ec2", "DescribeInternetGateways"),
        ("ec2", "DescribeNetworkAcls"),
        ("s3", "ListBuckets"),
        ("s3", "GetBucketPolicy"),
        ("s3", "GetBucketAcl"),
        ("s3", "GetBucketOwnershipControls"),
        ("s3", "GetPublicAccessBlock"),
        ("s3", "GetBucketTagging"),
        ("s3", "ListObjectsV2"),
        ("s3", "HeadObject"),
        ("s3", "GetObject"),
        ("s3control", "GetPublicAccessBlock"),
        ("ssm", "DescribeParameters"),
        ("ssm", "GetParameter"),
        ("ssm", "ListTagsForResource"),
        ("cloudtrail", "DescribeTrails"),
        ("cloudtrail", "GetTrailStatus"),
        ("cloudtrail", "GetEventSelectors"),
        ("cloudtrail", "ListTags"),
        # Milestone 5 (decision R13): read-only, verified on real AWS in the first
        # real session before results are relied on (Moto lacks the first three).
        ("ssm", "DescribeInstanceInformation"),
        ("lambda", "ListFunctionUrlConfigs"),
        ("iam", "ListInstanceProfileTags"),
        ("s3", "GetBucketPolicyStatus"),
        ("iam", "SimulatePrincipalPolicy"),
    }
)


class GuardError(PermissionError):
    """Raised when a call is not allowed. The call is never sent."""


def _check_params(service: str, operation: str, params: Mapping[str, Any]) -> None:
    """Extra rules for allowed calls that could otherwise reveal too much."""
    if (service, operation) == ("ssm", "GetParameter") and params.get("WithDecryption", False):
        raise GuardError("ssm:GetParameter is only allowed with WithDecryption=False")
    if (service, operation) == ("ec2", "DescribeInstanceAttribute") and params.get("Attribute") != "userData":
        raise GuardError("ec2:DescribeInstanceAttribute is only allowed for Attribute=userData")


def check_call(service: str, operation: str, params: Mapping[str, Any]) -> None:
    if (service, operation) not in ALLOWED_CALLS:
        raise GuardError(f"blocked by read-only guard: {service}:{operation} is not on the allow-list")
    _check_params(service, operation, params)


def _before_parameter_build(params: Mapping[str, Any], model: Any, **_: Any) -> None:
    check_call(model.service_model.service_name, model.name, params)


def _before_call(model: Any, **_: Any) -> None:
    # Second line of defence: the operation is checked again just before sending.
    service, operation = model.service_model.service_name, model.name
    if (service, operation) not in ALLOWED_CALLS:
        raise GuardError(f"blocked by read-only guard: {service}:{operation} is not on the allow-list")


def install(client: Any) -> Any:
    """Attach the guard to a botocore/boto3 client and mark it as guarded."""
    client.meta.events.register_first("before-parameter-build", _before_parameter_build)
    client.meta.events.register_first("before-call", _before_call)
    client._aegis_guarded = True  # noqa: SLF001 - marker checked by tests and the collector
    return client
