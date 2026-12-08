"""One-time account setup policies, generated from code (decisions R1, R5-R7).

The project lead creates, in the AWS console:
- IAM user aegis-operator (MFA device attached, one access key typed per
  session, never stored), allowed only to assume the two roles below;
- role aegis-deployer (for OpenTofu): AdministratorAccess plus an explicit
  Deny on AWS Organizations, Control Tower and account settings (joining
  Organizations would end the Free plan), and on changing the three Aegis
  identities themselves;
- role aegis-reader (for Aegis): exactly the IAM actions behind the guard's
  read calls, nothing else.
Both roles trust only aegis-operator, only with MFA, for at most 1 hour.

The documents contain the account ID, so they are written to the git-ignored
backend/.local/bootstrap/ and pasted into the console from there.
"""

from __future__ import annotations

import json
from pathlib import Path

from aegis.aws.guard import ALLOWED_CALLS

OPERATOR = "aegis-operator"
DEPLOYER = "aegis-deployer"
READER = "aegis-reader"
SESSION_SECONDS = 3600
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# API call -> IAM action, where the names differ. Verified 2026-12-01 against
# the AWS Service Authorization Reference (Amazon S3) and the S3 Control API
# reference. Every other guarded call uses the IAM action of the same name.
IAM_ACTION_FOR = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    ("s3", "HeadObject"): "s3:GetObject",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
}
# sts:GetCallerIdentity needs no permission (AWS always allows it).
NO_PERMISSION_NEEDED = {("sts", "GetCallerIdentity")}

DEPLOYER_DENY = ["organizations:*", "controltower:*", "account:*"]


def iam_action(service: str, operation: str) -> str:
    return IAM_ACTION_FOR.get((service, operation), f"{service}:{operation}")


def reader_actions() -> list[str]:
    return sorted({iam_action(s, o) for s, o in ALLOWED_CALLS if (s, o) not in NO_PERMISSION_NEEDED})


def _arn(account_id: str, kind: str, name: str) -> str:
    return f"arn:aws:iam::{account_id}:{kind}/{name}"


def _mfa_trust(account_id: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OnlyAegisOperatorWithMfa",
                "Effect": "Allow",
                "Principal": {"AWS": _arn(account_id, "user", OPERATOR)},
                "Action": "sts:AssumeRole",
                # Exactly AWS's documented pattern; the 1-hour limit comes from the
                # role's maximum session duration (set to SESSION_SECONDS).
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            }
        ],
    }


def documents(account_id: str) -> dict[str, dict]:
    if not (len(account_id) == 12 and account_id.isdigit()):
        raise ValueError("account_id must be a 12-digit AWS account ID")
    identities = [
        _arn(account_id, "user", OPERATOR),
        _arn(account_id, "role", DEPLOYER),
        _arn(account_id, "role", READER),
    ]
    return {
        "operator-user-policy.json": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    # No MFA condition here: the operator calls AssumeRole with its
                    # long-term key, and AWS doesn't put aws:MultiFactorAuthPresent in
                    # that context. MFA is enforced by the roles' trust policies, as in
                    # AWS's own example (IAM guide, "Secure API access with MFA").
                    "Sid": "AssumeOnlyTheTwoAegisRoles",
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": [_arn(account_id, "role", DEPLOYER), _arn(account_id, "role", READER)],
                }
            ],
        },
        "deployer-trust.json": _mfa_trust(account_id),
        "deployer-deny-policy.json": {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "KeepTheFreePlan", "Effect": "Deny", "Action": DEPLOYER_DENY, "Resource": "*"},
                {
                    "Sid": "NeverChangeAegisIdentities",
                    "Effect": "Deny",
                    "Action": "iam:*",
                    "Resource": identities,
                },
            ],
        },
        "reader-trust.json": _mfa_trust(account_id),
        "reader-policy.json": {
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "AegisReadOnlyCalls", "Effect": "Allow", "Action": reader_actions(), "Resource": "*"}
            ],
        },
    }


def write(account_id: str, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, doc in documents(account_id).items():
        p = out_dir / name
        p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        paths.append(p)
    return paths
