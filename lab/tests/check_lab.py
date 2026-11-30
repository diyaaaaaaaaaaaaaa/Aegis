"""Check that the Aegis lab was built correctly in the Moto emulator.

Usage (from the repo root, with Moto running on 127.0.0.1:5000):
    lab\\.venv\\Scripts\\python lab\\tests\\check_lab.py           # after apply
    lab\\.venv\\Scripts\\python lab\\tests\\check_lab.py --empty   # after destroy

Talks ONLY to the local emulator: the endpoint is fixed to localhost and
the credentials are Moto's dummy values.
"""

import argparse
import json
import sys

import boto3
from botocore.config import Config

# 127.0.0.1, not "localhost": on Windows "localhost" tries IPv6 first and
# Moto listens on IPv4 only, which made every request wait ~2 s.
ENDPOINT = "http://127.0.0.1:5000"
REGION = "ap-south-1"
PREFIX = "aegis-lab"

PATH_IDS = [
    "createnewpolicyversion",
    "attachuserpolicy",
    "putuserpolicy",
    "createaccesskey",
    "sts-assumerole",
    "updateassumerolepolicy",
    "lambda-passrole-invoke",
    "lambda-editexistingfunction",
    "ssm-sendcommand",
]

# Expected vulnerable action per path (in the start user's policy).
PATH_ACTION = {
    "createnewpolicyversion": "iam:CreatePolicyVersion",
    "attachuserpolicy": "iam:AttachUserPolicy",
    "putuserpolicy": "iam:PutUserPolicy",
    "createaccesskey": "iam:CreateAccessKey",
    "sts-assumerole": "sts:AssumeRole",
    "updateassumerolepolicy": "iam:UpdateAssumeRolePolicy",
    "lambda-passrole-invoke": "iam:PassRole",
    "lambda-editexistingfunction": "lambda:UpdateFunctionCode",
    "ssm-sendcommand": "ssm:SendCommand",
}


def client(service):
    return boto3.client(
        service,
        region_name=REGION,
        endpoint_url=ENDPOINT,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        config=Config(s3={"addressing_style": "path"}),
    )


iam, s3, ec2, lam, ssm, ct = (
    client(s) for s in ("iam", "s3", "ec2", "lambda", "ssm", "cloudtrail")
)

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail and not ok else ""))


def tags_of(tag_list):
    return {t["Key"]: t["Value"] for t in tag_list or []}


def actions_in(doc):
    if isinstance(doc, str):
        doc = json.loads(doc)
    acts = set()
    for st in doc.get("Statement", []):
        a = st.get("Action", [])
        acts.update([a] if isinstance(a, str) else a)
    return acts


def user_actions(user):
    acts = set()
    for pname in iam.list_user_policies(UserName=user)["PolicyNames"]:
        acts |= actions_in(iam.get_user_policy(UserName=user, PolicyName=pname)["PolicyDocument"])
    for att in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
        pol = iam.get_policy(PolicyArn=att["PolicyArn"])["Policy"]
        ver = iam.get_policy_version(PolicyArn=att["PolicyArn"], VersionId=pol["DefaultVersionId"])
        acts |= actions_in(ver["PolicyVersion"]["Document"])
    return acts


def lab_resources():
    """Names of everything with the lab prefix, per service."""
    found = {}
    found["iam_users"] = [u["UserName"] for u in iam.list_users()["Users"] if u["UserName"].startswith(PREFIX)]
    found["iam_roles"] = [r["RoleName"] for r in iam.list_roles()["Roles"] if r["RoleName"].startswith(PREFIX)]
    found["iam_policies"] = [
        p["PolicyName"] for p in iam.list_policies(Scope="Local")["Policies"] if p["PolicyName"].startswith(PREFIX)
    ]
    found["s3_buckets"] = [b["Name"] for b in s3.list_buckets().get("Buckets", []) if b["Name"].startswith(PREFIX)]
    found["ec2_instances"] = [
        i["InstanceId"]
        for r in ec2.describe_instances(Filters=[{"Name": "tag:aegis:lab", "Values": ["true"]}])["Reservations"]
        for i in r["Instances"]
        if i["State"]["Name"] != "terminated"
    ]
    found["vpcs"] = [v["VpcId"] for v in ec2.describe_vpcs(Filters=[{"Name": "tag:aegis:lab", "Values": ["true"]}])["Vpcs"]]
    found["lambda"] = [f["FunctionName"] for f in lam.list_functions()["Functions"] if f["FunctionName"].startswith(PREFIX)]
    found["ssm_params"] = [
        p["Name"] for p in ssm.describe_parameters()["Parameters"] if p["Name"].startswith(f"/{PREFIX}/")
    ]
    found["trails"] = [t["Name"] for t in ct.describe_trails()["trailList"] if t["Name"].startswith(PREFIX)]
    return found


def check_built():
    # 1. IAM paths: start user exists, tagged, holds the vulnerable action.
    for p in PATH_IDS:
        user = f"{PREFIX}-{p}-user"
        try:
            u = iam.get_user(UserName=user)["User"]
        except iam.exceptions.NoSuchEntityException:
            check(f"path {p}: start user exists", False, user)
            continue
        tags = tags_of(iam.list_user_tags(UserName=user)["Tags"])
        check(f"path {p}: start user tagged", tags.get("aegis:path") == p and tags.get("aegis:lab") == "true", str(tags))
        acts = user_actions(user)
        check(f"path {p}: has {PATH_ACTION[p]}", PATH_ACTION[p] in acts, str(sorted(acts)))

    # 2. Targets have admin rights.
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    attached = [a["PolicyArn"] for a in iam.list_attached_user_policies(UserName=f"{PREFIX}-admin-user")["AttachedPolicies"]]
    check("target admin user has AdministratorAccess", admin in attached)
    for role in ("admin-role", "locked-admin-role", "lambda-passable-admin-role", "ec2-privileged-role", "lambda-exec-role"):
        arns = [a["PolicyArn"] for a in iam.list_attached_role_policies(RoleName=f"{PREFIX}-{role}")["AttachedPolicies"]]
        check(f"role {role} has AdministratorAccess", admin in arns)

    # 3. Secrets planted in all 4 locations (values are random, so only check presence).
    fn = lam.get_function_configuration(FunctionName=f"{PREFIX}-app-fn")
    check("secret: Lambda env var DB_PASSWORD", bool(fn.get("Environment", {}).get("Variables", {}).get("DB_PASSWORD")))

    inst_id = lab_resources()["ec2_instances"]
    ok = False
    if inst_id:
        import base64

        ud = ec2.describe_instance_attribute(InstanceId=inst_id[0], Attribute="userData")["UserData"].get("Value", "")
        ok = "API_TOKEN=" in base64.b64decode(ud).decode(errors="replace")
    check("secret: EC2 user data API_TOKEN", ok)

    param = ssm.get_parameter(Name=f"/{PREFIX}/app/db_password")["Parameter"]
    check("secret: SSM parameter is plain String", param["Type"] == "String" and bool(param["Value"]))

    bucket = next((b for b in lab_resources()["s3_buckets"] if "-data-" in b), None)
    body = s3.get_object(Bucket=bucket, Key="scripts/deploy.sh")["Body"].read().decode() if bucket else ""
    check("secret: S3 object scripts/deploy.sh", "DB_PASSWORD=" in body)

    # 4. Public storage, restricted to our IP.
    pol = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"]) if bucket else {}
    st = (pol.get("Statement") or [{}])[0]
    check(
        "misconfig: bucket policy public but IP-restricted",
        st.get("Principal") in ("*", {"AWS": "*"}) and "aws:SourceIp" in json.dumps(st.get("Condition", {})),
        json.dumps(st),
    )

    # 5. Open network, restricted to our IP.
    sgs = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [f"{PREFIX}-wide-open-sg"]}])["SecurityGroups"]
    perms = sgs[0]["IpPermissions"] if sgs else []
    check(
        "misconfig: security group all ports from one /32",
        any(p.get("IpProtocol") == "-1" and any(r["CidrIp"].endswith("/32") for r in p.get("IpRanges", [])) for p in perms),
        json.dumps(perms),
    )

    # 6. Weak logging.
    trails = ct.describe_trails(trailNameList=[f"{PREFIX}-trail"])["trailList"]
    t = trails[0] if trails else {}
    check(
        "misconfig: trail single-region, no log validation",
        t.get("IsMultiRegionTrail") is False and t.get("LogFileValidationEnabled") is False,
        json.dumps(t, default=str),
    )


def check_empty():
    for kind, names in lab_resources().items():
        check(f"cleanup: no {kind} left", not names, ", ".join(names))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--empty", action="store_true", help="check that no lab resources remain")
    args = ap.parse_args()
    check_empty() if args.empty else check_built()
    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
