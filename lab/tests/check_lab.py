"""Check that the Aegis lab was built correctly in the Moto emulator.

Usage (from the repo root, with Moto running on 127.0.0.1:5000):
    lab\\.venv\\Scripts\\python lab\\tests\\check_lab.py           # after apply
    lab\\.venv\\Scripts\\python lab\\tests\\check_lab.py --empty   # after destroy

Add --fixes=<id>,<id> after applying fix switches (decision R7-4): each named
weakness must be gone and every other one still present.
Add --replica to check the replica instead (Moto on 127.0.0.1:5001,
account 111122223333, decision R6-1); it also checks the proof keys.

Every run prints the failed checks at the end and writes them to
lab/tests/results/check_lab-<env>-<mode>-<UTC time>.json (git-ignored), so a
failure can be diagnosed afterwards. Details are stored for failed checks only.

Talks ONLY to the local emulator: the endpoint is fixed to localhost and
the credentials are Moto's dummy values.
"""

import argparse
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.config import Config

# 127.0.0.1, not "localhost": on Windows "localhost" tries IPv6 first and
# Moto listens on IPv4 only, which made every request wait ~2 s.
REPLICA = "--replica" in sys.argv[1:]
ENDPOINT = "http://127.0.0.1:5001" if REPLICA else "http://127.0.0.1:5000"
ACCOUNT = "111122223333" if REPLICA else "123456789012"
FIXES: set[str] = set()  # set from --fixes in main()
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

results = []  # one dict per check: name, ok, detail (failed checks only), known_gap
RESULTS_DIR = Path(__file__).resolve().parent / "results"

# Moto 5.2.5 ignores DeleteTrail by ARN, which is how OpenTofu deletes the trail,
# so the trail survives `tofu destroy` in the emulator (verified in-process
# 2026-12-11). Real AWS accepts the ARN. The check still FAILS; this only names
# the cause. This script talks to 127.0.0.1 only, so the note can't apply to real AWS.
KNOWN_GAPS = {
    "cleanup: no trails left": (
        f"{PREFIX}-trail",
        (
            "moto-delete-trail-by-arn: Moto ignores DeleteTrail by ARN (real AWS accepts it); "
            "see lab/README.md 'Destroying it'"
        ),
    ),
}


def check(name, ok, detail=""):
    gap = None
    if not ok and name in KNOWN_GAPS and detail == KNOWN_GAPS[name][0]:
        gap = KNOWN_GAPS[name][1]
    results.append({"name": name, "ok": bool(ok), "detail": "" if ok else str(detail), "known_gap": gap})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail and not ok else ""))
    if gap:
        print(f"       known emulator gap: {gap}")


def write_results(mode):
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    RESULTS_DIR.mkdir(exist_ok=True)
    env = "replica" if REPLICA else "lab"
    out = RESULTS_DIR / f"check_lab-{env}-{mode}-{stamp}.json"
    doc = {
        "time": stamp,
        "env": env,
        "endpoint": ENDPOINT,
        "expected_account": ACCOUNT,
        "mode": mode,
        "fixes": sorted(FIXES),
        "passed": sum(r["ok"] for r in results),
        "total": len(results),
        "failed": [r["name"] for r in results if not r["ok"]],
        "checks": results,
    }
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return out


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
    # 0. Talking to the expected account (lab 123456789012, replica 111122223333).
    acct = client("sts").get_caller_identity()["Account"]
    check(f"account is {ACCOUNT}", acct == ACCOUNT, acct)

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
        if f"fix-{p}" in FIXES:
            check(f"path {p}: FIXED, {PATH_ACTION[p]} removed", PATH_ACTION[p] not in acts, str(sorted(acts)))
        else:
            check(f"path {p}: has {PATH_ACTION[p]}", PATH_ACTION[p] in acts, str(sorted(acts)))
        # Proof keys exist only in the replica (R6-3); the lab's start users have none.
        nkeys = len(iam.list_access_keys(UserName=user)["AccessKeyMetadata"])
        want = 1 if REPLICA else 0
        check(f"path {p}: {want} proof key(s)", nkeys == want, f"{nkeys} keys")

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

    # 3b. The one real, low-power key (values are compared, never printed).
    leaked = f"{PREFIX}-leaked-user"
    try:
        ltags = tags_of(iam.list_user_tags(UserName=leaked)["Tags"])
        keys = iam.list_access_keys(UserName=leaked)["AccessKeyMetadata"]
        pols = iam.list_user_policies(UserName=leaked)["PolicyNames"]
        attached = iam.list_attached_user_policies(UserName=leaked)["AttachedPolicies"]
    except iam.exceptions.NoSuchEntityException:
        ltags, keys, pols, attached = {}, [], [], []
    check("leaked user: exists, tagged aegis:role=leaked", ltags.get("aegis:role") == "leaked")
    check("leaked user: exactly 1 access key", len(keys) == 1, f"{len(keys)} keys")
    if "fix-leaked-user-secret-read" in FIXES:
        check("leaked user: FIXED, no permission left", not pols and not attached, str(pols))
    doc = iam.get_user_policy(UserName=leaked, PolicyName=pols[0])["PolicyDocument"] if pols else {}
    doc = json.loads(doc) if isinstance(doc, str) else doc
    stmts = doc.get("Statement", [])
    st0 = stmts[0] if stmts else {}
    check(
        "leaked user: only ssm:GetParameter, only from our IP",
        "fix-leaked-user-secret-read" in FIXES or
        len(pols) == 1
        and not attached
        and len(stmts) == 1
        and st0.get("Action") in ("ssm:GetParameter", ["ssm:GetParameter"])
        and "aws:SourceIp" in json.dumps(st0.get("Condition", {})),
        json.dumps(doc),
    )
    planted = dict(re.findall(r'^export (AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY)="([^"]+)"', body, re.M))
    check(
        "secret: S3 script holds the leaked user's key (both halves)",
        len(planted) == 2 and bool(keys) and planted.get("AWS_ACCESS_KEY_ID") == keys[0]["AccessKeyId"],
        "key lines missing or key ID does not match the user's key",  # no values printed
    )
    del planted

    # 3c. Importance tags (feed SSVC Mission Prevalence).
    admin_user_tags = tags_of(iam.list_user_tags(UserName=f"{PREFIX}-admin-user")["Tags"])
    check("importance: admin user is crown_jewel", admin_user_tags.get("aegis:importance") == "crown_jewel")
    for role in ("admin-role", "locked-admin-role", "lambda-passable-admin-role", "ec2-privileged-role", "lambda-exec-role"):
        rtags = tags_of(iam.list_role_tags(RoleName=f"{PREFIX}-{role}")["Tags"])
        check(f"importance: role {role} is crown_jewel", rtags.get("aegis:importance") == "crown_jewel")
    ptags = tags_of(
        ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=f"/{PREFIX}/app/db_password")["TagList"]
    )
    check("importance: db_password parameter is high", ptags.get("aegis:importance") == "high")
    try:
        btags = tags_of(s3.get_bucket_tagging(Bucket=bucket)["TagSet"]) if bucket else {}
    except s3.exceptions.ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchTagSet":
            raise
        print("[GAP ] importance: data bucket tags not stored by Moto (known emulator gap, not counted)")
    else:
        check("importance: data bucket is crown_jewel", btags.get("aegis:importance") == "crown_jewel")

    # 4. Public storage, restricted to our IP.
    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"]) if bucket else {}
    except s3.exceptions.ClientError:
        pol = {}
    st = (pol.get("Statement") or [{}])[0]
    if "fix-public-object" in FIXES:
        check("misconfig: FIXED, no bucket policy", not pol, json.dumps(st))
    else:
        check(
            "misconfig: bucket policy public but IP-restricted",
            st.get("Principal") in ("*", {"AWS": "*"}) and "aws:SourceIp" in json.dumps(st.get("Condition", {})),
            json.dumps(st),
        )

    # 5. Open network, restricted to our IP.
    sgs = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [f"{PREFIX}-wide-open-sg"]}])["SecurityGroups"]
    perms = sgs[0]["IpPermissions"] if sgs else []
    if "fix-open-security-group" in FIXES:
        check("misconfig: FIXED, no ingress rule", not perms, json.dumps(perms))
    else:
        check(
            "misconfig: security group all ports from one /32",
            any(
                p.get("IpProtocol") == "-1" and any(r["CidrIp"].endswith("/32") for r in p.get("IpRanges", []))
                for p in perms
            ),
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
    ap.add_argument("--replica", action="store_true", help="check the replica (127.0.0.1:5001) instead of the lab")
    ap.add_argument("--fixes", default="", help="comma-separated fix IDs applied (their weakness must be gone)")
    args = ap.parse_args()
    FIXES.update(f for f in args.fixes.split(",") if f)
    check_empty() if args.empty else check_built()
    passed = sum(r["ok"] for r in results)
    failed = [r for r in results if not r["ok"]]
    print(f"\n{passed}/{len(results)} checks passed")
    for r in failed:
        print(f"FAILED: {r['name']}" + (f" (known emulator gap {r['known_gap'].split(':')[0]})" if r["known_gap"] else ""))
    mode = "empty" if args.empty else ("fixes" if FIXES else "built")
    print(f"results: lab/tests/results/{write_results(mode).name}")
    sys.exit(0 if not failed else 1)


if __name__ == "__main__":
    main()
