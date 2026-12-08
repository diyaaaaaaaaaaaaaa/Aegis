"""Milestone 5 commands (real AWS account). They run in the project lead's own
window, where the 1-hour role credentials live. Output is redacted (R17):
no account IDs, ARNs, key IDs or IPs, so it is safe to paste into chat.

  register-real               record the real account (hidden prompt; local file only)
  bootstrap-policies          write the console setup policies (local, git-ignored)
  summarize                   stdin (tofu output) -> redacted counts
  my-ip                       does the current public IP equal TF_VAR_allowed_cidr?
  check-account               console setup matches the generated policies (reader role)
  check <run_id>              IAM policy simulator -> Checked tiers (reader role)
  key-gate <run_id>           milestone 5 key gate (reader role + lab state)
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

from aegis.aws import bootstrap as bs
from aegis.aws.clients import LOCAL_TARGETS, Clients, TargetError, get_target
from aegis.evidence import ledger
from aegis.redact import redact, summarize_tofu
from aegis.safety import gate

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNS_DIR = BACKEND_DIR / "runs"
BOOTSTRAP_DIR = BACKEND_DIR / ".local" / "bootstrap"
EMULATOR_ACCOUNT = "123456789012"


def _say(text: str) -> None:
    print(redact(text))


def _real_clients() -> Clients:
    """Reader-role clients for the real target, OPA-gated, identity verified first."""
    target = get_target("real")
    g = gate.discovery_gate(target.name)
    if not g.allowed:
        raise TargetError("the safety policy allowed no read calls for the real target")
    c = Clients(target, opa_allowed=g.allowed)
    c.verify_identity()
    return c


def _snapshot(run_id: str) -> tuple[Path, dict]:
    run_dir = RUNS_DIR / run_id
    snap = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    if snap.get("target") != "real":
        raise TargetError("this command needs a run discovered from the real target")
    return run_dir, snap


# ---------------------------------------------------------------- setup


def cmd_register_real(args: argparse.Namespace) -> int:
    acct = getpass.getpass("AWS account ID (hidden): ").strip()
    if not (len(acct) == 12 and acct.isdigit()):
        print("not a 12-digit account ID; nothing written", file=sys.stderr)
        return 1
    if acct == EMULATOR_ACCOUNT:
        print("that is the emulator's account ID; nothing written", file=sys.stderr)
        return 1
    principals = [
        f"arn:aws:iam::{acct}:user/{bs.OPERATOR}",
        f"arn:aws:iam::{acct}:role/{bs.DEPLOYER}",
        f"arn:aws:iam::{acct}:role/{bs.READER}",
    ]
    LOCAL_TARGETS.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "targets": {
            "real": {
                "kind": "real",
                "account_id": acct,
                "region": args.region,
                "aegis_principals": principals,
            }
        }
    }
    LOCAL_TARGETS.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"registered target 'real' in {args.region} (account ID not shown); file is git-ignored")
    return 0


def cmd_bootstrap_policies(_: argparse.Namespace) -> int:
    try:
        acct = get_target("real").account_id or ""
    except TargetError as exc:
        print(exc, file=sys.stderr)
        return 1
    for p in bs.write(acct, BOOTSTRAP_DIR):
        print(f"  {p.name}")
    print(f"written to {BOOTSTRAP_DIR} (git-ignored); paste them in the console as the setup steps say")
    return 0


def cmd_summarize(_: argparse.Namespace) -> int:
    print(summarize_tofu(sys.stdin.read()))
    return 0


def cmd_my_ip(_: argparse.Namespace) -> int:
    from aegis.checks import key_gate as kg
    from aegis.checks import real_io

    allowed = os.environ.get("TF_VAR_allowed_cidr", "")
    c = kg.same_ip(real_io.public_ip(), allowed)
    print(f"public IP equals TF_VAR_allowed_cidr: {'yes' if c.passed else 'NO'}")
    return 0 if c.passed else 2


# ---------------------------------------------------------------- reader-role checks


def cmd_check_account(_: argparse.Namespace) -> int:
    from aegis.checks import account

    try:
        c = _real_clients()
        gaad: dict = {"UserDetailList": [], "RoleDetailList": []}
        for page in (
            c.get("iam").get_paginator("get_account_authorization_details").paginate(Filter=["User", "Role"])
        ):
            gaad["UserDetailList"] += page.get("UserDetailList", [])
            gaad["RoleDetailList"] += page.get("RoleDetailList", [])
        checks = account.compare(gaad, c.target.account_id or "")
    except TargetError as exc:
        print(f"check-account stopped: {exc}", file=sys.stderr)
        return 1
    passed = all(x.passed for x in checks)
    ledger.append(
        "account_check", {"target": "real", "passed": passed, "checks": [x.to_json() for x in checks]}
    )
    for x in checks:
        _say(f"  {'PASS' if x.passed else 'FAIL'} {x.id}: {x.rule}")
    _say(f"account setup: {'matches' if passed else 'DOES NOT MATCH'} the generated policies")
    return 0 if passed else 2


def cmd_check(args: argparse.Namespace) -> int:
    from aegis.checks import simulate as sim
    from aegis.graph.build import build

    try:
        run_dir, snap = _snapshot(args.run_id)
        c = _real_clients()
        results = sim.check_graph(build(snap), snap, c.get("iam"))
    except TargetError as exc:
        print(f"check stopped: {exc}", file=sys.stderr)
        return 1
    doc = sim.checks_document(args.run_id, "real", results)
    raw = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
    (run_dir / "checks.json").write_bytes(raw)
    ledger.append(
        "checks",
        {
            "run_id": args.run_id,
            "target": "real",
            "counts": doc["counts"],
            "checks_sha256": hashlib.sha256(raw).hexdigest(),
        },
        runs=[run_dir],
    )
    k = doc["counts"]
    _say(f"simulator: {k['checked']} of {k['steps']} attack steps Checked, {k['inferred']} stay Inferred")
    for r in results:
        if r.tier != sim.CHECKED:
            _say(f"  Inferred {r.edge[0]}: {'; '.join(r.notes) or 'not allowed by the simulator'}")
    print(f"written: runs/{args.run_id}/checks.json; ledger updated")
    return 0


def cmd_key_gate(args: argparse.Namespace) -> int:
    from aegis.checks import key_gate as kg
    from aegis.checks import real_io
    from aegis.discovery import secrets as sec

    try:
        run_dir, snap = _snapshot(args.run_id)
    except TargetError as exc:
        print(exc, file=sys.stderr)
        return 1
    checks: list[kg.GateCheck] = []

    def finish() -> int:
        res = kg.result(checks)
        ledger.append("key_gate", {"run_id": args.run_id, "target": "real", **res}, runs=[run_dir])
        for x in res["checks"]:
            _say(f"  {'PASS' if x['passed'] else 'FAIL'} {x['id']}: {x['rule']}")
        if res["passed"]:
            print("KEY GATE PASSED: the key may be planted (apply with plant_real_key=true, asked first)")
            return 0
        print("KEY GATE NOT PASSED: the key must NOT be planted. Ledger updated.")
        return 2

    # G0 first: if we're behind CGNAT nothing else matters (R15).
    pub = real_io.public_ip()
    checks.append(
        kg.g0_cgnat(getpass.getpass("Router WAN IP from your router's status page (hidden): "), pub)
    )
    if not checks[-1].passed:
        return finish()
    checks.append(kg.same_ip(pub, os.environ.get("TF_VAR_allowed_cidr", "")))

    outputs = real_io.tofu_outputs()
    bucket, region = outputs["data_bucket"], snap["region"]
    host = outputs.get("instance_public_ip")
    if host:
        print("G-inst: scanning all TCP ports of the lab instance from this PC (one connect per port)...")
        checks.append(kg.g_inst(snap, kg.tcp_scan(host)))
    else:
        checks.append(kg.GateCheck("G-inst", False, "instance public IP not available from the lab state"))
    checks.append(kg.g1_policy_verdicts(snap))

    ours = real_io.anonymous_status(bucket, "scripts/deploy.sh", region)
    print("G2: in AWS CloudShell (browser, any region), run this and type the 3-digit status it prints:")
    print("  [do not paste this line into chat]")
    print(
        f"  curl -s -o /dev/null -w '%{{http_code}}\\n' https://{bucket}.s3.{region}.amazonaws.com/scripts/deploy.sh"
    )
    try:
        cloudshell = int(input("CloudShell status code: ").strip())
    except ValueError:
        cloudshell = -1
    checks.append(kg.g2_reach(ours, cloudshell))

    try:
        c = _real_clients()
    except TargetError as exc:
        print(f"G3 needs the reader role in this window: {exc}", file=sys.stderr)
        return finish()
    users = snap["resources"]["iam"]["users"]
    leaked = next(u["arn"] for u in users if u["name"].endswith("-leaked-user"))
    param = next(p for p in snap["resources"]["ssm"]["parameters"] if p["name"].endswith("/app/db_password"))
    admins = [r["arn"] for r in snap["resources"]["iam"]["roles"] if r["name"].endswith("admin-role")]
    checks.append(kg.g3_simulator(c.get("iam"), leaked, param["arn"], pub, admins))

    key = outputs["leaked_key"]
    fp = real_io.leaked_key_fingerprint(
        key["access_key_id"],
        key["secret_access_key"],
        param["name"],
        region,
        sec.load_key(BACKEND_DIR / ".local" / "fingerprint.key"),
    )
    del key, outputs
    expected = (param.get("secrets") or [{}])[0].get("fingerprint")
    checks.append(kg.g4_fingerprint(fp, expected))
    return finish()


def add_parsers(sub: argparse._SubParsersAction) -> None:
    r = sub.add_parser("register-real", help="record the real account (hidden prompt; local, git-ignored)")
    r.add_argument("--region", default="ap-south-1")
    r.set_defaults(fn=cmd_register_real)
    sub.add_parser("bootstrap-policies", help="write console setup policies (local)").set_defaults(
        fn=cmd_bootstrap_policies
    )
    sub.add_parser("summarize", help="redacted summary of tofu output (stdin)").set_defaults(fn=cmd_summarize)
    sub.add_parser("my-ip", help="does the public IP equal TF_VAR_allowed_cidr?").set_defaults(fn=cmd_my_ip)
    sub.add_parser("check-account", help="console setup matches the generated policies").set_defaults(
        fn=cmd_check_account
    )
    c = sub.add_parser("check", help="IAM policy simulator -> Checked tiers (real run)")
    c.add_argument("run_id")
    c.set_defaults(fn=cmd_check)
    k = sub.add_parser("key-gate", help="milestone 5 key gate (must pass before the key is planted)")
    k.add_argument("run_id")
    k.set_defaults(fn=cmd_key_gate)
