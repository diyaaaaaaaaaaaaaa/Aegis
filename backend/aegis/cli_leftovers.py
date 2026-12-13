"""Leftover check after `tofu destroy`, for any target, real AWS included (decision R5-L).

  leftovers --target <name>   discover the target (same OPA read-only gate, account pin
                              and ledger as `discover`), then check that nothing of the lab is left
  leftovers --run <run-id>    check an existing snapshot

lab/tests/check_lab.py checks the local emulator only (127.0.0.1). This command is
the check for every target, and it is strict everywhere: a leftover trail always
FAILS, because Moto's DeleteTrail-by-ARN gap (lab/README.md) does not exist in
real AWS. A service that could not be read fully also FAILS: an incomplete read
can't prove the account is empty.

Output: one line per check, a FAILED line per failed check, runs/<id>/leftovers.json
(git-ignored) and a ledger entry (counts and failed check names only, no resource names).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from aegis.evidence import ledger

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNS_DIR = BACKEND_DIR / "runs"
PREFIX = "aegis-lab"

# (check name, service, resource kind, how a lab resource is recognised). The first
# nine are the same as check_lab.py --empty; the last two are extra.
CHECKS = [
    ("no iam_users left", "iam", "users", "name"),
    ("no iam_roles left", "iam", "roles", "name"),
    ("no iam_policies left", "iam", "policies", "local_policy"),
    ("no s3_buckets left", "s3", "buckets", "name"),
    ("no ec2_instances left", "ec2", "instances", "running_tagged"),
    ("no vpcs left", "ec2", "vpcs", "tagged"),
    ("no lambda left", "lambda", "functions", "name"),
    ("no ssm_params left", "ssm", "parameters", "ssm_name"),
    ("no trails left", "cloudtrail", "trails", "name"),
    ("no iam_instance_profiles left", "iam", "instance_profiles", "name"),
    ("no security_groups left", "ec2", "security_groups", "name_or_tagged"),
]


def _tagged(r: dict) -> bool:
    return (r.get("tags") or {}).get("aegis:lab") == "true"


def _is_lab(r: dict, how: str) -> bool:
    name = str(r.get("name") or "")
    if how == "name":
        return name.startswith(PREFIX)
    if how == "local_policy":
        return not r.get("aws_managed") and name.startswith(PREFIX)
    if how == "ssm_name":
        return name.startswith(f"/{PREFIX}/")
    if how == "tagged":
        return _tagged(r)
    if how == "running_tagged":
        return _tagged(r) and r.get("state") != "terminated"
    if how == "name_or_tagged":
        return name.startswith(PREFIX) or _tagged(r)
    raise ValueError(how)


def find(snapshot: dict) -> list[dict]:
    """One result per check: name, ok, left (names or IDs), unreadable."""
    out = []
    for name, service, kind, how in CHECKS:
        st = snapshot.get("services", {}).get(service, {})
        if not st.get("complete"):
            out.append({"name": f"cleanup: {name}", "ok": False, "left": [], "unreadable": service})
            continue
        items = snapshot["resources"].get(service, {}).get(kind, [])
        left = sorted(str(r.get("name") or r.get("id")) for r in items if _is_lab(r, how))
        out.append({"name": f"cleanup: {name}", "ok": not left, "left": left, "unreadable": None})
    return out


def report(run_id: str) -> int:
    run_dir = RUNS_DIR / run_id
    snap = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    results = find(snap)
    for r in results:
        detail = f"could not read {r['unreadable']} fully" if r["unreadable"] else ", ".join(r["left"])
        print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['name']}" + ("" if r["ok"] else f": {detail}"))
    failed = [r["name"] for r in results if not r["ok"]]
    passed = len(results) - len(failed)
    print(f"\n{passed}/{len(results)} checks passed ({snap['target']})")
    for f in failed:
        print(f"FAILED: {f}")
    doc = {
        "run_id": run_id,
        "target": snap["target"],
        "passed": passed,
        "total": len(results),
        "failed": failed,
        "checks": results,
    }
    raw = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
    (run_dir / "leftovers.json").write_bytes(raw)
    ledger.append(
        "leftovers",
        {
            "run_id": run_id,
            "target": snap["target"],
            "passed": passed,
            "total": len(results),
            "failed": failed,
            "leftovers_sha256": hashlib.sha256(raw).hexdigest(),
        },
        runs=[run_dir],
    )
    print(f"results: runs/{run_id}/leftovers.json; ledger updated")
    return 0 if not failed else 1


def cmd_leftovers(args: argparse.Namespace) -> int:
    if args.run:
        run_id = args.run
    else:
        from aegis.__main__ import cmd_discover

        before = {p.name for p in RUNS_DIR.iterdir()} if RUNS_DIR.exists() else set()
        code = cmd_discover(argparse.Namespace(target=args.target, endpoint=args.endpoint))
        new = sorted({p.name for p in RUNS_DIR.iterdir()} - before)
        if code not in (0, 2) or not new:  # 2 = incomplete read: still checked, and it fails
            print("leftovers stopped: discovery did not produce a snapshot", file=sys.stderr)
            return 1
        run_id = new[-1]
    try:
        return report(run_id)
    except FileNotFoundError as exc:
        print(f"leftovers stopped: {exc}", file=sys.stderr)
        return 1


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("leftovers", help="after tofu destroy: check that no lab resource is left")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--target", help="discover this target first (read-only)")
    g.add_argument("--run", help="check an existing run's snapshot")
    p.add_argument("--endpoint")
    p.set_defaults(fn=cmd_leftovers)
