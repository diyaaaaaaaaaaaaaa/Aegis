"""Milestone 7 fix loop (decisions R7-4, R7-5, R7-8).

  fix-draft <run> --path N --env lab|replica      choose the fix for path N; write fixes.auto.tfvars.json
  fix-draft <run> --exposure N --env lab|replica  same, for an exposure finding
  fix-reset --env lab|replica                     remove fixes.auto.tfvars.json (end of every session)
  fix-verify <old-run> <new-run> --path N --env   after the reviewed apply: is the path gone?
  fix-verify ... --reprove                        replica only: the re-run proof must not be demonstrated

Aegis never applies a fix. The project lead reviews `tofu plan` and runs
`tofu apply` in their own window. The fixes file is git-ignored and is
auto-loaded by tofu, so it is reset at the end of every loop session.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aegis.evidence import ledger

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
RUNS_DIR = BACKEND_DIR / "runs"
CATALOG = REPO_DIR / "policy" / "data" / "fixes.json"
ENV_DIRS = {
    "lab": REPO_DIR / "lab" / "envs" / "emulator",
    "replica": REPO_DIR / "lab" / "envs" / "replica-emulator",
}
ENV_TARGET = {"lab": "emulator", "replica": "emulator-replica"}
FIXES_FILE = "fixes.auto.tfvars.json"


class FixError(RuntimeError):
    pass


def load_catalog(path: Path | None = None) -> list[dict]:
    return json.loads((path or CATALOG).read_text(encoding="utf-8"))["fix_catalog"]["fixes"]


def fixes_file(env: str, env_dirs: dict | None = None) -> Path:
    return (env_dirs or ENV_DIRS)[env] / FIXES_FILE


def active_fixes(env: str, env_dirs: dict | None = None) -> list[str]:
    p = fixes_file(env, env_dirs)
    return sorted(json.loads(p.read_text(encoding="utf-8")).get("fixes", [])) if p.exists() else []


def warn_if_active(target: str, env_dirs: dict | None = None) -> None:
    """R7-8: every lab-touching command says so when a fixes file is present."""
    env = {v: k for k, v in ENV_TARGET.items()}.get(target)
    if env and active_fixes(env, env_dirs):
        print(
            f"note: {FIXES_FILE} is present for the {env} ({', '.join(active_fixes(env, env_dirs))}); "
            f"run 'fix-reset --env {env}' at the end of the session",
            file=sys.stderr,
        )


def _report(run_id: str) -> tuple[dict, dict]:
    from aegis.paths import report

    snap = json.loads((RUNS_DIR / run_id / "snapshot.json").read_text(encoding="utf-8"))
    return snap, report.build_report(snap)


def _start_logical_id(snap: dict, start: dict) -> str | None:
    for kind in ("users", "roles"):
        for r in snap["resources"]["iam"].get(kind, []):
            if r["name"] == start["name"]:
                return (r.get("tags") or {}).get("aegis:logical-id")
    return None


def choose_fix(
    snap: dict, rep: dict, path: int | None, exposure: int | None, catalog: list[dict]
) -> tuple[dict, dict]:
    if path is not None:
        rows = sorted(rep["paths"], key=lambda p: p["rank_importance"])
        if not 1 <= path <= len(rows):
            raise FixError(f"--path must be between 1 and {len(rows)}")
        p = rows[path - 1]
        lid = _start_logical_id(snap, p["start"])
        for f in catalog:
            m = f["match"]
            if (lid and m.get("start_logical_id") == lid) or (
                m.get("start_kind") == "internet" and p["start"].get("label") == "Internet"
            ):
                return f, p
        raise FixError("no fix in the catalog for this path's start")
    rows = rep["exposures"]
    if exposure is None or not 1 <= exposure <= len(rows):
        raise FixError(f"--exposure must be between 1 and {len(rows)}")
    x = rows[exposure - 1]
    for f in catalog:
        if f["match"].get("exposure") == x["finding"]:
            return f, x
    raise FixError("no fix in the catalog for this exposure")


def cmd_fix_draft(args: argparse.Namespace) -> int:
    try:
        snap, rep = _report(args.run_id)
        if snap["target"] != ENV_TARGET[args.env]:
            raise FixError(f"run {args.run_id} is not from the {args.env}")
        fix, item = choose_fix(snap, rep, args.path, args.exposure, load_catalog())
    except (FixError, FileNotFoundError) as exc:
        print(f"fix-draft stopped: {exc}", file=sys.stderr)
        return 1
    current = active_fixes(args.env)
    new = sorted(set(current) | {fix["id"]})
    fixes_file(args.env).write_text(json.dumps({"fixes": new}, indent=2) + "\n", encoding="utf-8")
    ledger.append(
        "fix",
        {
            "stage": "drafted",
            "env": args.env,
            "fix_ids": new,
            "run_id": args.run_id,
            "logical_path_id": item.get("logical_path_id"),
            "result": fix["change"],
        },
    )
    print(f"drafted {fix['id']} for the {args.env}: {fix['change']}")
    print(f"expected: {fix['expected']}; check in the replica by: {fix['verify_in_replica']}")
    print(f"written: lab/envs/{ENV_DIRS[args.env].name}/{FIXES_FILE} (git-ignored)")
    print(
        f"next (your window): cd lab\\envs\\{ENV_DIRS[args.env].name}; "
        "tofu plan -> review; tofu apply (asked first)"
    )
    return 0


def cmd_fix_reset(args: argparse.Namespace) -> int:
    p = fixes_file(args.env)
    had = active_fixes(args.env)
    p.unlink(missing_ok=True)
    ledger.append(
        "fix",
        {
            "stage": "reset",
            "env": args.env,
            "fix_ids": had,
            "run_id": "",
            "logical_path_id": None,
            "result": "fixes file removed",
        },
    )
    print(
        f"{FIXES_FILE} removed for the {args.env}"
        + (f" (was: {', '.join(had)})" if had else " (none was present)")
    )
    return 0


def path_gone(old_rep: dict, new_rep: dict, rank: int) -> tuple[str | None, bool]:
    rows = sorted(old_rep["paths"], key=lambda p: p["rank_importance"])
    lid = rows[rank - 1]["logical_path_id"]
    return lid, lid not in {p["logical_path_id"] for p in new_rep["paths"]}


def reproof_verdict(proof: dict) -> tuple[bool, str]:
    """PASS only when the replica's permission check refused the attack.

    "Not demonstrated" alone is not enough: a step can also fail with an error
    (e.g. Moto answering HTTP 500) or be refused by a call the replica does not
    check accurately (R6-9). The deciding step is the first step, other than a
    read-only look-up, that did not succeed; it must be a permission-checked
    refusal. Anything else is inconclusive and fails.
    """
    if proof["demonstrated"]:
        return False, "re-proof still demonstrated"
    from aegis.proofs.executor import CONTINUE_AFTER  # read-only look-ups the chain may pass

    deciding = next(
        (s for s in proof.get("steps", []) if s["outcome"] != "ok" and s["operation"] not in CONTINUE_AFTER),
        None,
    )
    if deciding is None:
        return False, "re-proof inconclusive: no attack step was refused"
    op = deciding["operation"]
    if deciding["outcome"] != "refused":
        return False, f"re-proof inconclusive: {op} ended with outcome {deciding['outcome']}"
    if not deciding.get("checked", False):
        return False, f"re-proof inconclusive: {op} was not permission-checked by the replica"
    return True, f"re-proof refused by the replica ({op}, permission-checked)"


def cmd_fix_verify(args: argparse.Namespace) -> int:
    try:
        old_snap, old_rep = _report(args.old_run)
        new_snap, new_rep = _report(args.new_run)
        if old_snap["target"] != ENV_TARGET[args.env] or new_snap["target"] != ENV_TARGET[args.env]:
            raise FixError(f"both runs must be from the {args.env}")
        lid, gone = path_gone(old_rep, new_rep, args.path)
        if args.reprove:
            if args.env != "replica":
                raise FixError("--reprove is for the replica only")
            doc = json.loads((RUNS_DIR / args.old_run / "proofs.json").read_text(encoding="utf-8"))
            # The re-proof after the fix (prove --after-fix), never the original proof.
            latest = [p for p in doc.get("reproofs", []) if p["logical_path_id"] == lid]
            if not latest:
                raise FixError(
                    "no re-proof for this path (run 'prove ... --after-fix' after applying the fix)"
                )
            ok, result = reproof_verdict(latest[-1])
        else:
            ok, result = gone, "path gone after re-discovery" if gone else "path still present"
    except (FixError, FileNotFoundError, IndexError) as exc:
        print(f"fix-verify stopped: {exc}", file=sys.stderr)
        return 1
    ledger.append(
        "fix",
        {
            "stage": f"verified-{args.env}",
            "env": args.env,
            "fix_ids": active_fixes(args.env),
            "run_id": args.new_run,
            "logical_path_id": lid,
            "result": result,
        },
    )
    print(f"{'PASS' if ok else 'FAIL'}: {result} ({args.env})")
    return 0 if ok else 2


def add_parsers(sub: argparse._SubParsersAction) -> None:
    d = sub.add_parser("fix-draft", help="choose a fix for a path/exposure; write fixes.auto.tfvars.json")
    d.add_argument("run_id")
    g = d.add_mutually_exclusive_group(required=True)
    g.add_argument("--path", type=int)
    g.add_argument("--exposure", type=int)
    d.add_argument("--env", choices=["lab", "replica"], required=True)
    d.set_defaults(fn=cmd_fix_draft)
    r = sub.add_parser("fix-reset", help="remove fixes.auto.tfvars.json (end of every session)")
    r.add_argument("--env", choices=["lab", "replica"], required=True)
    r.set_defaults(fn=cmd_fix_reset)
    v = sub.add_parser("fix-verify", help="after the reviewed apply: is the path gone (or re-proof refused)?")
    v.add_argument("old_run")
    v.add_argument("new_run")
    v.add_argument("--path", type=int, required=True)
    v.add_argument("--env", choices=["lab", "replica"], required=True)
    v.add_argument("--reprove", action="store_true")
    v.set_defaults(fn=cmd_fix_verify)
