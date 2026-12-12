"""Milestone 6 commands: replica fidelity and executed proofs (decisions R6-1..R6-9).

  fidelity <lab-run> <replica-run>   logical paths found in both (strict, R6-4)
  prove <replica-run> --path N       execute one OPA-allowed plan in the replica (asked first)
  proof-recover                      finish an interrupted proof (also runs automatically)

Every command that touches the replica first recovers an unfinished proof
journal and refuses to work on a replica marked dirty (R6-7).
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from botocore.config import Config

from aegis.aws import guard
from aegis.aws.clients import Clients, TargetError, _isolated_session, get_target
from aegis.discovery import secrets as sec
from aegis.evidence import ledger
from aegis.proofs import executor as ex
from aegis.proofs import journal, moto_admin, require_execution_target

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNS_DIR = BACKEND_DIR / "runs"
REPO_DIR = BACKEND_DIR.parent
REPLICA = "emulator-replica"
REPLICA_ENV_DIR = REPO_DIR / "lab" / "envs" / "replica-emulator"
PROOF_SERVICES = frozenset({"iam", "sts", "lambda", "ssm", "s3"})


class CommandError(RuntimeError):
    pass


# ---------------------------------------------------------------- environment for the real replica


def pinned_client(endpoint: str, region: str, service: str, creds: tuple | None) -> Any:
    """A client for proof or cleanup calls: replica endpoint only, isolated from machine settings."""
    if service not in PROOF_SERVICES:
        raise guard.GuardError(f"blocked: service {service} is not used by proofs")
    session = _isolated_session(tuple(creds) if creds else None)  # type: ignore[arg-type]

    client = session.client(
        service,
        region_name=region,
        endpoint_url=endpoint,
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}, inject_host_prefix=False),
    )
    netloc = endpoint.split("://", 1)[1]

    def pin(request: Any, **_: Any) -> None:
        if request.url.split("://", 1)[-1].split("/", 1)[0] != netloc:
            raise guard.GuardError("blocked: proof request is not addressed to the replica endpoint")

    client.meta.events.register_first("before-sign", pin)
    return client


def replica_env(fp_key: bytes) -> ex.Env:
    from aegis.safety import gate

    target = get_target(REPLICA)
    require_execution_target(target)
    endpoint = target.endpoint or ""
    g = gate.discovery_gate(target.name)
    if not g.allowed:
        raise CommandError("the safety policy allowed no read calls for the replica")
    zip_path = REPLICA_ENV_DIR / ".build" / "lambda_handler.zip"
    return ex.Env(
        read_clients=Clients(target, opa_allowed=g.allowed),
        client=lambda service, creds: pinned_client(endpoint, target.region, service, creds),
        set_checks=lambda on: moto_admin.set_checks(endpoint, on),
        checks_off=lambda: moto_admin.checks_off_confirmed(endpoint),
        fp_key=fp_key,
        restore_zip=zip_path.read_bytes() if zip_path.exists() else None,
    )


def _fp_key() -> bytes:
    return sec.load_key(BACKEND_DIR / ".local" / "fingerprint.key")


def preflight(env: ex.Env, allow_dirty: bool = False) -> None:
    """R6-7: recover an unfinished proof first; refuse a dirty replica. R7-9: delete a stale recording."""
    from aegis.blue import events as bevents

    if bevents.sweep_stale():
        print("deleted a replica recording left over from an interrupted session")
    rec = ex.recover(env)
    if rec is not None:
        dirty = bool(rec["differences"])
        ledger.append(
            "proof_recovery",
            {
                "run_id": rec["run_id"],
                "target": REPLICA,
                "plan_id": rec["plan_id"],
                "restored": [f"{s['operation']}: {s['outcome']}" for s in rec["restored"]],
                "differences": rec["differences"],
                "dirty": dirty,
            },
        )
        verdict = "replica DIRTY" if dirty else "replica clean"
        print(f"recovered an interrupted proof ({rec['plan_id']}): {verdict}")
    if not allow_dirty and journal.is_dirty(env.journal_dir):
        raise CommandError(
            "the replica is marked dirty: rebuild it (destroy + apply), "
            "then run 'proof-recover --clear-dirty'"
        )


# ---------------------------------------------------------------- fidelity


def _logical_paths(run_dir: Path) -> dict[str, dict]:
    from aegis.paths import report

    snap = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    rep = report.build_report(snap)
    return {p["logical_path_id"]: p for p in rep["paths"] if p["logical_path_id"]}, snap


def fidelity_doc(lab_dir: Path, rep_dir: Path) -> dict:
    lab, lab_snap = _logical_paths(lab_dir)
    rep, rep_snap = _logical_paths(rep_dir)
    if lab_snap["target"] != "emulator" or rep_snap["target"] != REPLICA:
        raise CommandError("fidelity compares an emulator lab run with an emulator-replica run")
    matched = sorted(set(lab) & set(rep))
    total = len(set(lab) | set(rep))
    return {
        "lab_run": lab_dir.name,
        "replica_run": rep_dir.name,
        "target": REPLICA,
        "matched": matched,
        "lab_only": sorted(set(lab) - set(rep)),
        "replica_only": sorted(set(rep) - set(lab)),
        "pass_rate": round(len(matched) / total, 4) if total else None,
    }


def cmd_fidelity(args: argparse.Namespace) -> int:
    try:
        env = replica_env(_fp_key())
        preflight(env)
        doc = fidelity_doc(RUNS_DIR / args.lab_run, RUNS_DIR / args.replica_run)
    except (CommandError, TargetError, moto_admin.AdminError, FileNotFoundError) as exc:
        print(f"fidelity stopped: {exc}", file=sys.stderr)
        return 1
    (RUNS_DIR / args.replica_run / "fidelity.json").write_text(
        json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8"
    )
    ledger.append("fidelity", doc, runs=[RUNS_DIR / args.replica_run])
    print(
        f"fidelity: {len(doc['matched'])} logical paths in both, {len(doc['lab_only'])} only in the lab, "
        f"{len(doc['replica_only'])} only in the replica (pass rate {doc['pass_rate']})"
    )
    return 0


# ---------------------------------------------------------------- prove


def _plan_for(run_dir: Path, snapshot: dict, rank: int) -> dict:
    from aegis.graph.build import build
    from aegis.paths import score, search
    from aegis.safety import actions as sa
    from aegis.safety import plans as pl

    g = build(snapshot)
    ranked = score.rank(search.search(g).paths, "importance")
    if not 1 <= rank <= len(ranked):
        raise CommandError(f"--path must be between 1 and {len(ranked)}")
    facts = sa.facts_from_snapshot(snapshot)
    plan = pl.build_plan(ranked[rank - 1], g, facts, pl.load_catalog())
    if plan is None:
        raise CommandError("this path has no catalog proof")
    doc, _ = pl.evaluate(REPLICA, [plan], facts)
    return doc["plans"][0]


def _actor_creds(start_arn: str, keys: dict) -> tuple[str, str]:
    name = start_arn.rsplit("/", 1)[-1]
    pid = "leaked" if name.endswith("-leaked-user") else name.removeprefix("aegis-lab-").removesuffix("-user")
    k = keys.get(pid)
    if not k:
        raise CommandError("no proof key for this path's start identity in the replica outputs")
    return (k["access_key_id"], k["secret_access_key"])


def cmd_prove(args: argparse.Namespace) -> int:
    from aegis.checks import real_io

    run_dir = RUNS_DIR / args.run_id
    try:
        snapshot = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
        target = get_target(REPLICA)
        if snapshot.get("target") != REPLICA or snapshot.get("account_id") != target.account_id:
            raise CommandError("prove needs a run discovered from the replica")
        env = replica_env(_fp_key())
        preflight(env)
        plan = _plan_for(run_dir, snapshot, args.path)
        fid = run_dir / "fidelity.json"
        if (
            not fid.exists()
            or plan["logical_path_id"] not in json.loads(fid.read_text(encoding="utf-8"))["matched"]
        ):
            raise CommandError(
                "strict fidelity: this path is not in both the lab and the replica (run 'fidelity' first)"
            )
        keys = real_io.tofu_outputs(REPLICA_ENV_DIR)["proof_keys"]
        creds = _actor_creds(plan["start"], keys)
        del keys
        from aegis.blue import detect as bdetect
        from aegis.blue import events as bevents
        from aegis.blue import watch

        run_proof = functools.partial(
            ex.execute, env, args.run_id, plan, snapshot, creds, target.endpoint or ""
        )

        if bevents.SESSION_MARKER.exists():
            result, live = watch.run_with_watcher(
                run_proof, bevents.RECORDING, snapshot, env.fp_key, bdetect.load_rules()
            )
            live_file = run_dir / "live-alerts.json"
            old = json.loads(live_file.read_text(encoding="utf-8")) if live_file.exists() else {}
            live_file.write_text(json.dumps(old | {str(k): v for k, v in live.items()}), encoding="utf-8")
        else:
            result = run_proof()
        del creds, run_proof  # the proof key leaves memory as soon as the proof is done
    except (
        CommandError,
        ex.ProofError,
        TargetError,
        moto_admin.AdminError,
        RuntimeError,
        FileNotFoundError,
    ) as exc:
        print(f"prove stopped: {exc}", file=sys.stderr)
        return 1
    out = run_dir / "proofs.json"
    docs = (
        json.loads(out.read_text(encoding="utf-8"))
        if out.exists()
        else {"run_id": args.run_id, "target": REPLICA, "proofs": [], "reproofs": []}
    )
    docs.setdefault("reproofs", [])
    # Before a fix: one result per plan (latest). After a fix (R7-5): kept separately, never
    # replacing the original proof, so the history shows both.
    key = "reproofs" if args.after_fix else "proofs"
    docs[key] = [p for p in docs[key] if p["plan_id"] != result.plan_id] + [result.to_json()]
    raw = json.dumps(docs, indent=2, sort_keys=True).encode("utf-8")
    out.write_bytes(raw)
    ledger.append(
        "proof_run",
        {
            "run_id": args.run_id,
            "target": REPLICA,
            "plan_id": result.plan_id,
            "logical_path_id": result.logical_path_id,
            "rule": result.rule,
            "demonstrated": result.demonstrated,
            "cleanup_verified": result.cleanup_verified,
            "checked_steps": sum(1 for s in result.steps if s.checked),
            "unchecked_steps": sum(1 for s in result.steps if not s.checked),
            "differences": result.differences,
            "proofs_sha256": hashlib.sha256(raw).hexdigest(),
        },
        runs=[run_dir],
    )
    for s in result.steps:
        how = (
            "not run"
            if s.outcome == "skipped"
            else ("checked" if s.checked else "not checked by the replica")
        )
        print(f"  {s.outcome.upper():8} {s.operation:28} {how}")
    print(
        f"{result.rule}: {'DEMONSTRATED' if result.demonstrated else 'not demonstrated'}; "
        f"cleanup {'verified' if result.cleanup_verified else 'NOT verified: replica marked dirty'}"
    )
    print(f"written: runs/{args.run_id}/proofs.json; ledger updated")
    return 0 if result.cleanup_verified else 2


def cmd_proof_recover(args: argparse.Namespace) -> int:
    try:
        env = replica_env(_fp_key())
        preflight(env, allow_dirty=True)
        if args.clear_dirty and journal.is_dirty():
            # Aegis can't prove a rebuild happened; the operator confirms it, and the ledger records that.
            env.checks_off()
            journal.clear_dirty()
            ledger.append(
                "proof_recovery",
                {
                    "run_id": "",
                    "target": REPLICA,
                    "plan_id": "",
                    "restored": ["dirty marker cleared by the operator after rebuilding the replica"],
                    "differences": [],
                    "dirty": False,
                },
            )
            print("dirty marker cleared (you confirmed the replica was rebuilt); ledger updated")
    except (CommandError, TargetError, moto_admin.AdminError) as exc:
        print(f"proof-recover stopped: {exc}", file=sys.stderr)
        return 1
    print(f"replica: {'DIRTY' if journal.is_dirty() else 'clean'}; no unfinished proof")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    f = sub.add_parser("fidelity", help="logical paths found in both the lab and the replica (R6-4)")
    f.add_argument("lab_run")
    f.add_argument("replica_run")
    f.set_defaults(fn=cmd_fidelity)
    p = sub.add_parser("prove", help="execute one OPA-allowed proof in the replica (asked first)")
    p.add_argument("run_id")
    p.add_argument("--path", type=int, required=True)
    p.add_argument("--after-fix", action="store_true", help="re-run after a fix; stored as a re-proof")
    p.set_defaults(fn=cmd_prove)
    r = sub.add_parser("proof-recover", help="finish an interrupted proof; --clear-dirty after rebuilding")
    r.add_argument("--clear-dirty", action="store_true")
    r.set_defaults(fn=cmd_proof_recover)
