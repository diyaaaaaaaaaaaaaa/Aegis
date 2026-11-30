"""Aegis command line.

python -m aegis init-key
python -m aegis discover --target emulator [--endpoint http://127.0.0.1:5000]
python -m aegis pin <run_id> [--reason TEXT]
python -m aegis unpin <run_id>
python -m aegis save-fixture <run_id>
python -m aegis load <run_id> [--ns NAME]
python -m aegis stats [--ns NAME]
python -m aegis paths <run_id> [--sort importance|ease] [--limit N]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from aegis.aws.clients import TargetError, get_target
from aegis.discovery import collect, protect, retention, schema
from aegis.discovery import secrets as sec

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNS_DIR = BACKEND_DIR / "runs"
KEY_PATH = BACKEND_DIR / ".local" / "fingerprint.key"
FIXTURE_PATH = BACKEND_DIR / "tests" / "fixtures" / "snapshot_lab.json"


class FixtureError(ValueError):
    pass


def new_run_id(runs_dir: Path) -> str:
    base = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_id, n = base, 1
    while (runs_dir / run_id).exists():
        run_id, n = f"{base}-{n}", n + 1
    return run_id


def write_snapshot(runs_dir: Path, snapshot: dict) -> Path:
    schema.require_valid(snapshot)
    run_dir = runs_dir / snapshot["run_id"]
    run_dir.mkdir(parents=True, exist_ok=False)
    path = run_dir / "snapshot.json"
    path.write_text(json.dumps(snapshot, indent=2, sort_keys=True), encoding="utf-8")
    return path


def save_fixture(snapshot_path: Path, fixture_path: Path) -> None:
    """Copy a snapshot into the test fixtures. Emulator snapshots only."""
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    if snapshot.get("target") != "emulator":
        raise FixtureError("only emulator snapshots can become test fixtures")
    schema.require_valid(snapshot)
    fixture_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(snapshot_path, fixture_path)


def _run_dir(run_id: str) -> Path:
    if not retention.RUN_ID_RE.match(run_id):
        raise SystemExit(f"not a run ID: {run_id}")
    path = RUNS_DIR / run_id
    if not path.is_dir():
        raise SystemExit(f"no such run: {run_id}")
    return path


def cmd_init_key(_: argparse.Namespace) -> int:
    try:
        kid = sec.init_key(KEY_PATH)
    except sec.KeyExistsError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"created fingerprint key (key ID {kid}) at {KEY_PATH}")
    print("keep it: if it is lost, fingerprints change and runs are marked 'key changed'")
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        target = get_target(args.target, args.endpoint)
        key = sec.load_key(KEY_PATH)
    except (TargetError, sec.KeyMissingError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    deleted = retention.prune(RUNS_DIR)
    for run_id in deleted:
        print(f"retention: deleted old run {run_id}")
    if not deleted:
        print("retention: nothing deleted")
    run_id = new_run_id(RUNS_DIR)
    snapshot = collect.collect(target, key, run_id)
    path = write_snapshot(RUNS_DIR, snapshot)
    print(f"run {run_id}: status {snapshot['status']}")
    for name, st in snapshot["services"].items():
        print(f"  {name:<11} {'complete' if st['complete'] else 'INCOMPLETE (' + str(st['error']) + ')'}")
    print(f"snapshot: {path}")
    return 0 if snapshot["status"] == "complete" else 2


def cmd_pin(args: argparse.Namespace) -> int:
    protect.pin(_run_dir(args.run_id), reason=args.reason)
    print(f"pinned {args.run_id}")
    return 0


def cmd_unpin(args: argparse.Namespace) -> int:
    protect.unpin(_run_dir(args.run_id))
    print(f"unpinned {args.run_id} (evidence references, if any, remain)")
    return 0


def cmd_save_fixture(args: argparse.Namespace) -> int:
    try:
        save_fixture(_run_dir(args.run_id) / "snapshot.json", FIXTURE_PATH)
    except (FixtureError, schema.SchemaError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"saved {args.run_id} as {FIXTURE_PATH}")
    return 0


def cmd_load(args: argparse.Namespace) -> int:
    from aegis.graph import load as graph_load
    from aegis.graph.build import build

    snapshot = json.loads((_run_dir(args.run_id) / "snapshot.json").read_text(encoding="utf-8"))
    schema.require_valid(snapshot)
    try:
        driver = graph_load.connect(args.uri)
    except graph_load.LoadError as exc:
        print(exc, file=sys.stderr)
        return 1
    try:
        plan = graph_load.load(driver, build(snapshot), snapshot, ns=args.ns)
    except graph_load.LoadError as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        driver.close()
    print(f"loaded run {plan.run_id} into namespace '{args.ns}': status {plan.status}")
    print(f"  nodes: {len(plan.upsert_nodes)} current, {len(plan.close_nodes)} closed")
    print(f"  arrows: {len(plan.upsert_edges)} current, {len(plan.close_edges)} closed")
    if plan.kept_incomplete:
        print(f"  kept (service incomplete, not closed): {len(plan.kept_incomplete)}")
    if plan.key_changed:
        print(f"  fingerprint key changed: {len(plan.kept_key_changed)} secret items kept open")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    from aegis.graph import load as graph_load

    try:
        driver = graph_load.connect(args.uri)
    except graph_load.LoadError as exc:
        print(exc, file=sys.stderr)
        return 1
    with driver, driver.session() as s:
        meta = s.run("MATCH (m:AegisMeta {ns: $ns}) RETURN m", ns=args.ns).single()
        if not meta:
            print(f"namespace '{args.ns}' is empty")
            return 0
        m = meta["m"]
        print(f"namespace '{args.ns}': last run {m['last_run_id']} ({m['last_status']})")
        for r in s.run(
            "MATCH (n:Aegis {ns: $ns}) RETURN n.label AS label, "
            "sum(CASE WHEN n.current THEN 1 ELSE 0 END) AS cur, "
            "sum(CASE WHEN n.current THEN 0 ELSE 1 END) AS closed ORDER BY label",
            ns=args.ns,
        ):
            print(f"  {r['label']:<16} current {r['cur']:>3}   closed {r['closed']:>3}")
        print("attack arrows (current):")
        for r in s.run(
            "MATCH (:Aegis {ns: $ns})-[e {attack: true, current: true}]->(:Aegis {ns: $ns}) "
            "RETURN type(e) AS t, count(e) AS n ORDER BY t",
            ns=args.ns,
        ):
            print(f"  {r['t']:<28} {r['n']}")
        starts = s.run(
            "MATCH (s:Aegis {ns: $ns, current: true}) WHERE s.start_kind IS NOT NULL "
            "OPTIONAL MATCH (s)-[e {attack: true, current: true}]->() "
            "RETURN s.start_kind AS kind, count(DISTINCT s) AS starts, "
            "count(DISTINCT CASE WHEN e IS NOT NULL THEN s END) AS with_arrows",
            ns=args.ns,
        ).data()
        for r in starts:
            print(
                f"start points ({r['kind']}): {r['starts']}, with outgoing attack arrows: {r['with_arrows']}"
            )
    return 0


def cmd_paths(args: argparse.Namespace) -> int:
    from aegis.paths import report

    run_dir = _run_dir(args.run_id)
    snapshot = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    schema.require_valid(snapshot)
    rep = report.build_report(snapshot)
    out = run_dir / "paths.json"
    out.write_text(json.dumps(rep, indent=2, sort_keys=True), encoding="utf-8")
    print(report.render(rep, sort=args.sort, limit=args.limit))
    print(f"report: {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aegis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-key", help="create the fingerprint key").set_defaults(fn=cmd_init_key)
    d = sub.add_parser("discover", help="read a target (read-only) and write a snapshot")
    d.add_argument("--target", required=True)
    d.add_argument("--endpoint")
    d.set_defaults(fn=cmd_discover)
    p = sub.add_parser("pin", help="protect a run from retention")
    p.add_argument("run_id")
    p.add_argument("--reason", default="")
    p.set_defaults(fn=cmd_pin)
    u = sub.add_parser("unpin", help="remove a manual pin")
    u.add_argument("run_id")
    u.set_defaults(fn=cmd_unpin)
    f = sub.add_parser("save-fixture", help="copy an emulator run into the test fixtures")
    f.add_argument("run_id")
    f.set_defaults(fn=cmd_save_fixture)
    ld = sub.add_parser("load", help="load a run into the local Neo4j graph (keeps history)")
    ld.add_argument("run_id")
    ld.add_argument("--uri", default="bolt://127.0.0.1:7687")
    ld.add_argument("--ns", default="aegis", help="graph namespace (tests use their own)")
    ld.set_defaults(fn=cmd_load)
    st = sub.add_parser("stats", help="counts from the local Neo4j graph")
    st.add_argument("--uri", default="bolt://127.0.0.1:7687")
    st.add_argument("--ns", default="aegis")
    st.set_defaults(fn=cmd_stats)
    pa = sub.add_parser("paths", help="find, score and rank attack paths for a run (writes paths.json)")
    pa.add_argument("run_id")
    pa.add_argument("--sort", choices=["importance", "ease"], default="importance")
    pa.add_argument("--limit", type=int, default=None)
    pa.set_defaults(fn=cmd_paths)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
