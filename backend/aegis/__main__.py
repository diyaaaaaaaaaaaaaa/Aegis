"""Aegis command line.

python -m aegis init-key
python -m aegis discover --target emulator [--endpoint http://127.0.0.1:5000]
python -m aegis pin <run_id> [--reason TEXT]
python -m aegis unpin <run_id>
python -m aegis save-fixture <run_id>
python -m aegis load <run_id> [--ns NAME]
python -m aegis stats [--ns NAME]
python -m aegis paths <run_id> [--sort importance|ease] [--limit N]
python -m aegis prove-plan <run_id> [--path N] [--target NAME]   (dry run, executes nothing)
python -m aegis init-ledger-key | verify-ledger | ledger-stats
python -m aegis stop [--reason TEXT] | resume [--reason TEXT]   (kill switch)
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from aegis.aws import guard
from aegis.aws.clients import TargetError, get_target
from aegis.discovery import collect, protect, retention, schema
from aegis.discovery import secrets as sec
from aegis.redact import redact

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
    from aegis.evidence import ledger
    from aegis.safety import gate

    try:
        target = get_target(args.target, args.endpoint)
        key = sec.load_key(KEY_PATH)
        ledger_key = ledger.load_key()
    except (TargetError, sec.KeyMissingError, ledger.LedgerError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    from aegis import cli_fixes

    cli_fixes.warn_if_active(target.name)
    if target.kind == "emulator-replica":
        # R6-7: an interrupted proof is recovered before the replica is read.
        from aegis import cli_proofs

        try:
            cli_proofs.preflight(cli_proofs.replica_env(key), allow_dirty=True)
        except Exception as exc:  # noqa: BLE001 - reported, nothing read
            print(f"discovery stopped: replica recovery failed: {exc}", file=sys.stderr)
            return 1
    run_id = new_run_id(RUNS_DIR)
    g = gate.discovery_gate(target.name)
    # The gate entry names the run but doesn't protect it: retention must still work.
    ledger.append("discovery_gate", g.ledger_data(run_id, target.name), key=ledger_key)
    if not g.allowed:
        print("discovery blocked by the safety policy; nothing was sent", file=sys.stderr)
        for d in g.denied[:3]:
            print(f"  {d['operation']}: {'; '.join(d['reasons'])}", file=sys.stderr)
        return 3
    print(f"safety policy: {len(g.allowed)} read calls allowed, {len(g.denied)} denied")
    deleted = retention.prune(RUNS_DIR)
    for old in deleted:
        print(f"retention: deleted old run {old}")
    if not deleted:
        print("retention: nothing deleted")
    try:
        snapshot = collect.collect(target, key, run_id, opa_allowed=g.allowed)
    except (TargetError, guard.GuardError) as exc:
        # Real target: wrong/long-term credentials, wrong account or role. Nothing else was sent.
        print(f"discovery stopped before reading anything: {exc}", file=sys.stderr)
        return 1
    path = write_snapshot(RUNS_DIR, snapshot)
    if target.kind == "real":
        print("identity: registered account, aegis-reader role (verified first)")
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


def _checks_for(run_dir: Path) -> dict | None:
    """Simulator results for a real run (checks.json), if `check` has been run."""
    p = run_dir / "checks.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def cmd_paths(args: argparse.Namespace) -> int:
    from aegis.paths import report

    run_dir = _run_dir(args.run_id)
    snapshot = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    schema.require_valid(snapshot)
    rep = report.build_report(snapshot, checks=_checks_for(run_dir))
    out = run_dir / "paths.json"
    out.write_text(json.dumps(rep, indent=2, sort_keys=True), encoding="utf-8")
    print(report.render(rep, sort=args.sort, limit=args.limit))
    print(f"report: {out}")
    return 0


def cmd_prove_plan(args: argparse.Namespace) -> int:
    """Dry run: build proof plans for a run's paths and ask OPA. Nothing is executed."""
    from aegis.evidence import ledger
    from aegis.graph.build import build
    from aegis.paths import score, search
    from aegis.safety import actions as sa
    from aegis.safety import plans as pl

    run_dir = _run_dir(args.run_id)
    snapshot = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    schema.require_valid(snapshot)
    try:
        ledger_key = ledger.load_key()
    except ledger.LedgerError as exc:
        print(exc, file=sys.stderr)
        return 1
    g = build(snapshot)
    checks = _checks_for(run_dir)
    if checks:
        from aegis.checks.simulate import apply_checks

        apply_checks(g, checks)
    ranked = score.rank(search.search(g).paths, "importance")
    if args.path is not None:
        if not 1 <= args.path <= len(ranked):
            print(f"--path must be between 1 and {len(ranked)}", file=sys.stderr)
            return 1
        ranked = [ranked[args.path - 1]]
    facts = sa.facts_from_snapshot(snapshot)
    catalog = pl.load_catalog()
    plans = [p for p in (pl.build_plan(path, g, facts, catalog) for path in ranked) if p]
    target = args.target or snapshot["target"]
    doc, _ = pl.evaluate(target, plans, facts)
    doc["run_id"] = args.run_id
    raw = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
    out = run_dir / "plans.json"
    out.write_bytes(raw)
    entry = ledger.append(
        "proof_plans", pl.ledger_summary(args.run_id, doc, raw), runs=[run_dir], key=ledger_key
    )

    def name(key: str) -> str:
        n = g.nodes.get(key)
        return (n.props.get("name") if n else None) or ("Account admin" if key.startswith("admin:") else key)

    c = doc["counts"]
    print(f"DRY RUN (nothing executed): run {args.run_id}, target {target}")
    if doc["opa_error"]:
        print(f"  safety engine unavailable, everything denied: {doc['opa_error']}")
    print(f"  plans allowed {c['plans_allowed']}/{c['plans']}", end="; ")
    print(f"actions allowed {c['actions_allowed']}, denied {c['actions_denied']}")
    for p in doc["plans"]:
        mark = "ALLOW" if p["allow"] else "DENY "
        print(f"  {mark} {name(p['start'])} -> {name(p['target'])} ({len(p['actions'])} actions)")
        for a in p["actions"]:
            if not a["allow"]:
                print(redact(f"         denied {a['operation']}: {'; '.join(a['reasons'])}"))
    print(f"plans: {out}")
    print(f"ledger entry {entry['seq']} written; run protected as evidence")
    return 0


def cmd_init_ledger_key(_: argparse.Namespace) -> int:
    from aegis.evidence import ledger

    try:
        kid = ledger.init_key()
    except ledger.LedgerError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"created ledger key (key ID {kid}) at {ledger.KEY_PATH}")
    print("keep it: without it, existing ledger entries can't be verified")
    return 0


def _log_kill_switch(state: str, reason: str) -> None:
    from aegis.evidence import ledger

    try:
        ledger.append("kill_switch", {"state": state, "reason": reason})
    except ledger.LedgerError as exc:
        print(f"warning: not recorded in the ledger ({exc})", file=sys.stderr)


def cmd_stop(args: argparse.Namespace) -> int:
    from aegis.safety import actions as sa

    sa.stop(args.reason)  # first, before anything that could fail
    print(f"kill switch ON ({sa.STOP_FILE}): discovery and proofs are denied; cleanup stays allowed")
    _log_kill_switch("on", args.reason)
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    from aegis.safety import actions as sa

    if sa.resume():
        print("kill switch OFF")
        _log_kill_switch("off", args.reason)
    else:
        print("kill switch was not on")
    return 0


def cmd_verify_ledger(_: argparse.Namespace) -> int:
    from aegis.evidence import ledger

    try:
        r = ledger.verify(runs_dir=RUNS_DIR)
    except ledger.LedgerError as exc:
        print(exc, file=sys.stderr)
        return 1
    if r.ok:
        print(f"ledger OK: {len(r.entries)} entries, chain and signatures valid")
        return 0
    print(f"ledger FAILED verification ({len(r.problems)} problems):", file=sys.stderr)
    for p in r.problems:
        print(f"  {p}", file=sys.stderr)
    return 2


def cmd_ledger_stats(_: argparse.Namespace) -> int:
    from aegis.evidence import ledger

    try:
        r = ledger.verify(runs_dir=RUNS_DIR)
    except ledger.LedgerError as exc:
        print(exc, file=sys.stderr)
        return 1
    if not r.ok:
        print("ledger failed verification; run verify-ledger", file=sys.stderr)
        return 2
    print(json.dumps(ledger.stats(r.entries), indent=2))
    return 0


def cmd_export_dashboard(args: argparse.Namespace) -> int:
    """Write the dashboard's data files from one emulator run (decision E3)."""
    from aegis import dashboard_export as dx
    from aegis.evidence import ledger

    run_dir = _run_dir(args.run_id)
    try:
        verify = ledger.verify(runs_dir=RUNS_DIR)
        rep = _run_dir(args.replica_run) if args.replica_run else None
        files = dx.build(run_dir, verify, dx.banned_phrases(), rep)
    except (ledger.LedgerError, dx.ExportError) as exc:
        print(exc, file=sys.stderr)
        return 1
    for p in dx.write(files, Path(args.out) if args.out else None):
        print(f"  {p.name}")
    print(f"dashboard data written for run {args.run_id}")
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
    pp = sub.add_parser(
        "prove-plan", help="dry run: build proof plans and check them with OPA (executes nothing)"
    )
    pp.add_argument("run_id")
    pp.add_argument("--path", type=int, default=None, help="only the path with this importance rank")
    pp.add_argument("--target", default=None, help="registered target to check against (default: the run's)")
    pp.set_defaults(fn=cmd_prove_plan)
    sub.add_parser("init-ledger-key", help="create the evidence ledger key").set_defaults(
        fn=cmd_init_ledger_key
    )
    sp = sub.add_parser("stop", help="kill switch ON: deny discovery and proofs (cleanup stays allowed)")
    sp.add_argument("--reason", default="")
    sp.set_defaults(fn=cmd_stop)
    rs = sub.add_parser("resume", help="kill switch OFF")
    rs.add_argument("--reason", default="")
    rs.set_defaults(fn=cmd_resume)
    sub.add_parser("verify-ledger", help="check the evidence ledger's chain and signatures").set_defaults(
        fn=cmd_verify_ledger
    )
    sub.add_parser("ledger-stats", help="ledger counts and blocked-action rate").set_defaults(
        fn=cmd_ledger_stats
    )
    ex = sub.add_parser("export-dashboard", help="write the local dashboard's data from an emulator run")
    ex.add_argument("run_id")
    ex.add_argument("--out", help="output folder (default: dashboard/public/data)")
    ex.add_argument(
        "--replica-run", help="add the red-blue loop (proofs, detection, fixes) from a replica run"
    )
    ex.set_defaults(fn=cmd_export_dashboard)
    from aegis import cli_blue, cli_fixes, cli_leftovers, cli_proofs, cli_real

    cli_real.add_parsers(sub)
    cli_proofs.add_parsers(sub)
    cli_blue.add_parsers(sub)
    cli_fixes.add_parsers(sub)
    cli_leftovers.add_parsers(sub)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
