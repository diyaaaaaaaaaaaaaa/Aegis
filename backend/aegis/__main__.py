"""Aegis command line.

python -m aegis init-key
python -m aegis discover --target emulator [--endpoint http://127.0.0.1:5000]
python -m aegis pin <run_id> [--reason TEXT]
python -m aegis unpin <run_id>
python -m aegis save-fixture <run_id>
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
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
