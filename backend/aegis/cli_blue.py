"""Milestone 7 commands: replica activity recording, events, detection (R7-1..R7-3, R7-9).

  recording start          reset and start the replica's recorder (session marker written)
  recording stop           stop, reset and delete the recording (end of session sweep)
  events <replica-run>     recording -> runs/<id>/events.json; the raw recording is ALWAYS deleted
  detect <replica-run>     rules over events -> alerts.json + detection.json; ledger entry

The replica Moto server must be started with MOTO_RECORDER_FILEPATH pointing
at backend/.local/recordings/moto_recording.jsonl (see lab/README.md).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from aegis.aws.clients import TargetError, get_target
from aegis.blue import detect, events
from aegis.discovery import secrets as sec
from aegis.evidence import ledger
from aegis.proofs import moto_admin

BACKEND_DIR = Path(__file__).resolve().parents[1]
RUNS_DIR = BACKEND_DIR / "runs"
REPLICA = "emulator-replica"


def _endpoint() -> str:
    return get_target(REPLICA).endpoint or ""


def _fp_key() -> bytes:
    return sec.load_key(BACKEND_DIR / ".local" / "fingerprint.key")


def _replica_snapshot(run_id: str) -> tuple[Path, dict]:
    run_dir = RUNS_DIR / run_id
    snap = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    if snap.get("target") != REPLICA:
        raise TargetError("this command needs a run discovered from the replica")
    return run_dir, snap


def cmd_recording(args: argparse.Namespace) -> int:
    ep = _endpoint()
    try:
        if args.action == "start":
            events.sweep_stale()
            moto_admin.recorder(ep, "stop-recording")
            moto_admin.recorder(ep, "reset-recording")
            events.RECORDINGS_DIR.mkdir(parents=True, exist_ok=True)
            events.SESSION_MARKER.write_text(
                json.dumps({"started_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}), encoding="utf-8"
            )
            moto_admin.recorder(ep, "start-recording")
            print("replica recording started (session open)")
        else:
            moto_admin.recorder(ep, "stop-recording")
            moto_admin.recorder(ep, "reset-recording")
            events.RECORDING.unlink(missing_ok=True)
            events.SESSION_MARKER.unlink(missing_ok=True)
            print("replica recording stopped, reset and deleted (session closed)")
    except moto_admin.AdminError as exc:
        print(f"recording {args.action} failed: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    try:
        run_dir, snap = _replica_snapshot(args.run_id)
        if not events.RECORDING.exists():
            raise FileNotFoundError(
                "no replica recording (is the replica started with MOTO_RECORDER_FILEPATH?)"
            )
        try:
            moto_admin.recorder(_endpoint(), "stop-recording")
        except moto_admin.AdminError:
            pass  # the file is still converted and deleted
        evs = events.convert(events.RECORDING, snap, _fp_key())  # deletes the raw file, even on failure
    except (TargetError, FileNotFoundError, ValueError) as exc:
        print(f"events stopped: {exc}", file=sys.stderr)
        return 1
    finally:
        events.SESSION_MARKER.unlink(missing_ok=True)
    (run_dir / "events.json").write_text(
        json.dumps({"run_id": args.run_id, "target": REPLICA, "events": evs}, indent=2), encoding="utf-8"
    )
    print(f"{len(evs)} events written to runs/{args.run_id}/events.json; raw recording deleted")
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    try:
        run_dir, _ = _replica_snapshot(args.run_id)
        evs = json.loads((run_dir / "events.json").read_text(encoding="utf-8"))["events"]
        proofs_file = run_dir / "proofs.json"
        proofs = json.loads(proofs_file.read_text(encoding="utf-8"))["proofs"] if proofs_file.exists() else []
        live_file = run_dir / "live-alerts.json"
        live = (
            {int(k): v for k, v in json.loads(live_file.read_text(encoding="utf-8")).items()}
            if live_file.exists()
            else {}
        )
    except (TargetError, FileNotFoundError, KeyError) as exc:
        print(f"detect stopped: {exc}", file=sys.stderr)
        return 1
    rules = detect.load_rules()
    alerts = detect.detect(evs, rules)
    m = detect.metrics(proofs, evs, alerts, live)
    (run_dir / "alerts.json").write_text(
        json.dumps({"rules_version": rules["version"], "alerts": alerts}, indent=2), encoding="utf-8"
    )
    raw = json.dumps(
        {"run_id": args.run_id, "target": REPLICA, "rules_version": rules["version"], **m},
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    (run_dir / "detection.json").write_bytes(raw)
    ttd = m["time_to_detect_s"]
    ledger.append(
        "detection",
        {
            "run_id": args.run_id,
            "target": REPLICA,
            "rules_version": rules["version"],
            "events": m["events"],
            "alerts": m["alerts"],
            "coverage": m["coverage"],
            "false_alarms": m["false_alarms"],
            "ttd_median_s": ttd["median"],
            "cleanup_verified": m["cleanup_verified"],
            "detection_sha256": hashlib.sha256(raw).hexdigest(),
        },
        runs=[run_dir],
    )
    print(f"events {m['events']}, alerts {m['alerts']}, proofs {m['proofs']}, coverage {m['coverage']}")
    print(
        f"false alarms {m['false_alarms']} (baseline events {m['baseline_events']}); "
        f"time to detect median {ttd['median']} s, max {ttd['max']} s ({ttd['samples']} samples)"
    )
    for p in m["per_proof"]:
        print(f"  {'DETECTED' if p['detected'] else 'missed  '} {p['rule']} ({p['plan_id']})")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    r = sub.add_parser("recording", help="start/stop the replica's activity recording")
    r.add_argument("action", choices=["start", "stop"])
    r.set_defaults(fn=cmd_recording)
    e = sub.add_parser("events", help="replica recording -> minimal events (raw file deleted)")
    e.add_argument("run_id")
    e.set_defaults(fn=cmd_events)
    d = sub.add_parser("detect", help="detection rules and blue metrics over a replica run's events")
    d.add_argument("run_id")
    d.set_defaults(fn=cmd_detect)
