"""Data for the local dashboard (decisions E3, E9, E11).

Writes four small JSON files from one run:

  run.json      run metadata and resource counts (keeps `target` for the
                record; the dashboard does not display it)
  paths.json    ranked attack paths and exposures (paths/report.py)
  plans.json    dry-run proof plans with OPA's decisions; params dropped
  ledger.json   ledger verified yes/no and counts only, never entries
  loop.json     (with a replica run) fidelity, executed proofs, detection
                metrics and alerts, and the fix stages from the ledger

Emulator runs only for now. Everything goes through a field allow-list and
two scans before anything is written: privacy (no IPs, key IDs,
fingerprints, forbidden keys) and wording (no phrase from
dashboard/banned-phrases.json in any displayed value). If either scan finds
something, nothing is written.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from aegis.evidence import ledger
from aegis.paths import report

REPO_DIR = Path(__file__).resolve().parents[2]
BANNED_FILE = REPO_DIR / "dashboard" / "banned-phrases.json"
OUT_DIR = REPO_DIR / "dashboard" / "public" / "data"
EMULATOR_ACCOUNT = "123456789012"
REPLICA_ACCOUNT = "111122223333"

FINGERPRINT_RE = re.compile(r"hmac-sha256:[0-9a-f]{8,}")
# Kept for the internal record only; the dashboard never shows these fields.
RECORD_ONLY = {("run", "target")}

PLAN_FIELDS = ("plan_id", "path_id", "logical_path_id", "start", "target", "allow", "reasons", "notes")
ACTION_FIELDS = ("id", "purpose", "rule", "operation", "as", "resources", "undoes", "allow", "reasons")


class ExportError(ValueError):
    pass


def banned_phrases(path: Path | None = None) -> list[str]:
    return json.loads((path or BANNED_FILE).read_text(encoding="utf-8"))["phrases"]


def _phrase_re(phrases: list[str]) -> re.Pattern[str] | None:
    if not phrases:
        return None
    return re.compile(r"\b(?:" + "|".join(re.escape(p) for p in phrases) + r")\b", re.IGNORECASE)


def _strings(obj: Any, where: str):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{where}.{k}", k, None
            yield from _strings(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _strings(v, f"{where}[{i}]")
    elif isinstance(obj, str):
        yield where, None, obj


def scan(files: dict[str, Any], phrases: list[str]) -> list[str]:
    """Problems found; reports where, never the offending value."""
    banned = _phrase_re(phrases)
    problems = []
    for name, doc in files.items():
        for where, key, value in _strings(doc, name):
            if key is not None:
                if key in ledger.FORBIDDEN_KEYS:
                    problems.append(f"{where}: forbidden field")
                continue
            if ledger.IP_RE.search(value):
                problems.append(f"{where}: looks like an IP address")
            if ledger.KEY_ID_RE.search(value):
                problems.append(f"{where}: looks like an access key ID")
            if FINGERPRINT_RE.search(value):
                problems.append(f"{where}: looks like a fingerprint")
            if banned and tuple(where.split(".")) not in RECORD_ONLY and banned.search(value):
                problems.append(f"{where}: banned wording")
    return problems


def run_doc(snapshot: dict) -> dict:
    return {
        "run_id": snapshot["run_id"],
        "target": snapshot["target"],
        "account_id": snapshot["account_id"],
        "region": snapshot["region"],
        "started_at": snapshot["started_at"],
        "finished_at": snapshot["finished_at"],
        "status": snapshot["status"],
        "services": {s: bool(v.get("complete")) for s, v in sorted(snapshot["services"].items())},
        "resources": {
            s: {k: len(v) for k, v in sorted(r.items()) if isinstance(v, list)}
            for s, r in sorted(snapshot["resources"].items())
        },
    }


def paths_doc(snapshot: dict) -> dict:
    rep = report.build_report(snapshot)
    rep.pop("target", None)
    return rep


def plans_doc(plans: dict) -> dict:
    return {
        "executed": bool(plans.get("executed")),
        "kill_switch": bool(plans.get("kill_switch")),
        "opa_error": plans.get("opa_error"),
        "conflicts": list(plans.get("conflicts") or []),
        "counts": plans["counts"],
        "plans": [
            {k: p.get(k) for k in PLAN_FIELDS}
            | {"actions": [{k: a.get(k) for k in ACTION_FIELDS} for a in p["actions"]]}
            for p in plans["plans"]
        ],
    }


def ledger_doc(result: ledger.VerifyResult) -> dict:
    return {"verified": result.ok, "problems": len(result.problems), **ledger.stats(result.entries)}


STEP_FIELDS = ("operation", "purpose", "outcome", "checked", "detail")
PROOF_FIELDS = (
    "plan_id",
    "path_id",
    "logical_path_id",
    "rule",
    "actor",
    "demonstrated",
    "cleanup_verified",
    "notes",
)
ALERT_FIELDS = ("rule", "title", "technique", "severity", "caller", "event_time")
METRIC_FIELDS = (
    "proofs",
    "events",
    "alerts",
    "coverage",
    "per_proof",
    "false_alarms",
    "baseline_events",
    "time_to_detect_s",
    "cleanup_verified",
    "rules_version",
)
FIX_FIELDS = ("stage", "env", "fix_ids", "logical_path_id", "result")


def _read(path: Path) -> dict | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def loop_doc(replica_dir: Path, verify: ledger.VerifyResult) -> dict:
    snap = json.loads((replica_dir / "snapshot.json").read_text(encoding="utf-8"))
    if snap.get("target") != "emulator-replica" or snap.get("account_id") != REPLICA_ACCOUNT:
        raise ExportError("the replica run must come from the emulator-replica target")
    fid = _read(replica_dir / "fidelity.json") or {}
    proofs = (_read(replica_dir / "proofs.json") or {}).get("proofs", [])
    det = _read(replica_dir / "detection.json") or {}
    alerts = (_read(replica_dir / "alerts.json") or {}).get("alerts", [])
    fixes = [
        {k: e["data"].get(k) for k in FIX_FIELDS} | {"time": e["time"]}
        for e in verify.entries
        if e["kind"] == "fix"
    ]
    return {
        "replica_account_id": snap["account_id"],
        "replica_run_id": snap["run_id"],
        "fidelity": {k: fid.get(k) for k in ("matched", "lab_only", "replica_only", "pass_rate")},
        "proofs": [
            {k: p.get(k) for k in PROOF_FIELDS}
            | {
                "steps": [{k: st.get(k) for k in STEP_FIELDS} for st in p.get("steps", [])],
                "cleanup": [{k: st.get(k) for k in ("operation", "outcome")} for st in p.get("cleanup", [])],
            }
            for p in proofs
        ],
        "detection": {k: det.get(k) for k in METRIC_FIELDS} if det else None,
        "alerts": [{k: a.get(k) for k in ALERT_FIELDS} for a in alerts],
        "fixes": fixes,
    }


def build(
    run_dir: Path, verify: ledger.VerifyResult, phrases: list[str], replica_dir: Path | None = None
) -> dict[str, Any]:
    snapshot = json.loads((run_dir / "snapshot.json").read_text(encoding="utf-8"))
    if snapshot.get("target") != "emulator" or snapshot.get("account_id") != EMULATOR_ACCOUNT:
        raise ExportError("only emulator runs can be exported to the dashboard for now")
    plans_file = run_dir / "plans.json"
    if not plans_file.is_file():
        raise ExportError(f"no plans.json in this run: run 'python -m aegis prove-plan {run_dir.name}' first")
    files = {
        "run": run_doc(snapshot),
        "paths": paths_doc(snapshot),
        "plans": plans_doc(json.loads(plans_file.read_text(encoding="utf-8"))),
        "ledger": ledger_doc(verify),
    }
    if replica_dir is not None:
        files["loop"] = loop_doc(replica_dir, verify)
    problems = scan(files, phrases)
    if problems:
        raise ExportError("export refused, nothing written:\n  " + "\n  ".join(problems))
    return files


def write(files: dict[str, Any], out_dir: Path | None = None) -> list[Path]:
    out_dir = out_dir or OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    if "loop" not in files:
        (out_dir / "loop.json").unlink(missing_ok=True)  # no stale loop from an earlier export
    written = []
    for name, doc in files.items():
        p = out_dir / f"{name}.json"
        p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(p)
    return written
