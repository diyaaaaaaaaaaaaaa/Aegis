"""Detection rules over replica events, and blue-side metrics (decisions R7-2, R7-3).

Matching is on what events keep: service, action, caller, kept parameters.
  "params": {name: value}      parameter equals value (compared as lower-case text)
  "self": true / false         the UserName parameter is / is not the caller
  "caller_is_lab_identity"     the caller is a lab identity (not Aegis, not unknown)

Metrics (per run):
  coverage          share of executed proofs with at least one alert for the
                    proof's actor (any of its rule's technique or the canary)
  time_to_detect    seconds from the event (X-Amz-Date) to when the live
                    watcher first saw the alert (2 s polling); second resolution
  false_alarms      alerts on events not made by a proof actor (Aegis's own
                    discovery and cleanup traffic is the baseline)
  cleanup_verified  share of proofs whose cleanup was read back as verified
"""

from __future__ import annotations

import json
import statistics
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parents[3] / "policy" / "detections" / "rules.json"
NOT_LAB = {"aegis", "unknown"}


def load_rules(path: Path | None = None) -> dict:
    return json.loads((path or RULES_PATH).read_text(encoding="utf-8"))


def _eq(a: object, b: object) -> bool:
    return str(a).lower() == str(b).lower()


def matches(rule: dict, ev: dict) -> bool:
    m = rule["match"]
    if ev["service"] != m["service"] or ev["action"] != m["action"]:
        return False
    for k, v in m.get("params", {}).items():
        if k not in ev["params"] or not _eq(ev["params"][k], v):
            return False
    if "self" in m and (ev["params"].get("UserName") == ev["caller"]) != m["self"]:
        return False
    return not (m.get("caller_is_lab_identity") and ev["caller"] in NOT_LAB)


def detect(events: list[dict], rules: dict) -> list[dict]:
    out = []
    for i, ev in enumerate(events):
        for r in rules["rules"]:
            if matches(r, ev):
                out.append(
                    {
                        "rule": r["id"],
                        "title": r["title"],
                        "technique": r["technique"],
                        "severity": r["severity"],
                        "event": i,
                        "event_time": ev["time"],
                        "caller": ev["caller"],
                    }
                )
    return out


def metrics(proofs: list[dict], events: list[dict], alerts: list[dict], live: dict[int, float]) -> dict:
    """proofs: proofs.json entries; live: event index -> seconds from event to first alert (watcher)."""
    actors = {p["actor"]: p for p in proofs if p.get("actor")}
    detected = []
    for p in proofs:
        hit = any(a["caller"] == p.get("actor") and a["technique"] in {p["rule"], "canary"} for a in alerts)
        detected.append({"plan_id": p["plan_id"], "rule": p["rule"], "detected": hit})
    false_alarms = [a for a in alerts if a["caller"] not in actors]
    ttd = sorted(live[a["event"]] for a in alerts if a["event"] in live and a["caller"] in actors)
    n = len(proofs)
    return {
        "proofs": n,
        "events": len(events),
        "alerts": len(alerts),
        "coverage": round(sum(d["detected"] for d in detected) / n, 4) if n else None,
        "per_proof": detected,
        "false_alarms": len(false_alarms),
        "baseline_events": sum(1 for e in events if e["caller"] not in actors),
        "time_to_detect_s": {
            "median": statistics.median(ttd) if ttd else None,
            "max": max(ttd) if ttd else None,
            "samples": len(ttd),
        },
        "cleanup_verified": round(sum(1 for p in proofs if p.get("cleanup_verified")) / n, 4) if n else None,
    }
