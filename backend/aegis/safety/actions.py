"""Actions, the kill switch, and the trusted facts OPA checks against.

Trusted facts (decision S17) come only from Aegis's own discovery snapshot:
for each resource ARN, its account, region and tags. A plan's claims about
itself (Action.claims) are carried for display but never sent as facts, and
the policy never reads them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.safety import opa

BACKEND_DIR = Path(__file__).resolve().parents[2]
STOP_FILE = BACKEND_DIR / ".local" / "STOP"
PURPOSES = ("discover", "prove", "cleanup", "fix")


@dataclass
class Action:
    id: str
    purpose: str
    operation: str  # "service:Operation", e.g. "iam:CreateAccessKey"
    resources: list[str] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)
    plan_id: str | None = None
    rule: str | None = None
    undoes: str | None = None  # cleanup: the proof action it reverses
    claims: dict[str, Any] = field(default_factory=dict)  # what a plan says about itself: never trusted

    def to_input(self) -> dict:
        d = {
            "id": self.id,
            "purpose": self.purpose,
            "operation": self.operation,
            "resources": list(self.resources),
            "params": dict(self.params),
            "plan_id": self.plan_id,
            "rule": self.rule,
            "undoes": self.undoes,
        }
        if self.claims:
            d["claims"] = dict(self.claims)
        return d


# ---------------------------------------------------------------- kill switch (S11)


def kill_switch_on(stop_file: Path | None = None) -> bool:
    return (stop_file or STOP_FILE).exists()


def stop(reason: str = "", stop_file: Path | None = None) -> None:
    stop_file = stop_file or STOP_FILE
    stop_file.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    stop_file.write_text(f"{stamp} {reason}".strip() + "\n", encoding="utf-8")


def resume(stop_file: Path | None = None) -> bool:
    """Removes the STOP file; returns whether it existed."""
    stop_file = stop_file or STOP_FILE
    if stop_file.exists():
        stop_file.unlink()
        return True
    return False


# ---------------------------------------------------------------- trusted facts (S17)


def _arn_region(arn: str) -> str:
    parts = arn.split(":")
    return parts[3] if len(parts) > 4 else ""


def _arn_account(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def facts_from_snapshot(snapshot: dict) -> dict:
    """Account, region and tags per resource ARN, exactly as discovery saw them."""
    acct = snapshot.get("account_id") or ""
    region = snapshot["region"]
    res = snapshot["resources"]
    items: list[tuple[str, dict]] = []
    items += [(u["arn"], u["tags"]) for u in res["iam"]["users"]]
    items += [(r["arn"], r["tags"]) for r in res["iam"]["roles"]]
    items += [(p["arn"], p["tags"]) for p in res["iam"]["policies"] if not p["aws_managed"]]
    items += [(p["arn"], p.get("tags") or {}) for p in res["iam"]["instance_profiles"]]
    items += [(f["arn"], f["tags"]) for f in res["lambda"]["functions"]]
    items += [(i["arn"], i["tags"]) for i in res["ec2"]["instances"]]
    items += [(p["arn"], p["tags"]) for p in res["ssm"]["parameters"]]
    items += [(t["arn"], t["tags"]) for t in res["cloudtrail"]["trails"]]
    resources: dict[str, dict] = {}
    for arn, tags in items:
        resources[arn] = {
            "account": _arn_account(arn) or acct,
            "region": _arn_region(arn),
            "tags": {k: str(v) for k, v in (tags or {}).items()},
        }
    for b in res["s3"]["buckets"]:
        # Bucket ARNs carry no account or region: use the discovered account and region.
        resources[b["arn"]] = {"account": acct, "region": region, "tags": dict(b["tags"] or {})}
    return {"account": acct, "region": region, "resources": resources}


def build_input(
    target: str, actions: list[Action], facts: dict | None = None, stop_file: Path | None = None
) -> dict:
    return {
        "target": target,
        "kill_switch": kill_switch_on(stop_file),
        "facts": facts or {"account": "", "region": "", "resources": {}},
        "actions": [a.to_input() for a in actions],
    }


def decide(
    target: str, actions: list[Action], facts: dict | None = None, stop_file: Path | None = None, **opa_kw
) -> opa.BatchDecision:
    return opa.evaluate(build_input(target, actions, facts, stop_file), **opa_kw)
