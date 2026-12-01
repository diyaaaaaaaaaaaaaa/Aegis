"""Discovery gate (decision S3): ask OPA once per run about every read call.

The code allow-list (aws/guard.py) stays in front; this is the second layer.
Only calls OPA allows are passed to the clients; if OPA is unavailable or the
kill switch is on, nothing is allowed and discovery doesn't start.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from aegis.aws.guard import ALLOWED_CALLS
from aegis.safety import actions as sa


@dataclass
class GateResult:
    allowed: frozenset[str]
    denied: list[dict] = field(default_factory=list)  # [{operation, reasons}]
    kill_switch: bool = False
    opa_error: str | None = None

    def ledger_data(self, run_id: str, target: str) -> dict:
        return {
            "run_id": run_id,
            "target": target,
            "kill_switch": self.kill_switch,
            "allowed": sorted(self.allowed),
            "denied": self.denied,
            "opa_error": self.opa_error,
        }


def read_calls() -> list[str]:
    return sorted(f"{s}:{o}" for s, o in ALLOWED_CALLS)


def discovery_gate(target: str, stop_file: Path | None = None, **opa_kw) -> GateResult:
    acts = [sa.Action(id=f"read:{c}", purpose="discover", operation=c) for c in read_calls()]
    d = sa.decide(target, acts, stop_file=stop_file, **opa_kw)
    allowed = frozenset(a.operation for a in acts if d.actions[a.id].allow)
    denied = [
        {"operation": a.operation, "reasons": d.actions[a.id].reasons}
        for a in acts
        if not d.actions[a.id].allow
    ]
    return GateResult(allowed, denied, sa.kill_switch_on(stop_file), d.error)
