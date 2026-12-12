"""Crash journal and dirty marker for executed proofs (decision R6-7).

in-progress.json is written before the first write of a proof and removed only
after cleanup has been verified. It holds the plan's allowed cleanup actions,
the pre-proof state and an intent/done line per write: no credentials, no key
IDs, no secret values. If the process dies, the next replica command finds it
and recovers first.

replica-dirty is written when the replica could not be verified back to its
pre-proof state; fidelity checks and proofs refuse to run while it exists.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROOFS_DIR = BACKEND_DIR / ".local" / "proofs"


class JournalError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dir(base: Path | None) -> Path:
    return base or PROOFS_DIR


def journal_path(base: Path | None = None) -> Path:
    return _dir(base) / "in-progress.json"


def dirty_path(base: Path | None = None) -> Path:
    return _dir(base) / "replica-dirty"


def _write_atomic(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def start(run_id: str, plan_id: str, endpoint: str, cleanups: list[dict], pre_state: dict, base=None) -> None:
    if journal_path(base).exists():
        raise JournalError("an unfinished proof journal exists: recover it first")
    _write_atomic(
        journal_path(base),
        {
            "run_id": run_id,
            "plan_id": plan_id,
            "endpoint": endpoint,
            "started_at": _now(),
            "cleanups": cleanups,
            "pre_state": pre_state,
            "writes": [],
        },
    )


def load(base: Path | None = None) -> dict | None:
    p = journal_path(base)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def mark(action_id: str, phase: str, base: Path | None = None) -> None:
    """phase: 'intent' (before a write) or 'done' (after it returned)."""
    doc = load(base)
    if doc is None:
        raise JournalError("no proof journal to update")
    doc["writes"].append({"action": action_id, "phase": phase, "at": _now()})
    _write_atomic(journal_path(base), doc)


def finish(base: Path | None = None) -> None:
    journal_path(base).unlink(missing_ok=True)


def mark_dirty(reason: str, base: Path | None = None) -> None:
    _write_atomic(dirty_path(base), {"since": _now(), "reason": reason})


def is_dirty(base: Path | None = None) -> dict | None:
    p = dirty_path(base)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def clear_dirty(base: Path | None = None) -> None:
    dirty_path(base).unlink(missing_ok=True)
