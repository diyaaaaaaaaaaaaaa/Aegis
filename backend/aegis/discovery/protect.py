"""Protection markers for snapshot runs.

A run folder may hold protected.json: a list of entries
  {"kind": "pin" | "evidence", "ref": str, "reason": str, "time": str}.
Retention never deletes a run with a non-empty list, or whose marker file
exists but can't be read (fail safe).

Milestone 4 (evidence ledger) must call protect(run, kind="evidence", ...)
for every run it references.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

MARKER = "protected.json"
KINDS = ("pin", "evidence")


class MarkerError(ValueError):
    pass


def _read(run_dir: Path) -> list[dict]:
    path = run_dir / MARKER
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise MarkerError(f"{path} is not a list")
    return data


def _write(run_dir: Path, entries: list[dict]) -> None:
    path = run_dir / MARKER
    if entries:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        tmp.replace(path)
    elif path.exists():
        path.unlink()


def entries(run_dir: Path) -> list[dict]:
    return _read(run_dir)


def is_protected(run_dir: Path) -> bool:
    """True if pinned or referenced. An unreadable marker counts as protected."""
    if not (run_dir / MARKER).exists():
        return False
    try:
        return bool(_read(run_dir))
    except OSError, ValueError:
        return True


def protect(run_dir: Path, kind: str, ref: str, reason: str = "") -> None:
    if kind not in KINDS:
        raise MarkerError(f"unknown protection kind {kind!r}")
    if not run_dir.is_dir():
        raise MarkerError(f"no such run: {run_dir.name}")
    current = _read(run_dir)
    if not any(e.get("kind") == kind and e.get("ref") == ref for e in current):
        current.append(
            {
                "kind": kind,
                "ref": ref,
                "reason": reason,
                "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
    _write(run_dir, current)


def pin(run_dir: Path, reason: str = "") -> None:
    protect(run_dir, "pin", ref="manual", reason=reason)


def unpin(run_dir: Path) -> None:
    """Removes pin entries only; evidence references stay."""
    _write(run_dir, [e for e in _read(run_dir) if e.get("kind") != "pin"])
