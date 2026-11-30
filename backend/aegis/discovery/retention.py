"""Snapshot retention: keep the newest N runs plus every protected run.

Only folders whose name is a run ID (e.g. 20261130T101500Z) are ever
considered; anything else in backend/runs/ is left alone.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from aegis.discovery import protect

KEEP_NEWEST = 20
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z(?:-\d+)?$")


def run_dirs(runs_dir: Path) -> list[Path]:
    if not runs_dir.is_dir():
        return []
    return sorted(
        (p for p in runs_dir.iterdir() if p.is_dir() and RUN_ID_RE.match(p.name)), key=lambda p: p.name
    )


def plan_deletions(runs_dir: Path, keep: int = KEEP_NEWEST) -> list[Path]:
    runs = run_dirs(runs_dir)
    older = runs[:-keep] if keep > 0 else runs
    return [p for p in older if not protect.is_protected(p)]


def prune(runs_dir: Path, keep: int = KEEP_NEWEST) -> list[str]:
    """Delete unprotected runs beyond the newest `keep`. Returns deleted run IDs."""
    deleted = []
    for path in plan_deletions(runs_dir, keep):
        if protect.is_protected(path):  # re-check just before deleting
            continue
        shutil.rmtree(path)
        deleted.append(path.name)
    return deleted
