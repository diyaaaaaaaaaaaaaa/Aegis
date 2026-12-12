"""Live watcher (decision R7-2): polls the replica recording every 2 s during a
proof, converts new lines and runs the rules, and notes WHEN each alert was
first seen, so time-to-detect is measured, not assumed.

It only reads the recording (never deletes or changes it) and keeps nothing
but event indexes and seconds.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

from aegis.blue import detect, events

POLL_SECONDS = 2.0


class Watcher:
    def __init__(
        self, recording: Path, snapshot: dict, fp_key: bytes, rules: dict, poll: float = POLL_SECONDS
    ):
        self.recording, self.fp_key, self.rules, self.poll = recording, fp_key, rules, poll
        self.callers = events.caller_map(snapshot, fp_key)
        self.seen_lines = 0
        self.events_seen = 0
        self.first_alert_s: dict[int, float] = {}  # event index -> seconds from event to alert
        self._catch_up()  # lines already there (earlier proofs, baseline): counted, never timed
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> dict[int, float]:
        self._stop.set()
        self._thread.join(timeout=10)
        self.check_once()  # anything written since the last poll
        return dict(self.first_alert_s)

    def _catch_up(self) -> None:
        if not self.recording.exists():
            return
        lines = self.recording.read_text(encoding="utf-8").splitlines()
        for line in lines:
            if line.strip() and events.convert_line(json.loads(line), self.callers, self.fp_key):
                self.events_seen += 1
        self.seen_lines = len(lines)

    def _loop(self) -> None:
        while not self._stop.wait(self.poll):
            self.check_once()

    def check_once(self) -> None:
        if not self.recording.exists():
            return
        try:
            lines = self.recording.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        now = datetime.now(UTC)
        for n in range(self.seen_lines, len(lines)):
            line = lines[n]
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                lines = lines[:n]  # half-written line: read it again on the next poll
                break
            ev = events.convert_line(entry, self.callers, self.fp_key)
            if ev is None:
                continue
            idx = self.events_seen
            self.events_seen += 1
            if ev["time"] and any(detect.matches(r, ev) for r in self.rules["rules"]):
                t = datetime.strptime(ev["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                self.first_alert_s.setdefault(idx, max(0.0, (now - t).total_seconds()))
        self.seen_lines = len(lines)


def run_with_watcher(fn, recording: Path, snapshot: dict, fp_key: bytes, rules: dict):
    """Run fn() while watching; returns (fn's result, live alert seconds). The watcher stops in finally."""
    w = Watcher(recording, snapshot, fp_key, rules)
    w.start()
    try:
        result = fn()
    finally:
        live = w.stop()
    return result, live
