"""Evidence ledger: append-only JSON lines, hash chain + HMAC (decisions S4, S15).

Each entry: seq, time, kind, data, prev (hash of the previous entry), hash
(sha256 of the canonical entry without hash/mac), key_id and mac
(HMAC-SHA256 of hash with the local ledger key).

verify() detects edited, deleted, inserted or reordered entries, a chain
rewritten without the key, and a wrong key. Known limit: removing the newest
entries leaves a shorter valid chain; verify() catches it only when a run's
evidence marker references a removed entry.

Data is allow-listed per kind and never holds values, condition values,
fingerprints or contents. Every run an entry references is protected from
retention with protect(run, "evidence", ref="ledger:<seq>").
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.discovery import protect

BACKEND_DIR = Path(__file__).resolve().parents[2]
LEDGER_PATH = BACKEND_DIR / "evidence" / "ledger.jsonl"
KEY_PATH = BACKEND_DIR / ".local" / "ledger.key"
KEY_BYTES = 32
GENESIS = "0" * 64

KINDS: dict[str, set[str]] = {
    "discovery_gate": {"run_id", "target", "kill_switch", "allowed", "denied", "opa_error"},
    "proof_plans": {"run_id", "target", "kill_switch", "opa_error", "counts", "plans_sha256", "plans"},
    "kill_switch": {"state", "reason"},
    "paths_report": {"run_id", "target", "counts", "report_sha256"},
    "key_gate": {"run_id", "target", "passed", "checks"},
    "checks": {"run_id", "target", "counts", "checks_sha256"},
    "account_check": {"target", "passed", "checks"},
    # Milestone 6 (decisions R6-4, R6-5, R6-7)
    "fidelity": {"lab_run", "replica_run", "target", "matched", "lab_only", "replica_only", "pass_rate"},
    "proof_run": {
        "run_id",
        "target",
        "plan_id",
        "logical_path_id",
        "rule",
        "demonstrated",
        "cleanup_verified",
        "checked_steps",
        "unchecked_steps",
        "differences",
        "proofs_sha256",
    },
    "proof_recovery": {"run_id", "target", "plan_id", "restored", "differences", "dirty"},
    # Milestone 7 (decisions R7-3, R7-5, R7-8)
    "detection": {
        "run_id",
        "target",
        "rules_version",
        "events",
        "alerts",
        "coverage",
        "false_alarms",
        "ttd_median_s",
        "cleanup_verified",
        "detection_sha256",
    },
    "fix": {"stage", "env", "fix_ids", "run_id", "logical_path_id", "result"},
    # After tofu destroy, any target (decision R5-L)
    "leftovers": {"run_id", "target", "passed", "total", "failed", "leftovers_sha256"},
}
FORBIDDEN_KEYS = {
    "value",
    "values",
    "fingerprint",
    "conditions",
    "source_cidrs",
    "content",
    "secret",
    "password",
}
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
KEY_ID_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")


class LedgerError(ValueError):
    pass


# ---------------------------------------------------------------- key


def init_key(path: Path | None = None) -> str:
    path = path or KEY_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise LedgerError(f"ledger key already exists at {path}") from exc
    with os.fdopen(fd, "wb") as f:
        f.write(secrets.token_bytes(KEY_BYTES))
    return key_id(load_key(path))


def load_key(path: Path | None = None) -> bytes:
    path = path or KEY_PATH
    if not path.exists():
        raise LedgerError(f"no ledger key at {path}; run 'python -m aegis init-ledger-key' first")
    data = path.read_bytes()
    if len(data) != KEY_BYTES:
        raise LedgerError(f"ledger key at {path} has the wrong length")
    return data


def key_id(key: bytes) -> str:
    return hashlib.sha256(b"aegis-ledger-key-id:" + key).hexdigest()[:16]


# ---------------------------------------------------------------- data checks


def _walk(obj: Any, where: str = "data"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{where}.{k}", k, v
            yield from _walk(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield f"{where}[{i}]", None, v
            yield from _walk(v, f"{where}[{i}]")


def check_data(kind: str, data: dict) -> None:
    if kind not in KINDS:
        raise LedgerError(f"unknown ledger entry kind {kind!r}")
    extra = set(data) - KINDS[kind]
    if extra:
        raise LedgerError(f"fields not allowed in {kind}: {sorted(extra)}")
    for where, k, v in _walk(data):
        if k is not None and k.lower() in FORBIDDEN_KEYS:
            raise LedgerError(f"forbidden field at {where}")
        if isinstance(v, str) and (IP_RE.search(v) or KEY_ID_RE.search(v)):
            raise LedgerError(f"value-like text at {where}")


# ---------------------------------------------------------------- entries


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _entry_hash(e: dict) -> str:
    body = {k: e[k] for k in ("seq", "time", "kind", "data", "prev", "key_id")}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _mac(key: bytes, h: str) -> str:
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()


def read_entries(path: Path | None = None) -> list[dict]:
    path = path or LEDGER_PATH
    if not path.exists():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise LedgerError(f"line {n} is not valid JSON") from exc
    return out


def append(
    kind: str,
    data: dict,
    *,
    runs: list[Path] = (),
    key: bytes | None = None,
    path: Path | None = None,
    now: datetime | None = None,
) -> dict:
    """Append one entry (after verifying the chain so far) and protect referenced runs."""
    path = path or LEDGER_PATH
    check_data(kind, data)
    key = key if key is not None else load_key()
    result = verify(path, key)
    if not result.ok:
        raise LedgerError("ledger failed verification; not appending: " + "; ".join(result.problems[:3]))
    last = result.entries[-1] if result.entries else None
    entry = {
        "seq": (last["seq"] + 1) if last else 1,
        "time": (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": kind,
        "data": data,
        "prev": last["hash"] if last else GENESIS,
        "key_id": key_id(key),
    }
    entry["hash"] = _entry_hash(entry)
    entry["mac"] = _mac(key, entry["hash"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    for run in runs:
        protect.protect(run, "evidence", ref=f"ledger:{entry['seq']}", reason=kind)
    return entry


@dataclass
class VerifyResult:
    ok: bool
    entries: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def verify(path: Path | None = None, key: bytes | None = None, runs_dir: Path | None = None) -> VerifyResult:
    path = path or LEDGER_PATH
    key = key if key is not None else load_key()
    problems: list[str] = []
    try:
        entries = read_entries(path)
    except LedgerError as exc:
        return VerifyResult(False, [], [str(exc)])
    prev, kid = GENESIS, key_id(key)
    for i, e in enumerate(entries, 1):
        try:
            if e["seq"] != i:
                problems.append(f"entry {i}: sequence is {e['seq']} (entries removed, added or reordered)")
            if e["prev"] != prev:
                problems.append(f"entry {i}: does not follow the previous entry")
            if _entry_hash(e) != e["hash"]:
                problems.append(f"entry {i}: content changed after it was written")
            if e["key_id"] != kid:
                problems.append(f"entry {i}: written with a different ledger key")
            elif not hmac.compare_digest(_mac(key, e["hash"]), e["mac"]):
                problems.append(f"entry {i}: signature does not match (rewritten without the key?)")
            prev = e["hash"]
        except KeyError, TypeError:
            problems.append(f"entry {i}: malformed")
    if runs_dir is not None and runs_dir.is_dir():
        last = len(entries)
        for run in sorted(p for p in runs_dir.iterdir() if p.is_dir()):
            try:
                marks = protect.entries(run)
            except OSError, ValueError:
                continue
            for m in marks:
                ref = str(m.get("ref", ""))
                if m.get("kind") == "evidence" and ref.startswith("ledger:"):
                    seq = int(ref.split(":", 1)[1]) if ref.split(":", 1)[1].isdigit() else 0
                    if seq > last:
                        problems.append(
                            f"run {run.name} references ledger entry {seq}, but the ledger ends at {last}"
                        )
    return VerifyResult(not problems, entries, problems)


def stats(entries: list[dict]) -> dict:
    """Counts per kind and the blocked-action rate (a v1 metric)."""
    kinds: dict[str, int] = {}
    allowed = denied = 0
    for e in entries:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        d = e["data"]
        if e["kind"] == "discovery_gate":
            allowed += len(d.get("allowed", []))
            denied += len(d.get("denied", []))
        elif e["kind"] == "proof_plans":
            c = d.get("counts", {})
            allowed += c.get("actions_allowed", 0)
            denied += c.get("actions_denied", 0)
    total = allowed + denied
    return {
        "entries": len(entries),
        "by_kind": kinds,
        "actions_allowed": allowed,
        "actions_denied": denied,
        "blocked_action_rate": round(denied / total, 4) if total else None,
    }
