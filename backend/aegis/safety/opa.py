"""Ask Open Policy Agent for decisions (decisions S2, S5).

One `opa eval` subprocess per batch of actions. Fails closed: if OPA is
missing, is not version OPA_VERSION, errors, times out, or returns anything
other than a complete decision for every action, every action and plan in the
batch is denied, with the reason.

Policy and data files come only from the repo's policy/ folder (plus the
git-ignored policy/local/ for real and replica targets).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

OPA_VERSION = "1.22.4"
QUERY = "data.aegis.safety.decision"
TIMEOUT_SECONDS = 10.0

BACKEND_DIR = Path(__file__).resolve().parents[2]
POLICY_DIR = BACKEND_DIR.parent / "policy"
LOCAL_EXE = BACKEND_DIR / ".local" / "bin" / ("opa.exe" if os.name == "nt" else "opa")


class OpaError(RuntimeError):
    pass


@dataclass
class Verdict:
    allow: bool
    reasons: list[str] = field(default_factory=list)
    basis: list[str] = field(default_factory=list)


@dataclass
class BatchDecision:
    actions: dict[str, Verdict]
    plans: dict[str, Verdict]
    conflicts: list[str] = field(default_factory=list)
    error: str | None = None  # set when the batch failed closed


def find_exe() -> Path:
    """AEGIS_OPA, else backend/.local/bin/opa(.exe), else `opa` on PATH (CI)."""
    env = os.environ.get("AEGIS_OPA")
    if env:
        return Path(env)
    if LOCAL_EXE.exists():
        return LOCAL_EXE
    found = shutil.which("opa")
    if found:
        return Path(found)
    raise OpaError("OPA not found (expected backend/.local/bin/opa.exe or opa on PATH)")


def policy_files(policy_dir: Path = POLICY_DIR) -> list[Path]:
    """The policy (not its tests) and every data file, committed and local."""
    files = [policy_dir / "aegis" / "safety.rego"]
    files += sorted((policy_dir / "data").glob("*.json"))
    files += sorted((policy_dir / "local").glob("*.json"))
    return files


_version_ok: dict[Path, bool] = {}


def check_version(exe: Path, timeout: float = TIMEOUT_SECONDS) -> None:
    if _version_ok.get(exe):
        return
    out = subprocess.run([str(exe), "version"], capture_output=True, text=True, timeout=timeout, check=False)
    m = re.search(r"^Version:\s*(\S+)", out.stdout, re.MULTILINE)
    if out.returncode != 0 or not m:
        raise OpaError("could not read the OPA version")
    if m.group(1) != OPA_VERSION:
        raise OpaError(f"OPA version {m.group(1)} is not the pinned {OPA_VERSION}")
    _version_ok[exe] = True


def _closed(action_ids: list[str], plan_ids: list[str], reason: str) -> BatchDecision:
    why = f"safety engine unavailable, so denied: {reason}"
    return BatchDecision(
        actions={i: Verdict(False, [why]) for i in action_ids},
        plans={p: Verdict(False, [why]) for p in plan_ids},
        error=reason,
    )


def _verdict(v: object) -> Verdict:
    if not isinstance(v, dict) or not isinstance(v.get("allow"), bool):
        raise OpaError("malformed decision")
    return Verdict(v["allow"], sorted(v.get("reasons") or []), sorted(v.get("basis") or []))


def evaluate(
    input_doc: dict,
    *,
    exe: Path | None = None,
    files: list[Path] | None = None,
    timeout: float = TIMEOUT_SECONDS,
) -> BatchDecision:
    actions = input_doc.get("actions") or []
    action_ids = [a.get("id") for a in actions]
    plan_ids = sorted({a["plan_id"] for a in actions if a.get("plan_id") and a.get("purpose") != "discover"})
    if len(set(action_ids)) != len(action_ids) or not all(isinstance(i, str) and i for i in action_ids):
        return _closed([str(i) for i in action_ids], plan_ids, "action IDs must be unique non-empty strings")
    try:
        exe = exe or find_exe()
        check_version(exe, timeout)
        cmd = [str(exe), "eval", "--fail", "-f", "json", "-I"]
        for f in files or policy_files():
            cmd += ["-d", str(f)]
        cmd.append(QUERY)
        out = subprocess.run(
            cmd, input=json.dumps(input_doc), capture_output=True, text=True, timeout=timeout, check=False
        )
        if out.returncode != 0:
            raise OpaError(f"opa eval exited {out.returncode}: {out.stderr.strip()[:300]}")
        value = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
        verdicts = {k: _verdict(v) for k, v in value["actions"].items()}
        plans = {k: _verdict(v) for k, v in value.get("plans", {}).items()}
        if set(verdicts) != set(action_ids):
            raise OpaError("OPA did not return a decision for every action")
        if not set(plan_ids) <= set(plans):
            raise OpaError("OPA did not return a decision for every plan")
        return BatchDecision(verdicts, plans, sorted(value.get("conflicts") or []))
    except (
        OpaError,
        OSError,
        subprocess.SubprocessError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
    ) as exc:
        return _closed(action_ids, plan_ids, str(exc) or type(exc).__name__)
