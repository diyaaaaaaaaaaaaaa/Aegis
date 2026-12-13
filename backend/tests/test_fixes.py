"""Fix loop (R7-4, R7-5, R7-8): every path and the exposure has a fix; the fixes file is
git-ignored, merged, reset; verification by re-discovery."""

import json
import subprocess
from pathlib import Path

import pytest

from aegis import cli_fixes as cf
from aegis.paths import report

REPO = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
TF_IDS = REPO / "lab" / "envs" / "emulator" / "variables.tf"


def lab():
    snap = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return snap, report.build_report(snap)


def test_every_path_and_the_exposure_has_exactly_one_fix():
    snap, rep = lab()
    cat = cf.load_catalog()
    chosen = {cf.choose_fix(snap, rep, n, None, cat)[0]["id"] for n in range(1, len(rep["paths"]) + 1)}
    assert len(chosen) == len(rep["paths"])  # one distinct fix per path
    assert cf.choose_fix(snap, rep, None, 1, cat)[0]["id"] == "fix-open-security-group"


def test_catalog_ids_match_the_tofu_validation_list():
    ids = {f["id"] for f in cf.load_catalog()}
    tf = TF_IDS.read_text(encoding="utf-8")
    assert len(ids) == 12 and all(f'"{i}"' in tf for i in ids)


def test_reprove_only_where_the_replica_checks_accurately():
    """R6-9: only updateassumerolepolicy's deciding step is accurately checked."""
    assert {f["id"] for f in cf.load_catalog() if f["verify_in_replica"] == "reprove"} == {
        "fix-updateassumerolepolicy"
    }


@pytest.mark.parametrize("env", ["emulator", "replica-emulator", "real"])
def test_fixes_file_is_git_ignored(env):
    path = f"lab/envs/{env}/{cf.FIXES_FILE}"
    out = subprocess.run(["git", "check-ignore", "-q", path], cwd=REPO, check=False)
    assert out.returncode == 0


@pytest.fixture
def envs(tmp_path, monkeypatch):
    dirs = {"lab": tmp_path / "lab", "replica": tmp_path / "replica"}
    for d in dirs.values():
        d.mkdir()
    monkeypatch.setattr(cf, "ENV_DIRS", dirs)
    entries = []
    monkeypatch.setattr(cf.ledger, "append", lambda kind, data, **_: entries.append((kind, data)))
    return dirs, entries


def test_draft_merges_and_reset_removes(envs, monkeypatch, capsys):
    dirs, entries = envs
    snap, rep = lab()
    monkeypatch.setattr(cf, "_report", lambda run_id: (snap, rep))
    ns = lambda **k: type("A", (), {"run_id": "r", "path": None, "exposure": None, "env": "lab", **k})  # noqa: E731
    assert cf.cmd_fix_draft(ns(path=1)) == 0
    assert cf.cmd_fix_draft(ns(exposure=1)) == 0
    assert len(cf.active_fixes("lab")) == 2 and "fix-open-security-group" in cf.active_fixes("lab")
    cf.warn_if_active("emulator")
    assert "fix-reset --env lab" in capsys.readouterr().err
    assert cf.cmd_fix_reset(type("A", (), {"env": "lab"})) == 0
    assert cf.active_fixes("lab") == [] and not (dirs["lab"] / cf.FIXES_FILE).exists()
    assert [e[1]["stage"] for e in entries] == ["drafted", "drafted", "reset"]


def test_draft_refuses_a_run_from_the_other_env(envs, monkeypatch):
    snap, rep = lab()
    monkeypatch.setattr(cf, "_report", lambda run_id: (snap, rep))
    args = type("A", (), {"run_id": "r", "path": 1, "exposure": None, "env": "replica"})
    assert cf.cmd_fix_draft(args) == 1


def test_path_gone_after_rediscovery():
    snap, rep = lab()
    first = sorted(rep["paths"], key=lambda p: p["rank_importance"])[0]
    after = {**rep, "paths": [p for p in rep["paths"] if p["logical_path_id"] != first["logical_path_id"]]}
    assert cf.path_gone(rep, after, 1) == (first["logical_path_id"], True)
    assert cf.path_gone(rep, rep, 1)[1] is False


def step(op, outcome, checked=True):
    return {"operation": op, "outcome": outcome, "checked": checked}


# The live re-proof of 2026-12-11 (replica run 20261211T122737Z, path updateassumerolepolicy).
LIVE_REPROOF = [
    step("iam:GetRole", "refused"),
    step("iam:UpdateAssumeRolePolicy", "refused"),
    step("sts:AssumeRole", "skipped"),
    step("sts:GetCallerIdentity", "skipped"),
]


@pytest.fixture
def replica_verify(tmp_path, monkeypatch):
    """fix-verify --reprove on a replica run whose proofs.json the test writes."""
    snap, rep = lab()
    snap = snap | {"target": "emulator-replica"}
    lid = sorted(rep["paths"], key=lambda p: p["rank_importance"])[0]["logical_path_id"]
    (tmp_path / "r1").mkdir()
    monkeypatch.setattr(cf, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(cf, "_report", lambda run_id: (snap, rep))
    entries = []
    monkeypatch.setattr(cf.ledger, "append", lambda kind, data, **_: entries.append(data))
    args = type("A", (), {"old_run": "r1", "new_run": "r1", "path": 1, "env": "replica", "reprove": True})

    def run(proofs, reproofs=None):
        doc = {"proofs": [{"logical_path_id": lid, **p} for p in proofs]}
        if reproofs is not None:
            doc["reproofs"] = [{"logical_path_id": lid, **p} for p in reproofs]
        (tmp_path / "r1" / "proofs.json").write_text(json.dumps(doc), encoding="utf-8")
        entries.clear()
        code = cf.cmd_fix_verify(args)
        return code, (entries[0]["result"] if entries else None)

    return run


def test_reprove_check_reads_the_reproof_not_the_original(replica_verify):
    """Live bug 2026-12-11: fix-verify --reprove read the original (demonstrated) proof."""
    code, result = replica_verify(
        [{"demonstrated": True, "steps": []}], [{"demonstrated": False, "steps": LIVE_REPROOF}]
    )
    assert code == 0
    assert result == "re-proof refused by the replica (iam:UpdateAssumeRolePolicy, permission-checked)"


def test_the_old_bugs_false_pass_case_is_refused(replica_verify):
    """The old code read proofs[]: an original proof that was NOT demonstrated (e.g. it
    errored) gave PASS with no re-proof at all. Now there is no verdict without a re-proof."""
    code, result = replica_verify([{"demonstrated": False, "steps": [step("sts:AssumeRole", "error")]}])
    assert code == 1 and result is None
    code, _ = replica_verify([{"demonstrated": False, "steps": []}], [])
    assert code == 1


@pytest.mark.parametrize(
    "steps, why",
    [
        # Moto answered HTTP 500 on the deciding step: not a refusal.
        ([step("iam:GetRole", "ok"), step("iam:UpdateAssumeRolePolicy", "error")], "outcome error"),
        # Refused, but by a call the replica does not check accurately (R6-9).
        ([step("iam:CreatePolicyVersion", "refused", checked=False)], "not permission-checked"),
        # Only a read-only look-up was refused; the attack step itself errored.
        ([step("iam:GetRole", "refused"), step("iam:UpdateAssumeRolePolicy", "error")], "outcome error"),
        # Nothing refused at all.
        ([step("iam:GetRole", "ok"), step("iam:UpdateAssumeRolePolicy", "ok")], "no attack step"),
        ([], "no attack step"),
    ],
)
def test_reprove_without_a_checked_refusal_is_inconclusive_and_fails(replica_verify, steps, why):
    code, result = replica_verify(
        [{"demonstrated": True, "steps": []}], [{"demonstrated": False, "steps": steps}]
    )
    assert code == 2
    assert result.startswith("re-proof inconclusive") and why in result


def test_reprove_still_demonstrated_fails(replica_verify):
    code, result = replica_verify(
        [{"demonstrated": True, "steps": []}], [{"demonstrated": True, "steps": []}]
    )
    assert (code, result) == (2, "re-proof still demonstrated")


def test_the_recorded_live_reproof_passes_the_strict_rule():
    """The headline result, re-judged with the strict rule from the stored replica run."""
    run = Path(__file__).resolve().parents[1] / "runs" / "20261211T122737Z" / "proofs.json"
    if not run.exists():
        pytest.skip("live run files are local only (git-ignored)")
    reproofs = json.loads(run.read_text(encoding="utf-8"))["reproofs"]
    assert [cf.reproof_verdict(p)[0] for p in reproofs] == [True]
