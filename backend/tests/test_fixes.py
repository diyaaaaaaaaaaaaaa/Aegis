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


def test_reprove_check_reads_the_reproof_not_the_original(tmp_path, monkeypatch):
    """Live bug 2026-12-11: fix-verify --reprove read the original (demonstrated) proof."""
    snap, rep = lab()
    snap = snap | {"target": "emulator-replica"}
    lid = sorted(rep["paths"], key=lambda p: p["rank_importance"])[0]["logical_path_id"]
    run = tmp_path / "r1"
    run.mkdir()
    (run / "proofs.json").write_text(
        json.dumps(
            {
                "proofs": [{"logical_path_id": lid, "demonstrated": True}],
                "reproofs": [{"logical_path_id": lid, "demonstrated": False}],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(cf, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(cf, "_report", lambda run_id: (snap, rep))
    entries = []
    monkeypatch.setattr(cf.ledger, "append", lambda kind, data, **_: entries.append(data))
    args = type("A", (), {"old_run": "r1", "new_run": "r1", "path": 1, "env": "replica", "reprove": True})
    assert cf.cmd_fix_verify(args) == 0
    assert entries[0]["result"] == "re-proof refused by the replica"
    (run / "proofs.json").write_text(json.dumps({"proofs": [{"logical_path_id": lid, "demonstrated": True}]}))
    assert cf.cmd_fix_verify(args) == 1  # no re-proof yet: refused to judge
