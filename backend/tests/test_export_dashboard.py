"""Dashboard export (E3, E9, E11): emulator runs only, allow-listed, privacy and wording scans."""

import copy
import json
from pathlib import Path

import pytest

from aegis import __main__ as cli
from aegis import dashboard_export as dx
from aegis.evidence import ledger

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
KEY = b"k" * 32
ACCT = dx.EMULATOR_ACCOUNT


def plans_file(snapshot):
    """A plans.json shaped like prove-plan's output, including params the export must drop."""
    return {
        "target": "emulator",
        "executed": False,
        "kill_switch": False,
        "opa_error": None,
        "conflicts": [],
        "counts": {"plans": 2, "plans_allowed": 1, "actions_allowed": 2, "actions_denied": 1},
        "plans": [
            {
                "plan_id": "p-1",
                "path_id": "p-1",
                "logical_path_id": "lp-1",
                "start": f"arn:aws:iam::{ACCT}:user/aegis-lab-a",
                "target": f"admin:account:{ACCT}",
                "allow": True,
                "reasons": [],
                "notes": [],
                "actions": [
                    {
                        "id": "p-1:s1.1",
                        "purpose": "prove",
                        "rule": "CAN_PASS_ROLE",
                        "operation": "iam:GetAccountSummary",
                        "as": f"arn:aws:iam::{ACCT}:user/aegis-lab-a",
                        "resources": [],
                        "params": {"credentials": "do-not-export", "code": "print(1)"},
                        "undoes": None,
                        "allow": True,
                        "reasons": [],
                    }
                ],
            },
            {
                "plan_id": "p-2",
                "path_id": "p-2",
                "logical_path_id": None,
                "start": f"arn:aws:iam::{ACCT}:user/aegis-lab-b",
                "target": "arn:aws:s3:::aegis-lab-data/scripts/deploy.sh",
                "allow": False,
                "reasons": ["an action in this plan is denied"],
                "notes": [],
                "actions": [],
            },
        ],
    }


@pytest.fixture
def run(tmp_path):
    snap = json.loads(FIXTURE.read_text(encoding="utf-8"))
    d = tmp_path / "runs" / snap["run_id"]
    d.mkdir(parents=True)
    (d / "snapshot.json").write_text(json.dumps(snap), encoding="utf-8")
    (d / "plans.json").write_text(json.dumps(plans_file(snap)), encoding="utf-8")
    return d


@pytest.fixture
def verified(tmp_path):
    path = tmp_path / "evidence" / "ledger.jsonl"
    ledger.append(
        "discovery_gate",
        {
            "run_id": "r",
            "target": "emulator",
            "kill_switch": False,
            "allowed": ["sts:GetCallerIdentity"],
            "denied": [],
        },
        key=KEY,
        path=path,
    )
    return ledger.verify(path, KEY)


def test_export_writes_four_allow_listed_files(run, verified, tmp_path):
    files = dx.build(run, verified, dx.banned_phrases())
    out = dx.write(files, tmp_path / "out")
    assert sorted(p.name for p in out) == ["ledger.json", "paths.json", "plans.json", "run.json"]
    assert files["run"]["target"] == "emulator"  # E11: kept for the record
    assert "target" not in files["paths"]
    assert files["paths"]["counts"]["paths"] == len(files["paths"]["paths"]) > 0
    assert {t for p in files["paths"]["paths"] for t in [p["tier"]]} == {"Inferred"}  # E10: as computed
    act = files["plans"]["plans"][0]["actions"][0]
    assert "params" not in act and "do-not-export" not in json.dumps(files)
    assert files["ledger"] == {
        "verified": True,
        "problems": 0,
        "entries": 1,
        "by_kind": {"discovery_gate": 1},
        "actions_allowed": 1,
        "actions_denied": 0,
        "blocked_action_rate": 0.0,
    }
    assert "entries" not in json.dumps(files["ledger"]["by_kind"])


def test_only_emulator_runs(run, verified):
    snap = json.loads((run / "snapshot.json").read_text(encoding="utf-8"))
    for change in ({"target": "real"}, {"account_id": "999988887777"}):
        (run / "snapshot.json").write_text(json.dumps(snap | change), encoding="utf-8")
        with pytest.raises(dx.ExportError, match="only emulator runs"):
            dx.build(run, verified, dx.banned_phrases())


def test_needs_plans(run, verified):
    (run / "plans.json").unlink()
    with pytest.raises(dx.ExportError, match="prove-plan"):
        dx.build(run, verified, dx.banned_phrases())


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        ("from 203.0.113.7", "IP address"),
        ("AKIA" + "ABCDEFGHIJKLMNOP", "access key ID"),
        ("hmac-sha256:0123456789abcdef", "fingerprint"),
        ("checked on the Real AWS account", "banned wording"),
        ("runs on Moto", "banned wording"),
        ("Proven tier pending", "banned wording"),
    ],
)
def test_scan_refuses_and_never_echoes_the_value(value, problem):
    files = {"plans": {"plans": [{"reasons": [value]}]}}
    problems = dx.scan(files, dx.banned_phrases())
    assert problems and all(value not in p for p in problems)
    assert any(problem in p for p in problems)


def test_scan_refuses_forbidden_fields():
    assert dx.scan({"paths": {"x": {"fingerprint": "a"}}}, []) == ["paths.x.fingerprint: forbidden field"]


def test_target_is_record_only(run, verified):
    files = dx.build(run, verified, dx.banned_phrases())
    assert dx.scan(files, dx.banned_phrases()) == []
    files["paths"]["target"] = "emulator"
    assert dx.scan(files, dx.banned_phrases()) == ["paths.target: banned wording"]


def test_refused_export_writes_nothing(run, verified, tmp_path, monkeypatch):
    plans = json.loads((run / "plans.json").read_text(encoding="utf-8"))
    bad = copy.deepcopy(plans)
    bad["plans"][1]["reasons"] = ["writes to the real lab are denied"]
    (run / "plans.json").write_text(json.dumps(bad), encoding="utf-8")
    out = tmp_path / "out"
    monkeypatch.setattr(cli, "RUNS_DIR", run.parent)
    monkeypatch.setattr(ledger, "verify", lambda **_: verified)
    assert cli.main(["export-dashboard", run.name, "--out", str(out)]) == 1
    assert not out.exists()


def test_cli_writes_data(run, verified, tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    monkeypatch.setattr(cli, "RUNS_DIR", run.parent)
    monkeypatch.setattr(ledger, "verify", lambda **_: verified)
    assert cli.main(["export-dashboard", run.name, "--out", str(out)]) == 0
    assert (out / "paths.json").is_file()
    assert "written" in capsys.readouterr().out


# ---------------------------------------------------------------- R7-6: the red-blue loop


@pytest.fixture
def replica(tmp_path):
    text = FIXTURE.read_text(encoding="utf-8").replace(ACCT, dx.REPLICA_ACCOUNT)
    snap = json.loads(text) | {"target": "emulator-replica", "run_id": "20261211T000009Z"}
    d = tmp_path / "runs" / snap["run_id"]
    d.mkdir(parents=True)
    (d / "snapshot.json").write_text(json.dumps(snap), encoding="utf-8")
    proof = {
        "plan_id": "p-1",
        "path_id": "p-1",
        "logical_path_id": "lp-1",
        "rule": "CAN_UPDATE_TRUST",
        "actor": "aegis-lab-updateassumerolepolicy-user",
        "demonstrated": True,
        "cleanup_verified": True,
        "success_rule": "x",
        "differences": [],
        "notes": [],
        "steps": [
            {
                "action_id": "a",
                "operation": "sts:AssumeRole",
                "purpose": "prove",
                "outcome": "ok",
                "checked": True,
                "detail": "temporary credentials received (kept in memory only)",
            }
        ],
        "cleanup": [
            {
                "action_id": "r",
                "operation": "iam:UpdateAssumeRolePolicy",
                "purpose": "cleanup",
                "outcome": "ok",
                "checked": True,
                "detail": "",
            }
        ],
    }
    (d / "proofs.json").write_text(
        json.dumps({"run_id": "x", "target": "emulator-replica", "proofs": [proof]})
    )
    (d / "fidelity.json").write_text(
        json.dumps(
            {
                "matched": ["lp-1"],
                "lab_only": [],
                "replica_only": [],
                "pass_rate": 1.0,
                "target": "emulator-replica",
            }
        )
    )
    (d / "detection.json").write_text(
        json.dumps(
            {
                "proofs": 1,
                "events": 9,
                "alerts": 1,
                "coverage": 1.0,
                "per_proof": [],
                "false_alarms": 0,
                "baseline_events": 8,
                "time_to_detect_s": {"median": 2.0, "max": 2.0, "samples": 1},
                "cleanup_verified": 1.0,
                "rules_version": 1,
                "target": "emulator-replica",
                "detection_sha256": "x" * 64,
            }
        )
    )
    (d / "alerts.json").write_text(
        json.dumps(
            {
                "alerts": [
                    {
                        "rule": "D06",
                        "title": "Role trust policy changed",
                        "technique": "CAN_UPDATE_TRUST",
                        "severity": "high",
                        "event": 3,
                        "event_time": "2026-12-11T10:15:00Z",
                        "caller": "aegis-lab-updateassumerolepolicy-user",
                    }
                ]
            }
        )
    )
    return d


def test_loop_export_is_allow_listed_and_scanned(run, replica, verified, tmp_path):
    files = dx.build(run, verified, dx.banned_phrases(), replica)
    loop = files["loop"]
    assert loop["fidelity"]["pass_rate"] == 1.0 and loop["detection"]["coverage"] == 1.0
    assert "target" not in loop["detection"] and "detection_sha256" not in loop["detection"]
    assert set(loop["proofs"][0]) >= {"steps", "cleanup", "demonstrated", "cleanup_verified"}
    assert "success_rule" not in loop["proofs"][0] and "action_id" not in loop["proofs"][0]["steps"][0]
    assert "event" not in loop["alerts"][0] and dx.scan(files, dx.banned_phrases()) == []
    out = tmp_path / "out"
    dx.write(files, out)
    assert (out / "loop.json").exists()
    dx.write({k: v for k, v in files.items() if k != "loop"}, out)
    assert not (out / "loop.json").exists()  # no stale loop


def test_loop_needs_a_replica_run(run, verified):
    with pytest.raises(dx.ExportError, match="emulator-replica"):
        dx.build(run, verified, dx.banned_phrases(), run)
