"""Leftover check after destroy (decision R5-L): strict on every target, real AWS included."""

import copy
import json
from pathlib import Path

import pytest

from aegis import cli_leftovers as lo
from aegis.evidence import ledger

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"


def built():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def emptied(snap):
    """The same account after a clean destroy: only AWS's own defaults remain."""
    s = copy.deepcopy(snap)
    for kinds in s["resources"].values():
        if not isinstance(kinds, dict):
            continue
        for kind, items in kinds.items():
            if isinstance(items, list):
                kinds[kind] = [r for r in items if not lo._is_lab(r, "name_or_tagged")]
    s["resources"]["iam"]["policies"] = [p for p in s["resources"]["iam"]["policies"] if p.get("aws_managed")]
    s["resources"]["ssm"]["parameters"] = []
    return s


def by_name(results):
    return {r["name"]: r for r in results}


def test_a_built_lab_fails_every_category_it_has():
    res = by_name(lo.find(built()))
    for kind in (
        "iam_users",
        "iam_roles",
        "iam_policies",
        "s3_buckets",
        "vpcs",
        "lambda",
        "ssm_params",
        "trails",
    ):
        assert not res[f"cleanup: no {kind} left"]["ok"], kind
    assert "aegis-lab-trail" in res["cleanup: no trails left"]["left"]


def test_a_clean_account_passes_and_aws_defaults_are_not_leftovers():
    snap = emptied(built())
    assert snap["resources"]["ec2"]["vpcs"], "the default VPC stays and must not count"
    results = lo.find(snap)
    assert all(r["ok"] for r in results), [r for r in results if not r["ok"]]
    assert len(results) == 11 and results[8]["name"] == "cleanup: no trails left"


@pytest.mark.parametrize("target", ["emulator", "emulator-replica", "real"])
def test_a_left_trail_fails_on_every_target(target):
    """The Moto DeleteTrail-by-ARN note never turns this into a pass, least of all on real AWS."""
    snap = emptied(built()) | {"target": target}
    snap["resources"]["cloudtrail"]["trails"] = [{"name": "aegis-lab-trail"}]
    res = by_name(lo.find(snap))["cleanup: no trails left"]
    assert res == {
        "name": "cleanup: no trails left",
        "ok": False,
        "left": ["aegis-lab-trail"],
        "unreadable": None,
    }


def test_an_incomplete_read_fails_instead_of_passing():
    snap = emptied(built())
    snap["services"]["cloudtrail"] = {"complete": False, "error": "AccessDenied"}
    res = by_name(lo.find(snap))["cleanup: no trails left"]
    assert res["ok"] is False and res["unreadable"] == "cloudtrail"


def test_a_terminated_instance_is_not_a_leftover():
    snap = emptied(built())
    snap["resources"]["ec2"]["instances"] = [
        {"id": "i-1", "state": "terminated", "tags": {"aegis:lab": "true"}}
    ]
    assert by_name(lo.find(snap))["cleanup: no ec2_instances left"]["ok"]


def test_report_writes_results_and_a_ledger_entry_without_resource_names(tmp_path, monkeypatch, capsys):
    snap = emptied(built())
    snap["resources"]["cloudtrail"]["trails"] = [{"name": "aegis-lab-trail"}]
    run = tmp_path / "r1"
    run.mkdir()
    (run / "snapshot.json").write_text(json.dumps(snap), encoding="utf-8")
    monkeypatch.setattr(lo, "RUNS_DIR", tmp_path)
    entries = []
    monkeypatch.setattr(lo.ledger, "append", lambda kind, data, **_: entries.append((kind, data)))
    assert lo.report("r1") == 1
    out = capsys.readouterr().out
    assert "FAILED: cleanup: no trails left" in out and "10/11 checks passed" in out
    doc = json.loads((run / "leftovers.json").read_text(encoding="utf-8"))
    assert doc["failed"] == ["cleanup: no trails left"]
    kind, data = entries[0]
    assert kind == "leftovers" and "aegis-lab-trail" not in json.dumps(data)
    ledger.check_data(kind, data)  # an allowed ledger kind with allowed fields


def test_leftovers_reads_aws_only_through_discover_and_never_deletes(tmp_path, monkeypatch):
    """R5-L: the only AWS access is `discover` (OPA gate + read-only guard); the module
    itself has no AWS client and no delete call."""
    src = Path(lo.__file__).read_text(encoding="utf-8")
    for forbidden in ("boto3", "botocore", "get_target", ".client(", "delete", "unlink", "rmtree", "remove("):
        assert forbidden not in src, forbidden
    calls = []

    def fake_discover(ns):
        calls.append(ns.target)
        run = tmp_path / "20261212T000000Z"
        run.mkdir()
        (run / "snapshot.json").write_text(json.dumps(emptied(built())), encoding="utf-8")
        return 0

    import aegis.__main__ as main

    monkeypatch.setattr(main, "cmd_discover", fake_discover)
    monkeypatch.setattr(lo, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(lo.ledger, "append", lambda *a, **k: None)
    args = type("A", (), {"run": None, "target": "real", "endpoint": None})
    assert lo.cmd_leftovers(args) == 0 and calls == ["real"]


def test_every_discovery_call_is_on_the_read_only_allow_list():
    from aegis.aws import guard

    writes = ("Create", "Delete", "Put", "Update", "Attach", "Detach", "Remove", "Terminate", "Modify")
    assert not [c for c in guard.ALLOWED_CALLS if c[1].startswith(writes)]
