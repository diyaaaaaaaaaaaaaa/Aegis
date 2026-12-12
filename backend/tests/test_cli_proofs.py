"""Milestone 6 commands without a server: endpoint pin, fidelity, actor keys, preflight (R6-4, R6-5, R6-7)."""

import json
from types import SimpleNamespace

import pytest

from aegis import cli_proofs as cp
from aegis.aws import guard
from aegis.proofs import executor as ex
from aegis.proofs import journal

FIXTURE = "tests/fixtures/snapshot_lab.json"


def test_proof_clients_only_reach_the_replica_endpoint():
    c = cp.pinned_client("http://127.0.0.1:5001", "ap-south-1", "iam", ("AKIA" + "X" * 16, "s"))
    with pytest.raises(guard.GuardError):
        c.meta.events.emit(
            "before-sign.iam.ListUsers", request=SimpleNamespace(url="https://iam.amazonaws.com/")
        )
    c.meta.events.emit("before-sign.iam.ListUsers", request=SimpleNamespace(url="http://127.0.0.1:5001/"))


def test_proof_clients_refuse_other_services():
    with pytest.raises(guard.GuardError, match="not used by proofs"):
        cp.pinned_client("http://127.0.0.1:5001", "ap-south-1", "ec2", None)


def _run(tmp_path, name, target, account, drop_paths=0):
    # A replica has the same lab under its own account: every ARN carries that account.
    text = open(FIXTURE, encoding="utf-8").read().replace("123456789012", account)
    snap = json.loads(text) | {"target": target, "run_id": name}
    if drop_paths:
        # the replica is missing one start user's policy: that path can't be found there
        users = snap["resources"]["iam"]["users"]
        u = next(u for u in users if u["name"].endswith("-putuserpolicy-user"))
        u["inline_policies"] = []
    d = tmp_path / name
    d.mkdir()
    (d / "snapshot.json").write_text(json.dumps(snap), encoding="utf-8")
    return d


def test_fidelity_matches_logical_paths(tmp_path):
    lab = _run(tmp_path, "20261211T000001Z", "emulator", "123456789012")
    rep = _run(tmp_path, "20261211T000002Z", "emulator-replica", "111122223333", drop_paths=1)
    doc = cp.fidelity_doc(lab, rep)
    assert len(doc["matched"]) >= 9 and len(doc["lab_only"]) == 1 and doc["replica_only"] == []
    assert 0 < doc["pass_rate"] < 1


def test_fidelity_refuses_wrong_targets(tmp_path):
    a = _run(tmp_path, "20261211T000001Z", "emulator", "123456789012")
    b = _run(tmp_path, "20261211T000002Z", "emulator", "123456789012")
    with pytest.raises(cp.CommandError, match="emulator-replica"):
        cp.fidelity_doc(a, b)


@pytest.mark.parametrize(
    ("arn", "key"),
    [
        ("arn:aws:iam::111122223333:user/aegis-lab-createaccesskey-user", "createaccesskey"),
        ("arn:aws:iam::111122223333:user/aegis-lab-leaked-user", "leaked"),
    ],
)
def test_actor_key_by_start_user(arn, key):
    keys = {key: {"access_key_id": "id", "secret_access_key": "s"}}
    assert cp._actor_creds(arn, keys) == ("id", "s")


def test_actor_without_a_key_is_refused():
    with pytest.raises(cp.CommandError, match="no proof key"):
        cp._actor_creds("arn:aws:iam::111122223333:user/aegis-lab-x-user", {})


def _env(tmp_path):
    return ex.Env(None, None, None, None, b"k" * 32, journal_dir=tmp_path / "proofs")


def test_preflight_recovers_first_and_records_it(tmp_path, monkeypatch):
    env = _env(tmp_path)
    entries = []
    monkeypatch.setattr(cp.ledger, "append", lambda kind, data, **_: entries.append((kind, data)))
    monkeypatch.setattr(
        cp.ex,
        "recover",
        lambda e: {
            "plan_id": "p-1",
            "run_id": "r",
            "restored": [{"operation": "iam:X", "outcome": "ok"}],
            "differences": [],
        },
    )
    cp.preflight(env)
    assert entries[0][0] == "proof_recovery" and entries[0][1]["dirty"] is False


def test_preflight_refuses_a_dirty_replica(tmp_path, monkeypatch):
    env = _env(tmp_path)
    monkeypatch.setattr(cp.ex, "recover", lambda e: None)
    journal.mark_dirty("left differences", env.journal_dir)
    with pytest.raises(cp.CommandError, match="dirty"):
        cp.preflight(env)
    cp.preflight(env, allow_dirty=True)  # discovery may still read it
