"""Evidence ledger: tamper evidence, field allow-list, run protection."""

import json

import pytest

from aegis.discovery import protect
from aegis.evidence import ledger as lg

KEY = b"k" * 32
OTHER_KEY = b"o" * 32


@pytest.fixture
def path(tmp_path):
    return tmp_path / "evidence" / "ledger.jsonl"


def gate(n=1):
    return {
        "run_id": f"20261130T00000{n}Z",
        "target": "emulator",
        "kill_switch": False,
        "allowed": ["sts:GetCallerIdentity"],
        "denied": [],
    }


def write_three(path):
    for n in (1, 2, 3):
        lg.append("discovery_gate", gate(n), key=KEY, path=path)


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def rewrite(path, entries):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), encoding="utf-8")


def test_append_and_verify(path):
    write_three(path)
    r = lg.verify(path, KEY)
    assert r.ok and [e["seq"] for e in r.entries] == [1, 2, 3]
    assert r.entries[0]["prev"] == lg.GENESIS
    assert r.entries[1]["prev"] == r.entries[0]["hash"]


def test_empty_ledger_verifies(path):
    assert lg.verify(path, KEY).ok


def test_edit_is_detected(path):
    write_three(path)
    entries = lg.read_entries(path)
    entries[1]["data"]["target"] = "real"
    rewrite(path, entries)
    r = lg.verify(path, KEY)
    assert not r.ok and any("entry 2: content changed" in p for p in r.problems)


def test_deleting_a_middle_entry_is_detected(path):
    write_three(path)
    rewrite(path, [lg.read_entries(path)[i] for i in (0, 2)])
    r = lg.verify(path, KEY)
    assert not r.ok and any("does not follow" in p for p in r.problems)


def test_reorder_is_detected(path):
    write_three(path)
    rewrite(path, [lg.read_entries(path)[i] for i in (0, 2, 1)])
    assert not lg.verify(path, KEY).ok


def test_rewrite_without_the_key_is_detected(path):
    """An attacker edits an entry and recomputes every hash, but can't compute the signature."""
    write_three(path)
    entries = lg.read_entries(path)
    entries[0]["data"]["denied"] = []
    entries[0]["data"]["allowed"] = ["iam:CreateUser"]
    prev = lg.GENESIS
    for e in entries:
        e["prev"] = prev
        e["hash"] = lg._entry_hash(e)
        prev = e["hash"]
    rewrite(path, entries)
    r = lg.verify(path, KEY)
    assert not r.ok
    assert any("signature does not match" in p for p in r.problems)
    assert not any("content changed" in p or "does not follow" in p for p in r.problems)


def test_wrong_key_is_detected(path):
    write_three(path)
    r = lg.verify(path, OTHER_KEY)
    assert not r.ok and any("different ledger key" in p for p in r.problems)


def test_garbage_line_is_detected(path):
    write_three(path)
    path.write_text(path.read_text(encoding="utf-8") + "not json\n", encoding="utf-8")
    assert not lg.verify(path, KEY).ok


def test_append_refuses_a_broken_ledger(path):
    write_three(path)
    rewrite(path, lg.read_entries(path)[1:])
    with pytest.raises(lg.LedgerError, match="failed verification"):
        lg.append("discovery_gate", gate(), key=KEY, path=path)


def test_truncation_caught_through_run_markers(path, tmp_path):
    runs = tmp_path / "runs"
    run = runs / "20261130T000001Z"
    run.mkdir(parents=True)
    lg.append("discovery_gate", gate(1), key=KEY, path=path)
    lg.append("discovery_gate", gate(2), key=KEY, path=path, runs=[run])
    rewrite(path, lg.read_entries(path)[:1])  # newest entry removed: chain itself still valid
    assert lg.verify(path, KEY).ok  # the known limit
    r = lg.verify(path, KEY, runs_dir=runs)
    assert not r.ok and any("references ledger entry 2" in p for p in r.problems)


def test_referenced_runs_are_protected(path, tmp_path):
    run = tmp_path / "20261130T000001Z"
    run.mkdir()
    e = lg.append("discovery_gate", gate(), key=KEY, path=path, runs=[run])
    assert protect.is_protected(run)
    [m] = protect.entries(run)
    assert m["kind"] == "evidence" and m["ref"] == f"ledger:{e['seq']}"


# ---------------------------------------------------------------- allow-listed data only (S15)


@pytest.mark.parametrize(
    ("kind", "data", "message"),
    [
        ("nonsense", {}, "unknown ledger entry kind"),
        ("discovery_gate", {"run_id": "x", "notes": "hi"}, "not allowed"),
        ("proof_plans", {"plans": [{"fingerprint": "hmac-sha256:abc"}]}, "forbidden field"),
        ("proof_plans", {"plans": [{"conditions": []}]}, "forbidden field"),
        ("kill_switch", {"state": "on", "reason": "from 203.0.113.7"}, "value-like"),
        ("kill_switch", {"state": "on", "reason": "AKIA" + "ABCDEFGHIJKLMNOP"}, "value-like"),
    ],
)
def test_data_is_checked(path, kind, data, message):
    with pytest.raises(lg.LedgerError, match=message):
        lg.append(kind, data, key=KEY, path=path)
    assert not path.exists()


# ---------------------------------------------------------------- key and stats


def test_init_key_refuses_to_overwrite(tmp_path):
    p = tmp_path / "ledger.key"
    kid = lg.init_key(p)
    assert len(kid) == 16 and len(p.read_bytes()) == lg.KEY_BYTES
    with pytest.raises(lg.LedgerError, match="already exists"):
        lg.init_key(p)


def test_missing_key_message(tmp_path):
    with pytest.raises(lg.LedgerError, match="init-ledger-key"):
        lg.load_key(tmp_path / "none.key")


def test_stats_blocked_action_rate(path):
    lg.append(
        "discovery_gate",
        {**gate(), "allowed": ["a", "b", "c"], "denied": [{"operation": "x"}]},
        key=KEY,
        path=path,
    )
    lg.append("proof_plans", {"counts": {"actions_allowed": 4, "actions_denied": 2}}, key=KEY, path=path)
    s = lg.stats(lg.read_entries(path))
    assert s["actions_allowed"] == 7 and s["actions_denied"] == 3
    assert s["blocked_action_rate"] == 0.3
    assert s["by_kind"] == {"discovery_gate": 1, "proof_plans": 1}
