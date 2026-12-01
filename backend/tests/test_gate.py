"""Discovery gate (S3): OPA is a second layer behind the code allow-list."""

import json
from pathlib import Path

import pytest
from botocore.exceptions import EndpointConnectionError

from aegis import __main__ as cli
from aegis.aws import guard
from aegis.aws.clients import Clients, get_target
from aegis.evidence import ledger
from aegis.safety import actions as sa
from aegis.safety import gate
from tests.test_opa import needs_opa

CLOSED = "http://127.0.0.1:1"  # nothing listens: a call past the gates fails to connect
POLICY = Path(__file__).resolve().parents[2] / "policy"


def test_read_list_in_policy_equals_the_code_allow_list():
    reads = json.loads((POLICY / "data" / "reads.json").read_text(encoding="utf-8"))["reads"]
    assert reads == gate.read_calls()
    assert len(reads) == 32


def test_client_blocks_a_call_opa_did_not_allow():
    c = Clients(get_target("emulator", CLOSED), opa_allowed=frozenset())
    with pytest.raises(guard.GuardError, match="blocked by safety policy"):
        c.get("sts").get_caller_identity()


def test_client_lets_an_opa_allowed_call_through_to_the_network():
    c = Clients(get_target("emulator", CLOSED), opa_allowed=frozenset({"sts:GetCallerIdentity"}))
    with pytest.raises(EndpointConnectionError):
        c.get("sts").get_caller_identity()


def test_code_allow_list_still_applies_when_opa_allows_more():
    c = Clients(get_target("emulator", CLOSED), opa_allowed=frozenset({"iam:CreateUser"}))
    with pytest.raises(guard.GuardError, match="read-only guard"):
        c.get("iam").create_user(UserName="x")


@needs_opa
def test_gate_allows_all_32_reads_on_the_emulator(tmp_path):
    g = gate.discovery_gate("emulator", stop_file=tmp_path / "STOP")
    assert len(g.allowed) == 32 and g.denied == [] and g.opa_error is None


@needs_opa
def test_gate_allows_nothing_with_the_kill_switch_on(tmp_path):
    sa.stop("test", stop_file=tmp_path / "STOP")
    g = gate.discovery_gate("emulator", stop_file=tmp_path / "STOP")
    assert g.allowed == frozenset() and g.kill_switch
    assert all("kill switch is on" in d["reasons"] for d in g.denied)


@needs_opa
def test_gate_allows_nothing_for_an_unknown_target(tmp_path):
    g = gate.discovery_gate("nowhere", stop_file=tmp_path / "STOP")
    assert g.allowed == frozenset()


def test_gate_fails_closed_without_opa(tmp_path):
    g = gate.discovery_gate("emulator", stop_file=tmp_path / "STOP", exe=tmp_path / "missing.exe")
    assert g.allowed == frozenset() and g.opa_error


@pytest.fixture
def local_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "STOP_FILE", tmp_path / "STOP")
    monkeypatch.setattr(ledger, "LEDGER_PATH", tmp_path / "ledger.jsonl")
    monkeypatch.setattr(ledger, "KEY_PATH", tmp_path / "ledger.key")
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr(cli, "KEY_PATH", tmp_path / "fingerprint.key")
    cli.main(["init-key"])
    cli.main(["init-ledger-key"])
    return tmp_path


@needs_opa
def test_discover_with_kill_switch_sends_nothing_and_is_logged(local_paths, capsys):
    cli.main(["stop", "--reason", "test"])
    code = cli.main(["discover", "--target", "emulator", "--endpoint", CLOSED])
    assert code == 3
    assert "blocked by the safety policy" in capsys.readouterr().err
    assert not (local_paths / "runs").exists() or not any((local_paths / "runs").iterdir())
    entries = ledger.verify().entries
    assert [e["kind"] for e in entries] == ["kill_switch", "discovery_gate"]
    assert entries[1]["data"]["kill_switch"] is True and entries[1]["data"]["allowed"] == []


def test_discover_needs_the_ledger_key(local_paths, capsys):
    (local_paths / "ledger.key").unlink()
    assert cli.main(["discover", "--target", "emulator", "--endpoint", CLOSED]) == 1
    assert "init-ledger-key" in capsys.readouterr().err


def test_stop_works_without_a_ledger_key(local_paths, capsys):
    (local_paths / "ledger.key").unlink()
    assert cli.main(["stop"]) == 0
    assert sa.kill_switch_on()
    assert "not recorded in the ledger" in capsys.readouterr().err
    assert cli.main(["resume"]) == 0 and not sa.kill_switch_on()


def test_verify_ledger_cli(local_paths, capsys):
    cli.main(["stop", "--reason", "a"])
    cli.main(["resume", "--reason", "b"])
    assert cli.main(["verify-ledger"]) == 0
    assert "2 entries" in capsys.readouterr().out
    lines = (local_paths / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    (local_paths / "ledger.jsonl").write_text(lines[1] + "\n", encoding="utf-8")
    assert cli.main(["verify-ledger"]) == 2
