"""Milestone 5 commands that need no AWS: registration, bootstrap files, summarize, OPA for real."""

import io
import json

import pytest

from aegis import __main__ as cli
from aegis import cli_real
from aegis.aws import clients as cl
from aegis.safety import gate, opa
from tests.test_opa import needs_opa

ACCT = "999988887777"


@pytest.fixture
def local(tmp_path, monkeypatch):
    targets = tmp_path / "policy" / "local" / "targets.json"
    monkeypatch.setattr(cl, "LOCAL_TARGETS", targets)
    monkeypatch.setattr(cli_real, "LOCAL_TARGETS", targets)
    monkeypatch.setattr(cli_real, "BOOTSTRAP_DIR", tmp_path / "bootstrap")
    return targets


def register(monkeypatch, acct):
    monkeypatch.setattr(cli_real.getpass, "getpass", lambda prompt="": acct)
    return cli.main(["register-real"])


def test_register_real_writes_local_file_and_never_prints_the_id(local, monkeypatch, capsys):
    assert register(monkeypatch, ACCT) == 0
    out = capsys.readouterr().out
    assert ACCT not in out and "not shown" in out
    t = json.loads(local.read_text(encoding="utf-8"))["targets"]["real"]
    assert t["kind"] == "real" and t["account_id"] == ACCT and t["region"] == "ap-south-1"
    assert f"arn:aws:iam::{ACCT}:role/aegis-reader" in t["aegis_principals"]


@pytest.mark.parametrize("bad", ["123456789012", "12345", "abc"])
def test_register_real_refuses_bad_or_emulator_ids(local, monkeypatch, bad):
    assert register(monkeypatch, bad) == 1
    assert not local.exists()


def test_bootstrap_policies_written_from_the_registered_account(local, monkeypatch, tmp_path, capsys):
    register(monkeypatch, ACCT)
    assert cli.main(["bootstrap-policies"]) == 0
    assert ACCT not in capsys.readouterr().out
    trust = json.loads((tmp_path / "bootstrap" / "reader-trust.json").read_text(encoding="utf-8"))
    assert trust["Statement"][0]["Principal"]["AWS"].endswith(":user/aegis-operator")


def test_summarize_reads_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(f"Plan: 59 to add, 0 to change, 0 to destroy.\nid {ACCT}\n"))
    assert cli.main(["summarize"]) == 0
    out = capsys.readouterr().out
    assert "Plan: 59 to add" in out and ACCT not in out


@needs_opa
def test_opa_allows_discovery_reads_for_the_registered_real_target(local, monkeypatch, tmp_path):
    register(monkeypatch, ACCT)
    files = [*opa.policy_files(), local]
    g = gate.discovery_gate("real", stop_file=tmp_path / "STOP", files=files)
    assert len(g.allowed) == 37 and g.denied == []
