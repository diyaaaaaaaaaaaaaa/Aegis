"""OPA caller: fails closed on every failure; real decisions match the policy."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from aegis.safety import actions as sa
from aegis.safety import opa

ACCT = "123456789012"
OTHER = "111111111111"
ROLE = f"arn:aws:iam::{ACCT}:role/aegis-lab-admin-role"
UNTAGGED = f"arn:aws:iam::{ACCT}:role/not-lab"


def _have_opa() -> bool:
    try:
        opa.check_version(opa.find_exe())
        return True
    except opa.OpaError, OSError, subprocess.SubprocessError:
        return False


needs_opa = pytest.mark.skipif(
    not _have_opa() and os.environ.get("AEGIS_REQUIRE_OPA") != "1",
    reason="OPA not installed (required in CI via AEGIS_REQUIRE_OPA=1)",
)


@pytest.fixture(autouse=True)
def fresh_version_cache(monkeypatch):
    monkeypatch.setattr(opa, "_version_ok", {})


def assume(id_="a1", resource=ROLE, **extra):
    return sa.Action(
        id=id_,
        purpose="prove",
        operation="sts:AssumeRole",
        resources=[resource],
        params={"duration_seconds": 900},
        plan_id="p1",
        rule="CAN_ASSUME",
        **extra,
    )


def facts(account=ACCT, region="ap-south-1", resources=None):
    lab = {"aegis:lab": "true"}
    return {
        "account": account,
        "region": region,
        "resources": resources
        if resources is not None
        else {
            ROLE: {"account": ACCT, "region": "", "tags": lab},
            UNTAGGED: {"account": ACCT, "region": "", "tags": {}},
        },
    }


def all_closed(d: opa.BatchDecision, text: str) -> bool:
    return (
        d.error is not None
        and all(not v.allow and text in v.reasons[0] for v in d.actions.values())
        and all(not v.allow for v in d.plans.values())
    )


# ---------------------------------------------------------------- fail closed (no real OPA needed)


class FakeRun:
    def __init__(self, version="Version: 1.22.4\n", eval_out=None, eval_code=0, raise_on_eval=None):
        self.version, self.eval_out, self.eval_code, self.raise_on_eval = (
            version,
            eval_out,
            eval_code,
            raise_on_eval,
        )

    def __call__(self, cmd, **kw):
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, self.version, "")
        if self.raise_on_eval:
            raise self.raise_on_eval
        return subprocess.CompletedProcess(cmd, self.eval_code, self.eval_out or "", "boom")


def run_with(monkeypatch, fake, acts=None):
    monkeypatch.setattr(opa.subprocess, "run", fake)
    return sa.decide(
        "emulator", acts or [assume()], facts(), stop_file=Path("no-such-stop"), exe=Path("fake-opa")
    )


def test_missing_exe_fails_closed(tmp_path):
    d = sa.decide("emulator", [assume()], facts(), stop_file=tmp_path / "STOP", exe=tmp_path / "nope.exe")
    assert all_closed(d, "safety engine unavailable")


def test_opa_not_found_anywhere_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_OPA", raising=False)
    monkeypatch.setattr(opa, "LOCAL_EXE", tmp_path / "missing")
    monkeypatch.setattr(opa.shutil, "which", lambda _: None)
    d = sa.decide("emulator", [assume()], facts(), stop_file=tmp_path / "STOP")
    assert all_closed(d, "OPA not found")


def test_wrong_version_fails_closed(monkeypatch):
    d = run_with(monkeypatch, FakeRun(version="Version: 1.23.0\n"))
    assert all_closed(d, "not the pinned 1.22.4")


def test_eval_error_fails_closed(monkeypatch):
    assert all_closed(run_with(monkeypatch, FakeRun(eval_code=2)), "exited 2")


def test_timeout_fails_closed(monkeypatch):
    d = run_with(monkeypatch, FakeRun(raise_on_eval=subprocess.TimeoutExpired("opa", 10)))
    assert all_closed(d, "safety engine unavailable")


def test_bad_json_fails_closed(monkeypatch):
    assert all_closed(run_with(monkeypatch, FakeRun(eval_out="not json")), "safety engine unavailable")


def _eval(value):
    return json.dumps({"result": [{"expressions": [{"value": value}]}]})


def test_missing_decision_for_an_action_fails_closed(monkeypatch):
    out = _eval({"actions": {"a1": {"allow": True}}, "plans": {"p1": {"allow": True}}})
    d = run_with(monkeypatch, FakeRun(eval_out=out), [assume("a1"), assume("a2")])
    assert all_closed(d, "every action")


def test_missing_plan_decision_fails_closed(monkeypatch):
    out = _eval({"actions": {"a1": {"allow": True}}, "plans": {}})
    assert all_closed(run_with(monkeypatch, FakeRun(eval_out=out)), "every plan")


def test_non_boolean_allow_fails_closed(monkeypatch):
    out = _eval({"actions": {"a1": {"allow": "yes"}}, "plans": {"p1": {"allow": True}}})
    assert all_closed(run_with(monkeypatch, FakeRun(eval_out=out)), "malformed")


def test_duplicate_action_ids_fail_closed(monkeypatch):
    d = run_with(monkeypatch, FakeRun(), [assume("a1"), assume("a1")])
    assert all_closed(d, "unique")


def test_policy_files_exclude_tests_and_include_local(tmp_path):
    (tmp_path / "aegis").mkdir()
    (tmp_path / "data").mkdir()
    (tmp_path / "local").mkdir()
    for p in ("aegis/safety.rego", "aegis/safety_test.rego", "data/a.json", "local/targets.json"):
        (tmp_path / p).write_text("{}", encoding="utf-8")
    from tests.conftest import _policy_files  # the real function, not the test-isolation wrapper

    names = [p.relative_to(tmp_path).as_posix() for p in _policy_files(tmp_path)]
    assert names == ["aegis/safety.rego", "data/a.json", "local/targets.json"]


# ---------------------------------------------------------------- real OPA


def _files_with_local_targets(tmp_path, targets: dict) -> list[Path]:
    local = tmp_path / "targets.local.json"
    local.write_text(json.dumps({"targets": targets}), encoding="utf-8")
    return [*opa.policy_files(), local]


@needs_opa
def test_real_opa_allows_a_catalog_proof(tmp_path):
    d = sa.decide("emulator", [assume()], facts(), stop_file=tmp_path / "STOP")
    assert d.error is None
    assert d.actions["a1"].allow and d.plans["p1"].allow


@needs_opa
def test_real_opa_kill_switch(tmp_path):
    sa.stop("test", stop_file=tmp_path / "STOP")
    d = sa.decide("emulator", [assume()], facts(), stop_file=tmp_path / "STOP")
    assert not d.actions["a1"].allow and "kill switch is on" in d.actions["a1"].reasons


@needs_opa
def test_s16_plan_labelled_replica_in_unregistered_account_denied(tmp_path):
    files = _files_with_local_targets(
        tmp_path,
        {"replica": {"kind": "replica", "account_id": OTHER, "region": "ap-south-1", "aegis_principals": []}},
    )
    d = sa.decide("replica", [assume()], facts(), stop_file=tmp_path / "STOP", files=files)
    assert not d.actions["a1"].allow
    assert any("not the account registered" in r for r in d.actions["a1"].reasons)


@needs_opa
@pytest.mark.parametrize("kind", ["replica", "emulator"])
def test_s16_account_registered_twice_denies_everything(tmp_path, kind):
    acct = ACCT if kind == "emulator" else OTHER
    targets = {"lab": {"kind": "real", "account_id": acct, "region": "ap-south-1", "aegis_principals": []}}
    if kind == "replica":
        targets["replica"] = {
            "kind": "replica",
            "account_id": OTHER,
            "region": "ap-south-1",
            "aegis_principals": [],
        }
    files = _files_with_local_targets(tmp_path, targets)
    read = sa.Action(id="r1", purpose="discover", operation="sts:GetCallerIdentity")
    d = sa.decide("emulator", [assume(), read], facts(), stop_file=tmp_path / "STOP", files=files)
    assert acct in d.conflicts
    for v in d.actions.values():
        assert not v.allow and any("more than one target kind" in r for r in v.reasons)


@needs_opa
def test_s17_claims_are_ignored(tmp_path):
    claims = {"tags": {"aegis:lab": "true"}, "account": ACCT, "kind": "replica"}
    acts = [
        assume("c1", UNTAGGED, claims=claims),
        assume("c2", f"arn:aws:iam::{ACCT}:role/aegis-lab-never-discovered", claims=claims),
    ]
    d = sa.decide("emulator", acts, facts(), stop_file=tmp_path / "STOP")
    for i in ("c1", "c2"):
        assert not d.actions[i].allow
        assert any("not a lab resource" in r for r in d.actions[i].reasons)
