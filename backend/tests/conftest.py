"""Keep tests independent of this machine's private registration.

`register-real` writes policy/local/targets.json (git-ignored). Tests must
give the same results with or without it, so by default they see no local
registration: no local OPA data files and no local targets file. Tests that
need a registration create their own in tmp_path.
"""

import pytest

from aegis import cli_real
from aegis.aws import clients as cl
from aegis.safety import opa

_policy_files = opa.policy_files


def _without_local(policy_dir=opa.POLICY_DIR):
    return [f for f in _policy_files(policy_dir) if f.parent.name != "local"]


@pytest.fixture(autouse=True)
def no_local_registration(tmp_path, monkeypatch):
    missing = tmp_path / "no-local-registration" / "targets.json"
    monkeypatch.setattr(opa, "policy_files", _without_local)
    monkeypatch.setattr(cl, "LOCAL_TARGETS", missing)
    monkeypatch.setattr(cli_real, "LOCAL_TARGETS", missing)
