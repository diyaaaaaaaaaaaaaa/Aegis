"""R6-1, R6-2: the Moto replica is its own target, and proofs never execute on the lab."""

import pytest

from aegis.aws.clients import TargetError, get_target
from aegis.proofs import require_execution_target


def test_replica_target_has_its_own_account_and_port():
    lab, rep = get_target("emulator"), get_target("emulator-replica")
    assert rep.kind == "emulator-replica" and rep.account_id == "111122223333"
    assert rep.endpoint == "http://127.0.0.1:5001" and lab.endpoint == "http://127.0.0.1:5000"


def test_endpoint_override_keeps_kind_and_account():
    t = get_target("emulator-replica", "http://127.0.0.1:5999")
    assert (t.kind, t.account_id, t.endpoint) == ("emulator-replica", "111122223333", "http://127.0.0.1:5999")


@pytest.mark.parametrize("name", ["emulator"])
def test_proofs_never_execute_on_the_lab(name):
    with pytest.raises(TargetError, match="only in a replica"):
        require_execution_target(get_target(name))


def test_proofs_execute_in_the_replica():
    require_execution_target(get_target("emulator-replica"))


@pytest.mark.parametrize("tier", ["Inferred", "Checked", "Checked (identity only)"])
def test_moto_replica_never_makes_a_tier_proven(tier):
    from aegis.proofs import tier_after_proof

    assert tier_after_proof(tier, "emulator-replica", True, True) == tier
    assert tier_after_proof(tier, "emulator", True, True) == tier


def test_only_a_real_replica_with_verified_cleanup_proves():
    from aegis.proofs import tier_after_proof

    assert tier_after_proof("Inferred", "replica", True, True) == "Proven"
    assert tier_after_proof("Inferred", "replica", True, False) == "Inferred"
    assert tier_after_proof("Inferred", "replica", False, True) == "Inferred"
