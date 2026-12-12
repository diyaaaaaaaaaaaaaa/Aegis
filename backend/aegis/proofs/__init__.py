"""Executed proofs (milestone 6, decisions R6-2, R6-5, R6-7).

Proofs are executed only in a replica. The Moto lab on :5000 plays the
protected lab and is never written to by Aegis; dry-run plans on it are
unchanged.
"""

from __future__ import annotations

from aegis.aws.clients import Target, TargetError

EXECUTION_KINDS = frozenset({"emulator-replica", "replica"})


def require_execution_target(target: Target) -> None:
    """Refuse to execute proofs anywhere but a replica (R6-2)."""
    if target.kind not in EXECUTION_KINDS:
        raise TargetError(
            f"proofs are executed only in a replica; target {target.name!r} is of kind {target.kind!r}"
        )


# E10 / R6-6: only a real replica can make a step Proven. Proofs in the Moto
# replica are recorded as "demonstrated" and leave every tier as computed.
PROVEN_KINDS = frozenset({"replica"})


def tier_after_proof(current: str, kind: str, demonstrated: bool, cleanup_verified: bool) -> str:
    if kind in PROVEN_KINDS and demonstrated and cleanup_verified:
        return "Proven"
    return current
