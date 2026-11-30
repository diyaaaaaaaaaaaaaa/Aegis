"""CVSS v4.0 base vectors per rule type (attack-arrow type).

Team-approved on 2026-11-30 (docs/DECISIONS.md). Scores are always computed
from these vectors by the `cvss` library; never typed by hand. Per-arrow
adjustments (PR and AT only, by rule) are applied in cvss_steps.py.
"""

from __future__ import annotations

from dataclasses import dataclass

_TAKEOVER = "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


@dataclass(frozen=True)
class Rule:
    vector: str
    reason: str


RULES: dict[str, Rule] = {
    "CAN_CREATE_POLICY_VERSION": Rule(
        _TAKEOVER, "A low-privilege identity grants itself any permission through the IAM API"
    ),
    "CAN_ATTACH_USER_POLICY": Rule(
        _TAKEOVER, "A low-privilege identity grants itself any permission through the IAM API"
    ),
    "CAN_PUT_USER_POLICY": Rule(
        _TAKEOVER, "A low-privilege identity grants itself any permission through the IAM API"
    ),
    "CAN_CREATE_ACCESS_KEY": Rule(_TAKEOVER, "Mints working credentials for a stronger user"),
    "CAN_ASSUME": Rule(_TAKEOVER, "Takes on a stronger role (directly, or after rewriting its trust)"),
    "CAN_UPDATE_TRUST": Rule(_TAKEOVER, "Takes on a stronger role (directly, or after rewriting its trust)"),
    "CAN_PASS_ROLE_TO_NEW_LAMBDA": Rule(_TAKEOVER, "Runs own code as a stronger role through a new function"),
    "CAN_EDIT_LAMBDA": Rule(_TAKEOVER, "Replaces a function's code, which then runs as its role"),
    "CAN_SEND_COMMAND": Rule(
        "AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "Runs commands as the instance's role; needs the SSM agent online",
    ),
    "CAN_READ_SECRET": Rule(
        "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
        "Reads a stored secret; what it unlocks is scored by later steps",
    ),
    "CAN_READ_OBJECTS": Rule(
        "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "Reads bucket objects"
    ),
    "AUTHENTICATES_AS": Rule(
        "AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        "Uses a found key as its user; that user's power is scored by later steps",
    ),
    "CAN_REACH": Rule(
        "AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:L/SC:N/SI:N/SA:N",
        "All ports reachable: probing and service attacks, not a takeover",
    ),
}
