"""SSVC decision per path: the CISA Coordinator decision table, version 2.0.3.

Table source (CERT/CC SSVC repository, data/ folder):
https://raw.githubusercontent.com/CERTCC/SSVC/main/data/csv/cisa/cisa_coordinator_2_0_3.csv
Copyright 2026 Carnegie Mellon University. Licensed under a MIT (SEI)-style
license; the full copyright and permission notice is in SSVC_DATA_LICENSE.txt
next to this file and must stay with this table.

Columns: Exploitation v1.1.0, Automatable v2.0.0, Technical Impact v1.0.0,
Mission and Well-Being Impact v1.0.0 -> CISA Levels v1.1.0. Values are copied
exactly, including CISA's "track*" outcome.

How Aegis fills the inputs (decisions logged 2026-11-30):
- Exploitation = "public poc": every rule type is a publicly documented technique.
- Automatable = "no" only when a step needs someone else's action
  (needs_invocation_by_someone_else); a condition such as aws:SourceIp limits
  *who* can act (shown as AT:P), not whether it can be automated (decision M6).
- Technical Impact = "total" when the path ends in admin control, else "partial".
- Mission and Well-Being: target importance normal -> low, high -> medium,
  crown_jewel -> high.
"""

from __future__ import annotations

from aegis.paths.search import Path

VERSION = "CISA Coordinator 2.0.3"
SOURCE = "https://raw.githubusercontent.com/CERTCC/SSVC/main/data/csv/cisa/cisa_coordinator_2_0_3.csv"

# (exploitation, automatable, technical_impact, mission_well_being, decision)
ROWS: tuple[tuple[str, str, str, str, str], ...] = (
    ("none", "no", "partial", "low", "track"),
    ("none", "no", "partial", "medium", "track"),
    ("none", "no", "partial", "high", "track"),
    ("none", "no", "total", "low", "track"),
    ("none", "no", "total", "medium", "track"),
    ("none", "no", "total", "high", "track*"),
    ("none", "yes", "partial", "low", "track"),
    ("none", "yes", "partial", "medium", "track"),
    ("none", "yes", "partial", "high", "attend"),
    ("none", "yes", "total", "low", "track"),
    ("none", "yes", "total", "medium", "track"),
    ("none", "yes", "total", "high", "attend"),
    ("public poc", "no", "partial", "low", "track"),
    ("public poc", "no", "partial", "medium", "track"),
    ("public poc", "no", "partial", "high", "track*"),
    ("public poc", "no", "total", "low", "track"),
    ("public poc", "no", "total", "medium", "track*"),
    ("public poc", "no", "total", "high", "attend"),
    ("public poc", "yes", "partial", "low", "track"),
    ("public poc", "yes", "partial", "medium", "track"),
    ("public poc", "yes", "partial", "high", "attend"),
    ("public poc", "yes", "total", "low", "track"),
    ("public poc", "yes", "total", "medium", "track*"),
    ("public poc", "yes", "total", "high", "attend"),
    ("active", "no", "partial", "low", "track"),
    ("active", "no", "partial", "medium", "track"),
    ("active", "no", "partial", "high", "attend"),
    ("active", "no", "total", "low", "track"),
    ("active", "no", "total", "medium", "attend"),
    ("active", "no", "total", "high", "act"),
    ("active", "yes", "partial", "low", "attend"),
    ("active", "yes", "partial", "medium", "attend"),
    ("active", "yes", "partial", "high", "act"),
    ("active", "yes", "total", "low", "attend"),
    ("active", "yes", "total", "medium", "act"),
    ("active", "yes", "total", "high", "act"),
)
TABLE = {r[:4]: r[4] for r in ROWS}

MISSION = {"normal": "low", "high": "medium", "crown_jewel": "high"}
EXPLOITATION = "public poc"


def decide(exploitation: str, automatable: str, technical_impact: str, mission: str) -> str:
    return TABLE[(exploitation, automatable, technical_impact, mission)]


def path_ssvc(path: Path) -> dict:
    """Inputs, reasons and the decision for one path."""
    waits = any(
        c.get("needs_invocation_by_someone_else") for h in path.hops if h.attack for c in h.conditions
    )
    automatable = "no" if waits else "yes"
    impact = "total" if path.admin_control else "partial"
    mission = MISSION[path.target_importance]
    return {
        "table": VERSION,
        "exploitation": EXPLOITATION,
        "automatable": automatable,
        "technical_impact": impact,
        "mission_well_being": mission,
        "decision": decide(EXPLOITATION, automatable, impact, mission),
        "reasons": {
            "exploitation": "every step is a publicly documented technique",
            "automatable": (
                "a step needs someone else to invoke the function"
                if waits
                else "no step needs anyone else's action (conditions limit who, not how)"
            ),
            "technical_impact": "ends in admin control"
            if path.admin_control
            else "ends in read or partial control",
            "mission_well_being": f"target importance {path.target_importance}",
        },
    }
