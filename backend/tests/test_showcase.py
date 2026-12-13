"""The tracked showcase data (published on GitHub Pages, decision M8-1) passes the same
privacy and wording scans as every export, and shows no tier above Inferred (E10)."""

import json
import re
from pathlib import Path

import pytest

from aegis import dashboard_export as de

SHOWCASE = Path(__file__).resolve().parents[2] / "showcase" / "data"
FILES = ("run", "paths", "plans", "ledger", "loop")


@pytest.fixture(scope="module")
def docs():
    return {n: json.loads((SHOWCASE / f"{n}.json").read_text(encoding="utf-8")) for n in FILES}


def test_showcase_passes_the_export_scans(docs):
    assert de.scan(docs, de.banned_phrases()) == []


def test_showcase_is_from_the_emulator_accounts_only(docs):
    assert docs["run"]["account_id"] == de.EMULATOR_ACCOUNT
    text = json.dumps(docs)
    assert set(re.findall(r"\b\d{12}\b", text)) <= {de.EMULATOR_ACCOUNT, de.REPLICA_ACCOUNT}


def test_no_tier_above_inferred_on_emulator_data(docs):
    tiers = {p["tier"] for p in docs["paths"]["paths"]}
    tiers |= {s["tier"] for p in docs["paths"]["paths"] for s in p.get("steps", []) if s.get("tier")}
    assert tiers == {"Inferred"}
