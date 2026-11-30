"""Checks on the committed emulator fixture (runs in CI, no AWS or Moto)."""

import json
import re
from pathlib import Path

import pytest

from aegis.discovery import schema

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"

pytestmark = pytest.mark.skipif(not FIXTURE.exists(), reason="fixture not saved yet (part 2a step 9)")


@pytest.fixture(scope="module")
def snapshot():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_fixture_passes_the_field_allow_list(snapshot):
    assert schema.validate(snapshot) == []


def test_fixture_is_from_the_emulator(snapshot):
    assert snapshot["target"] == "emulator"
    assert snapshot["account_id"] == "123456789012"  # Moto's fixed fake account


def test_fixture_is_complete(snapshot):
    assert snapshot["status"] == "complete"


def test_fixture_has_no_raw_key_ids_or_scripts():
    text = FIXTURE.read_text(encoding="utf-8")
    found_key_id = re.search(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", text) is not None
    found_script = re.search(r"export\s+[A-Z_]+=", text) is not None
    assert found_key_id is False, "an AWS access key ID pattern is present in the fixture"
    assert found_script is False, "script content is present in the fixture"
