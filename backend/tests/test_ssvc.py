# ruff: noqa: E501  -- the official CSV below is kept verbatim, including its long header line
"""SSVC: the table must equal CERT/CC's published CSV, row for row."""

import csv
import io
import itertools

import pytest

from aegis.paths import ssvc
from aegis.paths.search import Hop, Path

# Copied verbatim on 2026-11-30 from
# https://raw.githubusercontent.com/CERTCC/SSVC/main/data/csv/cisa/cisa_coordinator_2_0_3.csv
# Copyright 2026 Carnegie Mellon University, MIT (SEI)-style license:
# see aegis/paths/SSVC_DATA_LICENSE.txt
OFFICIAL_CSV = """row,Exploitation v1.1.0,Automatable v2.0.0,Technical Impact v1.0.0,Mission and Well-Being Impact v1.0.0,CISA Levels v1.1.0 (cisa)
0,none,no,partial,low,track
1,none,no,partial,medium,track
2,none,no,partial,high,track
3,none,no,total,low,track
4,none,no,total,medium,track
5,none,no,total,high,track*
6,none,yes,partial,low,track
7,none,yes,partial,medium,track
8,none,yes,partial,high,attend
9,none,yes,total,low,track
10,none,yes,total,medium,track
11,none,yes,total,high,attend
12,public poc,no,partial,low,track
13,public poc,no,partial,medium,track
14,public poc,no,partial,high,track*
15,public poc,no,total,low,track
16,public poc,no,total,medium,track*
17,public poc,no,total,high,attend
18,public poc,yes,partial,low,track
19,public poc,yes,partial,medium,track
20,public poc,yes,partial,high,attend
21,public poc,yes,total,low,track
22,public poc,yes,total,medium,track*
23,public poc,yes,total,high,attend
24,active,no,partial,low,track
25,active,no,partial,medium,track
26,active,no,partial,high,attend
27,active,no,total,low,track
28,active,no,total,medium,attend
29,active,no,total,high,act
30,active,yes,partial,low,attend
31,active,yes,partial,medium,attend
32,active,yes,partial,high,act
33,active,yes,total,low,attend
34,active,yes,total,medium,act
35,active,yes,total,high,act
"""


def official_rows():
    return list(csv.reader(io.StringIO(OFFICIAL_CSV)))[1:]


def test_header_names_the_versions_we_claim():
    header = next(csv.reader(io.StringIO(OFFICIAL_CSV)))
    assert header[1:] == [
        "Exploitation v1.1.0",
        "Automatable v2.0.0",
        "Technical Impact v1.0.0",
        "Mission and Well-Being Impact v1.0.0",
        "CISA Levels v1.1.0 (cisa)",
    ]


def test_all_36_rows_equal_the_official_csv():
    rows = official_rows()
    assert len(rows) == len(ssvc.ROWS) == 36
    for official, ours in zip(rows, ssvc.ROWS, strict=True):
        assert tuple(official[1:]) == ours, official[0]


def test_table_covers_every_input_combination_once():
    combos = set(
        itertools.product(
            ["none", "public poc", "active"], ["no", "yes"], ["partial", "total"], ["low", "medium", "high"]
        )
    )
    assert set(ssvc.TABLE) == combos


def _path(importance, admin_control, conditions=()):
    hop = Hop("CAN_ASSUME", "u", "t", True, "control", conditions=list(conditions))
    return Path("u", "assume_breach", "t", "control", importance, [hop], admin_control=admin_control)


@pytest.mark.parametrize(
    ("importance", "mission"), [("normal", "low"), ("high", "medium"), ("crown_jewel", "high")]
)
def test_mission_well_being_mapping(importance, mission):
    assert ssvc.path_ssvc(_path(importance, False))["mission_well_being"] == mission


def test_admin_path_is_attend():
    s = ssvc.path_ssvc(_path("crown_jewel", True))
    assert (s["exploitation"], s["automatable"], s["technical_impact"]) == ("public poc", "yes", "total")
    assert s["decision"] == "attend"


def test_high_read_path_is_track():
    assert ssvc.path_ssvc(_path("high", False))["decision"] == "track"


def test_condition_limiting_who_keeps_automatable_yes():
    s = ssvc.path_ssvc(_path("high", False, [{"IpAddress": {"aws:SourceIp": "203.0.113.1/32"}}]))
    assert s["automatable"] == "yes"


def test_needing_someone_else_makes_it_not_automatable():
    s = ssvc.path_ssvc(_path("crown_jewel", True, [{"needs_invocation_by_someone_else": True}]))
    assert s["automatable"] == "no"
    assert s["decision"] == ssvc.decide("public poc", "no", "total", "high") == "attend"


def test_every_input_has_a_reason():
    s = ssvc.path_ssvc(_path("normal", False))
    assert set(s["reasons"]) == {"exploitation", "automatable", "technical_impact", "mission_well_being"}
    assert all(s["reasons"].values())
