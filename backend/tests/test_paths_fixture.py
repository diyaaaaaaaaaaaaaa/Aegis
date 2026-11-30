"""The emulator lab's expected paths, scores and decisions (milestone 3 plan)."""

import copy
import json
import re
from pathlib import Path

import pytest

from aegis.paths import report
from tests.test_logical import rebuilt_text

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
P = "aegis-lab-"

# start user -> target, for the 9 admin paths (all 1 attack step)
ADMIN_PATHS = {
    "createnewpolicyversion-user": "Account admin",
    "attachuserpolicy-user": "Account admin",
    "putuserpolicy-user": "Account admin",
    "createaccesskey-user": "admin-user",
    "sts-assumerole-user": "admin-role",
    "updateassumerolepolicy-user": "locked-admin-role",
    "lambda-passrole-invoke-user": "lambda-passable-admin-role",
    "lambda-editexistingfunction-user": "lambda-exec-role",
    "ssm-sendcommand-user": "ec2-privileged-role",
}
DB = "/aegis-lab/app/db_password"


def short(name: str) -> str:
    return name.removeprefix(P)


@pytest.fixture(scope="module")
def snapshot():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rep(snapshot):
    return report.build_report(snapshot)


def test_exactly_eleven_paths_and_no_truncation(rep):
    assert rep["counts"]["paths"] == 11
    assert rep["truncated"] == []


def test_nine_admin_paths(rep):
    admin = [p for p in rep["paths"] if p["admin_control"]]
    got = {short(p["start"]["name"]): short(p["target"]["name"]) for p in admin}
    assert got == ADMIN_PATHS
    for p in admin:
        assert p["difficulty"]["steps"] == 1
        assert p["target"]["importance"] == "crown_jewel"
        assert p["tier"] == "Inferred"
        s = p["ssvc"]
        assert (s["exploitation"], s["automatable"], s["technical_impact"], s["mission_well_being"]) == (
            "public poc",
            "yes",
            "total",
            "high",
        )
        assert s["decision"] == "attend"
        expected = [1, 1] if short(p["start"]["name"]) == "ssm-sendcommand-user" else [1, 0]
        assert p["difficulty"]["weakest_exploitability"] == expected


def test_admin_paths_rank_first(rep):
    assert [p["admin_control"] for p in rep["paths"]] == [True] * 9 + [False] * 2


def test_context_hops_shown_for_lambda_and_ssm(rep):
    by_start = {short(p["start"]["name"]): p for p in rep["paths"] if p["admin_control"]}
    assert [s["type"] for s in by_start["lambda-editexistingfunction-user"]["steps"]] == [
        "CAN_EDIT_LAMBDA",
        "RUNS_AS",
    ]
    assert [s["type"] for s in by_start["ssm-sendcommand-user"]["steps"]] == [
        "CAN_SEND_COMMAND",
        "HAS_PROFILE",
        "CONTAINS_ROLE",
    ]


def test_self_escalation_shows_what_was_edited(rep):
    by_start = {short(p["start"]["name"]): p for p in rep["paths"]}
    step = by_start["createnewpolicyversion-user"]["steps"][0]
    assert step["to"]["name"] == "Account admin"
    assert step["via"]["name"] == P + "createnewpolicyversion-policy"


def _db_paths(rep):
    return sorted(
        (p for p in rep["paths"] if p["target"]["name"] == DB), key=lambda p: p["difficulty"]["steps"]
    )


def test_two_db_password_paths_are_track(rep):
    one, three = _db_paths(rep)
    for p in (one, three):
        assert p["target"]["importance"] == "high"
        assert p["ssvc"]["mission_well_being"] == "medium"
        assert p["ssvc"]["technical_impact"] == "partial"
        assert p["ssvc"]["decision"] == "track"
        note = p["target"]["secret_importance"]
        assert note["holder_importance"] == "high" and note["unlocks"] == "unknown"


def test_leaked_user_reads_db_password_in_one_step(rep):
    one, _ = _db_paths(rep)
    assert short(one["start"]["name"]) == "leaked-user"
    [step] = one["steps"]
    assert step["vector"] == "AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N"
    assert [a["metric"] for a in step["adjustments"]] == ["AT"]
    assert step["condition_keys"] == ["IpAddress:aws:SourceIp"]
    assert one["difficulty"]["weakest_exploitability"] == [1, 1]


def test_outside_chain_has_three_steps_with_expected_adjustments(rep):
    _, three = _db_paths(rep)
    assert three["start"]["name"] == "Internet" and three["start"]["start_kind"] == "outside"
    attack = [s for s in three["steps"] if s["attack"]]
    assert [s["type"] for s in attack] == ["CAN_READ_OBJECTS", "AUTHENTICATES_AS", "CAN_READ_SECRET"]
    assert [s["exploitability"] for s in attack] == [[0, 1], [0, 0], [1, 1]]
    assert [{a["metric"] for a in s["adjustments"]} for s in attack] == [{"AT"}, set(), {"AT"}]
    assert "PR:N" in attack[0]["vector"] and "PR:N" in attack[1]["vector"] and "PR:L" in attack[2]["vector"]
    free = [s for s in three["steps"] if not s["attack"]]
    assert [s["type"] for s in free] == ["HOLDS_SECRET"]
    assert three["difficulty"] == {"steps": 3, "weakest_exploitability": [1, 1], "weakest_step": 2}


def test_exposure_finding(rep):
    [x] = rep["exposures"]
    assert x["from"]["name"] == "Internet" and x["to"]["name"] == P + "app"
    assert "PR:N" in x["vector"] and "AT:P" in x["vector"]
    assert x["limited_to_source_ranges"] == 1


def test_every_path_has_a_logical_id_and_one_shortest_per_pair(rep):
    assert all(p["logical_path_id"] for p in rep["paths"])
    assert all(p["shortest_for_pair"] for p in rep["paths"])  # one path per pair in the lab


def test_logical_path_ids_survive_a_rebuild_in_another_account(snapshot):
    a = report.build_report(snapshot)
    b = report.build_report(json.loads(rebuilt_text(FIXTURE.read_text(encoding="utf-8"))))
    assert {p["logical_path_id"] for p in a["paths"]} == {p["logical_path_id"] for p in b["paths"]}
    assert {p["path_id"] for p in a["paths"]} != {p["path_id"] for p in b["paths"]}


def test_ease_ranking_puts_one_step_easy_paths_first(rep):
    by_ease = sorted(rep["paths"], key=lambda p: p["rank_ease"])
    assert by_ease[-1]["difficulty"]["steps"] == 3


# ---------------------------------------------------------------- M5: crown-jewel bucket copy


def test_crown_jewel_bucket_copy(snapshot):
    """In-memory copy only (never saved): the data bucket tagged crown_jewel."""
    snap = copy.deepcopy(snapshot)
    [bucket] = [b for b in snap["resources"]["s3"]["buckets"] if b["name"].startswith(P + "data-")]
    bucket["tags"]["aegis:importance"] = "crown_jewel"
    rep = report.build_report(snap)
    outside = [p for p in rep["paths"] if p["start"]["name"] == "Internet"]
    to_bucket = [p for p in outside if p["target"]["name"] == bucket["name"]]
    assert [p["difficulty"]["steps"] for p in to_bucket] == [1]
    assert to_bucket[0]["target"]["importance"] == "crown_jewel"
    to_key = [p for p in outside if p["target"].get("kind") == "aws_access_key_id"]
    assert len(to_key) == 1 and to_key[0]["target"]["importance"] == "crown_jewel"
    assert to_key[0]["difficulty"]["steps"] == 1


# ---------------------------------------------------------------- no values in paths.json

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
FORBIDDEN_FIELDS = {"fingerprint", "value", "values", "source_cidrs", "conditions", "content"}


def _all_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _all_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _all_keys(v)


def test_report_holds_no_values(rep):
    text = json.dumps(rep)
    bad = sorted(FORBIDDEN_FIELDS & set(_all_keys(rep)))
    if bad:
        pytest.fail(f"forbidden fields in report: {bad}", pytrace=False)
    if IP_RE.search(text):
        pytest.fail("an IP address or range is present in the report", pytrace=False)
    if KEY_RE.search(text):
        pytest.fail("an AWS access key ID pattern is present in the report", pytrace=False)


# ---------------------------------------------------------------- bucket suffix only


def _outside_db_path(snapshot_text: str) -> dict:
    rep = report.build_report(json.loads(snapshot_text))
    [p] = [p for p in rep["paths"] if p["start"]["name"] == "Internet" and p["target"]["name"] == DB]
    return p


def test_outside_chain_logical_id_ignores_the_bucket_suffix():
    """Path 11 (Internet -> bucket -> key -> leaked user -> db_password) with only the
    data bucket's random suffix changed: same logical path ID, different hash path ID."""
    text = FIXTURE.read_text(encoding="utf-8")
    [old] = set(re.findall(r"aegis-lab-data-([0-9a-f]{8})", text))
    paths = {
        s: _outside_db_path(text.replace(f"aegis-lab-data-{old}", f"aegis-lab-data-{s}"))
        for s in (old, "0a1b2c3d", "deadbeef")
    }
    buckets = {s: p["steps"][0]["to"]["name"] for s, p in paths.items()}
    assert buckets == {s: f"aegis-lab-data-{s}" for s in paths}  # the suffix really changed
    assert len({p["logical_path_id"] for p in paths.values()}) == 1
    assert len({p["path_id"] for p in paths.values()}) == 3
