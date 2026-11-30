import itertools

import pytest

from aegis.paths import cvss_steps as cs
from aegis.paths.rules import RULES

# Published by FIRST: https://www.first.org/cvss/v4.0/examples (checked 2026-11-30)
FIRST_EXAMPLES = [
    ("AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3),
    ("AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7),
    ("AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 8.3),
    ("AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 4.6),
    ("AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1),
    ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 6.9),
    ("AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N", 5.9),
    ("AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 9.4),
]

IP_COND = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}


@pytest.mark.parametrize(("vector", "score"), FIRST_EXAMPLES)
def test_library_matches_first_examples(vector, score):
    assert cs.cvss_b(vector) == score


def test_every_rule_is_a_valid_base_vector_in_spec_order():
    for name, rule in RULES.items():
        assert cs.fmt(cs.parse(rule.vector)) == rule.vector, name
        assert 0.0 <= cs.cvss_b(rule.vector) <= 10.0


def test_approved_rule_scores():
    # Team-approved 2026-11-30; scores come from the library.
    assert cs.cvss_b(RULES["CAN_ASSUME"].vector) == 9.4
    assert cs.cvss_b(RULES["CAN_SEND_COMMAND"].vector) == 9.0
    assert cs.cvss_b(RULES["CAN_READ_SECRET"].vector) == 7.1
    assert cs.cvss_b(RULES["CAN_READ_OBJECTS"].vector) == 8.7
    assert cs.cvss_b(RULES["AUTHENTICATES_AS"].vector) == 6.9
    assert cs.cvss_b(RULES["CAN_REACH"].vector) == 6.9


# ---------------------------------------------------------------- PR rule


def test_read_objects_from_internet_keeps_pr_none():
    s = cs.score_step("CAN_READ_OBJECTS", "Internet", [])
    assert "PR:N" in s.vector and s.adjustments == []


def test_read_objects_from_a_user_becomes_pr_low_with_reason():
    s = cs.score_step("CAN_READ_OBJECTS", "User", [])
    assert "PR:L" in s.vector
    [adj] = s.adjustments
    assert adj["metric"] == "PR" and adj["from"] == "N" and adj["to"] == "L" and adj["reason"]


def test_found_key_is_unauthenticated():
    s = cs.score_step("AUTHENTICATES_AS", "Secret", [{"secret_half_not_verified": True}])
    assert "PR:N" in s.vector and s.adjustments == []


def test_principal_source_keeps_pr_low():
    s = cs.score_step("CAN_ASSUME", "User", [])
    assert s.vector == RULES["CAN_ASSUME"].vector and s.adjustments == []


# ---------------------------------------------------------------- AT rule


def test_iam_condition_sets_at_present_with_reason():
    s = cs.score_step("CAN_READ_SECRET", "User", [IP_COND])
    assert "AT:P" in s.vector
    [adj] = s.adjustments
    assert adj["metric"] == "AT" and adj["to"] == "P" and adj["reason"]


def test_source_cidrs_sets_at_present():
    s = cs.score_step("CAN_REACH", "Internet", [{"source_cidrs": ["203.0.113.10/32"]}])
    assert "AT:P" in s.vector


@pytest.mark.parametrize(
    "annotation",
    [
        {"ssm_agent_status": "unknown"},
        {"secret_half_not_verified": True},
        {"key_status": "Active"},
        {"needs_invocation_by_someone_else": True},
    ],
)
def test_internal_annotations_do_not_change_at(annotation):
    s = cs.score_step("CAN_READ_SECRET", "User", [annotation])
    assert "AT:N" in s.vector and s.adjustments == []


def test_rule_default_at_present_is_not_adjusted_again():
    s = cs.score_step("CAN_SEND_COMMAND", "User", [IP_COND, {"ssm_agent_status": "unknown"}])
    assert "AT:P" in s.vector and s.adjustments == []


def test_both_adjustments_together():
    s = cs.score_step("CAN_READ_OBJECTS", "User", [IP_COND])
    assert {a["metric"] for a in s.adjustments} == {"PR", "AT"}
    assert s.cvss_b == cs.cvss_b(s.vector)


# ---------------------------------------------------------------- EQ levels


def _spec_eq1(av, pr, ui):
    # Written from the spec text, independently of the implementation.
    if av == "N" and pr == "N" and ui == "N":
        return 0
    if "N" in (av, pr, ui) and av != "P":
        return 1
    return 2


@pytest.mark.parametrize(
    ("av", "ac", "at", "pr", "ui"),
    list(itertools.product("NALP", "LH", "NP", "NLH", "NPA")),
)
def test_eq_levels_for_every_exploitability_combination(av, ac, at, pr, ui):
    vector = f"AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    eq2 = 0 if (ac == "L" and at == "N") else 1
    assert cs.eq_levels(vector) == (_spec_eq1(av, pr, ui), eq2)


def test_eq_levels_ignore_impact():
    a = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    b = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cs.eq_levels(a) == cs.eq_levels(b) == (0, 0)


def test_bad_order_is_rejected():
    with pytest.raises(ValueError):
        cs.parse("AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
