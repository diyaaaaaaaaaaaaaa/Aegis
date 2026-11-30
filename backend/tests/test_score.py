import pytest

from aegis.paths import score
from aegis.paths.cvss_steps import score_step
from aegis.paths.search import Hop, Path

IP = [{"IpAddress": {"aws:SourceIp": "203.0.113.1/32"}}]


def hop(type_="CAN_ASSUME", src_label="User", conditions=(), tier="Inferred", attack=True):
    s = score_step(type_, src_label, list(conditions)) if attack else None
    return Hop(type_, "a", "b", attack, "control", score=s, conditions=list(conditions), tier=tier)


def path(hops, importance="crown_jewel", pid="p-0"):
    return Path("u", "assume_breach", "t", "control", importance, hops, path_id=pid)


# ---------------------------------------------------------------- tier


def test_tier_is_the_lowest_step_tier():
    assert score.path_tier(path([hop(tier="Proven"), hop(tier="Checked")])) == "Checked"
    assert score.path_tier(path([hop(tier="Proven"), hop(tier="Inferred")])) == "Inferred"


def test_context_hops_do_not_affect_tier():
    assert score.path_tier(path([hop(tier="Proven"), hop("RUNS_AS", attack=False, tier=None)])) == "Proven"


def test_unknown_tier_is_an_error():
    with pytest.raises(ValueError):
        score.path_tier(path([hop(tier="Guessed")]))


# ---------------------------------------------------------------- difficulty (M1)


def test_difficulty_is_steps_plus_weakest_pair():
    p = path(
        [
            hop("CAN_READ_OBJECTS", "Internet", IP),  # (0,1)
            hop("AUTHENTICATES_AS", "Secret"),  # (0,0)
            hop("CAN_READ_SECRET", "User", IP),  # (1,1)
        ]
    )
    d = score.difficulty(p)
    assert d == {"steps": 3, "weakest_exploitability": [1, 1], "weakest_step": 2}


def test_weakest_compares_eq1_first():
    # (1,0) is harder than (0,1): EQ1 is compared first.
    p = path([hop("CAN_READ_OBJECTS", "Internet", IP), hop("CAN_ASSUME", "User")])
    assert score.difficulty(p)["weakest_exploitability"] == [1, 0]


# ---------------------------------------------------------------- ranking


def test_importance_ranking():
    crown_long = path([hop(), hop()], "crown_jewel", "p-a")
    crown_short_hard = path([hop(conditions=IP)], "crown_jewel", "p-b")
    crown_short_easy = path([hop()], "crown_jewel", "p-c")
    high_short = path([hop()], "high", "p-d")
    got = score.rank([high_short, crown_long, crown_short_hard, crown_short_easy])
    assert [p.path_id for p in got] == ["p-c", "p-b", "p-a", "p-d"]


def test_ease_ranking():
    crown_long = path([hop(), hop()], "crown_jewel", "p-a")
    high_short = path([hop()], "high", "p-b")
    crown_short_hard = path([hop(conditions=IP)], "crown_jewel", "p-c")
    got = score.rank([crown_long, crown_short_hard, high_short], sort="ease")
    assert [p.path_id for p in got] == ["p-b", "p-c", "p-a"]


def test_ties_are_stable_by_path_id():
    a, b = path([hop()], pid="p-2"), path([hop()], pid="p-1")
    assert [p.path_id for p in score.rank([a, b])] == ["p-1", "p-2"]


def test_bad_sort_is_rejected():
    with pytest.raises(ValueError):
        score.rank([], sort="cvss")
