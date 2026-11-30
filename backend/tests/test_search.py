"""Path search on small hand-built graphs (no fixture, no AWS)."""

import itertools

from aegis.graph.build import Graph
from aegis.paths import search as s

ACCT = "111122223333"
ADMIN = f"admin:account:{ACCT}"


def base() -> Graph:
    g = Graph()
    g.node("Account", f"account:{ACCT}", set(), account_id=ACCT)
    g.node("Internet", "internet", set(), name="Internet", start_kind="outside")
    return g


def user(g, name, admin=False, importance="normal"):
    g.node(
        "User",
        name,
        set(),
        name=name,
        is_admin=admin,
        importance=importance,
        start_kind=None if admin else "assume_breach",
    )
    return name


def role(g, name, admin=False, importance="normal", start=True):
    g.node(
        "Role",
        name,
        set(),
        name=name,
        is_admin=admin,
        importance=importance,
        start_kind="assume_breach" if start and not admin else None,
    )
    return name


def attack(g, type_, src, dst, conditions=None, **props):
    g.edge(type_, src, dst, set(), attack=True, tier="Inferred", conditions=conditions or [], **props)


def secret(g, holder, name, kind="password", obj=None, fingerprint="fp"):
    key = f"secret:{holder}:{obj or ''}:{name}"
    g.node("Secret", key, set(), name=name, kind=kind, location="x", fingerprint=fingerprint, object_key=obj)
    g.edge("HOLDS_SECRET", holder, key, set())
    return key


def targets(result, start=None):
    return {(p.start, p.target) for p in result.paths if start is None or p.start == start}


# ---------------------------------------------------------------- chaining rules


def test_reach_never_chains_and_is_an_exposure():
    g = base()
    g.node("Instance", "i1", set(), name="i1", importance="crown_jewel")
    g.node("InstanceProfile", "prof", set(), name="prof")
    role(g, "admin-role", admin=True)
    g.edge("HAS_PROFILE", "i1", "prof", set())
    g.edge("CONTAINS_ROLE", "prof", "admin-role", set())
    attack(g, "CAN_REACH", "internet", "i1", [{"source_cidrs": ["0.0.0.0/0"]}], source_cidrs=["0.0.0.0/0"])
    r = s.search(g)
    assert r.paths == []
    [x] = r.exposures
    assert x.dst == "i1" and x.score.rule == "CAN_REACH"


def test_bucket_read_reaches_only_secrets_in_readable_objects():
    g = base()
    g.node("Bucket", "b", set(), name="b", importance="high")
    a = secret(g, "b", "A", obj="readable.sh")
    b = secret(g, "b", "B", obj="private.sh")
    attack(g, "CAN_READ_OBJECTS", "internet", "b", object_keys=["readable.sh"])
    t = targets(s.search(g))
    assert ("internet", a) in t
    assert ("internet", b) not in t


def test_policy_version_with_grants_any_permission_reaches_account_admin():
    g = base()
    user(g, "u")
    g.node("Policy", "pol", set(), name="pol")
    attack(g, "CAN_CREATE_POLICY_VERSION", "u", "pol", grants_any_permission=True)
    [p] = s.search(g).paths
    assert p.target == ADMIN and p.target_importance == "crown_jewel"
    assert p.hops[0].via == "pol"
    assert p.logical_path_id is not None


def test_policy_version_on_someone_elses_policy_is_not_account_admin():
    g = base()
    user(g, "u")
    g.node("Policy", "pol", set(), name="pol")
    attack(g, "CAN_CREATE_POLICY_VERSION", "u", "pol", grants_any_permission=False)
    assert s.search(g).paths == []


def test_attach_policy_to_another_user_is_not_account_admin():
    g = base()
    user(g, "u")
    user(g, "other")
    attack(g, "CAN_ATTACH_USER_POLICY", "u", "other", grants_any_permission=True, self_escalation=False)
    assert ADMIN not in {p.target for p in s.search(g).paths}


def test_self_escalation_reaches_account_admin():
    g = base()
    user(g, "u")
    attack(g, "CAN_PUT_USER_POLICY", "u", "u", grants_any_permission=True, self_escalation=True)
    [p] = s.search(g).paths
    assert p.target == ADMIN and p.hops[0].via == "u"


def test_admin_control_ends_the_path():
    g = base()
    user(g, "u")
    role(g, "admin", admin=True)
    g.node("Parameter", "param", set(), name="param", importance="high")
    sec = secret(g, "param", "pw")
    attack(g, "CAN_ASSUME", "u", "admin")
    attack(g, "CAN_READ_SECRET", "admin", sec)  # admins normally have no arrows; prove it's not followed
    r = s.search(g)
    assert targets(r, "u") == {("u", "admin")}


def test_important_read_target_does_not_stop_the_search():
    g = base()
    g.node("Bucket", "b", set(), name="b", importance="high")
    key = secret(g, "b", "AWS_ACCESS_KEY_ID", kind="aws_access_key_id", obj="k")
    user(g, "admin-user", admin=True)
    attack(g, "CAN_READ_OBJECTS", "internet", "b", object_keys=["k"])
    attack(g, "AUTHENTICATES_AS", key, "admin-user", [{"secret_half_not_verified": True}])
    t = targets(s.search(g), "internet")
    assert {("internet", "b"), ("internet", key), ("internet", "admin-user")} <= t


def test_context_hops_are_free_but_shown():
    g = base()
    user(g, "u")
    g.node("Instance", "i1", set(), name="i1")
    g.node("InstanceProfile", "prof", set(), name="prof")
    role(g, "admin", admin=True)
    g.edge("HAS_PROFILE", "i1", "prof", set())
    g.edge("CONTAINS_ROLE", "prof", "admin", set())
    attack(g, "CAN_SEND_COMMAND", "u", "i1", [{"ssm_agent_status": "unknown"}])
    [p] = s.search(g).paths
    assert p.steps == 1
    assert [h.type for h in p.hops] == ["CAN_SEND_COMMAND", "HAS_PROFILE", "CONTAINS_ROLE"]
    assert [h.attack for h in p.hops] == [True, False, False]


def test_lambda_edit_reaches_its_role_and_secrets():
    g = base()
    user(g, "u")
    g.node("Lambda", "fn", set(), name="fn", importance="high")
    role(g, "exec", admin=True)
    g.edge("RUNS_AS", "fn", "exec", set())
    sec = secret(g, "fn", "TOKEN")
    attack(g, "CAN_EDIT_LAMBDA", "u", "fn")
    t = targets(s.search(g))
    assert {("u", "fn"), ("u", "exec"), ("u", sec)} <= t


def test_no_path_has_a_repeated_node():
    g = base()
    for n in "abcd":
        role(g, n)
    role(g, "admin", admin=True)
    for x, y in itertools.permutations("abcd", 2):
        attack(g, "CAN_ASSUME", x, y)
    attack(g, "CAN_ASSUME", "d", "admin")
    r = s.search(g, max_per_pair=1000)
    assert r.paths
    for p in r.paths:
        assert len(p.nodes) == len(set(p.nodes))


def _chain(g, n):
    """u -> r1 -> ... -> rn, the last one admin."""
    user(g, "u")
    prev = "u"
    for i in range(1, n + 1):
        cur = role(g, f"r{i}", admin=(i == n))
        attack(g, "CAN_ASSUME", prev, cur)
        prev = cur


def test_six_step_cap():
    g = base()
    _chain(g, 6)
    assert ("u", "r6") in targets(s.search(g))
    g = base()
    _chain(g, 7)
    assert ("u", "r7") not in targets(s.search(g))


def test_no_zero_step_paths():
    g = base()
    user(g, "u", importance="crown_jewel")
    assert s.search(g).paths == []


def test_shortest_path_is_marked_once():
    g = base()
    user(g, "u")
    role(g, "mid")
    role(g, "admin", admin=True)
    attack(g, "CAN_ASSUME", "u", "admin")
    attack(g, "CAN_ASSUME", "u", "mid")
    attack(g, "CAN_ASSUME", "mid", "admin")
    paths = [p for p in s.search(g).paths if p.start == "u" and p.target == "admin"]
    assert sorted(p.steps for p in paths) == [1, 2]
    assert [p.steps for p in paths if p.shortest] == [1]


def test_within_a_pair_easier_beats_harder_at_equal_steps():
    g = base()
    user(g, "u")
    role(g, "admin", admin=True)
    role(g, "x")
    role(g, "y")
    attack(g, "CAN_ASSUME", "u", "x", [{"IpAddress": {"aws:SourceIp": "203.0.113.1/32"}}])  # AT:P
    attack(g, "CAN_ASSUME", "u", "y")
    attack(g, "CAN_ASSUME", "x", "admin")
    attack(g, "CAN_ASSUME", "y", "admin")
    paths = [p for p in s.search(g).paths if p.start == "u" and p.target == "admin"]
    assert [p.weakest for p in paths] == [(1, 0), (1, 1)]
    assert paths[0].shortest and paths[0].hops[0].dst == "y"


# ---------------------------------------------------------------- limits (M4)


def _fan(g, width):
    """u -> m1..m{width} -> admin: `width` two-step paths for one pair."""
    user(g, "u")
    role(g, "admin", admin=True)
    for i in range(width):
        m = role(g, f"m{i}", start=False)
        attack(g, "CAN_ASSUME", "u", m)
        attack(g, "CAN_ASSUME", m, "admin")


def test_per_pair_limit_keeps_five_and_flags_it():
    g = base()
    _fan(g, 8)
    r = s.search(g)
    assert len([p for p in r.paths if p.target == "admin"]) == 5
    assert {"limit": "per_pair", "max": 5, "pairs_affected": 1} in r.truncated


def test_total_limit_stops_and_flags_it():
    g = base()
    _fan(g, 8)
    r = s.search(g, max_total=3)
    assert r.candidates == 3
    [t] = [t for t in r.truncated if t["limit"] == "total"]
    assert t["starts_not_finished"] >= 1


def test_time_limit_stops_and_flags_it():
    g = base()
    _fan(g, 8)
    ticks = itertools.count()
    r = s.search(g, time_budget=2.0, clock=lambda: float(next(ticks)))
    assert any(t["limit"] == "time" for t in r.truncated)


def test_no_truncation_flag_when_within_limits():
    g = base()
    _fan(g, 3)
    assert s.search(g).truncated == []


# ---------------------------------------------------------------- secret importance (M7)


def test_key_that_unlocks_an_admin_is_crown_jewel_even_in_a_normal_holder():
    g = base()
    g.node("Bucket", "b", set(), name="b", importance="normal")
    key = secret(g, "b", "AWS_ACCESS_KEY_ID", kind="aws_access_key_id", obj="k")
    user(g, "boss", admin=True)
    attack(g, "AUTHENTICATES_AS", key, "boss")
    info = s.secret_importance(g)[key]
    assert info["importance"] == "crown_jewel"
    assert info["holder_importance"] == "normal" and info["unlocks"] == "boss"


def test_key_unlocking_a_normal_user_keeps_the_holders_higher_value():
    g = base()
    g.node("Parameter", "p", set(), name="p", importance="high")
    key = secret(g, "p", "AWS_ACCESS_KEY_ID", kind="aws_access_key_id")
    user(g, "plain")
    attack(g, "AUTHENTICATES_AS", key, "plain")
    assert s.secret_importance(g)[key]["importance"] == "high"


def test_other_secrets_unlock_unknown_and_use_the_holder():
    g = base()
    g.node("Lambda", "fn", set(), name="fn", importance="high")
    key = secret(g, "fn", "DB_PASSWORD")
    info = s.secret_importance(g)[key]
    assert info["unlocks_importance"] == "unknown" and info["unlocks"] is None
    assert info["importance"] == "high"


def test_empty_graph():
    r = s.search(Graph())
    assert r.paths == [] and r.exposures == [] and r.truncated == []
