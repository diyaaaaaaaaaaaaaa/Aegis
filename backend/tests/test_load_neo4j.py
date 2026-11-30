"""Neo4j integration test. Runs only when NEO4J_PASSWORD is set (in your own
window) and Neo4j is running locally. It uses a namespace of its own and
deletes only that namespace afterwards; the real graph ("aegis") is never
touched.
"""

import copy
import json
import os
import uuid
from pathlib import Path

import pytest

from aegis.graph.build import build
from aegis.graph.load import connect, load

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"

pytestmark = pytest.mark.skipif(not os.environ.get("NEO4J_PASSWORD"), reason="set NEO4J_PASSWORD to run")


@pytest.fixture
def ns_driver():
    driver = connect()
    ns = f"aegis-test-{uuid.uuid4().hex[:8]}"
    try:
        yield ns, driver
    finally:
        with driver.session() as s:
            s.run("MATCH (n {ns: $ns}) DETACH DELETE n", ns=ns)
        driver.close()


def state(driver, ns):
    with driver.session() as s:
        nodes = s.run(
            "MATCH (n:Aegis {ns: $ns}) RETURN n.version_id AS v, properties(n) AS p ORDER BY v", ns=ns
        ).data()
        edges = s.run(
            "MATCH (a:Aegis {ns: $ns})-[e]->(b:Aegis {ns: $ns}) "
            "RETURN a.version_id + '>' + e.edge_id AS v, properties(e) AS p ORDER BY v",
            ns=ns,
        ).data()
        cur = s.run("MATCH (n:Aegis {ns: $ns, current: true}) RETURN count(n) AS n", ns=ns).single()["n"]
        cur_e = s.run(
            "MATCH (:Aegis {ns: $ns})-[e {current: true}]->(:Aegis {ns: $ns}) RETURN count(e) AS n", ns=ns
        ).single()["n"]
    return (
        json.dumps(nodes, sort_keys=True, default=str),
        json.dumps(edges, sort_keys=True, default=str),
        cur,
        cur_e,
    )


def test_load_counts_idempotence_and_history(ns_driver):
    ns, driver = ns_driver
    snap = json.loads(FIXTURE.read_text(encoding="utf-8"))
    g = build(snap)

    load(driver, g, snap, ns=ns)
    first = state(driver, ns)
    assert first[2] == len(g.nodes)
    assert first[3] == len(g.edges)

    load(driver, g, snap, ns=ns)  # same snapshot again: nothing changes
    assert state(driver, ns) == first

    later = copy.deepcopy(snap)
    later["run_id"], later["finished_at"] = "20991231T000000Z", "2099-12-31T00:00:00Z"
    users = later["resources"]["iam"]["users"]
    gone = next(u for u in users if u["name"].endswith("sts-assumerole-user"))
    users.remove(gone)
    load(driver, build(later), later, ns=ns)
    with driver.session() as s:
        row = s.run(
            "MATCH (n:Aegis {ns: $ns, key: $k}) RETURN n.current AS c, n.valid_until AS u",
            ns=ns,
            k=gone["arn"],
        ).single()
        assert row["c"] is False and row["u"] == "2099-12-31T00:00:00Z"
        closed = s.run(
            "MATCH (:Aegis {ns: $ns})-[e:CAN_ASSUME]->() RETURN e.current AS c, e.valid_until AS u", ns=ns
        ).single()
        assert closed["c"] is False and closed["u"] == "2099-12-31T00:00:00Z"
