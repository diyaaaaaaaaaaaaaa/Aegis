"""Dry-run proof plans for the emulator lab, checked by the real OPA policy."""

import copy
import json
import re
from pathlib import Path

import pytest

from aegis.evidence import ledger
from aegis.graph.build import build
from aegis.paths.search import Hop, search
from aegis.paths.search import Path as AttackPath
from aegis.safety import actions as sa
from aegis.safety import opa
from aegis.safety import plans as pl
from tests.test_opa import needs_opa

FIXTURE = Path(__file__).parent / "fixtures" / "snapshot_lab.json"
P = "aegis-lab-"

pytestmark = needs_opa


def load():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def make(snapshot, stop_file, target="emulator", files=None, mutate=None):
    g = build(snapshot)
    facts = sa.facts_from_snapshot(snapshot)
    plans = [p for p in (pl.build_plan(x, g, facts, pl.load_catalog()) for x in search(g).paths) if p]
    if mutate:
        mutate(plans)
    kw = {"files": files} if files else {}
    doc, d = pl.evaluate(target, plans, facts, stop_file=stop_file, **kw)
    return g, plans, doc


def by_start(g, doc):
    return {
        (g.nodes[p["start"]].props.get("name") or "").removeprefix(P) or p["start"]: p for p in doc["plans"]
    }


@pytest.fixture
def stop(tmp_path):
    return tmp_path / "STOP"


def test_emulator_ten_plans_allowed_and_the_outside_chain_denied_for_the_untagged_bucket(stop):
    g, _, doc = make(load(), stop)
    assert doc["opa_error"] is None and doc["executed"] is False
    assert doc["counts"]["plans"] == 11 and doc["counts"]["plans_allowed"] == 10
    [denied] = [p for p in doc["plans"] if not p["allow"]]
    assert denied["start"] == "internet"
    [bad] = [a for a in denied["actions"] if not a["allow"]]
    assert bad["operation"] == "s3:GetObject"
    assert any("not a lab resource" in r for r in bad["reasons"])  # Moto drops bucket tags


def test_with_the_bucket_tagged_all_eleven_are_allowed(stop):
    snap = load()
    for b in snap["resources"]["s3"]["buckets"]:
        b["tags"] = {"aegis:lab": "true"}
    _, _, doc = make(snap, stop)
    assert doc["counts"]["plans_allowed"] == 11 and doc["counts"]["actions_denied"] == 0


def test_every_write_with_an_undo_has_its_cleanup(stop):
    _, plans, _ = make(load(), stop)
    catalog = pl.load_catalog()
    for p in plans:
        for a in (a for a in p.actions if a.purpose == "prove"):
            step = next(s for s in catalog["rules"][a.rule]["proof"] if s["op"] == a.operation)
            undone = sorted(c.operation for c in p.actions if c.undoes == a.id)
            assert undone == sorted(step.get("undo", [])), (p.plan_id, a.operation)


def test_plan_shapes(stop):
    g, _, doc = make(load(), stop)
    s = by_start(g, doc)
    ops = {k: [a["operation"] for a in v["actions"]] for k, v in s.items()}
    assert ops["createnewpolicyversion-user"] == [
        "iam:CreatePolicyVersion",
        "iam:GetAccountSummary",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion",
    ]
    assert ops["lambda-passrole-invoke-user"] == [
        "lambda:CreateFunction",
        "lambda:InvokeFunction",
        "lambda:DeleteFunction",
    ]
    create = s["lambda-passrole-invoke-user"]["actions"][0]
    assert re.fullmatch(
        r"arn:aws:lambda:ap-south-1:123456789012:function:aegis-proof-[0-9a-f]+", create["resources"][0]
    )
    assert ops["ssm-sendcommand-user"] == ["ssm:SendCommand", "ssm:GetCommandInvocation"]
    assert any("needs no cleanup" in n for n in s["ssm-sendcommand-user"]["notes"])


def test_reach_gets_no_plan():
    g = build(load())
    reach = Hop("CAN_REACH", "internet", "i", True, "control")
    path = AttackPath("internet", "outside", "i", "control", "high", [reach], path_id="p-x")
    assert pl.build_plan(path, g, sa.facts_from_snapshot(load()), pl.load_catalog()) is None


def _files_with_targets(tmp_path, targets):
    t = tmp_path / "targets.json"
    t.write_text(json.dumps({"targets": targets}), encoding="utf-8")
    return [f for f in opa.policy_files() if f.name != "targets.json"] + [t]


def test_same_plans_against_a_real_target_are_all_denied(tmp_path, stop):
    real = {
        "lab": {"kind": "real", "account_id": "123456789012", "region": "ap-south-1", "aegis_principals": []}
    }
    _, _, doc = make(load(), stop, target="lab", files=_files_with_targets(tmp_path, real))
    assert doc["counts"]["plans_allowed"] == 0 and doc["counts"]["actions_allowed"] == 0
    for p in doc["plans"]:
        for a in p["actions"]:
            assert any("denied until milestone 7" in r for r in a["reasons"])


def test_kill_switch_denies_proofs_but_allows_cleanup(stop):
    sa.stop("test", stop_file=stop)
    _, _, doc = make(load(), stop)
    assert doc["kill_switch"] is True and doc["counts"]["plans_allowed"] == 0
    acts = [a for p in doc["plans"] for a in p["actions"]]
    assert all(not a["allow"] for a in acts if a["purpose"] == "prove")
    cleanups = [a for a in acts if a["purpose"] == "cleanup"]
    assert cleanups and all(a["allow"] for a in cleanups)


def test_plan_over_budget_is_denied(stop):
    def inflate(plans):
        p = next(p for p in plans if any(a.operation == "iam:CreateAccessKey" for a in p.actions))
        proof = next(a for a in p.actions if a.operation == "iam:CreateAccessKey")
        undo = next(a for a in p.actions if a.undoes == proof.id)
        for n in range(10):
            pr = copy.deepcopy(proof)
            pr.id = f"{proof.id}#{n}"
            un = copy.deepcopy(undo)
            un.id, un.undoes = f"{undo.id}#{n}", pr.id
            p.actions += [pr, un]

    _, _, doc = make(load(), stop, mutate=inflate)
    [p] = [p for p in doc["plans"] if not p["allow"] and p["start"] != "internet"]
    assert any("22 write actions (limit 20)" in r for r in p["reasons"])


def test_s17_discovery_says_untagged_so_denied_whatever_the_plan_claims(stop):
    snap = load()
    target_user = next(u for u in snap["resources"]["iam"]["users"] if u["name"] == P + "admin-user")
    target_user["tags"].pop("aegis:lab")

    def claim(plans):
        for p in plans:
            for a in p.actions:
                a.claims = {"tags": {"aegis:lab": "true"}, "kind": "replica", "account": "123456789012"}

    g, _, doc = make(snap, stop, mutate=claim)
    p = by_start(g, doc)["createaccesskey-user"]
    assert p["allow"] is False
    on_user = [a for a in p["actions"] if target_user["arn"] in a["resources"]]
    assert [a["operation"] for a in on_user] == ["iam:CreateAccessKey", "iam:DeleteAccessKey"]
    for a in on_user:
        assert not a["allow"] and any("not a lab resource" in r for r in a["reasons"])


# ---------------------------------------------------------------- no values


IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
FORBIDDEN = {"fingerprint", "value", "values", "conditions", "source_cidrs", "content"}


def _keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from _keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from _keys(v)


def test_plans_document_and_ledger_summary_hold_no_values(stop, tmp_path):
    _, _, doc = make(load(), stop)
    text = json.dumps(doc)
    if FORBIDDEN & set(_keys(doc)):
        pytest.fail(f"forbidden fields: {sorted(FORBIDDEN & set(_keys(doc)))}", pytrace=False)
    if IP_RE.search(text) or KEY_RE.search(text):
        pytest.fail("an IP address or key-shaped string is present in plans", pytrace=False)
    summary = pl.ledger_summary("20261130T134039Z", doc, text.encode())
    ledger.check_data("proof_plans", summary)  # raises if anything is not allowed
