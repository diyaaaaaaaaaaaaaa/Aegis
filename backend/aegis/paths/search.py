"""Bounded attack-path search over build.Graph (milestone 3).

Start points: every node with a start_kind (non-admin users and roles:
"assume_breach"; the Internet: "outside").

What each arrow gives (chaining rules):
- control of the arrow's target: CAN_ASSUME, CAN_UPDATE_TRUST,
  CAN_PASS_ROLE_TO_NEW_LAMBDA, CAN_CREATE_ACCESS_KEY, AUTHENTICATES_AS,
  CAN_EDIT_LAMBDA (the function), CAN_SEND_COMMAND (the instance);
- control of the virtual "Account admin": CAN_CREATE_POLICY_VERSION when
  grants_any_permission (the editor is attached to the policy), and
  CAN_ATTACH_USER_POLICY / CAN_PUT_USER_POLICY when self_escalation (granting
  power to *another* user does not give the attacker that power);
- read: CAN_READ_OBJECTS (the bucket), CAN_READ_SECRET (the secret);
- CAN_REACH: never part of a path; reported as an exposure finding.

Free context hops (not counted as steps, but shown):
- controlled Lambda: RUNS_AS -> role (control); HOLDS_SECRET -> secret (read)
- controlled instance: HAS_PROFILE -> profile -> CONTAINS_ROLE -> role (control);
  HOLDS_SECRET -> secret (read)
- read bucket: HOLDS_SECRET -> secrets in the readable object keys only (read)
Who can act: a controlled principal (and the Internet start) uses its attack
arrows; a read secret uses its AUTHENTICATES_AS arrow.

Targets: control of an admin principal or Account admin (the path ends), or
any node of importance crown_jewel/high reached by read or control (the
search continues). Secret importance (decision M7) = max(holder's importance,
what it directly unlocks).

Paths are simple (no repeated node) with at most MAX_STEPS attack steps.
Limits (decision M4): MAX_PER_PAIR per start->target pair (fewest steps, then
easiest), MAX_TOTAL candidate paths, TIME_BUDGET seconds; every limit hit is
reported in `truncated`.
"""

from __future__ import annotations

import hashlib
import heapq
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from aegis.graph.build import Graph
from aegis.paths import logical
from aegis.paths.cvss_steps import StepScore, score_step

MAX_STEPS = 6
MAX_PER_PAIR = 5
MAX_TOTAL = 10_000
TIME_BUDGET = 60.0

IMPORTANCE_RANK = {"normal": 0, "high": 1, "crown_jewel": 2}
CONTROL_ARROWS = {
    "CAN_ASSUME",
    "CAN_UPDATE_TRUST",
    "CAN_PASS_ROLE_TO_NEW_LAMBDA",
    "CAN_CREATE_ACCESS_KEY",
    "AUTHENTICATES_AS",
    "CAN_EDIT_LAMBDA",
    "CAN_SEND_COMMAND",
}
READ_ARROWS = {"CAN_READ_OBJECTS", "CAN_READ_SECRET"}
GRANT_ARROWS = {"CAN_CREATE_POLICY_VERSION", "CAN_ATTACH_USER_POLICY", "CAN_PUT_USER_POLICY"}
PRINCIPALS = {"User", "Role"}
# (holder label, hop type) -> access gained on the hop's target
CONTEXT_HOPS = {
    ("Lambda", "RUNS_AS"): "control",
    ("Lambda", "HOLDS_SECRET"): "read",
    ("Instance", "HAS_PROFILE"): "control",
    ("Instance", "HOLDS_SECRET"): "read",
    ("InstanceProfile", "CONTAINS_ROLE"): "control",
}


@dataclass
class Hop:
    type: str
    src: str
    dst: str  # the node this hop lands on (Account admin for grant arrows)
    attack: bool
    access: str  # "control" or "read", gained on dst
    via: str | None = None  # the arrow's real target when dst is Account admin
    score: StepScore | None = None
    conditions: list[dict] = field(default_factory=list)  # the arrow's conditions (attack hops)
    tier: str | None = None  # the arrow's confidence tier (attack hops)


@dataclass
class Path:
    start: str
    start_kind: str
    target: str
    access: str
    target_importance: str
    hops: list[Hop]
    admin_control: bool = False  # ends in control of an admin principal or Account admin
    path_id: str = ""
    logical_path_id: str | None = None
    shortest: bool = False

    @property
    def steps(self) -> int:
        return sum(1 for h in self.hops if h.attack)

    @property
    def weakest(self) -> tuple[int, int]:
        """The hardest step's exploitability pair (EQ1, EQ2); higher is harder."""
        return max(h.score.exploitability for h in self.hops if h.attack and h.score)

    @property
    def nodes(self) -> list[str]:
        return [self.start] + [h.dst for h in self.hops]


@dataclass
class Exposure:
    src: str
    dst: str
    score: StepScore
    label: str
    source_cidrs: list[str]
    ports: list


@dataclass
class SearchResult:
    paths: list[Path]
    exposures: list[Exposure]
    account_admin: str
    secrets: dict[str, dict]
    truncated: list[dict] = field(default_factory=list)
    candidates: int = 0


def account_admin_key(g: Graph) -> str:
    acct = next((n.props.get("account_id") for n in g.nodes.values() if n.label == "Account"), "unknown")
    return f"admin:account:{acct}"


def secret_importance(g: Graph) -> dict[str, dict]:
    """Decision M7: importance = max(holder's importance, what it directly unlocks)."""
    holders = {e.dst: e.src for e in g.edges.values() if e.type == "HOLDS_SECRET"}
    unlocks = {e.src: e.dst for e in g.edges.values() if e.type == "AUTHENTICATES_AS"}
    out = {}
    for key, n in g.nodes.items():
        if n.label != "Secret":
            continue
        holder = holders.get(key)
        holder_imp = (g.nodes[holder].props.get("importance") if holder in g.nodes else None) or "normal"
        user = unlocks.get(key)
        if user in g.nodes:
            u = g.nodes[user].props
            unlock_imp = "crown_jewel" if u.get("is_admin") else (u.get("importance") or "normal")
        else:
            unlock_imp = "unknown"
        imp = holder_imp
        if unlock_imp != "unknown" and IMPORTANCE_RANK[unlock_imp] > IMPORTANCE_RANK[imp]:
            imp = unlock_imp
        out[key] = {
            "importance": imp,
            "holder": holder,
            "holder_importance": holder_imp,
            "unlocks": user,
            "unlocks_importance": unlock_imp,
        }
    return out


def _grant_gives_admin(e) -> bool:
    if e.type == "CAN_CREATE_POLICY_VERSION":
        return bool(e.props.get("grants_any_permission"))
    return bool(e.props.get("self_escalation"))


def _path_id(start: str, hops: list[Hop]) -> str:
    parts = [start] + [f"{h.type}>{h.dst}" + (f"({h.via})" if h.via else "") for h in hops]
    return "p-" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def search(
    g: Graph,
    *,
    max_steps: int = MAX_STEPS,
    max_per_pair: int = MAX_PER_PAIR,
    max_total: int = MAX_TOTAL,
    time_budget: float = TIME_BUDGET,
    clock: Callable[[], float] = time.monotonic,
) -> SearchResult:
    admin = account_admin_key(g)
    secrets = secret_importance(g)
    out_edges: dict[str, list] = {}
    for e in sorted(g.edges.values(), key=lambda e: e.key):
        out_edges.setdefault(e.src, []).append(e)

    def label(key: str) -> str:
        return "AccountAdmin" if key == admin else g.nodes[key].label

    def importance(key: str, access: str) -> str | None:
        """Target importance, or None if reaching key this way is not a target."""
        if key == admin:
            return "crown_jewel"
        n = g.nodes[key]
        if access == "control" and n.label in PRINCIPALS and n.props.get("is_admin"):
            return "crown_jewel"
        imp = secrets[key]["importance"] if n.label == "Secret" else n.props.get("importance")
        return imp if imp in ("crown_jewel", "high") else None

    def moves(node: str, access: str, hops: list[Hop]):
        if node == admin:
            return
        lbl = label(node)
        can_act = access in ("start", "control") or (lbl == "Secret" and access == "read")
        for e in out_edges.get(node, []):
            if e.attack and can_act:
                if e.type in GRANT_ARROWS:
                    if _grant_gives_admin(e):
                        yield Hop(
                            e.type,
                            node,
                            admin,
                            True,
                            "control",
                            via=e.dst,
                            score=_score(e),
                            conditions=_conds(e),
                            tier=e.props.get("tier"),
                        )
                elif e.type in CONTROL_ARROWS:
                    yield Hop(
                        e.type,
                        node,
                        e.dst,
                        True,
                        "control",
                        score=_score(e),
                        conditions=_conds(e),
                        tier=e.props.get("tier"),
                    )
                elif e.type in READ_ARROWS:
                    yield Hop(
                        e.type,
                        node,
                        e.dst,
                        True,
                        "read",
                        score=_score(e),
                        conditions=_conds(e),
                        tier=e.props.get("tier"),
                    )
                # CAN_REACH and unknown arrow types never chain
            elif not e.attack and access == "control" and (lbl, e.type) in CONTEXT_HOPS:
                yield Hop(e.type, node, e.dst, False, CONTEXT_HOPS[(lbl, e.type)])
            elif not e.attack and access == "read" and lbl == "Bucket" and e.type == "HOLDS_SECRET":
                readable = set(_last_object_keys(g, hops[-1])) if hops else set()
                if g.nodes[e.dst].props.get("object_key") in readable:
                    yield Hop(e.type, node, e.dst, False, "read")

    score_cache: dict[tuple, StepScore] = {}

    def _score(e) -> StepScore:
        if e.key not in score_cache:
            score_cache[e.key] = score_step(e.type, label(e.src), e.props.get("conditions", []))
        return score_cache[e.key]

    started = clock()
    pairs: dict[tuple[str, str], list[Path]] = {}
    candidates = 0
    stopped: str | None = None
    starts = sorted(k for k, n in g.nodes.items() if n.props.get("start_kind"))
    unfinished = 0

    for si, start in enumerate(starts):
        seq = 0
        queue: list = [(0, 0, seq, start, "start", [], frozenset([start]))]
        while queue:
            if clock() - started > time_budget:
                stopped = "time"
                break
            steps, _, _, node, access, hops, seen = heapq.heappop(queue)
            for hop in moves(node, access, hops):
                if hop.dst in seen:
                    continue
                new_steps = steps + (1 if hop.attack else 0)
                if new_steps > max_steps:
                    continue
                new_hops = hops + [hop]
                ends = hop.dst == admin or bool(
                    hop.access == "control"
                    and label(hop.dst) in PRINCIPALS
                    and g.nodes[hop.dst].props.get("is_admin")
                )
                imp = importance(hop.dst, hop.access)
                if imp and new_steps >= 1:
                    path = Path(
                        start=start,
                        start_kind=g.nodes[start].props["start_kind"],
                        target=hop.dst,
                        access=hop.access,
                        target_importance=imp,
                        hops=new_hops,
                        admin_control=ends,
                    )
                    pairs.setdefault((start, hop.dst), []).append(path)
                    candidates += 1
                    if candidates >= max_total:
                        stopped = "total"
                        break
                if not ends:
                    seq += 1
                    heapq.heappush(
                        queue,
                        (new_steps, len(new_hops), seq, hop.dst, hop.access, new_hops, seen | {hop.dst}),
                    )
            if stopped:
                break
        if stopped:
            unfinished = len(starts) - si  # the current start was cut short too
            break

    ids = logical.logical_ids(g)
    ids[admin] = "account-admin"
    truncated = []
    over = 0
    paths: list[Path] = []
    for (_start, _target), found in sorted(pairs.items()):
        for p in found:
            p.path_id = _path_id(p.start, p.hops)
            p.logical_path_id = logical.logical_path_id(
                [ids.get(k) for k in p.nodes], [h.type for h in p.hops]
            )
        found.sort(key=lambda p: (p.steps, p.weakest, len(p.hops), p.path_id))
        if len(found) > max_per_pair:
            over += 1
        kept = found[:max_per_pair]
        kept[0].shortest = True
        paths.extend(kept)
    if over:
        truncated.append({"limit": "per_pair", "max": max_per_pair, "pairs_affected": over})
    if stopped == "total":
        truncated.append({"limit": "total", "max": max_total, "starts_not_finished": unfinished})
    if stopped == "time":
        truncated.append({"limit": "time", "seconds": time_budget, "starts_not_finished": unfinished})

    exposures = [
        Exposure(
            src=e.src,
            dst=e.dst,
            score=_score(e),
            label=e.props.get("label", "exposed server"),
            source_cidrs=list(e.props.get("source_cidrs", [])),
            ports=list(e.props.get("ports", [])),
        )
        for e in sorted(g.attack_edges(), key=lambda e: e.key)
        if e.type == "CAN_REACH"
    ]
    return SearchResult(paths, exposures, admin, secrets, truncated, candidates)


def _last_object_keys(g: Graph, hop: Hop) -> list[str]:
    """Readable object keys of the CAN_READ_OBJECTS arrow that gave the bucket read."""
    e = g.edges.get((hop.type, hop.src, hop.dst))
    return list(e.props.get("object_keys", [])) if e else []


def _conds(e) -> list[dict]:
    return list(e.props.get("conditions", []))
