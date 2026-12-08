"""paths.json: ranked attack paths and exposure findings for one run.

Holds names, locations, kinds, vectors and scores only: never secret values,
never fingerprints, and never condition values (an aws:SourceIp condition
would otherwise carry an IP address); conditions are reported by key.
"""

from __future__ import annotations

from aegis.graph.build import Graph, build
from aegis.paths import score, search, ssvc

REPORT_VERSION = 1


def _ref(g: Graph, key: str, admin: str) -> dict:
    if key == admin:
        return {"label": "AccountAdmin", "name": "Account admin"}
    n = g.nodes[key]
    ref = {"label": n.label, "name": n.props.get("name") or key}
    if n.label == "Secret":
        ref |= {"kind": n.props.get("kind"), "location": n.props.get("location")}
        if n.props.get("object_key"):
            ref["object_key"] = n.props["object_key"]
    return ref


def condition_keys(conditions: list[dict]) -> list[str]:
    """IAM operator:key names or annotation names; values are left out."""
    out = []
    for c in conditions:
        for k, v in c.items():
            if isinstance(v, dict):
                out.extend(f"{k}:{inner}" for inner in v)
            else:
                out.append(k)
    return sorted(set(out))


def _step(g: Graph, h: search.Hop, admin: str) -> dict:
    d = {
        "type": h.type,
        "attack": h.attack,
        "from": _ref(g, h.src, admin),
        "to": _ref(g, h.dst, admin),
        "gives": h.access,
    }
    if h.via:
        d["via"] = _ref(g, h.via, admin)
    if h.attack and h.score:
        s = h.score
        d |= {
            "tier": h.tier,
            "rule_reason": s.reason,
            "base_vector": s.base_vector,
            "vector": s.vector,
            "adjustments": s.adjustments,
            "cvss_b": s.cvss_b,
            "exploitability": list(s.exploitability),
            "condition_keys": condition_keys(h.conditions),
        }
    return d


def _secret_note(g: Graph, info: dict, admin: str) -> dict:
    return {
        "importance": info["importance"],
        "holder": _ref(g, info["holder"], admin) if info["holder"] else None,
        "holder_importance": info["holder_importance"],
        "unlocks": _ref(g, info["unlocks"], admin) if info["unlocks"] else "unknown",
        "unlocks_importance": info["unlocks_importance"],
    }


def build_report(snapshot: dict, checks: dict | None = None, **search_limits) -> dict:
    g = build(snapshot)
    if checks:
        from aegis.checks.simulate import apply_checks

        apply_checks(g, checks)
    r = search.search(g, **search_limits)
    ranked = score.rank(r.paths, "importance")
    ease = {p.path_id: i + 1 for i, p in enumerate(score.rank(r.paths, "ease"))}
    paths = []
    for i, p in enumerate(ranked, 1):
        entry = {
            "rank_importance": i,
            "rank_ease": ease[p.path_id],
            "path_id": p.path_id,
            "logical_path_id": p.logical_path_id,
            "logical_path_id_note": None
            if p.logical_path_id
            else "a resource on this path has no stable identity",
            "start": _ref(g, p.start, r.account_admin) | {"start_kind": p.start_kind},
            "target": _ref(g, p.target, r.account_admin)
            | {"importance": p.target_importance, "access": p.access},
            "admin_control": p.admin_control,
            "shortest_for_pair": p.shortest,
            "tier": score.path_tier(p),
            "difficulty": score.difficulty(p),
            "ssvc": ssvc.path_ssvc(p),
            "steps": [_step(g, h, r.account_admin) for h in p.hops],
        }
        if p.target in r.secrets:
            entry["target"]["secret_importance"] = _secret_note(g, r.secrets[p.target], r.account_admin)
        paths.append(entry)
    exposures = [
        {
            "finding": x.label,
            "from": _ref(g, x.src, r.account_admin),
            "to": _ref(g, x.dst, r.account_admin),
            "ports": x.ports,
            "limited_to_source_ranges": len(x.source_cidrs),
            "vector": x.score.vector,
            "adjustments": x.score.adjustments,
            "cvss_b": x.score.cvss_b,
            "exploitability": list(x.score.exploitability),
            "note": "reach only: not a path, not a takeover",
        }
        for x in r.exposures
    ]
    return {
        "report_version": REPORT_VERSION,
        "run_id": snapshot["run_id"],
        "target": snapshot["target"],
        "ssvc_table": ssvc.VERSION,
        "limits": {
            "max_steps": search_limits.get("max_steps", search.MAX_STEPS),
            "max_per_pair": search_limits.get("max_per_pair", search.MAX_PER_PAIR),
            "max_total": search_limits.get("max_total", search.MAX_TOTAL),
            "time_budget_seconds": search_limits.get("time_budget", search.TIME_BUDGET),
        },
        "truncated": r.truncated,
        "counts": {"paths": len(paths), "exposures": len(exposures), "candidates": r.candidates},
        "paths": paths,
        "exposures": exposures,
    }


def render(report: dict, sort: str = "importance", limit: int | None = None) -> str:
    """Plain-text ranked list for the terminal."""
    key = "rank_importance" if sort == "importance" else "rank_ease"
    rows = sorted(report["paths"], key=lambda p: p[key])[:limit]
    lines = [
        f"run {report['run_id']} ({report['target']}): {report['counts']['paths']} paths, "
        f"{report['counts']['exposures']} exposure findings, sorted by {sort}"
    ]
    if report["truncated"]:
        lines.append(f"TRUNCATED: {report['truncated']}")
    for p in rows:
        d = p["difficulty"]
        steps = f"{d['steps']} step{'s' if d['steps'] != 1 else ' '}"
        lines.append(
            f"#{p[key]:<3} {p['ssvc']['decision']:<7} {p['target']['importance']:<11} "
            f"{steps} weakest {tuple(d['weakest_exploitability'])} "
            f"{p['tier']:<8} {p['start']['name']} -> {p['target']['name']}"
        )
        for s in p["steps"]:
            if s["attack"]:
                adj = ", ".join(f"{a['metric']} {a['from']}->{a['to']}" for a in s["adjustments"])
                lines.append(
                    f"       {s['type']:<28} CVSS-B {s['cvss_b']:<4} EQ {tuple(s['exploitability'])} "
                    f"-> {s['to']['name']}" + (f"  [{adj}]" if adj else "")
                )
            else:
                lines.append(f"       ({s['type']}, free hop) -> {s['to']['name']}")
    for x in report["exposures"]:
        lines.append(
            f"exposure: {x['finding']}: {x['from']['name']} -> {x['to']['name']} "
            f"CVSS-B {x['cvss_b']} EQ {tuple(x['exploitability'])} (not a path)"
        )
    return "\n".join(lines)
