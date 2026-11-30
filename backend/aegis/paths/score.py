"""Path tier, difficulty and ranking.

- Tier: the lowest tier of the path's attack steps (Inferred < Checked < Proven).
- Difficulty (decision M1): number of attack steps, plus the weakest step's
  exploitability pair (EQ1, EQ2) from the CVSS v4.0 spec; higher is harder,
  compared EQ1 first. CVSS-B per step is shown, not used for difficulty.
- Ranking:
  importance: target importance (crown_jewel first), then fewer steps, then the
               easier weakest step;
  ease:       fewer steps, then the easier weakest step, then target importance.
  Ties are broken by path ID so the order is stable.
"""

from __future__ import annotations

from aegis.paths.search import IMPORTANCE_RANK, Path

TIERS = ("Inferred", "Checked", "Proven")  # lowest first
SORTS = ("importance", "ease")


def path_tier(path: Path) -> str:
    tiers = [h.tier for h in path.hops if h.attack]
    unknown = [t for t in tiers if t not in TIERS]
    if unknown:
        raise ValueError(f"unknown tier(s): {unknown}")
    return min(tiers, key=TIERS.index)


def difficulty(path: Path) -> dict:
    attack = [h for h in path.hops if h.attack]
    weakest = path.weakest
    return {
        "steps": len(attack),
        "weakest_exploitability": list(weakest),
        "weakest_step": next(i for i, h in enumerate(attack) if h.score.exploitability == weakest),
    }


def _importance_key(p: Path):
    return (-IMPORTANCE_RANK[p.target_importance], p.steps, p.weakest, p.path_id)


def _ease_key(p: Path):
    return (p.steps, p.weakest, -IMPORTANCE_RANK[p.target_importance], p.path_id)


def rank(paths: list[Path], sort: str = "importance") -> list[Path]:
    if sort not in SORTS:
        raise ValueError(f"sort must be one of {SORTS}")
    return sorted(paths, key=_importance_key if sort == "importance" else _ease_key)
