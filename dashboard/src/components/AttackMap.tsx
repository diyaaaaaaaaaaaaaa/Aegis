import { useMemo, useState } from "react";
import { humanRule } from "../data";
import { readable } from "./names";
import type { AttackPath, Ref } from "../types";

// The attack map: every attack path of a run as one graph, drawn from
// paths.json itself (no graph database). Starts on the left, then one column
// per hop (longest route from a start). Pick a path to highlight it; the rest
// dims. Every node and arrow has a <title> tooltip. The Attack paths tab is
// the table view of the same data.

const W = 170;
const H = 46;
const COL_GAP = 56;
const ROW_GAP = 12;
const PAD = 14;

type Kind = "start" | "goal" | "mid";

interface MapNode {
  key: string;
  ref: Ref;
  kind: Kind;
  col: number;
  row: number;
  paths: Set<number>;
}

interface MapEdge {
  key: string;
  from: string;
  to: string;
  type: string;
  attack: boolean;
  paths: Set<number>;
  reason?: string;
}

const nodeKey = (r: Ref) => `${r.label}|${r.name}`;

function layout(paths: AttackPath[]): { nodes: MapNode[]; edges: MapEdge[] } {
  const nodes = new Map<string, MapNode>();
  const edges = new Map<string, MapEdge>();
  const node = (r: Ref, rank: number) => {
    const k = nodeKey(r);
    const n = nodes.get(k) ?? { key: k, ref: r, kind: "mid" as Kind, col: 0, row: 0, paths: new Set<number>() };
    n.paths.add(rank);
    nodes.set(k, n);
    return n;
  };
  for (const p of paths) {
    node(p.start, p.rank_importance);
    for (const s of p.steps) {
      const a = node(s.from, p.rank_importance);
      const b = node(s.to, p.rank_importance);
      const k = `${a.key}>${b.key}>${s.type}`;
      const e = edges.get(k) ?? {
        key: k,
        from: a.key,
        to: b.key,
        type: s.type,
        attack: s.attack,
        paths: new Set<number>(),
        reason: s.rule_reason,
      };
      e.paths.add(p.rank_importance);
      edges.set(k, e);
    }
  }
  const starts = new Set(paths.map((p) => nodeKey(p.start)));
  const goals = new Set(paths.map((p) => nodeKey(p.steps[p.steps.length - 1]?.to ?? p.start)));
  for (const n of nodes.values()) n.kind = goals.has(n.key) ? "goal" : starts.has(n.key) ? "start" : "mid";

  // Column = longest route from a node with no incoming arrow (bounded: safe on a cycle).
  const incoming = new Set([...edges.values()].map((e) => e.to));
  for (let i = 0; i < nodes.size; i++) {
    let changed = false;
    for (const e of edges.values()) {
      const a = nodes.get(e.from)!;
      const b = nodes.get(e.to)!;
      if (b.col < a.col + 1 && incoming.has(b.key)) {
        b.col = a.col + 1;
        changed = true;
      }
    }
    if (!changed) break;
  }

  // Rows: first column by best path rank; later columns by the average row of what points at them.
  const cols = Math.max(0, ...[...nodes.values()].map((n) => n.col)) + 1;
  const minRank = (n: MapNode) => Math.min(...n.paths);
  for (let c = 0; c < cols; c++) {
    const inCol = [...nodes.values()].filter((n) => n.col === c);
    const score = (n: MapNode) => {
      const preds = [...edges.values()].filter((e) => e.to === n.key).map((e) => nodes.get(e.from)!);
      const placed = preds.filter((p) => p.col < c);
      return placed.length ? placed.reduce((t, p) => t + p.row, 0) / placed.length : minRank(n);
    };
    inCol
      .map((n) => ({ n, s: c === 0 ? minRank(n) : score(n) }))
      .sort((x, y) => x.s - y.s || minRank(x.n) - minRank(y.n))
      .forEach(({ n }, i) => (n.row = i));
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

function clip(s: string, n: number) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

const KIND_LABEL: Record<Kind, string> = { start: "start", goal: "target", mid: "" };

export function AttackMap({ paths }: { paths: AttackPath[] }) {
  const { nodes, edges } = useMemo(() => layout(paths), [paths]);
  const [sel, setSel] = useState<number | null>(null);
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const cols = Math.max(0, ...nodes.map((n) => n.col)) + 1;
  const colHeight = (c: number) => nodes.filter((n) => n.col === c).length * (H + ROW_GAP) - ROW_GAP;
  const tallest = Math.max(H, ...Array.from({ length: cols }, (_, c) => colHeight(c)));
  const pos = (n: MapNode) => ({
    x: PAD + n.col * (W + COL_GAP),
    y: PAD + (tallest - colHeight(n.col)) / 2 + n.row * (H + ROW_GAP),
  });
  const width = PAD * 2 + cols * W + (cols - 1) * COL_GAP;
  const height = PAD * 2 + tallest;
  const on = (s: Set<number>) => sel === null || s.has(sel);
  const tiers = [...new Set(paths.map((p) => p.tier))].join(", ");
  const selected = paths.find((p) => p.rank_importance === sel);

  return (
    <div className="stack">
      <div className="toolbar">
        <span className="hint">Highlight a path:</span>
        <span className="seg" role="group" aria-label="Highlight a path">
          <button aria-pressed={sel === null} onClick={() => setSel(null)}>
            All
          </button>
          {paths.map((p) => (
            <button
              key={p.path_id}
              aria-pressed={sel === p.rank_importance}
              onClick={() => setSel(sel === p.rank_importance ? null : p.rank_importance)}
              title={`${readable(p.start)} → ${readable(p.target)}`}
            >
              {p.rank_importance}
            </button>
          ))}
        </span>
      </div>
      <div className="reason" aria-live="polite">
        {selected ? (
          <>
            {`Path ${selected.rank_importance}: ${readable(selected.start)} → ${readable(selected.target)}, evidence tier ${selected.tier}.`}
            <ol className="am-steps">
              {selected.steps.map((s, i) => (
                <li key={i}>
                  <b>{humanRule(s.type)}</b>
                  {s.attack ? "" : " (free hop)"}: {readable(s.from)} → {readable(s.to)}
                </li>
              ))}
            </ol>
          </>
        ) : (
          `${paths.length} attack paths through ${nodes.length} resources. Evidence tier: ${tiers}.`
        )}
      </div>
      <div
        className="attack-map"
        role="img"
        aria-label={`Attack map: ${paths.length} paths, ${nodes.length} resources, ${edges.length} steps`}
      >
        <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
          <defs>
            <marker id="am-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto">
              <path d="M0,0 L10,5 L0,10 z" className="am-head" />
            </marker>
            <marker id="am-arrow-sel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto">
              <path d="M0,0 L10,5 L0,10 z" className="am-head sel" />
            </marker>
          </defs>
          {edges.map((e) => {
            const a = pos(byKey.get(e.from)!);
            const b = pos(byKey.get(e.to)!);
            const x1 = a.x + W;
            const y1 = a.y + H / 2;
            const x2 = b.x - 2;
            const y2 = b.y + H / 2;
            const mx = (x1 + x2) / 2;
            const hi = sel !== null && e.paths.has(sel);
            return (
              <g key={e.key} className={`am-edge${e.attack ? "" : " free"}${hi ? " sel" : ""}${on(e.paths) ? "" : " dim"}`}>
                <title>
                  {`${humanRule(e.type)}${e.attack ? "" : " (free hop, no attack needed)"}${e.reason ? `: ${e.reason}` : ""} · path${e.paths.size > 1 ? "s" : ""} ${[...e.paths].sort((x, y) => x - y).join(", ")}`}
                </title>
                <path d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} markerEnd={`url(#${hi ? "am-arrow-sel" : "am-arrow"})`} />
              </g>
            );
          })}
          {nodes.map((n) => {
            const { x, y } = pos(n);
            return (
              <g key={n.key} className={`am-node ${n.kind}${on(n.paths) ? "" : " dim"}`}>
                <title>{`${n.ref.label}: ${n.ref.name}${KIND_LABEL[n.kind] ? ` (${KIND_LABEL[n.kind]})` : ""}`}</title>
                <rect x={x} y={y} width={W} height={H} rx={6} />
                <text className="kind" x={x + 9} y={y + 17}>
                  {KIND_LABEL[n.kind] ? `${KIND_LABEL[n.kind]} · ${n.ref.label}` : n.ref.label}
                </text>
                <text x={x + 9} y={y + 35}>
                  {clip(readable(n.ref), 24)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <ul className="am-legend" aria-label="Legend">
        <li>
          <i className="sw start" /> Start
        </li>
        <li>
          <i className="sw mid" /> On the way
        </li>
        <li>
          <i className="sw goal" /> Target
        </li>
        <li>
          <i className="ln" /> Attack step
        </li>
        <li>
          <i className="ln free" /> Free hop (no attack needed)
        </li>
      </ul>
    </div>
  );
}
