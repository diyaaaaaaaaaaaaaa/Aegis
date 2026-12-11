import { humanRule } from "../data";
import type { AttackPath } from "../types";

// Start -> each step's target, left to right. Attack steps are solid arrows
// labelled with their rule; free hops (no attack needed) are dashed.
// Every node and arrow carries a <title> for the hover tooltip.

const W = 172;
const H = 54;
const GAP = 118;
const PAD = 8;

function clip(s: string, n: number) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export function Chain({ path }: { path: AttackPath }) {
  const nodes = [path.start, ...path.steps.map((s) => s.to)];
  const width = PAD * 2 + nodes.length * W + (nodes.length - 1) * GAP;
  const height = H + PAD * 2 + 18;
  const y = PAD + 18;

  return (
    <div className="chain" role="img" aria-label={`Attack path from ${path.start.name} to ${path.target.name}`}>
      <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
        {path.steps.map((s, i) => {
          const x1 = PAD + (i + 1) * W + i * GAP + 4;
          const x2 = x1 + GAP - 12;
          const cy = y + H / 2;
          const label = s.attack ? humanRule(s.type) : `${humanRule(s.type)} (free)`;
          return (
            <g key={i} className={`edge${s.attack ? "" : " free"}`}>
              <title>
                {s.attack
                  ? `${s.type}: ${s.rule_reason ?? ""}${s.cvss_b !== undefined ? ` (CVSS-B ${s.cvss_b})` : ""}`
                  : `${s.type}: free hop, no attack needed`}
                {s.via ? `, via ${s.via.label} ${s.via.name}` : ""}
              </title>
              <line x1={x1} y1={cy} x2={x2} y2={cy} />
              <polygon points={`${x2},${cy - 5} ${x2 + 8},${cy} ${x2},${cy + 5}`} />
              <text x={(x1 + x2) / 2} y={cy - 9} textAnchor="middle">
                {clip(label, 22)}
              </text>
              {s.attack && s.cvss_b !== undefined && (
                <text x={(x1 + x2) / 2} y={cy + 17} textAnchor="middle">
                  CVSS-B {s.cvss_b}
                </text>
              )}
            </g>
          );
        })}
        {nodes.map((n, i) => {
          const x = PAD + i * (W + GAP);
          const cls = i === 0 ? "start" : i === nodes.length - 1 ? "goal" : "";
          return (
            <g key={i} className={`node ${cls}`}>
              <title>{`${n.label}: ${n.name}`}</title>
              <rect x={x} y={y} width={W} height={H} rx={8} />
              <text className="kind" x={x + 10} y={y + 19}>
                {i === 0 ? `start · ${n.label}` : i === nodes.length - 1 ? `target · ${n.label}` : n.label}
              </text>
              <text x={x + 10} y={y + 38}>
                {clip(n.name, 24)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
