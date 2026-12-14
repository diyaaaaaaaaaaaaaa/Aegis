import { humanRule } from "../data";
import { readable } from "./names";
import type { AttackPath } from "../types";

// Start -> each step's target, left to right, centred. Attack steps are solid
// arrows labelled with their rule; free hops (no attack needed) are dashed.
// Boxes and gaps are sized to their text, so names and labels show in full;
// a long chain scales down to fit the card instead of cutting text off.
// Every node and arrow carries a <title> for the hover tooltip.

const H = 54;
const PAD = 8;
const NAME_PX = 7.4; // 12.5px semibold, per character (generous)
const LABEL_PX = 6.8; // 10.5px mono, per character

export function Chain({ path }: { path: AttackPath }) {
  const nodes = [path.start, ...path.steps.map((s) => s.to)];
  const kinds = nodes.map((n, i) =>
    i === 0 ? `start · ${n.label}` : i === nodes.length - 1 ? `target · ${n.label}` : n.label,
  );
  const widths = nodes.map((n, i) => Math.max(150, Math.ceil(Math.max(readable(n).length, kinds[i].length * 0.85) * NAME_PX) + 24));
  const labels = path.steps.map((s) => (s.attack ? humanRule(s.type) : `${humanRule(s.type)} (free)`));
  const gaps = labels.map((l) => Math.max(110, Math.ceil(l.length * LABEL_PX) + 28));
  const xs: number[] = [];
  let x = PAD;
  nodes.forEach((_, i) => {
    xs.push(x);
    x += widths[i] + (gaps[i] ?? 0);
  });
  const width = x + PAD;
  const height = H + PAD * 2 + 18;
  const y = PAD + 18;

  return (
    <div className="chain" role="img" aria-label={`Attack path from ${readable(path.start)} to ${readable(path.target)}`}>
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        style={{ maxWidth: "100%", height: "auto", margin: "0 auto" }}
      >
        {path.steps.map((s, i) => {
          const x1 = xs[i] + widths[i] + 4;
          const x2 = xs[i + 1] - 12;
          const cy = y + H / 2;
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
                {labels[i]}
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
          const cls = i === 0 ? "start" : i === nodes.length - 1 ? "goal" : "";
          return (
            <g key={i} className={`node ${cls}`}>
              <title>{`${n.label}: ${readable(n)} (${n.name})`}</title>
              <rect x={xs[i]} y={y} width={widths[i]} height={H} rx={8} />
              <text className="kind" x={xs[i] + 12} y={y + 19}>
                {kinds[i]}
              </text>
              <text x={xs[i] + 12} y={y + 38}>
                {readable(n)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
