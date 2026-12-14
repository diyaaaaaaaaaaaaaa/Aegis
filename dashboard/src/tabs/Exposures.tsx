import { ScoreBar } from "../components/Badges";
import { readable } from "../components/names";
import type { PathsDoc } from "../types";

function ports(p: { from: number | null; to: number | null; protocol: string }[]) {
  return p
    .map((x) =>
      x.protocol === "-1"
        ? "all traffic"
        : `${x.protocol.toUpperCase()} ${x.from === x.to ? x.from : `${x.from}–${x.to}`}`,
    )
    .join(", ");
}

export function Exposures({ doc }: { doc: PathsDoc }) {
  return (
    <div>
      <p className="lead">
        Network reach from the internet to a resource. Reach alone isn't a takeover, so these are listed
        separately from attack paths and scored on their own.
      </p>
      {doc.exposures.length === 0 && <div className="card">No exposures found in this run.</div>}
      <div className="stack">
        {doc.exposures.map((x, i) => (
          <div className="card" key={i}>
            <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
              <span className="card-title">{x.finding[0].toUpperCase() + x.finding.slice(1)}</span>
              <span className="badge st-neutral">reach only, not an attack path</span>
              <span style={{ marginLeft: "auto" }}>
                <ScoreBar value={x.cvss_b} />
              </span>
            </div>
            <dl className="kv" style={{ marginTop: 16 }}>
              <dt>Route</dt>
              <dd>
                {readable(x.from)} → {x.to.label} {readable(x.to)}
              </dd>
              <dt>Ports</dt>
              <dd>{ports(x.ports)}</dd>
              <dt>Source ranges</dt>
              <dd>
                {x.limited_to_source_ranges > 0
                  ? `limited to ${x.limited_to_source_ranges} source range${x.limited_to_source_ranges === 1 ? "" : "s"}`
                  : "open to any source"}
              </dd>
              <dt>CVSS v4</dt>
              <dd>
                <span className="vec">{x.vector}</span>
                {x.adjustments.map((a, j) => (
                  <div className="adj" key={j}>
                    {a.metric} {a.from} → {a.to}: {a.reason}
                  </div>
                ))}
              </dd>
              <dt>Exploitability</dt>
              <dd>
                EQ1 {x.exploitability[0]} · EQ2 {x.exploitability[1]}
              </dd>
            </dl>
          </div>
        ))}
      </div>
    </div>
  );
}
