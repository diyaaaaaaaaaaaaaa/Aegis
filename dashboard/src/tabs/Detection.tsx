import { plain, readableRule } from "../components/names";
import type { LoopDoc } from "../types";

const SEV: Record<string, string> = { high: "st-act", medium: "st-attend", low: "st-trackstar" };

export function Detection({ loop }: { loop: LoopDoc }) {
  const d = loop.detection;
  if (!d) return <div className="card">No detection results in this run.</div>;
  const pct = (x: number | null) => (x === null ? "—" : `${Math.round(x * 100)}%`);
  const ttd = d.time_to_detect_s;

  return (
    <div className="stack">
      <p className="lead">
        Every request the replica receives is recorded. Aegis keeps only who did what to which resource (never
        keys, documents or values) and runs its detection rules while the proofs run, so the time from an action
        to its alert is measured.
      </p>
      <div className="tiles">
        <div className={`tile${d.coverage !== null && d.coverage < 1 ? " accent" : ""}`}>
          <div className="label">Proofs detected</div>
          <div className="value">{pct(d.coverage)}</div>
          <div className="sub">
            {d.per_proof.filter((p) => p.detected).length} of {d.proofs}
          </div>
        </div>
        <div className="tile">
          <div className="label">Time to detect</div>
          <div className="value">{ttd.median === null ? "—" : `${ttd.median.toFixed(0)} s`}</div>
          <div className="sub">
            median · max {ttd.max === null ? "—" : `${ttd.max.toFixed(0)} s`} · {ttd.samples} alerts timed
          </div>
        </div>
        <div className="tile">
          <div className="label">False alarms</div>
          <div className="value">{d.false_alarms}</div>
          <div className="sub">on {d.baseline_events} baseline events</div>
        </div>
        <div className="tile">
          <div className="label">Events · alerts</div>
          <div className="value">
            {d.events} · {d.alerts}
          </div>
          <div className="sub">rules version {d.rules_version}</div>
        </div>
      </div>

      <h2>Per proof</h2>
      <div className="two">
        {d.per_proof.map((p) => (
          <div className="card" key={p.plan_id} style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
            <b title={p.rule}>{readableRule(p.rule)}</b>
            <span className={`badge ${p.detected ? "st-allowed" : "st-denied"}`}>
              <span className="icon" aria-hidden>
                {p.detected ? "✓" : "✕"}
              </span>
              {p.detected ? "Detected" : "Missed"}
            </span>
          </div>
        ))}
      </div>

      <h2>Alerts</h2>
      <div className="card">
        <table className="grid">
          <thead>
            <tr>
              <th>Alert</th>
              <th>Severity</th>
              <th>Who</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {loop.alerts.map((a, i) => (
              <tr key={i}>
                <td>
                  {a.title}
                  <div className="reason">Detection rule {a.rule}</div>
                </td>
                <td>
                  <span className={`badge ${SEV[a.severity] ?? "st-neutral"}`}>{a.severity}</span>
                </td>
                <td title={a.caller}>{plain(a.caller)}</td>
                <td className="mono">{a.event_time}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
