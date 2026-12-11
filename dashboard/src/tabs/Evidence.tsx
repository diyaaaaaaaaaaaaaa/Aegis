import type { LedgerDoc } from "../types";

const KIND: Record<string, string> = {
  discovery_gate: "Discovery read decisions",
  proof_plans: "Proof plan decisions",
  kill_switch: "Kill switch changes",
  paths_report: "Path reports",
  key_gate: "Key gate results",
  checks: "Policy checks",
  account_check: "Account setup checks",
};

export function Evidence({ ledger }: { ledger: LedgerDoc }) {
  const kinds = Object.entries(ledger.by_kind).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...kinds.map(([, n]) => n));
  const rate = ledger.blocked_action_rate;

  return (
    <div className="stack">
      <p className="lead">
        Every safety decision is appended to an evidence ledger. Each entry carries the hash of the one before it
        and a signature, so a removed, reordered or edited entry is detected. Only decisions and counts are kept,
        never secret values.
      </p>
      <div className="tiles">
        <div className={`tile${ledger.verified ? "" : " accent"}`}>
          <div className="label">Chain and signatures</div>
          <div className="value">{ledger.verified ? "✓ Intact" : "✕ Broken"}</div>
          <div className="sub">
            {ledger.problems} problem{ledger.problems === 1 ? "" : "s"} found
          </div>
        </div>
        <div className="tile">
          <div className="label">Entries</div>
          <div className="value">{ledger.entries}</div>
        </div>
        <div className="tile">
          <div className="label">Actions allowed</div>
          <div className="value">{ledger.actions_allowed}</div>
        </div>
        <div className="tile">
          <div className="label">Actions denied</div>
          <div className="value">{ledger.actions_denied}</div>
        </div>
        <div className="tile">
          <div className="label">Blocked-action rate</div>
          <div className="value">{rate === null ? "—" : `${(rate * 100).toFixed(1)}%`}</div>
          <div className="sub">denied ÷ all decided actions</div>
        </div>
      </div>

      <h2>Entries by kind</h2>
      <div className="card">
        <table className="grid">
          <tbody>
            {kinds.map(([k, n]) => (
              <tr key={k}>
                <td style={{ width: "40%" }}>{KIND[k] ?? k}</td>
                <td>
                  <span className="scorebar" title={`${n} entries`}>
                    <span className="track wide" aria-hidden>
                      <span className="fill" style={{ width: `${(n / max) * 100}%` }} />
                    </span>
                    <b>{n}</b>
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
