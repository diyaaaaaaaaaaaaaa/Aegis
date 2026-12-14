import { useState } from "react";
import { TierBadge } from "../components/Badges";
import { plain, readable, readableAction, readableName, readableRule } from "../components/names";
import type { LoopDoc, PathsDoc } from "../types";

function Yes({ ok, yes, no, danger }: { ok: boolean; yes: string; no: string; danger?: boolean }) {
  return (
    <span className={`badge ${ok ? "st-allowed" : danger ? "st-denied" : "st-neutral"}`}>
      <span className="icon" aria-hidden>
        {ok ? "✓" : "✕"}
      </span>
      {ok ? yes : no}
    </span>
  );
}

export function Proofs({ loop, paths }: { loop: LoopDoc; paths: PathsDoc }) {
  const [open, setOpen] = useState<string | null>(loop.proofs[0]?.plan_id ?? null);
  const byLogical = new Map(paths.paths.map((p) => [p.logical_path_id, p]));
  const shown = loop.proofs.length;
  const demonstrated = loop.proofs.filter((p) => p.demonstrated).length;
  const clean = loop.proofs.filter((p) => p.cleanup_verified).length;
  const f = loop.fidelity;

  return (
    <div className="stack">
      <p className="lead">
        Paths the safety policy allowed are executed in a separate replica account, never in the lab. Each proof
        acts as the path's starting identity, then every change is undone and the replica is read back to confirm
        it matches its state before the proof.
      </p>
      <div className="tiles">
        <div className="tile">
          <div className="label">Proofs run</div>
          <div className="value">{shown}</div>
          <div className="sub">replica account {loop.replica_account_id}</div>
        </div>
        <div className="tile">
          <div className="label">Demonstrated</div>
          <div className="value">
            {demonstrated}/{shown}
          </div>
        </div>
        <div className={`tile${clean === shown ? "" : " accent"}`}>
          <div className="label">Cleanup verified</div>
          <div className="value">
            {clean}/{shown}
          </div>
          <div className="sub">read back, matches the state before</div>
        </div>
        <div className="tile">
          <div className="label">Replica matches lab</div>
          <div className="value">{f.pass_rate === null ? "—" : `${Math.round(f.pass_rate * 100)}%`}</div>
          <div className="sub">{f.matched?.length ?? 0} paths found in both</div>
        </div>
      </div>

      <h2>Proofs</h2>
      {loop.proofs.map((p) => {
        const path = p.logical_path_id ? byLogical.get(p.logical_path_id) : undefined;
        const isOpen = open === p.plan_id;
        const unchecked = p.steps.filter((s) => !s.checked).length;
        return (
          <div className="path" key={p.plan_id}>
            <button className="head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : p.plan_id)}>
              <span className="rank">#{path?.rank_importance ?? "–"}</span>
              <span>
                <span className="route">
                  {readableName(p.actor)}
                  <span className="sep">→</span>
                  {path ? readable(path.target) : readableRule(p.rule)}
                </span>
                <div className="meta">
                  <b title={p.rule}>{readableRule(p.rule)}</b> · {p.steps.length} step{p.steps.length === 1 ? "" : "s"}
                  {unchecked > 0 && ` · ${unchecked} not permission-checked by the replica`}
                </div>
              </span>
              <span className="badges">
                <Yes ok={p.demonstrated} yes="Demonstrated" no="Not demonstrated" />
                <Yes ok={p.cleanup_verified} yes="Cleanup verified" no="Cleanup not verified" danger />
                {path && <TierBadge tier={path.tier} />}
              </span>
            </button>
            {isOpen && (
              <div className="body">
                <table className="grid">
                  <thead>
                    <tr>
                      <th>Step</th>
                      <th>Outcome</th>
                      <th>Permission-checked by the replica</th>
                      <th>Observed</th>
                    </tr>
                  </thead>
                  <tbody>
                    {p.steps.map((s, i) => (
                      <tr key={i}>
                        <td title={s.operation}>{readableAction(s.operation)}</td>
                        <td>{s.outcome}</td>
                        <td>{s.checked ? "yes" : "no"}</td>
                        <td className="reason">{plain(s.detail)}</td>
                      </tr>
                    ))}
                    {p.cleanup.map((s, i) => (
                      <tr key={`c${i}`}>
                        <td title={s.operation}>{readableAction(s.operation)}</td>
                        <td>cleanup: {s.outcome}</td>
                        <td>—</td>
                        <td className="reason">undo</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p className="reason" style={{ marginTop: 12 }}>
                  A demonstrated proof is evidence from the replica. The path's evidence tier stays as computed.
                </p>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
