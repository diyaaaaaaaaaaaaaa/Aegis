import { useState } from "react";
import { AllowBadge } from "../components/Badges";
import { plain, readable, readableAction, readableName } from "../components/names";
import type { PathsDoc, PlansDoc } from "../types";

const RULES = [
  ["Default deny", "An action runs only if the policy explicitly allows it."],
  ["Protected lab", "Writes to the protected lab account are denied outright."],
  ["Account binding", "Proofs are allowed only in the account registered for them, and conflicting registrations deny everything."],
  ["Trusted facts", "Account, region and ownership come from Aegis's own discovery, never from what a plan says about itself."],
  ["Kill switch", "One command stops all discovery and proofs; cleanup stays allowed."],
  ["Budgets", "At most 20 writes per plan and 100 per run."],
];

export function Safety({ plans, paths }: { plans: PlansDoc; paths: PathsDoc }) {
  const [open, setOpen] = useState<string | null>(null);
  const byId = new Map(paths.paths.map((p) => [p.path_id, p]));
  const rows = [...plans.plans].sort(
    (a, b) => (byId.get(a.path_id)?.rank_importance ?? 99) - (byId.get(b.path_id)?.rank_importance ?? 99),
  );

  return (
    <div className="stack">
      <p className="lead">
        Before Aegis may prove a path, it writes a proof plan (each action, who runs it, and how it is undone) and
        asks an OPA policy to decide every action. This is a dry run: plans are decided, and nothing is executed.
      </p>

      <div className="tiles">
        <div className="tile">
          <div className="label">Plans allowed</div>
          <div className="value">
            {plans.counts.plans_allowed}/{plans.counts.plans}
          </div>
        </div>
        <div className="tile">
          <div className="label">Actions allowed</div>
          <div className="value">{plans.counts.actions_allowed}</div>
        </div>
        <div className="tile">
          <div className="label">Actions denied</div>
          <div className="value">{plans.counts.actions_denied}</div>
        </div>
        <div className="tile">
          <div className="label">Executed</div>
          <div className="value">{plans.executed ? "Yes" : "No"}</div>
          <div className="sub">dry run</div>
        </div>
        <div className="tile">
          <div className="label">Kill switch</div>
          <div className="value">{plans.kill_switch ? "On" : "Off"}</div>
        </div>
      </div>

      <h2>How the policy decides</h2>
      <div className="two">
        {RULES.map(([t, d], i) => (
          <div className="card rule-card" key={t}>
            <span className="n">{String(i + 1).padStart(2, "0")}</span>
            <b>{t}</b>
            <div className="reason" style={{ marginTop: 4 }}>
              {d}
            </div>
          </div>
        ))}
      </div>

      <h2>Proof plans</h2>
      {rows.map((pl) => {
        const p = byId.get(pl.path_id);
        const isOpen = open === pl.plan_id;
        return (
          <div className="path" key={pl.plan_id}>
            <button className="head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : pl.plan_id)}>
              <span className="rank">#{p?.rank_importance ?? "–"}</span>
              <span>
                <span className="route">
                  {p ? readable(p.start) : readableName(pl.start)}
                  <span className="sep">→</span>
                  {p ? readable(p.target) : readableName(pl.target)}
                </span>
                <div className="meta">
                  {pl.actions.filter((a) => a.purpose === "prove").length} proof actions,{" "}
                  {pl.actions.filter((a) => a.purpose === "cleanup").length} cleanup actions
                  {pl.reasons.length > 0 && <> · {plain(pl.reasons.join("; "))}</>}
                </div>
              </span>
              <span className="badges">
                <AllowBadge allow={pl.allow} />
              </span>
            </button>
            {isOpen && (
              <div className="body">
                <table className="grid">
                  <thead>
                    <tr>
                      <th>Purpose</th>
                      <th>Operation</th>
                      <th>Runs as</th>
                      <th>Resources</th>
                      <th>Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pl.actions.map((a) => (
                      <tr key={a.id}>
                        <td>{a.purpose}</td>
                        <td title={a.operation}>{readableAction(a.operation)}</td>
                        <td className="reason" title={a.as ?? undefined}>
                          {a.as ? plain(a.as) : "—"}
                        </td>
                        <td className="reason" title={a.resources.join(", ")}>
                          {a.resources.length ? a.resources.map(plain).join(", ") : "—"}
                        </td>
                        <td>
                          <AllowBadge allow={a.allow} />
                          {a.reasons.map((r, i) => (
                            <div className="adj" key={i}>
                              {plain(r)}
                            </div>
                          ))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {pl.notes.length > 0 && (
                  <ul className="plain reason" style={{ marginTop: 8 }}>
                    {pl.notes.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
