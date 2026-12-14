import { Fragment, useState } from "react";
import { Chain } from "../components/Chain";
import { readable, readableRule } from "../components/names";
import { metricWords, valueWords, vectorWords } from "../components/cvss";
import { ImportanceBadge, ScoreBar, SsvcBadge, TierBadge } from "../components/Badges";
import type { AttackPath, PathsDoc } from "../types";

type Sort = "importance" | "ease";

const START_KIND: Record<string, string> = {
  assume_breach: "assumed foothold",
  internet: "from the internet",
  anonymous: "anonymous",
};

function eq(e: [number, number]) {
  return `EQ1 ${e[0]} · EQ2 ${e[1]}`;
}

function PathCard({ p, rank, open, toggle }: { p: AttackPath; rank: number; open: boolean; toggle: () => void }) {
  const attacks = p.steps.filter((s) => s.attack);
  return (
    <div className="path">
      <button className="head" aria-expanded={open} onClick={toggle}>
        <span className="rank">#{rank}</span>
        <span>
          <span className="route" title={`${p.start.name} → ${p.target.name}`}>
            {readable(p.start)}
            <span className="sep">→</span>
            {readable(p.target)}
          </span>
          <div className="meta">
            {START_KIND[p.start.start_kind] ?? p.start.start_kind} · {attacks.length} attack step
            {attacks.length === 1 ? "" : "s"}, {p.steps.length - attacks.length} free hop
            {p.steps.length - attacks.length === 1 ? "" : "s"} · gives {p.target.access} · weakest step{" "}
            {eq(p.difficulty.weakest_exploitability)}
          </div>
        </span>
        <span className="badges">
          <SsvcBadge decision={p.ssvc.decision} />
          <ImportanceBadge importance={p.target.importance} />
          <TierBadge tier={p.tier} />
        </span>
      </button>
      {open && (
        <div className="body">
          <Chain path={p} />
          <table className="grid">
            <thead>
              <tr>
                <th>#</th>
                <th>Step</th>
                <th>CVSS-B</th>
                <th>How it is attacked</th>
                <th>Exploitability</th>
                <th>Tier</th>
              </tr>
            </thead>
            <tbody>
              {p.steps.map((s, i) => (
                <tr key={i}>
                  <td className="num">{i + 1}</td>
                  <td>
                    <b title={s.type}>{readableRule(s.type)}</b>
                    {!s.attack && <span className="reason"> · free hop</span>}
                    <div className="reason" title={`${s.from.name} → ${s.to.name}${s.via ? ` (via ${s.via.label} ${s.via.name})` : ""}`}>
                      {readable(s.from)} → {readable(s.to)}
                      {s.via ? ` (via ${s.via.label} ${readable(s.via)})` : ""}
                    </div>
                    {s.rule_reason && <div className="reason">{s.rule_reason}</div>}
                    {s.condition_keys && s.condition_keys.length > 0 && (
                      <div className="reason">conditions: {s.condition_keys.join(", ")}</div>
                    )}
                  </td>
                  <td className="num">{s.cvss_b !== undefined ? <ScoreBar value={s.cvss_b} /> : "—"}</td>
                  <td>
                    {s.vector ? (
                      <>
                        <div className="reason" title={s.vector}>
                          {vectorWords(s.vector)}
                        </div>
                        {(s.adjustments ?? []).map((a, j) => (
                          <div className="adj" key={j}>
                            {metricWords(a.metric)}: {valueWords(a.metric, a.from)} → {valueWords(a.metric, a.to)}: {a.reason}
                          </div>
                        ))}
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="num">{s.exploitability ? eq(s.exploitability) : "—"}</td>
                  <td>{s.tier ? <TierBadge tier={s.tier} /> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3>Why SSVC says {p.ssvc.decision}</h3>
          <dl className="kv">
            {(["exploitation", "automatable", "technical_impact", "mission_well_being"] as const).map((k) => (
              <Fragment key={k}>
                <dt>{k.replace(/_/g, " ")}</dt>
                <dd>
                  <b>{p.ssvc[k]}</b> <span className="reason">· {p.ssvc.reasons[k]}</span>
                </dd>
              </Fragment>
            ))}
          </dl>
          <p className="reason">
            Decision table: {p.ssvc.table}.
          </p>
          <details className="reason">
            <summary>Technical IDs</summary>
            Path ID <span className="mono">{p.path_id}</span>
            {p.logical_path_id && (
              <>
                , logical ID <span className="mono">{p.logical_path_id}</span>
              </>
            )}
          </details>
        </div>
      )}
    </div>
  );
}

export function Paths({ doc }: { doc: PathsDoc }) {
  const [sort, setSort] = useState<Sort>("importance");
  const [open, setOpen] = useState<string | null>(doc.paths[0]?.path_id ?? null);
  const key = sort === "importance" ? "rank_importance" : "rank_ease";
  const rows = [...doc.paths].sort((a, b) => a[key] - b[key]);

  return (
    <div>
      <p className="lead">
        Every route found from a starting identity to something that matters, within the search bounds (up to{" "}
        {doc.limits.max_steps} steps, {doc.limits.max_per_pair} routes per start and target). Each attack step has a
        CVSS v4 base score; each path has an SSVC decision.
      </p>
      <div className="toolbar">
        <span className="seg" role="group" aria-label="Sort paths">
          <button aria-pressed={sort === "importance"} onClick={() => setSort("importance")}>
            Most important target
          </button>
          <button aria-pressed={sort === "ease"} onClick={() => setSort("ease")}>
            Easiest first
          </button>
        </span>
        <span className="hint">Click a path to see its steps.</span>
      </div>
      {rows.map((p) => (
        <PathCard
          key={p.path_id}
          p={p}
          rank={p[key]}
          open={open === p.path_id}
          toggle={() => setOpen(open === p.path_id ? null : p.path_id)}
        />
      ))}
    </div>
  );
}
