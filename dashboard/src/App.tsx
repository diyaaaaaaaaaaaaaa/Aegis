import { useEffect, useState } from "react";
import { fmtTime, loadData } from "./data";
import { Evidence } from "./tabs/Evidence";
import { AttackMap } from "./components/AttackMap";
import { Detection } from "./tabs/Detection";
import { Exposures } from "./tabs/Exposures";
import { Fixes } from "./tabs/Fixes";
import { Overview } from "./tabs/Overview";
import { Paths } from "./tabs/Paths";
import { Proofs } from "./tabs/Proofs";
import { DETAILS_URL, PROVENANCE } from "./provenance";
import { Safety } from "./tabs/Safety";
import type { Data } from "./types";

const BASE_TABS = ["Overview", "Attack paths", "Attack map", "Exposures", "Safety"] as const;
const LOOP_TABS = ["Proofs", "Detection", "Fixes"] as const;
type Tab = (typeof BASE_TABS)[number] | (typeof LOOP_TABS)[number] | "Evidence";

export function App() {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("Overview");

  useEffect(() => {
    loadData().then(setData, (e: Error) => setError(e.message));
  }, []);

  return (
    <>
      <header className="masthead">
        <div className="inner">
          <h1>Aegis</h1>
          <span className="tagline">Safety-constrained attack-path analysis for AWS</span>
          {data && (
            <span className="runmeta">
              Lab account <span className="mono">{data.run.account_id}</span>
              <br />
              Run {fmtTime(data.run.started_at)}
            </span>
          )}
        </div>
        <p className="provenance">
          {PROVENANCE} <a href={DETAILS_URL}>Where the results come from</a>
        </p>
      </header>

      <nav className="tabs" role="tablist">
        {[...BASE_TABS, ...(data?.loop ? LOOP_TABS : []), "Evidence" as const].map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>
            {t}
            {data && t === "Attack paths" ? ` (${data.paths.counts.paths})` : ""}
          </button>
        ))}
      </nav>

      <div className="app">
      {error && (
        <div className="card error">
          <b>No data to show.</b>
          <div className="reason">
            {error}. Run <code>python -m aegis export-dashboard &lt;run&gt;</code> in backend/ first.
          </div>
        </div>
      )}
      {!data && !error && <div className="reason">Loading…</div>}
      {data && (
        <main role="tabpanel" aria-label={tab}>
          {tab === "Overview" && <Overview data={data} />}
          {tab === "Attack paths" && <Paths doc={data.paths} />}
          {tab === "Attack map" && <AttackMap paths={data.paths.paths} />}
          {tab === "Exposures" && <Exposures doc={data.paths} />}
          {tab === "Safety" && <Safety plans={data.plans} paths={data.paths} />}
          {tab === "Evidence" && <Evidence ledger={data.ledger} />}
          {tab === "Proofs" && data.loop && <Proofs loop={data.loop} paths={data.paths} />}
          {tab === "Detection" && data.loop && <Detection loop={data.loop} />}
          {tab === "Fixes" && data.loop && <Fixes loop={data.loop} paths={data.paths} />}
        </main>
      )}
      </div>
    </>
  );
}
