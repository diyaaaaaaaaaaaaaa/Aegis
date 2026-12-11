import { useEffect, useState } from "react";
import { fmtTime, loadData } from "./data";
import { Evidence } from "./tabs/Evidence";
import { Exposures } from "./tabs/Exposures";
import { Overview } from "./tabs/Overview";
import { Paths } from "./tabs/Paths";
import { Safety } from "./tabs/Safety";
import type { Data } from "./types";

const TABS = ["Overview", "Attack paths", "Exposures", "Safety", "Evidence"] as const;
type Tab = (typeof TABS)[number];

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
      </header>

      <nav className="tabs" role="tablist">
        {TABS.map((t) => (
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
          {tab === "Exposures" && <Exposures doc={data.paths} />}
          {tab === "Safety" && <Safety plans={data.plans} paths={data.paths} />}
          {tab === "Evidence" && <Evidence ledger={data.ledger} />}
        </main>
      )}
      </div>
    </>
  );
}
