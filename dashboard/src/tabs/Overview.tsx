import { Fragment } from "react";
import { fmtTime } from "../data";
import type { Data } from "../types";

const STAGES = [
  { name: "Discover", text: "Read-only inventory of IAM, EC2, S3, Lambda, SSM, CloudTrail" },
  { name: "Graph", text: "Who can do what to which resource, as a graph" },
  { name: "Paths", text: "Bounded search for routes from a foothold to what matters" },
  { name: "Score", text: "CVSS v4 per step, SSVC per path, ranked" },
  { name: "Safety", text: "Every proof action decided by an OPA policy first" },
  { name: "Evidence", text: "Hash-chained, signed ledger of every decision" },
];

const DONE = [
  "Lab as code (OpenTofu)",
  "Read-only discovery and snapshots",
  "Policy evaluator, reachability and graph",
  "Attack paths, CVSS v4 steps, SSVC ranking",
  "OPA safety policy, evidence ledger, dry-run proof plans",
  "Account access controls and key gate",
];

export function Overview({ data }: { data: Data }) {
  const { run, paths, plans, ledger } = data;
  const resources = Object.values(run.resources).reduce(
    (n, svc) => n + Object.values(svc).reduce((a, b) => a + b, 0),
    0,
  );
  const services = Object.entries(run.services);
  const complete = services.filter(([, ok]) => ok).length;
  const loop = data.loop;
  const done = [...DONE];
  if (loop && loop.proofs.length > 0 && loop.proofs.every((p) => p.cleanup_verified)) {
    done.push("Replica proofs with verified cleanup");
  }
  if (loop?.detection && loop.fixes.some((f) => f.stage === "verified-lab" && f.result.startsWith("path gone"))) {
    done.push("Detection rules and a verified fix loop");
  }
  const top = paths.paths.filter((p) => p.ssvc.decision === "act" || p.ssvc.decision === "attend").length;

  return (
    <div className="stack">
      <h2>How Aegis works</h2>
      <div className="pipeline">
        {STAGES.map((s, i) => (
          <Fragment key={s.name}>
            {i > 0 && (
              <span className="arrow" aria-hidden>
                →
              </span>
            )}
            <div className="stage">
              <span className="num">{String(i + 1).padStart(2, "0")}</span>
              <b>{s.name}</b>
              <span className="text">{s.text}</span>
            </div>
          </Fragment>
        ))}
      </div>

      <h2>This run</h2>
      <div className="tiles">
        <div className="tile">
          <div className="label">Resources read</div>
          <div className="value">{resources}</div>
          <div className="sub">
            {complete} of {services.length} services complete
          </div>
        </div>
        <div className="tile">
          <div className="label">Attack paths</div>
          <div className="value">{paths.counts.paths}</div>
          <div className="sub">{top} rated Attend or Act</div>
        </div>
        <div className="tile">
          <div className="label">Exposures</div>
          <div className="value">{paths.counts.exposures}</div>
          <div className="sub">reach only</div>
        </div>
        <div className="tile">
          <div className="label">Proof plans allowed</div>
          <div className="value">
            {plans.counts.plans_allowed}/{plans.counts.plans}
          </div>
          <div className="sub">decided by OPA, dry run</div>
        </div>
        <div className={`tile${ledger.verified ? "" : " accent"}`}>
          <div className="label">Evidence ledger</div>
          <div className="value">{ledger.verified ? "✓ Intact" : "✕ Broken"}
          </div>
          <div className="sub">{ledger.entries} signed entries</div>
        </div>
        {loop?.detection && (
          <div className="tile">
            <div className="label">Proofs detected</div>
            <div className="value">
              {loop.detection.coverage === null ? "—" : `${Math.round(loop.detection.coverage * 100)}%`}
            </div>
            <div className="sub">{loop.proofs.length} proofs run in the replica</div>
          </div>
        )}
      </div>

      <div className="card">
        <dl className="kv">
          <dt>Lab account</dt>
          <dd className="mono">{run.account_id}</dd>
          <dt>Region</dt>
          <dd className="mono">{run.region}</dd>
          <dt>Run</dt>
          <dd>
            <span className="mono">{run.run_id}</span> · {fmtTime(run.started_at)}
          </dd>
          <dt>Services</dt>
          <dd>
            {services.map(([s, ok]) => (
              <span key={s} style={{ marginRight: 12 }}>
                <span aria-hidden>{ok ? "✓" : "✕"}</span>{" "}
                {s}
              </span>
            ))}
          </dd>
        </dl>
      </div>

      <h2>Built so far</h2>
      <div className="milestones">
        {done.map((m, i) => (
          <span className="milestone" key={m}>
            <span className="n">{i + 1}</span>
            <span>
              <span className="tick" aria-hidden>
                ✓{" "}
              </span>
              {m}
            </span>
          </span>
        ))}
      </div>
    </div>
  );
}
