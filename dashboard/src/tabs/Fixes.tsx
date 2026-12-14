import { plain, readable, readableFix } from "../components/names";
import type { LoopDoc, PathsDoc } from "../types";

const STAGE: Record<string, string> = {
  drafted: "Drafted",
  "verified-replica": "Verified in the replica",
  "verified-lab": "Verified in the lab",
  reset: "Fix switches reset",
};

// Only the two PASS results of fix-verify; "inconclusive" or "still ..." never count.
function passed(result: string) {
  return result.startsWith("path gone") || result.startsWith("re-proof refused by the replica");
}

export function Fixes({ loop, paths }: { loop: LoopDoc; paths: PathsDoc }) {
  const byLogical = new Map(paths.paths.map((p) => [p.logical_path_id, p]));
  const closed = loop.fixes.filter((f) => f.stage === "verified-lab" && passed(f.result));

  return (
    <div className="stack">
      <p className="lead">
        Aegis drafts a fix as a reviewed switch in the lab's infrastructure code. A person reviews the plan and
        applies it, first to the replica (where the proof must now fail, or the path must disappear) and then to
        the lab, which is discovered again to confirm the path is gone.
      </p>
      <div className="tiles">
        <div className="tile">
          <div className="label">Paths closed</div>
          <div className="value">{closed.length}</div>
          <div className="sub">confirmed by re-discovery of the lab</div>
        </div>
        <div className="tile">
          <div className="label">Fix steps recorded</div>
          <div className="value">{loop.fixes.length}</div>
          <div className="sub">each one a signed ledger entry</div>
        </div>
      </div>

      <h2>Fix history</h2>
      <div className="card">
        <table className="grid">
          <thead>
            <tr>
              <th>When</th>
              <th>Stage</th>
              <th>Where</th>
              <th>Fix</th>
              <th>Path</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {loop.fixes.map((f, i) => {
              const p = f.logical_path_id ? byLogical.get(f.logical_path_id) : undefined;
              const verified = f.stage.startsWith("verified");
              return (
                <tr key={i}>
                  <td className="mono">{f.time}</td>
                  <td>{STAGE[f.stage] ?? f.stage}</td>
                  <td>{f.env}</td>
                  <td title={f.fix_ids.join(", ")}>{f.fix_ids.map(readableFix).join(", ") || "—"}</td>
                  <td>{p ? `#${p.rank_importance} ${readable(p.start)} → ${readable(p.target)}` : "—"}</td>
                  <td>
                    {verified ? (
                      <span className={`badge ${passed(f.result) ? "st-allowed" : "st-denied"}`}>
                        <span className="icon" aria-hidden>
                          {passed(f.result) ? "✓" : "✕"}
                        </span>
                        {plain(f.result)}
                      </span>
                    ) : (
                      <span className="reason">{plain(f.result)}</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
