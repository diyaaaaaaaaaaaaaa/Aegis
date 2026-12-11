// Statuses (decision T3): always an icon and a text label; colour only helps.
// Wine is kept for danger (Denied, Act).

const SSVC: Record<string, { cls: string; icon: string; label: string }> = {
  track: { cls: "st-track", icon: "○", label: "Track" },
  "track*": { cls: "st-trackstar", icon: "◇", label: "Track*" },
  attend: { cls: "st-attend", icon: "●", label: "Attend" },
  act: { cls: "st-act", icon: "▲", label: "Act" },
};

export function SsvcBadge({ decision }: { decision: string }) {
  const s = SSVC[decision] ?? { cls: "st-neutral", icon: "○", label: decision };
  return (
    <span className={`badge ${s.cls}`} title={`SSVC decision: ${s.label}`}>
      <span className="icon" aria-hidden>
        {s.icon}
      </span>
      SSVC {s.label}
    </span>
  );
}

// Evidence meter: Inferred 1/3, Checked 2/3, Checked (identity only) 2/3, Proven 3/3.
const TIER_LEVEL: Record<string, number> = {
  Inferred: 1,
  Checked: 2,
  "Checked (identity only)": 2,
  Proven: 3,
};

export function TierBadge({ tier }: { tier: string }) {
  const level = TIER_LEVEL[tier] ?? 0;
  return (
    <span className="tier" title={`Evidence tier: ${tier} (${level} of 3)`}>
      <span className="meter" aria-hidden>
        {[1, 2, 3].map((i) => (
          <i key={i} className={i <= level ? "on" : ""} />
        ))}
      </span>
      {tier}
    </span>
  );
}

export function AllowBadge({ allow }: { allow: boolean }) {
  return (
    <span className={`badge ${allow ? "st-allowed" : "st-denied"}`} title={allow ? "OPA allowed" : "OPA denied"}>
      <span className="icon" aria-hidden>
        {allow ? "✓" : "✕"}
      </span>
      {allow ? "Allowed" : "Denied"}
    </span>
  );
}

export function ImportanceBadge({ importance }: { importance: string }) {
  return <span className="badge st-neutral">{importance.replace(/_/g, " ")}</span>;
}

export function ScoreBar({ value }: { value: number }) {
  return (
    <span className="scorebar" title={`CVSS-B ${value} of 10`}>
      <span className="track" aria-hidden>
        <span className="fill" style={{ width: `${value * 10}%` }} />
      </span>
      <b>{value.toFixed(1)}</b>
    </span>
  );
}
