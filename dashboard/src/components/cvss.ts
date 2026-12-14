// CVSS v4.0 base metrics in words (metric and value names from the FIRST CVSS v4.0
// specification). The raw vector string always stays in the hover text.

const LEVEL: Record<string, string> = { H: "high", L: "low", N: "none" };

const VALUES: Record<string, Record<string, string>> = {
  AV: { N: "over the network", A: "from an adjacent network", L: "locally", P: "with physical access" },
  AC: { L: "low complexity", H: "high complexity" },
  AT: { N: "no special requirements", P: "specific conditions needed" },
  PR: { N: "no privileges needed", L: "low privileges needed", H: "high privileges needed" },
  UI: { N: "no user interaction", P: "passive user interaction", A: "active user interaction" },
  VC: LEVEL,
  VI: LEVEL,
  VA: LEVEL,
  SC: LEVEL,
  SI: LEVEL,
  SA: LEVEL,
};

const METRIC: Record<string, string> = {
  AV: "Attack vector",
  AC: "Attack complexity",
  AT: "Attack requirements",
  PR: "Privileges required",
  UI: "User interaction",
  VC: "Target confidentiality impact",
  VI: "Target integrity impact",
  VA: "Target availability impact",
  SC: "Other systems' confidentiality impact",
  SI: "Other systems' integrity impact",
  SA: "Other systems' availability impact",
};

export const metricWords = (m: string) => METRIC[m] ?? m;
export const valueWords = (m: string, v: string) => VALUES[m]?.[v] ?? v;

function impact(m: Record<string, string>, keys: [string, string, string]) {
  const [c, i, a] = keys.map((k) => valueWords(k, m[k]));
  if (c === i && i === a) return `${c} impact on confidentiality, integrity and availability`;
  return `confidentiality ${c}, integrity ${i}, availability ${a}`;
}

/** "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H" as a sentence. */
export function vectorWords(vector: string): string {
  const m: Record<string, string> = {};
  for (const part of vector.split("/")) {
    const [k, v] = part.split(":");
    if (k && v) m[k] = v;
  }
  const need = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
  if (need.some((k) => !(k in m))) return vector;
  const a = ["AV", "AC", "AT", "PR", "UI"].map((k) => valueWords(k, m[k]));
  const text = `${a[0][0].toUpperCase()}${a[0].slice(1)}, ${a.slice(1).join(", ")}. Target system: ${impact(m, ["VC", "VI", "VA"])}. Other systems: ${impact(m, ["SC", "SI", "SA"])}.`;
  return text;
}
