import type { Data } from "./types";

const FILES = ["run", "paths", "plans", "ledger"] as const;

export async function loadData(): Promise<Data> {
  const docs = await Promise.all(
    FILES.map(async (name) => {
      const r = await fetch(`${import.meta.env.BASE_URL}data/${name}.json`, { cache: "no-store" });
      if (!r.ok) throw new Error(`data/${name}.json could not be loaded (${r.status})`);
      return r.json();
    }),
  );
  const [run, paths, plans, ledger] = docs;
  // loop.json is present only when a replica run was exported with the lab run.
  const lr = await fetch(`${import.meta.env.BASE_URL}data/loop.json`, { cache: "no-store" });
  const loop = lr.ok && (lr.headers.get("content-type") ?? "").includes("json") ? await lr.json() : null;
  return { run, paths, plans, ledger, loop };
}

export const fmtTime = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

export const humanRule = (t: string) =>
  t
    .replace(/^CAN_/, "can ")
    .toLowerCase()
    .replace(/_/g, " ");
