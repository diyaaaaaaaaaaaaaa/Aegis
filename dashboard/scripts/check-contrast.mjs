// Decision T2: WCAG contrast for every text/background pair in contrast-pairs.json.
// Colours come from the :root block of src/styles.css, so the check follows the theme.
// Fails if any listed pair is below AA or a listed variable is missing. Pairs under
// "never" are printed for the record; keeping them out of the CSS is a review rule.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const css = readFileSync(join(root, "src", "styles.css"), "utf8");
const block = css.match(/:root\s*{([^}]*)}/);
if (!block) throw new Error("no :root block in src/styles.css");
const vars = Object.fromEntries([...block[1].matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map((m) => [m[1], m[2]]));

const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const l = c.map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2];
};
const ratio = (a, b) => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

const { pairs, never } = JSON.parse(readFileSync(join(root, "contrast-pairs.json"), "utf8"));
let failed = 0;
const color = (v) => {
  if (!vars[v]) {
    failed += 1;
    console.error(`missing colour variable ${v} in :root`);
    return "#000000";
  }
  return vars[v];
};
for (const p of pairs) {
  const r = ratio(color(p.text), color(p.bg));
  const need = p.large_only ? 3 : 4.5;
  const ok = r >= need;
  if (!ok) failed += 1;
  console.log(`${ok ? "PASS" : "FAIL"} ${r.toFixed(2).padStart(5)}:1 (needs ${need}) ${p.text} on ${p.bg}  [${p.where}]`);
}
for (const p of never) {
  const r = ratio(color(p.text), color(p.bg));
  console.log(`never ${r.toFixed(2).padStart(5)}:1 ${p.text} on ${p.bg} (${p.why})`);
}
if (failed) {
  console.error(`${failed} contrast problem(s)`);
  process.exit(1);
}
console.log("contrast check passed");
