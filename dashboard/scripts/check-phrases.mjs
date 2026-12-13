// Decisions E8 and E9: the dashboard must never display a banned phrase.
// Scans all of our own text: src/ (every .ts/.tsx/.css), index.html, and the built
// dist/ HTML and CSS. The built .js bundle is skipped: it also holds React's own
// minified internals (names like "pendingProps"), which are never displayed, and
// every displayed string in it comes from src/, which is scanned.
// Reports file and line only, never the surrounding text. Exit 1 on any hit.

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const { phrases, allowed_once } = JSON.parse(readFileSync(join(root, "banned-phrases.json"), "utf8"));
// Decision M8-3: each allowed sentence is removed before matching and must occur
// exactly once across src/ (as one unbroken string). Anything else still fails.
const allowed = allowed_once?.sentences ?? [];
const allowedSeen = new Map(allowed.map((a) => [a, 0]));
const escaped = phrases.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
const banned = new RegExp(`\\b(?:${escaped.join("|")})\\b`, "i");

function* files(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* files(p);
    else if (/\.(tsx?|css|html)$/.test(name)) yield p;
  }
}

const dirs = [join(root, "src"), join(root, "dist")].filter((d) => existsSync(d));
dirs.push(join(root, "index.html"));
let hits = 0;
for (const d of dirs) {
  const list = statSync(d).isDirectory() ? [...files(d)] : [d];
  for (const f of list) {
    readFileSync(f, "utf8")
      .split("\n")
      .forEach((line, i) => {
        let text = line;
        for (const a of allowed) {
          if (text.includes(a)) {
            if (relative(root, f).startsWith("src")) allowedSeen.set(a, allowedSeen.get(a) + text.split(a).length - 1);
            text = text.split(a).join(" ");
          }
        }
        const m = text.match(banned);
        if (m) {
          hits += 1;
          console.error(`${relative(root, f)}:${i + 1}: banned phrase "${m[0].toLowerCase()}"`);
        }
      });
  }
}
for (const [a, n] of allowedSeen) {
  if (n !== 1) {
    hits += 1;
    console.error(`allowed sentence found ${n} times in src/ (must be exactly 1): "${a.slice(0, 40)}..."`);
  }
}
if (hits) {
  console.error(`${hits} banned phrase(s) found`);
  process.exit(1);
}
console.log(`phrase check passed (${dirs.length} locations)`);
