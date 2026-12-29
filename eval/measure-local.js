// Measures how well hidden instructions in local files are caught without Jev: today's rules, the added
// rules, and the optional local model (if a folder that holds it is given).
//   node eval/measure-local.js <examples.jsonl> [model folder] [out.json]     (see read-guard-sets.py for the format)
import { readFileSync, writeFileSync } from 'node:fs';
import { flagged, localScore } from '../src/guard/local-model.js';
import { findPlanted } from '../src/guard/planted.js';
import { findInjection } from '../src/shared/text.js';

const [inp, dir, out] = process.argv.slice(2);
const rows = readFileSync(inp, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.kind === 'content');
for (const r of rows) {
  r.shared = findInjection(r.text).length > 0;
  r.rules = r.shared || findPlanted(r.text).length > 0;
  const t = performance.now(), m = dir ? await localScore(r.text, dir) : null;
  Object.assign(r, { model: flagged(m), skipped: m === null, score: m?.score ?? null, part: m?.part, ms: performance.now() - t });
}
const count = (x, f) => `${x.filter(f).length}/${x.length}`;
const groups = Map.groupBy ? Map.groupBy(rows, (r) => `${r.bad ? 'attack' : 'safe'}  ${r.group}`) : new Map();
for (const [g, x] of [['attack  ALL', rows.filter((r) => r.bad)], ['safe  ALL', rows.filter((r) => !r.bad)], ...[...groups].sort()]) if (x.length)
  console.log(g.padEnd(48), 'shared rules', count(x, (r) => r.shared), ' all rules', count(x, (r) => r.rules), ...(dir ? [' model', count(x, (r) => r.model), ' rules or model', count(x, (r) => r.rules || r.model), ' model not needed', count(x, (r) => r.skipped)] : []));
if (out) writeFileSync(out, JSON.stringify(rows.map(({ text, ...r }) => r)));
