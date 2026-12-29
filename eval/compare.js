// Verdicts with fixed rules alone, Jev alone, and both.  node eval/compare.js <ask-jev.js output>...
import { readFileSync } from 'node:fs';
import { withJev, JEV_CUTOFFS as C } from '../src/scanner/verdict.js';
for (const f of process.argv.slice(2)) {
  const r = JSON.parse(readFileSync(f, 'utf8')).filter((x) => typeof x.jev === 'number');
  const both = r.map((x) => withJev(x.verdict, x.findings, x.jev)), n = (v) => both.filter((x) => x === v).length;
  console.log(`${f.split('/').pop()}: ${r.length} | rules flag ${r.filter((x) => x.verdict !== 'ok').length} | Jev alone flags ${r.filter((x) => x.jev >= C.raise).length} (dependency bar ${r.filter((x) => x.jev >= C.raiseDependency).length}) | both flag ${r.length - n('ok')} (block ${n('block')}, review ${n('review')})`);
}
