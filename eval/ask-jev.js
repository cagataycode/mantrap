// Asks Jev about packages already read by measure-rules.js, and saves its answers.
//   node eval/ask-jev.js <output of measure-rules.js or measure-python.js> <out.json> [python]
import { readFileSync, writeFileSync } from 'node:fs';
import { ask, PACKAGE_QUESTIONS, PYTHON_QUESTIONS } from '../src/shared/jev.js';
const [inp, out, language] = process.argv.slice(2);
const questions = language === 'python' ? PYTHON_QUESTIONS : PACKAGE_QUESTIONS;
const rows = JSON.parse(readFileSync(inp, 'utf8')).filter((r) => !r.skip);
const queue = [...rows], models = new Set();
let failed = 0;
const t = performance.now();
await Promise.all(Array.from({ length: 24 }, async () => {
  while (queue.length) {
    const r = queue.shift();
    let a = await ask(r.state, questions, { timeout: 20_000 });
    if (!a) { await new Promise((ok) => setTimeout(ok, 1500)); a = await ask(r.state, questions, { timeout: 20_000 }); }
    if (a) { r.jev = a.malicious; models.add(a.model); } else failed++;
  }
}));
writeFileSync(out, JSON.stringify(rows.map(({ state, ...r }) => r)));
console.log(`${inp.split('/').pop()}: ${rows.length} asked, ${failed} failed, ${Math.round(performance.now() - t)} ms, model ${[...models]}`);
