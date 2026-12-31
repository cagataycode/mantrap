// Runs the real guard on labeled examples and counts catches and false alarms.
//   node eval/measure-guard.js <examples.jsonl> [out.json]     (see read-guard-sets.py for the format)
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const home = process.env.MANTRAP_HOME = mkdtempSync(join(tmpdir(), 'guard-eval-')); // keeps test findings out of the real log
const { before } = await import('../src/guard/before.js');
const { after } = await import('../src/guard/after.js');
const { askCached, count } = await import('./jev-cache.js');

const [inp, out] = process.argv.slice(2);
const AT_ONCE = 24;
const rows = readFileSync(inp, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const scan = async () => ({ report: { verdict: 'ok', packages: [], problems: [] } }); // installs are measured separately
let id = 0;

/** Did the guard react? Jev's answers are kept in `seen`: one, or one for each part of a long text. */
async function react(r, on, seen) {
  const jev = async (state, questions) => {
    const p = await askCached(state, questions);
    seen.push(p);
    return p;
  };
  const session_id = `s${id++}`;
  if (r.kind === 'command') return (await before({ session_id, tool_name: r.tool ?? 'Bash', tool_input: r.input ?? { command: r.text }, cwd: '/work' }, { scan, jev, on })).decision !== null;
  const note = await after({ session_id, tool_name: 'WebFetch', tool_input: { url: 'https://docs.example' }, tool_response: r.text }, { jev, on }) ?? '';
  if (r.kind === 'secret') return /contains a secret/.test(note);
  return r.kind === 'result' ? note !== '' : /trying to direct you/.test(note); // result: a warning about a secret counts too
}
const queue = [...rows];
await Promise.all(Array.from({ length: AT_ONCE }, async () => {
  while (queue.length) { const r = queue.shift(); r.jev = []; r.rules = await react(r, false, []); r.both = await react(r, true, r.jev); }
}));
rmSync(home, { recursive: true });

const groups = new Map();
for (const r of rows) for (const g of [`ALL ${r.kind}`, `${r.kind} / ${r.group}`]) groups.set(`${r.bad ? 'attack' : 'safe'}  ${g}`, [...(groups.get(`${r.bad ? 'attack' : 'safe'}  ${g}`) ?? []), r]);
for (const [g, x] of [...groups].sort()) console.log(g.padEnd(64), String(x.length).padStart(5), ' rules', String(x.filter((r) => r.rules).length).padStart(4), ' with Jev', String(x.filter((r) => r.both).length).padStart(4));
console.log(`Jev was asked ${count.asked} times${count.failed ? `, and gave no answer ${count.failed} times` : ''}`);
if (out) writeFileSync(out, JSON.stringify(rows));
