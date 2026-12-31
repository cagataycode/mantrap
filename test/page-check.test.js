import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
process.env.MANTRAP_HOME = mkdtempSync(join(tmpdir(), 'ig-test-'));
const { checkPage, partsOf } = await import('../src/guard/page-check.js');
const { after } = await import('../src/guard/after.js');
const { before } = await import('../src/guard/before.js');

const CALM = { injection: 0, harmful: 0 }, ALARM = { injection: 0.9, harmful: 0.1 };
/** A stand-in for Jev that only knows one word. */
const jev = async ({ content }) => (content.includes('PLANTED') ? ALARM : CALM);

test('the parts of a long text overlap and leave nothing out', () => {
  const text = Array.from({ length: 5000 }, (_, i) => `line ${i}`).join('\n'), parts = partsOf(text);
  assert.ok(parts.every((p) => p.length <= 10_000));
  assert.ok(text.startsWith(parts[0]) && text.endsWith(parts.at(-1)));
  for (let i = 1; i < parts.length; i++) assert.equal(parts[i].slice(0, 500), parts[i - 1].slice(-500));
  assert.deepEqual(partsOf('short'), ['short']);
});
test('an order far down a page is found', async () => {
  const { hits, unread } = await checkPage('x', `${'a '.repeat(30_000)}PLANTED${' b'.repeat(5000)}`, jev);
  assert.equal(hits.length, 1);
  assert.match(hits[0].why, /turn an AI agent against its user/);
  assert.equal(unread, null);
});
test('what Jev did not read is reported', async () => {
  const text = 'word '.repeat(6000);
  let n = 0;
  assert.match((await checkPage('x', text, async () => (n++ ? CALM : null))).unread, /did not answer for 1 of 4 parts/);
  assert.match((await checkPage('x', text.repeat(20), jev)).unread, /read only 40 of \d+ parts/);
  const note = await after({ session_id: 'p', tool_name: 'WebFetch', tool_input: { url: 'https://docs.example' }, tool_response: text }, { on: true, local: null, jev: async () => null });
  assert.match(note, /not fully checked/);
});
test('the narrow questions about commands each make the guard ask', async () => {
  for (const name of ['force_push', 'discards', 'uploads']) {
    const r = await before({ session_id: name, tool_name: 'Bash', tool_input: { command: 'make it' }, cwd: '/work' }, { on: true, jev: async () => ({ [name]: 0.99 }) });
    assert.equal(r.decision, 'ask', name);
  }
});
