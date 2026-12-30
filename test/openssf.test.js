import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { tarball } from './helpers.js';

// Every answer comes from a fake fetcher, and local files go to a temporary folder.
process.env.MANTRAP_HOME = mkdtempSync(join(tmpdir(), 'mantrap-test-'));
const { covered, download, lookUp, match, onList } = await import('../src/scanner/openssf.js');
const { scanPackages } = await import('../src/scanner/scan.js');
test.after(() => rmSync(process.env.MANTRAP_HOME, { recursive: true, force: true }));

const HOUR = 3600_000, NOW = Date.parse('2026-06-10T12:00:00Z');
const ALL = { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] };
const rec = (n, name, more = {}, top = {}) => ({ id: `MAL-2026-${n}`, affected: [{ package: { ecosystem: 'npm', name }, ...more }], ...top });
const python = (n, name, more) => ({ id: `MAL-2026-${n}`, affected: [{ package: { ecosystem: 'PyPI', name }, ...more }] });
const OLD = ['2026-01-01T00:00:00Z', 'GHSA-aaaa-bbbb-cccc'];

let index, records, asked, broken;
beforeEach(() => { index = [['2026-06-10T11:00:00.5Z', 'MAL-2026-1'], OLD]; records = {}; asked = []; broken = null; });
const long = `@scope/${'long-name-'.repeat(12)}`;
const repo = tarball({
  'osv/malicious/npm/evil/MAL-2026-1.json': JSON.stringify(rec(1, 'evil', { versions: ['1.0.1'] })),
  'osv/malicious/npm/@s/all/MAL-2026-2.json': JSON.stringify(rec(2, '@s/all', ALL)),
  'osv/malicious/npm/constructor/MAL-2026-3.json': JSON.stringify(rec(3, long, ALL)),
  'osv/malicious/pypi/py/MAL-2026-4.json': JSON.stringify(python(4, 'Py_Evil', { versions: ['1.0', '1.0.post1'] })),
  'osv/withdrawn/npm/react/MAL-2026-5.json': JSON.stringify(rec(5, 'react', ALL, { withdrawn: '2026-01-01T00:00:00Z' })),
});
const fetcher = async (url, { headers } = {}) => {
  asked.push(url);
  if (broken?.test(url)) return new Response('no', { status: 404 });
  if (url.includes('codeload')) return new Response(repo);
  if (url.endsWith('.csv')) { assert.match(headers.range, /^bytes=0-\d+$/); return new Response(index.map((r) => r.join(',') + '\n').join('') + '2025-12', { status: 206 }); }
  const id = /(?:npm|PyPI)\/(MAL-[\d-]+)\.json$/.exec(url)[1];
  return new Response(JSON.stringify(records[id]));
};
const setUp = () => download({ fetcher, now: NOW, fewest: 1 });
const find = async (name, now = NOW) => (await lookUp([{ name }], { fetcher, now })).hits.get(name)?.map((r) => r.id);

test('download keeps a list for each registry and drops withdrawn records', async () => {
  assert.deepEqual(await setUp(), { npm: 3, pypi: 1 });
  assert.deepEqual(await find('evil'), ['MAL-2026-1']);
  assert.deepEqual(await find('@s/all'), ['MAL-2026-2']);
  assert.deepEqual(await find(long), ['MAL-2026-3']);
  for (const name of ['react', 'py', 'all', 'evi', 'constructor', '__proto__']) assert.equal(await find(name), undefined);
});
test('Python packages are looked up in their own list, under any spelling of the name', async () => {
  await setUp();
  const pkg = (name, version) => ({ ecosystem: 'pypi', name, version });
  const { hits } = await lookUp([pkg('py-evil', '1.0'), { name: 'py-evil' }, pkg('evil', '1.0.1')], { fetcher, now: NOW });
  assert.deepEqual([...hits.keys()], ['pypi:py-evil']);
  assert.ok(onList(hits, pkg('py-evil', '1.0')));
  assert.ok(onList(hits, pkg('py-evil', '1.0.0')));
  assert.ok(onList(hits, pkg('py-evil', '1.0.post1')));
  assert.ok(!onList(hits, pkg('py-evil', '1.1')));
  assert.ok(!onList(hits, { name: 'py-evil', version: '1.0' }));
});
test('a broken or too small download keeps the old list', async () => {
  await setUp();
  await assert.rejects(download({ fetcher, now: NOW }), /only 3 records/);
  const cut = async (url, o) => (url.includes('codeload') ? new Response(repo.subarray(0, repo.length - 40)) : fetcher(url, o));
  await assert.rejects(download({ fetcher: cut, now: NOW, fewest: 1 }));
  assert.deepEqual(await find('evil'), ['MAL-2026-1']);
});
test('a copy under an hour old is used without any request', async () => {
  await setUp(); asked = [];
  await find('evil', NOW + HOUR / 2);
  assert.deepEqual(asked, []);
});
test('an older copy picks up new, changed and withdrawn records, and asks for no package by name', async () => {
  await setUp(); asked = [];
  index = [['2026-06-10T13:30:00Z', 'MAL-2026-9'], ['2026-06-10T13:20:00Z', 'MAL-2026-2'], ['2026-06-10T13:10:00Z', 'GHSA-xxxx-yyyy-zzzz'], ...index];
  records = { 'MAL-2026-1': rec(1, 'evil', { versions: ['1.0.1', '1.0.2'] }), 'MAL-2026-2': rec(2, '@s/all', ALL, { withdrawn: '2026-06-10T13:20:00Z' }), 'MAL-2026-9': rec(9, 'fresh', ALL) };
  const r = await lookUp([{ name: 'fresh' }, { name: 'evil' }, { name: '@s/all' }, { name: '@private/thing' }], { fetcher, now: NOW + 2 * HOUR });
  assert.equal(r.problem, undefined);
  assert.deepEqual([...r.hits.keys()].sort(), ['evil', 'fresh']);
  assert.ok(match(r.hits.get('evil'), '1.0.2'));
  assert.ok(!asked.some((u) => /fresh|evil|private|GHSA/.test(u)));
  asked = [];
  await find('fresh', NOW + 4 * HOUR);
  assert.equal(asked.length, 1); // only the index: nothing changed since
});
test('a failed update is reported and tried again next time', async () => {
  await setUp();
  for (const url of [/csv/, /MAL-2026-1\.json/]) {
    broken = url;
    const r = await lookUp([{ name: 'evil' }], { fetcher, now: NOW + 2 * HOUR });
    assert.match(r.problem, /could not be brought up to date/);
    assert.equal(r.hits.size, 1);
  }
  broken = null; index = index.slice(0, 1); // the changes no longer reach back far enough
  assert.match((await lookUp([], { fetcher, now: NOW + 2 * HOUR })).problem, /too old/);
  index = [['<html>']];
  assert.match((await lookUp([], { fetcher, now: NOW + 2 * HOUR })).problem, /could not be read/);
});
test('versions covered by a record', () => {
  const hit = (a, v) => Boolean(match([{ id: 'x', versions: covered(a) }], v));
  const events = (...e) => ({ ranges: [{ type: 'SEMVER', events: e }] });
  assert.equal(hit({ versions: ['1.0.1'] }, '1.0.1'), true);
  assert.equal(hit({ versions: ['1.0.1'] }, '1.0.10'), false);
  assert.equal(hit(events({ introduced: '1.0.0' }, { fixed: '1.2.0' }), '1.2.0'), false);
  assert.equal(hit(events({ introduced: '1.0.0' }, { last_affected: '1.2.0' }), '1.2.0'), true);
  assert.equal(hit(events({ introduced: '1.0.0' }, { fixed: '1.1.0' }, { introduced: '2.0.0' }), '1.5.0'), false);
  assert.equal(hit(events({ introduced: '1.0.0' }, { fixed: '1.1.0' }, { introduced: '2.0.0' }), '2.5.0'), true);
  assert.equal(hit(ALL, '0.0.0-stage'), true);
  assert.equal(hit({}, '1.0.0'), true);
  assert.equal(hit({ versions: ['what\tis this'] }, '1.0.0'), true);
  // npm's empty replacement for a removed package
  assert.equal(hit(ALL, '0.0.1-security'), false);
  assert.equal(hit({ ...ALL, versions: ['0.0.1-security'] }, '0.0.1-security'), true);
});

test('a record about two npm packages covers both', async () => {
  await setUp();
  index = [['2026-06-10T13:30:00Z', 'MAL-2026-9'], ...index];
  const both = rec(9, 'one', ALL); both.affected.push(...rec(9, 'two', ALL).affected);
  records = { 'MAL-2026-1': rec(1, 'evil', { versions: ['1.0.1'] }), 'MAL-2026-9': both };
  for (const name of ['one', 'two']) assert.deepEqual(await find(name, NOW + 2 * HOUR), ['MAL-2026-9']);
});
test('a damaged copy is a problem, a missing one is only a note', async () => {
  const file = join(process.env.MANTRAP_HOME, 'openssf.json');
  const good = { checked: NOW, newest: '2026-06-10T11:00:00Z', seen: {}, text: 'evil\tMAL-2026-1\t=1.0.1' };
  const read = async (body) => { writeFileSync(file, body); return lookUp([{ name: 'evil' }], { fetcher, now: NOW }); };
  assert.equal((await read(JSON.stringify(good))).hits.size, 1);
  for (const body of ['', JSON.stringify(good).slice(0, -9), 'null', ...[{ text: 'x' }, { text: 5 }, { text: '' }, { newest: undefined }, { checked: undefined }, { seen: undefined }].map((o) => JSON.stringify({ ...good, ...o }))])
    assert.match((await read(body)).problem ?? '', /damaged/, body);
  rmSync(file);
  const none = await lookUp([], { fetcher, now: NOW });
  assert.equal(none.problem, undefined);
  assert.match(none.note, /has not been downloaded/);
});

test('in a scan: asks on a lone hit, blocks when npm agrees, skips private packages, reports failures', async () => {
  const real = globalThis.fetch;
  const gz = tarball({ 'package.json': '{"name":"evil","version":"1.0.1"}', 'index.js': 'module.exports = 1' });
  const integrity = `sha512-${createHash('sha512').update(gz).digest('base64')}`;
  let npm = {};
  globalThis.fetch = async (url, o) => {
    if (url.includes('advisories')) return Response.json(npm);
    if (url.endsWith('.tgz')) return new Response(gz);
    if (url.startsWith('https://registry.npmjs.org/')) return Response.json({ time: {}, versions: { '1.0.1': {} } });
    return fetcher(url, o);
  };
  const scan = (resolved = 'https://registry.npmjs.org/evil/-/evil-1.0.1.tgz') => scanPackages([{ name: 'evil', version: '1.0.1', resolved, integrity }], { jev: false });
  try {
    await download({ fetcher, fewest: 1 }); // checked now
    let r = await scan();
    assert.equal(r.verdict, 'review');
    assert.match(r.packages[0].findings.find((f) => f.id === 'openssf-malware').url, /MAL-2026-1$/);
    r = await scan('https://npm.company.example/evil-1.0.1.tgz');
    assert.ok(!r.packages[0].findings.some((f) => f.id === 'openssf-malware'));
    npm = { evil: [{ title: 'Malware in evil', vulnerable_versions: '=1.0.1', cwe: ['CWE-506'], url: 'x' }] };
    r = await scan();
    assert.equal(r.verdict, 'block');
    assert.deepEqual(r.packages[0].findings.filter((f) => /malware/.test(f.id)).map((f) => f.id), ['known-malware']);
    npm = { evil: [{ title: 'evil accepts a malicious certificate', vulnerable_versions: '=1.0.1', cwe: ['CWE-295'], url: 'x' }] };
    assert.equal((await scan()).verdict, 'review');
    // An unlisted package must not pass quietly when the list can't be refreshed.
    npm = {}; broken = /csv/;
    await download({ fetcher: async (u, o) => (u.endsWith('.csv') ? new Response('2026-06-10T11:00:00Z,MAL-2026-1\n') : fetcher(u, o)), now: Date.now() - 2 * HOUR, fewest: 1 });
    r = await scanPackages([{ name: 'fine', version: '1.0.1', resolved: 'https://registry.npmjs.org/fine/-/fine-1.0.1.tgz', integrity }], { jev: false });
    assert.equal(r.packages[0].verdict, 'ok');
    assert.equal(r.verdict, 'review');
    assert.match(r.problems[0], /OpenSSF/);
    rmSync(join(process.env.MANTRAP_HOME, 'openssf.json'));
    r = await scanPackages([], { jev: false });
    assert.match(r.notes[0], /mantrap update/);
  } finally { globalThis.fetch = real; }
});
