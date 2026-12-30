// OpenSSF's list of malicious packages, kept as a local copy so that no package name is sent anywhere.
// Records come from github.com/ossf/malicious-packages (Apache-2.0). OSV publishes the changes to it.
import { createGunzip } from 'node:zlib';
import { Readable } from 'node:stream';
import { applies } from './versions.js';
import { fits, normalize } from './python-versions.js';
import { eachFile } from './tar.js';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { HOME, readJson, writeJson } from '../shared/store.js';

const FULL = 'https://codeload.github.com/ossf/malicious-packages/tar.gz/refs/heads/main';
const OSV = 'https://osv-vulnerabilities.storage.googleapis.com';
// Each registry has a list of its own. A download with fewer records than `fewest` is broken: npm has over 200,000 and PyPI over 12,000.
const LISTS = {
  npm: { file: 'openssf.json', ecosystem: 'npm', fewest: 100_000, title: "OpenSSF's malware list", spell: (name) => name },
  pypi: { file: 'openssf-pypi.json', ecosystem: 'PyPI', fewest: 8_000, title: "OpenSSF's malware list for Python", spell: normalize },
};
const HOUR = 3600_000;
const INDEX_BYTES = 256 * 1024; // the newest 5,800 or so changes, normally more than a month
const OVERLAP = 3 * 24 * HOUR; // read recent changes again, in case one was published late
const ID = /^MAL-\d{4}-\d+$/;

async function get(url, { fetcher, signal, headers }) {
  for (let left = 2; ; left--) {
    let failed;
    try {
      const res = await fetcher(url, { signal, headers });
      if (res.ok) return res;
      failed = new Error(`${res.status} from ${url}`);
      if (res.status < 500 && res.status !== 429) left = 0;
    } catch (e) { failed = e; }
    if (!left || signal.aborted) throw failed;
    await new Promise((r) => setTimeout(r, 300));
  }
}

/** The versions a record covers: "*" for all, or ranges in the form npm's own list uses. */
export function covered({ ranges, versions }) {
  const parts = new Set((versions ?? []).map((v) => `=${v}`));
  for (const { events = [] } of ranges ?? []) {
    let from = null;
    for (const e of events) {
      if (e.introduced !== undefined) { if (from !== null) parts.add(`>=${from}`); from = e.introduced; }
      const end = e.fixed !== undefined ? `<${e.fixed}` : e.last_affected !== undefined ? `<=${e.last_affected}` : null;
      if (end && from !== null) { parts.add(`>=${from} ${end}`); from = null; }
    }
    if (from !== null) parts.add(`>=${from}`);
  }
  // A record that can't be read counts as all versions: better to ask than to miss it.
  const odd = [...parts].some((p) => !/^(=|>=)\d[\w.+-]*( <=?\d[\w.+-]*)?$/.test(p));
  if (!parts.size || odd) return '*';
  if (!parts.has('>=0')) return [...parts].join(' || ');
  const exact = [...parts].filter((p) => p.startsWith('='));
  return ['*', ...exact].join(' || ');
}

/** One line per package in a record: name, id, versions. None when the record is withdrawn. */
function lines(record, { ecosystem, spell }) {
  if (record.withdrawn || !ID.test(record.id)) return [];
  return (record.affected ?? []).filter((a) => a.package?.ecosystem === ecosystem && /^\S+$/.test(a.package.name))
    .map((a) => `${spell(a.package.name)}\t${record.id}\t${covered(a)}`);
}

/** The local copy: null when there is none, {damaged: true} when it can't be trusted. */
function load({ file }) {
  const list = readJson(file);
  if (!list) return existsSync(join(HOME, file)) ? { damaged: true } : null;
  const good = Number.isFinite(list.checked) && !Number.isNaN(Date.parse(list.newest)) && list.seen && typeof list.seen === 'object'
    && typeof list.text === 'string' && list.text.split('\n').every((l) => /^\S+\tMAL-\d{4}-\d+\t[^\t]+$/.test(l));
  return good ? list : { damaged: true };
}
const damaged = ({ title }) => `The local copy of ${title} is damaged. Run \`mantrap update\` to download it again.`;

/** The newest changes, as [time, id]. The file is sorted, newest first. */
async function changes({ ecosystem }, opts) {
  const res = await get(`${OSV}/${ecosystem}/modified_id.csv`, { ...opts, headers: { range: `bytes=0-${INDEX_BYTES - 1}` } });
  const rows = (await res.text()).split('\n').slice(0, -1).map((l) => l.trim().split(','));
  if (!rows.length || rows.some(([t, id]) => !id || Number.isNaN(Date.parse(t)))) throw new Error("OSV's list of changes could not be read");
  return rows;
}

/** Download both lists, about 50 MB together. Returns the number of records in each. */
export async function download({ fetcher = fetch, now = Date.now(), fewest, ms = 10 * 60_000 } = {}) {
  const opts = { fetcher, signal: AbortSignal.timeout(ms) };
  // Read the newest changes first, so nothing published during the download is missed.
  const parts = await Promise.all(Object.entries(LISTS).map(async ([kind, list]) => ({ kind, list, newest: (await changes(list, opts))[0][0], all: [] })));
  const body = Readable.fromWeb((await get(FULL, opts)).body);
  const unzip = createGunzip();
  body.on('error', (e) => unzip.destroy(e));
  await eachFile(body.pipe(unzip), (path) => /^[^/]+\/osv\/malicious\/(?:npm|pypi)\/.+\.json$/.test(path), (data) => {
    const record = JSON.parse(data.toString('utf8'));
    for (const { list, all } of parts) all.push(...lines(record, list));
  });
  for (const { list, all } of parts) if (all.length < (fewest ?? list.fewest)) throw new Error(`the download held only ${all.length} records for ${list.ecosystem}`);
  for (const { list, all, newest } of parts) writeJson({ checked: now, newest, seen: {}, text: all.join('\n') }, list.file);
  return Object.fromEntries(parts.map(({ kind, all }) => [kind, all.length]));
}

/** Bring the local copy up to date by fetching only the records that changed. */
async function refresh(kind, list, now, fetcher, ms) {
  const opts = { fetcher, signal: AbortSignal.timeout(ms) };
  const rows = await changes(kind, opts);
  const since = Date.parse(list.newest) - OVERLAP;
  if (Date.parse(rows.at(-1)[0]) > since) throw new Error('the local copy is too old, so run `mantrap update`');
  const recent = rows.filter(([t, id]) => ID.test(id) && Date.parse(t) > since);
  const todo = recent.filter(([t, id]) => list.seen[id] !== t).map(([, id]) => id);
  const changed = new Set(todo), added = [];
  await Promise.all(Array.from({ length: 40 }, async () => {
    while (todo.length) {
      added.push(...lines(await (await get(`${OSV}/${kind.ecosystem}/${todo.pop()}.json`, opts)).json(), kind));
    }
  }));
  const kept = changed.size ? list.text.split('\n').filter((l) => !changed.has(l.split('\t', 2)[1])) : [list.text];
  const next = { checked: now, newest: rows[0][0], seen: Object.fromEntries(recent.map(([t, id]) => [id, t])), text: [...kept, ...added].join('\n') };
  writeJson(next, kind.file);
  return next;
}

/** Look names up in one list. Refreshes the copy first when it is over an hour old. */
async function search(kind, names, { fetcher = fetch, now = Date.now(), ms = 20_000 }) {
  const out = { hits: new Map() };
  let list = load(kind);
  if (list?.damaged) return { ...out, problem: damaged(kind) };
  if (!list) return { ...out, note: `${kind.title} has not been downloaded, so ${kind === LISTS.npm ? "only npm's list" : 'no malware list'} was checked. Run \`mantrap update\` to add it.` };
  if (!(now - list.checked < HOUR && now >= list.checked)) {
    try { list = await refresh(kind, list, now, fetcher, ms); }
    catch (e) { out.problem = `${kind.title} could not be brought up to date, so a copy from ${new Date(list.checked).toISOString().slice(0, 16)} was used: ${e.message}`; }
  }
  const wanted = new Set(names);
  for (let at = 0; at < list.text.length;) {
    const end = list.text.indexOf('\n', at), stop = end === -1 ? list.text.length : end;
    const name = list.text.slice(at, list.text.indexOf('\t', at));
    if (wanted.has(name)) {
      const [, id, versions] = list.text.slice(at, stop).split('\t');
      out.hits.set(name, [...(out.hits.get(name) ?? []), { id, versions }]);
    }
    at = stop + 1;
  }
  return out;
}

const key = (pkg) => (pkg.ecosystem === 'pypi' ? `pypi:${pkg.name}` : pkg.name); // no npm name holds a colon

/** Look packages up in the lists they belong to. */
export async function lookUp(pkgs, opts = {}) {
  const kinds = new Set(pkgs.map((p) => p.ecosystem ?? 'npm'));
  if (!kinds.size) kinds.add('npm');
  const hits = new Map(), problems = [], notes = [];
  for (const kind of kinds) {
    const r = await search(LISTS[kind], pkgs.filter((p) => (p.ecosystem ?? 'npm') === kind).map((p) => p.name), opts);
    for (const [name, records] of r.hits) hits.set(key({ ecosystem: kind, name }), records);
    if (r.problem) problems.push(r.problem);
    if (r.note) notes.push(r.note);
  }
  return { hits, problem: problems.join(' ') || undefined, note: notes.join(' ') || undefined };
}

/** The record that covers this package, if there is one. */
export function onList(hits, pkg) {
  return match(hits?.get(key(pkg)), pkg.version, pkg.ecosystem === 'pypi' ? (range, version) => range.split(' || ').some((r) => fits(version, r.replace(/^=/, '==').replace(' ', ','))) : applies);
}

/** The first record that covers this version. */
export function match(records, version, covers = applies) {
  // npm replaces removed malware with an empty package of its own, at this version.
  const placeholder = /^0\.0\.1-security(\.\d+)?$/.test(version);
  return records?.find((r) => {
    const parts = r.versions.split(' || ');
    return parts.includes(`=${version}`) || (!placeholder && (parts[0] === '*' || covers(r.versions, version)));
  });
}

export function listStatus() {
  return Object.values(LISTS).map((kind) => {
    const list = load(kind);
    if (list?.damaged) return damaged(kind);
    return list ? `${kind.title}: checked ${new Date(list.checked).toISOString().slice(0, 16)} UTC.` : `${kind.title} is not downloaded. Run \`mantrap update\` to add it.`;
  }).join('\n');
}
