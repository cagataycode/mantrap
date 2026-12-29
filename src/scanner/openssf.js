// OpenSSF's list of malicious packages, kept as a local copy so that no package name is sent anywhere.
// Records come from github.com/ossf/malicious-packages (Apache-2.0). OSV publishes the changes to it.
import { createGunzip } from 'node:zlib';
import { Readable } from 'node:stream';
import { applies } from './versions.js';
import { eachFile } from './tar.js';
import { readJson, writeJson } from '../shared/store.js';

const FULL = 'https://codeload.github.com/ossf/malicious-packages/tar.gz/refs/heads/main';
const OSV = 'https://osv-vulnerabilities.storage.googleapis.com/npm';
const FILE = 'openssf.json';
const HOUR = 3600_000;
const INDEX_BYTES = 256 * 1024; // the newest 5,800 or so changes, normally more than a month
const OVERLAP = 3 * 24 * HOUR; // read recent changes again, in case one was published late
const FEWEST = 100_000; // the list has over 200,000 npm records, so fewer means a broken download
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

/** One line per record: name, id, versions. Null when the record is withdrawn or not about npm. */
function line(record) {
  const a = record.affected?.find((x) => x.package?.ecosystem === 'npm');
  if (!a || record.withdrawn || !ID.test(record.id) || !/^\S+$/.test(a.package.name)) return null;
  return `${a.package.name}\t${record.id}\t${covered(a)}`;
}

/** The newest changes, as [time, id]. The file is sorted, newest first. */
async function changes(opts) {
  const res = await get(`${OSV}/modified_id.csv`, { ...opts, headers: { range: `bytes=0-${INDEX_BYTES - 1}` } });
  const rows = (await res.text()).split('\n').slice(0, -1).map((l) => l.trim().split(','));
  if (!rows.length || rows.some(([t, id]) => !id || Number.isNaN(Date.parse(t)))) throw new Error("OSV's list of changes could not be read");
  return rows;
}

/** Download the whole list, about 50 MB. Returns the number of records. */
export async function download({ fetcher = fetch, now = Date.now(), fewest = FEWEST, ms = 10 * 60_000 } = {}) {
  const opts = { fetcher, signal: AbortSignal.timeout(ms) };
  const newest = (await changes(opts))[0][0]; // read first, so nothing published during the download is missed
  const lines = [];
  const body = Readable.fromWeb((await get(FULL, opts)).body);
  const unzip = createGunzip();
  body.on('error', (e) => unzip.destroy(e));
  await eachFile(body.pipe(unzip), (path) => /^[^/]+\/osv\/malicious\/npm\/.+\.json$/.test(path), (data) => {
    const l = line(JSON.parse(data.toString('utf8')));
    if (l) lines.push(l);
  });
  if (lines.length < fewest) throw new Error(`the download held only ${lines.length} records`);
  writeJson({ checked: now, newest, seen: {}, text: lines.join('\n') }, FILE);
  return lines.length;
}

/** Bring the local copy up to date by fetching only the records that changed. */
async function refresh(list, now, fetcher, ms) {
  const opts = { fetcher, signal: AbortSignal.timeout(ms) };
  const rows = await changes(opts);
  const since = Date.parse(list.newest) - OVERLAP;
  if (Date.parse(rows.at(-1)[0]) > since) throw new Error('the local copy is too old, so run `installgate update`');
  const recent = rows.filter(([t, id]) => ID.test(id) && Date.parse(t) > since);
  const todo = recent.filter(([t, id]) => list.seen[id] !== t).map(([, id]) => id);
  const changed = new Set(todo), added = [];
  await Promise.all(Array.from({ length: 40 }, async () => {
    while (todo.length) {
      const l = line(await (await get(`${OSV}/${todo.pop()}.json`, opts)).json());
      if (l) added.push(l);
    }
  }));
  const kept = changed.size ? list.text.split('\n').filter((l) => !changed.has(l.split('\t', 2)[1])) : [list.text];
  const next = { checked: now, newest: rows[0][0], seen: Object.fromEntries(recent.map(([t, id]) => [id, t])), text: [...kept, ...added].join('\n') };
  writeJson(next, FILE);
  return next;
}

/** Look packages up. Refreshes the copy first when it is over an hour old. */
export async function lookUp(pkgs, { fetcher = fetch, now = Date.now(), ms = 20_000 } = {}) {
  const out = { hits: new Map() };
  let list = readJson(FILE);
  if (!list?.text) return { ...out, note: "OpenSSF's malware list has not been downloaded, so only npm's list was checked. Run `installgate update` to add it." };
  if (!(now - list.checked < HOUR && now >= list.checked)) {
    try { list = await refresh(list, now, fetcher, ms); }
    catch (e) { out.problem = `OpenSSF's malware list could not be brought up to date, so a copy from ${new Date(list.checked).toISOString().slice(0, 16)} was used: ${e.message}`; }
  }
  const wanted = new Set(pkgs.map((p) => p.name));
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

/** The record that covers this version, if there is one. */
export function match(records, version) {
  // npm replaces removed malware with an empty package of its own, at this version.
  const placeholder = /^0\.0\.1-security(\.\d+)?$/.test(version);
  return records?.find((r) => {
    const parts = r.versions.split(' || ');
    return parts.includes(`=${version}`) || (!placeholder && (parts[0] === '*' || applies(r.versions, version)));
  });
}

export function listStatus() {
  const list = readJson(FILE);
  return list?.text ? `OpenSSF's malware list: checked ${new Date(list.checked).toISOString().slice(0, 16)} UTC.` : "OpenSSF's malware list is not downloaded. Run `installgate update` to add it.";
}
